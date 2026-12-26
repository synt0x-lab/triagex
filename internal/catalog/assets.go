package catalog

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"

	"github.com/synt0x-lab/triagex/internal/audit"
	"github.com/synt0x-lab/triagex/internal/authz"
	"github.com/synt0x-lab/triagex/internal/catalog/db"
	"github.com/synt0x-lab/triagex/internal/platform/database"
	"github.com/synt0x-lab/triagex/internal/platform/pagination"
)

var assetActions = [3]string{audit.ActionAssetUpdate, audit.ActionAssetArchive, audit.ActionAssetRestore}

// AssetListOptions filter and page the asset list.
type AssetListOptions struct {
	// ProductID limits the list to one product; 0 lists all visible assets.
	ProductID int64
	// Type limits the list to one asset type; empty lists all types.
	Type AssetType
	// Query matches assets whose name or identity key contains it.
	Query string
	// Tags lists the assets with any of these effective tags (own or the
	// product's); unknown tags match nothing.
	Tags []string
	// IncludeArchived also lists archived assets and assets of archived products or teams.
	IncludeArchived bool
	Limit           int
	Cursor          string
}

// ListAssets returns the assets visible to the caller, ordered by name.
func (s *Service) ListAssets(ctx context.Context, opts AssetListOptions) (pagination.Page[Asset], error) {
	scope, err := s.authz.Scope(ctx, authz.CatalogView)
	if err != nil {
		return pagination.Page[Asset]{}, err
	}
	if opts.Type != "" {
		if err := oneOf("type", opts.Type, AssetTypes); err != nil {
			return pagination.Page[Asset]{}, err
		}
	}
	lp, err := newListParams(opts.Query, opts.Cursor, opts.Limit)
	if err != nil || scope.Empty() {
		return pagination.Page[Asset]{Items: []Asset{}}, err
	}
	tagIDs, none, err := s.tagFilter(ctx, opts.Tags)
	if err != nil || none {
		return pagination.Page[Asset]{Items: []Asset{}}, err
	}
	// Identity keys are mostly lowercase and compared case-sensitively.
	identityPattern, _ := likePattern(strings.ToLower(opts.Query))
	rows, err := db.New(s.db).ListAssets(ctx, db.ListAssetsParams{
		IncludeArchived: flag(opts.IncludeArchived),
		AllVisible:      flag(scope.All),
		TeamIds:         scope.TeamIDs,
		ProductIds:      scope.ProductIDs,
		ProductID:       sql.NullInt64{Int64: opts.ProductID, Valid: opts.ProductID != 0},
		AssetType:       sql.NullString{String: string(opts.Type), Valid: opts.Type != ""},
		AnyTag:          flag(len(tagIDs) == 0),
		TagIds:          tagIDs,
		ProductTagIds:   tagIDs,
		NamePattern:     lp.pattern,
		IdentityPattern: identityPattern,
		AfterName:       lp.afterName,
		AfterID:         lp.afterID,
		Limit:           lp.queryLimit,
	})
	if err != nil {
		return pagination.Page[Asset]{}, fmt.Errorf("catalog: listing assets: %w", err)
	}
	page := pagination.Build(rows, lp.limit,
		func(r db.ListAssetsRow) Asset { return assetRow(r).toAsset() },
		func(r db.ListAssetsRow) any { return nameKey{r.Name, r.ID} },
	)
	if err := s.addAssetTags(ctx, s.db, page.Items); err != nil {
		return pagination.Page[Asset]{}, err
	}
	return page, nil
}

// GetAsset returns an asset.
func (s *Service) GetAsset(ctx context.Context, id int64) (Asset, error) {
	row, err := db.New(s.db).GetAsset(ctx, id)
	if err != nil {
		return Asset{}, readErr(err, "asset", id)
	}
	if err := s.canView(ctx, authz.Product(row.TeamID, row.ProductID)); err != nil {
		return Asset{}, err
	}
	return s.withAssetTags(ctx, s.db, assetRow(row).toAsset())
}

// AssetInput is the data of a new asset.
type AssetInput struct {
	ProductID int64
	Type      AssetType
	// Identifier identifies the scan target (URL, image reference, host name, ...);
	// it is normalized to the identity key (see NormalizeIdentity).
	Identifier string
	// Name is the display name; it defaults to the identity key.
	Name string
	// Environment defaults to none, Exposure to unknown, Criticality to inherit.
	Environment Environment
	Exposure    Exposure
	Criticality Criticality
	// DefaultVersion is the first version, which becomes the default. Its name
	// defaults to "main" (branch) for repositories, "latest" for container images and
	// "current" otherwise. Non-versioned asset types always get "current".
	DefaultVersion VersionInput
	// Tags are names from the tag catalog; the product's tags apply too.
	Tags []string
}

// AssetPatch changes an asset; nil fields stay unchanged.
type AssetPatch struct {
	Name        *string
	Identifier  *string
	Environment *Environment
	Exposure    *Exposure
	Criticality *Criticality
	// DefaultVersionID makes another version of the asset the default.
	DefaultVersionID *int64
	// Tags replace the asset's own tags when not nil.
	Tags     *[]string
	Archived *bool
}

// CreateAsset creates an asset together with its default version.
func (s *Service) CreateAsset(ctx context.Context, in AssetInput) (Asset, error) {
	if err := oneOf("type", in.Type, AssetTypes); err != nil {
		return Asset{}, err
	}
	key, err := NormalizeIdentity(in.Type, in.Identifier)
	if err != nil {
		return Asset{}, err
	}
	name, err := assetName(in.Name, key)
	if err != nil {
		return Asset{}, err
	}
	env := withDefault(in.Environment, EnvironmentNone)
	exp := withDefault(in.Exposure, ExposureUnknown)
	crit := withDefault(in.Criticality, CriticalityInherit)
	for _, err := range []error{
		oneOf("environment", env, Environments),
		oneOf("exposure", exp, Exposures),
		oneOf("criticality", crit, AssetCriticalities),
	} {
		if err != nil {
			return Asset{}, err
		}
	}
	ver, err := firstVersion(in.Type, in.DefaultVersion)
	if err != nil {
		return Asset{}, err
	}
	tags, err := subjectTags(in.Tags)
	if err != nil {
		return Asset{}, err
	}

	var asset Asset
	// The product's asset lock serializes the count of its assets with the insert.
	err = s.withAssetLock(ctx, in.ProductID, func() error {
		return database.InTx(ctx, s.db, func(tx *sql.Tx) error {
			q := db.New(tx)
			if err := s.lockProductForChild(ctx, q, in.ProductID); err != nil {
				return err
			}
			if err := s.checkAssetLimit(ctx, q, in.ProductID, "product_id"); err != nil {
				return err
			}
			id, err := q.CreateAsset(ctx, db.CreateAssetParams{
				ProductID: in.ProductID, Type: string(in.Type), Name: name, IdentityKey: key,
				Environment: string(env), Exposure: string(exp), Criticality: string(crit),
			})
			if err != nil {
				return assetWriteErr(err, 0)
			}
			versionID, err := q.CreateVersion(ctx, db.CreateVersionParams{
				AssetID: id, Name: ver.Name, Kind: string(ver.Kind), State: string(ver.State),
			})
			if err != nil {
				return fmt.Errorf("catalog: creating default version of asset %d: %w", id, err)
			}
			_, err = q.UpdateAsset(ctx, db.UpdateAssetParams{
				Name: name, IdentityKey: key, Environment: string(env), Exposure: string(exp), Criticality: string(crit),
				DefaultVersionID: sql.NullInt64{Int64: versionID, Valid: true}, ID: id,
			})
			if err != nil {
				return fmt.Errorf("catalog: setting default version of asset %d: %w", id, err)
			}
			if err := setAssetTags(ctx, q, id, tags); err != nil {
				return err
			}
			row, err := q.GetAsset(ctx, id)
			if err != nil {
				return readErr(err, "asset", id)
			}
			if asset, err = s.withAssetTags(ctx, tx, assetRow(row).toAsset()); err != nil {
				return err
			}
			details := map[string]any{
				"product_id": in.ProductID, "type": in.Type, "identity_key": key, "name": name,
				"default_version": ver.Name,
			}
			if len(tags) > 0 {
				details["tags"] = tags
			}
			return s.record(ctx, tx, event{
				action: audit.ActionAssetCreate, targetType: audit.TargetTypeAsset, targetID: id, details: details,
			})
		})
	})
	return asset, err
}

// assetLockWait is how long creating an asset waits for the product's asset lock.
const assetLockWait = 20 * time.Second

// withAssetLock runs fn while holding the named lock that serializes the creation of
// assets in a product, so that the count of catalog.max_assets_per_product cannot be
// raced. A named lock rather than a row lock: running imports hold shared locks on the
// product row (foreign keys of their findings) for minutes, so an exclusive product
// lock would wait for them. Without a limit there is nothing to count.
func (s *Service) withAssetLock(ctx context.Context, productID int64, fn func() error) error {
	if s.limits.MaxAssetsPerProduct <= 0 {
		return fn()
	}
	err := database.WithLock(ctx, s.db, "catalog/assets/"+strconv.FormatInt(productID, 10), assetLockWait, fn)
	if errors.Is(err, database.ErrLockTimeout) {
		return ErrBusy
	}
	return err
}

// checkAssetLimit fails with limit_reached when the product has
// catalog.max_assets_per_product assets; the caller holds the product's asset lock.
func (s *Service) checkAssetLimit(ctx context.Context, q *db.Queries, productID int64, field string) error {
	if s.limits.MaxAssetsPerProduct <= 0 {
		return nil
	}
	n, err := q.CountProductAssets(ctx, productID)
	if err != nil {
		return fmt.Errorf("catalog: counting the assets of product %d: %w", productID, err)
	}
	if n >= int64(s.limits.MaxAssetsPerProduct) {
		return &ConflictError{Reason: ReasonLimitReached, Field: field}
	}
	return nil
}

// checkVersionLimit fails with limit_reached when the asset has
// catalog.max_active_versions_per_asset versions that are not archived; the caller
// holds the asset's row lock.
func (s *Service) checkVersionLimit(ctx context.Context, q *db.Queries, assetID int64, field string) error {
	if s.limits.MaxActiveVersionsPerAsset <= 0 {
		return nil
	}
	n, err := q.CountActiveVersions(ctx, assetID)
	if err != nil {
		return fmt.Errorf("catalog: counting the versions of asset %d: %w", assetID, err)
	}
	if n >= int64(s.limits.MaxActiveVersionsPerAsset) {
		return &ConflictError{Reason: ReasonLimitReached, Field: field}
	}
	return nil
}

// lockProductForChild checks that an asset may be created in a product and locks
// the product and its team against concurrent changes until the transaction ends.
func (s *Service) lockProductForChild(ctx context.Context, q *db.Queries, productID int64) error {
	unknown := &ValidationError{Field: "product_id", Reason: "unknown product"}
	p, err := q.GetProductForShare(ctx, productID)
	if errors.Is(err, sql.ErrNoRows) {
		return unknown
	}
	if err != nil {
		return readErr(err, "product", productID)
	}
	if err := s.canChange(ctx, authz.CatalogManage, authz.Product(p.TeamID, productID)); err != nil {
		if errors.Is(err, ErrNotFound) {
			return unknown
		}
		return err
	}
	if p.ArchivedAt.Valid || p.TeamArchivedAt.Valid {
		return &ConflictError{Reason: ReasonParentArchived, Field: "product_id"}
	}
	return nil
}

// UpdateAsset changes an asset. Assets of an archived product or team cannot be
// changed; an archived asset only accepts being restored (optionally with other changes).
func (s *Service) UpdateAsset(ctx context.Context, id int64, p AssetPatch) (Asset, error) {
	counted, err := s.countAssetArchiving(ctx, id, p.Archived)
	if err != nil {
		return Asset{}, err
	}
	var asset Asset
	err = s.inUpdateTx(ctx, func(tx *sql.Tx) error {
		q := db.New(tx)
		row, err := q.GetAssetForUpdate(ctx, id)
		if err != nil {
			return readErr(err, "asset", id)
		}
		if err := s.canChange(ctx, authz.CatalogManage, authz.Product(row.TeamID, row.ProductID)); err != nil {
			return err
		}
		cur, err := s.withAssetTags(ctx, tx, assetRow(row).toAsset())
		if err != nil {
			return err
		}

		next, c, err := s.applyAssetPatch(ctx, q, cur, p)
		if err != nil {
			return err
		}
		// Compared as effective criticalities: switching to inherit can lower it too.
		if err := s.authorizeCriticality(ctx, cur.EffectiveCriticality(), next.EffectiveCriticality()); err != nil {
			return err
		}
		var archive archiveChange
		next.ArchivedAt, archive = applyArchived(cur.ArchivedAt, p.Archived, s.now())
		if (cur.Product.Archived || cur.Team.Archived) && (len(c) > 0 || archive != archiveNone) {
			return &ConflictError{Reason: ReasonParentArchived}
		}
		if err := checkWritable(cur.Archived(), archive, c); err != nil {
			return err
		}
		if len(c) == 0 && archive == archiveNone {
			asset = cur
			return nil
		}

		_, err = q.UpdateAsset(ctx, db.UpdateAssetParams{
			Name: next.Name, IdentityKey: next.IdentityKey, Environment: string(next.Environment),
			Exposure: string(next.Exposure), Criticality: string(next.Criticality),
			DefaultVersionID: sql.NullInt64{Int64: next.DefaultVersion.ID, Valid: next.DefaultVersion.ID != 0},
			ArchivedAt:       nullTime(next.ArchivedAt), ID: id,
		})
		if err != nil {
			return assetWriteErr(err, id)
		}
		if _, ok := c["tags"]; ok {
			if err := setAssetTags(ctx, q, id, next.Tags); err != nil {
				return err
			}
		}
		updated, err := q.GetAsset(ctx, id)
		if err != nil {
			return readErr(err, "asset", id)
		}
		if asset, err = s.withAssetTags(ctx, tx, assetRow(updated).toAsset()); err != nil {
			return err
		}
		// The SLA of the asset's findings depends on its criticality.
		if _, ok := c["criticality"]; ok {
			if err := s.requestSLARecompute(ctx, q, cur.Product.ID); err != nil {
				return err
			}
		}
		// Their risk score on its context and tags.
		if riskContextChanged(c, "criticality", "exposure", "environment", "tags") {
			if err := s.requestRiskRecompute(ctx, tx, cur.Product.ID); err != nil {
				return err
			}
		}
		impact, err := s.archivingChanged(ctx, tx, q, archive, archiveTarget{cur.Team.ID, cur.Product.ID, id}, counted)
		if err != nil {
			return err
		}
		return s.recordUpdate(ctx, tx, audit.TargetTypeAsset, id, c, archive, impact, assetActions)
	})
	return asset, err
}

// countAssetArchiving counts what archiving the asset takes out of the SLAs and
// dashboards, before it is locked; nil if it is not to be archived or already is.
func (s *Service) countAssetArchiving(ctx context.Context, id int64, archived *bool) (*archiveImpact, error) {
	if archived == nil || !*archived {
		return nil, nil
	}
	q := db.New(s.db)
	row, err := q.GetAsset(ctx, id)
	if err != nil {
		return nil, readErr(err, "asset", id)
	}
	if err := s.canChange(ctx, authz.CatalogManage, authz.Product(row.TeamID, row.ProductID)); err != nil {
		return nil, err
	}
	if row.ArchivedAt.Valid {
		return nil, nil
	}
	impact, err := countArchiving(ctx, q, archiveTarget{row.TeamID, row.ProductID, id}, s.now())
	return &impact, err
}

// applyAssetPatch validates the field changes of p (all but archiving) and
// returns the changed asset.
func (s *Service) applyAssetPatch(ctx context.Context, q *db.Queries, cur Asset, p AssetPatch) (Asset, changes, error) {
	next := cur
	c := changes{}
	var err error
	if p.Identifier != nil {
		if next.IdentityKey, err = NormalizeIdentity(cur.Type, *p.Identifier); err != nil {
			return Asset{}, nil, err
		}
		c.add("identity_key", cur.IdentityKey, next.IdentityKey)
	}
	if p.Name != nil {
		if next.Name, err = assetName(*p.Name, next.IdentityKey); err != nil {
			return Asset{}, nil, err
		}
		c.add("name", cur.Name, next.Name)
	}
	if p.Tags != nil {
		if next.Tags, err = subjectTags(*p.Tags); err != nil {
			return Asset{}, nil, err
		}
		c.addTags(cur.Tags, next.Tags)
	}
	if p.Environment != nil {
		if err := oneOf("environment", *p.Environment, Environments); err != nil {
			return Asset{}, nil, err
		}
		next.Environment = *p.Environment
		c.add("environment", cur.Environment, next.Environment)
	}
	if p.Exposure != nil {
		if err := oneOf("exposure", *p.Exposure, Exposures); err != nil {
			return Asset{}, nil, err
		}
		next.Exposure = *p.Exposure
		c.add("exposure", cur.Exposure, next.Exposure)
	}
	if p.Criticality != nil {
		if err := oneOf("criticality", *p.Criticality, AssetCriticalities); err != nil {
			return Asset{}, nil, err
		}
		next.Criticality = *p.Criticality
		c.add("criticality", cur.Criticality, next.Criticality)
	}
	if p.DefaultVersionID != nil && *p.DefaultVersionID != cur.DefaultVersion.ID {
		// The asset row is already locked, so the version is locked asset-first,
		// like everywhere else.
		v, err := q.GetVersionForUpdate(ctx, *p.DefaultVersionID)
		if errors.Is(err, sql.ErrNoRows) || (err == nil && v.AssetID != cur.ID) {
			return Asset{}, nil, &ValidationError{Field: "default_version_id", Reason: "not a version of this asset"}
		}
		if err != nil {
			return Asset{}, nil, readErr(err, "version", *p.DefaultVersionID)
		}
		if !VersionState(v.State).Counted() {
			return Asset{}, nil, &ConflictError{Reason: ReasonInactiveVersion, Field: "default_version_id"}
		}
		next.DefaultVersion = VersionRef{ID: v.ID, Name: v.Name}
		c.add("default_version", cur.DefaultVersion.Name, next.DefaultVersion.Name)
	}
	return next, c, nil
}

// DeleteAsset deletes an asset with all its versions. Assets with scans or findings
// cannot be deleted (not_empty); archive them instead.
func (s *Service) DeleteAsset(ctx context.Context, id int64) error {
	return database.InTx(ctx, s.db, func(tx *sql.Tx) error {
		q := db.New(tx)
		row, err := q.GetAssetForUpdate(ctx, id)
		if err != nil {
			return readErr(err, "asset", id)
		}
		if err := s.canChange(ctx, authz.CatalogManage, authz.Product(row.TeamID, row.ProductID)); err != nil {
			return err
		}
		// Versions reference the asset and the asset its default version: clear the
		// default first, then delete versions and asset.
		_, err = q.UpdateAsset(ctx, db.UpdateAssetParams{
			Name: row.Name, IdentityKey: row.IdentityKey, Environment: row.Environment, Exposure: row.Exposure,
			Criticality: row.Criticality, ArchivedAt: row.ArchivedAt, ID: id,
		})
		if err != nil {
			return fmt.Errorf("catalog: clearing default version of asset %d: %w", id, err)
		}
		versions, err := q.DeleteAssetVersions(ctx, id)
		if database.IsRowReferenced(err) {
			return &ConflictError{Reason: ReasonNotEmpty}
		}
		if err != nil {
			return fmt.Errorf("catalog: deleting versions of asset %d: %w", id, err)
		}
		n, err := q.DeleteAsset(ctx, id)
		if database.IsRowReferenced(err) {
			return &ConflictError{Reason: ReasonNotEmpty}
		}
		if err := writeErr(n, err, "asset", id); err != nil {
			return err
		}
		return s.record(ctx, tx, event{
			action: audit.ActionAssetDelete, targetType: audit.TargetTypeAsset, targetID: id,
			details: map[string]any{
				"product_id": row.ProductID, "type": row.Type, "identity_key": row.IdentityKey,
				"name": row.Name, "versions_deleted": versions,
			},
		})
	})
}

// assetName returns the display name of an asset, defaulting to its identity key.
func assetName(name, identityKey string) (string, error) {
	if strings.TrimSpace(name) == "" {
		r := []rune(identityKey)
		return string(r[:min(len(r), maxAssetNameLength)]), nil
	}
	return normalizeName(name, maxAssetNameLength)
}

// firstVersion resolves the default version of a new asset.
func firstVersion(t AssetType, in VersionInput) (VersionInput, error) {
	if !t.Versioned() {
		if in.Name != "" && in.Name != ImplicitVersionName {
			return VersionInput{}, &ConflictError{Reason: ReasonNotVersioned, Field: "default_version"}
		}
		return VersionInput{Name: ImplicitVersionName, Kind: VersionRelease, State: VersionActive}, nil
	}
	if strings.TrimSpace(in.Name) == "" {
		switch t {
		case AssetRepository:
			in.Name = "main"
		case AssetContainerImage:
			in.Name = "latest"
		default:
			in.Name = ImplicitVersionName
		}
	}
	return normalizeVersionInput(t, in)
}

// assetWriteErr maps unique key violations of the assets table.
func assetWriteErr(err error, id int64) error {
	if database.DuplicateKeyName(err) == "uq_assets_identity" {
		return &ConflictError{Reason: ReasonIdentityTaken, Field: "identifier"}
	}
	return fmt.Errorf("catalog: writing asset %d: %w", id, err)
}

func withDefault[T ~string](v, def T) T {
	if v == "" {
		return def
	}
	return v
}
