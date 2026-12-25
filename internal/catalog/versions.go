package catalog

import (
	"context"
	"database/sql"
	"fmt"

	"github.com/synt0x-lab/triagex/internal/audit"
	"github.com/synt0x-lab/triagex/internal/auth"
	"github.com/synt0x-lab/triagex/internal/authz"
	"github.com/synt0x-lab/triagex/internal/catalog/db"
	"github.com/synt0x-lab/triagex/internal/notify/outbox"
	"github.com/synt0x-lab/triagex/internal/platform/database"
	"github.com/synt0x-lab/triagex/internal/platform/pagination"
)

// VersionListOptions filter and page the version list of an asset.
type VersionListOptions struct {
	// Query matches versions whose name contains it.
	Query string
	// IncludeArchived also lists archived versions.
	IncludeArchived bool
	Limit           int
	Cursor          string
}

// ListVersions returns the versions of an asset, ordered by name.
func (s *Service) ListVersions(ctx context.Context, assetID int64, opts VersionListOptions) (pagination.Page[Version], error) {
	if _, err := s.GetAsset(ctx, assetID); err != nil {
		return pagination.Page[Version]{}, err
	}
	lp, err := newListParams(opts.Query, opts.Cursor, opts.Limit)
	if err != nil {
		return pagination.Page[Version]{}, err
	}
	states := make([]string, 0, len(VersionStates))
	for _, st := range VersionStates {
		if st != VersionArchived || opts.IncludeArchived {
			states = append(states, string(st))
		}
	}
	rows, err := db.New(s.db).ListVersions(ctx, db.ListVersionsParams{
		AssetID:     assetID,
		States:      states,
		NamePattern: lp.pattern,
		AfterName:   lp.afterName,
		AfterID:     lp.afterID,
		Limit:       lp.queryLimit,
	})
	if err != nil {
		return pagination.Page[Version]{}, fmt.Errorf("catalog: listing versions of asset %d: %w", assetID, err)
	}
	return pagination.Build(rows, lp.limit,
		func(r db.ListVersionsRow) Version { return versionRow(r).toVersion() },
		func(r db.ListVersionsRow) any { return nameKey{r.Name, r.ID} },
	), nil
}

// GetVersion returns a version.
func (s *Service) GetVersion(ctx context.Context, id int64) (Version, error) {
	row, err := db.New(s.db).GetVersion(ctx, id)
	if err != nil {
		return Version{}, readErr(err, "version", id)
	}
	if _, err := s.GetAsset(ctx, row.AssetID); err != nil {
		return Version{}, err
	}
	return versionRow(row).toVersion(), nil
}

// VersionInput is the data of a new version.
type VersionInput struct {
	Name string
	// Kind defaults to branch for repositories and release otherwise.
	Kind VersionKind
	// State defaults to active.
	State VersionState
}

// VersionPatch changes a version; nil fields stay unchanged. Versions cannot be
// renamed: the name is how scans are matched to them.
type VersionPatch struct {
	Kind  *VersionKind
	State *VersionState
}

// normalizeVersionInput validates a new version of an asset of type t and fills in defaults.
func normalizeVersionInput(t AssetType, in VersionInput) (VersionInput, error) {
	name, err := NormalizeVersionName(in.Name)
	if err != nil {
		return VersionInput{}, err
	}
	kind := in.Kind
	if kind == "" {
		kind = VersionRelease
		if t == AssetRepository {
			kind = VersionBranch
		}
	}
	if err := oneOf("kind", kind, VersionKinds); err != nil {
		return VersionInput{}, err
	}
	state := withDefault(in.State, VersionActive)
	if err := oneOf("state", state, VersionStates); err != nil {
		return VersionInput{}, err
	}
	return VersionInput{Name: name, Kind: kind, State: state}, nil
}

// CreateVersion adds a version to a versioned asset.
func (s *Service) CreateVersion(ctx context.Context, assetID int64, in VersionInput) (Version, error) {
	var version Version
	err := database.InTx(ctx, s.db, func(tx *sql.Tx) error {
		q := db.New(tx)
		asset, err := s.lockAssetForVersionChange(ctx, q, assetID, true)
		if err != nil {
			return err
		}
		if !asset.Type.Versioned() {
			return &ConflictError{Reason: ReasonNotVersioned}
		}
		v, err := normalizeVersionInput(asset.Type, in)
		if err != nil {
			return err
		}
		if v.State != VersionArchived {
			if err := s.checkVersionLimit(ctx, q, assetID, ""); err != nil {
				return err
			}
		}
		id, err := q.CreateVersion(ctx, db.CreateVersionParams{
			AssetID: assetID, Name: v.Name, Kind: string(v.Kind), State: string(v.State),
		})
		if database.IsDuplicateKey(err) {
			return &ConflictError{Reason: ReasonVersionExists, Field: "name"}
		}
		if err != nil {
			return fmt.Errorf("catalog: creating version of asset %d: %w", assetID, err)
		}
		row, err := q.GetVersion(ctx, id)
		if err != nil {
			return readErr(err, "version", id)
		}
		version = versionRow(row).toVersion()
		return s.record(ctx, tx, event{
			action: audit.ActionVersionCreate, targetType: audit.TargetTypeVersion, targetID: id,
			details: map[string]any{"asset_id": assetID, "name": v.Name, "kind": v.Kind, "state": v.State},
		})
	})
	return version, err
}

// UpdateVersion changes the kind or lifecycle state of a version. The default
// version of an asset must stay active or maintained.
func (s *Service) UpdateVersion(ctx context.Context, id int64, p VersionPatch) (Version, error) {
	var version Version
	err := database.InTx(ctx, s.db, func(tx *sql.Tx) error {
		q := db.New(tx)
		cur, asset, err := s.lockVersion(ctx, q, id, true)
		if err != nil {
			return err
		}
		next := cur
		c := changes{}
		if p.Kind != nil {
			if err := oneOf("kind", *p.Kind, VersionKinds); err != nil {
				return err
			}
			next.Kind = *p.Kind
			c.add("kind", cur.Kind, next.Kind)
		}
		if p.State != nil {
			if err := oneOf("state", *p.State, VersionStates); err != nil {
				return err
			}
			next.State = *p.State
			c.add("state", cur.State, next.State)
		}
		if len(c) == 0 {
			version = cur
			return nil
		}
		if cur.IsDefault && !next.State.Counted() {
			return &ConflictError{Reason: ReasonDefaultVersion, Field: "state"}
		}
		// Restoring an archived version makes it count again (the asset is locked).
		if cur.State == VersionArchived && next.State != VersionArchived {
			if err := s.checkVersionLimit(ctx, q, cur.AssetID, "state"); err != nil {
				return err
			}
		}

		n, err := q.UpdateVersion(ctx, db.UpdateVersionParams{Kind: string(next.Kind), State: string(next.State), ID: id})
		if err := writeErr(n, err, "version", id); err != nil {
			return err
		}
		row, err := q.GetVersion(ctx, id)
		if err != nil {
			return readErr(err, "version", id)
		}
		version = versionRow(row).toVersion()
		// Findings of the version start or stop counting for SLAs and dashboards.
		if cur.State.Counted() != next.State.Counted() {
			if err := s.requestSLARecompute(ctx, q, asset.Product.ID); err != nil {
				return err
			}
		}
		// The end of life stops the version's deadlines; the security team is
		// told.
		if next.State == VersionEndOfLife && cur.State != VersionEndOfLife {
			var actorID int64
			if p, ok := auth.PrincipalFrom(ctx); ok {
				actorID = p.UserID
			}
			if err := outbox.Record(ctx, tx, outbox.Event{
				Event: outbox.EventVersionEndOfLife, ProductID: asset.Product.ID, ActorID: actorID,
				Details: map[string]any{"version_id": id, "asset_id": cur.AssetID},
			}, s.now()); err != nil {
				return err
			}
		}
		return s.record(ctx, tx, event{
			action: audit.ActionVersionUpdate, targetType: audit.TargetTypeVersion, targetID: id,
			details: map[string]any{"asset_id": cur.AssetID, "name": cur.Name, "changes": map[string]any(c)},
		})
	})
	return version, err
}

// DeleteVersion deletes a version that is not the default version of its asset.
// Versions with scans or finding occurrences cannot be deleted (not_empty).
func (s *Service) DeleteVersion(ctx context.Context, id int64) error {
	return database.InTx(ctx, s.db, func(tx *sql.Tx) error {
		q := db.New(tx)
		cur, _, err := s.lockVersion(ctx, q, id, false)
		if err != nil {
			return err
		}
		if cur.IsDefault {
			return &ConflictError{Reason: ReasonDefaultVersion}
		}
		n, err := q.DeleteVersion(ctx, id)
		if database.IsRowReferenced(err) {
			return &ConflictError{Reason: ReasonNotEmpty}
		}
		if err := writeErr(n, err, "version", id); err != nil {
			return err
		}
		return s.record(ctx, tx, event{
			action: audit.ActionVersionDelete, targetType: audit.TargetTypeVersion, targetID: id,
			details: map[string]any{"asset_id": cur.AssetID, "name": cur.Name},
		})
	})
}

// lockVersion authorizes a change to a version and locks its asset and then the
// version itself (always asset first, to avoid lock-order deadlocks). It returns the
// version and its asset.
func (s *Service) lockVersion(ctx context.Context, q *db.Queries, id int64, writable bool) (Version, Asset, error) {
	row, err := q.GetVersion(ctx, id)
	if err != nil {
		return Version{}, Asset{}, readErr(err, "version", id)
	}
	asset, err := s.lockAssetForVersionChange(ctx, q, row.AssetID, writable)
	if err != nil {
		return Version{}, Asset{}, err
	}
	locked, err := q.GetVersionForUpdate(ctx, id)
	if err != nil {
		// Deleted together with its asset in the meantime.
		return Version{}, Asset{}, readErr(err, "version", id)
	}
	return versionRow(locked).toVersion(), asset, nil
}

// lockAssetForVersionChange locks an asset whose versions are about to change and
// checks that the caller may change it. With writable set, the asset must not be
// (effectively) archived; deleting is allowed regardless, so that archived objects
// can be emptied and deleted.
func (s *Service) lockAssetForVersionChange(ctx context.Context, q *db.Queries, assetID int64, writable bool) (Asset, error) {
	row, err := q.GetAssetForUpdate(ctx, assetID)
	if err != nil {
		return Asset{}, readErr(err, "asset", assetID)
	}
	if err := s.canChange(ctx, authz.CatalogManage, authz.Product(row.TeamID, row.ProductID)); err != nil {
		return Asset{}, err
	}
	asset := assetRow(row).toAsset()
	if writable && asset.EffectivelyArchived() {
		return Asset{}, &ConflictError{Reason: ReasonParentArchived}
	}
	return asset, nil
}
