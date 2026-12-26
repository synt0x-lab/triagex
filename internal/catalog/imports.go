package catalog

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"time"

	"github.com/synt0x-lab/triagex/internal/audit"
	"github.com/synt0x-lab/triagex/internal/catalog/db"
	"github.com/synt0x-lab/triagex/internal/platform/database"
)

// ImportTarget names the asset and version that a scan is imported into.
type ImportTarget struct {
	ProductID int64
	AssetType AssetType
	// IdentityKey is the normalized identity of the asset (see NormalizeIdentity).
	IdentityKey string
	// Version is a normalized version name (see NormalizeVersionName); empty means
	// the default version of the asset.
	Version string
	// VersionKind is the kind of a version created by the import; empty means
	// branch for repositories and release otherwise.
	VersionKind VersionKind
	// ScanID is recorded in the audit events of objects the import creates or changes.
	ScanID int64
	// ExistingOnly: the import may not create the asset, whatever the product
	// allows; a missing asset is ReasonAssetNotFound.
	ExistingOnly bool
	// ScannedAt is the upload time of the scan; the version keeps the newest as its
	// last scan, which automatic archiving reads. Zero: the current time.
	ScannedAt time.Time
}

// ResolvedTarget is the asset and version of an import and what the import changed.
type ResolvedTarget struct {
	AssetID   int64
	VersionID int64
	// AssetCreated and VersionCreated report objects created by the import;
	// VersionReactivated an archived version that the import made active again.
	AssetCreated       bool
	VersionCreated     bool
	VersionReactivated bool
}

// ResolveImportTarget finds the asset and version of an import, creating them if needed
// and reactivating an archived version. It does not authorize: holders of scan.import may
// create assets and versions through imports without catalog.manage, and the caller
// authorized the upload. Changes are audited on behalf of actor, the uploader.
//
// It fails with ErrNotFound when the product no longer exists and with a
// ConflictError when the product, its team or the asset is archived (archived,
// parent_archived), when the asset does not exist and the product does not allow
// imports to create assets (asset_not_found), when a version other than the
// implicit one is requested for a non-versioned asset type (not_versioned), or when
// creating the asset or creating or reactivating the version would exceed a catalog
// limit (limit_reached).
func (s *Service) ResolveImportTarget(ctx context.Context, t ImportTarget, actor Actor) (ResolvedTarget, error) {
	if err := oneOf("asset_type", t.AssetType, AssetTypes); err != nil {
		return ResolvedTarget{}, err
	}
	if !t.AssetType.Versioned() && t.Version != "" && t.Version != ImplicitVersionName {
		return ResolvedTarget{}, &ConflictError{Reason: ReasonNotVersioned, Field: "version"}
	}
	res, err := s.resolveImportTarget(ctx, t, actor, false)
	if errors.Is(err, errAssetLockNeeded) {
		// The asset must be created: again, holding the product's asset lock, so that
		// the asset limit is counted reliably (withAssetLock).
		err = s.withAssetLock(ctx, t.ProductID, func() error {
			res, err = s.resolveImportTarget(ctx, t, actor, true)
			return err
		})
	}
	return res, err
}

// errAssetLockNeeded: resolving the target creates an asset, which needs the product's
// asset lock.
var errAssetLockNeeded = errors.New("catalog: the asset lock is needed")

// resolveImportTarget is ResolveImportTarget; without assetLocked it fails with
// errAssetLockNeeded instead of creating an asset when assets are limited.
func (s *Service) resolveImportTarget(ctx context.Context, t ImportTarget, actor Actor, assetLocked bool) (ResolvedTarget, error) {
	var res ResolvedTarget
	err := database.InTx(ctx, s.db, func(tx *sql.Tx) error {
		q := db.New(tx)
		// Keeps the product and its team from being archived, moved or deleted while
		// an asset or version is added.
		p, err := q.GetProductForShare(ctx, t.ProductID)
		if err != nil {
			return readErr(err, "product", t.ProductID)
		}
		switch {
		case p.TeamArchivedAt.Valid:
			return &ConflictError{Reason: ReasonParentArchived, Field: "product"}
		case p.ArchivedAt.Valid:
			return &ConflictError{Reason: ReasonArchived, Field: "product"}
		}

		a, err := q.GetImportAssetForUpdate(ctx, db.GetImportAssetForUpdateParams{
			ProductID: t.ProductID, Type: string(t.AssetType), IdentityKey: t.IdentityKey,
		})
		switch {
		case errors.Is(err, sql.ErrNoRows):
			if !p.AutoCreateAssets || t.ExistingOnly {
				return &ConflictError{Reason: ReasonAssetNotFound, Field: "asset"}
			}
			if s.limits.MaxAssetsPerProduct > 0 {
				if !assetLocked {
					return errAssetLockNeeded
				}
				if err := s.checkAssetLimit(ctx, q, t.ProductID, "asset"); err != nil {
					return err
				}
			}
			if res, err = s.createImportAsset(ctx, tx, q, t, actor); err != nil {
				return err
			}
			return s.recordVersionScan(ctx, q, res.VersionID, t.ScannedAt)
		case err != nil:
			return fmt.Errorf("catalog: reading asset of import: %w", err)
		case a.ArchivedAt.Valid:
			return &ConflictError{Reason: ReasonArchived, Field: "asset"}
		}
		res.AssetID = a.ID
		if t.Version == "" {
			if !a.DefaultVersionID.Valid {
				return fmt.Errorf("catalog: asset %d has no default version", a.ID)
			}
			res.VersionID = a.DefaultVersionID.Int64
		} else if err := s.resolveImportVersion(ctx, tx, q, &res, t, actor); err != nil {
			return err
		}
		return s.recordVersionScan(ctx, q, res.VersionID, t.ScannedAt)
	})
	return res, err
}

// recordVersionScan keeps the newest scan time of a version. The caller
// holds the row lock of the version's asset, which the archiving job takes before it
// re-checks a version, so a version that is being scanned is not archived.
func (s *Service) recordVersionScan(ctx context.Context, q *db.Queries, versionID int64, at time.Time) error {
	if at.IsZero() {
		at = s.now()
	}
	if _, err := q.RecordVersionScan(ctx, db.RecordVersionScanParams{ScannedAt: at.UTC(), ID: versionID}); err != nil {
		return fmt.Errorf("catalog: recording the scan of version %d: %w", versionID, err)
	}
	return nil
}

// createImportAsset creates the asset of an import. The scanned version becomes its
// default version: it is the only version known to exist (a repository scanned on
// "master" should not get an empty "main"). Without a version the usual default
// name applies (main, latest or current).
func (s *Service) createImportAsset(ctx context.Context, tx *sql.Tx, q *db.Queries, t ImportTarget, actor Actor) (ResolvedTarget, error) {
	name, err := assetName("", t.IdentityKey)
	if err != nil {
		return ResolvedTarget{}, err
	}
	ver, err := firstVersion(t.AssetType, VersionInput{Name: t.Version, Kind: t.VersionKind})
	if err != nil {
		return ResolvedTarget{}, err
	}
	id, err := q.CreateAsset(ctx, db.CreateAssetParams{
		ProductID: t.ProductID, Type: string(t.AssetType), Name: name, IdentityKey: t.IdentityKey,
		Environment: string(EnvironmentNone), Exposure: string(ExposureUnknown), Criticality: string(CriticalityInherit),
	})
	if err != nil {
		return ResolvedTarget{}, fmt.Errorf("catalog: creating asset of import: %w", err)
	}
	versionID, err := q.CreateVersion(ctx, db.CreateVersionParams{
		AssetID: id, Name: ver.Name, Kind: string(ver.Kind), State: string(ver.State),
	})
	if err != nil {
		return ResolvedTarget{}, fmt.Errorf("catalog: creating default version of asset %d: %w", id, err)
	}
	if _, err := q.UpdateAsset(ctx, db.UpdateAssetParams{
		Name: name, IdentityKey: t.IdentityKey, Environment: string(EnvironmentNone), Exposure: string(ExposureUnknown),
		Criticality: string(CriticalityInherit), DefaultVersionID: sql.NullInt64{Int64: versionID, Valid: true}, ID: id,
	}); err != nil {
		return ResolvedTarget{}, fmt.Errorf("catalog: setting default version of asset %d: %w", id, err)
	}
	err = s.record(ctx, tx, event{
		action: audit.ActionAssetCreate, targetType: audit.TargetTypeAsset, targetID: id, actor: &actor,
		details: map[string]any{
			"product_id": t.ProductID, "type": t.AssetType, "identity_key": t.IdentityKey, "name": name,
			"default_version": ver.Name, "scan_id": t.ScanID,
		},
	})
	if err != nil {
		return ResolvedTarget{}, err
	}
	return ResolvedTarget{AssetID: id, VersionID: versionID, AssetCreated: true, VersionCreated: true}, nil
}

// resolveImportVersion finds or creates the requested version of an existing asset
// and reactivates it when it is archived. The asset row is locked, so the version is
// locked asset-first like everywhere else.
func (s *Service) resolveImportVersion(ctx context.Context, tx *sql.Tx, q *db.Queries, res *ResolvedTarget, t ImportTarget, actor Actor) error {
	v, err := q.GetImportVersionForUpdate(ctx, db.GetImportVersionForUpdateParams{AssetID: res.AssetID, Name: t.Version})
	switch {
	case errors.Is(err, sql.ErrNoRows):
		in, err := normalizeVersionInput(t.AssetType, VersionInput{Name: t.Version, Kind: t.VersionKind})
		if err != nil {
			return err
		}
		if err := s.checkVersionLimit(ctx, q, res.AssetID, "version"); err != nil {
			return err
		}
		id, err := q.CreateVersion(ctx, db.CreateVersionParams{
			AssetID: res.AssetID, Name: in.Name, Kind: string(in.Kind), State: string(in.State),
		})
		if err != nil {
			return fmt.Errorf("catalog: creating version of asset %d: %w", res.AssetID, err)
		}
		res.VersionID, res.VersionCreated = id, true
		return s.record(ctx, tx, event{
			action: audit.ActionVersionCreate, targetType: audit.TargetTypeVersion, targetID: id, actor: &actor,
			details: map[string]any{
				"asset_id": res.AssetID, "name": in.Name, "kind": in.Kind, "state": in.State, "scan_id": t.ScanID,
			},
		})
	case err != nil:
		return fmt.Errorf("catalog: reading version of import: %w", err)
	}
	res.VersionID = v.ID
	if VersionState(v.State) != VersionArchived {
		return nil
	}
	if err := s.checkVersionLimit(ctx, q, res.AssetID, "version"); err != nil {
		return err
	}
	if _, err := q.SetImportVersionState(ctx, db.SetImportVersionStateParams{State: string(VersionActive), ID: v.ID}); err != nil {
		return fmt.Errorf("catalog: reactivating version %d: %w", v.ID, err)
	}
	res.VersionReactivated = true
	// Its findings count again, also those that this scan does not report.
	if err := s.requestSLARecompute(ctx, q, t.ProductID); err != nil {
		return err
	}
	c := changes{}
	c.add("state", VersionArchived, VersionActive)
	return s.record(ctx, tx, event{
		action: audit.ActionVersionUpdate, targetType: audit.TargetTypeVersion, targetID: v.ID, actor: &actor,
		details: map[string]any{"asset_id": res.AssetID, "name": v.Name, "changes": map[string]any(c), "scan_id": t.ScanID},
	})
}
