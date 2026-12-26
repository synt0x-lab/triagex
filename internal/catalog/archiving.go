package catalog

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"slices"
	"time"

	"github.com/synt0x-lab/triagex/internal/audit"
	"github.com/synt0x-lab/triagex/internal/authz"
	"github.com/synt0x-lab/triagex/internal/catalog/db"
	"github.com/synt0x-lab/triagex/internal/notify/outbox"
	"github.com/synt0x-lab/triagex/internal/platform/database"
	"github.com/synt0x-lab/triagex/internal/platform/jobs"
	"github.com/synt0x-lab/triagex/internal/settings"
)

// Automatic version archiving: an hourly job archives active versions whose last scan, or
// creation when they were never scanned, is older than the threshold of their kind. The
// instance setting holds the thresholds and the mode; products may override the
// thresholds. Until an Instance Admin enables it, the job only reports what it would
// archive, so that an upgrade never archives versions without warning.

// JobArchiveVersions is the kind of the periodic archiving job.
const JobArchiveVersions = "catalog.archive_versions"

// Keys of the archiving settings in instance_settings.
const (
	SettingVersionArchiving        = "catalog.version_archiving"
	SettingVersionArchivingLastRun = "catalog.version_archiving.last_run"
)

// ArchivingMode is whether the archiving job archives.
type ArchivingMode string

// Archiving modes.
const (
	// ArchivingDisabled: the job does nothing.
	ArchivingDisabled ArchivingMode = "disabled"
	// ArchivingDryRun: the job counts what it would archive and archives nothing
	// (the default).
	ArchivingDryRun ArchivingMode = "dry_run"
	// ArchivingEnabled: the job archives stale versions.
	ArchivingEnabled ArchivingMode = "enabled"
)

// ArchivingModes lists the valid modes.
var ArchivingModes = []ArchivingMode{ArchivingDisabled, ArchivingDryRun, ArchivingEnabled}

// MaxArchiveDays bounds a threshold (about ten years); 0 never archives.
const MaxArchiveDays = 3650

// VersionArchiving is the instance setting of automatic version archiving.
type VersionArchiving struct {
	Mode ArchivingMode `json:"mode"`
	// BranchDays and ReleaseDays are the days without a scan after which a version
	// of that kind is archived; 0 never archives.
	BranchDays  int `json:"branch_days"`
	ReleaseDays int `json:"release_days"`
}

// DefaultVersionArchiving applies while the setting was never stored: branches after
// 30 days, releases never, as a dry run.
var DefaultVersionArchiving = VersionArchiving{Mode: ArchivingDryRun, BranchDays: 30, ReleaseDays: 0}

func (v VersionArchiving) validate() error {
	if err := oneOf("mode", v.Mode, ArchivingModes); err != nil {
		return err
	}
	for field, d := range map[string]int{"branch_days": v.BranchDays, "release_days": v.ReleaseDays} {
		if d < 0 || d > MaxArchiveDays {
			return &ValidationError{Field: field, Reason: fmt.Sprintf("must be between 0 (never) and %d", MaxArchiveDays)}
		}
	}
	return nil
}

// ProductArchiving overrides the instance's archiving thresholds for a product; nil
// fields use the instance setting, 0 never archives.
type ProductArchiving struct {
	BranchDays  *int
	ReleaseDays *int
}

// ArchivingRun is the result of a run of the archiving job.
type ArchivingRun struct {
	At   time.Time     `json:"at"`
	Mode ArchivingMode `json:"mode"`
	// Stale counts the stale versions found; Archived those archived (0 in a dry run).
	Stale    int `json:"stale"`
	Archived int `json:"archived"`
	// Remaining counts stale versions left for the next run (maxArchivePerRun).
	Remaining int `json:"remaining"`
}

// StaleVersion is a version that the archiving job would archive now.
type StaleVersion struct {
	ID            int64
	Name          string
	Kind          VersionKind
	LastScanAt    time.Time // zero if never scanned
	CreatedAt     time.Time
	Asset         Ref
	Product       Ref
	ThresholdDays int
}

// Ref names a catalog object.
type Ref struct {
	ID   int64
	Name string
}

// ArchivingPreview is what the archiving job would archive now, and its last run.
type ArchivingPreview struct {
	Setting VersionArchiving
	// LastRun is nil before the first run.
	LastRun *ArchivingRun
	// Total counts the stale versions; Versions are the first of them, by ID.
	Total    int
	Versions []StaleVersion
}

const (
	// staleBatch is the number of stale versions read per query.
	staleBatch = 1000
	// maxArchivePerRun bounds the versions archived by one run: each is a transaction
	// with an audit event. The rest follow in the next runs.
	maxArchivePerRun = 5000
	// archiveTxSize is the number of versions archived per transaction: one commit
	// per version made 5,000 versions take a minute.
	archiveTxSize = 100
	// previewSize is the number of stale versions named by the preview.
	previewSize = 100
)

// VersionArchiving returns the instance setting of automatic version archiving. It
// is configuration, not data: every authenticated caller may read it (the product
// form shows the instance's thresholds).
func (s *Service) VersionArchiving(ctx context.Context) (VersionArchiving, error) {
	return versionArchiving(ctx, s.db)
}

func versionArchiving(ctx context.Context, conn *sql.DB) (VersionArchiving, error) {
	v, err := settings.NewMySQLStore(conn).Get(ctx, SettingVersionArchiving)
	if errors.Is(err, settings.ErrNotFound) {
		return DefaultVersionArchiving, nil
	}
	if err != nil {
		return VersionArchiving{}, err
	}
	return parseVersionArchiving(v), nil
}

// parseVersionArchiving reads a stored setting; an unreadable or invalid value is
// the default, which never archives without an administrator's decision.
func parseVersionArchiving(v json.RawMessage) VersionArchiving {
	var out VersionArchiving
	if json.Unmarshal(v, &out) != nil || out.validate() != nil {
		return DefaultVersionArchiving
	}
	return out
}

// SetVersionArchiving changes the instance setting (settings.manage in the global
// scope); a change is audited with the old and the new values.
func (s *Service) SetVersionArchiving(ctx context.Context, in VersionArchiving) (VersionArchiving, error) {
	if err := s.authz.Authorize(ctx, authz.SettingsManage, authz.Global); err != nil {
		return VersionArchiving{}, err
	}
	if err := in.validate(); err != nil {
		return VersionArchiving{}, err
	}
	err := database.InTx(ctx, s.db, func(tx *sql.Tx) error {
		store := settings.NewMySQLStore(tx)
		old := DefaultVersionArchiving
		switch v, err := store.GetForUpdate(ctx, SettingVersionArchiving); {
		case errors.Is(err, settings.ErrNotFound):
		case err != nil:
			return err
		default:
			old = parseVersionArchiving(v)
		}
		value, err := json.Marshal(in)
		if err != nil {
			return err
		}
		if err := store.Set(ctx, SettingVersionArchiving, value); err != nil {
			return err
		}
		c := changes{}
		c.add("mode", old.Mode, in.Mode)
		c.add("branch_days", old.BranchDays, in.BranchDays)
		c.add("release_days", old.ReleaseDays, in.ReleaseDays)
		if len(c) == 0 {
			return nil
		}
		return s.record(ctx, tx, event{
			action: audit.ActionSettingsVersionArchivingUpdate, targetType: audit.TargetTypeInstance,
			details: map[string]any{"changes": map[string]any(c)},
		})
	})
	if err != nil {
		return VersionArchiving{}, err
	}
	return in, nil
}

// VersionArchivingPreview returns the instance setting, the last run of the job and
// the versions it would archive now (settings.manage in the global scope). It names
// versions of every product: the Instance Admin sees the whole catalog.
func (s *Service) VersionArchivingPreview(ctx context.Context) (ArchivingPreview, error) {
	if err := s.authz.Authorize(ctx, authz.SettingsManage, authz.Global); err != nil {
		return ArchivingPreview{}, err
	}
	setting, err := s.VersionArchiving(ctx)
	if err != nil {
		return ArchivingPreview{}, err
	}
	out := ArchivingPreview{Setting: setting, Versions: []StaleVersion{}}
	if out.LastRun, err = s.lastArchivingRun(ctx); err != nil {
		return ArchivingPreview{}, err
	}
	var first []db.ListStaleVersionsRow
	err = s.eachStaleBatch(ctx, setting, s.now(), func(rows []db.ListStaleVersionsRow) (bool, error) {
		out.Total += len(rows)
		if room := previewSize - len(first); room > 0 {
			first = append(first, rows[:min(room, len(rows))]...)
		}
		return true, nil
	})
	if err != nil || len(first) == 0 {
		return out, err
	}
	ids := make([]int64, len(first))
	threshold := make(map[int64]int, len(first))
	for i := range first {
		ids[i] = first[i].ID
		threshold[first[i].ID] = int(first[i].ThresholdDays)
	}
	rows, err := db.New(s.db).ListStaleVersionDetails(ctx, ids)
	if err != nil {
		return ArchivingPreview{}, fmt.Errorf("catalog: naming stale versions: %w", err)
	}
	for i := range rows {
		r := &rows[i]
		out.Versions = append(out.Versions, StaleVersion{
			ID: r.ID, Name: r.Name, Kind: VersionKind(r.Kind), LastScanAt: r.LastScanAt.Time, CreatedAt: r.CreatedAt,
			Asset: Ref{ID: r.AssetID, Name: r.AssetName}, Product: Ref{ID: r.ProductID, Name: r.ProductName},
			ThresholdDays: threshold[r.ID],
		})
	}
	return out, nil
}

func (s *Service) lastArchivingRun(ctx context.Context) (*ArchivingRun, error) {
	v, err := settings.NewMySQLStore(s.db).Get(ctx, SettingVersionArchivingLastRun)
	if errors.Is(err, settings.ErrNotFound) {
		return nil, nil //nolint:nilnil // no run yet
	}
	if err != nil {
		return nil, err
	}
	var run ArchivingRun
	if err := json.Unmarshal(v, &run); err != nil {
		return nil, nil //nolint:nilnil,nilerr // an unreadable result is like none
	}
	return &run, nil
}

// eachStaleBatch calls fn with the stale versions in batches by ID until fn returns
// false or none are left. With the mode disabled nothing is stale.
func (s *Service) eachStaleBatch(ctx context.Context, setting VersionArchiving, now time.Time, fn func([]db.ListStaleVersionsRow) (bool, error)) error {
	if setting.Mode == ArchivingDisabled {
		return nil
	}
	q := db.New(s.db)
	var after int64
	for {
		rows, err := q.ListStaleVersions(ctx, db.ListStaleVersionsParams{
			BranchDays: setting.BranchDays, ReleaseDays: setting.ReleaseDays,
			AfterID: after, Now: now.UTC(), Limit: staleBatch,
		})
		if err != nil {
			return fmt.Errorf("catalog: listing stale versions: %w", err)
		}
		if len(rows) == 0 {
			return nil
		}
		more, err := fn(rows)
		if err != nil || !more || len(rows) < staleBatch {
			return err
		}
		after = rows[len(rows)-1].ID
	}
}

// ArchiveStaleVersions is the archiving job: it finds the stale versions and, when
// the setting enables it, archives up to maxArchivePerRun of them, each in its own
// transaction under its asset's row lock, re-checked there, audited as a
// version.update of the system with the threshold that applied. The findings of an
// archived version stop counting for SLAs and dashboards, as with a manual
// archiving. The result is stored for the preview and logged.
func (s *Service) ArchiveStaleVersions(ctx context.Context, log *slog.Logger) (ArchivingRun, error) {
	setting, err := s.VersionArchiving(ctx)
	if err != nil {
		return ArchivingRun{}, err
	}
	now := s.now()
	run := ArchivingRun{At: now.UTC(), Mode: setting.Mode}
	if setting.Mode == ArchivingDisabled {
		return run, nil
	}
	attempted := 0
	err = s.eachStaleBatch(ctx, setting, now, func(rows []db.ListStaleVersionsRow) (bool, error) {
		run.Stale += len(rows)
		if setting.Mode != ArchivingEnabled {
			return true, nil
		}
		for len(rows) > 0 {
			room := maxArchivePerRun - attempted
			if room <= 0 {
				run.Remaining += len(rows)
				break
			}
			chunk := rows[:min(len(rows), archiveTxSize, room)]
			rows = rows[len(chunk):]
			attempted += len(chunk)
			n, err := s.archiveStaleVersions(ctx, setting, now, chunk)
			if err != nil {
				return false, err
			}
			run.Archived += n
		}
		return true, ctx.Err()
	})
	if err != nil {
		return run, err
	}
	value, err := json.Marshal(run)
	if err != nil {
		return run, err
	}
	if err := settings.NewMySQLStore(s.db).Set(ctx, SettingVersionArchivingLastRun, value); err != nil {
		return run, err
	}
	if run.Stale > 0 {
		log.InfoContext(ctx, "version archiving", slog.String("mode", string(run.Mode)),
			slog.Int("stale", run.Stale), slog.Int("archived", run.Archived), slog.Int("remaining", run.Remaining))
	}
	return run, nil
}

// archiveStaleVersions archives versions found stale in one transaction, those that
// still are once their assets are locked: a scan of a version in the meantime (which
// holds the same lock to record it) or any other change keeps it. The assets are
// locked in ascending order, so that two runs cannot deadlock; every other writer
// locks one asset at a time. It returns how many versions it archived.
func (s *Service) archiveStaleVersions(ctx context.Context, setting VersionArchiving, now time.Time, rows []db.ListStaleVersionsRow) (int, error) {
	assets := make([]int64, 0, len(rows))
	for i := range rows {
		assets = append(assets, rows[i].AssetID)
	}
	slices.Sort(assets)
	assets = slices.Compact(assets)
	archived := 0
	err := database.InTx(ctx, s.db, func(tx *sql.Tx) error {
		archived = 0
		q := db.New(tx)
		for _, id := range assets {
			if _, err := q.GetAssetLockForArchiving(ctx, id); err != nil && !errors.Is(err, sql.ErrNoRows) {
				return fmt.Errorf("catalog: locking asset %d: %w", id, err)
			}
		}
		products := map[int64]*archivedWithFindings{}
		for i := range rows {
			ok, open, err := s.archiveLockedVersion(ctx, tx, q, setting, now, rows[i].ID)
			if err != nil {
				return err
			}
			if !ok {
				continue
			}
			archived++
			a := products[rows[i].ProductID]
			if a == nil {
				a = &archivedWithFindings{}
				products[rows[i].ProductID] = a
			}
			if open > 0 {
				if a.versions == 0 {
					a.firstVersion = rows[i].ID
				}
				a.versions++
				a.open += open
			}
		}
		for _, id := range slices.Sorted(maps.Keys(products)) {
			// The findings of the products' archived versions stop counting.
			if err := s.requestSLARecompute(ctx, q, id); err != nil {
				return err
			}
			// The Security Leads hear about open findings leaving the SLAs.
			if a := products[id]; a.versions > 0 {
				if err := outbox.Record(ctx, tx, outbox.Event{
					Event: outbox.EventVersionArchived, ProductID: id,
					Details: map[string]any{"versions": a.versions, "open": a.open, "version_id": a.firstVersion},
				}, now); err != nil {
					return err
				}
			}
		}
		return nil
	})
	return archived, err
}

// archivedWithFindings counts the archived versions of one product that had open
// findings in one transaction.
type archivedWithFindings struct {
	versions     int
	open         int64
	firstVersion int64
}

// archiveLockedVersion re-checks and archives one version whose asset is locked. It
// returns whether it archived the version and how many open findings it had.
func (s *Service) archiveLockedVersion(ctx context.Context, tx *sql.Tx, q *db.Queries, setting VersionArchiving, now time.Time, id int64) (bool, int64, error) {
	// Still stale, with the threshold that applies now.
	cur, err := q.GetStaleVersion(ctx, db.GetStaleVersionParams{
		BranchDays: setting.BranchDays, ReleaseDays: setting.ReleaseDays, ID: id, Now: now.UTC(),
	})
	if errors.Is(err, sql.ErrNoRows) {
		return false, 0, nil
	}
	if err != nil {
		return false, 0, fmt.Errorf("catalog: re-checking version %d: %w", id, err)
	}
	open, err := q.CountActiveOccurrencesOfVersion(ctx, id)
	if err != nil {
		return false, 0, fmt.Errorf("catalog: counting open findings of version %d: %w", id, err)
	}
	n, err := q.ArchiveStaleVersion(ctx, id)
	if err != nil {
		return false, 0, fmt.Errorf("catalog: archiving version %d: %w", id, err)
	}
	if n == 0 {
		return false, 0, nil
	}
	c := changes{}
	c.add("state", VersionActive, VersionArchived)
	details := map[string]any{
		"asset_id": cur.AssetID, "name": cur.Name, "changes": map[string]any(c),
		"automatic": true, "kind": cur.Kind, "threshold_days": cur.ThresholdDays, "open_findings": open,
	}
	if cur.LastScanAt.Valid {
		details["last_scan_at"] = cur.LastScanAt.Time.UTC()
	} else {
		details["created_at"] = cur.CreatedAt.UTC()
	}
	return true, open, s.record(ctx, tx, event{
		action: audit.ActionVersionUpdate, targetType: audit.TargetTypeVersion, targetID: id, details: details,
	})
}

// SetProductArchiving replaces a product's archiving thresholds (catalog.manage on
// the product): nil fields use the instance setting, 0 never archives. A team may
// archive its own versions by hand, so the override grants nothing new; it is
// audited as a product.update.
func (s *Service) SetProductArchiving(ctx context.Context, id int64, in ProductArchiving) (Product, error) {
	for field, d := range map[string]*int{"branch_days": in.BranchDays, "release_days": in.ReleaseDays} {
		if d != nil && (*d < 0 || *d > MaxArchiveDays) {
			return Product{}, &ValidationError{Field: field, Reason: fmt.Sprintf("must be between 0 (never) and %d", MaxArchiveDays)}
		}
	}
	err := database.InTx(ctx, s.db, func(tx *sql.Tx) error {
		q := db.New(tx)
		row, err := q.GetProductForUpdate(ctx, id)
		if err != nil {
			return readErr(err, "product", id)
		}
		if err := s.canChange(ctx, authz.CatalogManage, authz.Product(row.TeamID, id)); err != nil {
			return err
		}
		cur := productRow(row).toProduct()
		switch {
		case cur.Team.Archived:
			return &ConflictError{Reason: ReasonParentArchived}
		case cur.Archived():
			return &ConflictError{Reason: ReasonArchived}
		}
		c := changes{}
		c.add("archive_branch_days", daysValue(cur.Archiving.BranchDays), daysValue(in.BranchDays))
		c.add("archive_release_days", daysValue(cur.Archiving.ReleaseDays), daysValue(in.ReleaseDays))
		if len(c) == 0 {
			return nil
		}
		if _, err := q.SetProductArchiving(ctx, db.SetProductArchivingParams{
			ArchiveBranchDays: nullInt16(in.BranchDays), ArchiveReleaseDays: nullInt16(in.ReleaseDays), ID: id,
		}); err != nil {
			return fmt.Errorf("catalog: setting the archiving of product %d: %w", id, err)
		}
		return s.recordUpdate(ctx, tx, audit.TargetTypeProduct, id, c, archiveNone, archiveImpact{}, productActions)
	})
	if err != nil {
		return Product{}, err
	}
	return s.GetProduct(ctx, id)
}

// daysValue is a threshold in the audit log: the days, or "instance" for none.
func daysValue(d *int) any {
	if d == nil {
		return "instance"
	}
	return *d
}

func nullInt16(d *int) sql.NullInt16 {
	if d == nil {
		return sql.NullInt16{}
	}
	return sql.NullInt16{Int16: int16(*d), Valid: true} //nolint:gosec // validated: 0 to MaxArchiveDays
}

// JobHandlers returns the handlers of the catalog's periodic jobs.
func (s *Service) JobHandlers(log *slog.Logger) map[string]jobs.Handler {
	return map[string]jobs.Handler{
		JobArchiveVersions: {Run: func(ctx context.Context, _ jobs.Job) error {
			_, err := s.ArchiveStaleVersions(ctx, log)
			return err
		}},
	}
}
