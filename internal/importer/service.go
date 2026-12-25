package importer

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"slices"
	"strconv"
	"time"

	"github.com/synt0x-lab/triagex/internal/assign"

	"github.com/synt0x-lab/triagex/internal/audit"
	"github.com/synt0x-lab/triagex/internal/auth"
	"github.com/synt0x-lab/triagex/internal/authz"
	"github.com/synt0x-lab/triagex/internal/catalog"
	"github.com/synt0x-lab/triagex/internal/finding"
	"github.com/synt0x-lab/triagex/internal/importer/db"
	"github.com/synt0x-lab/triagex/internal/importer/parser"
	"github.com/synt0x-lab/triagex/internal/platform/jobs"
	"github.com/synt0x-lab/triagex/internal/platform/pagination"
	"github.com/synt0x-lab/triagex/internal/platform/storage"
)

// JobProcessScan is the job kind that processes an uploaded report.
const JobProcessScan = "scan.process"

// processAttempts bounds retries of a scan job. Report errors fail at once; retries
// are for transient failures (database, storage).
const processAttempts = 5

// Service implements uploads, scan queries and scan processing. Every request method
// authorizes the caller identified by ctx; processing runs as a background job.
type Service struct {
	db       *sql.DB
	authz    authz.Authorizer
	catalog  *catalog.Service
	findings *finding.Service
	store    storage.Store
	queue    *jobs.Queue
	parsers  *parser.Registry
	audit    *audit.Recorder
	limits   Limits
	now      func() time.Time
	log      *slog.Logger
	// assigner assigns new findings by rules; nil assigns none.
	assigner *assign.Service
}

// DefaultMaxTargetsPerScan is the default of import.max_targets_per_scan.
const DefaultMaxTargetsPerScan = 1000

// Limits bound uploads and processing (import.* configuration).
type Limits struct {
	// MaxUploadSize is the largest accepted file, as uploaded.
	MaxUploadSize int64
	// MaxReportSize is the largest report after decompression.
	MaxReportSize int64
	// MaxFindingsPerScan is the largest number of findings in one report.
	MaxFindingsPerScan int
	// MaxTargetsPerScan is the largest number of scan targets (asset and version)
	// one report is applied to; 0 means DefaultMaxTargetsPerScan.
	MaxTargetsPerScan int
	// ReportRetention is how long reports are kept (the last applied report of each
	// scan scope is kept regardless); 0 keeps them forever.
	ReportRetention time.Duration
	// SecretReportRetention is how long reports with secrets are kept, the last
	// applied report of a scope included; 0 keeps them as long as other reports.
	SecretReportRetention time.Duration
	// Quotas; zero does not limit.
	//
	// ProductQuota is the default quota of a product's stored reports in bytes;
	// products may override it.
	ProductQuota int64
	// MaxQueuedScans bounds the queued and processing scans of a product.
	MaxQueuedScans int
	// MaxConcurrentUploads bounds the uploads of one account at the same time.
	MaxConcurrentUploads int
	// UploadTimeout is how long an upload may take; an upload slot that was not
	// released expires a minute after it. Zero means 15 minutes.
	UploadTimeout time.Duration
}

// Options configure a Service.
type Options struct {
	DB         *sql.DB
	Authorizer authz.Authorizer
	// Catalog resolves (and creates) the asset and version of a scan; it defaults to
	// a catalog service on DB.
	Catalog *catalog.Service
	// Findings applies processed scans; it defaults to a finding service on DB.
	Findings *finding.Service
	Store    storage.Store
	Queue    *jobs.Queue
	Limits   Limits
	// Parsers defaults to Parsers().
	Parsers *parser.Registry
	// Now is the clock; nil means time.Now.
	Now    func() time.Time
	Logger *slog.Logger
	// Assigner assigns the new findings of imports by the products' rules and the
	// uploaded CODEOWNERS files; nil assigns none.
	Assigner *assign.Service
}

// NewService returns a scan service.
func NewService(opts Options) *Service {
	now := opts.Now
	if now == nil {
		now = time.Now
	}
	if opts.Parsers == nil {
		opts.Parsers = Parsers()
	}
	if opts.Logger == nil {
		opts.Logger = slog.Default()
	}
	if opts.Catalog == nil {
		opts.Catalog = catalog.NewService(catalog.Options{DB: opts.DB, Authorizer: opts.Authorizer, Now: now})
	}
	if opts.Findings == nil {
		opts.Findings = finding.NewService(finding.Options{DB: opts.DB, Authorizer: opts.Authorizer, Now: now})
	}
	if opts.Limits.MaxTargetsPerScan <= 0 {
		opts.Limits.MaxTargetsPerScan = DefaultMaxTargetsPerScan
	}
	return &Service{
		db:       opts.DB,
		authz:    opts.Authorizer,
		catalog:  opts.Catalog,
		findings: opts.Findings,
		assigner: opts.Assigner,
		store:    opts.Store,
		queue:    opts.Queue,
		parsers:  opts.Parsers,
		audit:    audit.NewRecorder(now),
		limits:   opts.Limits,
		now:      func() time.Time { return now().UTC() },
		log:      opts.Logger.With("component", "importer"),
	}
}

// JobHandlers returns the background job handlers of the service.
func (s *Service) JobHandlers() map[string]jobs.Handler {
	return map[string]jobs.Handler{
		JobProcessScan:     {Run: s.processJob, Failed: s.failJob},
		JobReportRetention: {Run: s.retentionJob},
		JobLicenseReevaluate: {Run: func(ctx context.Context, _ jobs.Job) error {
			return s.runLicenseReevaluation(ctx)
		}},
	}
}

// Formats returns the supported report formats.
func (s *Service) Formats() []parser.Format {
	return s.parsers.Formats()
}

// visibleWith is the permission that makes the object of an action visible: callers
// without it get ErrNotFound instead of authz.ErrForbidden, so that the existence of
// products and scans is not revealed.
var visibleWith = map[authz.Permission]authz.Permission{
	authz.ScanImport:     authz.CatalogView, // uploads target a product
	authz.ScanReportRead: authz.ScanView,
}

// authorize checks perm on a product.
func (s *Service) authorize(ctx context.Context, perm authz.Permission, res authz.Resource) error {
	err := s.authz.Authorize(ctx, perm, res)
	if !errors.Is(err, authz.ErrForbidden) {
		return err
	}
	if visible, ok := visibleWith[perm]; ok && s.authz.Authorize(ctx, visible, res) == nil {
		return authz.ErrForbidden
	}
	return ErrNotFound
}

// record writes an audit event on behalf of the caller.
func (s *Service) record(ctx context.Context, conn db.DBTX, action string, scanID int64, details map[string]any) error {
	actorID, actorName := int64(0), "system"
	if p, ok := auth.PrincipalFrom(ctx); ok {
		actorID, actorName = p.UserID, p.Username
	}
	return s.audit.Record(ctx, conn, audit.Event{
		Action:      action,
		Outcome:     audit.OutcomeSuccess,
		ActorUserID: actorID,
		ActorName:   actorName,
		TargetType:  audit.TargetTypeScan,
		TargetID:    strconv.FormatInt(scanID, 10),
		Details:     details,
	})
}

// ListOptions filter and page the scan list.
type ListOptions struct {
	ProductID  int64
	AssetID    int64
	VersionID  int64
	Status     Status
	UploadedBy int64
	// Held filters by the state of held mitigations; "held" lists the
	// scans waiting for confirmation.
	Held   finding.HeldStatus
	Limit  int
	Cursor string
}

// scanKey is the keyset pagination key of the scan list.
type scanKey struct {
	At time.Time `json:"t"`
	ID int64     `json:"i"`
}

// List returns the scans visible to the caller, newest first.
func (s *Service) List(ctx context.Context, opts ListOptions) (pagination.Page[Scan], error) {
	empty := pagination.Page[Scan]{Items: []Scan{}}
	if opts.Status != "" && !validStatus(opts.Status) {
		return empty, &ValidationError{Field: "status", Reason: "unknown status"}
	}
	if opts.Held != "" && !slices.Contains(finding.HeldStatuses, opts.Held) {
		return empty, &ValidationError{Field: "held", Reason: "unknown held status"}
	}
	var after scanKey
	ok, err := pagination.Decode(opts.Cursor, &after)
	if err != nil {
		return empty, &ValidationError{Field: "cursor", Reason: "is not a cursor returned by this list"}
	}
	scope, err := s.authz.Scope(ctx, authz.ScanView)
	if err != nil || scope.Empty() {
		return empty, err
	}
	limit := pagination.Limit(opts.Limit)
	rows, err := db.New(s.db).ListScans(ctx, db.ListScansParams{
		AllVisible: flag(scope.All),
		TeamIds:    scope.TeamIDs,
		ProductIds: scope.ProductIDs,
		ProductID:  sql.NullInt64{Int64: opts.ProductID, Valid: opts.ProductID != 0},
		AssetID:    sql.NullInt64{Int64: opts.AssetID, Valid: opts.AssetID != 0},
		VersionID:  sql.NullInt64{Int64: opts.VersionID, Valid: opts.VersionID != 0},
		Status:     sql.NullString{String: string(opts.Status), Valid: opts.Status != ""},
		UploadedBy: sql.NullInt64{Int64: opts.UploadedBy, Valid: opts.UploadedBy != 0},
		HeldStatus: sql.NullString{String: string(opts.Held), Valid: opts.Held != ""},
		BeforeAt:   sql.NullTime{Time: after.At, Valid: ok},
		BeforeID:   after.ID,
		Limit:      int32(limit + 1), //nolint:gosec // G115: limit is at most pagination.MaxLimit.
	})
	if err != nil {
		return empty, fmt.Errorf("importer: listing scans: %w", err)
	}
	return pagination.Build(rows, limit,
		func(r db.ListScansRow) Scan { return scanRow(r).toScan() },
		func(r db.ListScansRow) any { return scanKey{r.UploadedAt, r.ID} },
	), nil
}

// Get returns a scan.
func (s *Service) Get(ctx context.Context, id int64) (Scan, error) {
	scan, err := s.read(ctx, s.db, id)
	if err != nil {
		return Scan{}, err
	}
	if err := s.authorize(ctx, authz.ScanView, authz.Product(scan.Product.TeamID, scan.Product.ID)); err != nil {
		return Scan{}, err
	}
	return scan, nil
}

// OpenReport returns the scan and its original report as uploaded (possibly
// gzip-compressed, see Scan.Report.Compressed). Reports with secrets, and reports
// whose content is not known yet, need scan.report.read_sensitive
// (ErrReportSensitive). The download is audited. The caller must close the reader.
func (s *Service) OpenReport(ctx context.Context, id int64) (Scan, io.ReadCloser, error) {
	scan, err := s.Get(ctx, id)
	if err != nil {
		return Scan{}, nil, err
	}
	product := authz.Product(scan.Product.TeamID, scan.Product.ID)
	if err := s.authorize(ctx, authz.ScanReportRead, product); err != nil {
		return Scan{}, nil, err
	}
	if scan.Format == parser.FormatManual {
		return Scan{}, nil, ErrNoReport
	}
	if !scan.Report.DeletedAt.IsZero() {
		return Scan{}, nil, ErrReportDeleted
	}
	if scan.Report.Sensitive() {
		switch err := s.authz.Authorize(ctx, authz.ScanReportReadSensitive, product); {
		case errors.Is(err, authz.ErrForbidden):
			return Scan{}, nil, ErrReportSensitive
		case err != nil:
			return Scan{}, nil, err
		}
	}
	key, err := s.reportKey(ctx, id)
	if err != nil {
		return Scan{}, nil, err
	}
	r, err := s.store.Open(ctx, key)
	if errors.Is(err, storage.ErrNotFound) {
		s.log.ErrorContext(ctx, "report file missing", "scan_id", id)
		return Scan{}, nil, ErrReportDeleted
	}
	if err != nil {
		return Scan{}, nil, fmt.Errorf("importer: opening report of scan %d: %w", id, err)
	}
	if err := s.record(ctx, s.db, audit.ActionScanReportDownload, id, map[string]any{
		"product_id": scan.Product.ID, "size": scan.Report.Size, "sensitive": scan.Report.Sensitive(),
	}); err != nil {
		_ = r.Close()
		return Scan{}, nil, err
	}
	return scan, r, nil
}

func (s *Service) reportKey(ctx context.Context, id int64) (string, error) {
	row, err := db.New(s.db).GetScanForProcessing(ctx, id)
	if err != nil {
		return "", readErr(err, id)
	}
	return row.ReportKey, nil
}

func (s *Service) read(ctx context.Context, conn db.DBTX, id int64) (Scan, error) {
	row, err := db.New(conn).GetScan(ctx, id)
	if err != nil {
		return Scan{}, readErr(err, id)
	}
	scan := scanRow(row).toScan()
	targets, err := db.New(conn).ListScanTargets(ctx, id)
	if err != nil {
		return Scan{}, fmt.Errorf("importer: reading targets of scan %d: %w", id, err)
	}
	scan.Targets = make([]ScanTarget, 0, len(targets))
	for _, t := range targets {
		target := ScanTarget{
			Asset:    AssetRef{ID: t.AssetID, Type: catalog.AssetType(t.AssetType), Name: t.AssetName},
			Version:  VersionRef{ID: t.VersionID, Name: t.VersionName},
			Status:   TargetStatus(t.Status),
			Findings: int(t.Findings),
			Partial:  !t.CloseMissing,
		}
		if len(t.Changes) > 0 && string(t.Changes) != "null" {
			var c finding.Counts
			// Written by this package; unreadable changes are left out.
			if json.Unmarshal(t.Changes, &c) == nil {
				target.Changes = &c
			}
		}
		scan.Targets = append(scan.Targets, target)
	}
	return scan, nil
}

// scanRow is the common shape of the scan queries.
type scanRow db.GetScanRow

func (r scanRow) toScan() Scan {
	stats := newStats()
	if len(r.Stats) > 0 {
		// Stored by this package; a decoding error leaves the empty stats.
		_ = json.Unmarshal(r.Stats, &stats)
	}
	return Scan{
		ID:          r.ID,
		Product:     ProductRef{ID: r.ProductID, TeamID: r.TeamID, Slug: r.ProductSlug, Name: r.ProductName},
		Asset:       AssetRef{ID: r.AssetID.Int64, Type: catalog.AssetType(r.AssetType.String), Name: r.AssetName.String},
		Version:     VersionRef{ID: r.VersionID.Int64, Name: r.VersionName.String},
		Format:      parser.Format(r.Format),
		TargetCount: int(r.TargetCount),
		Requested: Target{
			AssetType:   catalog.AssetType(r.RequestedAssetType),
			Asset:       r.RequestedAsset,
			Version:     r.RequestedVersion,
			VersionKind: catalog.VersionKind(r.RequestedVersionKind),
		},
		CloseMissing: r.CloseMissing,
		Status:       Status(r.Status),
		Tool:         parser.Tool{Name: r.ToolName, Version: r.ToolVersion},
		Report: ReportFile{
			Size: r.ReportSize, SHA256: r.ReportSha256, Compressed: r.ReportCompressed,
			ContainsSecrets: optionalBool(r.ContainsSecrets),
			DeletedAt:       r.ReportDeletedAt.Time, DeletedReason: DeletionReason(r.ReportDeletedReason.String),
		},
		UploadedBy:   r.UploadedBy.Int64,
		UploaderName: r.UploaderName,
		TokenID:      r.TokenID.Int64,
		TokenName:    r.TokenName,
		UploadedAt:   r.UploadedAt,
		StartedAt:    r.StartedAt.Time,
		FinishedAt:   r.FinishedAt.Time,
		ErrorCode:    r.ErrorCode,
		ErrorMessage: r.ErrorMessage,
		Stats:        stats,
		Held:         r.held(),
	}
}

func (r scanRow) held() *Held {
	if !r.HeldStatus.Valid {
		return nil
	}
	h := &Held{Status: finding.HeldStatus(r.HeldStatus.String), Count: int(r.MitigationsHeld), ResolvedAt: r.HeldResolvedAt.Time}
	if r.HeldResolvedBy.Valid {
		h.ResolvedBy = &finding.UserRef{
			ID: r.HeldResolvedBy.Int64, Username: r.HeldResolverUsername, DisplayName: r.HeldResolverDisplayName,
		}
	}
	return h
}

func validStatus(s Status) bool {
	return slices.Contains(Statuses, s)
}

func optionalBool(b sql.NullBool) *bool {
	if !b.Valid {
		return nil
	}
	return &b.Bool
}

func flag(b bool) int64 {
	if b {
		return 1
	}
	return 0
}

// readErr maps "no rows" to ErrNotFound and wraps other errors.
func readErr(err error, id int64) error {
	if errors.Is(err, sql.ErrNoRows) {
		return ErrNotFound
	}
	return fmt.Errorf("importer: reading scan %d: %w", id, err)
}
