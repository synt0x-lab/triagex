// Package manual writes manual findings: findings that people enter
// instead of a scanner, directly or by publishing the drafts of an assessment, and
// their retests.
//
// A manual finding is a finding like any other. It is written by a manual scan: a
// scans row of format manual without a report, applied through the finding package's
// import engine in the transaction that creates it, so that findings, sources,
// occurrences, history, dashboards, SLA and risk treat it like a scanner's. Every
// manual finding has its own source (tool "manual", a random identity), so it never
// merges with another finding, and a manual scan is partial: it mitigates nothing it
// does not name. A retest is a manual scan of one finding in one version: "present"
// reports it again (reopening it if it was mitigated), "fixed" marks it absent and
// mitigates it.
//
// What only manual findings have (the assessment, when the tester found it, who wrote
// it, the retests) lives in manual_findings and finding_retests.
package manual

import (
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/synt0x-lab/triagex/internal/attachment"
	"github.com/synt0x-lab/triagex/internal/audit"
	"github.com/synt0x-lab/triagex/internal/auth"
	"github.com/synt0x-lab/triagex/internal/authz"
	"github.com/synt0x-lab/triagex/internal/finding"
	"github.com/synt0x-lab/triagex/internal/importer"
	"github.com/synt0x-lab/triagex/internal/importer/parser"
	"github.com/synt0x-lab/triagex/internal/manual/db"
	"github.com/synt0x-lab/triagex/internal/platform/database"
	"github.com/synt0x-lab/triagex/internal/severity"
)

// Limits.
const (
	// MaxVersions bounds the versions one finding is reported in at once.
	MaxVersions = 20
	// MaxNote bounds the note of a retest (characters).
	MaxNote = 4000
	// lockWait bounds how long a change waits for the import lock of an asset
	// (imports of large reports hold it for minutes).
	lockWait = 30 * time.Second
)

// Results of a retest.
const (
	ResultFixed   = "fixed"
	ResultPresent = "present"
)

// Errors.
var (
	// ErrNotFound: no such finding or asset, or one the caller may not see; also a
	// finding that is not a manual finding where one is needed.
	ErrNotFound = errors.New("manual: not found")
	// ErrBusy: an import of the asset held its lock for too long; retry.
	ErrBusy = errors.New("manual: the asset is being imported")
)

// ValidationError is invalid input; finding.ValidationError is passed through for
// the content.
type ValidationError = finding.ValidationError

// ConflictError is a change that the current state does not allow.
type ConflictError struct {
	Reason string
	// Revision is the current revision of the manual finding, for stale edits.
	Revision int
}

func (e *ConflictError) Error() string { return "manual: conflict: " + e.Reason }

// Conflict reasons.
const (
	// ReasonStale: the manual finding was changed since the caller read it.
	ReasonStale = "stale_revision"
)

// Options configure a Service.
type Options struct {
	DB         *sql.DB
	Authorizer authz.Authorizer
	Findings   *finding.Service
	Logger     *slog.Logger
	Now        func() time.Time
}

// Service enters, changes and retests manual findings for the caller identified by
// ctx, and publishes the drafts of assessments for the assessment package (Publish).
type Service struct {
	db       *sql.DB
	authz    authz.Authorizer
	findings *finding.Service
	audit    *audit.Recorder
	log      *slog.Logger
	now      func() time.Time
}

// NewService returns a Service.
func NewService(o Options) *Service {
	now := o.Now
	if now == nil {
		now = time.Now
	}
	if o.Logger == nil {
		o.Logger = slog.Default()
	}
	return &Service{
		db: o.DB, authz: o.Authorizer, findings: o.Findings, audit: audit.NewRecorder(now), log: o.Logger,
		now: func() time.Time { return now().UTC().Truncate(time.Microsecond) },
	}
}

// Asset is an asset that manual findings are entered for.
type Asset struct {
	ID, ProductID, TeamID int64
	// DefaultVersionID is 0 when the asset has none.
	DefaultVersionID int64
}

// Resource is the asset's product as an authorization resource.
func (a *Asset) Resource() authz.Resource { return authz.Product(a.TeamID, a.ProductID) }

// GetAsset reads an asset that is not archived, without authorization: the caller
// authorizes on its product (ErrNotFound for unknown and archived assets).
func GetAsset(ctx context.Context, q db.DBTX, assetID int64) (Asset, error) {
	row, err := db.New(q).GetAssetTarget(ctx, assetID)
	if errors.Is(err, sql.ErrNoRows) || (err == nil && row.ArchivedAt.Valid) {
		return Asset{}, ErrNotFound
	}
	if err != nil {
		return Asset{}, fmt.Errorf("manual: reading asset %d: %w", assetID, err)
	}
	return Asset{ID: row.ID, ProductID: row.ProductID, TeamID: row.TeamID, DefaultVersionID: row.DefaultVersionID.Int64}, nil
}

// ResolveVersions checks the versions a finding is reported in: versions of the
// asset that are not archived, at most MaxVersions; none means the asset's default
// version. The result is sorted.
func ResolveVersions(ctx context.Context, q db.DBTX, a *Asset, ids []int64) ([]int64, error) {
	out := slices.Clone(ids)
	slices.Sort(out)
	out = slices.Compact(out)
	switch {
	case len(out) == 0 && a.DefaultVersionID == 0:
		return nil, &ValidationError{Field: "version_ids", Reason: "are required: the asset has no default version"}
	case len(out) == 0:
		return []int64{a.DefaultVersionID}, nil
	case len(out) > MaxVersions:
		return nil, &ValidationError{Field: "version_ids", Reason: fmt.Sprintf("must have at most %d versions", MaxVersions)}
	}
	rows, err := db.New(q).ListVersionsOfAsset(ctx, db.ListVersionsOfAssetParams{AssetID: a.ID, Ids: out})
	if err != nil {
		return nil, fmt.Errorf("manual: reading the versions of asset %d: %w", a.ID, err)
	}
	if len(rows) != len(out) {
		return nil, &ValidationError{Field: "version_ids", Reason: "must be versions of the asset"}
	}
	for _, r := range rows {
		if r.State == "archived" {
			return nil, &ValidationError{Field: "version_ids", Reason: "must not be archived versions"}
		}
	}
	return out, nil
}

// ValidateDiscoveredOn checks the day a finding was discovered: not in the future
// (a day of tolerance for time zones) and not before 2000.
func ValidateDiscoveredOn(day, now time.Time) error {
	if day.IsZero() {
		return nil
	}
	if day.Before(time.Date(2000, 1, 1, 0, 0, 0, 0, time.UTC)) || day.After(now.AddDate(0, 0, 1)) {
		return &ValidationError{Field: "discovered_on", Reason: "must be a past day"}
	}
	return nil
}

// LockAssets takes the import locks of assets in ID order (the order of imports) on
// locker, which the caller closes after its transaction (ErrBusy on timeout).
func LockAssets(ctx context.Context, locker *database.Locker, assetIDs []int64) error {
	ids := slices.Clone(assetIDs)
	slices.Sort(ids)
	for _, id := range slices.Compact(ids) {
		if err := locker.Lock(ctx, finding.AssetLock(id), lockWait); err != nil {
			if errors.Is(err, database.ErrLockTimeout) {
				return ErrBusy
			}
			return err
		}
	}
	return nil
}

// Entry is one finding to publish.
type Entry struct {
	Content *finding.Rated
	AssetID int64
	// VersionIDs come from ResolveVersions.
	VersionIDs   []int64
	DiscoveredOn time.Time
	// AssessmentID is the assessment it is published from; 0 for direct entries.
	AssessmentID int64
}

// Published is the result of Publish.
type Published struct {
	ScanID int64
	// FindingIDs are the created findings, in the order of the entries.
	FindingIDs []int64
	Counts     finding.Counts
}

// Publish writes entries of one product as findings through one manual scan in tx
// (READ COMMITTED). The caller has authorized the publication, validated the
// entries, and holds the import locks of their assets (LockAssets).
func (s *Service) Publish(ctx context.Context, tx *sql.Tx, productID int64, by auth.Principal, entries []Entry) (Published, error) {
	if len(entries) == 0 {
		return Published{}, errors.New("manual: nothing to publish")
	}
	at := s.now()
	q := db.New(tx)
	scanID, err := insertScan(ctx, q, productID, by, at)
	if err != nil {
		return Published{}, err
	}

	// One import per (version, asset), in version order: the lock order of imports.
	type target struct{ versionID, assetID int64 }
	byTarget := map[target][]int{}
	for i := range entries {
		e := &entries[i]
		for _, v := range e.VersionIDs {
			t := target{v, e.AssetID}
			byTarget[t] = append(byTarget[t], i)
		}
	}
	targets := make([]target, 0, len(byTarget))
	for t := range byTarget {
		targets = append(targets, t)
	}
	slices.SortFunc(targets, func(a, b target) int { return int(a.versionID - b.versionID) })

	identities := make([]string, len(entries))
	sources := make([]parser.Finding, len(entries))
	for i := range entries {
		if identities[i], err = newIdentity(); err != nil {
			return Published{}, err
		}
		sources[i] = finding.ManualFinding(entries[i].Content, identities[i])
	}
	var total finding.Counts
	stats := importer.NewStats()
	for _, t := range targets {
		counts, err := s.apply(ctx, tx, scanID, productID, t.assetID, t.versionID, by.UserID, at, func(imp *finding.Import) error {
			for _, i := range byTarget[t] {
				if err := imp.Add(ctx, &sources[i]); err != nil {
					return err
				}
			}
			return nil
		})
		if err != nil {
			return Published{}, err
		}
		add(&total, &counts)
		if err := insertTarget(ctx, q, scanID, t.versionID, t.assetID, len(byTarget[t]), &counts); err != nil {
			return Published{}, err
		}
	}

	out := Published{ScanID: scanID, FindingIDs: make([]int64, len(entries)), Counts: total}
	for i := range entries {
		e := &entries[i]
		id, err := q.GetFindingIDBySource(ctx, db.GetFindingIDBySourceParams{
			AssetID: e.AssetID, Fingerprint: finding.Fingerprint(parser.FormatManual, &sources[i]),
		})
		if err != nil {
			return Published{}, fmt.Errorf("manual: reading a published finding: %w", err)
		}
		out.FindingIDs[i] = id
		if _, err := q.MarkFindingManual(ctx, id); err != nil {
			return Published{}, fmt.Errorf("manual: marking finding %d manual: %w", id, err)
		}
		if err := q.InsertManualFinding(ctx, db.InsertManualFindingParams{
			FindingID: id, ProductID: productID,
			AssessmentID: sql.NullInt64{Int64: e.AssessmentID, Valid: e.AssessmentID != 0},
			Identity:     identities[i], DiscoveredOn: day(e.DiscoveredOn),
			CreatedBy: by.UserID, CreatedAt: at, UpdatedAt: at,
		}); err != nil {
			return Published{}, fmt.Errorf("manual: recording manual finding %d: %w", id, err)
		}
		stats.Findings++
		stats.BySeverity[e.Content.Severity]++
		stats.ByKind[e.Content.Kind]++
	}
	stats.Tools = []parser.Tool{{Name: parser.ToolManual}}
	stats.Changes = &total
	var asset, version int64
	if len(targets) == 1 {
		asset, version = targets[0].assetID, targets[0].versionID
	}
	if err := finishScan(ctx, q, scanID, &stats, asset, version, s.now()); err != nil {
		return Published{}, err
	}
	return out, nil
}

// apply runs one import of a manual scan for a version of an asset.
func (s *Service) apply(ctx context.Context, tx *sql.Tx, scanID, productID, assetID, versionID, actor int64, at time.Time, fn func(*finding.Import) error) (finding.Counts, error) {
	imp, err := s.findings.BeginImport(ctx, tx, finding.ImportParams{
		ScanID: scanID, UploadedAt: at, ProductID: productID, AssetID: assetID, VersionID: versionID,
		Format: parser.FormatManual, Tools: []string{parser.ToolManual}, CloseMissing: false, Actor: actor,
	})
	if errors.Is(err, finding.ErrSuperseded) {
		// Only a clock that went back makes an earlier manual scan the later one.
		return finding.Counts{}, fmt.Errorf("manual: a later manual scan of version %d exists; check the clock: %w", versionID, err)
	}
	if err != nil {
		return finding.Counts{}, err
	}
	if err := fn(imp); err != nil {
		return finding.Counts{}, err
	}
	counts, err := imp.Finish(ctx)
	if err != nil {
		return finding.Counts{}, err
	}
	// The rest of a manual scan is a few rows, so this is close enough to the commit.
	return counts, imp.Settle(ctx)
}

func add(total, c *finding.Counts) {
	total.New += c.New
	total.Unchanged += c.Unchanged
	total.Reopened += c.Reopened
	total.Mitigated += c.Mitigated
}

// insertScan records a manual scan: no report, so its report is deleted from the
// start (reason NULL: no retention deleted it), with a unique key no file has.
func insertScan(ctx context.Context, q *db.Queries, productID int64, by auth.Principal, at time.Time) (int64, error) {
	key, err := newIdentity()
	if err != nil {
		return 0, err
	}
	id, err := q.InsertManualScan(ctx, db.InsertManualScanParams{
		ProductID: productID, ReportKey: "manual/" + key, ReportSha256: make([]byte, 32),
		ReportDeletedAt: sql.NullTime{Time: at, Valid: true},
		UploadedBy:      sql.NullInt64{Int64: by.UserID, Valid: true}, UploaderName: by.Username,
		UploadedAt: at, StartedAt: sql.NullTime{Time: at, Valid: true},
	})
	if err != nil {
		return 0, fmt.Errorf("manual: recording a manual scan: %w", err)
	}
	return id, nil
}

func insertTarget(ctx context.Context, q *db.Queries, scanID, versionID, assetID int64, findings int, counts *finding.Counts) error {
	changes, err := json.Marshal(counts)
	if err != nil {
		return fmt.Errorf("manual: encoding changes: %w", err)
	}
	if err := q.InsertManualScanTarget(ctx, db.InsertManualScanTargetParams{
		ScanID: scanID, VersionID: versionID, AssetID: assetID, Findings: int32(findings), Changes: changes, //nolint:gosec // G115: bounded by the entries of a publication
	}); err != nil {
		return fmt.Errorf("manual: recording a target of scan %d: %w", scanID, err)
	}
	return nil
}

// finishScan records the stats of a manual scan, and its asset and version when it
// has a single target (0 otherwise, as the importer does).
func finishScan(ctx context.Context, q *db.Queries, scanID int64, stats *importer.Stats, assetID, versionID int64, at time.Time) error {
	data, err := json.Marshal(stats)
	if err != nil {
		return fmt.Errorf("manual: encoding stats: %w", err)
	}
	if _, err := q.FinishManualScan(ctx, db.FinishManualScanParams{
		AssetID:   sql.NullInt64{Int64: assetID, Valid: assetID != 0},
		VersionID: sql.NullInt64{Int64: versionID, Valid: versionID != 0}, Stats: data, FinishedAt: sql.NullTime{Time: at, Valid: true}, ID: scanID,
	}); err != nil {
		return fmt.Errorf("manual: finishing scan %d: %w", scanID, err)
	}
	return nil
}

// newIdentity returns 16 random bytes in hex: the identity of a manual finding and
// the report key of a manual scan.
func newIdentity() (string, error) {
	b := make([]byte, 16)
	if _, err := rand.Read(b); err != nil {
		return "", fmt.Errorf("manual: generating an identity: %w", err)
	}
	return hex.EncodeToString(b), nil
}

func day(t time.Time) sql.NullTime {
	if t.IsZero() {
		return sql.NullTime{}
	}
	return sql.NullTime{Time: time.Date(t.Year(), t.Month(), t.Day(), 0, 0, 0, 0, time.UTC), Valid: true}
}

// caller returns the authenticated person; service accounts do not write findings.
func caller(ctx context.Context) (auth.Principal, error) {
	p, ok := auth.PrincipalFrom(ctx)
	if !ok || p.UserID == 0 {
		return auth.Principal{}, authz.ErrForbidden
	}
	return p, nil
}

// authorize checks that the caller sees findings of res (else ErrNotFound) and holds
// perm on it (else authz.ErrForbidden).
func (s *Service) authorize(ctx context.Context, perm authz.Permission, res authz.Resource) error {
	err := s.authz.Authorize(ctx, authz.FindingView, res)
	if errors.Is(err, authz.ErrForbidden) {
		return ErrNotFound
	}
	if err != nil || perm == authz.FindingView {
		return err
	}
	return s.authz.Authorize(ctx, perm, res)
}

// withAssetLock runs fn in a READ COMMITTED transaction while holding the import
// lock of an asset.
func (s *Service) withAssetLock(ctx context.Context, assetID int64, fn func(tx *sql.Tx) error) error {
	locker, err := database.NewLocker(ctx, s.db)
	if err != nil {
		return err
	}
	defer func() { _ = locker.Close() }()
	if err := LockAssets(ctx, locker, []int64{assetID}); err != nil {
		return err
	}
	return database.InTxWith(ctx, s.db, database.ReadCommitted, fn)
}

// CreateInput is a manual finding entered directly in a product.
type CreateInput struct {
	AssetID      int64
	VersionIDs   []int64
	Content      finding.ManualContent
	DiscoveredOn time.Time
}

// Create enters a manual finding in the asset's versions (finding.create on its
// product) and returns its ID. Audited. A new finding has no files; evidence is
// uploaded to it and bound with Edit.
func (s *Service) Create(ctx context.Context, in CreateInput) (int64, error) {
	p, err := caller(ctx)
	if err != nil {
		return 0, err
	}
	a, err := GetAsset(ctx, s.db, in.AssetID)
	if err != nil {
		return 0, err
	}
	if err := s.authorize(ctx, authz.FindingCreate, a.Resource()); err != nil {
		return 0, err
	}
	rated, err := in.Content.Validate()
	if err != nil {
		return 0, err
	}
	if err := ValidateDiscoveredOn(in.DiscoveredOn, s.now()); err != nil {
		return 0, err
	}
	versions, err := ResolveVersions(ctx, s.db, &a, in.VersionIDs)
	if err != nil {
		return 0, err
	}
	var id int64
	err = s.withAssetLock(ctx, a.ID, func(tx *sql.Tx) error {
		// The asset may have moved or been archived while waiting for the lock.
		cur, err := GetAsset(ctx, tx, a.ID)
		if err != nil {
			return err
		}
		if cur.ProductID != a.ProductID {
			return ErrNotFound
		}
		if _, err := ResolveVersions(ctx, tx, &cur, versions); err != nil {
			return err
		}
		pub, err := s.Publish(ctx, tx, a.ProductID, p, []Entry{{
			Content: &rated, AssetID: a.ID, VersionIDs: versions, DiscoveredOn: in.DiscoveredOn,
		}})
		if err != nil {
			return err
		}
		id = pub.FindingIDs[0]
		return s.audit.Record(ctx, tx, audit.Event{
			Action: audit.ActionFindingManualCreate, Outcome: audit.OutcomeSuccess,
			ActorUserID: p.UserID, ActorName: p.Username,
			TargetType: audit.TargetTypeFinding, TargetID: strconv.FormatInt(id, 10),
			Details: map[string]any{
				"product_id": a.ProductID, "asset_id": a.ID, "version_ids": versions, "scan_id": pub.ScanID,
				"title": rated.Title, "severity": rated.Severity,
			},
		})
	})
	return id, err
}

// Manual is what only a manual finding has.
type Manual struct {
	FindingID    int64
	ProductID    int64
	AssessmentID int64
	// AssessmentName is empty without an assessment.
	AssessmentName string
	// Content is the finding's content as its writers change it.
	Content      finding.Rated
	DiscoveredOn time.Time
	CreatedBy    finding.UserRef
	Revision     int
	CreatedAt    time.Time
	UpdatedAt    time.Time
	// Retests are the latest retests first, at most 200.
	Retests []Retest
	// CanEdit: the caller may change it (finding.create on its product).
	CanEdit bool
}

// Retest is a retest of a manual finding in a version.
type Retest struct {
	ID          int64
	VersionID   int64
	VersionName string
	Result      string
	Note        string
	ScanID      int64
	By          finding.UserRef
	At          time.Time
}

// Get returns what only a manual finding has (finding.view); ErrNotFound for other
// findings.
func (s *Service) Get(ctx context.Context, findingID int64) (Manual, error) {
	q := db.New(s.db)
	row, err := s.authorizeFinding(ctx, q, findingID, authz.FindingView)
	if err != nil {
		return Manual{}, err
	}
	m := Manual{
		FindingID: row.FindingID, ProductID: row.ProductID, AssessmentID: row.AssessmentID.Int64,
		AssessmentName: row.AssessmentName, DiscoveredOn: row.DiscoveredOn.Time,
		CreatedBy: finding.UserRef{
			ID: row.CreatedBy, Username: row.CreatorUsername, DisplayName: row.CreatorDisplayName,
			Disabled: row.CreatorDisabledAt.Valid,
		},
		Revision: int(row.Revision), CreatedAt: row.CreatedAt, UpdatedAt: row.UpdatedAt,
	}
	c, err := q.GetManualContent(ctx, findingID)
	if err != nil {
		return Manual{}, fmt.Errorf("manual: reading the content of finding %d: %w", findingID, err)
	}
	var d finding.Details
	if err := json.Unmarshal(c.Details, &d); err != nil {
		return Manual{}, fmt.Errorf("manual: decoding the content of finding %d: %w", findingID, err)
	}
	m.Content = finding.Rated{
		ManualContent: finding.ManualContent{
			Kind: parser.Kind(c.Kind), Title: c.Title, Description: d.Description, Remediation: d.Remediation,
			References: nonNil(d.References), CWEs: nonNil(d.CWEs), CVSSVector: c.CvssVector, Severity: severity.Level(c.Severity),
		},
		SeveritySource: severity.Source(c.SeveritySource),
	}
	if c.CvssVector != "" {
		score, err := strconv.ParseFloat(c.CvssScore.String, 64)
		if err != nil {
			return Manual{}, fmt.Errorf("manual: reading the CVSS score of finding %d: %w", findingID, err)
		}
		m.Content.CVSS = &severity.CVSS{Version: c.CvssVersion, Vector: c.CvssVector, Score: score}
	}
	rows, err := q.ListRetests(ctx, findingID)
	if err != nil {
		return Manual{}, fmt.Errorf("manual: listing the retests of finding %d: %w", findingID, err)
	}
	switch err := s.authorize(ctx, authz.FindingCreate, authz.Product(row.TeamID, row.ProductID)); {
	case err == nil:
		m.CanEdit = true
	case !errors.Is(err, authz.ErrForbidden):
		return Manual{}, err
	}
	m.Retests = make([]Retest, 0, len(rows))
	for i := range rows {
		r := &rows[i]
		m.Retests = append(m.Retests, Retest{
			ID: r.ID, VersionID: r.VersionID, VersionName: r.VersionName, Result: r.Result, Note: r.Note, ScanID: r.ScanID,
			By: finding.UserRef{ID: r.CreatedBy, Username: r.CreatorUsername, DisplayName: r.CreatorDisplayName, Disabled: r.CreatorDisabledAt.Valid},
			At: r.CreatedAt,
		})
	}
	return m, nil
}

// authorizeFinding reads a manual finding and checks that the caller sees it (else
// ErrNotFound, also for findings that are not manual) and holds perm on it (else
// authz.ErrForbidden).
func (s *Service) authorizeFinding(ctx context.Context, q *db.Queries, findingID int64, perm authz.Permission) (db.GetManualFindingRow, error) {
	row, err := q.GetManualFinding(ctx, findingID)
	if errors.Is(err, sql.ErrNoRows) {
		return db.GetManualFindingRow{}, ErrNotFound
	}
	if err != nil {
		return db.GetManualFindingRow{}, fmt.Errorf("manual: reading finding %d: %w", findingID, err)
	}
	if err := s.authorize(ctx, perm, authz.Product(row.TeamID, row.ProductID)); err != nil {
		return db.GetManualFindingRow{}, err
	}
	return row, nil
}

// EditInput is a change of a manual finding's content.
type EditInput struct {
	Content      finding.ManualContent
	DiscoveredOn time.Time
	// Revision is the revision the change is based on (Manual.Revision).
	Revision int
	// AttachmentIDs are pending files of the caller on the finding to bind as
	// evidence (attachment.NormalizeIDs).
	AttachmentIDs []int64
}

// Edit changes the content of a manual finding (finding.create on its product): its
// title, description, remediation, references, CWEs, rating and discovery day, and
// binds pending files of the caller as evidence. It is ConflictError stale_revision
// when the finding changed since Revision. Recorded in the history (manual_edited)
// and audited; a change that changes nothing records nothing.
func (s *Service) Edit(ctx context.Context, findingID int64, in EditInput) error {
	p, err := caller(ctx)
	if err != nil {
		return err
	}
	if _, err := s.authorizeFinding(ctx, db.New(s.db), findingID, authz.FindingCreate); err != nil {
		return err
	}
	rated, err := in.Content.Validate()
	if err != nil {
		return err
	}
	if err := ValidateDiscoveredOn(in.DiscoveredOn, s.now()); err != nil {
		return err
	}
	files, err := attachment.NormalizeIDs(in.AttachmentIDs)
	if err != nil {
		return err
	}
	return database.InTxWith(ctx, s.db, database.ReadCommitted, func(tx *sql.Tx) error {
		q := db.New(tx)
		// The finding may have moved to another product meanwhile.
		row, err := s.authorizeFinding(ctx, q, findingID, authz.FindingCreate)
		if err != nil {
			return err
		}
		src, err := finding.LockManual(ctx, tx, findingID)
		if errors.Is(err, finding.ErrNotFound) {
			return ErrNotFound
		}
		if err != nil {
			return err
		}
		locked, err := q.LockManualFinding(ctx, findingID)
		if err != nil {
			return fmt.Errorf("manual: locking finding %d: %w", findingID, err)
		}
		if int(locked.Revision) != in.Revision {
			return &ConflictError{Reason: ReasonStale, Revision: int(locked.Revision)}
		}
		changed, err := s.findings.EditManual(ctx, tx, findingID, &src, &rated, p.UserID)
		if err != nil {
			return err
		}
		discovered := day(in.DiscoveredOn)
		if discovered != row.DiscoveredOn {
			changed = append(changed, "discovered_on")
		}
		now := s.now()
		if len(files) > 0 {
			if err := attachment.Bind(ctx, tx, findingID, p.UserID, attachment.Parent{Type: attachment.ParentEvidence, ID: findingID}, files, now); err != nil {
				return err
			}
		}
		if len(changed) == 0 && len(files) == 0 {
			return nil
		}
		if _, err := q.UpdateManualFinding(ctx, db.UpdateManualFindingParams{
			DiscoveredOn: discovered, UpdatedAt: now, FindingID: findingID,
		}); err != nil {
			return fmt.Errorf("manual: changing finding %d: %w", findingID, err)
		}
		details := map[string]any{"product_id": row.ProductID, "fields": changed}
		if len(files) > 0 {
			details["attachment_ids"] = files
		}
		return s.audit.Record(ctx, tx, audit.Event{
			Action: audit.ActionFindingManualEdit, Outcome: audit.OutcomeSuccess,
			ActorUserID: p.UserID, ActorName: p.Username,
			TargetType: audit.TargetTypeFinding, TargetID: strconv.FormatInt(findingID, 10), Details: details,
		})
	})
}

// RetestInput is the result of a retest in a version.
type RetestInput struct {
	VersionID int64
	Result    string
	Note      string
}

// RetestResult is what a retest changed.
type RetestResult struct {
	ID     int64
	ScanID int64
	// Changed: the occurrence was mitigated (fixed), or reopened or created
	// (present).
	Changed bool
}

// Retest records a retest of a manual finding (finding.triage on its product)
// through a manual scan: "fixed" mitigates its occurrence in the version, "present"
// keeps it open or reopens it (and reports it in a version it was not known in).
// Recorded in the history (retested, and the occurrence's change) and audited.
func (s *Service) Retest(ctx context.Context, findingID int64, in RetestInput) (RetestResult, error) {
	p, err := caller(ctx)
	if err != nil {
		return RetestResult{}, err
	}
	row, err := s.authorizeFinding(ctx, db.New(s.db), findingID, authz.FindingTriage)
	if err != nil {
		return RetestResult{}, err
	}
	in.Note = strings.TrimSpace(in.Note)
	switch {
	case in.Result != ResultFixed && in.Result != ResultPresent:
		return RetestResult{}, &ValidationError{Field: "result", Reason: "must be fixed or present"}
	case !utf8.ValidString(in.Note) || strings.ContainsRune(in.Note, 0):
		return RetestResult{}, &ValidationError{Field: "note", Reason: "must be text"}
	case utf8.RuneCountInString(in.Note) > MaxNote:
		return RetestResult{}, &ValidationError{Field: "note", Reason: fmt.Sprintf("must have at most %d characters", MaxNote)}
	}
	var res RetestResult
	err = s.withAssetLock(ctx, row.AssetID, func(tx *sql.Tx) error {
		q := db.New(tx)
		row, err := s.authorizeFinding(ctx, q, findingID, authz.FindingTriage)
		if err != nil {
			return err
		}
		a := Asset{ID: row.AssetID}
		if _, err := ResolveVersions(ctx, tx, &a, []int64{in.VersionID}); err != nil {
			return err
		}
		if in.Result == ResultFixed {
			versions, err := q.ListOccurrenceVersions(ctx, findingID)
			if err != nil {
				return fmt.Errorf("manual: reading the versions of finding %d: %w", findingID, err)
			}
			if !slices.Contains(versions, in.VersionID) {
				return &ValidationError{Field: "version_id", Reason: "must be a version the finding occurs in"}
			}
		}
		at := s.now()
		scanID, err := insertScan(ctx, q, row.ProductID, p, at)
		if err != nil {
			return err
		}
		counts, err := s.apply(ctx, tx, scanID, row.ProductID, row.AssetID, in.VersionID, p.UserID, at, func(imp *finding.Import) error {
			src, err := finding.LockManual(ctx, tx, findingID)
			if err != nil {
				return err
			}
			if in.Result == ResultPresent {
				f := src.Finding(row.Identity)
				return imp.Add(ctx, &f)
			}
			_, err = imp.MarkAbsent(ctx, findingID, src.ID)
			return err
		})
		if err != nil {
			return err
		}
		res.ScanID = scanID
		res.Changed = counts.Mitigated+counts.Reopened+counts.New > 0
		if err := insertTarget(ctx, q, scanID, in.VersionID, row.AssetID, 1, &counts); err != nil {
			return err
		}
		stats := importer.NewStats()
		stats.Tools = []parser.Tool{{Name: parser.ToolManual}}
		stats.Changes = &counts
		if in.Result == ResultPresent {
			// The scan reports the finding; a fixed retest reports nothing.
			stats.Findings = 1
		}
		if err := finishScan(ctx, q, scanID, &stats, row.AssetID, in.VersionID, s.now()); err != nil {
			return err
		}
		if res.ID, err = q.InsertRetest(ctx, db.InsertRetestParams{
			FindingID: findingID, ProductID: row.ProductID, VersionID: in.VersionID, Result: in.Result, Note: in.Note,
			ScanID: scanID, CreatedBy: p.UserID, CreatedAt: at,
		}); err != nil {
			return fmt.Errorf("manual: recording a retest of finding %d: %w", findingID, err)
		}
		if err := s.findings.RecordRetest(ctx, tx, findingID, in.VersionID, p.UserID, in.Result, in.Note, at); err != nil {
			return err
		}
		return s.audit.Record(ctx, tx, audit.Event{
			Action: audit.ActionFindingRetest, Outcome: audit.OutcomeSuccess,
			ActorUserID: p.UserID, ActorName: p.Username,
			TargetType: audit.TargetTypeFinding, TargetID: strconv.FormatInt(findingID, 10),
			Details: map[string]any{
				"product_id": row.ProductID, "version_id": in.VersionID, "result": in.Result, "scan_id": scanID,
				"changed": res.Changed,
			},
		})
	})
	if errors.Is(err, finding.ErrNotFound) {
		return RetestResult{}, ErrNotFound
	}
	return res, err
}

func nonNil[T any](s []T) []T {
	if s == nil {
		return []T{}
	}
	return s
}
