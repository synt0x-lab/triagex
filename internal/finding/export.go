package finding

import (
	"context"
	"database/sql"
	"fmt"
	"strconv"
	"strings"
	"time"

	"github.com/synt0x-lab/triagex/internal/audit"
	"github.com/synt0x-lab/triagex/internal/auth"
	"github.com/synt0x-lab/triagex/internal/authz"
	"github.com/synt0x-lab/triagex/internal/finding/db"
	"github.com/synt0x-lab/triagex/internal/platform/database"
)

// Bounds of exports.
const (
	// DefaultExportMaxRows is the default of export.max_rows.
	DefaultExportMaxRows = 100_000
	// MaxExportMaxRows is the highest export.max_rows the configuration accepts.
	MaxExportMaxRows = 1_000_000
	// exportBatchSize is the number of rows an export reads per query: it bounds the
	// memory of an export, and every batch runs under database.query_timeout.
	// Service.exportBatch holds it; tests make it smaller.
	exportBatchSize = 5000
	// maxExportValues bounds the tools and installed versions of one row: a finding
	// with more is rare, and a cell stays readable.
	maxExportValues = 20
)

// ExportFormat is the file format of an export.
type ExportFormat string

// Export formats.
const (
	ExportCSV  ExportFormat = "csv"
	ExportJSON ExportFormat = "json"
)

// Valid reports whether f is a known format.
func (f ExportFormat) Valid() bool { return f == ExportCSV || f == ExportJSON }

// ExportTooLargeError reports an export with more rows than export.max_rows. The
// actual number is not counted beyond the limit.
type ExportTooLargeError struct {
	MaxRows int
}

func (e *ExportTooLargeError) Error() string {
	return "finding: the export has more than " + strconv.Itoa(e.MaxRows) + " rows"
}

// ExportOptions are the filters and the sort of an export (ListOptions without
// Limit and Cursor) and its format, which is recorded in the audit event.
type ExportOptions struct {
	ListOptions
	Format ExportFormat
}

// ExportRow is a finding as an export shows it: the list's finding with the columns
// that the list leaves to the detail page.
type ExportRow struct {
	Finding
	// Version is the listed version (the version_id filter); zero otherwise.
	Version VersionRef
	// Tools are the tools that report the finding, sorted; InstalledVersions the
	// installed versions that its present sources name, in the listed version or in
	// every version. Both hold at most maxExportValues values.
	Tools             []string
	InstalledVersions []string
	// MitigatedAt is when the finding was last mitigated while open nowhere, or when
	// its occurrence in the listed version was mitigated; zero while open.
	MitigatedAt time.Time
}

// Export is a running export: the rows of the findings list in a consistent read
// view, batch by batch. Close it when done.
type Export struct {
	s       *Service
	tx      *sql.Tx
	opts    ListOptions
	lp      listPlan
	now     time.Time
	rows    int
	sent    int
	after   listKey
	started bool
	done    bool
	version VersionRef
	release []func()
}

// Export starts an export of the findings list. It lists the findings
// that match opts in the products where the caller holds finding.export, in the
// list's sort. It fails with authz.ErrForbidden if the caller holds finding.export
// nowhere, ErrExportBusy if the caller already runs an export or the instance runs
// as many as it allows, *ExportTooLargeError beyond export.max_rows, and like the
// list for invalid filters, busy searches and slow queries.
//
// All batches read one consistent snapshot, which also counted the rows; the count
// is audited (finding.export) before Export returns, so no row leaves the server
// without its audit event.
func (s *Service) Export(ctx context.Context, opts ExportOptions) (*Export, error) {
	if !opts.Format.Valid() {
		return nil, &ValidationError{Field: "output", Reason: "unknown format"}
	}
	lo := opts.ListOptions
	lo.Limit, lo.Cursor = 0, ""
	if err := lo.validate(); err != nil {
		return nil, err
	}
	if lo.Sort.Key == "" {
		lo.Sort = DefaultSort
	}
	user, err := actor(ctx)
	if err != nil {
		return nil, err
	}
	scope, err := s.authz.Scope(ctx, authz.FindingExport)
	if err != nil {
		return nil, err
	}
	if scope.Empty() {
		return nil, authz.ErrForbidden
	}

	e := &Export{s: s, opts: lo, now: s.now()}
	ok := false
	defer func() {
		if !ok {
			e.Close()
		}
	}()
	release, err := s.exports.acquire(user)
	if err != nil {
		return nil, err
	}
	e.release = append(e.release, release)
	lp, releaseSearch, err := s.prepareList(ctx, &e.opts, authz.FindingExport)
	e.release = append(e.release, releaseSearch)
	if err != nil {
		return nil, err
	}
	e.lp = lp
	if lp.none {
		e.done = true
	} else {
		// One read view for the count and every batch: rows neither repeat nor go
		// missing when findings change during the export, and the count is exact.
		e.tx, err = s.db.BeginTx(ctx, &sql.TxOptions{Isolation: sql.LevelRepeatableRead, ReadOnly: true})
		if err != nil {
			return nil, fmt.Errorf("finding: starting an export: %w", err)
		}
		if e.rows, err = e.count(ctx); err != nil {
			return nil, err
		}
		if e.rows > s.exportMaxRows {
			return nil, &ExportTooLargeError{MaxRows: s.exportMaxRows}
		}
		e.done = e.rows == 0
	}
	if err := s.auditExport(ctx, opts.Format, &e.opts, e.rows); err != nil {
		return nil, err
	}
	ok = true
	return e, nil
}

// Rows returns the number of rows of the export.
func (e *Export) Rows() int { return e.rows }

// Next returns the next batch of rows; an empty batch ends the export.
func (e *Export) Next(ctx context.Context) ([]ExportRow, error) {
	if e.done {
		return nil, nil
	}
	q := buildList(&e.opts, &e.lp, e.started, e.after, e.s.exportBatch, e.now)
	q.sql = withHint(q.sql, database.MaxExecutionTimeHint(e.s.queryTimeout))
	rows, err := e.tx.QueryContext(ctx, q.sql, q.args...)
	if err != nil {
		return nil, listErr(err)
	}
	defer rows.Close()
	var batch []listRow
	for rows.Next() {
		var r listRow
		if err := rows.Scan(r.dest()...); err != nil {
			return nil, listErr(err)
		}
		batch = append(batch, r)
	}
	if err := rows.Err(); err != nil {
		return nil, listErr(err)
	}
	if len(batch) < e.s.exportBatch {
		e.done = true
	}
	// Never more than counted and audited: the full-text index is not part of the
	// read view, so a title search could match rows committed meanwhile.
	if rest := e.rows - e.sent; len(batch) >= rest {
		batch, e.done = batch[:rest], true
	}
	if len(batch) == 0 {
		return nil, nil
	}
	e.started, e.after = true, keyOf(e.opts.Sort, &batch[len(batch)-1])
	e.sent += len(batch)
	return e.rowsOf(ctx, batch)
}

// Close ends the export and releases its slots; it may be called more than once.
func (e *Export) Close() {
	if e.tx != nil {
		_ = e.tx.Rollback() // read only: nothing to keep
		e.tx = nil
	}
	for _, r := range e.release {
		r()
	}
	e.release = nil
	e.done = true
}

// count counts the export's rows up to one beyond export.max_rows.
func (e *Export) count(ctx context.Context) (int, error) {
	lf := listFilter(&e.opts, &e.lp, e.now)
	query := "SELECT COUNT(*) FROM (SELECT 1\n" + lf.from
	if len(lf.where) > 0 {
		query += "      WHERE " + strings.Join(lf.where, "\n        AND ") + "\n"
	}
	query += "      LIMIT ?) c"
	query = withHint(query, database.MaxExecutionTimeHint(e.s.queryTimeout))
	var n int
	if err := e.tx.QueryRowContext(ctx, query, append(lf.args, e.s.exportMaxRows+1)...).Scan(&n); err != nil {
		return 0, listErr(err)
	}
	return n, nil
}

// rowsOf adds the tools, installed versions and version to a batch.
func (e *Export) rowsOf(ctx context.Context, batch []listRow) ([]ExportRow, error) {
	q := db.New(e.tx)
	ids := make([]int64, len(batch))
	for i := range batch {
		ids[i] = batch[i].ID
	}
	tools, err := q.ListToolsOfFindings(ctx, ids)
	if err != nil {
		return nil, fmt.Errorf("finding: reading tools of an export batch: %w", err)
	}
	installed, err := q.ListInstalledVersionsOfFindings(ctx, db.ListInstalledVersionsOfFindingsParams{
		FindingIds: ids, AnyVersion: flag(e.opts.VersionID == 0), VersionID: e.opts.VersionID,
	})
	if err != nil {
		return nil, fmt.Errorf("finding: reading installed versions of an export batch: %w", err)
	}
	if e.opts.VersionID != 0 && e.version.ID == 0 {
		name, err := q.GetVersionName(ctx, e.opts.VersionID)
		if err != nil {
			return nil, fmt.Errorf("finding: reading the version of an export: %w", err)
		}
		e.version = VersionRef{ID: e.opts.VersionID, Name: name}
	}
	toolsOf := make(map[int64][]string, len(batch))
	for _, t := range tools {
		if len(toolsOf[t.FindingID]) < maxExportValues {
			toolsOf[t.FindingID] = append(toolsOf[t.FindingID], t.Tool)
		}
	}
	installedOf := make(map[int64][]string, len(batch))
	for _, v := range installed {
		if len(installedOf[v.FindingID]) < maxExportValues {
			installedOf[v.FindingID] = append(installedOf[v.FindingID], v.InstalledVersion)
		}
	}
	out := make([]ExportRow, len(batch))
	for i := range batch {
		r := &batch[i]
		out[i] = ExportRow{
			Finding: r.toFinding(e.now, &e.lp.priorities), Version: e.version,
			Tools: toolsOf[r.ID], InstalledVersions: installedOf[r.ID],
		}
		if r.MitigatedAt.Valid {
			out[i].MitigatedAt = r.MitigatedAt.Time
		}
	}
	return out, nil
}

// auditExport records an export with its format, filters and number of rows.
func (s *Service) auditExport(ctx context.Context, format ExportFormat, o *ListOptions, rows int) error {
	e := audit.Event{
		Action: audit.ActionFindingExport, Outcome: audit.OutcomeSuccess, TargetType: audit.TargetTypeInstance,
		Details: map[string]any{"format": string(format), "rows": rows, "sort": o.Sort.String(), "filter": o.filterDetails()},
	}
	if p, ok := auth.PrincipalFrom(ctx); ok {
		e.ActorUserID, e.ActorName = p.UserID, p.Username
	}
	if err := s.audit.Record(ctx, s.db, e); err != nil {
		return fmt.Errorf("finding: auditing an export: %w", err)
	}
	return nil
}

// filterDetails returns the filters that are set, under the names of the list's query
// parameters, for the audit log. "Assigned to me" is recorded as the caller's ID.
func (o *ListOptions) filterDetails() map[string]any {
	d := map[string]any{}
	set := func(name string, v any, ok bool) {
		if ok {
			d[name] = v
		}
	}
	set("team_id", o.TeamIDs, len(o.TeamIDs) > 0)
	set("product_id", o.ProductIDs, len(o.ProductIDs) > 0)
	set("asset_id", o.AssetID, o.AssetID != 0)
	set("version_id", o.VersionID, o.VersionID != 0)
	set("status", o.Status, o.Status != "")
	triage := convertStrings(o.Triage)
	if o.Active {
		triage = append([]string{"active"}, triage...)
	}
	set("triage", triage, len(triage) > 0)
	set("assignee", o.AssigneeID, o.AssigneeID != 0)
	set("assignee", "none", o.Unassigned)
	set("severity", o.Severities, len(o.Severities) > 0)
	set("kind", o.Kinds, len(o.Kinds) > 0)
	set("tool", o.Tools, len(o.Tools) > 0)
	set("format", o.Formats, len(o.Formats) > 0)
	set("sla_status", o.SLA, len(o.SLA) > 0)
	set("counted", true, o.Counted)
	set("fix", o.FixStates, len(o.FixStates) > 0)
	set("package", o.Package, o.Package != "")
	set("first_seen_from", o.FirstSeenFrom, !o.FirstSeenFrom.IsZero())
	set("mitigated_from", o.MitigatedFrom, !o.MitigatedFrom.IsZero())
	set("q", o.Query, o.Query != "")
	set("rule", o.Rules, len(o.Rules) > 0)
	set("tag", o.Tags, len(o.Tags) > 0)
	set("environment", o.Environments, len(o.Environments) > 0)
	set("exposure", o.Exposures, len(o.Exposures) > 0)
	set("product_tag", o.ProductTags, len(o.ProductTags) > 0)
	set("jira", o.Tickets, len(o.Tickets) > 0)
	return d
}
