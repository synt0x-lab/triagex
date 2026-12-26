package finding

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/synt0x-lab/triagex/internal/finding/db"
	"github.com/synt0x-lab/triagex/internal/importer/parser"
	"github.com/synt0x-lab/triagex/internal/risk"
	"github.com/synt0x-lab/triagex/internal/severity"
	"github.com/synt0x-lab/triagex/internal/sla"
)

const (
	// batchSize is the number of findings written per statement.
	batchSize = 500
	// closeBatchSize is the number of absent sources closed per round.
	closeBatchSize = 1000
)

// AssetLock is the name of the database lock that serializes the changes of the
// detection status of an asset: imports, confirmations of held mitigations,
// re-applications and manual scans take it before their transaction.
func AssetLock(assetID int64) string {
	return "import/asset/" + strconv.FormatInt(assetID, 10)
}

// ErrSuperseded means that a scan uploaded later than the one being applied was already
// applied to one of its scopes. Nothing was written: the older scan would reopen what the
// later one mitigated.
var ErrSuperseded = errors.New("finding: a later scan of the same scope was already applied")

// ErrHeldSuperseded means that held mitigations cannot be confirmed because a newer
// scan of one of their scopes was applied.
var ErrHeldSuperseded = errors.New("finding: a newer scan of a held scope was applied")

// ImportParams describe a scan to apply.
type ImportParams struct {
	ScanID int64
	// UploadedAt orders the scans of a scope and is the time at which everything the
	// scan reports, reopens or mitigates was seen.
	UploadedAt time.Time
	// ProductID is the product of the asset (denormalized on findings).
	ProductID int64
	AssetID   int64
	VersionID int64
	Format    parser.Format
	// Tools are the tools of the report, including tools without findings: each is a
	// scan scope (version, format, tool), and a scope whose tool reports nothing has
	// all its open findings mitigated. Every finding's tool must be listed.
	Tools []string
	// CloseMissing is false for partial scans, which mitigate nothing.
	CloseMissing bool
	// Assigner assigns the findings that the import creates by rules;
	// nil assigns none.
	Assigner Assigner
	// Actor is the person applying a manual scan, named as the actor of
	// its history events; 0 for imports of reports.
	Actor int64
}

// Counts are the changes a scan made, counted per occurrence (finding in the version).
type Counts struct {
	// New: occurrences created. Unchanged: open occurrences reported again.
	// Reopened: mitigated occurrences reported again. Mitigated: open occurrences
	// that no source reports any more.
	New       int `json:"new"`
	Unchanged int `json:"unchanged"`
	Reopened  int `json:"reopened"`
	Mitigated int `json:"mitigated"`
	// Held: open occurrences the scan would have mitigated, held for confirmation
	// because the mitigation was unusual. They stay open.
	Held int `json:"held,omitempty"`
	// Duplicates are results reported more than once in the same report (same
	// fingerprint); only the first one is applied.
	Duplicates int `json:"duplicates"`
	// Assigned counts the new findings that assignment rules assigned.
	Assigned int `json:"assigned,omitempty"`
}

// Import applies one scan inside the caller's transaction: Add every finding of the
// report, then Finish, and Settle right before the commit. Imports of one asset must be serialized by the caller (the
// importer holds a named lock per asset); imports of different assets may run in
// parallel. An Import is not safe for concurrent use.
type Import struct {
	tx     *sql.Tx
	q      *db.Queries
	p      ImportParams
	scopes map[string]int64 // tool → scope ID
	seen   map[[32]byte]struct{}
	// occurrences maps the findings handled by this scan to their occurrence.
	occurrences map[int64]int64
	batch       []pending
	counts      Counts
	// now is when the import is applied: the time of its history events, which are
	// listed in the order they were written.
	now time.Time
	// hold is the mitigation hold of the product's policy.
	hold MitigationHold
	// sla is the SLA policy of the product.
	sla sla.Policy
	// confirmedBy is the person confirming held mitigations (ConfirmHeld); 0 for
	// imports.
	confirmedBy int64
	// assigned are the new findings of the batch that rules assign.
	assigned []ruleAssigned
	// kind is set when re-applying the findings of one kind of a scope's last scan
	// (BeginReapply): only sources of that kind are closed, those not touched.
	kind parser.Kind
	// reason is recorded with the history events of a re-application.
	reason string
	// touched are the sources a re-application reported.
	touched map[int64]struct{}
	// seenAt is when the findings and occurrences this import creates are first seen:
	// the upload time, or the time of a re-application.
	seenAt time.Time
	// intel are the KEV and EPSS loads new findings take their values from,
	// read once FOR SHARE (intelLoads).
	intel *intelLoads
	// counting records whether the findings of the version counted for SLAs and
	// dashboards when a batch was counted (index 1) or did not (index 0), for Settle.
	counting [2]bool
}

// firstSeen is the first seen time of findings and occurrences this import creates.
func (imp *Import) firstSeen() time.Time {
	if imp.seenAt.IsZero() {
		return imp.p.UploadedAt
	}
	return imp.seenAt
}

// pending is a finding of the report waiting to be written.
type pending struct {
	f           parser.Finding
	fingerprint []byte
	dedupKey    []byte
	scopeID     int64
	// Filled while the batch is written.
	findingID int64
	sourceID  int64
}

// BeginImport starts applying a scan in tx. It records the scan as the last one of
// its scopes, or fails with ErrSuperseded (having written nothing) when a later scan
// was already applied to one of them. Held mitigations of the scans it replaces as
// the last of a scope are void: the newer scan decides. tx should use READ
// COMMITTED, which avoids gap locks between imports of different assets.
func (s *Service) BeginImport(ctx context.Context, tx *sql.Tx, p ImportParams) (*Import, error) {
	if p.ProductID == 0 || p.AssetID == 0 || p.VersionID == 0 || p.ScanID == 0 {
		return nil, errors.New("finding: import parameters are incomplete")
	}
	imp := &Import{
		tx: tx, q: db.New(tx), p: p,
		scopes:      make(map[string]int64, len(p.Tools)),
		seen:        make(map[[32]byte]struct{}),
		occurrences: make(map[int64]int64),
		batch:       make([]pending, 0, batchSize),
		now:         s.now(),
	}
	if p.CloseMissing {
		policy, err := s.policyOf(ctx, imp.q, p.ProductID)
		if err != nil {
			return nil, err
		}
		imp.hold = policy.MitigationHold
	}
	slaPolicy, err := slaPolicyOf(ctx, imp.q, p.ProductID)
	if err != nil {
		return nil, err
	}
	imp.sla = slaPolicy
	tools := slices.Clone(p.Tools)
	slices.Sort(tools) // a fixed lock order
	tools = slices.Compact(tools)

	// Check every scope before writing any, so that a superseded scan changes nothing.
	existing := make(map[string]db.GetScopeForUpdateRow, len(tools))
	for _, tool := range tools {
		row, err := imp.q.GetScopeForUpdate(ctx, db.GetScopeForUpdateParams{
			VersionID: p.VersionID, Format: string(p.Format), Tool: tool,
		})
		if errors.Is(err, sql.ErrNoRows) {
			continue
		}
		if err != nil {
			return nil, fmt.Errorf("finding: reading scope %q: %w", tool, err)
		}
		if row.LastUploadedAt.After(p.UploadedAt) || (row.LastUploadedAt.Equal(p.UploadedAt) && row.LastScanID > p.ScanID) {
			return nil, ErrSuperseded
		}
		existing[tool] = row
	}
	now := s.now()
	for _, tool := range tools {
		if row, ok := existing[tool]; ok {
			if _, err := imp.q.UpdateScope(ctx, db.UpdateScopeParams{
				LastScanID: p.ScanID, LastUploadedAt: p.UploadedAt, UpdatedAt: now, ID: row.ID,
			}); err != nil {
				return nil, fmt.Errorf("finding: updating scope %q: %w", tool, err)
			}
			if err := imp.voidHeld(ctx, row.ID, row.LastScanID); err != nil {
				return nil, err
			}
			imp.scopes[tool] = row.ID
			continue
		}
		id, err := imp.q.InsertScope(ctx, db.InsertScopeParams{
			VersionID: p.VersionID, Format: string(p.Format), Tool: tool,
			LastScanID: p.ScanID, LastUploadedAt: p.UploadedAt, UpdatedAt: now,
		})
		if err != nil {
			return nil, fmt.Errorf("finding: creating scope %q: %w", tool, err)
		}
		imp.scopes[tool] = id
	}
	return imp, nil
}

// Add applies a finding of the report. Findings are buffered and written in batches.
func (imp *Import) Add(ctx context.Context, f *parser.Finding) error {
	scopeID, ok := imp.scopes[f.Tool]
	if !ok {
		return fmt.Errorf("finding: tool %q is not one of the scan's tools", f.Tool)
	}
	fp := Fingerprint(imp.p.Format, f)
	key := [32]byte(fp)
	if _, dup := imp.seen[key]; dup {
		imp.counts.Duplicates++
		return nil
	}
	imp.seen[key] = struct{}{}

	pd := pending{f: *f, fingerprint: fp, dedupKey: fp, scopeID: scopeID}
	if c, ok := Correlate(f); ok {
		pd.dedupKey = c.key()
	}
	imp.batch = append(imp.batch, pd)
	if len(imp.batch) == batchSize {
		return imp.flush(ctx)
	}
	return nil
}

// Finish writes the remaining findings, mitigates what the scan's scopes no longer
// report (unless the scan is partial) and returns the counts.
func (imp *Import) Finish(ctx context.Context) (Counts, error) {
	if err := imp.flush(ctx); err != nil {
		return Counts{}, err
	}
	if imp.p.CloseMissing {
		scopeIDs := make([]int64, 0, len(imp.scopes))
		for _, id := range imp.scopes {
			scopeIDs = append(scopeIDs, id)
		}
		slices.Sort(scopeIDs)
		for _, id := range scopeIDs {
			closeScope := imp.closeMissing
			if imp.kind != "" {
				closeScope = imp.closeUntouched
			}
			if err := closeScope(ctx, id); err != nil {
				return Counts{}, err
			}
		}
	}
	if err := recordChange(ctx, imp.q, imp.p.ProductID); err != nil {
		return Counts{}, err
	}
	return imp.counts, nil
}

// Settle is the last step of an import, right before its transaction commits: it makes
// sure that the import's counts agree with the state of the version, its asset, product
// and team. A change of that state recounts the findings through the sla.recompute job,
// which cannot see the findings of an import that is still running. So if the state is
// not the one the findings were counted under, Settle asks the job to run again after
// the commit. The state cannot change between Settle and the commit.
//
// The foreign keys of new findings hold off a change of the version, asset and product
// already, but not of the team, and only from the first new finding on.
func (imp *Import) Settle(ctx context.Context) error {
	if imp.counting == [2]bool{} {
		return nil // nothing was counted
	}
	counts, err := imp.q.VersionCountsForShare(ctx, imp.p.VersionID)
	if err != nil {
		return fmt.Errorf("finding: reading the state of version %d: %w", imp.p.VersionID, err)
	}
	if !imp.counting[1-counts] {
		return nil
	}
	return requestSLARecompute(ctx, imp.q, imp.p.ProductID, imp.now)
}

// flush writes the buffered batch: findings, sources, occurrences and the link
// between occurrences and sources, then updates the touched findings (latest title
// and rule, resolved severity, occurrence counts).
func (imp *Import) flush(ctx context.Context) error {
	if len(imp.batch) == 0 {
		return nil
	}
	b := imp.batch
	defer func() { imp.batch = imp.batch[:0] }()

	existing, err := imp.existingSources(ctx, b)
	if err != nil {
		return err
	}
	if err := imp.resolveFindings(ctx, b, existing); err != nil {
		return err
	}
	if err := imp.upsertSources(ctx, b, existing); err != nil {
		return err
	}
	if imp.touched != nil {
		for i := range b {
			imp.touched[b[i].sourceID] = struct{}{}
		}
	}
	defaults, err := imp.lockFindings(ctx, b)
	if err != nil {
		return err
	}
	if err := imp.applyOccurrences(ctx, b, defaults); err != nil {
		return err
	}
	if err := imp.upsertOccurrenceSources(ctx, b); err != nil {
		return err
	}
	if err := imp.refreshFixStates(ctx, b); err != nil {
		return err
	}
	if err := imp.updateFindings(ctx, b); err != nil {
		return err
	}
	return imp.writeAssignments(ctx)
}

// refreshFixStates derives the fix state of the batch's occurrences from their
// sources; updateFindings then recounts the findings, locked by
// lockFindings.
func (imp *Import) refreshFixStates(ctx context.Context, b []pending) error {
	ids := make([]int64, 0, len(b))
	for i := range b {
		ids = append(ids, imp.occurrences[b[i].findingID])
	}
	if _, err := imp.q.RefreshOccurrenceFixStates(ctx, sortedUnique(ids)); err != nil {
		return fmt.Errorf("finding: deriving fix states: %w", err)
	}
	return nil
}

type sourceRef struct{ id, findingID int64 }

// existingSources returns the sources of the batch that already exist, by fingerprint.
func (imp *Import) existingSources(ctx context.Context, b []pending) (map[string]sourceRef, error) {
	fps := make([][]byte, len(b))
	for i := range b {
		fps[i] = b[i].fingerprint
	}
	rows, err := imp.q.ListSourcesByFingerprint(ctx, db.ListSourcesByFingerprintParams{AssetID: imp.p.AssetID, Fingerprints: fps})
	if err != nil {
		return nil, fmt.Errorf("finding: reading sources: %w", err)
	}
	out := make(map[string]sourceRef, len(rows))
	for _, r := range rows {
		out[string(r.Fingerprint)] = sourceRef{id: r.ID, findingID: r.FindingID}
	}
	return out, nil
}

// resolveFindings sets the finding of every pending entry: the finding of its
// existing source, else the finding with its deduplication key (another tool or
// location reported the same vulnerability and package), else a new finding.
func (imp *Import) resolveFindings(ctx context.Context, b []pending, existing map[string]sourceRef) error {
	var keys [][]byte
	first := map[string]int{} // dedup key → first pending entry without a source
	for i := range b {
		if src, ok := existing[string(b[i].fingerprint)]; ok {
			b[i].findingID = src.findingID
			continue
		}
		if _, ok := first[string(b[i].dedupKey)]; !ok {
			first[string(b[i].dedupKey)] = i
			keys = append(keys, b[i].dedupKey)
		}
	}
	if len(keys) == 0 {
		return nil
	}
	byKey, err := imp.findingsByKey(ctx, keys)
	if err != nil {
		return err
	}
	var missing []any
	var missingKeys [][]byte
	var vulnKeys [][]byte                  // new findings with a vulnerability ID
	decided := map[string]RuleAssignment{} // dedup key → assignment by rule
	for _, key := range keys {
		if _, ok := byKey[string(key)]; ok {
			continue
		}
		f := &b[first[string(key)]].f
		vulnID, pkg := "", ""
		switch {
		case f.Kind == parser.KindVulnerability && len(f.VulnerabilityIDs) > 0:
			vulnID, pkg = f.VulnerabilityIDs[0], PackageKey(&f.Location)
		case f.Kind == parser.KindLicense:
			// The package filter and the component view find license findings too.
			pkg = PackageKey(&f.Location)
		}
		assignee, err := imp.decideAssignee(ctx, string(key), &f.Location, decided)
		if err != nil {
			return err
		}
		missing = append(missing,
			imp.p.ProductID, imp.p.AssetID, key, string(f.Kind), f.Title, f.RuleID, vulnID, pkg,
			string(f.Severity), string(f.SeveritySource), imp.firstSeen(), imp.firstSeen(), assignee,
		)
		missingKeys = append(missingKeys, key)
		if vulnID != "" {
			vulnKeys = append(vulnKeys, key)
		}
	}
	if len(missingKeys) > 0 {
		if err := insertRows(ctx, imp.tx, "findings", []string{
			"product_id", "asset_id", "dedup_key", "kind", "title", "rule_id", "vulnerability_id", "package",
			"severity", "severity_source", "first_seen_at", "last_seen_at", "assignee_id",
		}, missing, ""); err != nil {
			return err
		}
		created, err := imp.findingsByKey(ctx, missingKeys)
		if err != nil {
			return err
		}
		withCVE := make([]int64, 0, len(vulnKeys))
		for _, k := range vulnKeys {
			withCVE = append(withCVE, created[string(k)])
		}
		if err := imp.applyIntel(ctx, withCVE); err != nil {
			return err
		}
		for k, id := range created {
			byKey[k] = id
		}
		imp.recordAssigned(created, decided)
	}
	for i := range b {
		if b[i].findingID != 0 {
			continue
		}
		id, ok := byKey[string(b[i].dedupKey)]
		if !ok {
			return errors.New("finding: a created finding was not found")
		}
		b[i].findingID = id
	}
	return nil
}

func (imp *Import) findingsByKey(ctx context.Context, keys [][]byte) (map[string]int64, error) {
	rows, err := imp.q.ListFindingsByDedupKey(ctx, db.ListFindingsByDedupKeyParams{AssetID: imp.p.AssetID, DedupKeys: keys})
	if err != nil {
		return nil, fmt.Errorf("finding: reading findings: %w", err)
	}
	out := make(map[string]int64, len(rows))
	for _, r := range rows {
		out[string(r.DedupKey)] = r.ID
	}
	return out, nil
}

// upsertSources creates the new sources and refreshes the existing ones with the
// details of this report.
func (imp *Import) upsertSources(ctx context.Context, b []pending, existing map[string]sourceRef) error {
	args := make([]any, 0, len(b)*19)
	var created [][]byte
	for i := range b {
		f := &b[i].f
		details, err := json.Marshal(Details{
			Description: f.Description, Remediation: f.Remediation, References: f.References,
			VulnerabilityIDs: f.VulnerabilityIDs, CWEs: f.CWEs, Location: f.Location,
		})
		if err != nil {
			return fmt.Errorf("finding: encoding details: %w", err)
		}
		var cvssVersion, cvssVector string
		var cvssScore sql.NullFloat64
		if f.CVSS != nil {
			cvssVersion, cvssVector = f.CVSS.Version, f.CVSS.Vector
			cvssScore = sql.NullFloat64{Float64: math.Round(f.CVSS.Score*10) / 10, Valid: true}
		}
		args = append(args,
			b[i].findingID, imp.p.AssetID, b[i].fingerprint, string(imp.p.Format), f.Tool, string(f.Kind), f.RuleID,
			f.Title, f.ToolSeverity, string(f.Severity), string(f.SeveritySource), string(f.Confidence),
			cvssVersion, cvssVector, cvssScore, string(details), imp.p.UploadedAt, imp.p.UploadedAt, imp.p.ScanID,
		)
		if src, ok := existing[string(b[i].fingerprint)]; ok {
			b[i].sourceID = src.id
		} else {
			created = append(created, b[i].fingerprint)
		}
	}
	suffix := "AS new ON DUPLICATE KEY UPDATE " + updateIfNewer("finding_sources",
		"kind", "rule_id", "title", "tool_severity", "severity", "severity_source", "confidence",
		"cvss_version", "cvss_vector", "cvss_score", "details", "last_scan_id",
	) + ", first_seen_at = LEAST(finding_sources.first_seen_at, new.first_seen_at)" +
		", last_seen_at = GREATEST(finding_sources.last_seen_at, new.last_seen_at)"
	if err := insertRows(ctx, imp.tx, "finding_sources", []string{
		"finding_id", "asset_id", "fingerprint", "format", "tool", "kind", "rule_id",
		"title", "tool_severity", "severity", "severity_source", "confidence",
		"cvss_version", "cvss_vector", "cvss_score", "details", "first_seen_at", "last_seen_at", "last_scan_id",
	}, args, suffix); err != nil {
		return err
	}
	if len(created) == 0 {
		return nil
	}
	rows, err := imp.q.ListSourcesByFingerprint(ctx, db.ListSourcesByFingerprintParams{AssetID: imp.p.AssetID, Fingerprints: created})
	if err != nil {
		return fmt.Errorf("finding: reading created sources: %w", err)
	}
	ids := make(map[string]int64, len(rows))
	for _, r := range rows {
		ids[string(r.Fingerprint)] = r.ID
	}
	for i := range b {
		if b[i].sourceID == 0 {
			if b[i].sourceID = ids[string(b[i].fingerprint)]; b[i].sourceID == 0 {
				return errors.New("finding: a created source was not found")
			}
		}
	}
	return nil
}

// triageDefault is the triage state new occurrences of a finding start with: that
// of its all-versions decision, if any.
type triageDefault struct {
	state    TriageState
	decision sql.NullInt64
}

// lockFindings locks the batch's findings in ID order before their occurrences
// are changed (the lock order shared with triage) and returns their
// triage defaults.
func (imp *Import) lockFindings(ctx context.Context, b []pending) (map[int64]triageDefault, error) {
	ids := make([]int64, 0, len(b))
	for i := range b {
		ids = append(ids, b[i].findingID)
	}
	rows, err := imp.q.LockFindings(ctx, sortedUnique(ids))
	if err != nil {
		return nil, fmt.Errorf("finding: locking findings: %w", err)
	}
	out := make(map[int64]triageDefault, len(rows))
	for _, r := range rows {
		out[r.ID] = triageDefault{state: TriageState(r.TriageState), decision: r.DecisionID}
	}
	return out, nil
}

// applyOccurrences creates, refreshes or reopens the occurrences of the batch's
// findings in the scanned version and counts them. A finding reported by several
// sources is counted once per scan. New occurrences start with the finding's
// triage default; reopened ones keep their triage state and get a history event.
func (imp *Import) applyOccurrences(ctx context.Context, b []pending, defaults map[int64]triageDefault) error {
	var ids []int64
	for i := range b {
		id := b[i].findingID
		if _, done := imp.occurrences[id]; done || slices.Contains(ids, id) {
			continue
		}
		ids = append(ids, id)
	}
	if len(ids) == 0 {
		return nil
	}
	rows, err := imp.q.ListOccurrencesOfFindings(ctx, db.ListOccurrencesOfFindingsParams{VersionID: imp.p.VersionID, FindingIds: ids})
	if err != nil {
		return fmt.Errorf("finding: reading occurrences: %w", err)
	}
	var touch, reopen, reopenedFindings []int64
	for _, r := range rows {
		imp.occurrences[r.FindingID] = r.ID
		if Status(r.Status) == StatusMitigated {
			reopen = append(reopen, r.ID)
			reopenedFindings = append(reopenedFindings, r.FindingID)
		} else {
			touch = append(touch, r.ID)
		}
	}
	var created []int64
	var args []any
	for _, id := range ids {
		if _, ok := imp.occurrences[id]; ok {
			continue
		}
		d, ok := defaults[id]
		if !ok {
			return fmt.Errorf("finding: finding %d was not locked", id)
		}
		created = append(created, id)
		args = append(args, id, imp.p.VersionID, string(StatusOpen), string(d.state), d.decision,
			imp.firstSeen(), imp.firstSeen(), imp.p.ScanID, imp.p.ScanID)
	}
	if err := insertRows(ctx, imp.tx, "occurrences", []string{
		"finding_id", "version_id", "status", "triage_state", "decision_id",
		"first_seen_at", "last_seen_at", "first_scan_id", "last_scan_id",
	}, args, ""); err != nil {
		return err
	}
	if len(created) > 0 {
		rows, err := imp.q.ListOccurrencesOfFindings(ctx, db.ListOccurrencesOfFindingsParams{VersionID: imp.p.VersionID, FindingIds: created})
		if err != nil {
			return fmt.Errorf("finding: reading created occurrences: %w", err)
		}
		for _, r := range rows {
			imp.occurrences[r.FindingID] = r.ID
		}
		if len(rows) != len(created) {
			return errors.New("finding: a created occurrence was not found")
		}
	}
	if len(touch) > 0 {
		if _, err := imp.q.TouchOccurrences(ctx, db.TouchOccurrencesParams{SeenAt: imp.p.UploadedAt, ScanID: imp.p.ScanID, Ids: touch}); err != nil {
			return fmt.Errorf("finding: refreshing occurrences: %w", err)
		}
	}
	if len(reopen) > 0 {
		if _, err := imp.q.ReopenOccurrences(ctx, db.ReopenOccurrencesParams{
			ReopenedAt: sql.NullTime{Time: imp.p.UploadedAt, Valid: true}, SeenAt: imp.p.UploadedAt,
			ScanID: imp.p.ScanID, Ids: reopen,
		}); err != nil {
			return fmt.Errorf("finding: reopening occurrences: %w", err)
		}
		if err := imp.insertEvents(ctx, reopenedFindings, nil, EventOccurrenceReopened); err != nil {
			return err
		}
	}
	imp.counts.New += len(created)
	imp.counts.Unchanged += len(touch)
	imp.counts.Reopened += len(reopen)
	return nil
}

// upsertOccurrenceSources marks every source of the batch as present in its occurrence.
func (imp *Import) upsertOccurrenceSources(ctx context.Context, b []pending) error {
	args := make([]any, 0, len(b)*10)
	for i := range b {
		l := &b[i].f.Location
		state := l.FixState
		if state == "" {
			state = parser.FixUnknown // not a vulnerability
		}
		args = append(args, imp.occurrences[b[i].findingID], b[i].sourceID, b[i].scopeID, true,
			imp.p.UploadedAt, imp.p.UploadedAt, imp.p.ScanID,
			l.InstalledVersion, canonicalVersions(l.FixedVersions), string(state))
	}
	// What the source reported for the version is the newest report's (scans of
	// different scopes may be applied out of upload order); last_seen_at is updated
	// last, since MySQL assigns left to right.
	return insertRows(ctx, imp.tx, "occurrence_sources", []string{
		"occurrence_id", "source_id", "scope_id", "present", "first_seen_at", "last_seen_at", "last_scan_id",
		"installed_version", "fixed_versions", "fix_state",
	}, args, "AS new ON DUPLICATE KEY UPDATE scope_id = new.scope_id, present = TRUE, "+
		"last_scan_id = new.last_scan_id, "+
		updateIfNewer("occurrence_sources", "installed_version", "fixed_versions", "fix_state")+
		", last_seen_at = GREATEST(occurrence_sources.last_seen_at, new.last_seen_at)")
}

// updateFindings copies title and rule of the latest source to the batch's findings
// and resolves their severity from all their sources.
func (imp *Import) updateFindings(ctx context.Context, b []pending) error {
	latest := map[int64]*parser.Finding{}
	var ids []int64
	for i := range b {
		if _, ok := latest[b[i].findingID]; !ok {
			ids = append(ids, b[i].findingID)
		}
		latest[b[i].findingID] = &b[i].f
	}
	rows, err := imp.q.ListSourceSeverities(ctx, ids)
	if err != nil {
		return fmt.Errorf("finding: reading source severities: %w", err)
	}
	ratings := make(map[int64][]rating, len(ids))
	for _, r := range rows {
		ratings[r.FindingID] = append(ratings[r.FindingID], rating{severity.Level(r.Severity), severity.Source(r.SeveritySource)})
	}

	// UPDATE ... SET col = CASE id WHEN ? THEN ? ... END WHERE id IN (...)
	var titles, rules, levels, sources []any
	for _, id := range ids {
		f := latest[id]
		level, source := resolveSeverity(ratings[id])
		titles = append(titles, id, f.Title)
		rules = append(rules, id, f.RuleID)
		levels = append(levels, id, string(level))
		sources = append(sources, id, string(source))
	}
	when := strings.Repeat(" WHEN ? THEN ?", len(ids))
	//nolint:gosec // G202: only placeholders are concatenated; values are bound.
	query := "UPDATE findings SET" +
		" title = IF(? >= last_seen_at, CASE id" + when + " END, title)," +
		" rule_id = IF(? >= last_seen_at, CASE id" + when + " END, rule_id)," +
		" severity = CASE id" + when + " END," +
		" severity_source = CASE id" + when + " END," +
		" first_seen_at = LEAST(first_seen_at, ?)," +
		" last_seen_at = GREATEST(last_seen_at, ?)" +
		" WHERE id IN (" + list(len(ids)) + ")"
	args := make([]any, 0, 9*len(ids)+4)
	args = append(args, imp.p.UploadedAt)
	args = append(args, titles...)
	args = append(args, imp.p.UploadedAt)
	args = append(args, rules...)
	args = append(args, levels...)
	args = append(args, sources...)
	args = append(args, imp.firstSeen(), imp.p.UploadedAt)
	for _, id := range ids {
		args = append(args, id)
	}
	if _, err := imp.tx.ExecContext(ctx, query, args...); err != nil {
		return fmt.Errorf("finding: updating findings: %w", err)
	}
	counts, err := imp.q.VersionCounts(ctx, imp.p.VersionID)
	if err != nil {
		return fmt.Errorf("finding: reading the state of version %d: %w", imp.p.VersionID, err)
	}
	imp.counting[counts] = true
	if _, err := imp.q.RecountFindings(ctx, ids); err != nil {
		return fmt.Errorf("finding: counting occurrences: %w", err)
	}
	// New findings get their SLA, others follow a severity the scan changed.
	if err := setSLADays(ctx, imp.q, imp.p.ProductID, &imp.sla, ids); err != nil {
		return err
	}
	// And their risk score, after their intelligence (applyIntel) and severity.
	return risk.Rescore(ctx, imp.tx, ids)
}

// HeldParams identify the held mitigations of a scan to confirm or discard.
type HeldParams struct {
	ScanID int64
	// ProductID is the scan's product, whose dashboards change.
	ProductID int64
	// UploadedAt is the scan's: the mitigation time.
	UploadedAt time.Time
	// By is the person confirming or discarding.
	By int64
}

// ConfirmHeld applies the held mitigations of a scan in tx: the held
// sources become absent and the occurrences no source reports any more are
// mitigated, recording the confirming person. It returns the number of mitigated
// occurrences. The caller authorizes, holds the asset's import lock (imports and
// confirmations change the detection status of an asset one at a time), has checked
// that the scan is still held and the last scan of the held scopes, and records the
// scan's new state.
func (s *Service) ConfirmHeld(ctx context.Context, tx *sql.Tx, p HeldParams) (int, error) {
	if p.ScanID == 0 || p.ProductID == 0 || p.By == 0 {
		return 0, errors.New("finding: held mitigation parameters are incomplete")
	}
	imp := &Import{
		tx: tx, q: db.New(tx), p: ImportParams{ScanID: p.ScanID, UploadedAt: p.UploadedAt},
		now: s.now(), confirmedBy: p.By,
	}
	// A newer scan of a scope voids what is held in it, so this holds by construction;
	// checked under the scopes' locks all the same.
	scopes, err := imp.q.LockHeldScopes(ctx, p.ScanID)
	if err != nil {
		return 0, fmt.Errorf("finding: locking the scopes of scan %d: %w", p.ScanID, err)
	}
	for _, sc := range scopes {
		if sc.LastScanID != p.ScanID {
			return 0, ErrHeldSuperseded
		}
	}
	var afterOccurrence, afterSource int64
	for {
		rows, err := imp.q.ListHeldMitigationsBatch(ctx, db.ListHeldMitigationsBatchParams{
			ScanID: p.ScanID, AfterOccurrence: afterOccurrence, AfterSource: afterSource, Limit: closeBatchSize,
		})
		if err != nil {
			return 0, fmt.Errorf("finding: reading held mitigations of scan %d: %w", p.ScanID, err)
		}
		if len(rows) == 0 {
			break
		}
		last := rows[len(rows)-1]
		afterOccurrence, afterSource = last.OccurrenceID, last.SourceID
		args := make([]any, 0, 1+2*len(rows))
		args = append(args, p.ScanID)
		var occurrences []int64
		for _, r := range rows {
			args = append(args, r.OccurrenceID, r.SourceID)
			if len(occurrences) == 0 || occurrences[len(occurrences)-1] != r.OccurrenceID {
				occurrences = append(occurrences, r.OccurrenceID) // rows are ordered by occurrence
			}
		}
		//nolint:gosec // G202: only placeholders are concatenated; values are bound.
		query := "UPDATE occurrence_sources SET present = FALSE, last_scan_id = ? WHERE present = TRUE AND (occurrence_id, source_id) IN (" +
			pairs(len(rows)) + ")"
		if _, err := tx.ExecContext(ctx, query, args...); err != nil {
			return 0, fmt.Errorf("finding: marking held sources absent: %w", err)
		}
		if err := imp.mitigate(ctx, occurrences); err != nil {
			return 0, err
		}
	}
	if _, err := imp.q.ResolveHeldMitigations(ctx, db.ResolveHeldMitigationsParams{Status: heldConfirmed, ScanID: p.ScanID}); err != nil {
		return 0, fmt.Errorf("finding: resolving held mitigations of scan %d: %w", p.ScanID, err)
	}
	if err := recordChange(ctx, imp.q, p.ProductID); err != nil {
		return 0, err
	}
	return imp.counts.Mitigated, nil
}

// DiscardHeld drops the held mitigations of a scan in tx: nothing is mitigated. The
// caller authorizes and records the scan's new state, like for ConfirmHeld.
func (s *Service) DiscardHeld(ctx context.Context, tx *sql.Tx, scanID int64) error {
	if _, err := db.New(tx).ResolveHeldMitigations(ctx, db.ResolveHeldMitigationsParams{Status: heldDiscarded, ScanID: scanID}); err != nil {
		return fmt.Errorf("finding: resolving held mitigations of scan %d: %w", scanID, err)
	}
	return nil
}

// States of held mitigations (held_mitigations.status).
const (
	heldConfirmed = "confirmed"
	heldDiscarded = "discarded"
)

// voidHeld voids the held mitigations of a scope, which belong to its previous last
// scan, and the scan's hold as a whole once nothing of it is held any more.
func (imp *Import) voidHeld(ctx context.Context, scopeID, previousScanID int64) error {
	n, err := imp.q.VoidHeldMitigations(ctx, scopeID)
	if err != nil {
		return fmt.Errorf("finding: voiding held mitigations of scope %d: %w", scopeID, err)
	}
	if n == 0 {
		return nil
	}
	if _, err := imp.q.VoidHeldScan(ctx, db.VoidHeldScanParams{
		ResolvedAt: sql.NullTime{Time: imp.now, Valid: true}, ID: previousScanID,
	}); err != nil {
		return fmt.Errorf("finding: voiding the hold of scan %d: %w", previousScanID, err)
	}
	return nil
}

// closeMissing marks the sources of a scope that the scan did not report as absent
// and mitigates the occurrences that no source reports any more, unless that is
// unusual (the policy's mitigation hold): then the changes are held instead.
func (imp *Import) closeMissing(ctx context.Context, scopeID int64) error {
	if imp.hold.Enabled {
		c, err := imp.q.CountScopeMitigations(ctx, db.CountScopeMitigationsParams{ScopeID: scopeID, ScanID: imp.p.ScanID})
		if err != nil {
			return fmt.Errorf("finding: counting the mitigations of scope %d: %w", scopeID, err)
		}
		if imp.hold.Holds(int(c.Mitigated), int(c.OpenBefore)) {
			if _, err := imp.q.HoldScopeMitigations(ctx, db.HoldScopeMitigationsParams{ScanID: imp.p.ScanID, ScopeID: scopeID}); err != nil {
				return fmt.Errorf("finding: holding the mitigations of scope %d: %w", scopeID, err)
			}
			imp.counts.Held += int(c.Mitigated)
			return nil
		}
	}
	for {
		rows, err := imp.q.ListMissingSources(ctx, db.ListMissingSourcesParams{
			ScopeID: scopeID, ScanID: imp.p.ScanID, Limit: closeBatchSize,
		})
		if err != nil {
			return fmt.Errorf("finding: reading missing sources: %w", err)
		}
		if len(rows) == 0 {
			return nil
		}
		args := make([]any, 0, 1+2*len(rows))
		args = append(args, imp.p.ScanID)
		var occurrences []int64
		for _, r := range rows {
			args = append(args, r.OccurrenceID, r.SourceID)
			if len(occurrences) == 0 || occurrences[len(occurrences)-1] != r.OccurrenceID {
				occurrences = append(occurrences, r.OccurrenceID) // rows are ordered by occurrence
			}
		}
		//nolint:gosec // G202: only placeholders are concatenated; values are bound.
		query := "UPDATE occurrence_sources SET present = FALSE, last_scan_id = ? WHERE (occurrence_id, source_id) IN (" +
			pairs(len(rows)) + ")"
		if _, err := imp.tx.ExecContext(ctx, query, args...); err != nil {
			return fmt.Errorf("finding: marking sources absent: %w", err)
		}
		if err := imp.mitigate(ctx, occurrences); err != nil {
			return err
		}
	}
}

// mitigate is called after sources of the occurrences ids were marked absent. It
// locks their findings (lock order), derives the occurrences' fix states
// from the sources still present, mitigates the occurrences that no
// source reports any more, records the history events and recounts the findings.
func (imp *Import) mitigate(ctx context.Context, ids []int64) error {
	findings, err := imp.q.ListFindingsOfOccurrences(ctx, ids)
	if err != nil {
		return fmt.Errorf("finding: reading the findings of occurrences: %w", err)
	}
	if _, err := imp.q.LockFindings(ctx, findings); err != nil {
		return fmt.Errorf("finding: locking findings: %w", err)
	}
	if _, err := imp.q.RefreshOccurrenceFixStates(ctx, ids); err != nil {
		return fmt.Errorf("finding: deriving fix states: %w", err)
	}
	if err := imp.mitigateUnreported(ctx, ids); err != nil {
		return err
	}
	if _, err := imp.q.RecountFindings(ctx, findings); err != nil {
		return fmt.Errorf("finding: counting occurrences: %w", err)
	}
	return nil
}

// mitigateUnreported mitigates the occurrences among ids that no source reports any
// more and records their history events; their findings are locked.
func (imp *Import) mitigateUnreported(ctx context.Context, ids []int64) error {
	rows, err := imp.q.ListOccurrencesToMitigate(ctx, ids)
	if err != nil {
		return fmt.Errorf("finding: reading occurrences to mitigate: %w", err)
	}
	if len(rows) == 0 {
		return nil // another source still reports each of them
	}
	occurrences := make([]int64, 0, len(rows))
	findings := make([]int64, 0, len(rows))
	versions := make([]int64, 0, len(rows))
	for _, r := range rows {
		occurrences = append(occurrences, r.ID)
		findings = append(findings, r.FindingID)
		versions = append(versions, r.VersionID)
	}
	n, err := imp.q.MitigateOccurrences(ctx, db.MitigateOccurrencesParams{
		SeenAt: sql.NullTime{Time: imp.p.UploadedAt, Valid: true}, ScanID: imp.p.ScanID,
		ConfirmedBy: sql.NullInt64{Int64: imp.confirmedBy, Valid: imp.confirmedBy != 0}, Ids: occurrences,
	})
	if err != nil {
		return fmt.Errorf("finding: mitigating occurrences: %w", err)
	}
	if int(n) != len(occurrences) {
		return fmt.Errorf("finding: mitigated %d of %d occurrences", n, len(occurrences))
	}
	imp.counts.Mitigated += len(occurrences)
	return imp.insertEvents(ctx, findings, versions, EventOccurrenceMitigated)
}

// insertEvents records an event for each finding, of the version at the same index
// of versions, or of the scanned version when versions is nil (held mitigations of
// a scan may span the versions of its targets). Events of confirmed held
// mitigations name the confirming person as their actor.
func (imp *Import) insertEvents(ctx context.Context, findings, versions []int64, typ EventType) error {
	details := fmt.Sprintf(`{"scan_id":%d}`, imp.p.ScanID)
	switch {
	case imp.confirmedBy != 0:
		details = fmt.Sprintf(`{"scan_id":%d,"held":true}`, imp.p.ScanID)
	case imp.reason != "":
		details = fmt.Sprintf(`{"scan_id":%d,"reason":%q}`, imp.p.ScanID, imp.reason)
	}
	actor := imp.confirmedBy
	if actor == 0 {
		actor = imp.p.Actor
	}
	actorID := sql.NullInt64{Int64: actor, Valid: actor != 0}
	args := make([]any, 0, 6*len(findings))
	for i, id := range findings {
		version := imp.p.VersionID
		if versions != nil {
			version = versions[i]
		}
		args = append(args, id, version, actorID, string(typ), details, imp.now)
	}
	for len(args) > 0 {
		n := min(len(args), 6*batchSize)
		if err := insertRows(ctx, imp.tx, "finding_events", []string{
			"finding_id", "version_id", "actor_id", "type", "details", "created_at",
		}, args[:n], ""); err != nil {
			return err
		}
		args = args[n:]
	}
	return nil
}

// MarkAbsent records that a partial scan found a reported source of a finding absent
// in the import's version, and mitigates the finding's occurrence there when no
// other source reports it: the retest of a manual finding that was fixed.
// It returns whether the occurrence was mitigated; false when it was not open or
// another source still reports it.
func (imp *Import) MarkAbsent(ctx context.Context, findingID, sourceID int64) (bool, error) {
	if imp.p.CloseMissing {
		return false, errors.New("finding: MarkAbsent needs a partial scan")
	}
	if err := imp.flush(ctx); err != nil {
		return false, err
	}
	occ, err := imp.q.GetOccurrenceOfFinding(ctx, db.GetOccurrenceOfFindingParams{FindingID: findingID, VersionID: imp.p.VersionID})
	if errors.Is(err, sql.ErrNoRows) {
		return false, nil
	}
	if err != nil {
		return false, fmt.Errorf("finding: reading the occurrence of finding %d: %w", findingID, err)
	}
	if _, err := imp.q.MarkManualSourceAbsent(ctx, db.MarkManualSourceAbsentParams{
		ScanID: imp.p.ScanID, FindingID: findingID, VersionID: imp.p.VersionID, SourceID: sourceID,
	}); err != nil {
		return false, fmt.Errorf("finding: marking a source absent: %w", err)
	}
	before := imp.counts.Mitigated
	if err := imp.mitigate(ctx, []int64{occ.ID}); err != nil {
		return false, err
	}
	return imp.counts.Mitigated > before, nil
}

// rating is the severity of one source.
type rating struct {
	level  severity.Level
	source severity.Source
}

// resolveSeverity resolves the severity of a finding from its sources: the one source
// whose severity came from a CVSS score wins; if none or several did, the highest
// severity, where a real rating beats unknown. The result's source is cvss if a
// CVSS-based source has that severity.
func resolveSeverity(ratings []rating) (severity.Level, severity.Source) {
	if len(ratings) == 0 {
		return severity.Unknown, severity.SourceParser
	}
	var fromCVSS []rating
	for _, r := range ratings {
		if r.source == severity.SourceCVSS {
			fromCVSS = append(fromCVSS, r)
		}
	}
	if len(fromCVSS) == 1 {
		return fromCVSS[0].level, severity.SourceCVSS
	}
	level := ratings[0].level
	for _, r := range ratings[1:] {
		level = severity.Max(level, r.level)
	}
	source := severity.SourceParser
	for _, r := range fromCVSS {
		if r.level == level {
			source = severity.SourceCVSS
		}
	}
	return level, source
}
