//go:build integration

package finding_test

import (
	"context"
	"database/sql"
	"errors"
	"testing"
	"time"

	"github.com/synt0x-lab/triagex/internal/auth"
	"github.com/synt0x-lab/triagex/internal/authz"
	"github.com/synt0x-lab/triagex/internal/finding"
	"github.com/synt0x-lab/triagex/internal/importer/parser"
	"github.com/synt0x-lab/triagex/internal/severity"
)

// items returns bulk items of findings at their current revision.
func (tf *triageFixture) items(t *testing.T, ids ...int64) []finding.BulkItem {
	t.Helper()
	out := make([]finding.BulkItem, len(ids))
	for i, id := range ids {
		out[i] = finding.BulkItem{ID: id}
		if id < 1_000_000 {
			out[i].Revision = tf.get(t, id).TriageRevision
		}
	}
	return out
}

// outcomes returns the outcome per finding of bulk results.
func outcomes(results []finding.BulkResult) []finding.BulkOutcome {
	out := make([]finding.BulkOutcome, len(results))
	for i, r := range results {
		out[i] = r.Outcome
	}
	return out
}

func wantOutcomes(t *testing.T, name string, results []finding.BulkResult, err error, want ...finding.BulkOutcome) {
	t.Helper()
	if err != nil {
		t.Fatalf("%s: error = %v", name, err)
	}
	got := outcomes(results)
	if len(got) != len(want) {
		t.Fatalf("%s: outcomes = %v, want %v", name, got, want)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Errorf("%s: outcomes = %v (%+v), want %v", name, got, results, want)
			return
		}
	}
}

func TestBulkDecide(t *testing.T) {
	t.Parallel()
	pf := newPolicyFixture(t)
	high := pf.finding(t, "CVE-2026-0001", severity.High)
	critical := pf.finding(t, "CVE-2026-0002", severity.Critical)
	low := pf.finding(t, "CVE-2026-0003", severity.Low)
	ctx := t.Context()
	fp := finding.BulkDecision{State: finding.TriageFalsePositive, Justification: "not reachable"}

	// A member proposes where the policy requires approval (auto), once per finding.
	fp.Mode = finding.BulkModeAuto
	res, err := pf.svc.BulkDecide(as(ctx, pf.member), pf.items(t, high, critical), fp)
	wantOutcomes(t, "member auto", res, err, finding.BulkProposed, finding.BulkProposed)
	pf.check(t)
	res, err = pf.svc.BulkDecide(as(ctx, pf.member2), pf.items(t, high), fp)
	wantOutcomes(t, "second proposal", res, err, finding.BulkConflict)
	if res[0].Reason != finding.ReasonProposalPending || res[0].Revision != pf.get(t, high).TriageRevision {
		t.Errorf("conflict = %+v", res[0])
	}
	// apply mode never proposes.
	fp.Mode = finding.BulkModeApply
	res, err = pf.svc.BulkDecide(as(ctx, pf.member), pf.items(t, low), fp)
	wantOutcomes(t, "member apply", res, err, finding.BulkForbidden)

	// The analyst applies; a stale revision, an unknown finding and one outside the
	// caller's scope get their own outcomes, the others are applied.
	stale := pf.items(t, high, critical, 9_999_999)
	stale[1].Revision--
	confirm := finding.BulkDecision{State: finding.TriageConfirmed, Mode: finding.BulkModeApply}
	res, err = pf.svc.BulkDecide(as(ctx, pf.analyst), stale, confirm)
	wantOutcomes(t, "analyst", res, err, finding.BulkApplied, finding.BulkConflict, finding.BulkNotFound)
	if res[1].Reason != finding.ReasonStaleRevision {
		t.Errorf("stale conflict = %+v", res[1])
	}
	pf.check(t)
	// Applying supersedes the member's pending proposal.
	if d := pf.get(t, high); d.TriageState != finding.TriageConfirmed || d.ProposalPending {
		t.Errorf("high after bulk confirm = %s, proposal pending %v", d.TriageState, d.ProposalPending)
	}
	if d := pf.get(t, critical); d.TriageState != finding.TriageNew || !d.ProposalPending {
		t.Errorf("critical (stale) = %s, proposal pending %v", d.TriageState, d.ProposalPending)
	}
	res, err = pf.svc.BulkDecide(as(ctx, pf.stranger), pf.items(t, low), confirm)
	wantOutcomes(t, "stranger", res, err, finding.BulkNotFound)
	res, err = pf.svc.BulkDecide(as(ctx, pf.viewer), pf.items(t, low), confirm)
	wantOutcomes(t, "viewer", res, err, finding.BulkForbidden)

	// Risk acceptance limits are per finding: 60 days are within the limit of a high
	// finding (90) and beyond that of a critical one (30). The champion applies up to
	// high and proposes above it.
	pf.mustDecide(t, pf.analyst, critical, finding.DecisionInput{State: finding.TriageConfirmed})
	accept := finding.BulkDecision{
		State: finding.TriageRiskAccepted, Justification: "compensating control", ExpiresAt: pf.now.Add(60 * 24 * time.Hour),
		Mode: finding.BulkModeAuto,
	}
	res, err = pf.svc.BulkDecide(as(ctx, pf.champion), pf.items(t, high, critical), accept)
	wantOutcomes(t, "champion risk acceptance", res, err, finding.BulkApplied, finding.BulkInvalid)
	if res[1].Field != "expires_at" || res[1].Reason == "" {
		t.Errorf("invalid = %+v", res[1])
	}
	accept.ExpiresAt = pf.now.Add(20 * 24 * time.Hour)
	res, err = pf.svc.BulkDecide(as(ctx, pf.champion), pf.items(t, critical), accept)
	wantOutcomes(t, "champion above limit", res, err, finding.BulkProposed)
	pf.check(t)
	// Bulk decisions are all-versions decisions with the usual history.
	if d := pf.get(t, high); d.TriageState != finding.TriageRiskAccepted || d.Decisions[0].Scope != finding.ScopeAll {
		t.Errorf("high = %s, decisions %+v", d.TriageState, d.Decisions)
	}
	if got := pf.eventTypes(t, high); got[0] != finding.EventDecisionApplied {
		t.Errorf("events of high = %v", got)
	}
	// propose mode proposes even where the caller could apply.
	res, err = pf.svc.BulkDecide(as(ctx, pf.analyst), pf.items(t, low), finding.BulkDecision{
		State: finding.TriageNotApplicable, Justification: "test only", Mode: finding.BulkModePropose,
	})
	wantOutcomes(t, "analyst propose", res, err, finding.BulkProposed)
	pf.check(t)
}

func (pf *policyFixture) mustDecide(t *testing.T, user, id int64, in finding.DecisionInput) {
	t.Helper()
	if err := pf.decideAs(user, id, t, in); err != nil {
		t.Fatalf("Decide(%d, %+v) = %v", id, in, err)
	}
}

func TestBulkValidation(t *testing.T) {
	t.Parallel()
	tf := newTriageFixture(t)
	ctx := as(t.Context(), tf.alice)
	tooMany := make([]finding.BulkItem, finding.MaxBulkItems+1)
	for i := range tooMany {
		tooMany[i] = finding.BulkItem{ID: int64(i + 1)}
	}
	valid := finding.BulkDecision{State: finding.TriageConfirmed, Mode: finding.BulkModeApply}
	for _, tt := range []struct {
		name  string
		items []finding.BulkItem
		d     finding.BulkDecision
		field string
	}{
		{"no items", nil, valid, "items"},
		{"too many", tooMany, valid, "items"},
		{"twice", []finding.BulkItem{{ID: 1}, {ID: 1}}, valid, "items"},
		{"zero ID", []finding.BulkItem{{ID: 0}}, valid, "items"},
		{"mode", []finding.BulkItem{{ID: 1}}, finding.BulkDecision{State: finding.TriageConfirmed}, "mode"},
		{"duplicate", []finding.BulkItem{{ID: 1}}, finding.BulkDecision{State: finding.TriageDuplicate, Mode: finding.BulkModeApply}, "state"},
		{"justification", []finding.BulkItem{{ID: 1}}, finding.BulkDecision{State: finding.TriageFalsePositive, Mode: finding.BulkModeApply}, "justification"},
	} {
		_, err := tf.tsvc.BulkDecide(ctx, tt.items, tt.d)
		var ve *finding.ValidationError
		if !errors.As(err, &ve) || ve.Field != tt.field {
			t.Errorf("%s: error = %v, want invalid %s", tt.name, err, tt.field)
		}
	}
	if _, err := tf.tsvc.BulkComment(ctx, []int64{1}, "  "); err == nil {
		t.Error("BulkComment(blank) succeeded")
	}
	if _, err := tf.tsvc.BulkAssign(ctx, []finding.BulkItem{{ID: 1}}, -1); err == nil {
		t.Error("BulkAssign(-1) succeeded")
	}
}

func TestBulkAssignAndComment(t *testing.T) {
	t.Parallel()
	tf := newTriageFixture(t)
	tf.mustApply(t, scan{findings: []*parser.Finding{
		vuln("trivy", "CVE-2026-0101", "pkg:npm/a", severity.High),
		vuln("trivy", "CVE-2026-0102", "pkg:npm/b", severity.Low),
	}})
	all := tf.list(t, finding.ListOptions{})
	a, b := all[0].ID, all[1].ID
	ctx := as(t.Context(), tf.alice)

	res, err := tf.tsvc.BulkAssign(ctx, tf.items(t, a, b), tf.bob)
	wantOutcomes(t, "assign", res, err, finding.BulkApplied, finding.BulkApplied)
	res, err = tf.tsvc.BulkAssign(ctx, tf.items(t, a, b), tf.bob)
	wantOutcomes(t, "assign again", res, err, finding.BulkUnchanged, finding.BulkUnchanged)
	// alice is not assignable (not in the user directory).
	res, err = tf.tsvc.BulkAssign(ctx, tf.items(t, a), tf.alice)
	wantOutcomes(t, "assign alice", res, err, finding.BulkInvalid)
	if res[0].Field != "user_id" {
		t.Errorf("invalid = %+v", res[0])
	}
	res, err = tf.tsvc.BulkAssign(ctx, tf.items(t, b), 0)
	wantOutcomes(t, "unassign", res, err, finding.BulkApplied)
	if d := tf.get(t, a); d.Assignee == nil || d.Assignee.ID != tf.bob {
		t.Errorf("assignee of a = %+v", d.Assignee)
	}
	if d := tf.get(t, b); d.Assignee != nil {
		t.Errorf("assignee of b = %+v", d.Assignee)
	}

	res, err = tf.tsvc.BulkComment(ctx, []int64{a, b, 9_999_999}, "Tracked in JIRA-1")
	wantOutcomes(t, "comment", res, err, finding.BulkApplied, finding.BulkApplied, finding.BulkNotFound)
	for _, id := range []int64{a, b} {
		if got := tf.eventTypes(t, id); got[0] != finding.EventCommentAdded {
			t.Errorf("events of %d = %v", id, got)
		}
	}
	tf.check(t)
}

// permsOnly allows the listed permissions everywhere.
type permsOnly map[authz.Permission]bool

func (p permsOnly) Authorize(_ context.Context, perm authz.Permission, _ authz.Resource) error {
	if p[perm] {
		return nil
	}
	return authz.ErrForbidden
}

func (p permsOnly) Scope(_ context.Context, perm authz.Permission) (authz.Filter, error) {
	if p[perm] {
		return authz.Filter{All: true}, nil
	}
	return authz.Filter{}, nil
}

// gateScan applies a scan, marks it as the importer would and returns its ID.
func (fx *fixture) gateScan(t *testing.T, s scan, status string) int64 {
	t.Helper()
	fx.mustApply(t, s)
	var id int64
	if err := fx.db.QueryRowContext(t.Context(), "SELECT MAX(id) FROM scans").Scan(&id); err != nil {
		t.Fatal(err)
	}
	if _, err := fx.db.ExecContext(t.Context(), "UPDATE scans SET status = ? WHERE id = ?", status, id); err != nil {
		t.Fatal(err)
	}
	recordTarget(t, fx.db, id)
	return id
}

// recordTarget records the single target of a processed scan as the importer does
// (scan_targets).
func recordTarget(t *testing.T, db *sql.DB, scanID int64) {
	t.Helper()
	if _, err := db.ExecContext(t.Context(),
		`INSERT INTO scan_targets (scan_id, version_id, asset_id, status, findings, close_missing)
		 SELECT id, version_id, asset_id, IF(status = 'superseded', 'superseded', 'applied'), 0, close_missing
		 FROM scans WHERE id = ? AND status IN ('succeeded', 'superseded')`, scanID); err != nil {
		t.Fatal(err)
	}
}

func gate(ctx context.Context, t *testing.T, svc *finding.Service, scanID int64, rules ...string) finding.GateResult {
	t.Helper()
	parsed := make([]finding.GateRule, len(rules))
	for i, r := range rules {
		var err error
		if parsed[i], err = finding.ParseGateRule(r); err != nil {
			t.Fatal(err)
		}
	}
	res, err := svc.Gate(ctx, scanID, parsed, finding.GateOptions{})
	if err != nil {
		t.Fatalf("Gate(%d, %v) error = %v", scanID, rules, err)
	}
	return res
}

func counted(res finding.GateResult) []int {
	out := make([]int, len(res.Rules))
	for i := range res.Rules {
		out[i] = res.Rules[i].Count
	}
	return out
}

func TestQualityGate(t *testing.T) {
	t.Parallel()
	tf := newTriageFixture(t)
	ctx := as(t.Context(), tf.alice)
	h := vuln("trivy", "CVE-2026-0201", "pkg:npm/h", severity.High)
	c := vuln("trivy", "CVE-2026-0202", "pkg:npm/c", severity.Critical)
	l := vuln("trivy", "CVE-2026-0203", "pkg:npm/l", severity.Low)
	u := vuln("trivy", "CVE-2026-0204", "pkg:npm/u", severity.Unknown)
	m := vuln("trivy", "CVE-2026-0205", "pkg:npm/m", severity.Medium)

	first := tf.gateScan(t, scan{findings: []*parser.Finding{h, c, l, u}}, "succeeded")
	res := gate(ctx, t, tf.tsvc, first, "new:high", "active:critical", "active:info")
	// Unknown severity counts as critical.
	if res.Passed || !equalInts(counted(res), []int{3, 2, 4}) || res.Version.ID != tf.main {
		t.Fatalf("first gate = %+v", res)
	}
	r0 := res.Rules[0]
	if len(r0.Findings) != 3 || r0.Findings[0].Severity != severity.Unknown || r0.Findings[1].Severity != severity.Critical ||
		r0.Findings[2].Severity != severity.High || r0.Findings[0].TriageState != finding.TriageNew {
		t.Errorf("new:high findings = %+v", r0.Findings)
	}

	// Triage changes the live result: decided findings no longer fail.
	byTitle := map[string]int64{}
	for _, f := range tf.list(t, finding.ListOptions{}) {
		byTitle[f.Title] = f.ID
	}
	tf.decide(t, byTitle["CVE-2026-0202"], finding.DecisionInput{State: finding.TriageFalsePositive, Justification: "test"})
	tf.decide(t, byTitle["CVE-2026-0204"], finding.DecisionInput{State: finding.TriageNotApplicable, Justification: "test"})
	tf.decide(t, byTitle["CVE-2026-0201"], finding.DecisionInput{State: finding.TriageConfirmed})
	res = gate(ctx, t, tf.tsvc, first, "new:high", "active:critical")
	if res.Passed || !equalInts(counted(res), []int{1, 0}) || !res.Rules[1].Passed {
		t.Errorf("gate after triage = %+v", res)
	}

	// A second scan: only the medium finding is new with it.
	second := tf.gateScan(t, scan{findings: []*parser.Finding{h, c, l, u, m}}, "succeeded")
	res = gate(ctx, t, tf.tsvc, second, "new:medium", "new:high", "active:high")
	if !equalInts(counted(res), []int{1, 0, 1}) || res.Rules[0].Findings[0].Title != "CVE-2026-0205" {
		t.Errorf("second gate = %+v", res)
	}
	// Reopened findings are new with the scan that reopens them.
	tf.gateScan(t, scan{findings: []*parser.Finding{c, l, u, m}}, "succeeded")
	reopening := tf.gateScan(t, scan{findings: []*parser.Finding{h, c, l, u, m}}, "succeeded")
	if res = gate(ctx, t, tf.tsvc, reopening, "new:high"); !equalInts(counted(res), []int{1}) {
		t.Errorf("reopening gate = %+v", res)
	}

	// A superseded scan changed nothing: nothing is new with it.
	superseded := tf.gateScan(t, scan{partial: true, findings: []*parser.Finding{l}}, "superseded")
	res = gate(ctx, t, tf.tsvc, superseded, "new:info", "active:high")
	if !res.Rules[0].Passed || res.Rules[1].Passed || res.ScanStatus != "superseded" {
		t.Errorf("superseded gate = %+v", res)
	}

	rules := []finding.GateRule{{Kind: finding.GateActive, Severity: severity.High}}
	for _, status := range []string{"queued", "processing", "failed"} {
		id := tf.gateScan(t, scan{partial: true, findings: []*parser.Finding{l}}, status)
		_, err := tf.tsvc.Gate(ctx, id, rules, finding.GateOptions{})
		var ce *finding.GateConflictError
		if !errors.As(err, &ce) || (status == "failed") != (ce.Reason == finding.ReasonScanFailed) {
			t.Errorf("Gate(%s scan) error = %v", status, err)
		}
	}
	// scan.view without finding.view is forbidden; without scan.view the scan is invisible.
	viewScans := finding.NewService(finding.Options{DB: tf.db, Authorizer: permsOnly{authz.ScanView: true}})
	if _, err := viewScans.Gate(ctx, first, rules, finding.GateOptions{}); !errors.Is(err, authz.ErrForbidden) {
		t.Errorf("Gate(scan.view only) error = %v", err)
	}
	if _, err := finding.NewService(finding.Options{DB: tf.db, Authorizer: denyAll{}}).Gate(ctx, first, rules, finding.GateOptions{}); !errors.Is(err, finding.ErrNotFound) {
		t.Errorf("Gate(no access) error = %v", err)
	}
	if _, err := tf.tsvc.Gate(ctx, 9_999_999, rules, finding.GateOptions{}); !errors.Is(err, finding.ErrNotFound) {
		t.Errorf("Gate(unknown scan) error = %v", err)
	}
	if _, err := tf.tsvc.Gate(ctx, first, nil, finding.GateOptions{}); err == nil {
		t.Error("Gate(no rules) succeeded")
	}
}

func equalInts(a, b []int) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

func TestSavedFilters(t *testing.T) {
	t.Parallel()
	tf := newTriageFixture(t)
	alice, bob := as(t.Context(), tf.alice), as(t.Context(), tf.bob)
	svc := tf.tsvc

	f, err := svc.CreateSavedFilter(alice, finding.SavedFilterInput{
		Name: "  Critical, mine ", Query: "?triage=active&severity=critical&severity=high&assignee=me",
	})
	if err != nil {
		t.Fatal(err)
	}
	if f.Name != "Critical, mine" || f.Query != "assignee=me&severity=critical&severity=high&triage=active" {
		t.Errorf("saved filter = %+v", f)
	}
	var ce *finding.SavedFilterConflictError
	if _, err := svc.CreateSavedFilter(alice, finding.SavedFilterInput{Name: "Critical, mine"}); !errors.As(err, &ce) || ce.Reason != finding.ReasonNameTaken {
		t.Errorf("duplicate name: error = %v", err)
	}
	// Names are per person.
	if _, err := svc.CreateSavedFilter(bob, finding.SavedFilterInput{Name: "Critical, mine", Query: "status=open"}); err != nil {
		t.Errorf("bob's filter: %v", err)
	}
	for _, q := range []string{
		"limit=10", "cursor=x", "severity=urgent", "severity=", "q=ab", "sort=title", "triage=fixed", "assignee=x",
		"product_id=0", "asset_id=1&asset_id=2", "nope=1", "%zz",
	} {
		var ve *finding.ValidationError
		if _, err := svc.CreateSavedFilter(alice, finding.SavedFilterInput{Name: "x", Query: q}); !errors.As(err, &ve) || ve.Field != "query" {
			t.Errorf("query %q: error = %v", q, err)
		}
	}

	updated, err := svc.UpdateSavedFilter(alice, f.ID, finding.SavedFilterInput{Name: "Open", Query: "status=open&sort=-last_seen"})
	if err != nil || updated.Name != "Open" || updated.Query != "sort=-last_seen&status=open" {
		t.Errorf("UpdateSavedFilter() = %+v, %v", updated, err)
	}
	if _, err := svc.UpdateSavedFilter(bob, f.ID, finding.SavedFilterInput{Name: "x"}); !errors.Is(err, finding.ErrNotFound) {
		t.Errorf("update of another person's filter: %v", err)
	}
	if err := svc.DeleteSavedFilter(bob, f.ID); !errors.Is(err, finding.ErrNotFound) {
		t.Errorf("delete of another person's filter: %v", err)
	}
	list, err := svc.SavedFilters(alice, finding.SavedFiltersOptions{})
	if err != nil || len(list) != 1 || list[0].ID != f.ID {
		t.Errorf("SavedFilters() = %+v, %v", list, err)
	}
	if err := svc.DeleteSavedFilter(alice, f.ID); err != nil {
		t.Error(err)
	}

	// The per-person limit.
	for i := range finding.MaxSavedFilters {
		if _, err := svc.CreateSavedFilter(alice, finding.SavedFilterInput{Name: "f" + string(rune('A'+i/26)) + string(rune('a'+i%26))}); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := svc.CreateSavedFilter(alice, finding.SavedFilterInput{Name: "one more"}); !errors.As(err, &ce) || ce.Reason != finding.ReasonTooManyFilters {
		t.Errorf("over the limit: error = %v", err)
	}

	// Service accounts have no saved filters.
	sa := auth.WithPrincipal(t.Context(), auth.Principal{UserID: tf.bob, ServiceAccount: true})
	if _, err := svc.SavedFilters(sa, finding.SavedFiltersOptions{}); !errors.Is(err, authz.ErrForbidden) {
		t.Errorf("service account: error = %v", err)
	}
}
