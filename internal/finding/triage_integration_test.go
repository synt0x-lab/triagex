//go:build integration

package finding_test

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/synt0x-lab/triagex/internal/auth"
	"github.com/synt0x-lab/triagex/internal/authz"
	"github.com/synt0x-lab/triagex/internal/catalog"
	"github.com/synt0x-lab/triagex/internal/finding"
	"github.com/synt0x-lab/triagex/internal/importer/parser"
	"github.com/synt0x-lab/triagex/internal/severity"
)

// people is a fake user directory: the listed users are assignable.
type people map[int64]finding.UserRef

func (p people) Assignable(_ context.Context, userID int64, _ authz.Resource) (bool, error) {
	_, ok := p[userID]
	return ok, nil
}

func (p people) ListAssignable(_ context.Context, _ authz.Resource, q string, limit int) ([]finding.UserRef, error) {
	out := []finding.UserRef{}
	for _, u := range p {
		if strings.Contains(u.Username, q) && len(out) < limit {
			out = append(out, u)
		}
	}
	return out, nil
}

// triageFixture is a fixture with people and a triage service with a settable clock.
type triageFixture struct {
	*fixture
	tsvc   *finding.Service
	now    time.Time
	alice  int64
	bob    int64
	people people
}

func newTriageFixture(t *testing.T) *triageFixture {
	t.Helper()
	tf := &triageFixture{fixture: newFixture(t), now: time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)}
	tf.alice = tf.user(t, "alice")
	tf.bob = tf.user(t, "bob")
	tf.people = people{tf.bob: {ID: tf.bob, Username: "bob", DisplayName: "bob"}}
	tf.tsvc = finding.NewService(finding.Options{
		DB: tf.db, Authorizer: authz.System{}, People: tf.people, Now: func() time.Time { return tf.now },
	})
	return tf
}

func (tf *triageFixture) user(t *testing.T, name string) int64 {
	t.Helper()
	res, err := tf.db.ExecContext(t.Context(), "INSERT INTO users (username, display_name) VALUES (?, ?)", name, name)
	if err != nil {
		t.Fatal(err)
	}
	id, err := res.LastInsertId()
	if err != nil {
		t.Fatal(err)
	}
	return id
}

// as is a request context of a user.
func as(ctx context.Context, userID int64) context.Context {
	return auth.WithPrincipal(ctx, auth.Principal{UserID: userID})
}

// decide applies a decision as alice based on the current revision and checks the
// invariants.
func (tf *triageFixture) decide(t *testing.T, id int64, in finding.DecisionInput) finding.Detail {
	t.Helper()
	in.Revision = tf.get(t, id).TriageRevision
	d, err := tf.tsvc.Decide(as(t.Context(), tf.alice), id, in)
	if err != nil {
		t.Fatalf("Decide(%+v) error = %v", in, err)
	}
	tf.check(t)
	return d
}

// check verifies the summary columns and the triage invariants.
func (tf *triageFixture) check(t *testing.T) {
	t.Helper()
	tf.verify(t)
	rows, err := tf.db.QueryContext(t.Context(), `
		SELECT 'occurrence with an ended or different decision', o.id
		FROM occurrences o JOIN triage_decisions d ON d.id = o.decision_id
		WHERE d.ended_at IS NOT NULL OR d.state <> o.triage_state OR d.finding_id <> o.finding_id
		UNION ALL
		SELECT 'decided occurrence without decision', o.id
		FROM occurrences o WHERE o.decision_id IS NULL AND o.triage_state NOT IN ('new', 'confirmed')
		UNION ALL
		SELECT 'finding default with an ended, different or partial decision', f.id
		FROM findings f JOIN triage_decisions d ON d.id = f.decision_id
		WHERE d.ended_at IS NOT NULL OR d.state <> f.triage_state OR d.version_scope <> 'all' OR d.finding_id <> f.id
		UNION ALL
		SELECT 'decided finding without decision', f.id
		FROM findings f WHERE f.decision_id IS NULL AND f.triage_state NOT IN ('new', 'confirmed')
		UNION ALL
		SELECT 'open decision in effect nowhere', d.id
		FROM triage_decisions d
		WHERE d.ended_at IS NULL
		  AND NOT EXISTS (SELECT 1 FROM occurrences o WHERE o.decision_id = d.id)
		  AND NOT EXISTS (SELECT 1 FROM findings f WHERE f.decision_id = d.id)`)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	for rows.Next() {
		var problem string
		var id int64
		if err := rows.Scan(&problem, &id); err != nil {
			t.Fatal(err)
		}
		t.Errorf("%s: %d", problem, id)
	}
	if err := rows.Err(); err != nil {
		t.Fatal(err)
	}
}

// states returns the triage state of the finding per version ID.
func states(d *finding.Detail) map[int64]finding.TriageState {
	out := map[int64]finding.TriageState{}
	for i := range d.Occurrences {
		out[d.Occurrences[i].Version.ID] = d.Occurrences[i].TriageState
	}
	return out
}

// eventTypes returns the types of the finding's history, newest first.
func (tf *triageFixture) eventTypes(t *testing.T, id int64) []finding.EventType {
	t.Helper()
	page, err := tf.tsvc.Events(t.Context(), id, "", 200)
	if err != nil {
		t.Fatal(err)
	}
	out := make([]finding.EventType, 0, len(page.Items))
	for i := range page.Items {
		out = append(out, page.Items[i].Type)
	}
	return out
}

func TestTriageVersionScopeAndExpiry(t *testing.T) {
	t.Parallel()
	tf := newTriageFixture(t)
	ctx := t.Context()
	gosec := weakness("gosec", "G101", "a.go")
	tf.mustApply(t, scan{findings: []*parser.Finding{gosec}})
	tf.mustApply(t, scan{version: tf.dev, findings: []*parser.Finding{gosec}})
	id := tf.list(t, finding.ListOptions{})[0].ID

	d := tf.get(t, id)
	if d.TriageState != finding.TriageNew || d.ActiveCount != 2 || d.TriageRevision != 0 || d.TriageMixed {
		t.Fatalf("new finding = %s, active %d, revision %d, mixed %v", d.TriageState, d.ActiveCount, d.TriageRevision, d.TriageMixed)
	}
	if !slices.Equal(d.AllowedActions, finding.Actions) {
		t.Errorf("AllowedActions = %v", d.AllowedActions)
	}

	// Confirmed in all versions: still active.
	d = tf.decide(t, id, finding.DecisionInput{State: finding.TriageConfirmed})
	if d.TriageState != finding.TriageConfirmed || d.ActiveCount != 2 || d.TriageRevision != 1 || len(d.Decisions) != 1 {
		t.Fatalf("confirmed = %s, active %d, revision %d, %d decisions", d.TriageState, d.ActiveCount, d.TriageRevision, len(d.Decisions))
	}
	confirmed := d.Decisions[0]
	if confirmed.Scope != finding.ScopeAll || confirmed.DecidedBy.ID != tf.alice || confirmed.DecidedBy.Username != "alice" {
		t.Errorf("decision = %+v", confirmed)
	}

	// A decision based on an old revision is rejected.
	var ce *finding.ConflictError
	_, err := tf.tsvc.Decide(as(ctx, tf.alice), id, finding.DecisionInput{State: finding.TriageConfirmed, Revision: 0})
	if !errors.As(err, &ce) || ce.Reason != finding.ReasonStaleRevision || ce.Revision != 1 {
		t.Fatalf("stale Decide() error = %v, want stale_revision at 1", err)
	}

	// A false positive in dev only: the default stays, dev is no longer active.
	d = tf.decide(t, id, finding.DecisionInput{
		State: finding.TriageFalsePositive, Justification: "test code", Scope: finding.ScopeVersions, VersionIDs: []int64{tf.dev},
	})
	if got := states(&d); got[tf.main] != finding.TriageConfirmed || got[tf.dev] != finding.TriageFalsePositive {
		t.Errorf("states = %v", got)
	}
	if d.TriageState != finding.TriageConfirmed || !d.TriageMixed || d.ActiveCount != 1 || len(d.Decisions) != 2 {
		t.Errorf("partial = %s, mixed %v, active %d, %d decisions", d.TriageState, d.TriageMixed, d.ActiveCount, len(d.Decisions))
	}
	if d.Decisions[0].Scope != finding.ScopeVersions || !slices.Equal(d.Decisions[0].VersionIDs, []int64{tf.dev}) {
		t.Errorf("newest decision = %+v", d.Decisions[0])
	}

	// The triage filters: across versions, or in one version.
	for _, tt := range []struct {
		name string
		opts finding.ListOptions
		want int
	}{
		{"active", finding.ListOptions{Active: true}, 1},
		{"false positive somewhere", finding.ListOptions{Triage: []finding.TriageState{finding.TriageFalsePositive}}, 1},
		{"risk accepted", finding.ListOptions{Triage: []finding.TriageState{finding.TriageRiskAccepted}}, 0},
		{"active in dev", finding.ListOptions{VersionID: tf.dev, Active: true}, 0},
		{"active or false positive in dev", finding.ListOptions{VersionID: tf.dev, Active: true, Triage: []finding.TriageState{finding.TriageFalsePositive}}, 1},
		{"active in main", finding.ListOptions{VersionID: tf.main, Active: true}, 1},
	} {
		items := tf.list(t, tt.opts)
		if len(items) != tt.want {
			t.Errorf("%s: %d findings, want %d", tt.name, len(items), tt.want)
		}
	}
	if items := tf.list(t, finding.ListOptions{VersionID: tf.dev}); len(items) != 1 || items[0].TriageState != finding.TriageFalsePositive || items[0].TriageMixed {
		t.Errorf("dev row = %+v", items)
	}
	if items := tf.list(t, finding.ListOptions{}); items[0].TriageState != finding.TriageConfirmed || !items[0].TriageMixed {
		t.Errorf("global row = %+v", items[0])
	}

	// A risk acceptance of all versions replaces both decisions.
	expires := tf.now.Add(time.Hour)
	d = tf.decide(t, id, finding.DecisionInput{State: finding.TriageRiskAccepted, Justification: "fix in Q3", ExpiresAt: expires})
	if got := states(&d); got[tf.main] != finding.TriageRiskAccepted || got[tf.dev] != finding.TriageRiskAccepted {
		t.Errorf("states = %v", got)
	}
	if d.ActiveCount != 0 || d.TriageMixed || len(d.Decisions) != 1 || !d.Decisions[0].ExpiresAt.Equal(expires) {
		t.Errorf("accepted = active %d, mixed %v, decisions %+v", d.ActiveCount, d.TriageMixed, d.Decisions)
	}
	var ended int
	if err := tf.db.QueryRowContext(ctx, "SELECT COUNT(*) FROM triage_decisions WHERE finding_id = ? AND end_reason = 'replaced'", id).
		Scan(&ended); err != nil || ended != 2 {
		t.Errorf("replaced decisions = %d, %v", ended, err)
	}

	// A version scanned later inherits the default.
	rel, err := tf.cat.CreateVersion(ctx, tf.asset.ID, catalog.VersionInput{Name: "rel"})
	if err != nil {
		t.Fatal(err)
	}
	tf.mustApply(t, scan{version: rel.ID, findings: []*parser.Finding{gosec}})
	tf.check(t)
	if d = tf.get(t, id); states(&d)[rel.ID] != finding.TriageRiskAccepted || d.ActiveCount != 0 {
		t.Errorf("inherited = %v, active %d", states(&d), d.ActiveCount)
	}

	// Detection changes keep the triage state and are recorded per version.
	tf.mustApply(t, scan{tools: []string{"gosec"}})
	tf.mustApply(t, scan{findings: []*parser.Finding{gosec}})
	tf.check(t)
	if d = tf.get(t, id); states(&d)[tf.main] != finding.TriageRiskAccepted {
		t.Errorf("after reopening = %v", states(&d))
	}
	page, err := tf.tsvc.Events(ctx, id, "", 2)
	if err != nil {
		t.Fatal(err)
	}
	if len(page.Items) != 2 || page.Items[0].Type != finding.EventOccurrenceReopened || page.Items[1].Type != finding.EventOccurrenceMitigated ||
		page.Items[0].Version.ID != tf.main || page.Items[0].Actor != nil || page.Items[0].Details["scan_id"] == nil || page.NextCursor == "" {
		t.Errorf("detection events = %+v", page.Items)
	}

	// Expiry: nothing before the time, then every version is confirmed again.
	if n, err := tf.tsvc.ExpireRiskAcceptances(ctx); err != nil || n != 0 {
		t.Fatalf("ExpireRiskAcceptances() early = %d, %v", n, err)
	}
	revision := tf.get(t, id).TriageRevision
	tf.now = expires
	if n, err := tf.tsvc.ExpireRiskAcceptances(ctx); err != nil || n != 1 {
		t.Fatalf("ExpireRiskAcceptances() = %d, %v", n, err)
	}
	tf.check(t)
	d = tf.get(t, id)
	for v, s := range states(&d) {
		if s != finding.TriageConfirmed {
			t.Errorf("version %d after expiry = %s", v, s)
		}
	}
	if d.TriageState != finding.TriageConfirmed || d.ActiveCount != 3 || len(d.Decisions) != 0 || d.TriageRevision != revision+1 {
		t.Errorf("expired = %s, active %d, decisions %d, revision %d", d.TriageState, d.ActiveCount, len(d.Decisions), d.TriageRevision)
	}
	if n, err := tf.tsvc.ExpireRiskAcceptances(ctx); err != nil || n != 0 {
		t.Errorf("ExpireRiskAcceptances() again = %d, %v", n, err)
	}
	want := []finding.EventType{
		finding.EventRiskAcceptanceExpired, finding.EventOccurrenceReopened, finding.EventOccurrenceMitigated,
		finding.EventDecisionApplied, finding.EventDecisionApplied, finding.EventDecisionApplied,
	}
	if got := tf.eventTypes(t, id); !slices.Equal(got, want) {
		t.Errorf("history = %v, want %v", got, want)
	}
}

func TestPartialExpiryKeepsDefault(t *testing.T) {
	t.Parallel()
	tf := newTriageFixture(t)
	gosec := weakness("gosec", "G101", "a.go")
	tf.mustApply(t, scan{findings: []*parser.Finding{gosec}})
	tf.mustApply(t, scan{version: tf.dev, findings: []*parser.Finding{gosec}})
	id := tf.list(t, finding.ListOptions{})[0].ID
	tf.decide(t, id, finding.DecisionInput{State: finding.TriageNotApplicable, Justification: "not deployed"})
	tf.decide(t, id, finding.DecisionInput{
		State: finding.TriageRiskAccepted, Justification: "hotfix branch", ExpiresAt: tf.now.Add(time.Minute),
		Scope: finding.ScopeVersions, VersionIDs: []int64{tf.dev},
	})
	tf.now = tf.now.Add(time.Hour)
	if n, err := tf.tsvc.ExpireRiskAcceptances(t.Context()); err != nil || n != 1 {
		t.Fatalf("ExpireRiskAcceptances() = %d, %v", n, err)
	}
	tf.check(t)
	d := tf.get(t, id)
	if got := states(&d); got[tf.main] != finding.TriageNotApplicable || got[tf.dev] != finding.TriageConfirmed {
		t.Errorf("states = %v", got)
	}
	if d.TriageState != finding.TriageNotApplicable || d.ActiveCount != 1 || len(d.Decisions) != 1 {
		t.Errorf("finding = %s, active %d, %d decisions", d.TriageState, d.ActiveCount, len(d.Decisions))
	}
}

func TestDecisionValidation(t *testing.T) {
	t.Parallel()
	tf := newTriageFixture(t)
	ctx := as(t.Context(), tf.alice)
	tf.mustApply(t, scan{findings: []*parser.Finding{weakness("gosec", "G101", "a.go"), weakness("gosec", "G101", "b.go")}})
	items := tf.list(t, finding.ListOptions{})
	a, b := items[0].ID, items[1].ID
	soon := tf.now.Add(time.Hour)
	for _, tt := range []struct {
		field string
		in    finding.DecisionInput
	}{
		{"state", finding.DecisionInput{State: finding.TriageNew}},
		{"state", finding.DecisionInput{State: "fixed"}},
		{"justification", finding.DecisionInput{State: finding.TriageFalsePositive, Justification: " "}},
		{"justification", finding.DecisionInput{State: finding.TriageNotApplicable, Justification: strings.Repeat("é", 4001)}},
		{"expires_at", finding.DecisionInput{State: finding.TriageRiskAccepted, Justification: "x"}},
		{"expires_at", finding.DecisionInput{State: finding.TriageRiskAccepted, Justification: "x", ExpiresAt: tf.now}},
		{"expires_at", finding.DecisionInput{State: finding.TriageRiskAccepted, Justification: "x", ExpiresAt: tf.now.AddDate(3, 1, 0)}},
		{"expires_at", finding.DecisionInput{State: finding.TriageConfirmed, ExpiresAt: soon}},
		{"duplicate_of", finding.DecisionInput{State: finding.TriageDuplicate}},
		{"duplicate_of", finding.DecisionInput{State: finding.TriageConfirmed, DuplicateOf: b}},
		{"duplicate_of", finding.DecisionInput{State: finding.TriageDuplicate, DuplicateOf: a}},
		{"duplicate_of", finding.DecisionInput{State: finding.TriageDuplicate, DuplicateOf: b + 1000}},
		{"version_scope", finding.DecisionInput{State: finding.TriageConfirmed, Scope: "some"}},
		{"version_scope", finding.DecisionInput{State: finding.TriageDuplicate, DuplicateOf: b, Scope: finding.ScopeVersions, VersionIDs: []int64{tf.main}}},
		{"version_ids", finding.DecisionInput{State: finding.TriageConfirmed, VersionIDs: []int64{tf.main}}},
		{"version_ids", finding.DecisionInput{State: finding.TriageConfirmed, Scope: finding.ScopeVersions}},
		{"version_ids", finding.DecisionInput{State: finding.TriageConfirmed, Scope: finding.ScopeVersions, VersionIDs: []int64{tf.dev}}},
	} {
		var ve *finding.ValidationError
		if _, err := tf.tsvc.Decide(ctx, a, tt.in); !errors.As(err, &ve) || ve.Field != tt.field {
			t.Errorf("Decide(%+v) error = %v, want invalid %s", tt.in, err, tt.field)
		}
	}
	if _, err := tf.tsvc.Decide(ctx, b+1000, finding.DecisionInput{State: finding.TriageConfirmed}); !errors.Is(err, finding.ErrNotFound) {
		t.Errorf("Decide() of a missing finding = %v", err)
	}
	if _, err := tf.tsvc.Decide(t.Context(), a, finding.DecisionInput{State: finding.TriageConfirmed}); !errors.Is(err, authz.ErrUnauthenticated) {
		t.Errorf("Decide() without principal = %v", err)
	}
	// Three years ahead is the absolute limit; the system authorizer may
	// exceed the approval policy's limits.
	tf.decide(t, a, finding.DecisionInput{State: finding.TriageRiskAccepted, Justification: "x", ExpiresAt: tf.now.AddDate(3, 0, -1)})
	if d := tf.get(t, a); d.TriageRevision != 1 {
		t.Errorf("revision after the only valid decision = %d", d.TriageRevision)
	}
}

func TestDuplicates(t *testing.T) {
	t.Parallel()
	tf := newTriageFixture(t)
	tf.mustApply(t, scan{findings: []*parser.Finding{
		weakness("gosec", "G101", "a.go"), weakness("gosec", "G101", "b.go"), weakness("gosec", "G101", "c.go"),
	}})
	items := tf.list(t, finding.ListOptions{Sort: finding.Sort{Key: finding.SortID}})
	a, b, c := items[0].ID, items[1].ID, items[2].ID

	d := tf.decide(t, a, finding.DecisionInput{State: finding.TriageDuplicate, DuplicateOf: b})
	if d.TriageState != finding.TriageDuplicate || d.ActiveCount != 0 || d.Decisions[0].DuplicateOf == nil ||
		d.Decisions[0].DuplicateOf.ID != b || d.Decisions[0].DuplicateOf.Title != items[1].Title {
		t.Errorf("duplicate = %s, active %d, decisions %+v", d.TriageState, d.ActiveCount, d.Decisions)
	}
	// A duplicate is no original, but its original may become a duplicate (a chain).
	var ve *finding.ValidationError
	if _, err := tf.tsvc.Decide(as(t.Context(), tf.alice), c, finding.DecisionInput{
		State: finding.TriageDuplicate, DuplicateOf: a, Revision: 0,
	}); !errors.As(err, &ve) || ve.Field != "duplicate_of" {
		t.Errorf("duplicate of a duplicate = %v", err)
	}
	tf.decide(t, b, finding.DecisionInput{State: finding.TriageDuplicate, DuplicateOf: c})
	if active := tf.list(t, finding.ListOptions{Active: true}); len(active) != 1 || active[0].ID != c {
		t.Errorf("active = %v", ids(active))
	}
}

func TestSeverityOverride(t *testing.T) {
	t.Parallel()
	tf := newTriageFixture(t)
	ctx := as(t.Context(), tf.alice)
	trivy := vuln("Trivy", "CVE-2026-1", "pkg:npm/a@1", severity.High)
	tf.mustApply(t, scan{format: parser.FormatTrivy, findings: []*parser.Finding{trivy}})
	id := tf.list(t, finding.ListOptions{})[0].ID

	var ve *finding.ValidationError
	if _, err := tf.tsvc.SetSeverityOverride(ctx, id, severity.Low, " ", 0); !errors.As(err, &ve) || ve.Field != "justification" {
		t.Errorf("override without justification = %v", err)
	}
	if _, err := tf.tsvc.SetSeverityOverride(ctx, id, "urgent", "x", 0); !errors.As(err, &ve) || ve.Field != "severity" {
		t.Errorf("unknown severity = %v", err)
	}
	d, err := tf.tsvc.SetSeverityOverride(ctx, id, severity.Low, "not reachable", 0)
	if err != nil {
		t.Fatal(err)
	}
	if d.Severity != severity.Low || d.SeveritySource != finding.SeveritySourceOverride || d.ResolvedSeverity != severity.High ||
		d.SeverityOverride == nil || d.SeverityOverride.By.ID != tf.alice || d.SeverityOverride.Justification != "not reachable" {
		t.Errorf("overridden = %s/%s, resolved %s, override %+v", d.Severity, d.SeveritySource, d.ResolvedSeverity, d.SeverityOverride)
	}
	// The list sorts and filters by the effective severity.
	if items := tf.list(t, finding.ListOptions{Severities: []severity.Level{severity.Low}}); len(items) != 1 ||
		items[0].Severity != severity.Low || items[0].SeveritySource != finding.SeveritySourceOverride {
		t.Errorf("low findings = %+v", items)
	}
	if items := tf.list(t, finding.ListOptions{Severities: []severity.Level{severity.High}}); len(items) != 0 {
		t.Errorf("high findings = %d", len(items))
	}

	// Imports update the resolved severity; the override stays.
	trivy.Severity = severity.Critical
	tf.mustApply(t, scan{format: parser.FormatTrivy, findings: []*parser.Finding{trivy}})
	if d = tf.get(t, id); d.Severity != severity.Low || d.ResolvedSeverity != severity.Critical {
		t.Errorf("after import = %s, resolved %s", d.Severity, d.ResolvedSeverity)
	}

	d, err = tf.tsvc.RemoveSeverityOverride(ctx, id, "reachable after all", d.TriageRevision)
	if err != nil {
		t.Fatal(err)
	}
	if d.Severity != severity.Critical || d.SeveritySource != severity.SourceParser || d.SeverityOverride != nil || d.TriageRevision != 2 {
		t.Errorf("removed = %s/%s, override %+v, revision %d", d.Severity, d.SeveritySource, d.SeverityOverride, d.TriageRevision)
	}
	// Removing a missing override changes nothing.
	if d, err = tf.tsvc.RemoveSeverityOverride(ctx, id, "", 2); err != nil || d.TriageRevision != 2 {
		t.Errorf("removing again = revision %d, %v", d.TriageRevision, err)
	}
	want := []finding.EventType{finding.EventSeverityOverrideRemoved, finding.EventSeverityOverrideSet}
	if got := tf.eventTypes(t, id); !slices.Equal(got, want) {
		t.Errorf("history = %v", got)
	}
}

func TestAssignment(t *testing.T) {
	t.Parallel()
	tf := newTriageFixture(t)
	ctx := as(t.Context(), tf.alice)
	tf.mustApply(t, scan{findings: []*parser.Finding{weakness("gosec", "G101", "a.go"), weakness("gosec", "G101", "b.go")}})
	items := tf.list(t, finding.ListOptions{Sort: finding.Sort{Key: finding.SortID}})
	id, other := items[0].ID, items[1].ID

	var ve *finding.ValidationError
	if _, err := tf.tsvc.SetAssignee(ctx, id, tf.alice, 0); !errors.As(err, &ve) || ve.Field != "user_id" {
		t.Errorf("assigning someone not assignable = %v", err)
	}
	d, err := tf.tsvc.SetAssignee(ctx, id, tf.bob, 0)
	if err != nil {
		t.Fatal(err)
	}
	if d.Assignee == nil || d.Assignee.ID != tf.bob || d.Assignee.Username != "bob" || d.TriageRevision != 1 {
		t.Errorf("assignee = %+v, revision %d", d.Assignee, d.TriageRevision)
	}
	if d, err = tf.tsvc.SetAssignee(ctx, id, tf.bob, 1); err != nil || d.TriageRevision != 1 {
		t.Errorf("assigning again = revision %d, %v", d.TriageRevision, err)
	}

	for _, tt := range []struct {
		name string
		ctx  context.Context
		opts finding.ListOptions
		want []int64
	}{
		{"by id", ctx, finding.ListOptions{AssigneeID: tf.bob}, []int64{id}},
		{"to me as bob", as(t.Context(), tf.bob), finding.ListOptions{AssignedToMe: true}, []int64{id}},
		{"to me as alice", ctx, finding.ListOptions{AssignedToMe: true}, nil},
		{"unassigned", ctx, finding.ListOptions{Unassigned: true}, []int64{other}},
	} {
		tt.opts.AssetID, tt.opts.Limit = tf.asset.ID, 10
		page, err := tf.tsvc.List(tt.ctx, tt.opts)
		if err != nil {
			t.Fatal(err)
		}
		if got := ids(page.Items); !slices.Equal(got, tt.want) && (len(got) != 0 || len(tt.want) != 0) {
			t.Errorf("%s: %v, want %v", tt.name, got, tt.want)
		}
		if tt.name == "by id" && (page.Items[0].Assignee == nil || page.Items[0].Assignee.ID != tf.bob) {
			t.Errorf("list assignee = %+v", page.Items[0].Assignee)
		}
	}
	if _, err := tf.tsvc.List(t.Context(), finding.ListOptions{AssignedToMe: true}); !errors.Is(err, authz.ErrUnauthenticated) {
		t.Errorf("assigned to me without principal = %v", err)
	}

	users, err := tf.tsvc.AssignableUsers(ctx, id, "bo", 0)
	if err != nil || len(users) != 1 || users[0].ID != tf.bob {
		t.Errorf("AssignableUsers() = %+v, %v", users, err)
	}

	if d, err = tf.tsvc.SetAssignee(ctx, id, 0, 1); err != nil || d.Assignee != nil || d.TriageRevision != 2 {
		t.Errorf("unassigned = %+v, revision %d, %v", d.Assignee, d.TriageRevision, err)
	}
	page, err := tf.tsvc.Events(t.Context(), id, "", 10)
	if err != nil {
		t.Fatal(err)
	}
	if len(page.Items) != 2 || page.Items[0].Details["from"] != float64(tf.bob) || page.Items[0].Details["to"] != nil ||
		page.Items[1].Details["from"] != nil || page.Items[0].Actor == nil || page.Items[0].Actor.ID != tf.alice {
		t.Errorf("assignee events = %+v", page.Items)
	}
	if e := page.Items[0]; e.From == nil || e.From.Username != "bob" || e.To != nil {
		t.Errorf("unassigned event users = %+v, %+v", e.From, e.To)
	}
	if e := page.Items[1]; e.From != nil || e.To == nil || e.To.ID != tf.bob {
		t.Errorf("assigned event users = %+v, %+v", e.From, e.To)
	}
}

// TestCommentLimit: a finding takes MaxCommentsPerFinding comments; deleted ones
// count, since they are kept.
func TestCommentLimit(t *testing.T) {
	t.Parallel()
	tf := newTriageFixture(t)
	alice := as(t.Context(), tf.alice)
	tf.mustApply(t, scan{findings: []*parser.Finding{weakness("gosec", "G101", "a.go"), weakness("gosec", "G102", "b.go")}})
	items := tf.list(t, finding.ListOptions{})
	full, other := items[0].ID, items[1].ID
	_, err := tf.db.ExecContext(t.Context(), `
		INSERT INTO finding_comments (finding_id, author_id, body, created_at, deleted_at)
		WITH RECURSIVE n (i) AS (SELECT 1 UNION ALL SELECT i + 1 FROM n WHERE i < ?)
		SELECT ?, ?, 'old', NOW(6), IF(i = 1, NOW(6), NULL) FROM n`, finding.MaxCommentsPerFinding-1, full, tf.alice)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := tf.tsvc.AddComment(alice, full, "the last one", nil); err != nil {
		t.Fatalf("comment %d = %v", finding.MaxCommentsPerFinding, err)
	}
	var ce *finding.ConflictError
	if _, err := tf.tsvc.AddComment(alice, full, "one too many", nil); !errors.As(err, &ce) || ce.Reason != finding.ReasonLimitReached {
		t.Errorf("comment beyond the limit = %v, want limit_reached", err)
	}
	// Bulk comments report the full finding and still comment the others.
	res, err := tf.tsvc.BulkComment(alice, []int64{full, other}, "bulk")
	if err != nil {
		t.Fatal(err)
	}
	if len(res) != 2 || res[0].Outcome != finding.BulkConflict || res[0].Reason != finding.ReasonLimitReached || res[1].Outcome != finding.BulkApplied {
		t.Errorf("bulk results = %+v", res)
	}
}

func TestComments(t *testing.T) {
	t.Parallel()
	tf := newTriageFixture(t)
	alice, bob := as(t.Context(), tf.alice), as(t.Context(), tf.bob)
	tf.mustApply(t, scan{findings: []*parser.Finding{weakness("gosec", "G101", "a.go")}})
	id := tf.list(t, finding.ListOptions{})[0].ID

	var ve *finding.ValidationError
	for _, body := range []string{" \n ", strings.Repeat("x", 10_001)} {
		if _, err := tf.tsvc.AddComment(alice, id, body, nil); !errors.As(err, &ve) || ve.Field != "body" {
			t.Errorf("AddComment(%d characters) = %v", len(body), err)
		}
	}
	c, err := tf.tsvc.AddComment(alice, id, "  first\r\nline  ", nil)
	if err != nil {
		t.Fatal(err)
	}
	if c.Body != "first\nline" || c.Author.ID != tf.alice || !c.EditedAt.IsZero() {
		t.Errorf("comment = %+v", c)
	}
	if _, err := tf.tsvc.EditComment(bob, c.ID, "mine now", nil); !errors.Is(err, authz.ErrForbidden) {
		t.Errorf("editing another's comment = %v", err)
	}
	if err := tf.tsvc.DeleteComment(bob, c.ID); !errors.Is(err, authz.ErrForbidden) {
		t.Errorf("deleting another's comment = %v", err)
	}
	tf.now = tf.now.Add(time.Minute)
	if c, err = tf.tsvc.EditComment(alice, c.ID, "second", nil); err != nil || c.Body != "second" || c.EditedAt.IsZero() {
		t.Fatalf("EditComment() = %+v, %v", c, err)
	}

	page, err := tf.tsvc.Events(t.Context(), id, "", 10)
	if err != nil {
		t.Fatal(err)
	}
	if len(page.Items) != 2 || page.Items[0].Type != finding.EventCommentEdited || page.Items[0].Details["previous_body"] != "first\nline" ||
		page.Items[1].Comment == nil || page.Items[1].Comment.Body != "second" {
		t.Errorf("comment events = %+v", page.Items)
	}
	// Comments do not change the triage revision.
	if d := tf.get(t, id); d.TriageRevision != 0 {
		t.Errorf("revision = %d", d.TriageRevision)
	}

	if err := tf.tsvc.DeleteComment(alice, c.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := tf.tsvc.EditComment(alice, c.ID, "again", nil); !errors.Is(err, finding.ErrNotFound) {
		t.Errorf("editing a deleted comment = %v", err)
	}
	if err := tf.tsvc.DeleteComment(alice, c.ID); !errors.Is(err, finding.ErrNotFound) {
		t.Errorf("deleting twice = %v", err)
	}
	page, err = tf.tsvc.Events(t.Context(), id, "", 10)
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range page.Items {
		if e.Comment == nil || !e.Comment.Deleted || e.Comment.Body != "" || e.Details["previous_body"] != nil {
			t.Errorf("event of a deleted comment = %+v, comment %+v", e, e.Comment)
		}
	}
	if len(page.Items) != 3 || page.Items[0].Type != finding.EventCommentDeleted {
		t.Errorf("history = %d events", len(page.Items))
	}
}

// viewOnly sees everything but may not change anything.
type viewOnly struct{}

func (viewOnly) Authorize(_ context.Context, perm authz.Permission, _ authz.Resource) error {
	if perm == authz.FindingView {
		return nil
	}
	return authz.ErrForbidden
}

func (viewOnly) Scope(context.Context, authz.Permission) (authz.Filter, error) {
	return authz.Filter{All: true}, nil
}

func TestTriagePermissions(t *testing.T) {
	t.Parallel()
	tf := newTriageFixture(t)
	tf.mustApply(t, scan{findings: []*parser.Finding{weakness("gosec", "G101", "a.go")}})
	id := tf.list(t, finding.ListOptions{})[0].ID
	ctx := as(t.Context(), tf.alice)
	c, err := tf.tsvc.AddComment(ctx, id, "hello", nil)
	if err != nil {
		t.Fatal(err)
	}

	viewer := finding.NewService(finding.Options{DB: tf.db, Authorizer: viewOnly{}, People: tf.people})
	d, err := viewer.Get(ctx, id)
	if err != nil || len(d.AllowedActions) != 0 {
		t.Fatalf("viewer Get() = %v, %v", d.AllowedActions, err)
	}
	stranger := finding.NewService(finding.Options{DB: tf.db, Authorizer: denyAll{}, People: tf.people})
	for _, tt := range []struct {
		svc  *finding.Service
		want error
	}{{viewer, authz.ErrForbidden}, {stranger, finding.ErrNotFound}} {
		calls := map[string]func() error{
			"Decide": func() error {
				_, err := tt.svc.Decide(ctx, id, finding.DecisionInput{State: finding.TriageConfirmed})
				return err
			},
			"SetSeverityOverride": func() error {
				_, err := tt.svc.SetSeverityOverride(ctx, id, severity.Low, "x", 0)
				return err
			},
			"RemoveSeverityOverride": func() error {
				_, err := tt.svc.RemoveSeverityOverride(ctx, id, "", 0)
				return err
			},
			"SetAssignee": func() error {
				_, err := tt.svc.SetAssignee(ctx, id, tf.bob, 0)
				return err
			},
			"AssignableUsers": func() error {
				_, err := tt.svc.AssignableUsers(ctx, id, "", 10)
				return err
			},
			"AddComment": func() error {
				_, err := tt.svc.AddComment(ctx, id, "x", nil)
				return err
			},
		}
		for name, call := range calls {
			if err := call(); !errors.Is(err, tt.want) {
				t.Errorf("%T %s() = %v, want %v", tt.svc, name, err, tt.want)
			}
		}
	}
	if _, err := stranger.Events(ctx, id, "", 10); !errors.Is(err, finding.ErrNotFound) {
		t.Errorf("stranger Events() = %v", err)
	}
	if _, err := stranger.EditComment(ctx, c.ID, "x", nil); !errors.Is(err, finding.ErrNotFound) {
		t.Errorf("stranger EditComment() = %v", err)
	}
	if page, err := viewer.Events(ctx, id, "", 10); err != nil || len(page.Items) != 1 {
		t.Errorf("viewer Events() = %d, %v", len(page.Items), err)
	}
	tf.check(t)
}

// TestConcurrentImportAndTriage imports scans while people triage the same
// findings: the shared lock order (finding before occurrences) must
// leave neither deadlocks nor inconsistent findings behind.
func TestConcurrentImportAndTriage(t *testing.T) {
	t.Parallel()
	tf := newTriageFixture(t)
	tf.tsvc = finding.NewService(finding.Options{DB: tf.db, Authorizer: authz.System{}, People: tf.people})
	all := make([]*parser.Finding, 0, 8)
	for i := range 8 {
		all = append(all, weakness("gosec", "G101", fmt.Sprintf("f%d.go", i)))
	}
	tf.mustApply(t, scan{findings: all})
	tf.mustApply(t, scan{version: tf.dev, findings: all})
	findings := ids(tf.list(t, finding.ListOptions{}))

	ctx := as(t.Context(), tf.alice)
	done := make(chan struct{})
	errs := make(chan error, 2)
	var wg sync.WaitGroup
	for w := range 2 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			decisions := []finding.DecisionInput{
				{State: finding.TriageConfirmed},
				{State: finding.TriageFalsePositive, Justification: "x", Scope: finding.ScopeVersions, VersionIDs: []int64{tf.dev}},
				{State: finding.TriageRiskAccepted, Justification: "x", ExpiresAt: time.Now().Add(time.Hour)},
				{State: finding.TriageNotApplicable, Justification: "x", Scope: finding.ScopeVersions, VersionIDs: []int64{tf.main, tf.dev}},
			}
			for i := 0; ; i++ {
				select {
				case <-done:
					errs <- nil
					return
				default:
				}
				id := findings[(i+w)%len(findings)]
				d, err := tf.tsvc.Get(ctx, id)
				if err != nil {
					errs <- err
					return
				}
				in := decisions[(i+w)%len(decisions)]
				in.Revision = d.TriageRevision
				var ce *finding.ConflictError
				if _, err := tf.tsvc.Decide(ctx, id, in); err != nil && !errors.As(err, &ce) {
					errs <- fmt.Errorf("Decide(%d): %w", id, err)
					return
				}
				if _, err := tf.tsvc.SetSeverityOverride(ctx, id, severity.Low, "x", d.TriageRevision+1); err != nil && !errors.As(err, &ce) {
					errs <- fmt.Errorf("SetSeverityOverride(%d): %w", id, err)
					return
				}
			}
		}()
	}
	for round := range 40 {
		present := all[:4+round%5]
		version := tf.main
		if round%2 == 1 {
			version = tf.dev
		}
		tf.mustApply(t, scan{version: version, tools: []string{"gosec"}, findings: present})
	}
	close(done)
	wg.Wait()
	close(errs)
	for err := range errs {
		if err != nil {
			t.Error(err)
		}
	}
	tf.check(t)
	var decisions int
	if err := tf.db.QueryRowContext(t.Context(), "SELECT COUNT(*) FROM triage_decisions").Scan(&decisions); err != nil {
		t.Fatal(err)
	}
	if decisions < 2*len(findings) {
		t.Errorf("only %d decisions were applied during the imports", decisions)
	}
	t.Logf("%d decisions during 40 imports", decisions)
}
