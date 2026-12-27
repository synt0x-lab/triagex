//go:build integration

package v1_test

import (
	"database/sql"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/danielgtaylor/huma/v2"
	"github.com/danielgtaylor/huma/v2/humatest"

	"github.com/synt0x-lab/triagex/internal/auth"
	"github.com/synt0x-lab/triagex/internal/authz"
	"github.com/synt0x-lab/triagex/internal/finding"
	v1 "github.com/synt0x-lab/triagex/internal/httpapi/v1"
	"github.com/synt0x-lab/triagex/internal/platform/database/dbtest"
)

// TestFindingsAPI checks how the HTTP layer reads the list parameters and reports
// invalid ones; the queries themselves are tested in package finding.
func TestFindingsAPI(t *testing.T) {
	t.Parallel()
	svc := finding.NewService(finding.Options{DB: dbtest.OpenMigrated(t), Authorizer: authz.System{}})
	_, api := humatest.New(t)
	api.UseMiddleware(func(ctx huma.Context, next func(huma.Context)) {
		next(huma.WithContext(ctx, auth.WithPrincipal(ctx.Context(), auth.Principal{UserID: 1, Username: "alice"})))
	})
	v1.Register(api, v1.Deps{Findings: svc})

	// Repeated parameters are read as lists.
	resp := api.Get("/findings?severity=critical&severity=high&kind=vulnerability&product_id=1&product_id=2" +
		"&team_id=3&tool=Trivy&format=trivy&status=open&sort=-last_seen&q=CVE-2024-3094&limit=10")
	expect(t, resp, http.StatusOK)
	if list := decode[v1.FindingList](t, resp.Body.String()); list.Items == nil || len(list.Items) != 0 || list.NextCursor != "" {
		t.Errorf("list = %s, want an empty items array", resp.Body)
	}

	tests := []struct {
		name, query, location string
	}{
		{"unknown severity", "severity=critical&severity=severe", "query.severity[1]"},
		{"unknown sort", "sort=title", "query.sort"},
		{"bogus cursor", "cursor=bogus!", "query.cursor"},
		{"too short search", "q=of", "query.q"},
		// Checked by the service: its errors must point at the query, too.
		{"too long tool", "tool=" + strings.Repeat("x", 129), "query.tool"},
	}
	for _, tt := range tests {
		resp := api.Get("/findings?" + tt.query)
		if resp.Code != http.StatusUnprocessableEntity {
			t.Errorf("%s: status = %d, want 422; body: %s", tt.name, resp.Code, resp.Body)
			continue
		}
		// Schema errors carry the rejected value, not a reason object: read the location only.
		p := decode[struct {
			Errors []struct {
				Location string `json:"location"`
			} `json:"errors"`
		}](t, resp.Body.String())
		if len(p.Errors) == 0 || p.Errors[0].Location != tt.location {
			t.Errorf("%s: problem = %s, want location %q", tt.name, resp.Body, tt.location)
		}
	}

	expect(t, api.Get("/findings/999999"), http.StatusNotFound)

	for _, tt := range []struct{ query, location string }{
		{"triage=fixed", "query.triage[0]"},
		{"assignee=someone", "query.assignee"},
	} {
		resp := api.Get("/findings?" + tt.query)
		p := decode[struct {
			Errors []struct {
				Location string `json:"location"`
			} `json:"errors"`
		}](t, resp.Body.String())
		if resp.Code != http.StatusUnprocessableEntity || len(p.Errors) == 0 || p.Errors[0].Location != tt.location {
			t.Errorf("%s: %d %s, want 422 at %s", tt.query, resp.Code, resp.Body, tt.location)
		}
	}
	expect(t, api.Get("/findings?triage=active&triage=false_positive&assignee=me"), http.StatusOK)
	expect(t, api.Get("/findings?assignee=none"), http.StatusOK)
}

// TestSavedFilterBodyLimit checks that the largest valid filter can be saved, however its
// JSON is written, and that a request over the limit is refused for its size alone.
func TestSavedFilterBodyLimit(t *testing.T) {
	t.Parallel()
	svc := finding.NewService(finding.Options{DB: openTriageDB(t), Authorizer: authz.System{}})
	_, api := humatest.New(t)
	api.UseMiddleware(func(ctx huma.Context, next func(huma.Context)) {
		next(huma.WithContext(ctx, auth.WithPrincipal(ctx.Context(), auth.Principal{UserID: 1, Username: "alice"})))
	})
	v1.Register(api, v1.Deps{Findings: svc})

	// 100 characters and 2000 bytes, every one of them as an escape sequence.
	name := strings.Repeat(`\ud83d\ude00`, 100)
	query := "asset_id=" + strings.Repeat("0", 2000-len("asset_id=1")) + "1"
	var escaped strings.Builder
	for _, c := range query {
		fmt.Fprintf(&escaped, `\u%04x`, c)
	}
	largest := `{"name":"` + name + `","query":"` + escaped.String() + `"}`
	const limit = 16 << 10
	fill := strings.Repeat(" ", limit-len(largest)) // white space changes nothing but the size

	expect(t, api.Post("/saved-filters", strings.NewReader(largest+fill+" ")), http.StatusRequestEntityTooLarge)
	resp := api.Post("/saved-filters", strings.NewReader(largest+fill))
	expect(t, resp, http.StatusCreated)
	saved := decode[v1.SavedFilter](t, resp.Body.String())
	if saved.Query != query {
		t.Errorf("query = %q, want it as sent", saved.Query)
	}
	path := fmt.Sprintf("/saved-filters/%d", saved.ID)
	expect(t, api.Put(path, strings.NewReader(largest+fill+" ")), http.StatusRequestEntityTooLarge)
	expect(t, api.Put(path, strings.NewReader(largest+fill)), http.StatusOK)
}

// TestTriageAPI checks the triage operations end to end on one finding: request
// shapes, error locations and the conflict of a stale revision. The rules are
// tested in package finding.
// openTriageDB returns a database with one high-severity finding (1) of product
// 10, open in one version, and the users alice (1) and bob (2).
func openTriageDB(t *testing.T) *sql.DB {
	t.Helper()
	db := dbtest.OpenMigrated(t)
	for _, stmt := range []string{
		"INSERT INTO users (id, username, display_name) VALUES (1, 'alice', 'Alice'), (2, 'bob', 'Bob')",
		"INSERT INTO teams (id, slug, name) VALUES (1, 't', 'T')",
		"INSERT INTO products (id, team_id, slug, name, criticality) VALUES (10, 1, 'p', 'P', 'high')",
		"INSERT INTO assets (id, product_id, type, name, identity_key) VALUES (100, 10, 'repository', 'r', 'r')",
		"INSERT INTO versions (id, asset_id, name, kind) VALUES (1000, 100, 'main', 'branch')",
		`INSERT INTO scans (id, product_id, format, status, report_key, report_size, report_sha256, report_compressed,
		                    uploader_name, uploaded_at, stats)
		 VALUES (1, 10, 'sarif', 'succeeded', 'k', 1, UNHEX(SHA2('k', 256)), FALSE, 'test', '2026-01-01', '{}')`,
		`INSERT INTO findings (id, product_id, asset_id, dedup_key, kind, title, severity, severity_source,
		                       occurrence_count, open_count, active_count, first_seen_at, last_seen_at)
		 VALUES (1, 10, 100, UNHEX(SHA2('a', 256)), 'weakness', 'A', 'high', 'parser', 1, 1, 1, '2026-01-01', '2026-01-01')`,
		`INSERT INTO occurrences (finding_id, version_id, status, first_seen_at, last_seen_at, first_scan_id, last_scan_id)
		 VALUES (1, 1000, 'open', '2026-01-01', '2026-01-01', 1, 1)`,
	} {
		if _, err := db.ExecContext(t.Context(), stmt); err != nil {
			t.Fatalf("%s: %v", stmt, err)
		}
	}
	return db
}

func TestTriageAPI(t *testing.T) {
	t.Parallel()
	db := openTriageDB(t)
	svc := finding.NewService(finding.Options{DB: db, Authorizer: authz.System{}})
	_, api := humatest.New(t)
	api.UseMiddleware(func(ctx huma.Context, next func(huma.Context)) {
		next(huma.WithContext(ctx, auth.WithPrincipal(ctx.Context(), auth.Principal{UserID: 1, Username: "alice"})))
	})
	v1.Register(api, v1.Deps{Findings: svc})

	// Service errors of body fields point at the body.
	expectReason(t, api.Post("/findings/1/decisions", map[string]any{"state": "false_positive", "revision": 0}),
		http.StatusUnprocessableEntity, "invalid", "body.justification")

	resp := api.Post("/findings/1/decisions", map[string]any{"state": "confirmed", "revision": 0})
	expect(t, resp, http.StatusOK)
	d := decode[v1.FindingDetail](t, resp.Body.String())
	if d.TriageState != "confirmed" || d.TriageRevision != 1 || d.ActiveCount != 1 || len(d.Decisions) != 1 ||
		d.Decisions[0].DecidedBy.Username != "alice" || d.Occurrences[0].TriageState != "confirmed" ||
		len(d.AllowedActions) != len(finding.Actions) {
		t.Errorf("decided = %s", resp.Body)
	}

	// A stale revision is a conflict that tells the current revision.
	resp = api.Post("/findings/1/decisions", map[string]any{"state": "confirmed", "revision": 0})
	expectReason(t, resp, http.StatusConflict, "stale_revision", "")
	if p := decode[problem](t, resp.Body.String()); field(p.Errors[0].Value, "revision") != float64(1) {
		t.Errorf("conflict = %s, want revision 1", resp.Body)
	}

	resp = api.Put("/findings/1/severity-override", map[string]any{"severity": "low", "justification": "test code", "revision": 1})
	expect(t, resp, http.StatusOK)
	if d = decode[v1.FindingDetail](t, resp.Body.String()); d.Severity != "low" || d.SeveritySource != "override" ||
		d.ResolvedSeverity != "high" || d.SeverityOverride == nil || d.SeverityOverride.By.ID != 1 {
		t.Errorf("overridden = %s", resp.Body)
	}
	expect(t, api.Delete("/findings/1/severity-override"), http.StatusUnprocessableEntity)
	resp = api.Delete("/findings/1/severity-override?revision=2&justification=reachable")
	expect(t, resp, http.StatusOK)
	if d = decode[v1.FindingDetail](t, resp.Body.String()); d.Severity != "high" || d.SeverityOverride != nil || d.TriageRevision != 3 {
		t.Errorf("override removed = %s", resp.Body)
	}

	// Without a user directory nobody is assignable; clearing works.
	expectReason(t, api.Put("/findings/1/assignee", map[string]any{"user_id": 1, "revision": 3}),
		http.StatusUnprocessableEntity, "invalid", "body.user_id")
	expect(t, api.Put("/findings/1/assignee", map[string]any{"user_id": nil, "revision": 3}), http.StatusOK)
	expect(t, api.Put("/findings/1/assignee", map[string]any{"revision": 3}), http.StatusUnprocessableEntity)
	resp = api.Get("/findings/1/assignable-users?q=al")
	expect(t, resp, http.StatusOK)
	if !strings.Contains(resp.Body.String(), `"items":[]`) {
		t.Errorf("assignable users = %s", resp.Body)
	}

	resp = api.Post("/findings/1/comments", map[string]any{"body": "Looks\nfine"})
	expect(t, resp, http.StatusCreated)
	c := decode[v1.FindingComment](t, resp.Body.String())
	if c.Body != "Looks\nfine" || c.Author.Username != "alice" {
		t.Errorf("comment = %s", resp.Body)
	}
	expect(t, api.Post("/findings/1/comments", map[string]any{"body": ""}), http.StatusUnprocessableEntity)
	expect(t, api.Patch("/comments/"+strconv.FormatInt(c.ID, 10), map[string]any{"body": "Looks good"}), http.StatusOK)

	resp = api.Get("/findings/1/events?limit=2")
	expect(t, resp, http.StatusOK)
	events := decode[v1.FindingEventList](t, resp.Body.String())
	if len(events.Items) != 2 || events.Items[0].Type != "comment_edited" || events.Items[0].Details["previous_body"] != "Looks\nfine" ||
		events.Items[0].Comment == nil || events.Items[0].Comment.Body != "Looks good" || events.NextCursor == "" {
		t.Errorf("events = %s", resp.Body)
	}
	resp = api.Get("/findings/1/events?cursor=" + events.NextCursor)
	expect(t, resp, http.StatusOK)
	if rest := decode[v1.FindingEventList](t, resp.Body.String()); len(rest.Items) != 3 || rest.Items[2].Type != "decision_applied" {
		t.Errorf("rest of the history = %s", resp.Body)
	}
	expect(t, api.Get("/findings/1/events?cursor=bogus"), http.StatusUnprocessableEntity)

	expect(t, api.Delete("/comments/"+strconv.FormatInt(c.ID, 10)), http.StatusNoContent)
	expect(t, api.Delete("/comments/"+strconv.FormatInt(c.ID, 10)), http.StatusNotFound)
	expect(t, api.Post("/findings/2/comments", map[string]any{"body": "x"}), http.StatusNotFound)
}

// TestProposalAPI checks the proposal and policy operations over HTTP: status
// codes, error locations and the four-eyes rule; the rules themselves are tested
// in package finding.
func TestProposalAPI(t *testing.T) {
	t.Parallel()
	db := openTriageDB(t)
	now := time.Now().UTC()
	svc := finding.NewService(finding.Options{DB: db, Authorizer: authz.System{}, Now: func() time.Time { return now }})
	_, api := humatest.New(t)
	principal := auth.Principal{UserID: 1, Username: "alice"}
	api.UseMiddleware(func(ctx huma.Context, next func(huma.Context)) {
		next(huma.WithContext(ctx, auth.WithPrincipal(ctx.Context(), principal)))
	})
	v1.Register(api, v1.Deps{Findings: svc})
	bob := auth.Principal{UserID: 2, Username: "bob"}

	// Everybody may apply with the system authorizer, but proposing is possible too.
	resp := api.Get("/findings/1")
	expect(t, resp, http.StatusOK)
	if d := decode[v1.FindingDetail](t, resp.Body.String()); d.TriageOptions.Decisions.FalsePositive != "apply" ||
		d.TriageOptions.MaxRiskAcceptanceDays != nil || d.PendingProposal != nil || d.ProposalPending {
		t.Errorf("finding = %s", resp.Body)
	}
	expectReason(t, api.Post("/findings/1/proposals", map[string]any{"kind": "decision", "state": "false_positive", "revision": 0}),
		http.StatusUnprocessableEntity, "invalid", "body.justification")
	expect(t, api.Post("/findings/1/proposals", map[string]any{"kind": "decision", "revision": 0}), http.StatusUnprocessableEntity)

	resp = api.Post("/findings/1/proposals", map[string]any{
		"kind": "decision", "state": "risk_accepted", "justification": "vendor fix pending",
		"expires_at": now.Add(time.Hour), "revision": 0,
	})
	expect(t, resp, http.StatusCreated)
	d := decode[v1.FindingDetail](t, resp.Body.String())
	p := d.PendingProposal
	if p == nil || !d.ProposalPending || p.Status != "pending" || p.ProposedBy.ID != 1 || !p.CanWithdraw || p.CanApprove || p.ExpiresAt == nil {
		t.Fatalf("proposed = %s", resp.Body)
	}
	path := "/proposals/" + strconv.FormatInt(p.ID, 10)
	expectReason(t, api.Post("/findings/1/proposals", map[string]any{"kind": "severity", "severity": "low", "justification": "x", "revision": d.TriageRevision}),
		http.StatusConflict, "proposal_pending", "")

	// Four eyes: alice neither approves nor rejects her own proposal.
	expect(t, api.Post(path+"/approve"), http.StatusForbidden)
	expect(t, api.Post(path+"/reject", map[string]any{"reason": "no"}), http.StatusForbidden)
	expect(t, api.Post("/proposals/999/approve"), http.StatusNotFound)

	// The proposal is validated again: errors point at the proposal's fields.
	principal = bob
	now = now.Add(2 * time.Hour)
	expectReason(t, api.Post(path+"/approve"), http.StatusUnprocessableEntity, "invalid", "proposal.expires_at")
	expect(t, api.Post(path+"/reject", map[string]any{"reason": ""}), http.StatusUnprocessableEntity)
	expect(t, api.Post(path+"/withdraw"), http.StatusForbidden)
	resp = api.Get("/proposals?view=review")
	expect(t, resp, http.StatusOK)
	if l := decode[v1.ProposalList](t, resp.Body.String()); len(l.Items) != 1 || !l.Items[0].CanApprove || l.Items[0].Finding.Severity != "high" {
		t.Errorf("bob's review inbox = %s", resp.Body)
	}
	resp = api.Post(path+"/reject", map[string]any{"reason": "expired meanwhile"})
	expect(t, resp, http.StatusOK)
	if d = decode[v1.FindingDetail](t, resp.Body.String()); d.PendingProposal != nil || d.TriageState != "new" {
		t.Errorf("rejected = %s", resp.Body)
	}
	expectReason(t, api.Post(path+"/approve"), http.StatusConflict, "proposal_resolved", "")

	// A severity proposal approved by bob.
	principal = auth.Principal{UserID: 1, Username: "alice"}
	resp = api.Post("/findings/1/proposals", map[string]any{"kind": "severity", "severity": "low", "justification": "test code", "revision": d.TriageRevision})
	expect(t, resp, http.StatusCreated)
	path = "/proposals/" + strconv.FormatInt(decode[v1.FindingDetail](t, resp.Body.String()).PendingProposal.ID, 10)
	principal = bob
	resp = api.Post(path + "/approve")
	expect(t, resp, http.StatusOK)
	if d = decode[v1.FindingDetail](t, resp.Body.String()); d.Severity != "low" || d.SeverityOverride == nil ||
		d.SeverityOverride.By.ID != 1 || d.SeverityOverride.ApprovedBy == nil || d.SeverityOverride.ApprovedBy.ID != 2 {
		t.Errorf("approved = %s", resp.Body)
	}
	principal = auth.Principal{UserID: 1, Username: "alice"}
	resp = api.Get("/proposals?view=mine&status=rejected")
	expect(t, resp, http.StatusOK)
	if l := decode[v1.ProposalList](t, resp.Body.String()); len(l.Items) != 1 || l.Items[0].Reason != "expired meanwhile" ||
		l.Items[0].ResolvedBy == nil || l.Items[0].ResolvedBy.ID != 2 {
		t.Errorf("alice's rejected proposals = %s", resp.Body)
	}
	expect(t, api.Get("/proposals"), http.StatusUnprocessableEntity)
	expect(t, api.Get("/proposals?view=all"), http.StatusUnprocessableEntity)

	// Policies.
	resp = api.Get("/triage-policy")
	expect(t, resp, http.StatusOK)
	def := decode[v1.TriagePolicy](t, resp.Body.String())
	if def.Revision != 1 || def.Inherited || def.ProductID != 0 || def.Document.Rules.RiskAccepted.ChampionMax != "high" ||
		def.Document.MaxRiskAcceptanceDays.Critical != 30 {
		t.Errorf("default policy = %s", resp.Body)
	}
	resp = api.Get("/products/10/triage-policy")
	expect(t, resp, http.StatusOK)
	if pp := decode[v1.TriagePolicy](t, resp.Body.String()); !pp.Inherited || pp.ProductID != 10 {
		t.Errorf("product policy = %s", resp.Body)
	}
	expect(t, api.Get("/products/99/triage-policy"), http.StatusNotFound)

	doc := def.Document
	doc.Rules.Duplicate = v1.TriagePolicyRule{Mode: "security_only", ChampionMax: "high"}
	expectReason(t, api.Put("/products/10/triage-policy", map[string]any{"document": doc, "revision": 0}),
		http.StatusUnprocessableEntity, "invalid", "body.document.rules.duplicate.champion_max_severity")
	doc.Rules.Duplicate = v1.TriagePolicyRule{Mode: "security_only"}
	resp = api.Put("/products/10/triage-policy", map[string]any{"document": doc, "revision": 0})
	expect(t, resp, http.StatusOK)
	if pp := decode[v1.TriagePolicy](t, resp.Body.String()); pp.Inherited || pp.Revision != 1 || pp.UpdatedBy == nil ||
		pp.Document.Rules.Duplicate.Mode != "security_only" {
		t.Errorf("set product policy = %s", resp.Body)
	}
	expectReason(t, api.Put("/products/10/triage-policy", map[string]any{"document": doc, "revision": 0}),
		http.StatusConflict, "stale_revision", "")
	resp = api.Delete("/products/10/triage-policy")
	expect(t, resp, http.StatusOK)
	if pp := decode[v1.TriagePolicy](t, resp.Body.String()); !pp.Inherited {
		t.Errorf("deleted product policy = %s", resp.Body)
	}
	expectReason(t, api.Put("/triage-policy", map[string]any{"document": doc, "revision": 2}), http.StatusConflict, "stale_revision", "")
	expect(t, api.Put("/triage-policy", map[string]any{"document": doc, "revision": 1}), http.StatusOK)
	// Unknown fields are rejected, so a typo cannot silently weaken a policy.
	expect(t, api.Put("/triage-policy", map[string]any{
		"document": map[string]any{"schema_version": 1, "rules": doc.Rules, "max_risk_acceptance_days": doc.MaxRiskAcceptanceDays, "extra": true},
		"revision": 2,
	}), http.StatusUnprocessableEntity)

	// SLA policies: the shapes of the triage policy, null cells for no SLA.
	resp = api.Get("/sla-policy")
	expect(t, resp, http.StatusOK)
	sla := decode[v1.SLAPolicy](t, resp.Body.String())
	if sla.Revision != 1 || sla.Inherited || sla.Document.Days.High.Medium == nil || *sla.Document.Days.High.Medium != 60 ||
		sla.Document.Days.Info.Critical != nil || sla.Document.AssessmentDays != 7 {
		t.Errorf("instance SLA policy = %s", resp.Body)
	}
	if !strings.Contains(resp.Body.String(), `"info":{"critical":null`) {
		t.Errorf("no SLA is not null: %s", resp.Body)
	}
	resp = api.Get("/products/10/sla-policy")
	expect(t, resp, http.StatusOK)
	if pp := decode[v1.SLAPolicy](t, resp.Body.String()); !pp.Inherited || pp.ProductID != 10 || pp.RecomputePending {
		t.Errorf("product SLA policy = %s", resp.Body)
	}
	expect(t, api.Get("/products/99/sla-policy"), http.StatusNotFound)
	slaDoc := sla.Document
	zero := 0
	slaDoc.Days.High.Low = &zero
	expectReason(t, api.Put("/products/10/sla-policy", map[string]any{"document": slaDoc, "revision": 0}),
		http.StatusUnprocessableEntity, "", "body.document.days.high.low")
	ten := 10
	slaDoc.Days.High.Low = &ten
	resp = api.Put("/products/10/sla-policy", map[string]any{"document": slaDoc, "revision": 0})
	expect(t, resp, http.StatusOK)
	if pp := decode[v1.SLAPolicy](t, resp.Body.String()); pp.Inherited || pp.Revision != 1 || !pp.RecomputePending ||
		*pp.Document.Days.High.Low != 10 {
		t.Errorf("set product SLA policy = %s", resp.Body)
	}
	expectReason(t, api.Put("/products/10/sla-policy", map[string]any{"document": slaDoc, "revision": 0}),
		http.StatusConflict, "stale_revision", "")
	resp = api.Delete("/products/10/sla-policy")
	expect(t, resp, http.StatusOK)
	if pp := decode[v1.SLAPolicy](t, resp.Body.String()); !pp.Inherited {
		t.Errorf("deleted product SLA policy = %s", resp.Body)
	}

	// Findings carry their SLA; the list filters and sorts by it.
	resp = api.Get("/findings/1")
	expect(t, resp, http.StatusOK)
	if f := decode[v1.FindingDetail](t, resp.Body.String()); f.SLA.Status == "" || (f.SLA.Days > 0) != (f.SLA.DueAt != nil) {
		t.Errorf("finding SLA = %+v", f.SLA)
	}
	expect(t, api.Get("/findings?sla_status=overdue&sla_status=due_soon&sort=due"), http.StatusOK)
	expect(t, api.Get("/findings?sla_status=late"), http.StatusUnprocessableEntity)
}
