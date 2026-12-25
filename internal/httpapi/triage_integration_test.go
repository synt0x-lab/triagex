//go:build integration

package httpapi_test

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/synt0x-lab/triagex/internal/access"
	"github.com/synt0x-lab/triagex/internal/auditlog"
	"github.com/synt0x-lab/triagex/internal/auth"
	"github.com/synt0x-lab/triagex/internal/authz"
	"github.com/synt0x-lab/triagex/internal/catalog"
	"github.com/synt0x-lab/triagex/internal/config"
	"github.com/synt0x-lab/triagex/internal/finding"
	"github.com/synt0x-lab/triagex/internal/httpapi"
	v1 "github.com/synt0x-lab/triagex/internal/httpapi/v1"
	"github.com/synt0x-lab/triagex/internal/importer"
	"github.com/synt0x-lab/triagex/internal/platform/database/dbtest"
	"github.com/synt0x-lab/triagex/internal/platform/jobs"
	"github.com/synt0x-lab/triagex/internal/platform/storage"
)

// assignees adapts access.People to finding.People, as the application does.
type assignees struct{ people *access.People }

func (a assignees) Assignable(ctx context.Context, userID int64, res authz.Resource) (bool, error) {
	return a.people.Has(ctx, userID, authz.FindingView, res)
}

func (a assignees) ListAssignable(context.Context, authz.Resource, string, int) ([]finding.UserRef, error) {
	return []finding.UserRef{}, nil
}

// TestTriageEndToEnd drives the triage workflow of Milestone 3 through the
// production router and a job runner: a pipeline uploads a scan and its quality gate
// fails; the security lead decides in bulk, a team member proposes and the lead
// approves (four-eyes); the gate passes; a reimport keeps the decisions; a scan with
// new findings fails new: rules again.
func TestTriageEndToEnd(t *testing.T) {
	t.Parallel()
	db := dbtest.OpenMigrated(t)
	ctx := t.Context()
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	authSvc := auth.NewService(auth.Options{DB: db, Config: config.Default().Auth, Logger: logger})
	rbac := authz.NewRBAC(access.NewAssignmentSource(db))
	system := access.NewService(access.Options{DB: db, Auth: authSvc, Authorizer: authz.System{}})
	sysCatalog := catalog.NewService(catalog.Options{DB: db, Authorizer: authz.System{}})
	findings := finding.NewService(finding.Options{DB: db, Authorizer: rbac, People: assignees{people: access.NewPeople(db)}})

	store, err := storage.OpenLocal(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = store.Close() })
	queue := jobs.NewQueue(db)
	scans := importer.NewService(importer.Options{
		DB: db, Authorizer: rbac, Store: store, Queue: queue, Logger: logger, Findings: findings,
		Limits: importer.Limits{MaxUploadSize: 8 << 20, MaxReportSize: 64 << 20, MaxFindingsPerScan: 100_000},
	})
	runner := jobs.NewRunner(queue, jobs.Config{Workers: 2, PollInterval: 50 * time.Millisecond, Lease: time.Minute, Logger: logger}, scans.JobHandlers())
	runner.Start(ctx)
	t.Cleanup(func() {
		stopCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = runner.Stop(stopCtx)
	})
	h, _, err := httpapi.NewRouter(httpapi.Options{
		Logger: logger, Auth: authSvc, Cookie: v1.SessionCookie{Secure: true},
		Catalog:  catalog.NewService(catalog.Options{DB: db, Authorizer: rbac}),
		Access:   access.NewService(access.Options{DB: db, Auth: authSvc, Authorizer: rbac}),
		AuditLog: auditlog.NewService(db, rbac),
		Scans:    scans, Findings: findings,
		Upload: v1.UploadConfig{Timeout: time.Minute, MaxSize: 8 << 20},
	})
	if err != nil {
		t.Fatal(err)
	}

	team, _ := sysCatalog.CreateTeam(ctx, catalog.TeamInput{Slug: "payments", Name: "Payments"})
	product, _ := sysCatalog.CreateProduct(ctx, catalog.ProductInput{TeamID: team.ID, Slug: "checkout", Name: "Checkout"})
	for _, u := range []struct {
		name  string
		role  authz.Role
		scope authz.Scope
	}{
		{"lead", authz.RoleSecurityLead, authz.GlobalScope},
		{"owner", authz.RoleTeamOwner, authz.TeamScope(team.ID)},
		{"member", authz.RoleTeamMember, authz.TeamScope(team.ID)},
	} {
		created, err := authSvc.CreateUser(ctx, auth.NewUser{Username: u.name, DisplayName: u.name, Password: password})
		if err != nil {
			t.Fatal(err)
		}
		if _, err := system.Grant(ctx, access.AssignmentInput{UserID: created.ID, Role: u.role, Scope: u.scope}); err != nil {
			t.Fatal(err)
		}
	}

	call := func(method, path, body string, as func(*http.Request)) *httptest.ResponseRecorder {
		t.Helper()
		var r io.Reader = http.NoBody
		if body != "" {
			r = strings.NewReader(body)
		}
		req := httptest.NewRequest(method, httpapi.APIPrefix+path, r)
		req.Header.Set("Content-Type", "application/json")
		if as != nil {
			as(req)
		}
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		return rec
	}
	decode := func(rec *httptest.ResponseRecorder, want int, v any) {
		t.Helper()
		if rec.Code != want {
			t.Fatalf("%d, want %d: %s", rec.Code, want, rec.Body)
		}
		if v != nil {
			if err := json.Unmarshal(rec.Body.Bytes(), v); err != nil {
				t.Fatalf("decoding %s: %v", rec.Body, err)
			}
		}
	}
	login := func(username string) func(*http.Request) {
		t.Helper()
		rec := call(http.MethodPost, "/auth/login", fmt.Sprintf(`{"username":%q,"password":%q}`, username, password), nil)
		decode(rec, http.StatusOK, nil)
		cookie := rec.Result().Cookies()[0]
		return func(r *http.Request) { r.AddCookie(cookie) }
	}
	lead, owner, member := login("lead"), login("owner"), login("member")

	// Pipelines: a gating service account (reader role) and an upload-only one.
	token := func(name, role string) func(*http.Request) {
		t.Helper()
		var sa v1.ServiceAccount
		decode(call(http.MethodPost, "/service-accounts", fmt.Sprintf(`{"username":%q,"display_name":"CI","team_id":%d}`, name, team.ID), owner), http.StatusCreated, &sa)
		decode(call(http.MethodPost, "/role-assignments",
			fmt.Sprintf(`{"user_id":%d,"role":%q,"scope_type":"product","scope_id":%d}`, sa.ID, role, product.ID), owner), http.StatusCreated, nil)
		var tok v1.CreatedAPIToken
		expires := time.Now().Add(24 * time.Hour).UTC().Format(time.RFC3339)
		decode(call(http.MethodPost, fmt.Sprintf("/service-accounts/%d/tokens", sa.ID), fmt.Sprintf(`{"name":"ci","expires_at":%q}`, expires), owner), http.StatusCreated, &tok)
		return func(r *http.Request) { r.Header.Set("Authorization", "Bearer "+tok.Token) }
	}
	gating, uploadOnly := token("gate-ci", "service_account_reader"), token("upload-ci", "service_account")

	upload := func(as func(*http.Request), format, file string) v1.Scan {
		t.Helper()
		report, err := os.ReadFile(filepath.Join("..", "importer", "parser", format, "testdata", "reports", file))
		if err != nil {
			t.Fatal(err)
		}
		ct, body := multipartBody(t,
			formField{name: "product", value: "checkout"}, formField{name: "format", value: format},
			formField{name: "asset_type", value: "repository"}, formField{name: "asset", value: "https://github.com/acme/checkout"},
			formField{name: "version", value: "main"}, formField{name: "file", file: report})
		req := httptest.NewRequest(http.MethodPost, httpapi.APIPrefix+"/scans", body)
		req.Header.Set("Content-Type", ct)
		as(req)
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		var s v1.Scan
		decode(rec, http.StatusAccepted, &s)
		deadline := time.Now().Add(30 * time.Second)
		for s.Status == "queued" || s.Status == "processing" {
			if time.Now().After(deadline) {
				t.Fatalf("scan %d still %s", s.ID, s.Status)
			}
			time.Sleep(50 * time.Millisecond)
			decode(call(http.MethodGet, fmt.Sprintf("/scans/%d", s.ID), "", as), http.StatusOK, &s)
		}
		if s.Status != "succeeded" {
			t.Fatalf("scan %d: %s %+v", s.ID, s.Status, s.Error)
		}
		return s
	}
	gate := func(as func(*http.Request), scanID int64, rules ...string) v1.GateResult {
		t.Helper()
		var res v1.GateResult
		decode(call(http.MethodGet, fmt.Sprintf("/scans/%d/gate?%s", scanID, url.Values{"rule": rules}.Encode()), "", as), http.StatusOK, &res)
		return res
	}
	activeFindings := func() []v1.Finding {
		t.Helper()
		var list v1.FindingList
		decode(call(http.MethodGet, fmt.Sprintf("/findings?product_id=%d&triage=active&limit=200", product.ID), "", lead), http.StatusOK, &list)
		return list.Items
	}

	// 1. The pipeline uploads a Trivy scan; its findings are new, so the gate fails.
	first := upload(gating, "trivy", "trivy-0.76.2-fs-demo.json")
	res := gate(gating, first.ID, "new:info", "active:info")
	if res.Passed || res.Rules[0].Count != first.Stats.Findings || res.Rules[1].Count != first.Stats.Findings || res.Version.Name != "main" {
		t.Fatalf("first gate = %+v (scan stats %+v)", res, first.Stats)
	}
	if rec := call(http.MethodGet, fmt.Sprintf("/scans/%d/gate?rule=new:info", first.ID), "", uploadOnly); rec.Code != http.StatusForbidden ||
		!strings.Contains(rec.Body.String(), "service_account_reader") {
		t.Errorf("gate without the reader role: %d %s", rec.Code, rec.Body)
	}
	if rec := call(http.MethodGet, fmt.Sprintf("/scans/%d/gate?rule=fixed:high", first.ID), "", gating); rec.Code != http.StatusUnprocessableEntity {
		t.Errorf("invalid rule: %d %s", rec.Code, rec.Body)
	}
	active := activeFindings()
	if len(active) != first.Stats.Findings || len(active) < 2 {
		t.Fatalf("active findings = %d, want %d (at least 2)", len(active), first.Stats.Findings)
	}

	// 2. The lead decides all findings but one in bulk; a stale revision conflicts.
	target, rest := active[0], active[1:]
	items := make([]string, 0, len(rest))
	for i, f := range rest {
		rev := f.TriageRevision
		if i == 0 {
			rev++ // stale
		}
		items = append(items, fmt.Sprintf(`{"id":%d,"revision":%d}`, f.ID, rev))
	}
	var bulk v1.BulkOutput
	decode(call(http.MethodPost, "/findings/bulk/decisions",
		`{"state":"false_positive","justification":"test code only","mode":"apply","items":[`+strings.Join(items, ",")+`]}`, lead), http.StatusOK, &bulk.Body)
	if bulk.Body.Counts.Applied != len(rest)-1 || bulk.Body.Counts.Conflict != 1 || bulk.Body.Results[0].Outcome != "conflict" ||
		bulk.Body.Results[0].Revision == nil || *bulk.Body.Results[0].Revision != rest[0].TriageRevision {
		t.Fatalf("bulk decide = %+v", bulk.Body)
	}
	decode(call(http.MethodPost, "/findings/bulk/decisions",
		fmt.Sprintf(`{"state":"false_positive","justification":"test code only","mode":"apply","items":[{"id":%d,"revision":%d}]}`, rest[0].ID, rest[0].TriageRevision), lead),
		http.StatusOK, &bulk.Body)
	if bulk.Body.Counts.Applied != 1 {
		t.Fatalf("retry = %+v", bulk.Body)
	}
	if rec := call(http.MethodPost, "/findings/bulk/decisions", `{"state":"duplicate","mode":"apply","items":[{"id":1,"revision":0}]}`, lead); rec.Code != http.StatusUnprocessableEntity {
		t.Errorf("bulk duplicate: %d %s", rec.Code, rec.Body)
	}

	// 3. A team member proposes for the last finding (approval required); nobody
	// approves their own proposal; the lead approves it.
	decode(call(http.MethodPost, "/findings/bulk/decisions",
		fmt.Sprintf(`{"state":"risk_accepted","justification":"fixed next sprint","expires_at":%q,"mode":"auto","items":[{"id":%d,"revision":%d}]}`,
			time.Now().Add(7*24*time.Hour).UTC().Format(time.RFC3339), target.ID, target.TriageRevision), member), http.StatusOK, &bulk.Body)
	if bulk.Body.Counts.Proposed != 1 {
		t.Fatalf("member bulk = %+v", bulk.Body)
	}
	var detail v1.FindingDetail
	decode(call(http.MethodGet, fmt.Sprintf("/findings/%d", target.ID), "", member), http.StatusOK, &detail)
	if detail.PendingProposal == nil || !detail.PendingProposal.CanWithdraw || detail.PendingProposal.CanApprove {
		t.Fatalf("pending proposal = %+v", detail.PendingProposal)
	}
	if rec := call(http.MethodPost, fmt.Sprintf("/proposals/%d/approve", detail.PendingProposal.ID), "", member); rec.Code != http.StatusForbidden {
		t.Errorf("self-approval: %d", rec.Code)
	}
	if res = gate(gating, first.ID, "active:info"); res.Passed || res.Rules[0].Count != 1 {
		t.Errorf("gate with a pending proposal = %+v", res)
	}
	decode(call(http.MethodPost, fmt.Sprintf("/proposals/%d/approve", detail.PendingProposal.ID), "", lead), http.StatusOK, &detail)
	if detail.TriageState != "risk_accepted" || len(detail.Decisions) != 1 || detail.Decisions[0].ApprovedBy == nil {
		t.Fatalf("approved = %s %+v", detail.TriageState, detail.Decisions)
	}

	// 4. Nothing is active any more: the same gate passes on a rerun.
	if res = gate(gating, first.ID, "new:info", "active:info"); !res.Passed {
		t.Errorf("gate after triage = %+v", res)
	}

	// 5. A reimport keeps every decision and brings nothing new.
	second := upload(gating, "trivy", "trivy-0.76.2-fs-demo.json")
	if second.Stats.Changes == nil || second.Stats.Changes.New != 0 || second.Stats.Changes.Unchanged != first.Stats.Findings {
		t.Errorf("reimport changes = %+v", second.Stats.Changes)
	}
	if n := len(activeFindings()); n != 0 {
		t.Errorf("active findings after reimport = %d", n)
	}
	if res = gate(gating, second.ID, "new:info", "active:info"); !res.Passed {
		t.Errorf("gate of the reimport = %+v", res)
	}

	// 6. Another tool reports new findings: new: rules of that scan fail again,
	// listing the findings.
	third := upload(gating, "sarif", "golangci-lint-2.15.0-gosec.sarif")
	res = gate(gating, third.ID, "new:info")
	if res.Passed || res.Rules[0].Count != third.Stats.Findings || len(res.Rules[0].Findings) == 0 || res.Rules[0].Findings[0].TriageState != "new" {
		t.Errorf("gate of new findings = %+v (stats %+v)", res, third.Stats)
	}

	// 7. Bulk assignment and comments, and saved filters (people only).
	active = activeFindings()
	var assignments v1.RoleAssignmentList
	decode(call(http.MethodGet, fmt.Sprintf("/role-assignments?team_id=%d&limit=200", team.ID), "", lead), http.StatusOK, &assignments)
	var memberID int64
	for _, a := range assignments.Items {
		if a.User.Username == "member" {
			memberID = a.User.ID
		}
	}
	items = items[:0]
	ids := make([]string, 0, len(active))
	for _, f := range active {
		items = append(items, fmt.Sprintf(`{"id":%d,"revision":%d}`, f.ID, f.TriageRevision))
		ids = append(ids, fmt.Sprint(f.ID))
	}
	decode(call(http.MethodPost, "/findings/bulk/assignee", fmt.Sprintf(`{"user_id":%d,"items":[%s]}`, memberID, strings.Join(items, ",")), lead), http.StatusOK, &bulk.Body)
	if bulk.Body.Counts.Applied != len(active) {
		t.Errorf("bulk assign = %+v", bulk.Body)
	}
	decode(call(http.MethodPost, "/findings/bulk/comments", `{"body":"Please fix before the release.","finding_ids":[`+strings.Join(ids, ",")+`]}`, lead), http.StatusOK, &bulk.Body)
	if bulk.Body.Counts.Applied != len(active) {
		t.Errorf("bulk comment = %+v", bulk.Body)
	}
	var saved v1.SavedFilter
	decode(call(http.MethodPost, "/saved-filters", `{"name":"Mine","query":"triage=active&assignee=me"}`, member), http.StatusCreated, &saved)
	var mine v1.FindingList
	decode(call(http.MethodGet, "/findings?"+saved.Query, "", member), http.StatusOK, &mine)
	if saved.Query != "assignee=me&triage=active" || len(mine.Items) != len(active) {
		t.Errorf("saved filter %+v lists %d findings, want %d", saved, len(mine.Items), len(active))
	}
	if rec := call(http.MethodGet, "/saved-filters", "", gating); rec.Code != http.StatusForbidden && rec.Code != http.StatusUnauthorized {
		t.Errorf("saved filters with a token: %d", rec.Code)
	}
	if rec := call(http.MethodPost, "/saved-filters", `{"name":"Mine","query":""}`, member); rec.Code != http.StatusConflict ||
		!strings.Contains(rec.Body.String(), "name_taken") {
		t.Errorf("duplicate saved filter: %d %s", rec.Code, rec.Body)
	}

	// Every step kept the summary columns and pending proposals consistent.
	verify := finding.NewService(finding.Options{DB: db, Authorizer: authz.System{}})
	if _, err := verify.Verify(ctx, func(i finding.Inconsistency) error { t.Errorf("inconsistent: %+v", i); return nil }); err != nil {
		t.Error(err)
	}
	if _, err := verify.VerifyProposals(ctx, func(i finding.ProposalInconsistency) error { t.Errorf("inconsistent: %+v", i); return nil }); err != nil {
		t.Error(err)
	}
}
