//go:build integration

package httpapi_test

import (
	"bytes"
	"compress/gzip"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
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
	"github.com/synt0x-lab/triagex/internal/importer/parser"
	"github.com/synt0x-lab/triagex/internal/platform/database/dbtest"
	"github.com/synt0x-lab/triagex/internal/platform/jobs"
	"github.com/synt0x-lab/triagex/internal/platform/storage"
)

// formField is a field of a multipart upload; file marks the report.
type formField struct {
	name, value string
	file        []byte
}

func multipartBody(t *testing.T, fields ...formField) (string, *bytes.Buffer) {
	t.Helper()
	var buf bytes.Buffer
	w := multipart.NewWriter(&buf)
	for _, f := range fields {
		if f.file != nil {
			filename := "report.json" // value names the file of file fields
			if f.value != "" {
				filename = f.value
			}
			fw, err := w.CreateFormFile(f.name, filename)
			if err != nil {
				t.Fatal(err)
			}
			_, _ = fw.Write(f.file)
			continue
		}
		_ = w.WriteField(f.name, f.value)
	}
	_ = w.Close()
	return w.FormDataContentType(), &buf
}

func gzipped(t *testing.T, data []byte) []byte {
	t.Helper()
	var buf bytes.Buffer
	zw := gzip.NewWriter(&buf)
	_, _ = zw.Write(data)
	_ = zw.Close()
	return buf.Bytes()
}

// countFindings runs the parser directly, as the reference for the scan's counts.
func countFindings(t *testing.T, format parser.Format, data []byte) int {
	t.Helper()
	p, _ := importer.Parsers().Lookup(format)
	n := 0
	if _, err := parser.Run(t.Context(), p, bytes.NewReader(data), func(parser.Finding) error { n++; return nil }); err != nil {
		t.Fatal(err)
	}
	return n
}

// TestScanUploadEndToEnd drives the production router and a job runner: a pipeline
// uploads a compressed Trivy report with its API token, the report is processed in
// the background, people download it, and permissions, validation and limits hold.
func TestScanUploadEndToEnd(t *testing.T) {
	t.Parallel()
	db := dbtest.OpenMigrated(t)
	ctx := t.Context()
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	authSvc := auth.NewService(auth.Options{DB: db, Config: config.Default().Auth, Logger: logger})
	rbac := authz.NewRBAC(access.NewAssignmentSource(db))
	system := access.NewService(access.Options{DB: db, Auth: authSvc, Authorizer: authz.System{}})
	sysCatalog := catalog.NewService(catalog.Options{DB: db, Authorizer: authz.System{}})

	storeDir := t.TempDir()
	store, err := storage.OpenLocal(storeDir)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = store.Close() })
	queue := jobs.NewQueue(db)
	const maxUpload = 1 << 20
	findings := finding.NewService(finding.Options{DB: db, Authorizer: rbac})
	scans := importer.NewService(importer.Options{
		DB: db, Authorizer: rbac, Store: store, Queue: queue, Logger: logger, Findings: findings,
		Limits: importer.Limits{MaxUploadSize: maxUpload, MaxReportSize: 64 << 20, MaxFindingsPerScan: 100_000},
	})
	runner := jobs.NewRunner(queue, jobs.Config{Workers: 2, PollInterval: 50 * time.Millisecond, Lease: time.Minute, Logger: logger}, scans.JobHandlers())
	runner.Start(ctx)
	t.Cleanup(func() {
		stopCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = runner.Stop(stopCtx)
	})

	h, _, err := httpapi.NewRouter(httpapi.Options{
		Logger:   logger,
		Auth:     authSvc,
		Cookie:   v1.SessionCookie{Secure: true},
		Catalog:  catalog.NewService(catalog.Options{DB: db, Authorizer: rbac}),
		Access:   access.NewService(access.Options{DB: db, Auth: authSvc, Authorizer: rbac}),
		AuditLog: auditlog.NewService(db, rbac),
		Scans:    scans,
		Findings: findings,
		Upload:   v1.UploadConfig{Timeout: time.Minute, MaxSize: maxUpload},
	})
	if err != nil {
		t.Fatal(err)
	}

	team, _ := sysCatalog.CreateTeam(ctx, catalog.TeamInput{Slug: "payments", Name: "Payments"})
	otherTeam, _ := sysCatalog.CreateTeam(ctx, catalog.TeamInput{Slug: "identity", Name: "Identity"})
	product, _ := sysCatalog.CreateProduct(ctx, catalog.ProductInput{TeamID: team.ID, Slug: "checkout", Name: "Checkout"})
	archivedProduct, _ := sysCatalog.CreateProduct(ctx, catalog.ProductInput{TeamID: team.ID, Slug: "legacy", Name: "Legacy"})
	archived := true
	if _, err := sysCatalog.UpdateProduct(ctx, archivedProduct.ID, catalog.ProductPatch{Archived: &archived}); err != nil {
		t.Fatal(err)
	}
	otherProduct, _ := sysCatalog.CreateProduct(ctx, catalog.ProductInput{TeamID: otherTeam.ID, Slug: "login", Name: "Login"})

	for _, u := range []struct {
		name  string
		role  authz.Role
		scope authz.Scope
	}{
		{"owner", authz.RoleTeamOwner, authz.TeamScope(team.ID)},
		{"member", authz.RoleTeamMember, authz.TeamScope(team.ID)},
		{"viewer", authz.RoleTeamViewer, authz.TeamScope(team.ID)},
		{"analyst", authz.RoleSecurityAnalyst, authz.TeamScope(team.ID)},
		{"lead", authz.RoleSecurityLead, authz.GlobalScope},
		{"admin", authz.RoleInstanceAdmin, authz.GlobalScope},
		{"outsider", "", authz.Scope{}},
	} {
		created, err := authSvc.CreateUser(ctx, auth.NewUser{Username: u.name, DisplayName: u.name, Password: password})
		if err != nil {
			t.Fatal(err)
		}
		if u.role != "" {
			if _, err := system.Grant(ctx, access.AssignmentInput{UserID: created.ID, Role: u.role, Scope: u.scope}); err != nil {
				t.Fatal(err)
			}
		}
	}

	call := func(method, path string, body io.Reader, contentType string, prepare func(*http.Request)) *httptest.ResponseRecorder {
		t.Helper()
		if body == nil {
			body = http.NoBody
		}
		req := httptest.NewRequest(method, httpapi.APIPrefix+path, body)
		if contentType != "" {
			req.Header.Set("Content-Type", contentType)
		}
		if prepare != nil {
			prepare(req)
		}
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		return rec
	}
	jsonCall := func(method, path, body string, prepare func(*http.Request)) *httptest.ResponseRecorder {
		t.Helper()
		var r io.Reader
		if body != "" {
			r = strings.NewReader(body)
		}
		return call(method, path, r, "application/json", prepare)
	}
	login := func(username string) func(*http.Request) {
		t.Helper()
		rec := jsonCall(http.MethodPost, "/auth/login", fmt.Sprintf(`{"username":%q,"password":%q}`, username, password), nil)
		if rec.Code != http.StatusOK {
			t.Fatalf("login %s: %d %s", username, rec.Code, rec.Body)
		}
		cookie := rec.Result().Cookies()[0]
		return func(r *http.Request) { r.AddCookie(cookie) }
	}
	owner, member, viewer, admin, outsider := login("owner"), login("member"), login("viewer"), login("admin"), login("outsider")
	analyst, lead := login("analyst"), login("lead")

	// A team service account with a token, scoped to the product.
	rec := jsonCall(http.MethodPost, "/service-accounts", fmt.Sprintf(`{"username":"payments-ci","display_name":"CI","team_id":%d}`, team.ID), owner)
	var sa v1.ServiceAccount
	_ = json.Unmarshal(rec.Body.Bytes(), &sa)
	if rec = jsonCall(http.MethodPost, "/role-assignments",
		fmt.Sprintf(`{"user_id":%d,"role":"service_account","scope_type":"product","scope_id":%d}`, sa.ID, product.ID), owner); rec.Code != http.StatusCreated {
		t.Fatalf("grant: %d %s", rec.Code, rec.Body)
	}
	expires := time.Now().Add(24 * time.Hour).UTC().Format(time.RFC3339)
	rec = jsonCall(http.MethodPost, fmt.Sprintf("/service-accounts/%d/tokens", sa.ID), fmt.Sprintf(`{"name":"ci","expires_at":%q}`, expires), owner)
	var tok v1.CreatedAPIToken
	_ = json.Unmarshal(rec.Body.Bytes(), &tok)
	pipeline := func(r *http.Request) { r.Header.Set("Authorization", "Bearer "+tok.Token) }

	upload := func(prepare func(*http.Request), fields ...formField) *httptest.ResponseRecorder {
		t.Helper()
		ct, body := multipartBody(t, fields...)
		return call(http.MethodPost, "/scans", body, ct, prepare)
	}
	decodeScan := func(rec *httptest.ResponseRecorder) v1.Scan {
		t.Helper()
		var s v1.Scan
		if err := json.Unmarshal(rec.Body.Bytes(), &s); err != nil {
			t.Fatalf("decoding scan: %v (%s)", err, rec.Body)
		}
		return s
	}
	waitFor := func(id int64, status string, as func(*http.Request)) v1.Scan {
		t.Helper()
		deadline := time.Now().Add(20 * time.Second)
		for {
			rec := jsonCall(http.MethodGet, fmt.Sprintf("/scans/%d", id), "", as)
			if rec.Code != http.StatusOK {
				t.Fatalf("get scan %d: %d %s", id, rec.Code, rec.Body)
			}
			s := decodeScan(rec)
			if s.Status == status {
				return s
			}
			if time.Now().After(deadline) {
				t.Fatalf("scan %d: status %s (%+v), want %s", id, s.Status, s.Error, status)
			}
			time.Sleep(50 * time.Millisecond)
		}
	}

	// 1. The pipeline uploads a gzip-compressed Trivy report.
	report, err := os.ReadFile(filepath.Join("..", "importer", "parser", "trivy", "testdata", "reports", "trivy-0.76.2-fs-demo.json"))
	if err != nil {
		t.Fatal(err)
	}
	compressed := gzipped(t, report)
	rec = upload(pipeline,
		formField{name: "product", value: "checkout"},
		formField{name: "format", value: "trivy"},
		formField{name: "asset_type", value: "repository"},
		formField{name: "asset", value: "https://ci-user:secret@GitHub.com/Acme/Checkout.git"},
		formField{name: "version", value: "main"},
		formField{name: "version_kind", value: "branch"},
		formField{name: "file", file: compressed},
	)
	if rec.Code != http.StatusAccepted {
		t.Fatalf("upload: %d %s", rec.Code, rec.Body)
	}
	queued := decodeScan(rec)
	if rec.Header().Get("Location") != fmt.Sprintf("/api/v1/scans/%d", queued.ID) || queued.Status != "queued" ||
		!queued.Report.Compressed || queued.Report.Size != int64(len(compressed)) || len(queued.Report.SHA256) != 64 ||
		queued.Uploader.ID != sa.ID || queued.Uploader.TokenID != tok.ID || queued.Product.Slug != "checkout" ||
		queued.Requested.Asset != "github.com/acme/checkout" || queued.Requested.Version != "main" || !queued.CloseMissing {
		t.Errorf("queued scan = %+v (Location %q)", queued, rec.Header().Get("Location"))
	}

	// 2. The pipeline polls until the scan is processed.
	done := waitFor(queued.ID, "succeeded", pipeline)
	want := countFindings(t, parser.FormatTrivy, report)
	if done.Stats == nil || done.Stats.Findings != want || want == 0 || done.Tool == nil || done.Tool.Name != "Trivy" ||
		done.StartedAt == nil || done.FinishedAt == nil || done.Error != nil {
		t.Fatalf("processed scan = %+v, stats %+v, want %d findings", done, done.Stats, want)
	}
	sev := done.Stats.BySeverity
	if sev.Critical+sev.High+sev.Medium+sev.Low+sev.Info+sev.Unknown != want {
		t.Errorf("severity counts %+v do not add up to %d", sev, want)
	}

	// 3. Reports: the demo report contains secrets, so only security roles
	// download it; the member gets a reason, viewers and pipelines read no reports.
	if done.Report.ContainsSecrets == nil || !*done.Report.ContainsSecrets || done.Stats.ByKind.Secret == 0 {
		t.Errorf("report secrets = %v, %d secret findings; want true", done.Report.ContainsSecrets, done.Stats.ByKind.Secret)
	}
	for _, tc := range []struct {
		name   string
		as     func(*http.Request)
		code   int
		reason string
	}{
		{"pipeline", pipeline, http.StatusForbidden, ""},
		{"viewer", viewer, http.StatusForbidden, ""},
		{"member", member, http.StatusForbidden, importer.ReasonContainsSecrets},
		{"owner", owner, http.StatusForbidden, importer.ReasonContainsSecrets},
	} {
		rec = jsonCall(http.MethodGet, fmt.Sprintf("/scans/%d/report", queued.ID), "", tc.as)
		hasReason := strings.Contains(rec.Body.String(), `"reason":"`+importer.ReasonContainsSecrets+`"`)
		if rec.Code != tc.code || hasReason != (tc.reason != "") {
			t.Errorf("download as %s: %d %s, want %d with reason %q", tc.name, rec.Code, rec.Body, tc.code, tc.reason)
		}
	}
	rec = jsonCall(http.MethodGet, fmt.Sprintf("/scans/%d/report", queued.ID), "", analyst)
	if rec.Code != http.StatusOK || !bytes.Equal(rec.Body.Bytes(), compressed) ||
		rec.Header().Get("Content-Type") != "application/gzip" ||
		rec.Header().Get("Content-Disposition") != fmt.Sprintf(`attachment; filename=scan-%d.json.gz`, queued.ID) {
		t.Errorf("download as analyst: %d %v (%d bytes)", rec.Code, rec.Header(), rec.Body.Len())
	}

	// 4. An invalid report fails with a stable code and no report content.
	rec = upload(member,
		formField{name: "product", value: fmt.Sprint(product.ID)},
		formField{name: "format", value: "sarif"},
		formField{name: "close_missing", value: "false"},
		formField{name: "file", file: []byte(`{"version": "2.1.0", "runs": [ {"secret-token-123"`)},
	)
	if rec.Code != http.StatusAccepted {
		t.Fatalf("upload invalid: %d %s", rec.Code, rec.Body)
	}
	failed := waitFor(decodeScan(rec).ID, "failed", member)
	if failed.Error == nil || failed.Error.Code != "invalid_json" || strings.Contains(failed.Error.Message, "secret") ||
		failed.Stats != nil || failed.CloseMissing || failed.Report.ContainsSecrets != nil {
		t.Errorf("failed scan = %+v, error %+v", failed, failed.Error)
	}
	// Its content is unknown, so it counts as sensitive, also for its uploader.
	if rec = jsonCall(http.MethodGet, fmt.Sprintf("/scans/%d/report", failed.ID), "", member); rec.Code != http.StatusForbidden ||
		!strings.Contains(rec.Body.String(), `"reason":"contains_secrets"`) {
		t.Errorf("download of an unknown report as member: %d %s", rec.Code, rec.Body)
	}

	// 5. Permissions.
	valid := []formField{{name: "product", value: "checkout"}, {name: "format", value: "trivy"}, {name: "file", file: report}}
	for _, tc := range []struct {
		name string
		as   func(*http.Request)
		code int
	}{
		{"viewer", viewer, http.StatusForbidden},
		{"admin", admin, http.StatusForbidden}, // sees the catalog, not scans
		{"outsider", outsider, http.StatusNotFound},
		{"anonymous", nil, http.StatusUnauthorized},
	} {
		if rec = upload(tc.as, valid...); rec.Code != tc.code {
			t.Errorf("upload as %s: %d, want %d (%s)", tc.name, rec.Code, tc.code, rec.Body)
		}
	}
	if rec = upload(pipeline, formField{name: "product", value: "login"}, formField{name: "format", value: "trivy"},
		formField{name: "file", file: report}); rec.Code != http.StatusNotFound {
		t.Errorf("upload to another team's product: %d, want 404", rec.Code)
	}
	_ = otherProduct
	if rec = upload(member, formField{name: "product", value: "legacy"}, formField{name: "format", value: "trivy"},
		formField{name: "file", file: report}); rec.Code != http.StatusConflict || !strings.Contains(rec.Body.String(), `"reason":"archived"`) {
		t.Errorf("upload to archived product: %d %s", rec.Code, rec.Body)
	}
	if rec = jsonCall(http.MethodGet, fmt.Sprintf("/scans/%d", queued.ID), "", admin); rec.Code != http.StatusNotFound {
		t.Errorf("get scan as admin: %d, want 404", rec.Code)
	}

	// 6. Validation and limits; nothing is stored for rejected uploads.
	for _, tc := range []struct {
		name   string
		fields []formField
		code   int
	}{
		{"field after file", []formField{valid[0], valid[1], valid[2], {name: "version", value: "main"}}, http.StatusUnprocessableEntity},
		{"unknown field", []formField{valid[0], {name: "fromat", value: "trivy"}, valid[2]}, http.StatusUnprocessableEntity},
		{"missing file", valid[:2], http.StatusUnprocessableEntity},
		{"unknown format", []formField{valid[0], {name: "format", value: "openvas"}, valid[2]}, http.StatusUnprocessableEntity},
		{"asset without type", []formField{valid[0], valid[1], {name: "asset", value: "x"}, valid[2]}, http.StatusUnprocessableEntity},
		{"empty file", []formField{valid[0], valid[1], {name: "file", file: []byte{}}}, http.StatusUnprocessableEntity},
		{"too large", []formField{valid[0], valid[1], {name: "file", file: bytes.Repeat([]byte(" "), maxUpload+1)}}, http.StatusRequestEntityTooLarge},
	} {
		if rec = upload(member, tc.fields...); rec.Code != tc.code {
			t.Errorf("%s: %d, want %d (%s)", tc.name, rec.Code, tc.code, rec.Body)
		}
	}
	if rec = call(http.MethodPost, "/scans", strings.NewReader(`{}`), "application/json", member); rec.Code != http.StatusUnsupportedMediaType {
		t.Errorf("JSON body: %d, want 415", rec.Code)
	}
	files := 0
	_ = filepath.WalkDir(storeDir, func(_ string, d os.DirEntry, _ error) error {
		if d != nil && !d.IsDir() {
			files++
		}
		return nil
	})
	if files != 2 {
		t.Errorf("storage holds %d files, want 2 (the accepted uploads)", files)
	}

	// 7. Lists.
	rec = jsonCall(http.MethodGet, "/scans", "", member)
	var list v1.ScanList
	_ = json.Unmarshal(rec.Body.Bytes(), &list)
	if rec.Code != http.StatusOK || len(list.Items) != 2 || list.Items[0].ID != failed.ID || list.Items[1].ID != queued.ID {
		t.Errorf("list as member: %d %s", rec.Code, rec.Body)
	}
	rec = jsonCall(http.MethodGet, "/scans?status=failed&limit=1", "", member)
	_ = json.Unmarshal(rec.Body.Bytes(), &list)
	if len(list.Items) != 1 || list.Items[0].ID != failed.ID || list.NextCursor != "" {
		t.Errorf("failed scans: %s", rec.Body)
	}
	rec = jsonCall(http.MethodGet, "/scans?limit=1", "", member)
	_ = json.Unmarshal(rec.Body.Bytes(), &list)
	if len(list.Items) != 1 || list.NextCursor == "" {
		t.Fatalf("first page: %s", rec.Body)
	}
	rec = jsonCall(http.MethodGet, "/scans?limit=1&cursor="+list.NextCursor, "", member)
	_ = json.Unmarshal(rec.Body.Bytes(), &list)
	if len(list.Items) != 1 || list.Items[0].ID != queued.ID {
		t.Errorf("second page: %s", rec.Body)
	}
	rec = jsonCall(http.MethodGet, "/scans", "", admin)
	_ = json.Unmarshal(rec.Body.Bytes(), &list)
	if rec.Code != http.StatusOK || len(list.Items) != 0 {
		t.Errorf("list as admin: %d %s", rec.Code, rec.Body)
	}

	// 8. Uploads and downloads are audited.
	rec = jsonCall(http.MethodGet, "/audit-events?category=scan", "", admin)
	var events v1.AuditEventList
	_ = json.Unmarshal(rec.Body.Bytes(), &events)
	actions := make([]string, 0, len(events.Items))
	for _, e := range events.Items {
		actions = append(actions, e.Action+":"+e.Actor.Name)
	}
	if got := strings.Join(actions, ","); got != "scan.upload:member,scan.report_download:analyst,scan.upload:payments-ci" {
		t.Errorf("scan events = %s", got)
	}
	if events.Items[2].Actor.TokenID != tok.ID {
		t.Errorf("upload event token = %d, want %d", events.Items[2].Actor.TokenID, tok.ID)
	}
	if events.Items[1].Details["sensitive"] != true {
		t.Errorf("download event details = %v, want sensitive", events.Items[1].Details)
	}

	// 9. A report without secrets: members download it, viewers still do not.
	gosec, err := os.ReadFile(filepath.Join("..", "importer", "parser", "sarif", "testdata", "reports", "golangci-lint-2.15.0-gosec.sarif"))
	if err != nil {
		t.Fatal(err)
	}
	rec = upload(member,
		formField{name: "product", value: "checkout"},
		formField{name: "format", value: "sarif"},
		formField{name: "asset_type", value: "repository"},
		formField{name: "asset", value: "https://github.com/acme/checkout"},
		formField{name: "file", file: gosec},
	)
	if rec.Code != http.StatusAccepted {
		t.Fatalf("upload clean: %d %s", rec.Code, rec.Body)
	}
	clean := waitFor(decodeScan(rec).ID, "succeeded", member)
	if clean.Report.ContainsSecrets == nil || *clean.Report.ContainsSecrets {
		t.Errorf("clean report secrets = %v, want false", clean.Report.ContainsSecrets)
	}
	// People upload partial scans by default.
	if clean.CloseMissing {
		t.Error("a member's upload without close_missing is a full scan")
	}
	if rec = jsonCall(http.MethodGet, fmt.Sprintf("/scans/%d/report", clean.ID), "", member); rec.Code != http.StatusOK || !bytes.Equal(rec.Body.Bytes(), gosec) {
		t.Errorf("download of a clean report as member: %d", rec.Code)
	}
	if rec = jsonCall(http.MethodGet, fmt.Sprintf("/scans/%d/report", clean.ID), "", viewer); rec.Code != http.StatusForbidden ||
		strings.Contains(rec.Body.String(), "contains_secrets") {
		t.Errorf("download of a clean report as viewer: %d %s", rec.Code, rec.Body)
	}

	// 10. Unusual mitigations are held. An empty Trivy report of the same
	// version would close every Trivy finding at once.
	empty := []byte(`{"SchemaVersion": 2, "ArtifactName": ".", "ArtifactType": "filesystem", "Results": []}`)
	trivyScan := func(as func(*http.Request), extra ...formField) v1.Scan {
		t.Helper()
		fields := append([]formField{
			{name: "product", value: "checkout"},
			{name: "format", value: "trivy"},
			{name: "asset_type", value: "repository"},
			{name: "asset", value: "https://github.com/acme/checkout"},
			{name: "version", value: "main"},
		}, extra...)
		rec := upload(as, fields...)
		if rec.Code != http.StatusAccepted {
			t.Fatalf("upload: %d %s", rec.Code, rec.Body)
		}
		return waitFor(decodeScan(rec).ID, "succeeded", as)
	}
	// People need finding.triage for a full scan; the member gets a reason.
	rec = upload(member, formField{name: "product", value: "checkout"}, formField{name: "format", value: "trivy"},
		formField{name: "close_missing", value: "true"}, formField{name: "file", file: empty})
	if rec.Code != http.StatusForbidden || !strings.Contains(rec.Body.String(), `"reason":"full_scan"`) {
		t.Errorf("full scan by a member: %d %s", rec.Code, rec.Body)
	}

	held := trivyScan(pipeline, formField{name: "file", file: empty})
	if held.Held == nil || held.Held.Status != "held" || held.Held.Count < 10 || held.Stats.Changes == nil ||
		held.Stats.Changes.Held != held.Held.Count || held.Stats.Changes.Mitigated != 0 || held.Uploader.TokenName != "ci" {
		t.Fatalf("held scan = %+v (held %+v, changes %+v)", held, held.Held, held.Stats.Changes)
	}
	gate := func(id int64) v1.GateResult {
		t.Helper()
		rec := jsonCall(http.MethodGet, fmt.Sprintf("/scans/%d/gate?rule=new:critical", id), "", analyst)
		var g v1.GateResult
		if err := json.Unmarshal(rec.Body.Bytes(), &g); rec.Code != http.StatusOK || err != nil {
			t.Fatalf("gate of scan %d: %d %s", id, rec.Code, rec.Body)
		}
		return g
	}
	if g := gate(held.ID); g.Passed || g.Held == nil || g.Held.Status != "held" {
		t.Errorf("gate of a held scan = %+v", g)
	}
	rec = jsonCall(http.MethodGet, fmt.Sprintf("/scans/%d/mitigations?view=held&limit=200", held.ID), "", member)
	var mitigations v1.ScanMitigationList
	_ = json.Unmarshal(rec.Body.Bytes(), &mitigations)
	if rec.Code != http.StatusOK || len(mitigations.Items) != held.Held.Count || mitigations.Items[0].Status != "open" {
		t.Errorf("held findings: %d %s", rec.Code, rec.Body)
	}
	rec = jsonCall(http.MethodGet, "/scans?held=held", "", member)
	_ = json.Unmarshal(rec.Body.Bytes(), &list)
	if len(list.Items) != 1 || list.Items[0].ID != held.ID {
		t.Errorf("scans waiting for confirmation: %s", rec.Body)
	}
	confirmURL := fmt.Sprintf("/scans/%d/held-mitigations/confirm", held.ID)
	for _, tc := range []struct {
		name string
		as   func(*http.Request)
		code int
	}{
		{"pipeline", pipeline, http.StatusForbidden}, // the uploader, and without permission
		{"member", member, http.StatusForbidden},
		{"owner", owner, http.StatusForbidden},
		{"outsider", outsider, http.StatusNotFound},
	} {
		if rec = jsonCall(http.MethodPost, confirmURL, "", tc.as); rec.Code != tc.code {
			t.Errorf("confirm as %s: %d, want %d (%s)", tc.name, rec.Code, tc.code, rec.Body)
		}
	}
	rec = jsonCall(http.MethodPost, confirmURL, "", analyst)
	confirmed := decodeScan(rec)
	if rec.Code != http.StatusOK || confirmed.Held == nil || confirmed.Held.Status != "confirmed" ||
		confirmed.Held.ResolvedBy == nil || confirmed.Held.ResolvedBy.Username != "analyst" || confirmed.Held.ResolvedAt == nil {
		t.Fatalf("confirm as analyst: %d %s", rec.Code, rec.Body)
	}
	if rec = jsonCall(http.MethodPost, confirmURL, "", analyst); rec.Code != http.StatusConflict ||
		!strings.Contains(rec.Body.String(), `"reason":"not_held"`) {
		t.Errorf("second confirmation: %d %s", rec.Code, rec.Body)
	}
	rec = jsonCall(http.MethodGet, fmt.Sprintf("/scans/%d/mitigations", held.ID), "", member)
	_ = json.Unmarshal(rec.Body.Bytes(), &mitigations)
	if len(mitigations.Items) != held.Held.Count || mitigations.Items[0].Status != "mitigated" ||
		mitigations.Items[0].ConfirmedBy == nil || mitigations.Items[0].ConfirmedBy.Username != "analyst" {
		t.Errorf("mitigated by the confirmed scan: %s", rec.Body)
	}
	if g := gate(held.ID); !g.Passed || g.Held == nil || g.Held.Status != "confirmed" {
		t.Errorf("gate of a confirmed scan = %+v", g)
	}

	// The findings come back; an analyst's empty full scan is held again, and the
	// analyst may not confirm their own upload. The lead discards it.
	if back := trivyScan(pipeline, formField{name: "file", file: report}); back.Stats.Changes.Reopened != held.Held.Count {
		t.Errorf("reimport: %+v", back.Stats.Changes)
	}
	own := trivyScan(analyst, formField{name: "close_missing", value: "true"}, formField{name: "file", file: empty})
	if own.Held == nil || own.Held.Status != "held" {
		t.Fatalf("analyst's empty scan: %+v", own.Held)
	}
	if rec = jsonCall(http.MethodPost, fmt.Sprintf("/scans/%d/held-mitigations/confirm", own.ID), "", analyst); rec.Code != http.StatusForbidden ||
		!strings.Contains(rec.Body.String(), `"reason":"own_upload"`) {
		t.Errorf("confirming one's own upload: %d %s", rec.Code, rec.Body)
	}
	rec = jsonCall(http.MethodPost, fmt.Sprintf("/scans/%d/held-mitigations/discard", own.ID), "", lead)
	if discarded := decodeScan(rec); rec.Code != http.StatusOK || discarded.Held == nil || discarded.Held.Status != "discarded" {
		t.Errorf("discard as lead: %d %s", rec.Code, rec.Body)
	}
	if g := gate(own.ID); g.Passed || g.Held == nil || g.Held.Status != "discarded" {
		t.Errorf("gate of a discarded scan = %+v", g)
	}
	// The processing job records the hold (the uploader is in its details).
	rec = jsonCall(http.MethodGet, "/audit-events?category=scan&limit=5", "", admin)
	_ = json.Unmarshal(rec.Body.Bytes(), &events)
	actions = actions[:0]
	for _, e := range events.Items {
		if strings.HasPrefix(e.Action, "scan.mitigations_") {
			actions = append(actions, e.Action+":"+e.Actor.Name)
		}
	}
	if got := strings.Join(actions, ","); got != "scan.mitigations_discard:lead,scan.mitigations_held:system,scan.mitigations_confirm:analyst" {
		t.Errorf("hold events = %s", got)
	}
}
