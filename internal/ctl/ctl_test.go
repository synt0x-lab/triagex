package ctl

import (
	"bytes"
	"cmp"
	"compress/gzip"
	"encoding/json"
	"errors"
	"io"
	"mime"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func init() {
	pollStart, pollMax = 5*time.Millisecond, 10*time.Millisecond
	retryBackoff = func(int) time.Duration { return 0 }
}

// upload is a request received by the fake server.
type upload struct {
	fields   map[string]string
	order    []string
	file     []byte
	filename string
	auth     string
}

// fakeServer answers uploads with scan 7 and then reports the given statuses.
type fakeServer struct {
	t        *testing.T
	mu       sync.Mutex
	uploads  []upload
	statuses []string // returned by successive GETs; the last one repeats
	gets     atomic.Int32
	// uploadStatus overrides the answer to uploads (e.g. 503).
	uploadStatus []int
	// gatePassed is the verdict of gate requests; gateStatus overrides successive
	// answers (e.g. 503); gateRules records the rules of each gate request.
	gatePassed bool
	// held makes the scan's mitigations held: the rules pass, the gate fails.
	held       bool
	gateStatus []int
	gateRules  [][]string
	// gateQueries records the query of each gate request.
	gateQueries []url.Values
	// intel is the KEV and EPSS data of kev and epss>= rules: "" applied and current,
	// "missing" or "stale"; riskPending marks risk rules of older findings.
	intel       string
	riskPending bool
	// remediationStatus overrides the answer to remediation requests (e.g. 403).
	remediationStatus int
	remediations      atomic.Int32
}

func (s *fakeServer) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	switch {
	case r.Method == http.MethodPost && r.URL.Path == "/api/v1/scans":
		s.mu.Lock()
		n := len(s.uploads)
		s.mu.Unlock()
		u := upload{fields: map[string]string{}, auth: r.Header.Get("Authorization")}
		_, params, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
		if err != nil {
			s.t.Error(err)
			return
		}
		mr := multipart.NewReader(r.Body, params["boundary"])
		for {
			p, err := mr.NextPart()
			if err != nil {
				break
			}
			data, _ := io.ReadAll(p)
			u.order = append(u.order, p.FormName())
			if p.FormName() == "file" {
				u.file, u.filename = data, p.FileName()
			} else {
				u.fields[p.FormName()] = string(data)
			}
		}
		s.mu.Lock()
		s.uploads = append(s.uploads, u)
		s.mu.Unlock()
		if n < len(s.uploadStatus) && s.uploadStatus[n] != http.StatusAccepted {
			problem(w, s.uploadStatus[n])
			return
		}
		w.WriteHeader(http.StatusAccepted)
		_, _ = io.WriteString(w, scanJSON("queued", false))
	case r.Method == http.MethodGet && r.URL.Path == "/api/v1/scans/7/gate":
		s.mu.Lock()
		n := len(s.gateRules)
		s.gateRules = append(s.gateRules, r.URL.Query()["rule"])
		s.gateQueries = append(s.gateQueries, r.URL.Query())
		s.mu.Unlock()
		if n < len(s.gateStatus) && s.gateStatus[n] != http.StatusOK {
			problem(w, s.gateStatus[n])
			return
		}
		_, _ = io.WriteString(w, gateJSON(s.gatePassed, s.held, r.URL.Query()["rule"], r.URL.Query().Get("baseline"), s.intel, s.riskPending))
	case r.Method == http.MethodGet && r.URL.Path == "/api/v1/versions/3/remediation":
		s.remediations.Add(1)
		if s.remediationStatus != 0 {
			problem(w, s.remediationStatus)
			return
		}
		_, _ = io.WriteString(w, `{"groups": [{"package": "pkg:deb/debian/xz-utils", "installed_version": "5.6.0", "fixed_versions": ["5.6.1+really5.4.5-1"], "findings": 3, "assets": 1, "by_severity": {"critical": 1, "high": 2, "bogus": 9}}], "truncated": false, "totals": {"available": 3, "none": 0, "unknown": 0}}`)
	case r.Method == http.MethodGet && r.URL.Path == "/api/v1/scans/7":
		i := int(s.gets.Add(1)) - 1
		status := s.statuses[min(i, len(s.statuses)-1)]
		_, _ = io.WriteString(w, scanJSON(status, s.held))
	default:
		problem(w, http.StatusNotFound)
	}
}

func problem(w http.ResponseWriter, status int) {
	w.Header().Set("Content-Type", "application/problem+json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(map[string]any{ //nolint:errchkjson // test fixture
		"title": http.StatusText(status), "status": status,
		"errors": []map[string]any{{"message": "is required", "location": "body.product"}},
	})
}

func scanJSON(status string, held bool) string {
	s := map[string]any{
		"id": 7, "format": "sarif", "status": status,
		"product": map[string]any{"id": 1, "slug": "checkout", "name": "Checkout"},
	}
	switch status {
	case statusSucceeded, statusSuperseded:
		s["asset"] = map[string]any{"type": "repository", "name": "github.com/acme/app"}
		s["version"] = map[string]any{"name": "main"}
		s["stats"] = map[string]any{
			"findings": 12, "by_severity": map[string]int{"high": 2, "critical": 1, "low": 9},
			"changes": map[string]int{"new": 3, "unchanged": 8, "reopened": 1, "mitigated": 4},
		}
		if held {
			s["stats"].(map[string]any)["changes"] = map[string]int{"unchanged": 8, "held": 14}
			s["held"] = map[string]any{"status": "held", "count": 14}
		}
	case statusFailed:
		s["error"] = map[string]any{"code": "invalid_json", "message": "unexpected end of input at byte 12"}
	}
	b, _ := json.Marshal(s) //nolint:errchkjson // test fixture
	return string(b)
}

// gateJSON is a gate result in which the first rule fails unless passed; a held
// scan fails with passing rules. Introduced rules add the baseline (default: main),
// which the grype tool never scanned.
func gateJSON(passed, held bool, rules []string, baseline, intel string, riskPending bool) string {
	res := map[string]any{"scan_id": 7, "scan_status": "succeeded", "version": map[string]any{"id": 3, "name": "feature/x"}, "passed": passed && !held}
	if held {
		res["held"] = map[string]any{"status": "held", "count": 14}
	}
	if slices.ContainsFunc(rules, func(r string) bool { return strings.HasPrefix(r, "introduced:") }) {
		res["baseline"] = map[string]any{
			"version": map[string]any{"id": 1, "name": cmp.Or(baseline, "main")}, "default": baseline == "",
			"same_version": false, "scanned": true,
			"unscanned_tools": []any{map[string]any{"format": "sarif", "tool": "grype"}},
		}
	}
	out := make([]map[string]any, 0, len(rules))
	for i, rule := range rules {
		rr := map[string]any{"rule": rule, "passed": true, "count": 0, "findings": []any{}}
		if i == 0 && !passed && !held {
			rr["passed"], rr["count"] = false, 23
			rr["findings"] = []any{map[string]any{
				"id": 42, "title": "xz backdoor", "severity": "critical", "triage_state": "new",
				"vulnerability_id": "CVE-2024-3094", "package": "pkg:deb/debian/xz-utils",
			}}
		}
		kind, selector, _ := strings.Cut(rule, ":")
		switch {
		case selector == "kev" || strings.HasPrefix(selector, "epss>="):
			name := "kev"
			if selector != "kev" {
				name = "epss"
			}
			rr["intel"] = map[string]any{"kind": name, "loaded": intel != "missing", "stale": intel == "stale"}
			if intel != "missing" {
				rr["intel"].(map[string]any)["file_date"] = "2026-11-02T00:00:00Z"
			} else {
				rr["passed"], res["passed"] = false, false
			}
		case strings.HasPrefix(selector, "risk>=") || strings.HasPrefix(selector, "p"):
			rr["risk_pending"] = riskPending && kind != "new"
		}
		out = append(out, rr)
	}
	res["rules"] = out
	b, _ := json.Marshal(res) //nolint:errchkjson // test fixture
	return string(b)
}

type result struct {
	code           int
	stdout, stderr string
	err            error
}

func run(t *testing.T, srv *fakeServer, env map[string]string, args ...string) result {
	t.Helper()
	ts := httptest.NewServer(srv)
	t.Cleanup(ts.Close)
	vars := map[string]string{"TRIAGEX_URL": ts.URL, "TRIAGEX_TOKEN": "tgx_secret"}
	for k, v := range env {
		vars[k] = v
	}
	var stdout, stderr bytes.Buffer
	err := Execute(t.Context(), args, Env{Stdout: &stdout, Stderr: &stderr, Getenv: func(k string) string { return vars[k] }})
	return result{code: ExitCode(err), stdout: stdout.String(), stderr: stderr.String(), err: err}
}

func reportFile(t *testing.T, content []byte) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "report.sarif")
	if err := os.WriteFile(path, content, 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func gunzip(t *testing.T, b []byte) []byte {
	t.Helper()
	zr, err := gzip.NewReader(bytes.NewReader(b))
	if err != nil {
		t.Fatal(err)
	}
	out, err := io.ReadAll(zr)
	if err != nil {
		t.Fatal(err)
	}
	return out
}

func TestUploadAndWait(t *testing.T) {
	srv := &fakeServer{t: t, statuses: []string{"processing", "succeeded"}}
	report := []byte(`{"version": "2.1.0", "runs": []}`)
	r := run(t, srv, nil, "scan", "upload", "--product", "checkout", "--format", "sarif",
		"--asset-type", "repository", "--asset", "https://github.com/acme/app", "--partial", "--wait", reportFile(t, report))
	if r.code != ExitOK {
		t.Fatalf("exit %d: %v\n%s", r.code, r.err, r.stderr)
	}
	u := srv.uploads[0]
	if u.auth != "Bearer tgx_secret" {
		t.Errorf("Authorization = %q", u.auth)
	}
	want := map[string]string{
		"product": "checkout", "format": "sarif", "asset_type": "repository",
		"asset": "https://github.com/acme/app", "close_missing": "false",
	}
	for k, v := range want {
		if u.fields[k] != v {
			t.Errorf("field %s = %q, want %q", k, u.fields[k], v)
		}
	}
	if u.order[len(u.order)-1] != "file" || len(u.fields) != len(want) {
		t.Errorf("parts = %v; the file must come last and empty fields are omitted", u.order)
	}
	if !bytes.Equal(gunzip(t, u.file), report) || u.filename != "report.gz" {
		t.Errorf("file %q was not gzip-compressed on the fly", u.filename)
	}
	for _, s := range []string{
		"Scan 7 (sarif, product checkout): succeeded – repository github.com/acme/app @ main",
		"12 findings (1 critical, 2 high, 9 low); 3 new, 8 unchanged, 1 reopened, 4 mitigated",
		"/scans/7",
	} {
		if !strings.Contains(r.stdout, s) {
			t.Errorf("output lacks %q:\n%s", s, r.stdout)
		}
	}
	if !strings.Contains(r.stderr, "scan 7: processing") {
		t.Errorf("no progress on stderr:\n%s", r.stderr)
	}
}

func TestUploadKeepsGzip(t *testing.T) {
	srv := &fakeServer{t: t, statuses: []string{"queued"}}
	var buf bytes.Buffer
	zw := gzip.NewWriter(&buf)
	_, _ = zw.Write([]byte(`{}`))
	_ = zw.Close()
	if r := run(t, srv, nil, "scan", "upload", "-p", "checkout", "-f", "trivy", reportFile(t, buf.Bytes())); r.code != ExitOK {
		t.Fatalf("exit %d: %v", r.code, r.err)
	}
	if !bytes.Equal(srv.uploads[0].file, buf.Bytes()) {
		t.Error("an already compressed report was compressed again")
	}
}

func TestExitCodes(t *testing.T) {
	path := reportFile(t, []byte(`{}`))
	upload := []string{"scan", "upload", "-p", "checkout", "-f", "sarif", path}
	tests := []struct {
		name string
		srv  *fakeServer
		env  map[string]string
		args []string
		code int
		out  string
	}{
		{name: "failed scan", srv: &fakeServer{statuses: []string{"failed"}}, args: append(upload, "--wait"), code: ExitScanFailed, out: "invalid_json: unexpected end"},
		{name: "superseded", srv: &fakeServer{statuses: []string{"superseded"}}, args: append(upload, "--wait"), code: ExitOK, out: "changed nothing"},
		{name: "wait timeout", srv: &fakeServer{statuses: []string{"processing"}}, args: append(upload, "--wait", "--wait-timeout", "50ms"), code: ExitWaitTimeout},
		{name: "rejected upload", srv: &fakeServer{uploadStatus: []int{422}}, args: upload, code: ExitError},
		{name: "no token", srv: &fakeServer{}, env: map[string]string{"TRIAGEX_TOKEN": ""}, args: upload, code: ExitUsage},
		{name: "missing format", srv: &fakeServer{}, args: []string{"scan", "upload", "-p", "x", path}, code: ExitUsage},
		{name: "unknown flag", srv: &fakeServer{}, args: append(upload, "--token", "x"), code: ExitUsage},
		{name: "asset without type", srv: &fakeServer{}, args: append(upload, "--asset", "x"), code: ExitUsage},
		{name: "missing file", srv: &fakeServer{}, args: []string{"scan", "upload", "-p", "x", "-f", "sarif", "nope.sarif"}, code: ExitError},
		{name: "get", srv: &fakeServer{statuses: []string{"succeeded"}}, args: []string{"scan", "get", "7", "-o", "json"}, code: ExitOK, out: `"status": "succeeded"`},
		{name: "get bad id", srv: &fakeServer{}, args: []string{"scan", "get", "x"}, code: ExitUsage},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			tt.srv.t = t
			r := run(t, tt.srv, tt.env, tt.args...)
			if r.code != tt.code {
				t.Errorf("exit %d (%v), want %d", r.code, r.err, tt.code)
			}
			if tt.out != "" && !strings.Contains(r.stdout, tt.out) {
				t.Errorf("output lacks %q:\n%s", tt.out, r.stdout)
			}
		})
	}
}

func TestUploadRetries(t *testing.T) {
	srv := &fakeServer{t: t, statuses: []string{"queued"}, uploadStatus: []int{503, 502, 202}}
	if r := run(t, srv, nil, "scan", "upload", "-p", "checkout", "-f", "sarif", reportFile(t, []byte(`{}`))); r.code != ExitOK {
		t.Fatalf("exit %d: %v", r.code, r.err)
	}
	if len(srv.uploads) != 3 {
		t.Errorf("uploads = %d, want 3", len(srv.uploads))
	}
	// Client errors are not retried.
	srv = &fakeServer{t: t, uploadStatus: []int{403, 202}}
	r := run(t, srv, nil, "scan", "upload", "-p", "checkout", "-f", "sarif", reportFile(t, []byte(`{}`)))
	if r.code != ExitError || len(srv.uploads) != 1 || !strings.Contains(r.err.Error(), "scan.import") {
		t.Errorf("403: exit %d, uploads %d, err %v", r.code, len(srv.uploads), r.err)
	}
}

// TestRetryAfter: a server's Retry-After (429 of the upload quotas)
// lengthens the backoff, within bounds.
func TestRetryAfter(t *testing.T) {
	for v, want := range map[string]time.Duration{
		"30": 30 * time.Second, " 5 ": 5 * time.Second, "": 0, "0": 0, "-3": 0, "soon": 0,
		"Wed, 21 Oct 2026 07:28:00 GMT": 0, "86400": maxRetryAfter,
	} {
		if got := parseRetryAfter(v); got != want {
			t.Errorf("parseRetryAfter(%q) = %v, want %v", v, got, want)
		}
	}
	c := &Client{backoff: func(n int) time.Duration { return time.Duration(n) * time.Second }}
	for _, tt := range []struct {
		err  error
		want time.Duration
	}{
		{&APIError{Status: 429, retryAfter: 30 * time.Second}, 30 * time.Second},
		{&APIError{Status: 503}, 2 * time.Second},
		{&APIError{Status: 429, retryAfter: time.Second}, 2 * time.Second}, // never shorter than the backoff
		{errors.New("connection reset"), 2 * time.Second},
	} {
		if got := c.retryDelay(2, tt.err); got != tt.want {
			t.Errorf("retryDelay(2, %v) = %v, want %v", tt.err, got, tt.want)
		}
	}
}

func TestTokenHandling(t *testing.T) {
	if _, err := NewClient("http://triagex.example.com", "tgx_x"); ExitCode(err) != ExitUsage {
		t.Errorf("plain http to a remote host: %v", err)
	}
	for _, u := range []string{"http://localhost:8080", "http://127.0.0.1:8080", "https://triagex.example.com/"} {
		if _, err := NewClient(u, "tgx_x"); err != nil {
			t.Errorf("NewClient(%q) = %v", u, err)
		}
	}
	tokenFile := filepath.Join(t.TempDir(), "token")
	if err := os.WriteFile(tokenFile, []byte("tgx_fromfile\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	srv := &fakeServer{t: t, statuses: []string{"queued"}}
	r := run(t, srv, map[string]string{"TRIAGEX_TOKEN": "", "TRIAGEX_TOKEN_FILE": tokenFile},
		"scan", "upload", "-p", "checkout", "-f", "sarif", reportFile(t, []byte(`{}`)))
	if r.code != ExitOK || srv.uploads[0].auth != "Bearer tgx_fromfile" {
		t.Errorf("token file: exit %d (%v), auth %q", r.code, r.err, srv.uploads[0].auth)
	}
	r = run(t, &fakeServer{t: t}, map[string]string{"TRIAGEX_TOKEN_FILE": tokenFile},
		"scan", "upload", "-p", "checkout", "-f", "sarif", reportFile(t, []byte(`{}`)))
	if r.code != ExitUsage {
		t.Errorf("token and token file: exit %d", r.code)
	}
}

func TestFromCI(t *testing.T) {
	github := map[string]string{
		"GITHUB_ACTIONS": "true", "GITHUB_SERVER_URL": "https://github.com", "GITHUB_REPOSITORY": "acme/app",
		"GITHUB_REF_NAME": "main", "GITHUB_REF_TYPE": "branch",
	}
	srv := &fakeServer{t: t, statuses: []string{"queued"}}
	r := run(t, srv, github, "scan", "upload", "-p", "checkout", "-f", "sarif", "--from-ci", reportFile(t, []byte(`{}`)))
	if r.code != ExitOK {
		t.Fatalf("exit %d: %v", r.code, r.err)
	}
	f := srv.uploads[0].fields
	if f["asset_type"] != "repository" || f["asset"] != "https://github.com/acme/app" || f["version"] != "main" || f["version_kind"] != "branch" {
		t.Errorf("fields = %v", f)
	}
	// An explicitly named other asset keeps its version empty (inferred from the report).
	srv = &fakeServer{t: t, statuses: []string{"queued"}}
	run(t, srv, github, "scan", "upload", "-p", "checkout", "-f", "trivy", "--from-ci",
		"--asset-type", "container_image", "--asset", "ghcr.io/acme/app", reportFile(t, []byte(`{}`)))
	if f := srv.uploads[0].fields; f["asset"] != "ghcr.io/acme/app" || f["version"] != "" {
		t.Errorf("explicit asset: fields = %v", f)
	}
	if r := run(t, &fakeServer{t: t}, nil, "scan", "upload", "-p", "x", "-f", "sarif", "--from-ci", reportFile(t, []byte(`{}`))); r.code != ExitUsage {
		t.Errorf("--from-ci outside CI: exit %d", r.code)
	}
}

func TestDetectCI(t *testing.T) {
	tests := []struct {
		name string
		env  map[string]string
		want ciTarget
	}{
		{"github tag", map[string]string{
			"GITHUB_ACTIONS": "true", "GITHUB_SERVER_URL": "https://github.com", "GITHUB_REPOSITORY": "acme/app",
			"GITHUB_REF_NAME": "v1.2.0", "GITHUB_REF_TYPE": "tag",
		}, ciTarget{"GitHub Actions", "https://github.com/acme/app", "v1.2.0", "release"}},
		{"github pull request", map[string]string{
			"GITHUB_ACTIONS": "true", "GITHUB_SERVER_URL": "https://github.com", "GITHUB_REPOSITORY": "acme/app",
			"GITHUB_REF_NAME": "12/merge", "GITHUB_HEAD_REF": "feature/login",
		}, ciTarget{"GitHub Actions", "https://github.com/acme/app", "feature/login", "branch"}},
		{"gitlab merge request", map[string]string{
			"GITLAB_CI": "true", "CI_PROJECT_URL": "https://gitlab.example.com/acme/app",
			"CI_MERGE_REQUEST_SOURCE_BRANCH_NAME": "fix", "CI_COMMIT_BRANCH": "",
		}, ciTarget{"GitLab CI", "https://gitlab.example.com/acme/app", "fix", "branch"}},
		{"gitlab tag", map[string]string{
			"GITLAB_CI": "true", "CI_PROJECT_URL": "https://gitlab.example.com/acme/app", "CI_COMMIT_TAG": "v2",
		}, ciTarget{"GitLab CI", "https://gitlab.example.com/acme/app", "v2", "release"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, ok := detectCI(func(k string) string { return tt.env[k] })
			if !ok || got != tt.want {
				t.Errorf("detectCI() = %+v, %v; want %+v", got, ok, tt.want)
			}
		})
	}
}

func TestQualityGate(t *testing.T) {
	path := reportFile(t, []byte(`{}`))
	upload := []string{"scan", "upload", "-p", "checkout", "-f", "sarif", path}

	// --fail-on implies --wait and gates the processed scan.
	srv := &fakeServer{t: t, statuses: []string{"processing", "succeeded"}}
	r := run(t, srv, nil, append(upload, "--fail-on", "new:HIGH", "--fail-on", "active:critical")...)
	if r.code != ExitGateFailed {
		t.Fatalf("exit %d (%v), want %d", r.code, r.err, ExitGateFailed)
	}
	if len(srv.gateRules) != 1 || strings.Join(srv.gateRules[0], ",") != "new:high,active:critical" {
		t.Errorf("gate rules = %v", srv.gateRules)
	}
	for _, s := range []string{
		"Scan 7 (sarif, product checkout): succeeded", "Quality gate FAILED (scan 7, version feature/x)",
		"FAIL  new:high: 23 findings", "critical CVE-2024-3094 pkg:deb/debian/xz-utils – xz backdoor",
		"/findings/42", "… and 22 more", "pass  active:critical",
	} {
		if !strings.Contains(r.stdout, s) {
			t.Errorf("output lacks %q:\n%s", s, r.stdout)
		}
	}
	if !strings.Contains(r.err.Error(), "quality gate failed: new:high") {
		t.Errorf("error = %v", r.err)
	}

	// A passing gate exits 0; JSON output has the scan and the gate.
	srv = &fakeServer{t: t, statuses: []string{"succeeded"}, gatePassed: true}
	r = run(t, srv, nil, append(upload, "--fail-on", "new:high", "-o", "json")...)
	var doc struct {
		Scan struct{ ID int }      `json:"scan"`
		Gate struct{ Passed bool } `json:"gate"`
	}
	if err := json.Unmarshal([]byte(r.stdout), &doc); r.code != ExitOK || err != nil || doc.Scan.ID != 7 || !doc.Gate.Passed {
		t.Errorf("json: exit %d (%v), %v\n%s", r.code, r.err, err, r.stdout)
	}

	// Held mitigations fail the gate although every rule passes.
	srv = &fakeServer{t: t, statuses: []string{"succeeded"}, gatePassed: true, held: true}
	r = run(t, srv, nil, append(upload, "--fail-on", "new:high")...)
	if r.code != ExitGateFailed || !strings.Contains(r.err.Error(), "quality gate failed: mitigations held") {
		t.Errorf("held: exit %d (%v)", r.code, r.err)
	}
	for _, s := range []string{
		"8 unchanged, 0 reopened, 0 mitigated, 14 held", "14 mitigations held: unusually many at once",
		"FAIL  14 mitigations held as unusual", "pass  new:high",
	} {
		if !strings.Contains(r.stdout, s) {
			t.Errorf("held: output lacks %q:\n%s", s, r.stdout)
		}
	}

	// A failed scan keeps exit code 3 and is not gated.
	srv = &fakeServer{t: t, statuses: []string{"failed"}}
	if r := run(t, srv, nil, append(upload, "--fail-on", "new:high")...); r.code != ExitScanFailed || len(srv.gateRules) != 0 {
		t.Errorf("failed scan: exit %d, gate requests %d", r.code, len(srv.gateRules))
	}

	// Invalid rules fail before anything is uploaded.
	for _, rule := range []string{
		"new", "fixed:high", "new:unknown", "active:urgent", "overdue:none", "warnings:high", "warning",
		"warnings:kev", "new:epss", "new:epss>=0.12", "new:epss>=2", "new:epss>0.5",
	} {
		srv = &fakeServer{t: t}
		if r := run(t, srv, nil, append(upload, "--fail-on", rule)...); r.code != ExitUsage || len(srv.uploads) != 0 {
			t.Errorf("--fail-on %s: exit %d, uploads %d", rule, r.code, len(srv.uploads))
		}
	}

	// Gating an existing scan; transient errors are retried, 403 explains the role.
	srv = &fakeServer{t: t, gateStatus: []int{503, 200}}
	if r := run(t, srv, nil, "scan", "gate", "7", "--fail-on", "active:high", "--fail-on", "overdue:medium"); r.code != ExitGateFailed || len(srv.gateRules) != 2 {
		t.Errorf("gate: exit %d (%v), requests %d", r.code, r.err, len(srv.gateRules))
	}
	if got := strings.Join(srv.gateRules[0], ","); got != "active:high,overdue:medium" {
		t.Errorf("gate rules sent = %s", got)
	}
	// warnings has no severity.
	srv = &fakeServer{t: t}
	run(t, srv, nil, "scan", "gate", "7", "--fail-on", " WARNINGS", "--fail-on", "new:high")
	if len(srv.gateRules) != 1 || strings.Join(srv.gateRules[0], ",") != "warnings,new:high" {
		t.Errorf("gate rules sent = %v", srv.gateRules)
	}
	srv = &fakeServer{t: t, gateStatus: []int{403}}
	r = run(t, srv, nil, "scan", "gate", "7", "--fail-on", "active:high")
	if r.code != ExitError || !strings.Contains(r.err.Error(), "service_account_reader") || len(srv.gateRules) != 1 {
		t.Errorf("gate 403: exit %d, requests %d, err %v", r.code, len(srv.gateRules), r.err)
	}
	if r := run(t, &fakeServer{t: t}, nil, "scan", "gate", "7"); r.code != ExitUsage {
		t.Errorf("gate without rules: exit %d", r.code)
	}
}

// TestGateWarnings: rules without KEV or EPSS data fail; stale data and pending risk
// scores warn, and fail only with --strict.
func TestGateWarnings(t *testing.T) {
	gate := []string{"scan", "gate", "7", "--fail-on", "active:kev", "--fail-on", "active:p1", "--fail-on", "new:risk>=80"}
	srv := &fakeServer{t: t, gatePassed: true, intel: "missing"}
	r := run(t, srv, nil, gate...)
	if r.code != ExitGateFailed || !strings.Contains(r.err.Error(), "quality gate failed: active:kev") {
		t.Errorf("missing: exit %d (%v)", r.code, r.err)
	}
	if want := "FAIL  active:kev: no KEV data applied to the findings yet"; !strings.Contains(r.stdout, want) {
		t.Errorf("missing: output lacks %q:\n%s", want, r.stdout)
	}

	srv = &fakeServer{t: t, gatePassed: true, intel: "stale", riskPending: true}
	r = run(t, srv, nil, gate...)
	if r.code != ExitOK {
		t.Errorf("warnings: exit %d (%v)", r.code, r.err)
	}
	for _, s := range []string{
		"Quality gate passed", "pass  active:kev", "WARN  active:kev: the KEV data of 2026-11-02 is stale",
		"WARN  active:p1: the product's risk scores are being recomputed", "pass  new:risk>=80",
	} {
		if !strings.Contains(r.stdout, s) {
			t.Errorf("warnings: output lacks %q:\n%s", s, r.stdout)
		}
	}
	if strings.Contains(r.stdout, "WARN  new:risk>=80") {
		t.Errorf("a new rule scores its own findings, no warning:\n%s", r.stdout)
	}

	srv = &fakeServer{t: t, gatePassed: true, intel: "stale", riskPending: true}
	r = run(t, srv, nil, append(gate, "--strict")...)
	if r.code != ExitGateFailed || !strings.Contains(r.err.Error(), "quality gate failed: active:kev, active:p1") {
		t.Errorf("strict: exit %d (%v)", r.code, r.err)
	}
	for _, s := range []string{"Quality gate FAILED", "FAIL  active:kev: 0 findings, but warnings fail the gate (--strict)", "pass  new:risk>=80"} {
		if !strings.Contains(r.stdout, s) {
			t.Errorf("strict: output lacks %q:\n%s", s, r.stdout)
		}
	}
	// Without warnings --strict changes nothing.
	srv = &fakeServer{t: t, gatePassed: true}
	if r := run(t, srv, nil, append(gate, "--strict")...); r.code != ExitOK {
		t.Errorf("strict without warnings: exit %d (%v)", r.code, r.err)
	}
}

func TestUnknownTargets(t *testing.T) {
	t.Parallel()
	st := &scanStats{UnknownTargets: 23}
	for range 20 {
		st.Warnings = append(st.Warnings, ScanWarning{Code: "unknown_target", AssetType: "web_application", Asset: "https://cdn.example"})
	}
	st.Warnings = append(st.Warnings, ScanWarning{Code: "credentialed_checks_failed", AssetType: "host", Asset: "10.0.0.1"})
	if got := moreUnknownTargets(st); got != 3 {
		t.Errorf("moreUnknownTargets = %d, want 3", got)
	}
	s := &Scan{ID: 7, Format: "zap-json", Status: statusSucceeded, TargetCount: 0, Stats: st}
	out := summary(s)
	for _, want := range []string{
		"no target imported",
		"WARN  unknown target web_application https://cdn.example: not an asset of the product",
		"WARN  credentialed checks failed on host 10.0.0.1: local checks did not run, so nothing was mitigated there",
		"WARN  … and 3 more unknown targets",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("summary lacks %q:\n%s", want, out)
		}
	}
}

func TestValidEPSSSelector(t *testing.T) {
	t.Parallel()
	for s, want := range map[string]bool{
		"epss>=0": true, "epss>=0.5": true, "epss>=0.07": true, "epss>=1": true, "epss>=1.00": true, "epss>=0.15": true,
		"epss>=0.12": false, "epss>=1.5": false, "epss>=5e-1": false, "epss>=.5": false, "epss>0.5": false, "epss>=": false,
	} {
		if got := validEPSSSelector(s); got != want {
			t.Errorf("validEPSSSelector(%q) = %v, want %v", s, got, want)
		}
	}
}

func TestValidRiskSelector(t *testing.T) {
	t.Parallel()
	for s, want := range map[string]bool{
		"risk>=0": true, "risk>=80": true, "risk>=100": true, "p1": true, "p2": true, "p3": true,
		"risk>=101": false, "risk>=080": false, "risk>=-1": false, "risk>80": false, "risk>=": false, "p4": false, "p0": false, "P1": false,
	} {
		if got := validRiskSelector(s); got != want {
			t.Errorf("validRiskSelector(%q) = %v, want %v", s, got, want)
		}
	}
}
