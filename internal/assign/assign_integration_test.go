//go:build integration

package assign_test

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/synt0x-lab/triagex/internal/assign"
	"github.com/synt0x-lab/triagex/internal/auth"
	"github.com/synt0x-lab/triagex/internal/authz"
	"github.com/synt0x-lab/triagex/internal/catalog"
	"github.com/synt0x-lab/triagex/internal/finding"
	"github.com/synt0x-lab/triagex/internal/importer"
	"github.com/synt0x-lab/triagex/internal/importer/parser"
	"github.com/synt0x-lab/triagex/internal/platform/database/dbtest"
	"github.com/synt0x-lab/triagex/internal/platform/jobs"
	"github.com/synt0x-lab/triagex/internal/platform/storage"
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

type env struct {
	db       *sql.DB
	assign   *assign.Service
	importer *importer.Service
	findings *finding.Service
	catalog  *catalog.Service
	product  catalog.Product
	people   people
	// alice and bob may be assigned; carol is a person who cannot see the product,
	// dave does not exist in CODEOWNERS terms (a service account named dave).
	alice, bob, carol, dave int64
	actor                   context.Context
	// applyGate holds back the apply job while a test has it locked.
	applyGate sync.RWMutex
}

var repo = importer.Target{AssetType: catalog.AssetRepository, Asset: "https://github.com/acme/app"}

func setup(t *testing.T) *env {
	t.Helper()
	db := dbtest.OpenMigrated(t)
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	store, err := storage.OpenLocal(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = store.Close() })
	e := &env{db: db, people: people{}}
	e.alice = e.user(t, "alice", "alice@example.com", "human")
	e.bob = e.user(t, "bob", "bob@example.com", "human")
	e.carol = e.user(t, "carol", "carol@example.com", "human")
	e.dave = e.user(t, "dave", "", "service")
	e.people[e.alice] = finding.UserRef{ID: e.alice, Username: "alice", DisplayName: "alice"}
	e.people[e.bob] = finding.UserRef{ID: e.bob, Username: "bob", DisplayName: "bob"}
	e.actor = auth.WithPrincipal(t.Context(), auth.Principal{UserID: e.alice, Username: "alice"})

	queue := jobs.NewQueue(db)
	e.catalog = catalog.NewService(catalog.Options{DB: db, Authorizer: authz.System{}})
	e.findings = finding.NewService(finding.Options{DB: db, Authorizer: authz.System{}, People: e.people})
	e.assign = assign.NewService(assign.Options{
		DB: db, Authorizer: authz.System{}, People: e.people, Findings: e.findings, Queue: queue, Logger: logger,
	})
	e.importer = importer.NewService(importer.Options{
		DB: db, Authorizer: authz.System{}, Store: store, Queue: queue, Logger: logger, Catalog: e.catalog,
		Findings: e.findings, Assigner: e.assign,
		Limits: importer.Limits{MaxUploadSize: 64 << 20, MaxReportSize: 64 << 20, MaxFindingsPerScan: 100_000},
	})
	handlers := e.importer.JobHandlers()
	for k, h := range e.assign.JobHandlers() {
		handlers[k] = h
	}
	apply := handlers[assign.JobApply]
	run := apply.Run
	apply.Run = func(ctx context.Context, job jobs.Job) error {
		e.applyGate.RLock()
		defer e.applyGate.RUnlock()
		return run(ctx, job)
	}
	handlers[assign.JobApply] = apply
	runner := jobs.NewRunner(queue, jobs.Config{
		Workers: 2, PollInterval: 20 * time.Millisecond, Lease: time.Minute, Logger: logger,
		Backoff: func(int) time.Duration { return 0 },
	}, handlers)
	runner.Start(t.Context())
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = runner.Stop(ctx)
	})
	team, err := e.catalog.CreateTeam(t.Context(), catalog.TeamInput{Slug: "team", Name: "Team"})
	if err != nil {
		t.Fatal(err)
	}
	if e.product, err = e.catalog.CreateProduct(t.Context(), catalog.ProductInput{TeamID: team.ID, Slug: "app", Name: "App"}); err != nil {
		t.Fatal(err)
	}
	return e
}

func (e *env) user(t *testing.T, name, email, kind string) int64 {
	t.Helper()
	res, err := e.db.ExecContext(t.Context(), "INSERT INTO users (username, email, display_name, kind) VALUES (?, NULLIF(?, ''), ?, ?)",
		name, email, name, kind)
	if err != nil {
		t.Fatal(err)
	}
	id, err := res.LastInsertId()
	if err != nil {
		t.Fatal(err)
	}
	return id
}

// report is a SARIF report with one result per path.
func report(paths ...string) []byte {
	rules := make([]string, 0, len(paths))
	results := make([]string, 0, len(paths))
	for i, p := range paths {
		rules = append(rules, fmt.Sprintf(`{"id":"rule-%d","shortDescription":{"text":"Finding %d"}}`, i, i))
		results = append(results, fmt.Sprintf(`{"ruleId":"rule-%d","level":"error","message":{"text":"Finding %d"},`+
			`"locations":[{"physicalLocation":{"artifactLocation":{"uri":%q},"region":{"startLine":1}}}]}`, i, i, p))
	}
	return []byte(`{"version":"2.1.0","runs":[{"tool":{"driver":{"name":"scanner","version":"1.0","rules":[` +
		strings.Join(rules, ",") + `]}},"results":[` + strings.Join(results, ",") + `]}]}`)
}

func (e *env) upload(t *testing.T, data, codeowners []byte, partial bool) importer.Scan {
	t.Helper()
	up, err := e.importer.PrepareUpload(e.actor, importer.UploadRequest{
		Product: "app", Format: parser.FormatSARIF, Target: repo, CloseMissing: new(!partial), Codeowners: codeowners,
	})
	if err != nil {
		t.Fatal(err)
	}
	scan, err := up.Store(e.actor, bytes.NewReader(data))
	if err != nil {
		t.Fatal(err)
	}
	return e.wait(t, scan.ID)
}

func (e *env) wait(t *testing.T, id int64) importer.Scan {
	t.Helper()
	deadline := time.Now().Add(15 * time.Second)
	for {
		scan, err := e.importer.Get(t.Context(), id)
		if err != nil {
			t.Fatal(err)
		}
		switch scan.Status {
		case importer.StatusSucceeded, importer.StatusSuperseded:
			return scan
		case importer.StatusFailed:
			t.Fatalf("scan %d failed: %s %s", id, scan.ErrorCode, scan.ErrorMessage)
		}
		if time.Now().After(deadline) {
			t.Fatalf("scan %d still %s", id, scan.Status)
		}
		time.Sleep(20 * time.Millisecond)
	}
}

// assignees returns the assignee of each finding by path (0: none).
func (e *env) assignees(t *testing.T) map[string]int64 {
	t.Helper()
	rows, err := e.db.QueryContext(t.Context(), `
		SELECT JSON_UNQUOTE(JSON_EXTRACT(s.details, '$.location.path')), COALESCE(f.assignee_id, 0)
		FROM findings f JOIN finding_sources s ON s.finding_id = f.id`)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	out := map[string]int64{}
	for rows.Next() {
		var path string
		var id int64
		if err := rows.Scan(&path, &id); err != nil {
			t.Fatal(err)
		}
		out[path] = id
	}
	if err := rows.Err(); err != nil {
		t.Fatal(err)
	}
	return out
}

func (e *env) findingAt(t *testing.T, path string) int64 {
	t.Helper()
	var id int64
	if err := e.db.QueryRowContext(t.Context(), `
		SELECT f.id FROM findings f JOIN finding_sources s ON s.finding_id = f.id
		WHERE JSON_UNQUOTE(JSON_EXTRACT(s.details, '$.location.path')) = ?`, path).Scan(&id); err != nil {
		t.Fatalf("finding at %s: %v", path, err)
	}
	return id
}

func (e *env) count(t *testing.T, query string) int {
	t.Helper()
	var n int
	if err := e.db.QueryRowContext(t.Context(), query).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}

func (e *env) putRules(t *testing.T, rules ...assign.RuleInput) assign.ProductRules {
	t.Helper()
	pr, err := e.assign.PutRules(e.actor, e.product.ID, rules)
	if err != nil {
		t.Fatal(err)
	}
	return pr
}

func TestImportAssignsByRulesAndCodeowners(t *testing.T) {
	t.Parallel()
	e := setup(t)
	// carol may be assigned when the rules are saved, not when the scan is imported:
	// her rule is then skipped and the next match is tried.
	e.people[e.carol] = finding.UserRef{ID: e.carol}
	e.putRules(t,
		assign.RuleInput{Pattern: "/services/payments/", AssigneeID: e.bob},
		assign.RuleInput{Pattern: "*.tf", AssigneeID: e.carol},
	)
	delete(e.people, e.carol) // ... and no longer when the scan is imported

	codeowners := []byte(`# CODEOWNERS
*                 @alice
/docs/            @acme/writers @nobody carol@example.com bob@example.com
/infra/           @dave
/vendor/
[invalid
`)
	scan := e.upload(t, report(
		"services/payments/charge.go", "docs/guide.md", "infra/main.tf", "vendor/lib.go", "cmd/main.go",
	), codeowners, false)
	got := e.assignees(t)
	want := map[string]int64{
		"services/payments/charge.go": e.bob,   // product rule
		"docs/guide.md":               e.bob,   // CODEOWNERS: team, unknown and not assignable skipped
		"infra/main.tf":               0,       // rule skipped (carol), CODEOWNERS @dave is a service account
		"vendor/lib.go":               0,       // a line without owners
		"cmd/main.go":                 e.alice, // CODEOWNERS *
	}
	for path, id := range want {
		if got[path] != id {
			t.Errorf("assignee of %s = %d, want %d", path, got[path], id)
		}
	}
	if c := scan.Stats.Changes; c == nil || c.Assigned != 3 || c.New != 5 {
		t.Errorf("changes = %+v, want 3 assigned of 5 new", c)
	}
	a := scan.Stats.Assignment
	if a == nil || !a.CodeownersReceived || a.InvalidLines != 1 {
		t.Fatalf("assignment = %+v", a)
	}
	wantSkipped := map[assign.SkipReason]int{assign.SkipTeam: 1, assign.SkipUnknown: 2, assign.SkipNotAssignable: 2}
	if fmt.Sprint(a.SkippedOwners) != fmt.Sprint(wantSkipped) {
		t.Errorf("skipped = %v, want %v", a.SkippedOwners, wantSkipped)
	}
	unresolved := slices.Sorted(slices.Values(a.Unresolved))
	if strings.Join(unresolved, " ") != "@acme/writers @dave @nobody carol@example.com" {
		t.Errorf("unresolved = %v", a.Unresolved)
	}

	// The assignment is in the history without actor, with the rule, and notified.
	id := e.findingAt(t, "services/payments/charge.go")
	var details []byte
	var actor sql.NullInt64
	if err := e.db.QueryRowContext(t.Context(),
		"SELECT details, actor_id FROM finding_events WHERE finding_id = ? AND type = 'assignee_changed'", id).Scan(&details, &actor); err != nil {
		t.Fatal(err)
	}
	var d struct {
		From *int64 `json:"from"`
		To   int64  `json:"to"`
		Rule struct {
			Source, Pattern string
		} `json:"rule"`
	}
	if err := json.Unmarshal(details, &d); err != nil || d.From != nil || d.To != e.bob || actor.Valid ||
		d.Rule.Source != finding.RuleSourceProduct || d.Rule.Pattern != "/services/payments/" {
		t.Errorf("event = %s (actor %v), %v", details, actor, err)
	}
	if n := e.count(t, "SELECT COUNT(*) FROM notification_outbox WHERE event = 'assignee_changed' AND actor_id IS NULL"); n != 3 {
		t.Errorf("outbox = %d, want 3", n)
	}
	// The scan's copy of the file is gone, the asset's is kept.
	if n := e.count(t, "SELECT COUNT(*) FROM scan_codeowners"); n != 0 {
		t.Errorf("scan copies = %d", n)
	}
	pr, err := e.assign.Rules(e.actor, e.product.ID)
	if err != nil || len(pr.Codeowners) != 1 || pr.Codeowners[0].Lines != 4 || pr.Codeowners[0].InvalidLines != 1 ||
		pr.Codeowners[0].ScanID != scan.ID || len(pr.Rules) != 2 || pr.Rules[1].Assignable {
		t.Errorf("rules = %+v, %v", pr, err)
	}

	// A manual assignment is never replaced, and existing findings are not assigned on
	// import: rules assign new findings only.
	cmd := e.findingAt(t, "cmd/main.go")
	if _, err := e.db.ExecContext(t.Context(), "UPDATE findings SET assignee_id = ? WHERE id = ?", e.bob, cmd); err != nil {
		t.Fatal(err)
	}
	if _, err := e.db.ExecContext(t.Context(), "UPDATE findings SET assignee_id = NULL WHERE id = ?", id); err != nil {
		t.Fatal(err)
	}
	again := e.upload(t, report(
		"services/payments/charge.go", "docs/guide.md", "infra/main.tf", "vendor/lib.go", "cmd/main.go", "web/app.ts",
	), nil, false)
	got = e.assignees(t)
	if got["cmd/main.go"] != e.bob || got["services/payments/charge.go"] != 0 || got["web/app.ts"] != e.alice {
		t.Errorf("after the second import: %v", got)
	}
	if c := again.Stats.Changes; c.Assigned != 1 || again.Stats.Assignment != nil {
		t.Errorf("second scan: changes %+v, assignment %+v", c, again.Stats.Assignment)
	}
}

func TestApplyRules(t *testing.T) {
	t.Parallel()
	e := setup(t)
	e.upload(t, report("a/one.go", "a/two.go", "b/three.go", "c/four.go"), nil, false)
	if got := e.assignees(t); got["a/one.go"]+got["b/three.go"] != 0 {
		t.Fatalf("assigned without rules: %v", got)
	}
	four := e.findingAt(t, "c/four.go")
	if _, err := e.db.ExecContext(t.Context(), "UPDATE findings SET assignee_id = ? WHERE id = ?", e.alice, four); err != nil {
		t.Fatal(err)
	}
	e.putRules(t,
		assign.RuleInput{Pattern: "/a/", AssigneeID: e.bob},
		assign.RuleInput{Pattern: "*", AssigneeID: e.alice},
	)
	var revision int
	if err := e.db.QueryRowContext(t.Context(), "SELECT triage_revision FROM findings WHERE id = ?", e.findingAt(t, "a/one.go")).Scan(&revision); err != nil {
		t.Fatal(err)
	}

	// The job must not start before the queued run was seen and a second one refused.
	e.applyGate.Lock()
	release := sync.OnceFunc(e.applyGate.Unlock)
	t.Cleanup(release)
	pr, err := e.assign.Apply(e.actor, e.product.ID)
	if err != nil || pr.LastRun == nil || pr.LastRun.State != assign.RunQueued || pr.LastRun.RequestedBy.ID != e.alice {
		t.Fatalf("apply = %+v, %v", pr.LastRun, err)
	}
	// One run at a time.
	var ce *assign.ConflictError
	if _, err := e.assign.Apply(e.actor, e.product.ID); !errors.As(err, &ce) || ce.Reason != assign.ReasonApplyRunning {
		t.Errorf("second apply = %v, want apply_running", err)
	}
	release()
	run := e.waitRun(t)
	if run.State != assign.RunDone || run.Examined != 3 || run.Assigned != 3 {
		t.Errorf("run = %+v", run)
	}
	got := e.assignees(t)
	if got["a/one.go"] != e.bob || got["a/two.go"] != e.bob || got["b/three.go"] != e.alice || got["c/four.go"] != e.alice {
		t.Errorf("assignees = %v", got)
	}
	var after int
	if err := e.db.QueryRowContext(t.Context(), "SELECT triage_revision FROM findings WHERE id = ?", e.findingAt(t, "a/one.go")).Scan(&after); err != nil {
		t.Fatal(err)
	}
	if after != revision+1 {
		t.Errorf("revision %d → %d, want +1", revision, after)
	}
	if n := e.count(t, "SELECT COUNT(*) FROM finding_events WHERE type = 'assignee_changed' AND actor_id IS NULL AND version_id IS NULL"); n != 3 {
		t.Errorf("events = %d, want 3", n)
	}
	if n := e.count(t, "SELECT COUNT(*) FROM audit_events WHERE action = 'product.assignment_rules_apply'"); n != 1 {
		t.Errorf("audit = %d", n)
	}
	// A second run finds nothing to do.
	if _, err := e.assign.Apply(e.actor, e.product.ID); err != nil {
		t.Fatal(err)
	}
	if run := e.waitRun(t); run.Examined != 0 || run.Assigned != 0 {
		t.Errorf("second run = %+v", run)
	}
}

func (e *env) waitRun(t *testing.T) assign.Run {
	t.Helper()
	deadline := time.Now().Add(15 * time.Second)
	for {
		pr, err := e.assign.Rules(e.actor, e.product.ID)
		if err != nil {
			t.Fatal(err)
		}
		if r := pr.LastRun; r != nil && (r.State == assign.RunDone || r.State == assign.RunFailed) {
			return *r
		}
		if time.Now().After(deadline) {
			t.Fatalf("run still %+v", pr.LastRun)
		}
		time.Sleep(20 * time.Millisecond)
	}
}

func TestPutRulesValidation(t *testing.T) {
	t.Parallel()
	e := setup(t)
	other, err := e.catalog.CreateProduct(t.Context(), catalog.ProductInput{TeamID: e.product.Team.ID, Slug: "other", Name: "Other"})
	if err != nil {
		t.Fatal(err)
	}
	foreign, err := e.catalog.CreateAsset(t.Context(), catalog.AssetInput{
		ProductID: other.ID, Type: catalog.AssetRepository, Identifier: "https://github.com/acme/other",
	})
	if err != nil {
		t.Fatal(err)
	}
	cases := []struct {
		rules []assign.RuleInput
		field string
	}{
		{[]assign.RuleInput{{Pattern: "!docs", AssigneeID: e.bob}}, "rules[0].pattern"},
		{[]assign.RuleInput{{Pattern: "docs", AssigneeID: e.bob}, {Pattern: "a/**b", AssigneeID: e.bob}}, "rules[1].pattern"},
		{[]assign.RuleInput{{Pattern: "docs", AssigneeID: e.carol}}, "rules[0].assignee_id"},
		{[]assign.RuleInput{{Pattern: "docs", AssigneeID: e.dave}}, "rules[0].assignee_id"},
		{[]assign.RuleInput{{Pattern: "docs"}}, "rules[0].assignee_id"},
		{[]assign.RuleInput{{Pattern: "docs", AssigneeID: e.bob, AssetID: foreign.ID}}, "rules[0].asset_id"},
		{make([]assign.RuleInput, assign.MaxRules+1), "rules"},
	}
	for _, c := range cases {
		var ve *assign.ValidationError
		if _, err := e.assign.PutRules(e.actor, e.product.ID, c.rules); !errors.As(err, &ve) || ve.Field != c.field {
			t.Errorf("PutRules(%+v) = %v, want a validation error of %s", c.rules[:min(len(c.rules), 2)], err, c.field)
		}
	}
	asset, err := e.catalog.CreateAsset(t.Context(), catalog.AssetInput{
		ProductID: e.product.ID, Type: catalog.AssetRepository, Identifier: "https://github.com/acme/app",
	})
	if err != nil {
		t.Fatal(err)
	}
	pr := e.putRules(t,
		assign.RuleInput{Pattern: "  package:openssl*  ", AssigneeID: e.bob, AssetID: asset.ID},
		assign.RuleInput{Pattern: "/docs/", AssigneeID: e.alice},
	)
	if len(pr.Rules) != 2 || pr.Rules[0].Pattern != "package:openssl*" || pr.Rules[0].Asset == nil ||
		pr.Rules[0].Asset.ID != asset.ID || pr.Rules[1].Position != 2 || !pr.Rules[1].Assignable {
		t.Errorf("rules = %+v", pr.Rules)
	}
	// Replacing keeps the order of the new list; an empty list removes all.
	if pr := e.putRules(t); len(pr.Rules) != 0 {
		t.Errorf("rules after clearing = %+v", pr.Rules)
	}
	if n := e.count(t, "SELECT COUNT(*) FROM audit_events WHERE action = 'product.assignment_rules_update'"); n != 2 {
		t.Errorf("audit = %d, want 2", n)
	}
	if _, err := e.catalog.UpdateProduct(t.Context(), e.product.ID, catalog.ProductPatch{Archived: new(true)}); err != nil {
		t.Fatal(err)
	}
	var ce *assign.ConflictError
	if _, err := e.assign.PutRules(e.actor, e.product.ID, nil); !errors.As(err, &ce) || ce.Reason != assign.ReasonArchived {
		t.Errorf("archived = %v", err)
	}
	if _, err := e.assign.Apply(e.actor, e.product.ID); !errors.As(err, &ce) || ce.Reason != assign.ReasonArchived {
		t.Errorf("apply archived = %v", err)
	}
	if _, err := e.assign.Rules(e.actor, 999_999); !errors.Is(err, assign.ErrNotFound) {
		t.Errorf("missing product = %v", err)
	}
}

func TestTestRules(t *testing.T) {
	t.Parallel()
	e := setup(t)
	scan := e.upload(t, report("x.go"), []byte("/docs/ @acme/team @alice\n/lib/ @nobody\n"), false)
	asset := scan.Asset.ID
	e.putRules(t,
		assign.RuleInput{Pattern: "package:pkg:npm/lodash", AssigneeID: e.bob},
		assign.RuleInput{Pattern: "/docs/api/", AssigneeID: e.bob, AssetID: asset},
	)
	cases := []struct {
		in      assign.TestInput
		source  string
		user    int64
		skipped int
	}{
		{assign.TestInput{AssetID: asset, Path: "docs/api/x.md"}, finding.RuleSourceProduct, e.bob, 0},
		{assign.TestInput{AssetID: asset, Path: `docs\guide.md`}, finding.RuleSourceCodeowners, e.alice, 1},
		{assign.TestInput{Path: "docs/api/x.md"}, "", 0, 0}, // no asset: neither the asset rule nor CODEOWNERS
		{assign.TestInput{PackageURL: "pkg:npm/lodash@4.17.20"}, finding.RuleSourceProduct, e.bob, 0},
		{assign.TestInput{AssetID: asset, Path: "lib/a.go"}, "", 0, 1},
	}
	for _, c := range cases {
		res, err := e.assign.Test(e.actor, e.product.ID, c.in)
		if err != nil {
			t.Fatalf("Test(%+v): %v", c.in, err)
		}
		if res.Decision.Source != c.source || res.Decision.UserID != c.user || len(res.Skipped) != c.skipped ||
			(c.user != 0 && (res.Assignee == nil || res.Assignee.ID != c.user)) {
			t.Errorf("Test(%+v) = %+v", c.in, res)
		}
	}
	var ve *assign.ValidationError
	if _, err := e.assign.Test(e.actor, e.product.ID, assign.TestInput{}); !errors.As(err, &ve) {
		t.Errorf("empty test = %v", err)
	}
	if _, err := e.assign.Test(e.actor, e.product.ID, assign.TestInput{AssetID: 999_999, Path: "a"}); !errors.As(err, &ve) || ve.Field != "asset_id" {
		t.Errorf("foreign asset = %v", err)
	}
}

func TestLatestCodeownersWins(t *testing.T) {
	t.Parallel()
	e := setup(t)
	first := e.upload(t, report("a.go"), []byte("* @alice\n"), true)
	second := e.upload(t, report("b.go"), []byte("* @bob\n"), true)
	// A scan uploaded before the second but processed after it does not replace its
	// file: the order of uploads decides, not of processing.
	if _, err := e.db.ExecContext(t.Context(), "UPDATE asset_codeowners SET uploaded_at = ?", second.UploadedAt); err != nil {
		t.Fatal(err)
	}
	if _, err := e.db.ExecContext(t.Context(),
		"INSERT INTO scan_codeowners (scan_id, content) VALUES (?, ?)", first.ID, []byte("* @alice\n")); err != nil {
		t.Fatal(err)
	}
	tx, err := e.db.BeginTx(t.Context(), nil)
	if err != nil {
		t.Fatal(err)
	}
	imp, err := e.assign.ForImport(t.Context(), tx, assign.ImportScan{ScanID: first.ID, ProductID: e.product.ID, UploadedAt: first.UploadedAt})
	if err != nil {
		t.Fatal(err)
	}
	if err := imp.Adopt(t.Context(), []int64{first.Asset.ID}); err != nil {
		t.Fatal(err)
	}
	if err := tx.Commit(); err != nil {
		t.Fatal(err)
	}
	got := e.assignees(t)
	if got["a.go"] != e.alice || got["b.go"] != e.bob {
		t.Errorf("assignees = %v", got)
	}
	pr, err := e.assign.Rules(e.actor, e.product.ID)
	if err != nil || len(pr.Codeowners) != 1 || pr.Codeowners[0].ScanID != second.ID {
		t.Fatalf("codeowners = %+v, %v", pr.Codeowners, err)
	}
	if err := e.assign.DeleteCodeowners(e.actor, e.product.ID, first.Asset.ID); err != nil {
		t.Fatal(err)
	}
	if err := e.assign.DeleteCodeowners(e.actor, e.product.ID, first.Asset.ID); !errors.Is(err, assign.ErrNotFound) {
		t.Errorf("second delete = %v", err)
	}
	third := e.upload(t, report("c.go"), nil, true)
	if got := e.assignees(t); got["c.go"] != 0 || third.Stats.Assignment != nil {
		t.Errorf("after deleting the file: %v, %+v", got, third.Stats.Assignment)
	}
}

func TestUploadValidatesCodeowners(t *testing.T) {
	t.Parallel()
	e := setup(t)
	for _, content := range [][]byte{{}, []byte("\xff"), bytes.Repeat([]byte("a"), assign.MaxCodeownersSize+1)} {
		_, err := e.importer.PrepareUpload(e.actor, importer.UploadRequest{
			Product: "app", Format: parser.FormatSARIF, Target: repo, Codeowners: content,
		})
		var ve *importer.ValidationError
		if !errors.As(err, &ve) || ve.Field != "codeowners" {
			t.Errorf("%d bytes: %v", len(content), err)
		}
	}
}
