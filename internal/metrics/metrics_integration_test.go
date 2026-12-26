//go:build integration

package metrics_test

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"slices"
	"testing"
	"time"

	"github.com/synt0x-lab/triagex/internal/auth"
	"github.com/synt0x-lab/triagex/internal/authz"
	"github.com/synt0x-lab/triagex/internal/catalog"
	"github.com/synt0x-lab/triagex/internal/finding"
	"github.com/synt0x-lab/triagex/internal/importer/parser"
	"github.com/synt0x-lab/triagex/internal/metrics"
	"github.com/synt0x-lab/triagex/internal/platform/database"
	"github.com/synt0x-lab/triagex/internal/platform/database/dbtest"
	"github.com/synt0x-lab/triagex/internal/severity"
)

// t0 is when the world's first scans were uploaded: every finding's first seen.
var t0 = time.Date(2026, 1, 1, 12, 0, 0, 0, time.UTC)

// world: team alpha with products app (assets repo1, repo2) and web, team bravo
// with product api. All products have medium criticality, so the default SLA policy
// gives critical 30 days, high 60, medium 90, low 180, unknown 7 and info none.
type world struct {
	db       *sql.DB
	cat      *catalog.Service
	findings *finding.Service
	now      time.Time
	user     int64
	scans    int

	alpha, bravo         catalog.Team
	app, web, api        catalog.Product
	repo1, repo2, webRep catalog.Asset
	apiRepo              catalog.Asset
}

func newWorld(t *testing.T) *world {
	t.Helper()
	ctx := t.Context()
	w := &world{db: dbtest.OpenMigrated(t), now: t0}
	w.cat = catalog.NewService(catalog.Options{DB: w.db, Authorizer: authz.System{}})
	w.findings = finding.NewService(finding.Options{DB: w.db, Authorizer: authz.System{}, Now: func() time.Time { return w.now }})
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	var err error
	w.alpha, err = w.cat.CreateTeam(ctx, catalog.TeamInput{Slug: "alpha", Name: "Alpha"})
	must(err)
	w.bravo, err = w.cat.CreateTeam(ctx, catalog.TeamInput{Slug: "bravo", Name: "Bravo"})
	must(err)
	product := func(team catalog.Team, slug string) catalog.Product {
		p, err := w.cat.CreateProduct(ctx, catalog.ProductInput{TeamID: team.ID, Slug: slug, Name: slug})
		must(err)
		return p
	}
	asset := func(p catalog.Product, repo string) catalog.Asset {
		a, err := w.cat.CreateAsset(ctx, catalog.AssetInput{
			ProductID: p.ID, Type: catalog.AssetRepository, Identifier: "https://github.com/acme/" + repo,
		})
		must(err)
		return a
	}
	w.app, w.web, w.api = product(w.alpha, "app"), product(w.alpha, "web"), product(w.bravo, "api")
	w.repo1, w.repo2, w.webRep, w.apiRepo = asset(w.app, "repo1"), asset(w.app, "repo2"), asset(w.web, "web"), asset(w.api, "api")
	res, err := w.db.ExecContext(ctx, "INSERT INTO users (username, display_name) VALUES ('alice', 'Alice')")
	must(err)
	w.user, err = res.LastInsertId()
	must(err)
	return w
}

func vuln(tool, cve string, level severity.Level) *parser.Finding {
	purl := "pkg:npm/" + cve
	return &parser.Finding{
		Tool: tool, Kind: parser.KindVulnerability, RuleID: cve, Title: cve,
		VulnerabilityIDs: []string{cve},
		Location:         parser.Location{PackageURL: purl, PackageName: purl},
		Severity:         level, SeveritySource: severity.SourceParser,
		Identity: parser.Identity{Components: []string{parser.PackageKey(purl, "", "")}},
	}
}

func weakness(tool, path string) *parser.Finding {
	return &parser.Finding{
		Tool: tool, Kind: parser.KindWeakness, RuleID: "G101", Title: "G101 in " + path,
		Location: parser.Location{Path: path, StartLine: 1},
		Severity: severity.Medium, SeveritySource: severity.SourceParser,
		Identity: parser.Identity{Components: []string{path}},
	}
}

// apply imports a full scan of an asset's default version at w.now, like the importer.
func (w *world) apply(t *testing.T, p catalog.Product, a catalog.Asset, tools []string, fs ...*parser.Finding) {
	t.Helper()
	ctx := t.Context()
	w.scans++
	res, err := w.db.ExecContext(ctx,
		`INSERT INTO scans (product_id, asset_id, version_id, format, status, report_key, report_size, report_sha256,
		                    report_compressed, uploader_name, uploaded_at, stats)
		 VALUES (?, ?, ?, 'sarif', 'processing', ?, 1, UNHEX(SHA2(?, 256)), FALSE, 'test', ?, '{}')`,
		p.ID, a.ID, a.DefaultVersion.ID, fmt.Sprintf("test/%d", w.scans), fmt.Sprint(w.scans), w.now)
	if err != nil {
		t.Fatal(err)
	}
	scanID, err := res.LastInsertId()
	if err != nil {
		t.Fatal(err)
	}
	err = database.InTxWith(ctx, w.db, database.ReadCommitted, func(tx *sql.Tx) error {
		imp, err := w.findings.BeginImport(ctx, tx, finding.ImportParams{
			ScanID: scanID, UploadedAt: w.now, ProductID: p.ID, AssetID: a.ID, VersionID: a.DefaultVersion.ID,
			Format: parser.FormatSARIF, Tools: tools, CloseMissing: true,
		})
		if err != nil {
			return err
		}
		for _, f := range fs {
			if err := imp.Add(ctx, f); err != nil {
				return err
			}
		}
		if _, err := imp.Finish(ctx); err != nil {
			return err
		}
		return imp.Settle(ctx)
	})
	if err != nil {
		t.Fatal(err)
	}
}

// build imports the world's findings: at t0 everything, 54 days later a new finding
// of web and the mitigation of repo2's only finding.
func (w *world) build(t *testing.T) {
	t.Helper()
	b := vuln("trivy", "CVE-2026-0002", severity.High)
	bGrype := vuln("grype", "CVE-2026-0002", severity.High) // the same finding, a second tool
	w.apply(t, w.app, w.repo1, []string{"trivy", "grype"},
		vuln("trivy", "CVE-2026-0001", severity.Critical), b, bGrype,
		vuln("trivy", "CVE-2026-0003", severity.Unknown), vuln("trivy", "CVE-2026-0004", severity.Info))
	w.apply(t, w.app, w.repo2, []string{"gosec"}, weakness("gosec", "main.go"))
	w.apply(t, w.web, w.webRep, []string{"trivy"}, vuln("trivy", "CVE-2026-0005", severity.Low))
	w.apply(t, w.api, w.apiRepo, []string{"trivy"}, vuln("trivy", "CVE-2026-0009", severity.Critical))

	w.now = t0.AddDate(0, 0, 54)
	w.apply(t, w.web, w.webRep, []string{"trivy"},
		vuln("trivy", "CVE-2026-0005", severity.Low), vuln("trivy", "CVE-2026-0006", severity.Medium))
	w.apply(t, w.app, w.repo2, []string{"gosec"})
}

func (w *world) metrics(az authz.Authorizer) *metrics.Service {
	return metrics.NewService(metrics.Options{DB: w.db, Authorizer: az, Now: func() time.Time { return w.now }})
}

func (w *world) refresh(t *testing.T) metrics.RefreshResult {
	t.Helper()
	res, err := w.metrics(authz.System{}).Refresh(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	return res
}

func (w *world) changes(t *testing.T) int {
	t.Helper()
	var n int
	if err := w.db.QueryRowContext(t.Context(), "SELECT COUNT(*) FROM metrics_changes").Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}

// counts builds Counts from critical, high, medium, low, info and unknown.
func counts(v ...int) metrics.Counts {
	var c metrics.Counts
	copy(c[:], v)
	return c
}

func productNames(entries []metrics.Ranked) []string {
	out := []string{}
	for i := range entries {
		out = append(out, entries[i].Product.Name)
	}
	return out
}

// scoped is a caller with finding.view on some teams and products.
type scoped authz.Filter

func (s scoped) Authorize(_ context.Context, perm authz.Permission, res authz.Resource) error {
	if perm != authz.FindingView {
		return authz.ErrForbidden
	}
	if s.All || slices.Contains(s.TeamIDs, res.TeamID) || (res.ProductID != 0 && slices.Contains(s.ProductIDs, res.ProductID)) {
		return nil
	}
	return authz.ErrForbidden
}

func (s scoped) Scope(_ context.Context, perm authz.Permission) (authz.Filter, error) {
	if perm != authz.FindingView {
		return authz.Filter{}, nil
	}
	return authz.Filter(s), nil
}

func TestDashboards(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	w.build(t)
	ctx := t.Context()
	w.now = t0.AddDate(0, 0, 55) // critical and unknown overdue, high due soon
	if res := w.refresh(t); !res.Full || res.Products != 3 {
		t.Fatalf("first refresh = %+v, want a full rebuild of 3 products", res)
	}
	if n := w.changes(t); n != 0 {
		t.Errorf("%d change rows left after the refresh", n)
	}

	svc := w.metrics(authz.System{})
	d, err := svc.Global(ctx, metrics.DashboardOptions{})
	if err != nil {
		t.Fatal(err)
	}
	for _, tt := range []struct {
		name      string
		got, want metrics.Counts
	}{
		{"active", d.Active, counts(2, 1, 1, 1, 1, 1)},
		{"overdue", d.Overdue, counts(2, 0, 0, 0, 0, 1)},
		{"due soon", d.DueSoon, counts(0, 1)},
		{"new (triage)", d.Triage.New, counts(2, 1, 1, 1, 1, 1)},
		{"false positive", d.Triage.FalsePositive, counts()},
		{"new in 7 days", d.NewWeek, counts(0, 0, 1)},
		{"new in 30 days", d.NewMonth, counts(0, 0, 1)},
		{"mitigated in 7 days", d.MitigatedWeek, counts(0, 0, 1)},
	} {
		if tt.got != tt.want {
			t.Errorf("%s = %v, want %v", tt.name, tt.got, tt.want)
		}
	}
	if d.Products != 3 || d.Live || !d.AsOf.Equal(w.now) {
		t.Errorf("products %d, live %v, as of %v", d.Products, d.Live, d.AsOf)
	}
	if want := time.Date(2026, 2, 19, 0, 0, 0, 0, time.UTC); !d.WeekFrom.Equal(want) {
		t.Errorf("week from %v, want %v", d.WeekFrom, want)
	}
	tools := map[string]metrics.Counts{}
	for _, tc := range d.Tools {
		tools[tc.Tool] = tc.Active
	}
	if want := map[string]metrics.Counts{"trivy": counts(2, 1, 1, 1, 1, 1), "grype": counts(0, 1)}; !mapsEqual(tools, want) {
		t.Errorf("tools = %v, want %v (gosec has no active finding)", tools, want)
	}
	if got := productNames(d.TopBySeverity); !slices.Equal(got, []string{"app", "api", "web"}) {
		t.Errorf("top by severity = %q", got)
	}
	if got := productNames(d.TopByOverdue); !slices.Equal(got, []string{"app", "api"}) {
		t.Errorf("top by overdue = %q", got)
	}
	if p := d.TopBySeverity[0].Product; p.Team.Slug != "alpha" || p.Slug != "app" {
		t.Errorf("product ref = %+v", p)
	}

	// The summaries add up to the live product dashboards at the same time.
	var live metrics.Numbers
	for _, p := range []catalog.Product{w.app, w.web, w.api} {
		pd, err := svc.Product(ctx, p.ID)
		if err != nil {
			t.Fatal(err)
		}
		live = addNumbers(live, pd.Numbers)
	}
	if live != d.Numbers {
		t.Errorf("live sum %+v\n != summary %+v", live, d.Numbers)
	}
	// Every counted active finding is in exactly one priority band.
	var bands metrics.Counts
	for _, c := range d.Priority {
		for i := range bands {
			bands[i] += c[i]
		}
	}
	if bands != d.Active {
		t.Errorf("priority bands %v add up to %v, active %v", d.Priority, bands, d.Active)
	}

	// The product dashboard ranks assets; repo2 has nothing active.
	pd, err := svc.Product(ctx, w.app.ID)
	if err != nil {
		t.Fatal(err)
	}
	if !pd.Live || len(pd.TopBySeverity) != 1 || pd.TopBySeverity[0].Asset.ID != w.repo1.ID ||
		pd.TopBySeverity[0].Asset.Name == "" || pd.TopBySeverity[0].Active != counts(1, 1, 0, 0, 1, 1) {
		t.Errorf("product dashboard top assets = %+v", pd.TopBySeverity)
	}
}

func TestDashboardScopes(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	w.build(t)
	ctx := t.Context()
	w.now = t0.AddDate(0, 0, 55)
	w.refresh(t)

	alpha := w.metrics(scoped{TeamIDs: []int64{w.alpha.ID}})
	d, err := alpha.Global(ctx, metrics.DashboardOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if d.Products != 2 || d.Active.Get(severity.Critical) != 1 || !slices.Equal(productNames(d.TopBySeverity), []string{"app", "web"}) {
		t.Errorf("team alpha's global dashboard: %d products, active %v, top %q", d.Products, d.Active, productNames(d.TopBySeverity))
	}
	if _, err := alpha.Team(ctx, w.alpha.ID, metrics.DashboardOptions{}); err != nil {
		t.Errorf("own team: %v", err)
	}
	// Foreign and missing are the same.
	for name, call := range map[string]func() error{
		"foreign team":    func() error { _, err := alpha.Team(ctx, w.bravo.ID, metrics.DashboardOptions{}); return err },
		"missing team":    func() error { _, err := alpha.Team(ctx, w.bravo.ID+100, metrics.DashboardOptions{}); return err },
		"foreign product": func() error { _, err := alpha.Product(ctx, w.api.ID); return err },
		"missing product": func() error { _, err := alpha.Product(ctx, w.api.ID+100); return err },
	} {
		if err := call(); !errors.Is(err, metrics.ErrNotFound) {
			t.Errorf("%s: %v, want ErrNotFound", name, err)
		}
	}

	// A product-level role on api: its team's dashboard shows only api.
	apiOnly := w.metrics(scoped{ProductIDs: []int64{w.api.ID}})
	d, err = apiOnly.Team(ctx, w.bravo.ID, metrics.DashboardOptions{})
	if err != nil || d.Products != 1 || d.Active != counts(1) {
		t.Errorf("product role, team dashboard: %+v, %v", d, err)
	}
	if _, err := apiOnly.Team(ctx, w.alpha.ID, metrics.DashboardOptions{}); !errors.Is(err, metrics.ErrNotFound) {
		t.Errorf("product role, other team: %v", err)
	}

	// Nobody: an empty global dashboard.
	d, err = w.metrics(scoped{}).Global(ctx, metrics.DashboardOptions{})
	if err != nil || d.Products != 0 || d.Active.Total() != 0 || len(d.TopBySeverity) != 0 || !d.AsOf.IsZero() {
		t.Errorf("empty scope: %+v, %v", d, err)
	}

	// Product tags: only the tagged products count, within the scope.
	if _, err := w.cat.CreateTag(ctx, catalog.TagInput{Name: "pci"}); err != nil {
		t.Fatal(err)
	}
	for _, p := range []catalog.Product{w.web, w.api} {
		if _, err := w.cat.UpdateProduct(ctx, p.ID, catalog.ProductPatch{Tags: &[]string{"pci"}}); err != nil {
			t.Fatal(err)
		}
	}
	pci := metrics.DashboardOptions{Tags: []string{"PCI"}}
	d, err = w.metrics(authz.System{}).Global(ctx, pci)
	if err != nil || d.Products != 2 || !slices.Equal(d.Tags, []string{"pci"}) {
		t.Errorf("global dashboard tagged pci: %d products, tags %v, %v", d.Products, d.Tags, err)
	}
	d, err = alpha.Global(ctx, pci)
	if err != nil || d.Products != 1 || slices.ContainsFunc(productNames(d.TopBySeverity), func(n string) bool { return n != "web" }) {
		t.Errorf("team alpha's global dashboard tagged pci: %d products, top %q, %v", d.Products, productNames(d.TopBySeverity), err)
	}
	d, err = alpha.Team(ctx, w.alpha.ID, metrics.DashboardOptions{Tags: []string{"nope"}})
	if err != nil || d.Products != 0 || d.Active.Total() != 0 {
		t.Errorf("team dashboard with an unknown tag: %d products, %v", d.Products, err)
	}
	var re *metrics.RangeError
	if _, err := alpha.Global(ctx, metrics.DashboardOptions{Tags: []string{"no tag"}}); !errors.As(err, &re) || re.Field != "tag" {
		t.Errorf("invalid tag: %v", err)
	}
	tr, err := alpha.TeamTrends(ctx, w.alpha.ID, metrics.TrendOptions{Days: 7, Tags: []string{"pci"}})
	if err != nil || !slices.Equal(tr.Tags, []string{"pci"}) {
		t.Errorf("team trends tagged pci: %v, %v", tr.Tags, err)
	}
	if _, err := alpha.ProductTrends(ctx, w.app.ID, metrics.TrendOptions{Tags: []string{"pci"}}); !errors.As(err, &re) {
		t.Errorf("product trends with a tag: %v", err)
	}

	// A visible team without products has an empty dashboard, not 404.
	empty, err := w.cat.CreateTeam(ctx, catalog.TeamInput{Slug: "empty", Name: "Empty"})
	if err != nil {
		t.Fatal(err)
	}
	if d, err := w.metrics(scoped{TeamIDs: []int64{empty.ID}}).Team(ctx, empty.ID, metrics.DashboardOptions{}); err != nil || d.Products != 0 {
		t.Errorf("empty team: %+v, %v", d, err)
	}
}

func TestRefreshFollowsChangesAndTheClock(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	w.build(t)
	ctx := t.Context()
	global := func() metrics.Dashboard {
		t.Helper()
		d, err := w.metrics(authz.System{}).Global(ctx, metrics.DashboardOptions{})
		if err != nil {
			t.Fatal(err)
		}
		return d
	}

	// One hour before the high finding (first seen t0, 60 days) is due.
	w.now = t0.AddDate(0, 0, 60).Add(-time.Hour)
	if res := w.refresh(t); !res.Full {
		t.Fatalf("first run of the day = %+v, want a full rebuild", res)
	}
	if res := w.refresh(t); res.Full || res.Products != 0 {
		t.Errorf("nothing changed: %+v", res)
	}

	// A triage change is recorded and refreshes its product only.
	id := w.findingID(t, "CVE-2026-0003") // unknown, overdue
	rev := w.revision(t, id)
	if _, err := w.findings.Decide(auth.WithPrincipal(ctx, auth.Principal{UserID: w.user}), id,
		finding.DecisionInput{State: finding.TriageFalsePositive, Justification: "not used", Revision: rev}); err != nil {
		t.Fatal(err)
	}
	if res := w.refresh(t); res.Products != 1 {
		t.Errorf("after a decision: %+v, want 1 product", res)
	}
	d := global()
	if d.Triage.FalsePositive != counts(0, 0, 0, 0, 0, 1) || d.Active.Get(severity.Unknown) != 0 || d.Overdue != counts(2) {
		t.Errorf("after the decision: false positive %v, active %v, overdue %v", d.Triage.FalsePositive, d.Active, d.Overdue)
	}

	// Two hours later, the same day: the high finding became overdue without any
	// change; the clock check refreshes its product.
	w.now = w.now.Add(2 * time.Hour)
	if res := w.refresh(t); res.Full || res.Products != 1 {
		t.Errorf("due date passed: %+v, want app refreshed", res)
	}
	if d := global(); d.Overdue != counts(2, 1) || d.DueSoon.Total() != 0 {
		t.Errorf("after the due date: overdue %v, due soon %v", d.Overdue, d.DueSoon)
	}

	// The medium finding of web (first seen on day 54, 90 days: due on day 144) comes
	// within the 7 warning days on day 137 at noon.
	w.now = t0.AddDate(0, 0, 137).Add(-time.Hour)
	w.refresh(t) // a new day: full rebuild
	if d := global(); d.DueSoon.Get(severity.Medium) != 0 {
		t.Fatalf("before the warning period: due soon %v", d.DueSoon)
	}
	w.now = w.now.Add(2 * time.Hour)
	if res := w.refresh(t); res.Full || res.Products != 1 {
		t.Errorf("warning period reached: %+v, want web refreshed", res)
	}
	if d := global(); d.DueSoon.Get(severity.Medium) != 1 {
		t.Errorf("in the warning period: due soon %v", d.DueSoon)
	}
}

// TestRefreshKeepsUncommittedChanges: a change row of a transaction that commits
// after the refresh read the log is not deleted by it.
func TestRefreshKeepsUncommittedChanges(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	w.build(t)
	ctx := t.Context()
	w.now = t0.AddDate(0, 0, 55)
	w.refresh(t)

	tx, err := w.db.BeginTx(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback() }()
	if _, err := tx.ExecContext(ctx, "INSERT INTO metrics_changes (product_id) VALUES (?)", w.web.ID); err != nil {
		t.Fatal(err)
	}
	// A committed change of another product, with a higher ID than the open one.
	if _, err := w.db.ExecContext(ctx, "INSERT INTO metrics_changes (product_id) VALUES (?)", w.api.ID); err != nil {
		t.Fatal(err)
	}
	if res := w.refresh(t); res.Products != 1 {
		t.Errorf("refresh with an open transaction: %+v, want api only", res)
	}
	if err := tx.Commit(); err != nil {
		t.Fatal(err)
	}
	if n := w.changes(t); n != 1 {
		t.Fatalf("change rows after commit = %d, want the late one", n)
	}
	if res := w.refresh(t); res.Products != 1 || w.changes(t) != 0 {
		t.Errorf("next refresh: %+v, %d rows left", res, w.changes(t))
	}
}

func TestRefreshRunsOnce(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	ctx := t.Context()
	err := database.WithLock(ctx, w.db, "metrics/refresh", time.Second, func() error {
		res, err := w.metrics(authz.System{}).Refresh(ctx)
		if err != nil || !res.Skipped {
			t.Errorf("Refresh while another run holds the lock = %+v, %v", res, err)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
}

func (w *world) findingID(t *testing.T, title string) int64 {
	t.Helper()
	var id int64
	if err := w.db.QueryRowContext(t.Context(), "SELECT id FROM findings WHERE title = ?", title).Scan(&id); err != nil {
		t.Fatal(err)
	}
	return id
}

func (w *world) revision(t *testing.T, id int64) int {
	t.Helper()
	d, err := w.findings.Get(t.Context(), id)
	if err != nil {
		t.Fatal(err)
	}
	return d.TriageRevision
}

func addNumbers(a, b metrics.Numbers) metrics.Numbers {
	add := func(x, y metrics.Counts) metrics.Counts {
		for i := range x {
			x[i] += y[i]
		}
		return x
	}
	a.Active, a.Overdue, a.DueSoon = add(a.Active, b.Active), add(a.Overdue, b.Overdue), add(a.DueSoon, b.DueSoon)
	a.Triage.New, a.Triage.Confirmed = add(a.Triage.New, b.Triage.New), add(a.Triage.Confirmed, b.Triage.Confirmed)
	a.Triage.FalsePositive = add(a.Triage.FalsePositive, b.Triage.FalsePositive)
	a.Triage.RiskAccepted = add(a.Triage.RiskAccepted, b.Triage.RiskAccepted)
	a.Triage.NotApplicable = add(a.Triage.NotApplicable, b.Triage.NotApplicable)
	a.Triage.Duplicate = add(a.Triage.Duplicate, b.Triage.Duplicate)
	a.NewWeek, a.NewMonth = add(a.NewWeek, b.NewWeek), add(a.NewMonth, b.NewMonth)
	a.MitigatedWeek, a.MitigatedMonth = add(a.MitigatedWeek, b.MitigatedWeek), add(a.MitigatedMonth, b.MitigatedMonth)
	a.KEV = add(a.KEV, b.KEV)
	for i := range a.Priority {
		a.Priority[i] = add(a.Priority[i], b.Priority[i])
	}
	return a
}

func mapsEqual(a, b map[string]metrics.Counts) bool {
	if len(a) != len(b) {
		return false
	}
	for k, v := range a {
		if w, ok := b[k]; !ok || w != v {
			return false
		}
	}
	return true
}
