//go:build integration

package finding_test

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"testing"
	"time"

	"github.com/synt0x-lab/triagex/internal/authz"
	"github.com/synt0x-lab/triagex/internal/catalog"
	"github.com/synt0x-lab/triagex/internal/finding"
	"github.com/synt0x-lab/triagex/internal/importer/parser"
	"github.com/synt0x-lab/triagex/internal/platform/database/dbtest"
	"github.com/synt0x-lab/triagex/internal/risk"
	"github.com/synt0x-lab/triagex/internal/severity"
)

// fixture is a product with one repository asset (versions main and dev) and a
// finding service that sees everything.
type fixture struct {
	db      *sql.DB
	svc     *finding.Service
	cat     *catalog.Service
	product catalog.Product
	asset   catalog.Asset
	main    int64
	dev     int64
	clock   time.Time
	scans   int
	// lastScan is the ID of the scan applied last.
	lastScan int64
}

func newFixture(t *testing.T) *fixture {
	t.Helper()
	db := dbtest.OpenMigrated(t)
	ctx := t.Context()
	cat := catalog.NewService(catalog.Options{DB: db, Authorizer: authz.System{}})
	team, err := cat.CreateTeam(ctx, catalog.TeamInput{Slug: "team", Name: "Team"})
	if err != nil {
		t.Fatal(err)
	}
	product, err := cat.CreateProduct(ctx, catalog.ProductInput{TeamID: team.ID, Slug: "app", Name: "App"})
	if err != nil {
		t.Fatal(err)
	}
	asset, err := cat.CreateAsset(ctx, catalog.AssetInput{
		ProductID: product.ID, Type: catalog.AssetRepository, Identifier: "https://github.com/acme/app",
	})
	if err != nil {
		t.Fatal(err)
	}
	dev, err := cat.CreateVersion(ctx, asset.ID, catalog.VersionInput{Name: "dev"})
	if err != nil {
		t.Fatal(err)
	}
	return &fixture{
		db: db, svc: finding.NewService(finding.Options{DB: db, Authorizer: authz.System{}}),
		cat: cat, product: product, asset: asset, main: asset.DefaultVersion.ID, dev: dev.ID,
		clock: time.Date(2026, 1, 1, 12, 0, 0, 0, time.UTC),
	}
}

// scan is a scan to apply; zero fields get defaults (version main, the next upload
// time, format SARIF, the tools of the findings, close_missing true).
type scan struct {
	version  int64
	at       time.Time
	format   parser.Format
	tools    []string
	partial  bool
	findings []*parser.Finding
}

// apply records a scan row and applies the scan in a READ COMMITTED transaction,
// like the importer does.
func (fx *fixture) apply(t *testing.T, s scan) (finding.Counts, error) {
	t.Helper()
	ctx := t.Context()
	if s.version == 0 {
		s.version = fx.main
	}
	if s.at.IsZero() {
		fx.clock = fx.clock.Add(time.Minute)
		s.at = fx.clock
	}
	if s.format == "" {
		s.format = parser.FormatSARIF
	}
	if s.tools == nil {
		seen := map[string]bool{}
		for _, f := range s.findings {
			if !seen[f.Tool] {
				seen[f.Tool] = true
				s.tools = append(s.tools, f.Tool)
			}
		}
	}
	scanID := fx.insertScan(t, s.at, s.version)

	tx, err := fx.db.BeginTx(ctx, &sql.TxOptions{Isolation: sql.LevelReadCommitted})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback() }()
	imp, err := fx.svc.BeginImport(ctx, tx, finding.ImportParams{
		ScanID: scanID, UploadedAt: s.at, ProductID: fx.product.ID, AssetID: fx.asset.ID, VersionID: s.version,
		Format: s.format, Tools: s.tools, CloseMissing: !s.partial,
	})
	if err != nil {
		return finding.Counts{}, err
	}
	for _, f := range s.findings {
		if err := imp.Add(ctx, f); err != nil {
			t.Fatal(err)
		}
	}
	counts, err := imp.Finish(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if err := imp.Settle(ctx); err != nil {
		t.Fatal(err)
	}
	// Like the importer: a scan with held mitigations is held as a whole.
	if counts.Held > 0 {
		if _, err := tx.ExecContext(ctx, "UPDATE scans SET mitigations_held = ?, held_status = 'held' WHERE id = ?", counts.Held, scanID); err != nil {
			t.Fatal(err)
		}
	}
	if err := tx.Commit(); err != nil {
		t.Fatal(err)
	}
	fx.lastScan = scanID
	fx.verify(t)
	return counts, nil
}

// verify fails the test if the summary columns of a finding do not match its
// occurrences.
func (fx *fixture) verify(t *testing.T) {
	t.Helper()
	if _, err := fx.svc.Verify(t.Context(), func(i finding.Inconsistency) error {
		t.Errorf("inconsistent finding: %+v", i)
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := fx.svc.VerifyProposals(t.Context(), func(i finding.ProposalInconsistency) error {
		t.Errorf("inconsistent pending proposal: %+v", i)
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	// Risk scores: every finding scored with the policy in force.
	if _, err := risk.Verify(t.Context(), fx.db, func(i risk.Inconsistency) error {
		t.Errorf("inconsistent risk score: %+v", i)
		return nil
	}); err != nil {
		t.Fatal(err)
	}
}

func (fx *fixture) mustApply(t *testing.T, s scan) finding.Counts {
	t.Helper()
	counts, err := fx.apply(t, s)
	if err != nil {
		t.Fatal(err)
	}
	return counts
}

func (fx *fixture) insertScan(t *testing.T, at time.Time, version int64) int64 {
	t.Helper()
	fx.scans++
	res, err := fx.db.ExecContext(t.Context(),
		`INSERT INTO scans (product_id, asset_id, version_id, format, status, report_key, report_size, report_sha256,
		                    report_compressed, uploader_name, uploaded_at, stats)
		 VALUES (?, ?, ?, 'sarif', 'processing', ?, 1, UNHEX(SHA2(?, 256)), FALSE, 'test', ?, '{}')`,
		fx.product.ID, fx.asset.ID, version, fmt.Sprintf("test/%d", fx.scans), fmt.Sprint(fx.scans), at)
	if err != nil {
		t.Fatal(err)
	}
	id, err := res.LastInsertId()
	if err != nil {
		t.Fatal(err)
	}
	return id
}

// setHold sets the mitigation hold of the instance default policy.
func (fx *fixture) setHold(t *testing.T, h finding.MitigationHold) {
	t.Helper()
	if _, err := fx.db.ExecContext(t.Context(),
		"UPDATE triage_policies SET document = JSON_SET(document, '$.mitigation_hold', JSON_OBJECT('enabled', IF(?, CAST('true' AS JSON), CAST('false' AS JSON)), 'min_percent', ?, 'min_count', ?)) WHERE product_id IS NULL",
		h.Enabled, h.MinPercent, h.MinCount); err != nil {
		t.Fatal(err)
	}
}

// list returns the findings of the asset, optionally in one version.
func (fx *fixture) list(t *testing.T, opts finding.ListOptions) []finding.Finding {
	t.Helper()
	opts.AssetID = fx.asset.ID
	opts.Limit = 200
	page, err := fx.svc.List(t.Context(), opts)
	if err != nil {
		t.Fatal(err)
	}
	return page.Items
}

func (fx *fixture) get(t *testing.T, id int64) finding.Detail {
	t.Helper()
	d, err := fx.svc.Get(t.Context(), id)
	if err != nil {
		t.Fatal(err)
	}
	return d
}

// weakness is a code finding of a tool, identified by its file.
func weakness(tool, rule, path string) *parser.Finding {
	return &parser.Finding{
		Tool: tool, Kind: parser.KindWeakness, RuleID: rule, Title: rule + " in " + path,
		Location: parser.Location{Path: path, StartLine: 1},
		Severity: severity.Medium, SeveritySource: severity.SourceParser,
		Identity: parser.Identity{Components: []string{path}},
	}
}

// vuln is a dependency vulnerability reported by a tool.
func vuln(tool, cve, purl string, level severity.Level) *parser.Finding {
	return &parser.Finding{
		Tool: tool, Kind: parser.KindVulnerability, RuleID: cve, Title: cve,
		VulnerabilityIDs: []string{cve},
		Location:         parser.Location{PackageURL: purl, PackageName: purl},
		Severity:         level, SeveritySource: severity.SourceParser,
		Identity: parser.Identity{Components: []string{parser.PackageKey(purl, "", "")}},
	}
}

func counts(n, u, r, m, d int) finding.Counts {
	return finding.Counts{New: n, Unchanged: u, Reopened: r, Mitigated: m, Duplicates: d}
}

func TestReimportLifecycle(t *testing.T) {
	t.Parallel()
	fx := newFixture(t)
	a, b := weakness("gosec", "G101", "a.go"), weakness("gosec", "G101", "b.go")

	if got := fx.mustApply(t, scan{findings: []*parser.Finding{a, b}}); got != counts(2, 0, 0, 0, 0) {
		t.Errorf("first scan: %+v", got)
	}
	if got := fx.mustApply(t, scan{findings: []*parser.Finding{a, b}}); got != counts(0, 2, 0, 0, 0) {
		t.Errorf("same scan again: %+v", got)
	}
	if got := fx.mustApply(t, scan{findings: []*parser.Finding{a}}); got != counts(0, 1, 0, 1, 0) {
		t.Errorf("b fixed: %+v", got)
	}
	open := fx.list(t, finding.ListOptions{Status: finding.StatusOpen})
	mitigated := fx.list(t, finding.ListOptions{Status: finding.StatusMitigated})
	if len(open) != 1 || len(mitigated) != 1 || mitigated[0].Title != b.Title {
		t.Fatalf("open = %+v\nmitigated = %+v", open, mitigated)
	}
	if got := fx.mustApply(t, scan{findings: []*parser.Finding{a, b}}); got != counts(0, 1, 1, 0, 0) {
		t.Errorf("b back: %+v", got)
	}

	d := fx.get(t, mitigated[0].ID)
	if len(d.Occurrences) != 1 || len(d.Sources) != 1 {
		t.Fatalf("detail = %+v", d)
	}
	o := d.Occurrences[0]
	if o.Status != finding.StatusOpen || o.ReopenCount != 1 || o.ReopenedAt.IsZero() || !o.MitigatedAt.IsZero() ||
		o.Version.ID != fx.main || o.FirstScanID == o.LastScanID {
		t.Errorf("occurrence = %+v", o)
	}
	if d.Status != finding.StatusOpen || !d.LastSeenAt.Equal(fx.clock) || d.FirstSeenAt.Equal(d.LastSeenAt) {
		t.Errorf("finding = %+v", d.Finding)
	}
}

func TestPartialScanMitigatesNothing(t *testing.T) {
	t.Parallel()
	fx := newFixture(t)
	a, b := weakness("gosec", "G101", "a.go"), weakness("gosec", "G101", "b.go")
	fx.mustApply(t, scan{findings: []*parser.Finding{a, b}})

	if got := fx.mustApply(t, scan{findings: []*parser.Finding{a}, partial: true}); got != counts(0, 1, 0, 0, 0) {
		t.Errorf("partial scan: %+v", got)
	}
	if open := fx.list(t, finding.ListOptions{Status: finding.StatusOpen}); len(open) != 2 {
		t.Errorf("open after a partial scan = %d, want 2", len(open))
	}
	// A full scan of a tool without results mitigates everything of that tool.
	if got := fx.mustApply(t, scan{tools: []string{"gosec"}}); got != counts(0, 0, 0, 2, 0) {
		t.Errorf("empty full scan: %+v", got)
	}
}

func TestScopesAreSeparate(t *testing.T) {
	t.Parallel()
	fx := newFixture(t)
	gosec := weakness("gosec", "G101", "a.go")
	codeql := weakness("CodeQL", "go/sql-injection", "a.go")
	fx.mustApply(t, scan{findings: []*parser.Finding{gosec, codeql}})

	// A scan of one tool does not mitigate the findings of another tool, of another
	// format or of another version.
	if got := fx.mustApply(t, scan{tools: []string{"semgrep"}}); got != counts(0, 0, 0, 0, 0) {
		t.Errorf("other tool: %+v", got)
	}
	if got := fx.mustApply(t, scan{tools: []string{"gosec"}, format: parser.FormatTrivy}); got != counts(0, 0, 0, 0, 0) {
		t.Errorf("other format: %+v", got)
	}
	if got := fx.mustApply(t, scan{tools: []string{"gosec"}, version: fx.dev}); got != counts(0, 0, 0, 0, 0) {
		t.Errorf("other version: %+v", got)
	}
	if got := fx.mustApply(t, scan{tools: []string{"gosec"}}); got != counts(0, 0, 0, 1, 0) {
		t.Errorf("gosec only: %+v", got)
	}
	if open := fx.list(t, finding.ListOptions{Status: finding.StatusOpen}); len(open) != 1 || open[0].RuleID != codeql.RuleID {
		t.Errorf("open = %+v", open)
	}
}

func TestVulnerabilitiesAreCorrelatedAcrossTools(t *testing.T) {
	t.Parallel()
	fx := newFixture(t)
	// Two tools report the same CVE in the same package (different installed
	// versions do not matter); the CVSS-based rating wins.
	trivy := vuln("Trivy", "CVE-2024-3094", "pkg:deb/debian/xz-utils@5.6.0", severity.Low)
	grype := vuln("Grype", "CVE-2024-3094", "pkg:deb/debian/xz-utils@5.6.1", severity.High)
	grype.SeveritySource = severity.SourceCVSS
	grype.CVSS = &severity.CVSS{Version: "3.1", Vector: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", Score: 7.5}

	if got := fx.mustApply(t, scan{findings: []*parser.Finding{trivy, grype}}); got != counts(1, 0, 0, 0, 0) {
		t.Errorf("first scan: %+v", got)
	}
	items := fx.list(t, finding.ListOptions{})
	if len(items) != 1 {
		t.Fatalf("findings = %+v", items)
	}
	f := items[0]
	if f.VulnerabilityID != "CVE-2024-3094" || f.Package != "pkg:deb/debian/xz-utils" ||
		f.Severity != severity.High || f.SeveritySource != severity.SourceCVSS {
		t.Errorf("finding = %+v", f)
	}
	d := fx.get(t, f.ID)
	if len(d.Sources) != 2 {
		t.Fatalf("sources = %+v", d.Sources)
	}
	for _, s := range d.Sources {
		if s.Tool == "Grype" && (s.CVSS == nil || s.CVSS.Score != 7.5 || s.Details.Location.PackageURL != grype.Location.PackageURL) {
			t.Errorf("grype source = %+v", s)
		}
	}

	// The finding stays open while one tool still reports it.
	if got := fx.mustApply(t, scan{tools: []string{"Grype"}}); got != counts(0, 0, 0, 0, 0) {
		t.Errorf("grype fixed: %+v", got)
	}
	if got := fx.list(t, finding.ListOptions{Status: finding.StatusOpen}); len(got) != 1 {
		t.Errorf("open after one tool stopped reporting = %d", len(got))
	}
	if got := fx.mustApply(t, scan{tools: []string{"Trivy"}}); got != counts(0, 0, 0, 1, 0) {
		t.Errorf("trivy fixed: %+v", got)
	}
}

func TestDuplicateResultsInOneReport(t *testing.T) {
	t.Parallel()
	fx := newFixture(t)
	a := weakness("gosec", "G101", "a.go")
	if got := fx.mustApply(t, scan{findings: []*parser.Finding{a, a, a}}); got != counts(1, 0, 0, 0, 2) {
		t.Errorf("duplicates: %+v", got)
	}
	// Same CVE and package in two places (different fingerprints): one finding with
	// two sources, counted once.
	x := vuln("Trivy", "CVE-2024-1", "pkg:npm/lodash@4.17.20", severity.High)
	y := vuln("Trivy", "CVE-2024-1", "pkg:npm/lodash@4.17.20", severity.High)
	y.Identity.Components = append(y.Identity.Components, "web/package-lock.json")
	if got := fx.mustApply(t, scan{findings: []*parser.Finding{a, x, y}}); got != counts(1, 1, 0, 0, 0) {
		t.Errorf("one vulnerability in two places: %+v", got)
	}
	vulns := fx.list(t, finding.ListOptions{Kinds: []parser.Kind{parser.KindVulnerability}})
	if len(vulns) != 1 || len(fx.get(t, vulns[0].ID).Sources) != 2 {
		t.Errorf("vulnerabilities = %+v", vulns)
	}
}

func TestOutOfOrderScans(t *testing.T) {
	t.Parallel()
	fx := newFixture(t)
	early, late := fx.clock.Add(time.Minute), fx.clock.Add(2*time.Minute)
	a := weakness("gosec", "G101", "a.go")

	fx.mustApply(t, scan{at: late, findings: []*parser.Finding{a}})
	// An older scan of the same scope arrives late: it is superseded and changes nothing.
	if _, err := fx.apply(t, scan{at: early, tools: []string{"gosec", "CodeQL"}}); !errors.Is(err, finding.ErrSuperseded) {
		t.Fatalf("older scan: %v, want ErrSuperseded", err)
	}
	if open := fx.list(t, finding.ListOptions{Status: finding.StatusOpen}); len(open) != 1 {
		t.Errorf("open after a superseded scan = %d", len(open))
	}
	var scopes int
	if err := fx.db.QueryRowContext(t.Context(), "SELECT COUNT(*) FROM scan_scopes").Scan(&scopes); err != nil || scopes != 1 {
		t.Errorf("scopes = %d, %v; the superseded scan must not create its CodeQL scope", scopes, err)
	}

	// An older scan of another version is applied, but does not overwrite the
	// finding's newer title or last-seen time.
	renamed := weakness("gosec", "G101", "a.go")
	renamed.Title = "old title"
	if got := fx.mustApply(t, scan{at: early, version: fx.dev, findings: []*parser.Finding{renamed}}); got != counts(1, 0, 0, 0, 0) {
		t.Errorf("older scan of dev: %+v", got)
	}
	items := fx.list(t, finding.ListOptions{})
	if len(items) != 1 || items[0].Title != a.Title || !items[0].LastSeenAt.Equal(late) || !items[0].FirstSeenAt.Equal(early) {
		t.Fatalf("findings = %+v", items)
	}
	d := fx.get(t, items[0].ID)
	if len(d.Occurrences) != 2 || len(d.Sources) != 1 || d.Sources[0].Title != a.Title {
		t.Errorf("detail = %+v", d)
	}
}

// TestOutOfOrderScopes applies scans of two scopes of one version in the reverse
// order of their upload: neither is superseded, and the times only widen.
func TestOutOfOrderScopes(t *testing.T) {
	t.Parallel()
	fx := newFixture(t)
	early, late := fx.clock.Add(time.Minute), fx.clock.Add(2*time.Minute)
	trivy := vuln("Trivy", "CVE-2024-3094", "pkg:deb/debian/xz-utils@5.6.0", severity.High)
	grype := vuln("Grype", "CVE-2024-3094", "pkg:deb/debian/xz-utils@5.6.0", severity.High)
	grype.Title = "older title"

	fx.mustApply(t, scan{at: late, findings: []*parser.Finding{trivy}})
	if got := fx.mustApply(t, scan{at: early, findings: []*parser.Finding{grype}}); got != counts(0, 1, 0, 0, 0) {
		t.Errorf("older scan of another scope: %+v", got)
	}
	items := fx.list(t, finding.ListOptions{})
	if len(items) != 1 || items[0].Title != trivy.Title || !items[0].FirstSeenAt.Equal(early) || !items[0].LastSeenAt.Equal(late) {
		t.Fatalf("findings = %+v", items)
	}
	d := fx.get(t, items[0].ID)
	o := d.Occurrences[0]
	if !o.FirstSeenAt.Equal(early) || !o.LastSeenAt.Equal(late) || o.LastScanID != 1 || o.FirstScanID != 1 {
		t.Errorf("occurrence = %+v; want seen %s–%s, last scan 1", o, early, late)
	}
}

func TestVersionFilterAndStatus(t *testing.T) {
	t.Parallel()
	fx := newFixture(t)
	a := weakness("gosec", "G101", "a.go")
	fx.mustApply(t, scan{findings: []*parser.Finding{a}})
	fx.mustApply(t, scan{version: fx.dev, findings: []*parser.Finding{a}})
	fx.mustApply(t, scan{version: fx.dev, tools: []string{"gosec"}}) // fixed on dev

	if got := fx.list(t, finding.ListOptions{VersionID: fx.dev, Status: finding.StatusMitigated}); len(got) != 1 {
		t.Errorf("mitigated on dev = %d, want 1", len(got))
	}
	if got := fx.list(t, finding.ListOptions{VersionID: fx.main, Status: finding.StatusOpen}); len(got) != 1 {
		t.Errorf("open on main = %d, want 1", len(got))
	}
	if got := fx.list(t, finding.ListOptions{Status: finding.StatusMitigated}); len(got) != 0 {
		t.Errorf("mitigated anywhere = %d, want 0 (still open on main)", len(got))
	}
}

func TestLargeScansAreBatched(t *testing.T) {
	t.Parallel()
	fx := newFixture(t)
	fx.setHold(t, finding.MitigationHold{MinPercent: 50, MinCount: 10}) // off: this test is about batches
	many := func(n int) []*parser.Finding {
		out := make([]*parser.Finding, n)
		for i := range out {
			out[i] = weakness("gosec", "G101", fmt.Sprintf("pkg/file%05d.go", i))
		}
		return out
	}
	if got := fx.mustApply(t, scan{findings: many(2300)}); got != counts(2300, 0, 0, 0, 0) {
		t.Errorf("first scan: %+v", got)
	}
	if got := fx.mustApply(t, scan{findings: many(1100)}); got != counts(0, 1100, 0, 1200, 0) {
		t.Errorf("second scan: %+v", got)
	}
	if got := fx.mustApply(t, scan{findings: many(2300)}); got != counts(0, 1100, 1200, 0, 0) {
		t.Errorf("third scan: %+v", got)
	}
}

func TestAssetWithFindingsCannotBeDeleted(t *testing.T) {
	t.Parallel()
	fx := newFixture(t)
	fx.mustApply(t, scan{version: fx.dev, findings: []*parser.Finding{weakness("gosec", "G101", "a.go")}})
	var ce *catalog.ConflictError
	if err := fx.cat.DeleteVersion(t.Context(), fx.dev); !errors.As(err, &ce) || ce.Reason != catalog.ReasonNotEmpty {
		t.Errorf("DeleteVersion() with findings = %v, want not_empty", err)
	}
	if err := fx.cat.DeleteAsset(t.Context(), fx.asset.ID); !errors.As(err, &ce) || ce.Reason != catalog.ReasonNotEmpty {
		t.Errorf("DeleteAsset() with findings = %v, want not_empty", err)
	}
}

// denyAll is a caller without any permission.
type denyAll struct{}

func (denyAll) Authorize(context.Context, authz.Permission, authz.Resource) error {
	return authz.ErrForbidden
}

func (denyAll) Scope(context.Context, authz.Permission) (authz.Filter, error) {
	return authz.Filter{}, nil
}

// teamOnly sees the findings of one team.
type teamOnly struct{ team int64 }

func (a teamOnly) Authorize(_ context.Context, perm authz.Permission, res authz.Resource) error {
	if perm == authz.FindingView && res.TeamID == a.team {
		return nil
	}
	return authz.ErrForbidden
}

func (a teamOnly) Scope(_ context.Context, perm authz.Permission) (authz.Filter, error) {
	if perm != authz.FindingView {
		return authz.Filter{}, nil
	}
	return authz.Filter{TeamIDs: []int64{a.team}}, nil
}

func TestReadAuthorization(t *testing.T) {
	t.Parallel()
	fx := newFixture(t)
	fx.mustApply(t, scan{findings: []*parser.Finding{weakness("gosec", "G101", "a.go")}})
	id := fx.list(t, finding.ListOptions{})[0].ID
	ctx := t.Context()

	denied := finding.NewService(finding.Options{DB: fx.db, Authorizer: denyAll{}})
	if page, err := denied.List(ctx, finding.ListOptions{}); err != nil || len(page.Items) != 0 {
		t.Errorf("List() without permission = %d items, %v", len(page.Items), err)
	}
	if _, err := denied.Get(ctx, id); !errors.Is(err, finding.ErrNotFound) {
		t.Errorf("Get() without permission = %v, want ErrNotFound", err)
	}

	team := finding.NewService(finding.Options{DB: fx.db, Authorizer: teamOnly{fx.product.Team.ID}})
	if page, err := team.List(ctx, finding.ListOptions{}); err != nil || len(page.Items) != 1 {
		t.Errorf("List() of the team = %d items, %v", len(page.Items), err)
	}
	if _, err := team.Get(ctx, id); err != nil {
		t.Errorf("Get() of the team = %v", err)
	}
	other := finding.NewService(finding.Options{DB: fx.db, Authorizer: teamOnly{fx.product.Team.ID + 1}})
	if page, err := other.List(ctx, finding.ListOptions{}); err != nil || len(page.Items) != 0 {
		t.Errorf("List() of another team = %d items, %v", len(page.Items), err)
	}
	if _, err := other.Get(ctx, id); !errors.Is(err, finding.ErrNotFound) {
		t.Errorf("Get() of another team = %v, want ErrNotFound", err)
	}
	if _, err := fx.svc.Get(ctx, id+1000); !errors.Is(err, finding.ErrNotFound) {
		t.Errorf("Get() of a missing finding = %v", err)
	}
}

func TestListPagingAndValidation(t *testing.T) {
	t.Parallel()
	fx := newFixture(t)
	fx.mustApply(t, scan{findings: []*parser.Finding{
		weakness("gosec", "G101", "a.go"), weakness("gosec", "G101", "b.go"), weakness("gosec", "G101", "c.go"),
	}})
	ctx := t.Context()
	var ids []int64
	cursor := ""
	for {
		page, err := fx.svc.List(ctx, finding.ListOptions{Limit: 2, Cursor: cursor})
		if err != nil {
			t.Fatal(err)
		}
		for _, f := range page.Items {
			ids = append(ids, f.ID)
		}
		if page.NextCursor == "" {
			break
		}
		cursor = page.NextCursor
	}
	if len(ids) != 3 || ids[0] < ids[1] || ids[1] < ids[2] {
		t.Errorf("paged ids = %v, want 3 newest first", ids)
	}

	var ve *finding.ValidationError
	for _, opts := range []finding.ListOptions{
		{Status: "closed"}, {Severities: []severity.Level{"urgent"}}, {Kinds: []parser.Kind{"bug"}}, {Cursor: "%%%"},
	} {
		if _, err := fx.svc.List(ctx, opts); !errors.As(err, &ve) {
			t.Errorf("List(%+v) = %v, want a validation error", opts, err)
		}
	}
}
