//go:build integration

package finding_test

import (
	"cmp"
	"errors"
	"fmt"
	"reflect"
	"slices"
	"testing"

	"github.com/synt0x-lab/triagex/internal/catalog"
	"github.com/synt0x-lab/triagex/internal/finding"
	"github.com/synt0x-lab/triagex/internal/importer/parser"
	"github.com/synt0x-lab/triagex/internal/severity"
)

// all lists every page of a list with the given page size.
func (fx *fixture) all(t *testing.T, svc *finding.Service, opts finding.ListOptions, pageSize int) []finding.Finding {
	t.Helper()
	var out []finding.Finding
	opts.Limit = pageSize
	for range 1000 {
		page, err := svc.List(t.Context(), opts)
		if err != nil {
			t.Fatal(err)
		}
		out = append(out, page.Items...)
		if page.NextCursor == "" {
			return out
		}
		opts.Cursor = page.NextCursor
	}
	t.Fatal("list does not end")
	return nil
}

func ids(items []finding.Finding) []int64 {
	out := make([]int64, len(items))
	for i := range items {
		out[i] = items[i].ID
	}
	return out
}

func TestListSortAndKeyset(t *testing.T) {
	t.Parallel()
	fx := newFixture(t)
	levels := []severity.Level{severity.Critical, severity.High, severity.Medium, severity.Low, severity.Info, severity.Unknown}
	// Three scans at different times: many ties in every sort key.
	for s := range 3 {
		var fs []*parser.Finding
		for i := range 12 {
			f := weakness("gosec", "G101", fmt.Sprintf("s%d/f%02d.go", s, i))
			f.Severity = levels[(i+s)%len(levels)]
			fs = append(fs, f)
		}
		fx.mustApply(t, scan{findings: fs, partial: true})
	}

	rank := map[severity.Level]int{}
	for i, l := range levels {
		rank[l] = len(levels) - i
	}
	key := map[finding.SortKey]func(f *finding.Finding) int64{
		finding.SortSeverity:  func(f *finding.Finding) int64 { return int64(rank[f.Severity]) },
		finding.SortFirstSeen: func(f *finding.Finding) int64 { return f.FirstSeenAt.UnixMicro() },
		finding.SortLastSeen:  func(f *finding.Finding) int64 { return f.LastSeenAt.UnixMicro() },
		finding.SortID:        func(f *finding.Finding) int64 { return f.ID },
	}
	for k, keyOf := range key {
		for _, desc := range []bool{false, true} {
			sort := finding.Sort{Key: k, Desc: desc}
			t.Run(sort.String(), func(t *testing.T) {
				t.Parallel()
				got := fx.all(t, fx.svc, finding.ListOptions{Sort: sort}, 5)
				if len(got) != 36 {
					t.Fatalf("listed %d findings, want 36", len(got))
				}
				want := slices.Clone(got)
				slices.SortFunc(want, func(a, b finding.Finding) int {
					c := cmp.Or(cmp.Compare(keyOf(&a), keyOf(&b)), cmp.Compare(a.ID, b.ID))
					if desc {
						return -c
					}
					return c
				})
				if !slices.Equal(ids(got), ids(want)) {
					t.Errorf("order = %v\nwant    %v", ids(got), ids(want))
				}
			})
		}
	}

	// A cursor belongs to its sort.
	page, err := fx.svc.List(t.Context(), finding.ListOptions{Limit: 2})
	if err != nil || page.NextCursor == "" {
		t.Fatal(page, err)
	}
	var ve *finding.ValidationError
	if _, err := fx.svc.List(t.Context(), finding.ListOptions{Limit: 2, Cursor: page.NextCursor, Sort: finding.Sort{Key: finding.SortID}}); !errors.As(err, &ve) {
		t.Errorf("cursor of another sort: %v, want a validation error", err)
	}
}

func TestListFilters(t *testing.T) {
	t.Parallel()
	fx := newFixture(t)
	xz := vuln("Trivy", "CVE-2024-3094", "pkg:deb/debian/xz-utils@5.6.0", severity.Critical)
	xz.Title = "xz-utils: malicious code in distributed tarballs"
	lodash := vuln("Trivy", "GHSA-29mw-wpgm-hmr9", "pkg:npm/lodash@4.17.20", severity.Medium)
	lodash.Title = "lodash: regular expression denial of service"
	sqli := weakness("CodeQL", "go/sql-injection", "db.go")
	sqli.Title = "Database query built from user-controlled sources"
	sqli.Severity = severity.High
	fx.mustApply(t, scan{format: parser.FormatTrivy, findings: []*parser.Finding{xz, lodash}})
	fx.mustApply(t, scan{findings: []*parser.Finding{sqli}})
	// lodash is fixed on main and only found on dev.
	fx.mustApply(t, scan{format: parser.FormatTrivy, findings: []*parser.Finding{xz}})
	fx.mustApply(t, scan{format: parser.FormatTrivy, version: fx.dev, findings: []*parser.Finding{lodash}})

	titles := func(opts finding.ListOptions) []string {
		t.Helper()
		var out []string
		for _, f := range fx.all(t, fx.svc, opts, 50) {
			out = append(out, f.RuleID)
		}
		slices.Sort(out)
		return out
	}
	tests := []struct {
		name string
		opts finding.ListOptions
		want []string
	}{
		{"all", finding.ListOptions{}, []string{"CVE-2024-3094", "GHSA-29mw-wpgm-hmr9", "go/sql-injection"}},
		{"severities", finding.ListOptions{Severities: []severity.Level{severity.Critical, severity.High}}, []string{"CVE-2024-3094", "go/sql-injection"}},
		{"kind", finding.ListOptions{Kinds: []parser.Kind{parser.KindWeakness}}, []string{"go/sql-injection"}},
		{"tool", finding.ListOptions{Tools: []string{"Trivy"}}, []string{"CVE-2024-3094", "GHSA-29mw-wpgm-hmr9"}},
		{"tool is exact", finding.ListOptions{Tools: []string{"trivy"}}, nil},
		{"format", finding.ListOptions{Formats: []parser.Format{parser.FormatSARIF}}, []string{"go/sql-injection"}},
		{"tool and format of one source", finding.ListOptions{Tools: []string{"CodeQL"}, Formats: []parser.Format{parser.FormatTrivy}}, nil},
		{"open anywhere", finding.ListOptions{Status: finding.StatusOpen}, []string{"CVE-2024-3094", "GHSA-29mw-wpgm-hmr9", "go/sql-injection"}},
		{"open on main", finding.ListOptions{VersionID: fx.main, Status: finding.StatusOpen}, []string{"CVE-2024-3094", "go/sql-injection"}},
		{"mitigated on main", finding.ListOptions{VersionID: fx.main, Status: finding.StatusMitigated}, []string{"GHSA-29mw-wpgm-hmr9"}},
		{"on dev", finding.ListOptions{VersionID: fx.dev}, []string{"GHSA-29mw-wpgm-hmr9"}},
		{"vulnerability ID", finding.ListOptions{Query: "cve-2024-3094"}, []string{"CVE-2024-3094"}},
		{"GHSA ID", finding.ListOptions{Query: "GHSA-29MW-WPGM-HMR9"}, []string{"GHSA-29mw-wpgm-hmr9"}},
		{"package prefix", finding.ListOptions{Query: "pkg:npm/lod"}, []string{"GHSA-29mw-wpgm-hmr9"}},
		{"package with version", finding.ListOptions{Query: "pkg:deb/debian/xz-utils@5.6.1"}, []string{"CVE-2024-3094"}},
		{"title words", finding.ListOptions{Query: "regular denial"}, []string{"GHSA-29mw-wpgm-hmr9"}},
		{"title prefix", finding.ListOptions{Query: "contr"}, []string{"go/sql-injection"}},
		{"all words required", finding.ListOptions{Query: "lodash tarballs"}, nil},
		{"combined", finding.ListOptions{Query: "lodash", Severities: []severity.Level{severity.Critical}}, nil},
	}
	for _, tt := range tests {
		if got := titles(tt.opts); !slices.Equal(got, tt.want) {
			t.Errorf("%s: %q, want %q", tt.name, got, tt.want)
		}
	}

	// Summary of the versions on each row; with a version filter the status is that version's.
	for _, f := range fx.all(t, fx.svc, finding.ListOptions{}, 50) {
		if f.RuleID == lodash.RuleID && (f.OccurrenceCount != 2 || f.OpenCount != 1 || f.Status != finding.StatusOpen) {
			t.Errorf("lodash = %+v, want open in 1 of 2 versions", f)
		}
	}
	onMain := fx.all(t, fx.svc, finding.ListOptions{VersionID: fx.main, Query: "lodash"}, 50)
	if len(onMain) != 1 || onMain[0].Status != finding.StatusMitigated || onMain[0].OpenCount != 1 {
		t.Errorf("lodash on main = %+v", onMain)
	}

	var ve *finding.ValidationError
	if _, err := fx.svc.List(t.Context(), finding.ListOptions{Query: "a of"}); !errors.As(err, &ve) || ve.Field != "q" {
		t.Errorf("unsearchable text: %v", err)
	}
}

func TestListScopeAndProductFilters(t *testing.T) {
	t.Parallel()
	fx := newFixture(t)
	ctx := t.Context()
	other, err := fx.cat.CreateTeam(ctx, catalog.TeamInput{Slug: "other", Name: "Other"})
	if err != nil {
		t.Fatal(err)
	}
	otherProduct, err := fx.cat.CreateProduct(ctx, catalog.ProductInput{TeamID: other.ID, Slug: "other-app", Name: "Other app"})
	if err != nil {
		t.Fatal(err)
	}
	otherAsset, err := fx.cat.CreateAsset(ctx, catalog.AssetInput{
		ProductID: otherProduct.ID, Type: catalog.AssetRepository, Identifier: "https://github.com/acme/other",
	})
	if err != nil {
		t.Fatal(err)
	}
	fx.mustApply(t, scan{findings: []*parser.Finding{weakness("gosec", "G101", "a.go")}})
	// A scan of the other product's asset (the fixture applies to fx.product / fx.asset).
	mine, mineAsset := fx.product, fx.asset
	fx.product, fx.asset = otherProduct, otherAsset
	fx.mustApply(t, scan{version: otherAsset.DefaultVersion.ID, findings: []*parser.Finding{weakness("gosec", "G102", "b.go")}})
	fx.product, fx.asset = mine, mineAsset

	team := mine.Team.ID
	count := func(svc *finding.Service, opts finding.ListOptions) int {
		t.Helper()
		return len(fx.all(t, svc, opts, 50))
	}
	scoped := finding.NewService(finding.Options{DB: fx.db, Authorizer: teamOnly{team}})
	tests := []struct {
		name string
		svc  *finding.Service
		opts finding.ListOptions
		want int
	}{
		{"global", fx.svc, finding.ListOptions{}, 2},
		{"global, team filter", fx.svc, finding.ListOptions{TeamIDs: []int64{other.ID}}, 1},
		{"global, product filter", fx.svc, finding.ListOptions{ProductIDs: []int64{otherProduct.ID, mine.ID}}, 2},
		{"global, team and product disjoint", fx.svc, finding.ListOptions{TeamIDs: []int64{team}, ProductIDs: []int64{otherProduct.ID}}, 0},
		{"global, unknown team", fx.svc, finding.ListOptions{TeamIDs: []int64{other.ID + 100}}, 0},
		{"team scope", scoped, finding.ListOptions{}, 1},
		{"team scope, other product", scoped, finding.ListOptions{ProductIDs: []int64{otherProduct.ID}}, 0},
		{"team scope, other team", scoped, finding.ListOptions{TeamIDs: []int64{other.ID}}, 0},
		{"team scope, own product", scoped, finding.ListOptions{ProductIDs: []int64{mine.ID}}, 1},
	}
	for _, tt := range tests {
		if got := count(tt.svc, tt.opts); got != tt.want {
			t.Errorf("%s: %d findings, want %d", tt.name, got, tt.want)
		}
	}

	// Moving the product to the other team moves its findings with it.
	if _, err := fx.cat.UpdateProduct(ctx, otherProduct.ID, catalog.ProductPatch{TeamID: &team}); err != nil {
		t.Fatal(err)
	}
	if got := count(scoped, finding.ListOptions{}); got != 2 {
		t.Errorf("team scope after moving a product into the team: %d findings, want 2", got)
	}
}

func TestDetailScans(t *testing.T) {
	t.Parallel()
	fx := newFixture(t)
	a := weakness("gosec", "G101", "a.go")
	fx.mustApply(t, scan{findings: []*parser.Finding{a}})
	fx.mustApply(t, scan{findings: []*parser.Finding{a}})
	fx.mustApply(t, scan{version: fx.dev, findings: []*parser.Finding{a}})

	d := fx.get(t, fx.list(t, finding.ListOptions{})[0].ID)
	// main: first scan 1, last scan 2; dev: scan 3 (also the source's last scan).
	if len(d.Scans) != 3 {
		t.Fatalf("scans = %+v", d.Scans)
	}
	if d.Scans[0].Version.ID != fx.dev || d.Scans[2].Version.ID != fx.main || !d.Scans[0].UploadedAt.After(d.Scans[1].UploadedAt) {
		t.Errorf("scans not newest first with their versions: %+v", d.Scans)
	}
	if d.OccurrenceCount != 2 || d.OpenCount != 2 {
		t.Errorf("counts = %d / %d, want 2 / 2", d.OccurrenceCount, d.OpenCount)
	}
}

// TestGeneratedColumns: the database derives the effective severity, its rank and the due
// date of a finding from the stored columns, for every severity and override.
func TestGeneratedColumns(t *testing.T) {
	t.Parallel()
	fx := newFixture(t)
	ctx := t.Context()
	fx.mustApply(t, scan{findings: []*parser.Finding{weakness("gosec", "G101", "a.go")}})
	id := fx.list(t, finding.ListOptions{})[0].ID
	ranks := map[severity.Level]int{
		severity.Critical: 5, severity.High: 4, severity.Medium: 3, severity.Low: 2, severity.Info: 1, severity.Unknown: 0,
	}
	check := func(level severity.Level, override any, want severity.Level) {
		t.Helper()
		if _, err := fx.db.ExecContext(ctx, "UPDATE findings SET severity = ?, severity_override = ? WHERE id = ?", level, override, id); err != nil {
			t.Fatal(err)
		}
		var effective severity.Level
		var rank int
		if err := fx.db.QueryRowContext(ctx, "SELECT effective_severity, severity_rank FROM findings WHERE id = ?", id).Scan(&effective, &rank); err != nil {
			t.Fatal(err)
		}
		if effective != want || rank != ranks[want] {
			t.Errorf("severity %s, override %v: effective %s, rank %d; want %s, %d", level, override, effective, rank, want, ranks[want])
		}
	}
	for _, l := range severity.Levels {
		check(l, nil, l)
		if l != severity.Unknown { // not a severity people can choose
			check(severity.Unknown, string(l), l)
			check(severity.Critical, string(l), l)
		}
	}

	for _, tt := range []struct {
		days, grace any
		want        string
	}{
		{nil, nil, ""},
		{nil, "2026-03-01", ""}, // no SLA, no due date
		{30, nil, "2026-01-31"},
		{30, "2026-01-15", "2026-01-31"}, // a grace period only extends
		{30, "2026-03-01", "2026-03-01"},
	} {
		if _, err := fx.db.ExecContext(ctx, "UPDATE findings SET first_seen_at = '2026-01-01', sla_days = ?, sla_grace_until = ? WHERE id = ?",
			tt.days, tt.grace, id); err != nil {
			t.Fatal(err)
		}
		var due string
		if err := fx.db.QueryRowContext(ctx, "SELECT COALESCE(DATE_FORMAT(sla_due_at, '%Y-%m-%d'), '') FROM findings WHERE id = ?", id).Scan(&due); err != nil {
			t.Fatal(err)
		}
		if due != tt.want {
			t.Errorf("%v days, grace until %v: due %q, want %q", tt.days, tt.grace, due, tt.want)
		}
	}
}

// TestImportedSummaryColumns: a first import writes the summary columns, the triage
// defaults and the due dates of the seeded policy (a high finding of a high-criticality
// product: 30 days; unknown severity: the assessment period), counted from first seen.
func TestImportedSummaryColumns(t *testing.T) {
	t.Parallel()
	fx := newFixture(t)
	ctx := t.Context()
	crit := catalog.CriticalityHigh
	if _, err := fx.cat.UpdateProduct(ctx, fx.product.ID, catalog.ProductPatch{Criticality: &crit}); err != nil {
		t.Fatal(err)
	}
	if _, err := fx.svc.RecomputeSLA(ctx); err != nil { // requested by the change
		t.Fatal(err)
	}
	high, unknown := vuln("trivy", "CVE-2026-0001", "pkg:npm/a", severity.High), vuln("trivy", "CVE-2026-0002", "pkg:npm/b", severity.Unknown)
	both := []*parser.Finding{high, unknown}
	fx.mustApply(t, scan{version: fx.main, findings: both})
	fx.mustApply(t, scan{version: fx.dev, findings: both[:1]})
	// high: open on main, mitigated on dev; unknown: mitigated on main.
	fx.mustApply(t, scan{version: fx.dev, tools: []string{"trivy"}})
	fx.mustApply(t, scan{version: fx.main, findings: both[:1]})

	type row struct {
		product                                            int64
		rank, occurrences, open, active, counted, revision int
		state, occurrenceStates                            string
		days, warning, dueAfter                            int
	}
	want := map[string]row{
		"CVE-2026-0001": {fx.product.ID, 4, 2, 1, 1, 1, 0, "new", "new,new", 30, 7, 30},
		"CVE-2026-0002": {fx.product.ID, 0, 1, 0, 0, 0, 0, "new", "new", 7, 7, 7},
	}
	for cve, w := range want {
		var got row
		if err := fx.db.QueryRowContext(ctx,
			`SELECT product_id, severity_rank, occurrence_count, open_count, active_count, counted_active_count, triage_revision, triage_state,
			        (SELECT GROUP_CONCAT(o.triage_state ORDER BY o.id) FROM occurrences o WHERE o.finding_id = f.id),
			        sla_days, sla_warning_days, TIMESTAMPDIFF(DAY, first_seen_at, sla_due_at)
			 FROM findings f WHERE vulnerability_id = ?`, cve).
			Scan(&got.product, &got.rank, &got.occurrences, &got.open, &got.active, &got.counted, &got.revision, &got.state,
				&got.occurrenceStates, &got.days, &got.warning, &got.dueAfter); err != nil {
			t.Fatal(err)
		}
		if got != w {
			t.Errorf("%s = %+v, want %+v", cve, got, w)
		}
	}
	if _, err := fx.svc.Verify(ctx, func(i finding.Inconsistency) error {
		t.Errorf("inconsistent after the imports: %+v", i)
		return nil
	}); err != nil {
		t.Fatal(err)
	}
}

// TestSeededTriagePolicy: the instance policy of a new installation is DefaultPolicy.
func TestSeededTriagePolicy(t *testing.T) {
	t.Parallel()
	fx := newFixture(t)
	p, err := fx.svc.InstancePolicy(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(p.Policy, finding.DefaultPolicy()) {
		t.Errorf("seeded policy = %+v, want %+v", p.Policy, finding.DefaultPolicy())
	}
}

// TestListAssetContextFilters covers the environment, exposure and tag filters:
// tags are the asset's own and its product's.
func TestListAssetContextFilters(t *testing.T) {
	t.Parallel()
	fx := newFixture(t)
	ctx := t.Context()
	for _, name := range []string{"pci", "edge"} {
		if _, err := fx.cat.CreateTag(ctx, catalog.TagInput{Name: name}); err != nil {
			t.Fatal(err)
		}
	}
	other, err := fx.cat.CreateTeam(ctx, catalog.TeamInput{Slug: "other", Name: "Other"})
	if err != nil {
		t.Fatal(err)
	}
	// The fixture's repository (none, unknown) and a production web application
	// tagged edge in the fixture's product; a production service in a product of
	// the other team tagged pci.
	web, err := fx.cat.CreateAsset(ctx, catalog.AssetInput{
		ProductID: fx.product.ID, Type: catalog.AssetWebApplication, Identifier: "https://app.example.com",
		Environment: catalog.EnvironmentProduction, Exposure: catalog.ExposureInternetFacing, Tags: []string{"edge"},
	})
	if err != nil {
		t.Fatal(err)
	}
	pciProduct, err := fx.cat.CreateProduct(ctx, catalog.ProductInput{TeamID: other.ID, Slug: "cards", Name: "Cards", Tags: []string{"pci"}})
	if err != nil {
		t.Fatal(err)
	}
	pciAsset, err := fx.cat.CreateAsset(ctx, catalog.AssetInput{
		ProductID: pciProduct.ID, Type: catalog.AssetHost, Identifier: "cards.internal",
		Environment: catalog.EnvironmentProduction, Exposure: catalog.ExposureInternal,
	})
	if err != nil {
		t.Fatal(err)
	}
	repo := fx.asset
	findingOf := map[int64]int64{}
	for i, a := range []struct {
		product catalog.Product
		asset   catalog.Asset
	}{{fx.product, repo}, {fx.product, web}, {pciProduct, pciAsset}} {
		fx.product, fx.asset = a.product, a.asset
		fx.mustApply(t, scan{version: a.asset.DefaultVersion.ID, findings: []*parser.Finding{weakness("gosec", "G101", fmt.Sprintf("f%d.go", i))}})
		page, err := fx.svc.List(ctx, finding.ListOptions{AssetID: a.asset.ID})
		if err != nil || len(page.Items) != 1 {
			t.Fatalf("finding of asset %d: %v, %v", a.asset.ID, page.Items, err)
		}
		findingOf[a.asset.ID] = page.Items[0].ID
	}
	mine := repo.Product.ID

	scoped := finding.NewService(finding.Options{DB: fx.db, Authorizer: teamOnly{repo.Team.ID}})
	tests := []struct {
		name string
		svc  *finding.Service
		opts finding.ListOptions
		want []int64
	}{
		{"production", fx.svc, finding.ListOptions{Environments: []catalog.Environment{catalog.EnvironmentProduction}}, []int64{web.ID, pciAsset.ID}},
		{"not deployed", fx.svc, finding.ListOptions{Environments: []catalog.Environment{catalog.EnvironmentNone}}, []int64{repo.ID}},
		{"internet-facing", fx.svc, finding.ListOptions{Exposures: []catalog.Exposure{catalog.ExposureInternetFacing}}, []int64{web.ID}},
		{"two exposures", fx.svc, finding.ListOptions{Exposures: []catalog.Exposure{catalog.ExposureInternetFacing, catalog.ExposureInternal}}, []int64{web.ID, pciAsset.ID}},
		{"product tag", fx.svc, finding.ListOptions{Tags: []string{"PCI"}}, []int64{pciAsset.ID}},
		{"asset tag", fx.svc, finding.ListOptions{Tags: []string{"edge"}}, []int64{web.ID}},
		{"either tag", fx.svc, finding.ListOptions{Tags: []string{"edge", "pci"}}, []int64{web.ID, pciAsset.ID}},
		{"tag and environment", fx.svc, finding.ListOptions{Tags: []string{"edge", "pci"}, Exposures: []catalog.Exposure{catalog.ExposureInternal}}, []int64{pciAsset.ID}},
		{"unknown tag", fx.svc, finding.ListOptions{Tags: []string{"nope"}}, nil},
		{"unknown and known tag", fx.svc, finding.ListOptions{Tags: []string{"nope", "edge"}}, []int64{web.ID}},
		{"with a product filter", fx.svc, finding.ListOptions{ProductIDs: []int64{mine}, Environments: []catalog.Environment{catalog.EnvironmentProduction}}, []int64{web.ID}},
		{"with a version filter", fx.svc, finding.ListOptions{VersionID: web.DefaultVersion.ID, Environments: []catalog.Environment{catalog.EnvironmentProduction}}, []int64{web.ID}},
		{"version of another environment", fx.svc, finding.ListOptions{VersionID: repo.DefaultVersion.ID, Environments: []catalog.Environment{catalog.EnvironmentProduction}}, nil},
		// The other team's product is tagged pci: a team scope never reaches it.
		{"team scope, foreign tag", scoped, finding.ListOptions{Tags: []string{"pci"}}, nil},
		{"team scope, production", scoped, finding.ListOptions{Environments: []catalog.Environment{catalog.EnvironmentProduction}}, []int64{web.ID}},
		// Product tags (the dashboards' filter) ignore the assets' own tags.
		{"product tag only", fx.svc, finding.ListOptions{ProductTags: []string{"pci"}}, []int64{pciAsset.ID}},
		{"asset tag is no product tag", fx.svc, finding.ListOptions{ProductTags: []string{"edge"}}, nil},
		{"unknown product tag", fx.svc, finding.ListOptions{ProductTags: []string{"nope"}}, nil},
		{"product tag and exposure", fx.svc, finding.ListOptions{ProductTags: []string{"pci"}, Exposures: []catalog.Exposure{catalog.ExposureInternetFacing}}, nil},
		{"product tag and a product filter", fx.svc, finding.ListOptions{ProductTags: []string{"pci"}, ProductIDs: []int64{mine}}, nil},
		{"team scope, foreign product tag", scoped, finding.ListOptions{ProductTags: []string{"pci"}}, nil},
	}
	for _, tt := range tests {
		got := fx.all(t, tt.svc, tt.opts, 1)
		var want []int64
		for _, a := range tt.want {
			want = append(want, findingOf[a])
		}
		slices.Sort(want)
		gotIDs := ids(got)
		slices.Sort(gotIDs)
		if !slices.Equal(gotIDs, want) {
			t.Errorf("%s: findings %v, want %v", tt.name, gotIDs, want)
		}
	}

	// Tags follow the catalog: removing the product's tag removes its findings.
	if _, err := fx.cat.UpdateProduct(ctx, pciProduct.ID, catalog.ProductPatch{Tags: &[]string{}}); err != nil {
		t.Fatal(err)
	}
	if got := fx.all(t, fx.svc, finding.ListOptions{Tags: []string{"pci"}}, 10); len(got) != 0 {
		t.Errorf("findings tagged pci after untagging the product: %v", ids(got))
	}

	// Saved filters accept the parameters.
	if _, q, err := finding.ParseListQuery("tag=pci&environment=production&exposure=internal&product_tag=edge"); err != nil || q != "environment=production&exposure=internal&product_tag=edge&tag=pci" {
		t.Errorf("ParseListQuery = %q, %v", q, err)
	}
	if _, _, err := finding.ParseListQuery("environment=prod"); err == nil {
		t.Error("ParseListQuery accepted an unknown environment")
	}
}
