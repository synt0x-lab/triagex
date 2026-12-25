//go:build integration

package finding_test

import (
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/synt0x-lab/triagex/internal/authz"
	"github.com/synt0x-lab/triagex/internal/finding"
	"github.com/synt0x-lab/triagex/internal/importer/parser"
	"github.com/synt0x-lab/triagex/internal/intel"
	"github.com/synt0x-lab/triagex/internal/platform/jobs"
	"github.com/synt0x-lab/triagex/internal/severity"
)

// kevFile returns a KEV catalog released on day with the CVEs.
func kevFile(day string, cves ...string) []byte {
	var b strings.Builder
	fmt.Fprintf(&b, `{"catalogVersion": "%s", "dateReleased": "%sT12:00:00Z", "count": %d, "vulnerabilities": [`,
		strings.ReplaceAll(day, "-", "."), day, len(cves))
	for i, c := range cves {
		if i > 0 {
			b.WriteString(",")
		}
		fmt.Fprintf(&b, `{"cveID": %q, "vendorProject": "Acme", "product": "Widget", "vulnerabilityName": "Acme Widget RCE",
			"dateAdded": "2026-11-01", "shortDescription": "x", "requiredAction": "Apply updates per vendor instructions.",
			"dueDate": "2026-11-22", "knownRansomwareCampaignUse": "Known", "notes": "", "cwes": []}`, c)
	}
	b.WriteString("]}")
	return []byte(b.String())
}

// epssFile returns EPSS scores of day: CVE, score pairs (the percentile is the score).
func epssFile(day string, scores ...string) []byte {
	var b strings.Builder
	fmt.Fprintf(&b, "#model_version:v2026.06.15,score_date:%sT12:00:00Z\ncve,epss,percentile\n", day)
	for i := 0; i < len(scores); i += 2 {
		fmt.Fprintf(&b, "%s,%s,%s\n", scores[i], scores[i+1], scores[i+1])
	}
	return []byte(b.String())
}

func loadIntel(t *testing.T, svc *intel.Service, k intel.Kind, data []byte) {
	t.Helper()
	if _, err := svc.Load(t.Context(), intel.LoadRequest{Kind: k, Data: data, Source: intel.SourceCLI}); err != nil {
		t.Fatalf("loading %s: %v", k, err)
	}
	if _, err := svc.Apply(t.Context()); err != nil {
		t.Fatalf("applying %s: %v", k, err)
	}
}

// TestVulnerabilityIntelligence: new findings get the KEV flag and the EPSS band of
// the current loads; a new load updates the findings whose values changed; the list
// filters and sorts by them, the finding page shows the KEV entry, gate rules select
// by them.
//
// Both ways of applying an EPSS load run it: by CVE (few changed bands), and walking
// the findings in ID order (from BulkCVEs changed bands; 1 here).
func TestVulnerabilityIntelligence(t *testing.T) {
	t.Parallel()
	for name, bulk := range map[string]int{"by CVE": 0, "bulk": 1} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			testVulnerabilityIntelligence(t, bulk)
		})
	}
}

func testVulnerabilityIntelligence(t *testing.T, bulk int) {
	fx := newFixture(t)
	ctx := t.Context()
	now := time.Date(2026, 12, 8, 13, 0, 0, 0, time.UTC)
	svc := intel.NewService(intel.Options{
		DB: fx.db, Authorizer: authz.System{}, Queue: jobs.NewQueue(fx.db), Now: func() time.Time { return now },
		BulkCVEs: bulk,
	})

	// Before any load, nothing changes, and kev and epss>= rules cannot be evaluated:
	// they fail instead of counting nothing.
	pre := vuln("trivy", "CVE-2026-0001", "pkg:npm/pre", severity.Low)
	preScan := fx.gateScan(t, scan{findings: []*parser.Finding{pre}}, "succeeded")
	gsvc := finding.NewService(finding.Options{DB: fx.db, Authorizer: authz.System{}, Now: func() time.Time { return now }})
	type data struct{ none, stale bool }
	intelOf := func(rules ...string) (map[string]data, bool) {
		t.Helper()
		res := gate(ctx, t, gsvc, preScan, rules...)
		out := map[string]data{}
		for i := range res.Rules {
			r := &res.Rules[i]
			out[r.Rule.String()] = data{r.NoIntel, r.IntelStale}
			if r.NoIntel && r.Passed {
				t.Errorf("%s passed without data", r.Rule)
			}
		}
		return out, res.Passed
	}
	got, passed := intelOf("active:kev", "new:epss>=0.10", "active:low")
	if want := map[string]data{"active:kev": {none: true}, "new:epss>=0.10": {none: true}, "active:low": {}}; passed || !mapsEqual(got, want) {
		t.Errorf("before any load: %v, passed %v", got, passed)
	}

	loadIntel(t, svc, intel.KindKEV, kevFile("2026-12-07", "CVE-2026-0001", "CVE-2026-0002"))
	got, _ = intelOf("active:kev", "active:epss>=0.10")
	if want := map[string]data{"active:kev": {}, "active:epss>=0.10": {none: true}}; !mapsEqual(got, want) {
		t.Errorf("KEV loaded: %v", got)
	}
	loadIntel(t, svc, intel.KindEPSS, epssFile("2026-12-08",
		"CVE-2026-0001", "0.04753", "CVE-2026-0002", "0.61234", "CVE-2026-0003", "0.10000", "CVE-2026-0005", "0.5"))

	a := vuln("trivy", "CVE-2026-0002", "pkg:npm/a", severity.Low)    // KEV, EPSS 0.61 (band 0.60)
	b := vuln("trivy", "CVE-2026-0003", "pkg:npm/b", severity.High)   // EPSS 0.10 (band 0.10)
	c := vuln("trivy", "CVE-2026-0004", "pkg:npm/c", severity.Medium) // neither
	scanID := fx.gateScan(t, scan{findings: []*parser.Finding{pre, a, b, c}}, "succeeded")

	type state struct {
		kev  bool
		band string
	}
	findings := func() map[string]state {
		t.Helper()
		rows, err := fx.db.QueryContext(ctx, `SELECT f.vulnerability_id, COALESCE(fi.kev, FALSE), COALESCE(CAST(fi.epss_band AS CHAR), '')
			FROM findings f LEFT JOIN finding_intel fi ON fi.finding_id = f.id`)
		if err != nil {
			t.Fatal(err)
		}
		defer rows.Close()
		out := map[string]state{}
		for rows.Next() {
			var cve string
			var s state
			if err := rows.Scan(&cve, &s.kev, &s.band); err != nil {
				t.Fatal(err)
			}
			out[cve] = s
		}
		if err := rows.Err(); err != nil {
			t.Fatal(err)
		}
		return out
	}
	want := map[string]state{
		"CVE-2026-0001": {true, "0.04"}, // set by the job for the finding imported before the loads
		"CVE-2026-0002": {true, "0.60"},
		"CVE-2026-0003": {false, "0.10"},
		"CVE-2026-0004": {false, ""},
	}
	if got := findings(); !mapsEqual(got, want) {
		t.Fatalf("findings = %v, want %v", got, want)
	}
	fx.verify(t) // and their risk scores

	// The list: fields, filters and the EPSS sort.
	list := func(opts finding.ListOptions) []string {
		t.Helper()
		page, err := fx.svc.List(ctx, opts)
		if err != nil {
			t.Fatal(err)
		}
		out := make([]string, len(page.Items))
		for i := range page.Items {
			out[i] = page.Items[i].VulnerabilityID
		}
		return out
	}
	yes, no := true, false
	band := func(b int32) *int32 { return &b }
	if got := list(finding.ListOptions{KEV: &yes, Sort: finding.Sort{Key: finding.SortID}}); !slices.Equal(got, []string{"CVE-2026-0001", "CVE-2026-0002"}) {
		t.Errorf("kev=true: %v", got)
	}
	if got := list(finding.ListOptions{KEV: &no, Sort: finding.Sort{Key: finding.SortID}}); !slices.Equal(got, []string{"CVE-2026-0003", "CVE-2026-0004"}) {
		t.Errorf("kev=false: %v", got)
	}
	if got := list(finding.ListOptions{EPSSMin: band(10), Sort: finding.Sort{Key: finding.SortID}}); !slices.Equal(got, []string{"CVE-2026-0002", "CVE-2026-0003"}) {
		t.Errorf("epss_min=0.10: %v", got)
	}
	if got := list(finding.ListOptions{EPSSMin: band(5), Sort: finding.Sort{Key: finding.SortID}}); !slices.Equal(got, []string{"CVE-2026-0002", "CVE-2026-0003"}) {
		t.Errorf("epss_min=0.05 (0.04753 is in band 0.04): %v", got)
	}
	if _, err := fx.svc.List(ctx, finding.ListOptions{EPSSMin: band(12)}); err == nil {
		t.Error("epss_min=0.12 accepted")
	}
	if got := list(finding.ListOptions{Sort: finding.Sort{Key: finding.SortEPSS, Desc: true}}); !slices.Equal(got, []string{"CVE-2026-0002", "CVE-2026-0003", "CVE-2026-0001"}) {
		t.Errorf("sort -epss: %v", got)
	}
	// Keyset pagination over the bands.
	first, err := fx.svc.List(ctx, finding.ListOptions{Sort: finding.Sort{Key: finding.SortEPSS}, Limit: 2})
	if err != nil || len(first.Items) != 2 || first.NextCursor == "" {
		t.Fatalf("first page: %+v, %v", first, err)
	}
	second, err := fx.svc.List(ctx, finding.ListOptions{Sort: finding.Sort{Key: finding.SortEPSS}, Limit: 2, Cursor: first.NextCursor})
	if err != nil || len(second.Items) != 1 || second.Items[0].VulnerabilityID != "CVE-2026-0002" {
		t.Errorf("second page: %+v, %v", second, err)
	}
	page, err := fx.svc.List(ctx, finding.ListOptions{KEV: &yes, Sort: finding.Sort{Key: finding.SortID}})
	if err != nil {
		t.Fatal(err)
	}
	if f := page.Items[1]; !f.KEV || f.EPSS == nil || f.EPSS.Score != "0.61234" || f.EPSS.Percentile != "0.61234" {
		t.Errorf("list item = KEV %v, EPSS %+v", f.KEV, f.EPSS)
	}

	// The finding page shows the KEV entry.
	d, err := fx.svc.Get(ctx, page.Items[1].ID)
	if err != nil {
		t.Fatal(err)
	}
	if k := d.KEVEntry; k == nil || !k.Ransomware || k.Vendor != "Acme" || k.Name != "Acme Widget RCE" ||
		!k.DateAdded.Equal(time.Date(2026, 11, 1, 0, 0, 0, 0, time.UTC)) || !k.DueDate.Equal(time.Date(2026, 11, 22, 0, 0, 0, 0, time.UTC)) {
		t.Errorf("KEV entry = %+v", d.KEVEntry)
	}
	if d, err := fx.svc.Get(ctx, page.Items[0].ID-1); err == nil && d.KEVEntry != nil && !d.KEV {
		t.Errorf("KEV entry without the flag: %+v", d.KEVEntry)
	}

	// Gate rules: any severity, by KEV or EPSS band.
	res, err := gateWith(ctx, t, fx.svc, scanID, finding.GateOptions{}, "active:kev", "active:epss>=0.1", "active:epss>=0.65", "active:epss>=0")
	if err != nil {
		t.Fatal(err)
	}
	wantCounts := []int{2, 2, 0, 3}
	for i := range res.Rules {
		r := &res.Rules[i]
		if r.Count != wantCounts[i] || r.Passed != (wantCounts[i] == 0) {
			t.Errorf("%s: count %d, passed %v; want %d", r.Rule, r.Count, r.Passed, wantCounts[i])
		}
	}
	if got := titles(res.Rules[0]); !slices.Equal(got, []string{"CVE-2026-0001", "CVE-2026-0002"}) {
		t.Errorf("active:kev findings = %v", got)
	}
	if res.Rules[1].Rule.String() != "active:epss>=0.10" {
		t.Errorf("rule = %q", res.Rules[1].Rule.String())
	}
	// Stale data is reported per rule, by the date of the file the findings reflect;
	// the result stands (CVE-2026-0001 of the first scan is in KEV).
	got, _ = intelOf("active:kev", "active:epss>=0.10")
	if want := map[string]data{"active:kev": {}, "active:epss>=0.10": {}}; !mapsEqual(got, want) {
		t.Errorf("current data: %v", got)
	}
	saved := now
	now = now.Add(7*24*time.Hour + time.Minute) // EPSS of 12-08 stale, KEV of 12-07 not
	got, _ = intelOf("active:kev", "active:epss>=0.10")
	if want := map[string]data{"active:kev": {}, "active:epss>=0.10": {stale: true}}; !mapsEqual(got, want) {
		t.Errorf("a week later: %v", got)
	}
	now = saved

	// A new day: CVE-2026-0001 leaves the catalog, CVE-2026-0004 enters; scores move.
	var changesBefore int
	if err := fx.db.QueryRowContext(ctx, "SELECT COUNT(*) FROM metrics_changes").Scan(&changesBefore); err != nil {
		t.Fatal(err)
	}
	now = now.Add(24 * time.Hour)
	loadIntel(t, svc, intel.KindKEV, kevFile("2026-12-08", "CVE-2026-0002", "CVE-2026-0004"))
	loadIntel(t, svc, intel.KindEPSS, epssFile("2026-12-09",
		"CVE-2026-0002", "0.64999", "CVE-2026-0003", "0.09", "CVE-2026-0004", "1"))
	want = map[string]state{
		"CVE-2026-0001": {false, ""},     // no longer scored
		"CVE-2026-0002": {true, "0.60"},  // same band
		"CVE-2026-0003": {false, "0.09"}, // below 0.1: steps of 0.01
		"CVE-2026-0004": {true, "1.00"},
	}
	if got := findings(); !mapsEqual(got, want) {
		t.Fatalf("after the new loads, findings = %v, want %v", got, want)
	}
	fx.verify(t)
	var rows int
	if err := fx.db.QueryRowContext(ctx, "SELECT COUNT(*) FROM finding_intel").Scan(&rows); err != nil || rows != 3 {
		t.Errorf("finding_intel rows = %d, %v; want 3 (none for a finding with neither)", rows, err)
	}
	var changesAfter int
	if err := fx.db.QueryRowContext(ctx, "SELECT COUNT(*) FROM metrics_changes").Scan(&changesAfter); err != nil || changesAfter <= changesBefore {
		t.Errorf("KEV changes recorded no dashboard refresh: %d -> %d, %v", changesBefore, changesAfter, err)
	}

	// Loading the same file again changes nothing.
	res2, err := svc.Load(ctx, intel.LoadRequest{Kind: intel.KindKEV, Data: kevFile("2026-12-08", "CVE-2026-0002", "CVE-2026-0004"), Source: intel.SourceCLI})
	if err != nil || !res2.Unchanged {
		t.Errorf("same file again: %+v, %v", res2, err)
	}
	st, err := svc.Status(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if st.KEV.Current == nil || st.KEV.Current.Entries != 2 || st.KEV.Applying || st.EPSS.Current == nil || st.EPSS.Current.Entries != 3 || st.EPSS.Stale {
		t.Errorf("status = %+v", st)
	}

	// CVE-2026-0004 loses its score but stays in KEV, then leaves KEV too: its row goes.
	loadIntel(t, svc, intel.KindEPSS, epssFile("2026-12-10", "CVE-2026-0002", "0.64999", "CVE-2026-0003", "0.09"))
	if got := findings()["CVE-2026-0004"]; got != (state{true, ""}) {
		t.Errorf("KEV without a score: %v", got)
	}
	loadIntel(t, svc, intel.KindKEV, kevFile("2026-12-11", "CVE-2026-0002"))
	if got := findings()["CVE-2026-0004"]; got != (state{false, ""}) {
		t.Errorf("after leaving KEV: %v", got)
	}
	if err := fx.db.QueryRowContext(ctx, "SELECT COUNT(*) FROM finding_intel").Scan(&rows); err != nil || rows != 2 {
		t.Errorf("finding_intel rows = %d, %v; want 2 (the row of a finding with neither deleted)", rows, err)
	}
	fx.verify(t)
	// Every load queued a job of its own, also after earlier ones ran.
	var loads, jobsQueued int
	if err := fx.db.QueryRowContext(ctx, `SELECT (SELECT COUNT(*) FROM intel_loads),
		(SELECT COUNT(DISTINCT unique_key) FROM jobs WHERE kind = ?)`, intel.JobApply).Scan(&loads, &jobsQueued); err != nil || loads < 3 || jobsQueued != loads {
		t.Errorf("%d loads queued %d jobs, %v", loads, jobsQueued, err)
	}
}

func mapsEqual[K comparable, V comparable](a, b map[K]V) bool {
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
