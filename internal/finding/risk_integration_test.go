//go:build integration

package finding_test

import (
	"errors"
	"math/rand/v2"
	"slices"
	"testing"
	"time"

	"github.com/synt0x-lab/triagex/internal/authz"
	"github.com/synt0x-lab/triagex/internal/catalog"
	"github.com/synt0x-lab/triagex/internal/finding"
	"github.com/synt0x-lab/triagex/internal/importer/parser"
	"github.com/synt0x-lab/triagex/internal/intel"
	"github.com/synt0x-lab/triagex/internal/platform/jobs"
	"github.com/synt0x-lab/triagex/internal/risk"
	"github.com/synt0x-lab/triagex/internal/severity"
)

// TestRiskScore: imports score their findings, severity overrides and intelligence
// loads score them again at once, context and policy changes through the recompute
// job; the scores the database stores are those Go computes for the breakdown, for
// random policies too; the list sorts and filters by them and gate rules select by
// them.
func TestRiskScore(t *testing.T) {
	t.Parallel()
	tf := newTriageFixture(t)
	ctx := t.Context()
	lead := as(ctx, tf.alice)
	now := time.Date(2026, 12, 8, 13, 0, 0, 0, time.UTC)
	rsvc := risk.NewService(risk.Options{DB: tf.db, Authorizer: authz.System{}, Queue: jobs.NewQueue(tf.db), Now: func() time.Time { return now }})
	isvc := intel.NewService(intel.Options{DB: tf.db, Authorizer: authz.System{}, Queue: jobs.NewQueue(tf.db), Now: func() time.Time { return now }})

	// The scores are those of Go's breakdown, for every finding.
	scores := func() map[string]int {
		t.Helper()
		tf.verify(t)
		out := map[string]int{}
		for _, f := range tf.list(t, finding.ListOptions{}) {
			d := tf.get(t, f.ID)
			if f.Risk == nil || d.RiskBreakdown == nil || d.RiskBreakdown.Pending || d.RiskBreakdown.Score != f.Risk.Score {
				t.Fatalf("%s: risk %+v, breakdown %+v", f.VulnerabilityID, f.Risk, d.RiskBreakdown)
			}
			out[f.VulnerabilityID] = f.Risk.Score
		}
		return out
	}
	recompute := func(want int) {
		t.Helper()
		n, err := rsvc.Recompute(ctx)
		if err != nil || n != want {
			t.Fatalf("Recompute() = %d, %v; want %d", n, err, want)
		}
	}

	// The fixture's asset: inherit (the product's medium), exposure and environment
	// unknown and none: every multiplier 1.
	tf.mustApply(t, scan{findings: []*parser.Finding{
		vuln("trivy", "CVE-2026-0001", "pkg:npm/a", severity.Critical),
		vuln("trivy", "CVE-2026-0002", "pkg:npm/b", severity.High),
		vuln("trivy", "CVE-2026-0003", "pkg:npm/c", severity.Medium),
		vuln("trivy", "CVE-2026-0004", "pkg:npm/d", severity.Low),
	}})
	want := map[string]int{"CVE-2026-0001": 70, "CVE-2026-0002": 50, "CVE-2026-0003": 30, "CVE-2026-0004": 10}
	if got := scores(); !mapsEqual(got, want) {
		t.Fatalf("imported: %v, want %v", got, want)
	}

	// Intelligence: KEV adds 30, EPSS 0.25 half of 25 points; scored with the load.
	loadIntel(t, isvc, intel.KindKEV, kevFile("2026-12-07", "CVE-2026-0002"))
	loadIntel(t, isvc, intel.KindEPSS, epssFile("2026-12-08", "CVE-2026-0003", "0.25", "CVE-2026-0004", "0.9"))
	want = map[string]int{"CVE-2026-0001": 70, "CVE-2026-0002": 80, "CVE-2026-0003": 43, "CVE-2026-0004": 35}
	if got := scores(); !mapsEqual(got, want) {
		t.Fatalf("with intelligence: %v, want %v", got, want)
	}

	// A severity override scores at once.
	low := tf.list(t, finding.ListOptions{Query: "CVE-2026-0004"})[0]
	if _, err := tf.tsvc.SetSeverityOverride(lead, low.ID, severity.High, "reachable", low.TriageRevision); err != nil {
		t.Fatal(err)
	}
	want["CVE-2026-0004"] = 75
	if got := scores(); !mapsEqual(got, want) {
		t.Fatalf("overridden: %v, want %v", got, want)
	}

	// The list: risk first by default, filters by score and band.
	ids := func(opts finding.ListOptions) []string {
		var out []string
		for _, f := range tf.list(t, opts) {
			out = append(out, f.VulnerabilityID+":"+f.Risk.Priority.String())
		}
		return out
	}
	if got := ids(finding.ListOptions{}); !slices.Equal(got, []string{"CVE-2026-0002:p1", "CVE-2026-0004:p2", "CVE-2026-0001:p2", "CVE-2026-0003:p3"}) {
		t.Errorf("default sort: %v", got)
	}
	if got := ids(finding.ListOptions{Sort: finding.Sort{Key: finding.SortRisk}, RiskMin: new(71)}); !slices.Equal(got, []string{"CVE-2026-0004:p2", "CVE-2026-0002:p1"}) {
		t.Errorf("risk_min 71 ascending: %v", got)
	}
	if got := ids(finding.ListOptions{Priorities: []risk.Priority{1, 3}}); !slices.Equal(got, []string{"CVE-2026-0002:p1", "CVE-2026-0003:p3"}) {
		t.Errorf("p1 and p3: %v", got)
	}
	// Keyset pages over equal scores.
	if got := tf.all(t, tf.svc, finding.ListOptions{AssetID: tf.asset.ID}, 1); len(got) != 4 {
		t.Errorf("paged: %d findings", len(got))
	}

	// Context changes request a recompute; until the job runs the breakdown is pending.
	// The asset's and the product's separately: each must request it on its own.
	tag, err := tf.cat.CreateTag(ctx, catalog.TagInput{Name: "pci"})
	if err != nil {
		t.Fatal(err)
	}
	exposure, env := catalog.ExposureInternetFacing, catalog.EnvironmentStaging
	if _, err := tf.cat.UpdateAsset(ctx, tf.asset.ID, catalog.AssetPatch{Exposure: &exposure, Environment: &env, Tags: &[]string{"pci"}}); err != nil {
		t.Fatal(err)
	}
	if d := tf.get(t, low.ID); !d.RiskBreakdown.Pending {
		t.Errorf("pending after the asset's context change: %+v", d.RiskBreakdown)
	}
	tf.verify(t) // skipped while pending
	recompute(1)
	tf.verify(t)
	crit := catalog.CriticalityHigh
	if _, err := tf.cat.UpdateProduct(ctx, tf.product.ID, catalog.ProductPatch{Criticality: &crit}); err != nil {
		t.Fatal(err)
	}
	if d := tf.get(t, low.ID); !d.RiskBreakdown.Pending {
		t.Errorf("pending after the product's criticality change: %+v", d.RiskBreakdown)
	}
	recompute(1)
	// × 1.10 × 1.25 × 0.90 = × 1.2375.
	want = map[string]int{"CVE-2026-0001": 87, "CVE-2026-0002": 99, "CVE-2026-0003": 53, "CVE-2026-0004": 93}
	if got := scores(); !mapsEqual(got, want) {
		t.Fatalf("after the context change: %v, want %v", got, want)
	}

	// A policy change: needs the revision and existing tags, requests every product;
	// the tag it weighs cannot be deleted.
	p := risk.DefaultPolicy()
	p.Tags = map[string]int{"pci": -20}
	p.Priorities = risk.Priorities{P1: 90, P2: 70, P3: 40}
	if _, err := rsvc.SetPolicy(lead, p, 1); !errors.Is(err, risk.ErrStaleRevision) {
		t.Errorf("stale revision: %v", err)
	}
	bad := p
	bad.Tags = map[string]int{"nope": 5}
	var ve *risk.ValidationError
	if _, err := rsvc.SetPolicy(lead, bad, 0); !errors.As(err, &ve) || ve.Field != "tags.nope" {
		t.Errorf("unknown tag: %v", err)
	}
	st, err := rsvc.SetPolicy(lead, p, 0)
	if err != nil || st.Revision != 1 || st.Pending != 1 || st.UpdatedBy == nil {
		t.Fatalf("SetPolicy() = %+v, %v", st, err)
	}
	var ce *catalog.ConflictError
	if err := tf.cat.DeleteTag(ctx, tag.ID); !errors.As(err, &ce) || ce.Reason != catalog.ReasonTagInRiskPolicy {
		t.Errorf("deleting a weighed tag: %v", err)
	}
	recompute(1)
	want = map[string]int{"CVE-2026-0001": 67, "CVE-2026-0002": 79, "CVE-2026-0003": 33, "CVE-2026-0004": 73}
	if got := scores(); !mapsEqual(got, want) {
		t.Fatalf("after the policy change: %v, want %v", got, want)
	}
	if got := ids(finding.ListOptions{Priorities: []risk.Priority{2}}); !slices.Equal(got, []string{"CVE-2026-0002:p2", "CVE-2026-0004:p2"}) {
		t.Errorf("p2 with the new thresholds: %v", got)
	}

	// Gate rules: risk>=N and a band or higher, with the thresholds in force.
	scanID := tf.gateScan(t, scan{findings: []*parser.Finding{
		vuln("trivy", "CVE-2026-0001", "pkg:npm/a", severity.Critical),
		vuln("trivy", "CVE-2026-0002", "pkg:npm/b", severity.High),
		vuln("trivy", "CVE-2026-0003", "pkg:npm/c", severity.Medium),
		vuln("trivy", "CVE-2026-0004", "pkg:npm/d", severity.Low),
	}}, "succeeded")
	for rule, count := range map[string]int{"active:risk>=73": 2, "active:risk>=80": 0, "active:p2": 2, "active:p3": 3, "active:risk>=0": 4} {
		r, err := finding.ParseGateRule(rule)
		if err != nil {
			t.Fatal(err)
		}
		res, err := tf.svc.Gate(ctx, scanID, []finding.GateRule{r}, finding.GateOptions{})
		if err != nil || res.Rules[0].Count != count || res.Rules[0].RiskPending {
			t.Errorf("%s: %+v, %v; want %d", rule, res.Rules, err, count)
		}
	}
	// While the product waits for a recompute, rules over findings the scan did not
	// score warn; new rules score their own findings. The result stands.
	medium := catalog.CriticalityMedium
	if _, err := tf.cat.UpdateProduct(ctx, tf.product.ID, catalog.ProductPatch{Criticality: &medium}); err != nil {
		t.Fatal(err)
	}
	pendingRules := func() map[string]bool {
		t.Helper()
		res := gate(ctx, t, tf.svc, scanID, "active:p2", "introduced:risk>=73", "overdue:p1", "new:p2", "active:high")
		out := map[string]bool{}
		for i := range res.Rules {
			out[res.Rules[i].Rule.String()] = res.Rules[i].RiskPending
		}
		return out
	}
	if got, want := pendingRules(), map[string]bool{"active:p2": true, "introduced:risk>=73": true, "overdue:p1": true, "new:p2": false, "active:high": false}; !mapsEqual(got, want) {
		t.Errorf("risk_pending while the recompute waits: %v, want %v", got, want)
	}
	recompute(1)
	for rule, pending := range pendingRules() {
		if pending {
			t.Errorf("%s: risk_pending after the recompute", rule)
		}
	}

	// Random policies: the database's integer formula is Go's.
	rnd := rand.New(rand.NewPCG(46, 46))
	m := func() risk.Multiplier { return risk.Multiplier(rnd.IntN(risk.MaxMultiplier + 1)) }
	for i := range 25 {
		st, err := rsvc.Policy(lead)
		if err != nil {
			t.Fatal(err)
		}
		p := st.Policy
		for _, l := range severity.Levels {
			p.Severity[l] = rnd.IntN(101)
		}
		p.KEV, p.EPSS = rnd.IntN(101), risk.EPSS{Points: rnd.IntN(101), FullAt: risk.Hundredths(1 + rnd.IntN(100))}
		for _, k := range risk.Criticalities {
			p.Criticality[k] = m()
		}
		for _, k := range risk.Exposures {
			p.Exposure[k] = m()
		}
		for _, k := range risk.Environments {
			p.Environment[k] = m()
		}
		p.Tags["pci"] = []int{-20, -7, 3, 20}[i%4]
		if _, err := rsvc.SetPolicy(lead, p, st.Revision); err != nil {
			t.Fatalf("policy %d: %v", i, err)
		}
		recompute(1)
		scores()
	}
	// Every change queued a job of its own: a key that a finished job keeps would leave
	// later changes to the periodic run.
	var queued int
	if err := tf.db.QueryRowContext(ctx, "SELECT COUNT(DISTINCT unique_key) FROM jobs WHERE kind = ?", risk.JobRecompute).Scan(&queued); err != nil || queued != 26 {
		t.Errorf("recompute jobs queued by 26 policy changes: %d, %v", queued, err)
	}
}
