//go:build integration

package finding_test

import (
	"context"
	"errors"
	"slices"
	"testing"

	"github.com/synt0x-lab/triagex/internal/catalog"
	"github.com/synt0x-lab/triagex/internal/finding"
	"github.com/synt0x-lab/triagex/internal/importer/parser"
	"github.com/synt0x-lab/triagex/internal/severity"
)

// branchScan applies a succeeded scan to a version and records the report's tools in
// its statistics, as the importer does.
func (fx *fixture) branchScan(t *testing.T, version int64, tools []string, findings ...*parser.Finding) int64 {
	t.Helper()
	id := fx.gateScan(t, scan{version: version, findings: findings}, "succeeded")
	stats := `{"tools": [`
	for i, tool := range tools {
		if i > 0 {
			stats += ","
		}
		stats += `{"name": "` + tool + `"}`
	}
	if _, err := fx.db.ExecContext(t.Context(), "UPDATE scans SET stats = ? WHERE id = ?", stats+"]}", id); err != nil {
		t.Fatal(err)
	}
	return id
}

func gateWith(ctx context.Context, t *testing.T, svc *finding.Service, scanID int64, opts finding.GateOptions, rules ...string) (finding.GateResult, error) {
	t.Helper()
	parsed := make([]finding.GateRule, len(rules))
	for i, r := range rules {
		var err error
		if parsed[i], err = finding.ParseGateRule(r); err != nil {
			t.Fatal(err)
		}
	}
	return svc.Gate(ctx, scanID, parsed, opts)
}

func titles(r finding.GateRuleResult) []string {
	out := make([]string, len(r.Findings))
	for i, f := range r.Findings {
		out[i] = f.Title
	}
	return out
}

func TestIntroducedGate(t *testing.T) {
	t.Parallel()
	tf := newTriageFixture(t)
	ctx := as(t.Context(), tf.alice)
	trivy := []string{"trivy"}
	h := vuln("trivy", "CVE-2026-0301", "pkg:npm/h", severity.High)
	c := vuln("trivy", "CVE-2026-0302", "pkg:npm/c", severity.Critical)
	m := vuln("trivy", "CVE-2026-0303", "pkg:npm/m", severity.Medium)
	l := vuln("trivy", "CVE-2026-0304", "pkg:npm/l", severity.Low)
	n := vuln("trivy", "CVE-2026-0305", "pkg:npm/n", severity.High)
	u := vuln("trivy", "CVE-2026-0306", "pkg:npm/u", severity.Unknown)

	// main (the default version): h, c and m; a later scan fixes c.
	tf.branchScan(t, tf.main, trivy, h, c, m)
	mainScan := tf.branchScan(t, tf.main, trivy, h, m)
	// dev: h (open on main), c (mitigated on main: a regression), l, n and u (new).
	devScan := tf.branchScan(t, tf.dev, trivy, h, c, l, n, u)

	res, err := gateWith(ctx, t, tf.tsvc, devScan, finding.GateOptions{}, "introduced:high", "introduced:low", "active:high")
	if err != nil {
		t.Fatal(err)
	}
	if res.Passed || !equalInts(counted(res), []int{3, 4, 4}) {
		t.Fatalf("dev gate = %+v", res)
	}
	// Most severe first; unknown counts as critical.
	if got := titles(res.Rules[0]); !slices.Equal(got, []string{"CVE-2026-0306", "CVE-2026-0302", "CVE-2026-0305"}) {
		t.Errorf("introduced:high findings = %v", got)
	}
	b := res.Baseline
	if b == nil || b.Version.ID != tf.main || b.Version.Name != "main" || !b.Default || b.SameVersion || !b.Scanned || len(b.UnscannedTools) != 0 {
		t.Errorf("dev baseline = %+v", b)
	}

	// Triage on the branch counts as for every rule: a decided finding no longer fails.
	byTitle := map[string]int64{}
	for _, f := range tf.list(t, finding.ListOptions{}) {
		byTitle[f.Title] = f.ID
	}
	tf.decide(t, byTitle["CVE-2026-0306"], finding.DecisionInput{State: finding.TriageNotApplicable, Justification: "test"})
	if res, _ = gateWith(ctx, t, tf.tsvc, devScan, finding.GateOptions{}, "introduced:high"); !equalInts(counted(res), []int{2}) {
		t.Errorf("dev gate after triage = %+v", res)
	}

	// On the baseline itself, introduced behaves like new: nothing is new with the
	// second scan of main.
	res, err = gateWith(ctx, t, tf.tsvc, mainScan, finding.GateOptions{}, "introduced:info", "new:info")
	if err != nil {
		t.Fatal(err)
	}
	if !res.Passed || !equalInts(counted(res), []int{0, 0}) || !res.Baseline.SameVersion || !res.Baseline.Default {
		t.Errorf("main gate = %+v", res)
	}
	reintroduced := tf.branchScan(t, tf.main, trivy, h, c, m)
	if res, _ = gateWith(ctx, t, tf.tsvc, reintroduced, finding.GateOptions{}, "introduced:high"); !equalInts(counted(res), []int{1}) {
		t.Errorf("main gate after reopening = %+v", res)
	}

	// A named baseline: main compared with dev. m is only on main.
	res, err = gateWith(ctx, t, tf.tsvc, reintroduced, finding.GateOptions{Baseline: "dev"}, "introduced:high", "introduced:medium")
	if err != nil {
		t.Fatal(err)
	}
	if !equalInts(counted(res), []int{0, 1}) || res.Baseline.Version.ID != tf.dev || res.Baseline.Default || res.Baseline.SameVersion {
		t.Errorf("main gate against dev = %+v", res)
	}

	// Coverage: a baseline nobody scanned, and a tool that never scanned main.
	feature, err := tf.cat.CreateVersion(t.Context(), tf.asset.ID, catalog.VersionInput{Name: "feature"})
	if err != nil {
		t.Fatal(err)
	}
	res, err = gateWith(ctx, t, tf.tsvc, devScan, finding.GateOptions{Baseline: "feature"}, "introduced:high")
	if err != nil {
		t.Fatal(err)
	}
	if res.Baseline.Scanned || !slices.Equal(res.Baseline.UnscannedTools, []finding.GateTool{{Format: "sarif", Tool: "trivy"}}) ||
		!equalInts(counted(res), []int{3}) || res.Baseline.Version.ID != feature.ID {
		t.Errorf("dev gate against an unscanned version = %+v", res)
	}
	g := vuln("grype", "CVE-2026-0307", "pkg:npm/g", severity.High)
	grypeScan := tf.branchScan(t, tf.dev, []string{"grype", "grype"}, g)
	res, err = gateWith(ctx, t, tf.tsvc, grypeScan, finding.GateOptions{}, "introduced:high")
	if err != nil {
		t.Fatal(err)
	}
	if !res.Baseline.Scanned || !slices.Equal(res.Baseline.UnscannedTools, []finding.GateTool{{Format: "sarif", Tool: "grype"}}) {
		t.Errorf("grype gate baseline = %+v", res.Baseline)
	}

	// Other rules give no baseline.
	if res, _ = gateWith(ctx, t, tf.tsvc, devScan, finding.GateOptions{}, "active:high"); res.Baseline != nil {
		t.Errorf("active gate baseline = %+v", res.Baseline)
	}

	// Errors: unknown baseline (exact names), a baseline without an introduced rule.
	var ve *finding.ValidationError
	for _, tt := range []struct {
		baseline string
		rules    []string
	}{
		{"Main", []string{"introduced:high"}},
		{"release", []string{"introduced:high"}},
		{"main", []string{"active:high"}},
	} {
		if _, err := gateWith(ctx, t, tf.tsvc, devScan, finding.GateOptions{Baseline: tt.baseline}, tt.rules...); !errors.As(err, &ve) || ve.Field != "baseline" {
			t.Errorf("Gate(baseline %q, %v) error = %v, want a baseline validation error", tt.baseline, tt.rules, err)
		}
	}

	// A version of another asset is not a baseline.
	other, err := tf.cat.CreateAsset(t.Context(), catalog.AssetInput{
		ProductID: tf.product.ID, Type: catalog.AssetRepository, Identifier: "https://github.com/acme/other",
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := tf.cat.CreateVersion(t.Context(), other.ID, catalog.VersionInput{Name: "other-branch"}); err != nil {
		t.Fatal(err)
	}
	if _, err := gateWith(ctx, t, tf.tsvc, devScan, finding.GateOptions{Baseline: "other-branch"}, "introduced:high"); !errors.As(err, &ve) {
		t.Errorf("Gate(baseline of another asset) error = %v", err)
	}
}
