//go:build integration

package finding_test

import (
	"errors"
	"slices"
	"testing"

	"github.com/synt0x-lab/triagex/internal/finding"
	"github.com/synt0x-lab/triagex/internal/importer/parser"
	"github.com/synt0x-lab/triagex/internal/severity"
)

// fixVuln is a vulnerability with what the tool says about its fix, as
// the parser package normalizes it.
func fixVuln(tool, cve, purl, installed string, level severity.Level, state parser.FixState, fixed ...string) *parser.Finding {
	f := vuln(tool, cve, purl, level)
	f.Location.InstalledVersion, f.Location.FixedVersions, f.Location.FixState = installed, fixed, state
	return f
}

// occurrenceIn returns the occurrence of d in a version.
func occurrenceIn(t *testing.T, d *finding.Detail, version int64) finding.Occurrence {
	t.Helper()
	for i := range d.Occurrences {
		if d.Occurrences[i].Version.ID == version {
			return d.Occurrences[i]
		}
	}
	t.Fatalf("no occurrence in version %d: %+v", version, d.Occurrences)
	return finding.Occurrence{}
}

// TestFixStatePerVersion: installed and fixed versions are kept per version and
// source, and the fix states follow the present sources and the active occurrences
// through imports, closed sources, triage and mitigation. Every import
// and decision also runs the consistency check (fx.verify).
func TestFixStatePerVersion(t *testing.T) {
	t.Parallel()
	tf := newTriageFixture(t)
	const lodash = "pkg:npm/lodash"
	// The fixed versions arrive unordered and repeated; they are stored canonically.
	onMain := fixVuln("Trivy", "CVE-2020-8203", lodash+"@4.17.15", "4.17.15", severity.High, parser.FixAvailable, "4.17.21", "4.17.19", "4.17.21")
	onDev := fixVuln("Trivy", "CVE-2020-8203", lodash+"@4.17.20", "4.17.20", severity.High, parser.FixNone)
	tf.mustApply(t, scan{findings: []*parser.Finding{onMain}})
	tf.mustApply(t, scan{version: tf.dev, findings: []*parser.Finding{onDev}})

	items := tf.list(t, finding.ListOptions{})
	if len(items) != 1 || items[0].FixState != parser.FixAvailable {
		t.Fatalf("findings = %+v, want one with a fix available", items)
	}
	id := items[0].ID
	d := tf.get(t, id)
	m, v := occurrenceIn(t, &d, tf.main), occurrenceIn(t, &d, tf.dev)
	if m.FixState != parser.FixAvailable || len(m.Sources) != 1 || m.Sources[0].InstalledVersion != "4.17.15" ||
		!slices.Equal(m.Sources[0].FixedVersions, []string{"4.17.19", "4.17.21"}) || !m.Sources[0].Present {
		t.Errorf("main = %+v", m)
	}
	if v.FixState != parser.FixNone || len(v.Sources) != 1 || v.Sources[0].InstalledVersion != "4.17.20" ||
		len(v.Sources[0].FixedVersions) != 0 {
		t.Errorf("dev = %+v", v)
	}

	// The filter: the finding's state, or the occurrence's in a version; the package
	// filter is exact.
	for _, tt := range []struct {
		name string
		opts finding.ListOptions
		want int
	}{
		{"available", finding.ListOptions{FixStates: []parser.FixState{parser.FixAvailable}}, 1},
		{"none", finding.ListOptions{FixStates: []parser.FixState{parser.FixNone}}, 0},
		{"available on main", finding.ListOptions{VersionID: tf.main, FixStates: []parser.FixState{parser.FixAvailable}}, 1},
		{"available on dev", finding.ListOptions{VersionID: tf.dev, FixStates: []parser.FixState{parser.FixAvailable}}, 0},
		{"none or unknown on dev", finding.ListOptions{VersionID: tf.dev, FixStates: []parser.FixState{parser.FixNone, parser.FixUnknown}}, 1},
		{"package", finding.ListOptions{Package: lodash}, 1},
		{"package prefix", finding.ListOptions{Package: "pkg:npm/lod"}, 0},
	} {
		if got := tf.list(t, tt.opts); len(got) != tt.want {
			t.Errorf("%s: %d findings, want %d", tt.name, len(got), tt.want)
		}
	}
	if got := tf.list(t, finding.ListOptions{VersionID: tf.dev}); len(got) != 1 || got[0].FixState != parser.FixNone {
		t.Errorf("listed in dev = %+v, want the dev state none", got)
	}

	// A second tool reports a fix on dev: available wins over none.
	grype := fixVuln("Grype", "CVE-2020-8203", lodash+"@4.17.20", "4.17.20", severity.High, parser.FixAvailable, "4.17.21")
	tf.mustApply(t, scan{version: tf.dev, findings: []*parser.Finding{grype}})
	d = tf.get(t, id)
	if o := occurrenceIn(t, &d, tf.dev); o.FixState != parser.FixAvailable || len(o.Sources) != 2 {
		t.Errorf("dev with two sources = %+v", o)
	}
	// It no longer does: the occurrence stays open (Trivy still reports it) and is
	// back to none.
	tf.mustApply(t, scan{version: tf.dev, tools: []string{"Grype"}})
	d = tf.get(t, id)
	if o := occurrenceIn(t, &d, tf.dev); o.Status != finding.StatusOpen || o.FixState != parser.FixNone {
		t.Errorf("dev after Grype closed = %+v, want open with no fix", o)
	}

	// A false positive on main leaves dev as the only active version: none.
	tf.decide(t, id, finding.DecisionInput{
		State: finding.TriageFalsePositive, Justification: "not reachable", Scope: finding.ScopeVersions,
		VersionIDs: []int64{tf.main},
	})
	if d = tf.get(t, id); d.FixState != parser.FixNone {
		t.Errorf("after the false positive on main: fix state %q, want none", d.FixState)
	}

	// Mitigated on dev: no present source, unknown; the last report stays readable.
	tf.mustApply(t, scan{version: tf.dev, tools: []string{"Trivy"}})
	d = tf.get(t, id)
	o := occurrenceIn(t, &d, tf.dev)
	if o.Status != finding.StatusMitigated || o.FixState != parser.FixUnknown || d.FixState != parser.FixUnknown {
		t.Errorf("mitigated on dev = %+v, finding %q", o, d.FixState)
	}
	for _, s := range o.Sources {
		if s.Present || s.InstalledVersion != "4.17.20" {
			t.Errorf("source of the mitigated occurrence = %+v", s)
		}
	}

	// Reported again on main with a newer installed version.
	newer := fixVuln("Trivy", "CVE-2020-8203", lodash+"@4.17.16", "4.17.16", severity.High, parser.FixAvailable, "4.17.21")
	tf.mustApply(t, scan{findings: []*parser.Finding{newer}})
	d = tf.get(t, id)
	if m := occurrenceIn(t, &d, tf.main); m.Sources[0].InstalledVersion != "4.17.16" ||
		!slices.Equal(m.Sources[0].FixedVersions, []string{"4.17.21"}) {
		t.Errorf("main after a newer report = %+v", m.Sources)
	}
}

// TestFixStateOfOtherKinds: findings that are not vulnerabilities are unknown.
func TestFixStateOfOtherKinds(t *testing.T) {
	t.Parallel()
	fx := newFixture(t)
	fx.mustApply(t, scan{findings: []*parser.Finding{weakness("gosec", "G101", "a.go")}})
	if got := fx.list(t, finding.ListOptions{FixStates: []parser.FixState{parser.FixUnknown}}); len(got) != 1 {
		t.Errorf("weakness with fix state unknown = %d findings, want 1", len(got))
	}
}

// TestRemediation: the remediation view groups the active vulnerabilities with a
// fix by package, installed version and fixed versions, ordered by severity, per
// version and over the product's default versions, and answers
// ErrNotFound to callers who do not see the product.
func TestRemediation(t *testing.T) {
	t.Parallel()
	tf := newTriageFixture(t)
	ctx := t.Context()
	l1 := fixVuln("Trivy", "CVE-2026-0001", "pkg:npm/lodash@4.17.15", "4.17.15", severity.Critical, parser.FixAvailable, "4.17.21")
	l2 := fixVuln("Trivy", "CVE-2026-0002", "pkg:npm/lodash@4.17.15", "4.17.15", severity.High, parser.FixAvailable, "4.17.21")
	// Another tool reports other fixed versions for l1: a group of its own.
	l1g := fixVuln("Grype", "CVE-2026-0001", "pkg:npm/lodash@4.17.15", "4.17.15", severity.Critical, parser.FixAvailable, "4.17.20")
	m := fixVuln("Trivy", "CVE-2026-0003", "pkg:npm/minimist@1.2.5", "1.2.5", severity.Critical, parser.FixAvailable, "1.2.6")
	ssl := fixVuln("Trivy", "CVE-2026-0004", "pkg:deb/debian/openssl@3.0.1", "3.0.1", severity.Critical, parser.FixNone)
	tf.mustApply(t, scan{findings: []*parser.Finding{l1, l2, m, ssl, weakness("Trivy", "G101", "a.go")}})
	tf.mustApply(t, scan{findings: []*parser.Finding{l1g}})
	// dev is not a default version: only in its own view.
	tf.mustApply(t, scan{version: tf.dev, findings: []*parser.Finding{
		fixVuln("Trivy", "CVE-2026-0005", "pkg:npm/express@4.0.0", "4.0.0", severity.Low, parser.FixAvailable, "4.19.2"),
	}})

	type group struct {
		pkg, installed, fixed string
		findings, crit, high  int
	}
	summary := func(r finding.Remediation) []group {
		out := []group{}
		for _, g := range r.Groups {
			fixed := ""
			for i, v := range g.FixedVersions {
				if i > 0 {
					fixed += ","
				}
				fixed += v
			}
			out = append(out, group{
				g.Package, g.InstalledVersion, fixed, g.Findings,
				g.BySeverity[severity.Critical], g.BySeverity[severity.High],
			})
		}
		return out
	}
	want := []group{
		{"pkg:npm/lodash", "4.17.15", "4.17.21", 2, 1, 1},
		{"pkg:npm/lodash", "4.17.15", "4.17.20", 1, 1, 0},
		{"pkg:npm/minimist", "1.2.5", "1.2.6", 1, 1, 0},
	}
	main, err := tf.svc.VersionRemediation(ctx, tf.main)
	if err != nil {
		t.Fatal(err)
	}
	if got := summary(main); !slices.Equal(got, want) {
		t.Errorf("main groups = %+v\nwant %+v", got, want)
	}
	if main.Truncated || main.Totals[parser.FixAvailable] != 3 || main.Totals[parser.FixNone] != 1 || main.Totals[parser.FixUnknown] != 0 {
		t.Errorf("main totals = %+v, truncated %v", main.Totals, main.Truncated)
	}
	product, err := tf.svc.ProductRemediation(ctx, tf.product.ID)
	if err != nil {
		t.Fatal(err)
	}
	if got := summary(product); !slices.Equal(got, want) || product.Groups[0].Assets != 1 {
		t.Errorf("product groups = %+v (assets %d)\nwant %+v", got, product.Groups[0].Assets, want)
	}
	dev, err := tf.svc.VersionRemediation(ctx, tf.dev)
	if err != nil {
		t.Fatal(err)
	}
	if got := summary(dev); len(got) != 1 || got[0].pkg != "pkg:npm/express" {
		t.Errorf("dev groups = %+v", got)
	}

	// Triage takes findings out of the view.
	id := tf.list(t, finding.ListOptions{Query: "CVE-2026-0002"})[0].ID
	tf.decide(t, id, finding.DecisionInput{State: finding.TriageFalsePositive, Justification: "unused"})
	main, err = tf.svc.VersionRemediation(ctx, tf.main)
	if err != nil {
		t.Fatal(err)
	}
	if got := summary(main); len(got) != 3 || got[0].findings != 1 || main.Totals[parser.FixAvailable] != 2 {
		t.Errorf("after the false positive: %+v, totals %+v", got, main.Totals)
	}

	// Authorization: not seeing the product is not found, like a missing version.
	for name, svc := range map[string]*finding.Service{
		"no permission": finding.NewService(finding.Options{DB: tf.db, Authorizer: denyAll{}}),
		"another team":  finding.NewService(finding.Options{DB: tf.db, Authorizer: teamOnly{tf.product.Team.ID + 1}}),
	} {
		if _, err := svc.VersionRemediation(ctx, tf.main); !errors.Is(err, finding.ErrNotFound) {
			t.Errorf("%s: version view = %v, want ErrNotFound", name, err)
		}
		if _, err := svc.ProductRemediation(ctx, tf.product.ID); !errors.Is(err, finding.ErrNotFound) {
			t.Errorf("%s: product view = %v, want ErrNotFound", name, err)
		}
	}
	team := finding.NewService(finding.Options{DB: tf.db, Authorizer: teamOnly{tf.product.Team.ID}})
	if _, err := team.VersionRemediation(ctx, tf.main); err != nil {
		t.Errorf("the team's version view = %v", err)
	}
	if _, err := tf.svc.VersionRemediation(ctx, tf.dev+1000); !errors.Is(err, finding.ErrNotFound) {
		t.Errorf("missing version = %v, want ErrNotFound", err)
	}
	if _, err := tf.svc.ProductRemediation(ctx, tf.product.ID+1000); !errors.Is(err, finding.ErrNotFound) {
		t.Errorf("missing product = %v, want ErrNotFound", err)
	}
}
