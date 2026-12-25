//go:build integration

package finding_test

import (
	"database/sql"
	"slices"
	"testing"
	"time"

	"github.com/synt0x-lab/triagex/internal/catalog"
	"github.com/synt0x-lab/triagex/internal/finding"
	"github.com/synt0x-lab/triagex/internal/importer/parser"
	"github.com/synt0x-lab/triagex/internal/severity"
)

// changes counts the dashboard change rows of the fixture's product.
func (fx *fixture) changes(t *testing.T) int {
	t.Helper()
	var n int
	if err := fx.db.QueryRowContext(t.Context(), "SELECT COUNT(*) FROM metrics_changes WHERE product_id = ?", fx.product.ID).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}

// mitigatedAt reads findings.mitigated_at, which the API does not expose.
func (fx *fixture) mitigatedAt(t *testing.T, id int64) sql.NullTime {
	t.Helper()
	var at sql.NullTime
	if err := fx.db.QueryRowContext(t.Context(), "SELECT mitigated_at FROM findings WHERE id = ?", id).Scan(&at); err != nil {
		t.Fatal(err)
	}
	return at
}

// TestEveryChangeIsRecorded: each path that changes findings appends a row to the
// dashboards' change log in its transaction, so that the refresh job
// recomputes the product.
func TestEveryChangeIsRecorded(t *testing.T) {
	t.Parallel()
	tf := newTriageFixture(t)
	ctx := t.Context()
	lead := tf.lead(t)
	recorded := func(name string, change func()) {
		t.Helper()
		before := tf.changes(t)
		change()
		if after := tf.changes(t); after != before+1 {
			t.Errorf("%s: %d change rows recorded, want 1", name, after-before)
		}
	}

	recorded("import", func() { tf.mustApply(t, scan{findings: files(12)}) })
	id := tf.list(t, finding.ListOptions{})[0].ID
	recorded("decision", func() {
		tf.decide(t, id, finding.DecisionInput{State: finding.TriageRiskAccepted, Justification: "j", ExpiresAt: tf.now.Add(time.Hour)})
	})
	recorded("severity override", func() {
		if _, err := tf.tsvc.SetSeverityOverride(as(ctx, tf.alice), id, severity.Critical, "exploited", tf.get(t, id).TriageRevision); err != nil {
			t.Fatal(err)
		}
	})
	recorded("expiry", func() {
		tf.now = tf.now.Add(2 * time.Hour)
		if n, err := tf.tsvc.ExpireRiskAcceptances(ctx); err != nil || n != 1 {
			t.Fatalf("ExpireRiskAcceptances = %d, %v", n, err)
		}
	})
	recorded("held scan", func() { tf.mustApply(t, scan{tools: []string{"gosec"}, findings: files(1)}) })
	recorded("held confirmation", func() {
		if _, err := tf.confirm(t, tf.lastScan, lead); err != nil {
			t.Fatal(err)
		}
	})
	// A version state change requests a recompute; the recompute (one batch here)
	// records the change.
	eol := catalog.VersionEndOfLife
	if _, err := tf.cat.UpdateVersion(ctx, tf.dev, catalog.VersionPatch{State: &eol}); err != nil {
		t.Fatal(err)
	}
	recorded("SLA recompute", func() { tf.recompute(t) })

	// A triage request that changes nothing records nothing: removing an override
	// that does not exist.
	var other int64
	for _, f := range tf.list(t, finding.ListOptions{}) {
		if f.ID != id {
			other = f.ID
			break
		}
	}
	before := tf.changes(t)
	if _, err := tf.tsvc.RemoveSeverityOverride(as(ctx, tf.alice), other, "", tf.get(t, other).TriageRevision); err != nil {
		t.Fatal(err)
	}
	if after := tf.changes(t); after != before {
		t.Errorf("no-op change: %d change rows recorded", after-before)
	}
}

// TestDashboardListFilters: the list filters behind the dashboard numbers and
// findings.mitigated_at, which the fixture's verify checks after every scan.
func TestDashboardListFilters(t *testing.T) {
	t.Parallel()
	tf := newTriageFixture(t)
	a := vuln("trivy", "CVE-2026-0201", "pkg:npm/a", severity.High)
	b := vuln("trivy", "CVE-2026-0202", "pkg:npm/b", severity.Low)
	c := vuln("trivy", "CVE-2026-0203", "pkg:npm/c", severity.Medium)
	tf.mustApply(t, scan{findings: []*parser.Finding{a, b}})
	first := tf.clock
	tf.mustApply(t, scan{findings: []*parser.Finding{b, c}}) // a mitigated, c new
	second := tf.clock
	ids := tf.byTitle(t)

	if got := tf.mitigatedAt(t, ids[a.Title]); !got.Valid || !got.Time.Equal(second) {
		t.Errorf("mitigated finding: mitigated_at %v, want %v", got, second)
	}
	if got := tf.mitigatedAt(t, ids[b.Title]); got.Valid {
		t.Errorf("open finding: mitigated_at %v", got.Time)
	}
	// b becomes a false positive: still open, no longer counted.
	tf.decide(t, ids[b.Title], finding.DecisionInput{State: finding.TriageFalsePositive, Justification: "test code"})

	for _, tt := range []struct {
		name string
		opts finding.ListOptions
		want []string
	}{
		{"counted", finding.ListOptions{Counted: true}, []string{c.Title}},
		{"first seen from the second scan", finding.ListOptions{FirstSeenFrom: second}, []string{c.Title}},
		{"first seen from the first scan", finding.ListOptions{FirstSeenFrom: first}, []string{a.Title, c.Title, b.Title}},
		{"mitigated from the second scan", finding.ListOptions{MitigatedFrom: second}, []string{a.Title}},
		{"mitigated later", finding.ListOptions{MitigatedFrom: second.Add(time.Microsecond)}, []string{}},
	} {
		if got := tf.titles(t, tt.opts); !slices.Equal(got, tt.want) {
			t.Errorf("%s: %q, want %q", tt.name, got, tt.want)
		}
	}

	// Reopened: mitigated_at is cleared again.
	tf.mustApply(t, scan{findings: []*parser.Finding{a, b, c}})
	if got := tf.mitigatedAt(t, ids[a.Title]); got.Valid {
		t.Errorf("reopened finding: mitigated_at %v", got.Time)
	}

	// Saved filters accept the new parameters in canonical form.
	_, canonical, err := finding.ParseListQuery("mitigated_from=2026-01-01T00:00:00Z&counted=true&first_seen_from=2026-01-02T00:00:00Z")
	if err != nil || canonical != "counted=true&first_seen_from=2026-01-02T00%3A00%3A00Z&mitigated_from=2026-01-01T00%3A00%3A00Z" {
		t.Errorf("ParseListQuery = %q, %v", canonical, err)
	}
	// Fix availability and remediation links.
	if o, canonical, err := finding.ParseListQuery("package=pkg%3Anpm%2Flodash&fix=available&fix=none"); err != nil ||
		canonical != "fix=available&fix=none&package=pkg%3Anpm%2Flodash" || o.Package != "pkg:npm/lodash" || len(o.FixStates) != 2 {
		t.Errorf("ParseListQuery(fix, package) = %+v, %q, %v", o, canonical, err)
	}
	for _, q := range []string{"fix=soon", "fix=available&fix=none&fix=unknown&fix=none", "package=a&package=b"} {
		if _, _, err := finding.ParseListQuery(q); err == nil {
			t.Errorf("ParseListQuery accepted %s", q)
		}
	}
	if _, _, err := finding.ParseListQuery("counted=maybe"); err == nil {
		t.Error("ParseListQuery accepted counted=maybe")
	}
	if _, _, err := finding.ParseListQuery("first_seen_from=yesterday"); err == nil {
		t.Error("ParseListQuery accepted first_seen_from=yesterday")
	}
}
