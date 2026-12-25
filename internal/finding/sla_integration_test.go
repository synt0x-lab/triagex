//go:build integration

package finding_test

import (
	"errors"
	"slices"
	"testing"
	"time"

	"github.com/synt0x-lab/triagex/internal/catalog"
	"github.com/synt0x-lab/triagex/internal/finding"
	"github.com/synt0x-lab/triagex/internal/importer/parser"
	"github.com/synt0x-lab/triagex/internal/severity"
	"github.com/synt0x-lab/triagex/internal/sla"
)

// slaOf returns the SLA of a finding as the triage service reads it (at tf.now).
func (tf *triageFixture) slaOf(t *testing.T, id int64) finding.SLA {
	t.Helper()
	d, err := tf.tsvc.Get(t.Context(), id)
	if err != nil {
		t.Fatal(err)
	}
	return d.SLA
}

// byTitle returns the IDs of the asset's findings by title.
func (tf *triageFixture) byTitle(t *testing.T) map[string]int64 {
	t.Helper()
	out := map[string]int64{}
	items := tf.list(t, finding.ListOptions{})
	for i := range items {
		out[items[i].Title] = items[i].ID
	}
	return out
}

// titles lists the findings matching opts at tf.now, in list order.
func (tf *triageFixture) titles(t *testing.T, opts finding.ListOptions) []string {
	t.Helper()
	opts.AssetID, opts.Limit = tf.asset.ID, 200
	page, err := tf.tsvc.List(t.Context(), opts)
	if err != nil {
		t.Fatal(err)
	}
	out := []string{}
	for i := range page.Items {
		out = append(out, page.Items[i].Title)
	}
	return out
}

// recompute works off the pending SLA recompute requests and checks that none is left.
func (tf *triageFixture) recompute(t *testing.T) {
	t.Helper()
	if _, err := tf.tsvc.RecomputeSLA(t.Context()); err != nil {
		t.Fatal(err)
	}
	p, err := tf.tsvc.ProductSLAPolicy(t.Context(), tf.product.ID)
	if err != nil {
		t.Fatal(err)
	}
	if p.RecomputePending {
		t.Error("recompute still pending after RecomputeSLA")
	}
	tf.check(t)
}

func days(n int) *int { return &n }

func TestSLADueDates(t *testing.T) {
	t.Parallel()
	tf := newTriageFixture(t)
	ctx := t.Context()
	// The product is of medium criticality (the default) and the asset inherits it:
	// high 60 days, medium 90, unknown 7 (assessment), info none.
	high := vuln("trivy", "CVE-2026-0001", "pkg:npm/a", severity.High)
	medium := weakness("gosec", "G101", "a.go")
	info := vuln("trivy", "CVE-2026-0002", "pkg:npm/b", severity.Info)
	unknown := vuln("trivy", "CVE-2026-0003", "pkg:npm/c", severity.Unknown)
	tf.mustApply(t, scan{findings: []*parser.Finding{high, medium, info, unknown}})
	ids := tf.byTitle(t)
	first := tf.clock // the scan's upload time: everybody's first seen

	tf.now = first.AddDate(0, 0, 55) // 5 days before the high finding is due
	for title, want := range map[string]struct {
		days   int
		status sla.Status
	}{
		high.Title:    {60, sla.StatusDueSoon},
		medium.Title:  {90, sla.StatusOnTrack},
		info.Title:    {0, sla.StatusNone},
		unknown.Title: {7, sla.StatusOverdue},
	} {
		got := tf.slaOf(t, ids[title])
		if got.Days != want.days || got.Status != want.status {
			t.Errorf("%s: SLA = %+v, want %d days, %s", title, got, want.days, want.status)
		}
		if want.days > 0 && !got.DueAt.Equal(first.AddDate(0, 0, want.days)) {
			t.Errorf("%s: due %v, want first seen + %d days", title, got.DueAt, want.days)
		}
		if want.days == 0 && !got.DueAt.IsZero() {
			t.Errorf("%s: due %v without an SLA", title, got.DueAt)
		}
	}

	// Filters and the due-date sort, at the same time as the statuses.
	for _, tt := range []struct {
		name string
		opts finding.ListOptions
		want []string
	}{
		{"overdue", finding.ListOptions{SLA: []sla.Status{sla.StatusOverdue}}, []string{unknown.Title}},
		{"due soon", finding.ListOptions{SLA: []sla.Status{sla.StatusDueSoon}}, []string{high.Title}},
		{"on track", finding.ListOptions{SLA: []sla.Status{sla.StatusOnTrack}}, []string{medium.Title}},
		{"none", finding.ListOptions{SLA: []sla.Status{sla.StatusNone}}, []string{info.Title}},
		{"by due date", finding.ListOptions{Sort: finding.Sort{Key: finding.SortDue}}, []string{unknown.Title, high.Title, medium.Title}},
		{"by due date, latest first", finding.ListOptions{Sort: finding.Sort{Key: finding.SortDue, Desc: true}}, []string{medium.Title, high.Title, unknown.Title}},
	} {
		if got := tf.titles(t, tt.opts); !slices.Equal(got, tt.want) {
			t.Errorf("%s: %q, want %q", tt.name, got, tt.want)
		}
	}
	// Keyset pagination over the due date.
	page, err := tf.tsvc.List(ctx, finding.ListOptions{AssetID: tf.asset.ID, Sort: finding.Sort{Key: finding.SortDue}, Limit: 2})
	if err != nil || len(page.Items) != 2 || page.NextCursor == "" {
		t.Fatalf("first page = %+v, %v", page, err)
	}
	page, err = tf.tsvc.List(ctx, finding.ListOptions{AssetID: tf.asset.ID, Sort: finding.Sort{Key: finding.SortDue}, Limit: 2, Cursor: page.NextCursor})
	if err != nil || len(page.Items) != 1 || page.Items[0].Title != medium.Title || page.NextCursor != "" {
		t.Errorf("second page = %+v, %v", page, err)
	}

	// A severity override moves the deadline, still from first seen; removing it moves it back.
	rev := tf.get(t, ids[high.Title]).TriageRevision
	if _, err := tf.tsvc.SetSeverityOverride(as(ctx, tf.alice), ids[high.Title], severity.Critical, "exploited", rev); err != nil {
		t.Fatal(err)
	}
	if got := tf.slaOf(t, ids[high.Title]); got.Days != 30 || got.Status != sla.StatusOverdue {
		t.Errorf("overridden to critical: %+v", got)
	}
	rev = tf.get(t, ids[high.Title]).TriageRevision
	if _, err := tf.tsvc.RemoveSeverityOverride(as(ctx, tf.alice), ids[high.Title], "", rev); err != nil {
		t.Fatal(err)
	}
	if got := tf.slaOf(t, ids[high.Title]); got.Days != 60 {
		t.Errorf("override removed: %+v", got)
	}

	// A new scan rating the unknown finding gives it the regular SLA, from first seen.
	rated := *unknown
	rated.Severity = severity.Low
	tf.mustApply(t, scan{findings: []*parser.Finding{high, medium, info, &rated}})
	if got := tf.slaOf(t, ids[unknown.Title]); got.Days != 180 || !got.DueAt.Equal(first.AddDate(0, 0, 180)) {
		t.Errorf("rated low: %+v", got)
	}

	// The product's criticality: recomputed by the job, not at once.
	crit := catalog.CriticalityCritical
	if _, err := tf.cat.UpdateProduct(ctx, tf.product.ID, catalog.ProductPatch{Criticality: &crit}); err != nil {
		t.Fatal(err)
	}
	if p, err := tf.tsvc.ProductSLAPolicy(ctx, tf.product.ID); err != nil || !p.RecomputePending || !p.Inherited {
		t.Errorf("after the criticality change: pending %v, inherited %v, %v", p.RecomputePending, p.Inherited, err)
	}
	if got := tf.slaOf(t, ids[medium.Title]); got.Days != 90 {
		t.Errorf("before the recompute: %+v", got)
	}
	tf.recompute(t)
	if got := tf.slaOf(t, ids[medium.Title]); got.Days != 30 {
		t.Errorf("critical product, medium finding: %+v", got)
	}
	// An asset with its own criticality overrides the product's.
	low := catalog.CriticalityLow
	if _, err := tf.cat.UpdateAsset(ctx, tf.asset.ID, catalog.AssetPatch{Criticality: &low}); err != nil {
		t.Fatal(err)
	}
	tf.recompute(t)
	if got := tf.slaOf(t, ids[medium.Title]); got.Days != 180 {
		t.Errorf("low asset, medium finding: %+v", got)
	}

	// A product policy replaces the instance policy; deleting it returns to it.
	own := sla.Default()
	own.Days[severity.Medium][sla.CriticalityLow] = days(10)
	own.Days[severity.Info][sla.CriticalityLow] = days(365)
	p, err := tf.tsvc.SetProductSLAPolicy(as(ctx, tf.alice), tf.product.ID, own, 0)
	if err != nil || p.Inherited || p.Revision != 1 || !p.RecomputePending || p.UpdatedBy == nil || p.UpdatedBy.ID != tf.alice {
		t.Fatalf("SetProductSLAPolicy = %+v, %v", p, err)
	}
	tf.recompute(t)
	if got := tf.slaOf(t, ids[medium.Title]); got.Days != 10 || got.Status != sla.StatusOverdue {
		t.Errorf("own policy, medium: %+v", got)
	}
	if got := tf.slaOf(t, ids[info.Title]); got.Days != 365 {
		t.Errorf("own policy, info: %+v", got)
	}
	// The instance policy no longer applies to the product.
	inst, err := tf.tsvc.InstanceSLAPolicy(ctx)
	if err != nil {
		t.Fatal(err)
	}
	changed := inst.Policy
	changed.Days[severity.Medium][sla.CriticalityLow] = days(20)
	if _, err := tf.tsvc.SetInstanceSLAPolicy(as(ctx, tf.alice), changed, inst.Revision); err != nil {
		t.Fatal(err)
	}
	tf.recompute(t)
	if got := tf.slaOf(t, ids[medium.Title]); got.Days != 10 {
		t.Errorf("instance change with an own policy: %+v", got)
	}
	if _, err := tf.tsvc.DeleteProductSLAPolicy(as(ctx, tf.alice), tf.product.ID); err != nil {
		t.Fatal(err)
	}
	tf.recompute(t)
	if got := tf.slaOf(t, ids[medium.Title]); got.Days != 20 {
		t.Errorf("back to the instance policy: %+v", got)
	}
	if got := tf.slaOf(t, ids[info.Title]); got.Days != 0 || got.Status != sla.StatusNone {
		t.Errorf("back to the instance policy, info: %+v", got)
	}

	// Every policy change is audited.
	var audited int
	if err := tf.db.QueryRowContext(ctx, "SELECT COUNT(*) FROM audit_events WHERE action LIKE 'sla\\_policy.%'").Scan(&audited); err != nil || audited != 3 {
		t.Errorf("audited policy changes = %d, %v", audited, err)
	}
}

func TestSLAPolicyValidationAndConcurrency(t *testing.T) {
	t.Parallel()
	tf := newTriageFixture(t)
	ctx := as(t.Context(), tf.alice)
	inst, err := tf.tsvc.InstanceSLAPolicy(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if inst.Revision != 1 || inst.UpdatedBy != nil || inst.ProductID != 0 {
		t.Errorf("seeded instance policy = %+v", inst)
	}
	bad := sla.Default()
	bad.Days[severity.High][sla.CriticalityHigh] = days(0)
	var ve *finding.ValidationError
	if _, err := tf.tsvc.SetInstanceSLAPolicy(ctx, bad, 1); !errors.As(err, &ve) || ve.Field != "document.days.high.high" {
		t.Errorf("invalid policy: %v", err)
	}
	if _, err := tf.tsvc.SetInstanceSLAPolicy(ctx, sla.Default(), 1); err != nil {
		t.Fatal(err)
	}
	var ce *finding.ConflictError
	if _, err := tf.tsvc.SetInstanceSLAPolicy(ctx, sla.Default(), 1); !errors.As(err, &ce) || ce.Revision != 2 {
		t.Errorf("stale revision: %v", err)
	}
	if _, err := tf.tsvc.SetProductSLAPolicy(ctx, tf.product.ID, sla.Default(), 3); !errors.As(err, &ce) {
		t.Errorf("creating with a revision: %v", err)
	}
}

func TestSLAGraceAndCountedVersions(t *testing.T) {
	t.Parallel()
	tf := newTriageFixture(t)
	ctx := t.Context()
	high := vuln("trivy", "CVE-2026-0100", "pkg:npm/x", severity.High)
	tf.mustApply(t, scan{version: tf.dev, findings: []*parser.Finding{high}})
	id := tf.list(t, finding.ListOptions{})[0].ID
	first := tf.clock
	regular := first.AddDate(0, 0, 60)

	// Long past due; a risk acceptance makes it inactive.
	tf.now = first.AddDate(0, 0, 100)
	if got := tf.slaOf(t, id); got.Status != sla.StatusOverdue {
		t.Fatalf("before acceptance: %+v", got)
	}
	tf.decide(t, id, finding.DecisionInput{State: finding.TriageRiskAccepted, Justification: "later", ExpiresAt: tf.now.Add(time.Hour)})
	if got := tf.slaOf(t, id); got.Status != sla.StatusNone || !got.DueAt.Equal(regular) {
		t.Errorf("accepted: %+v", got)
	}

	// The acceptance expires: a grace period of 7 days from the expiry run, no new SLA.
	tf.now = tf.now.Add(2 * time.Hour)
	if n, err := tf.tsvc.ExpireRiskAcceptances(ctx); err != nil || n != 1 {
		t.Fatalf("ExpireRiskAcceptances = %d, %v", n, err)
	}
	expired := tf.now
	got := tf.slaOf(t, id)
	if !got.GraceUntil.Equal(expired.AddDate(0, 0, 7)) || !got.DueAt.Equal(got.GraceUntil) || got.Status != sla.StatusOnTrack {
		t.Errorf("after expiry: %+v", got)
	}
	tf.check(t)

	// Accepted and confirmed again two days later: the grace period starts again from
	// the confirmation, but never shrinks.
	tf.now = expired.AddDate(0, 0, 2)
	tf.decide(t, id, finding.DecisionInput{State: finding.TriageRiskAccepted, Justification: "again", ExpiresAt: tf.now.AddDate(0, 0, 1)})
	tf.decide(t, id, finding.DecisionInput{State: finding.TriageConfirmed})
	if got := tf.slaOf(t, id); !got.GraceUntil.Equal(tf.now.AddDate(0, 0, 7)) {
		t.Errorf("after replacement: %+v", got)
	}
	// Other decisions end no acceptance: no grace period.
	before := tf.slaOf(t, id).GraceUntil
	tf.now = tf.now.AddDate(0, 0, 1)
	tf.decide(t, id, finding.DecisionInput{State: finding.TriageConfirmed})
	if got := tf.slaOf(t, id); !got.GraceUntil.Equal(before) {
		t.Errorf("confirmed again: grace %v, want %v", got.GraceUntil, before)
	}

	// The only version reaches its end of life: nothing counts once the job ran.
	eol := catalog.VersionEndOfLife
	if _, err := tf.cat.UpdateVersion(ctx, tf.dev, catalog.VersionPatch{State: &eol}); err != nil {
		t.Fatal(err)
	}
	tf.recompute(t)
	if got := tf.slaOf(t, id); got.Status != sla.StatusNone {
		t.Errorf("end of life: %+v", got)
	}
	tf.now = tf.now.AddDate(0, 1, 0)
	if titles := tf.titles(t, finding.ListOptions{SLA: []sla.Status{sla.StatusOverdue}}); len(titles) != 0 {
		t.Errorf("overdue on an end-of-life version: %q", titles)
	}
	// Maintained again: it counts and is overdue.
	maintained := catalog.VersionMaintained
	if _, err := tf.cat.UpdateVersion(ctx, tf.dev, catalog.VersionPatch{State: &maintained}); err != nil {
		t.Fatal(err)
	}
	tf.recompute(t)
	if got := tf.slaOf(t, id); got.Status != sla.StatusOverdue {
		t.Errorf("maintained: %+v", got)
	}
	// Changing the kind does not request a recompute.
	release := catalog.VersionRelease
	if _, err := tf.cat.UpdateVersion(ctx, tf.dev, catalog.VersionPatch{Kind: &release}); err != nil {
		t.Fatal(err)
	}
	if p, err := tf.tsvc.ProductSLAPolicy(ctx, tf.product.ID); err != nil || p.RecomputePending {
		t.Errorf("kind change: pending %v, %v", p.RecomputePending, err)
	}
}

func TestOverdueGate(t *testing.T) {
	t.Parallel()
	tf := newTriageFixture(t)
	ctx := t.Context()
	h := vuln("trivy", "CVE-2026-0200", "pkg:npm/h", severity.High)
	l := vuln("trivy", "CVE-2026-0201", "pkg:npm/l", severity.Low)
	scanID := tf.gateScan(t, scan{findings: []*parser.Finding{h, l}}, "succeeded")
	first := tf.clock

	// Within the SLA nothing is overdue.
	tf.now = first.AddDate(0, 0, 1)
	if res := gate(ctx, t, tf.tsvc, scanID, "overdue:low"); !res.Passed || !equalInts(counted(res), []int{0}) {
		t.Errorf("in time: %+v", res)
	}
	// After 60 days the high finding is overdue, the low one (180 days) not yet.
	tf.now = first.AddDate(0, 0, 61)
	res := gate(ctx, t, tf.tsvc, scanID, "overdue:low", "overdue:critical")
	if res.Passed || !equalInts(counted(res), []int{1, 0}) || res.Rules[0].Findings[0].Title != h.Title {
		t.Errorf("high overdue: %+v", res)
	}
	// An accepted risk is not overdue.
	id := tf.byTitle(t)[h.Title]
	tf.decide(t, id, finding.DecisionInput{State: finding.TriageRiskAccepted, Justification: "x", ExpiresAt: tf.now.AddDate(0, 0, 10)})
	if res := gate(ctx, t, tf.tsvc, scanID, "overdue:low"); !res.Passed {
		t.Errorf("accepted: %+v", res)
	}
}

// A fixed finding keeps the SLA it was fixed under: later policy or criticality changes
// move open findings only, so past outcomes and SLA compliance cannot be rewritten; a
// reopened finding follows today's policy again, still from first seen.
func TestSLAFrozenAtTheFix(t *testing.T) {
	t.Parallel()
	tf := newTriageFixture(t)
	ctx := t.Context()
	// Medium criticality: high 60 days, medium 90.
	high := vuln("trivy", "CVE-2026-0101", "pkg:npm/a", severity.High)
	medium := weakness("gosec", "G101", "a.go")
	tf.mustApply(t, scan{findings: []*parser.Finding{high, medium}})
	ids := tf.byTitle(t)
	first := tf.clock

	// A full scan of both tools without the high finding fixes it.
	tf.mustApply(t, scan{tools: []string{"trivy", "gosec"}, findings: []*parser.Finding{medium}})
	var fixed bool
	if err := tf.db.QueryRowContext(ctx, "SELECT mitigated_at IS NOT NULL FROM findings WHERE id = ?", ids[high.Title]).Scan(&fixed); err != nil || !fixed {
		t.Fatalf("high finding fixed = %v, %v", fixed, err)
	}

	// A critical product: high 15 days, medium 30, for open findings only.
	crit := catalog.CriticalityCritical
	if _, err := tf.cat.UpdateProduct(ctx, tf.product.ID, catalog.ProductPatch{Criticality: &crit}); err != nil {
		t.Fatal(err)
	}
	tf.recompute(t)
	if got := tf.slaOf(t, ids[high.Title]); got.Days != 60 || !got.DueAt.Equal(first.AddDate(0, 0, 60)) {
		t.Errorf("fixed finding after the criticality change: %+v, want frozen at 60 days", got)
	}
	if got := tf.slaOf(t, ids[medium.Title]); got.Days != 30 {
		t.Errorf("open finding after the criticality change: %+v, want 30 days", got)
	}
	// A policy change does not reach it either.
	inst, err := tf.tsvc.InstanceSLAPolicy(ctx)
	if err != nil {
		t.Fatal(err)
	}
	longer := inst.Policy
	longer.Days[severity.High][sla.CriticalityCritical] = days(365)
	if _, err := tf.tsvc.SetInstanceSLAPolicy(as(ctx, tf.alice), longer, inst.Revision); err != nil {
		t.Fatal(err)
	}
	tf.recompute(t)
	if got := tf.slaOf(t, ids[high.Title]); got.Days != 60 {
		t.Errorf("fixed finding after the policy change: %+v, want frozen at 60 days", got)
	}

	// Reopened by a scan: today's policy and criticality, from first seen.
	tf.mustApply(t, scan{findings: []*parser.Finding{high, medium}})
	if got := tf.slaOf(t, ids[high.Title]); got.Days != 365 || !got.DueAt.Equal(first.AddDate(0, 0, 365)) {
		t.Errorf("reopened finding: %+v, want 365 days from first seen", got)
	}
}
