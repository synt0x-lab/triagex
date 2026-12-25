//go:build integration

package metrics_test

import (
	"errors"
	"fmt"
	"maps"
	"testing"
	"time"

	"github.com/synt0x-lab/triagex/internal/authz"
	"github.com/synt0x-lab/triagex/internal/catalog"
	"github.com/synt0x-lab/triagex/internal/metrics"
	"github.com/synt0x-lab/triagex/internal/platform/database"
	"github.com/synt0x-lab/triagex/internal/severity"
)

// date returns 00:00 UTC of a day of 2026.
func date(month time.Month, d int) time.Time { return time.Date(2026, month, d, 0, 0, 0, 0, time.UTC) }

// dailyRows reads metrics_daily as "product day severity" → "active overdue new
// mitigated remediated late", and metrics_daily_ttr as "product day severity bucket"
// → findings.
func (w *world) dailyRows(t *testing.T) (daily, ttr map[string]string) {
	t.Helper()
	ctx := t.Context()
	daily, ttr = map[string]string{}, map[string]string{}
	rows, err := w.db.QueryContext(ctx,
		"SELECT product_id, day, severity, active, overdue, new, mitigated, remediated, remediated_late FROM metrics_daily")
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	for rows.Next() {
		var p int64
		var d time.Time
		var sev string
		var a, o, n, m, r, l int
		if err := rows.Scan(&p, &d, &sev, &a, &o, &n, &m, &r, &l); err != nil {
			t.Fatal(err)
		}
		daily[fmt.Sprintf("%d %s %s", p, d.Format(time.DateOnly), sev)] = fmt.Sprintf("%d %d %d %d %d %d", a, o, n, m, r, l)
	}
	if err := rows.Err(); err != nil {
		t.Fatal(err)
	}
	trows, err := w.db.QueryContext(ctx, "SELECT product_id, day, severity, bucket, findings FROM metrics_daily_ttr")
	if err != nil {
		t.Fatal(err)
	}
	defer trows.Close()
	for trows.Next() {
		var p int64
		var d time.Time
		var sev string
		var b, n int
		if err := trows.Scan(&p, &d, &sev, &b, &n); err != nil {
			t.Fatal(err)
		}
		ttr[fmt.Sprintf("%d %s %s %d", p, d.Format(time.DateOnly), sev, b)] = fmt.Sprint(n)
	}
	if err := trows.Err(); err != nil {
		t.Fatal(err)
	}
	return daily, ttr
}

func (w *world) snapshot(t *testing.T) metrics.SnapshotResult {
	t.Helper()
	res, err := w.metrics(authz.System{}).Snapshot(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	return res
}

// liveHistory builds the world and captures every day from 2026-01-01 to 2026-03-09
// live, just after its midnight, with the world changing in between:
//   - Feb 10 12:00: api's critical finding is fixed, after its due date (Jan 31 12:00);
//   - day 54 (Feb 24) 12:00: web gets a medium finding, repo2's weakness is mitigated;
//   - Feb 26 12:00: the weakness is reported again (reopened);
//   - Feb 28 12:00: and mitigated again.
func liveHistory(t *testing.T) *world {
	t.Helper()
	w := newWorld(t)
	type change struct {
		at time.Time
		do func()
	}
	changes := []change{
		{t0, func() {
			w.apply(t, w.app, w.repo1, []string{"trivy", "grype"},
				vuln("trivy", "CVE-2026-0001", severity.Critical), vuln("trivy", "CVE-2026-0002", severity.High),
				vuln("grype", "CVE-2026-0002", severity.High), vuln("trivy", "CVE-2026-0003", severity.Unknown),
				vuln("trivy", "CVE-2026-0004", severity.Info))
			w.apply(t, w.app, w.repo2, []string{"gosec"}, weakness("gosec", "main.go"))
			w.apply(t, w.web, w.webRep, []string{"trivy"}, vuln("trivy", "CVE-2026-0005", severity.Low))
			w.apply(t, w.api, w.apiRepo, []string{"trivy"}, vuln("trivy", "CVE-2026-0009", severity.Critical))
		}},
		{date(time.February, 10).Add(12 * time.Hour), func() { w.apply(t, w.api, w.apiRepo, []string{"trivy"}) }},
		{t0.AddDate(0, 0, 54), func() {
			w.apply(t, w.web, w.webRep, []string{"trivy"},
				vuln("trivy", "CVE-2026-0005", severity.Low), vuln("trivy", "CVE-2026-0006", severity.Medium))
			w.apply(t, w.app, w.repo2, []string{"gosec"})
		}},
		{t0.AddDate(0, 0, 56), func() { w.apply(t, w.app, w.repo2, []string{"gosec"}, weakness("gosec", "main.go")) }},
		{t0.AddDate(0, 0, 58), func() { w.apply(t, w.app, w.repo2, []string{"gosec"}) }},
	}
	for d := date(time.January, 2); !d.After(date(time.March, 10)); d = d.AddDate(0, 0, 1) {
		for len(changes) > 0 && changes[0].at.Before(d) {
			w.now = changes[0].at
			changes[0].do()
			changes = changes[1:]
		}
		w.now = d.Add(5 * time.Minute)
		if res := w.snapshot(t); !res.Captured.Equal(d.AddDate(0, 0, -1)) || res.Reconstructed != 0 {
			t.Fatalf("snapshot at %v = %+v, want a live capture of the previous day", w.now, res)
		}
	}
	return w
}

func TestReconstructionMatchesLiveCapture(t *testing.T) {
	t.Parallel()
	w := liveHistory(t)
	ctx := t.Context()
	liveDaily, liveTTR := w.dailyRows(t)

	// Spot checks of the live capture.
	key := func(p catalog.Product, d time.Time, sev string) string {
		return fmt.Sprintf("%d %s %s", p.ID, d.Format(time.DateOnly), sev)
	}
	for _, tt := range []struct {
		key, want string
	}{
		{key(w.app, date(time.January, 1), "critical"), "1 0 1 0 0 0"},
		// Critical: 30 days from Jan 1 12:00, overdue at the end of Jan 31.
		{key(w.app, date(time.January, 30), "critical"), "1 0 0 0 0 0"},
		{key(w.app, date(time.January, 31), "critical"), "1 1 0 0 0 0"},
		// The weakness: remediated on Feb 24 after 54 days, reopened, again on Feb 28.
		{key(w.app, date(time.February, 23), "medium"), "1 0 0 0 0 0"},
		{key(w.app, date(time.February, 24), "medium"), "0 0 0 1 1 0"},
		{key(w.app, date(time.February, 26), "medium"), "1 0 0 0 0 0"},
		{key(w.app, date(time.February, 28), "medium"), "0 0 0 1 1 0"},
		{key(w.web, date(time.February, 24), "medium"), "1 0 1 0 0 0"},
	} {
		if got := liveDaily[tt.key]; got != tt.want {
			t.Errorf("live %s = %q, want %q", tt.key, got, tt.want)
		}
	}
	if got := liveDaily[key(w.app, date(time.February, 25), "medium")]; got != "" {
		t.Errorf("live day without the weakness has a row: %q", got)
	}
	// 54 days and 58 days since first seen: bucket [45, 60) = 10.
	if liveTTR[key(w.app, date(time.February, 24), "medium")+" 10"] != "1" ||
		liveTTR[key(w.app, date(time.February, 28), "medium")+" 10"] != "1" {
		t.Errorf("live histograms: %v", liveTTR)
	}

	// Forget everything and reconstruct the same days.
	for _, table := range []string{"metrics_days", "metrics_daily", "metrics_daily_ttr", "metrics_instance_daily", "metrics_instance_ttr"} {
		if _, err := w.db.ExecContext(ctx, "DELETE FROM "+table); err != nil {
			t.Fatal(err)
		}
	}
	n, err := w.metrics(authz.System{}).Backfill(ctx, date(time.January, 1), date(time.March, 9))
	if err != nil || n != 68 {
		t.Fatalf("Backfill = %d, %v; want 68 days", n, err)
	}
	recDaily, recTTR := w.dailyRows(t)

	// The only difference: the first fix of the weakness, which was reopened, is not
	// on the finding any more.
	firstFix := key(w.app, date(time.February, 24), "medium")
	if got := recDaily[firstFix]; got != "" {
		t.Errorf("reconstructed %s = %q, want no row (the fix is lost)", firstFix, got)
	}
	delete(liveDaily, firstFix)
	delete(liveTTR, firstFix+" 10")
	if !maps.Equal(liveDaily, recDaily) {
		for k, v := range liveDaily {
			if recDaily[k] != v {
				t.Errorf("%s: live %q, reconstructed %q", k, v, recDaily[k])
			}
		}
		for k, v := range recDaily {
			if _, ok := liveDaily[k]; !ok {
				t.Errorf("%s: reconstructed %q, not live", k, v)
			}
		}
	}
	if !maps.Equal(liveTTR, recTTR) {
		t.Errorf("histograms: live %v, reconstructed %v", liveTTR, recTTR)
	}

	// The instance sums are the sums of the products.
	var diff int
	if err := w.db.QueryRowContext(ctx, `
		SELECT COUNT(*) FROM metrics_instance_daily i
		LEFT JOIN (SELECT day, severity, SUM(active) a, SUM(new) n FROM metrics_daily GROUP BY day, severity) s
		       ON s.day = i.day AND s.severity = i.severity
		WHERE s.a IS NULL OR s.a <> i.active OR s.n <> i.new`).Scan(&diff); err != nil || diff != 0 {
		t.Errorf("instance rows differing from the product sums: %d, %v", diff, err)
	}
}

func TestSnapshotRules(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	w.build(t)
	ctx := t.Context()

	// The first run starts with yesterday; late in the day it reconstructs it.
	w.now = date(time.March, 1).Add(3 * time.Hour)
	if res := w.snapshot(t); !res.Captured.IsZero() || res.Reconstructed != 1 {
		t.Errorf("late first run = %+v, want yesterday reconstructed", res)
	}
	if res := w.snapshot(t); res != (metrics.SnapshotResult{}) {
		t.Errorf("second run the same day = %+v, want nothing", res)
	}
	// Three days later, within the first hour: two missed days reconstructed, the
	// previous day captured.
	w.now = date(time.March, 4).Add(10 * time.Minute)
	if res := w.snapshot(t); !res.Captured.Equal(date(time.March, 3)) || res.Reconstructed != 2 {
		t.Errorf("after a gap = %+v", res)
	}
	days := map[string]bool{}
	rows, err := w.db.QueryContext(ctx, "SELECT day, reconstructed FROM metrics_days")
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	for rows.Next() {
		var d time.Time
		var rec bool
		if err := rows.Scan(&d, &rec); err != nil {
			t.Fatal(err)
		}
		days[d.Format(time.DateOnly)] = rec
	}
	if err := rows.Err(); err != nil {
		t.Fatal(err)
	}
	want := map[string]bool{"2026-02-28": true, "2026-03-01": true, "2026-03-02": true, "2026-03-03": false}
	if !maps.Equal(days, want) {
		t.Errorf("days = %v, want %v", days, want)
	}

	// The backfill never overwrites a live day and refuses impossible ranges.
	svc := w.metrics(authz.System{})
	if n, err := svc.Backfill(ctx, date(time.March, 1), date(time.March, 3)); err != nil || n != 2 {
		t.Errorf("Backfill over a live day = %d, %v; want the 2 reconstructed days", n, err)
	}
	for name, r := range map[string][2]time.Time{
		"today":          {date(time.March, 1), date(time.March, 4)},
		"reversed":       {date(time.March, 2), date(time.March, 1)},
		"too long ago":   {date(time.March, 4).AddDate(0, 0, -metrics.MaxTrendDays-1), date(time.March, 1)},
		"in the future":  {date(time.March, 1), date(time.March, 9)},
		"yesterday only": {date(time.March, 3), date(time.March, 3)},
	} {
		n, err := svc.Backfill(ctx, r[0], r[1])
		var be *metrics.BackfillError
		if name == "yesterday only" {
			if err != nil || n != 0 {
				t.Errorf("%s: %d, %v; want nothing to do (captured live)", name, n, err)
			}
			continue
		}
		if !errors.As(err, &be) {
			t.Errorf("%s: %d, %v; want a BackfillError", name, n, err)
		}
	}

	// A run that finds another one running returns at once.
	err = database.WithLock(ctx, w.db, "metrics/snapshot", time.Second, func() error {
		if res, err := svc.Snapshot(ctx); err != nil || !res.Skipped {
			t.Errorf("Snapshot while locked = %+v, %v", res, err)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
}

func TestTrends(t *testing.T) {
	t.Parallel()
	w := liveHistory(t)
	ctx := t.Context()
	w.now = date(time.March, 10).Add(time.Hour + 5*time.Minute)
	w.refresh(t) // SLA compliance

	svc := w.metrics(authz.System{})
	tr, err := svc.GlobalTrends(ctx, metrics.TrendOptions{From: date(time.January, 1), To: date(time.March, 10), Interval: metrics.IntervalMonth})
	if err != nil {
		t.Fatal(err)
	}
	if len(tr.Points) != 3 {
		t.Fatalf("%d monthly points", len(tr.Points))
	}
	jan, feb, mar := tr.Points[0], tr.Points[1], tr.Points[2]
	crit := 0
	if jan.Days != 31 || jan.Reconstructed || jan.Active != counts(2, 1, 1, 1, 1, 1) || jan.Overdue != counts(2, 0, 0, 0, 0, 1) ||
		jan.New != counts(2, 1, 1, 1, 1, 1) {
		t.Errorf("january: %+v", jan)
	}
	// api's critical finding was fixed late (40 days after first seen), the weakness
	// twice in time.
	if feb.Days != 28 || feb.Reconstructed || feb.Mitigated != counts(1, 0, 2) || feb.Remediated != counts(1, 0, 2) ||
		feb.RemediatedLate != counts(1) || feb.Active != counts(1, 1, 1, 1, 1, 1) {
		t.Errorf("february: %+v", feb)
	}
	// March 10 is today: no data yet; March has 9 days.
	if mar.Days != 9 || !mar.To.Equal(date(time.March, 10)) {
		t.Errorf("march: %+v", mar)
	}
	// Time to remediate over the range: critical 40 days ([30, 45) = 9).
	if b, ok := tr.TTR[crit].Percentile(0.5); !ok || b != 9 || tr.TTR[crit].Total() != 1 {
		t.Errorf("critical TTR: %v", tr.TTR[crit])
	}

	// SLA compliance by due month: January had three findings due (both criticals,
	// the unknown one): one late, two still open; March the high one (due Mar 2).
	if len(tr.Compliance) != 3 {
		t.Fatalf("compliance months: %+v", tr.Compliance)
	}
	if c := tr.Compliance[0]; c.Late != counts(1) || c.Open != counts(1, 0, 0, 0, 0, 1) || c.Met.Total() != 0 {
		t.Errorf("january compliance: %+v", c)
	}
	if c := tr.Compliance[2]; c.Open != counts(0, 1) {
		t.Errorf("march compliance: %+v", c)
	}
	if !tr.ComplianceAsOf.Equal(w.now) {
		t.Errorf("compliance as of %v", tr.ComplianceAsOf)
	}

	// Daily points, scoped: team alpha does not see api's late fix.
	alpha := w.metrics(scoped{TeamIDs: []int64{w.alpha.ID}})
	at, err := alpha.GlobalTrends(ctx, metrics.TrendOptions{From: date(time.February, 9), To: date(time.February, 11)})
	if err != nil {
		t.Fatal(err)
	}
	if len(at.Points) != 3 || at.Points[1].Mitigated.Total() != 0 || at.Points[1].Active != counts(1, 1, 1, 1, 1, 1) {
		t.Errorf("alpha's daily points: %+v", at.Points)
	}
	all, err := svc.GlobalTrends(ctx, metrics.TrendOptions{From: date(time.February, 9), To: date(time.February, 11)})
	if err != nil {
		t.Fatal(err)
	}
	if all.Points[1].RemediatedLate != counts(1) {
		t.Errorf("global Feb 10: %+v", all.Points[1])
	}
	// The team and product trends are the sums of their products.
	team, err := svc.TeamTrends(ctx, w.alpha.ID, metrics.TrendOptions{From: date(time.February, 9), To: date(time.February, 11)})
	if err != nil || team.Team.Slug != "alpha" || team.Points[1] != at.Points[1] {
		t.Errorf("team trends: %+v, %v", team.Points, err)
	}
	prod, err := svc.ProductTrends(ctx, w.api.ID, metrics.TrendOptions{From: date(time.February, 9), To: date(time.February, 11)})
	if err != nil || prod.Product.Slug != "api" || prod.Points[1].RemediatedLate != counts(1) {
		t.Errorf("product trends: %+v, %v", prod.Points, err)
	}

	// A number of days up to yesterday, decided by the server's clock.
	if d, err := svc.GlobalTrends(ctx, metrics.TrendOptions{Days: 30}); err != nil || len(d.Points) != 30 || !d.From.Equal(date(time.February, 8)) {
		t.Errorf("30 days: %d points from %v, %v", len(d.Points), d.From, err)
	}
	// Default range: the 90 days up to yesterday.
	def, err := svc.GlobalTrends(ctx, metrics.TrendOptions{})
	if err != nil || len(def.Points) != 90 || !def.To.Equal(date(time.March, 9)) {
		t.Errorf("default range: %d points to %v, %v", len(def.Points), def.To, err)
	}

	// Scope: foreign and missing are the same, as for the dashboards.
	for name, call := range map[string]func() error{
		"foreign team":    func() error { _, err := alpha.TeamTrends(ctx, w.bravo.ID, metrics.TrendOptions{}); return err },
		"missing team":    func() error { _, err := alpha.TeamTrends(ctx, w.bravo.ID+100, metrics.TrendOptions{}); return err },
		"foreign product": func() error { _, err := alpha.ProductTrends(ctx, w.api.ID, metrics.TrendOptions{}); return err },
	} {
		if err := call(); !errors.Is(err, metrics.ErrNotFound) {
			t.Errorf("%s: %v, want ErrNotFound", name, err)
		}
	}
	// Invalid ranges.
	for name, opts := range map[string]metrics.TrendOptions{
		"future":        {To: date(time.March, 11)},
		"reversed":      {From: date(time.March, 2), To: date(time.March, 1)},
		"too long":      {From: date(time.March, 9).AddDate(0, 0, -metrics.MaxTrendDays), To: date(time.March, 9)},
		"interval":      {Interval: "week"},
		"days and from": {Days: 30, From: date(time.March, 1)},
		"days":          {Days: metrics.MaxTrendDays + 1},
	} {
		var re *metrics.RangeError
		if _, err := svc.GlobalTrends(ctx, opts); !errors.As(err, &re) {
			t.Errorf("%s: %v, want a RangeError", name, err)
		}
	}
	if _, err := svc.GlobalTrends(ctx, metrics.TrendOptions{From: date(time.March, 9).AddDate(0, 0, -metrics.MaxTrendDays+1), To: date(time.March, 9)}); err != nil {
		t.Errorf("two years: %v", err)
	}
}
