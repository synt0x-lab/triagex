package main

import (
	"context"
	"database/sql"
	"fmt"
	"io"
	"slices"
	"time"

	"github.com/synt0x-lab/triagex/internal/authz"
	"github.com/synt0x-lab/triagex/internal/metrics"
)

// measureMetrics times the dashboard jobs and reads of Milestone 4 on the seeded
// database. The targets of the reads: 100 ms for a global or team dashboard, 500 ms for a
// product with 50,000 findings, 300 ms for the global trend over two years. It writes the
// derived metrics tables (summaries, trend days), never findings.
func measureMetrics(ctx context.Context, db *sql.DB, out io.Writer) error {
	var bigProduct, bigTeam, midProduct int64
	var inProduct, inMid int
	if err := db.QueryRowContext(ctx,
		"SELECT product_id, COUNT(*) FROM findings GROUP BY product_id ORDER BY COUNT(*) DESC LIMIT 1").Scan(&bigProduct, &inProduct); err != nil {
		return err
	}
	if err := db.QueryRowContext(ctx, `SELECT p.team_id FROM findings f JOIN products p ON p.id = f.product_id
		GROUP BY p.team_id ORDER BY COUNT(*) DESC LIMIT 1`).Scan(&bigTeam); err != nil {
		return err
	}
	// The target of the product dashboard is for a product with 50,000 findings.
	if err := db.QueryRowContext(ctx, `SELECT product_id, COUNT(*) c FROM findings GROUP BY product_id
		ORDER BY ABS(COUNT(*) - 50000), product_id LIMIT 1`).Scan(&midProduct, &inMid); err != nil {
		return err
	}
	now := time.Now().UTC()
	today := now.Truncate(24 * time.Hour)
	svc := metrics.NewService(metrics.Options{DB: db, Authorizer: authz.System{}})
	once := func(name string, f func() error) error {
		start := time.Now()
		if err := f(); err != nil {
			return fmt.Errorf("%s: %w", name, err)
		}
		_, err := fmt.Fprintf(out, "%-44s %12s\n", name, time.Since(start).Round(time.Millisecond))
		return err
	}
	fmt.Fprintf(out, "largest product %d (%d findings), product %d (%d findings), largest team %d\n\n",
		bigProduct, inProduct, midProduct, inMid, bigTeam)
	fmt.Fprintf(out, "%-44s %12s\n", "job (one run)", "time")

	// metrics.refresh: the first run of a day rebuilds every product (target < 5 min).
	if _, err := db.ExecContext(ctx, "UPDATE metrics_state SET full_day = NULL WHERE id = 1"); err != nil {
		return err
	}
	if err := once("metrics.refresh, full rebuild", func() error { _, err := svc.Refresh(ctx); return err }); err != nil {
		return err
	}
	// One changed product (target < 2 s).
	if _, err := db.ExecContext(ctx, "INSERT INTO metrics_changes (product_id) VALUES (?)", bigProduct); err != nil {
		return err
	}
	if err := once("metrics.refresh, largest product", func() error { _, err := svc.Refresh(ctx); return err }); err != nil {
		return err
	}
	if _, err := db.ExecContext(ctx, "INSERT INTO metrics_changes (product_id) VALUES (?)", midProduct); err != nil {
		return err
	}
	if err := once("metrics.refresh, 50,000-finding product", func() error { _, err := svc.Refresh(ctx); return err }); err != nil {
		return err
	}
	// The backfill of two years (the seed spreads first-seen times over one).
	yesterday := today.AddDate(0, 0, -1)
	if _, err := db.ExecContext(ctx, "DELETE FROM metrics_days"); err != nil {
		return err
	}
	if err := once(fmt.Sprintf("backfill, %d days", metrics.MaxTrendDays-1), func() error {
		_, err := svc.Backfill(ctx, today.AddDate(0, 0, -(metrics.MaxTrendDays-1)), yesterday)
		return err
	}); err != nil {
		return err
	}
	// The daily capture, as just after midnight (target < 5 min).
	if _, err := db.ExecContext(ctx, "DELETE FROM metrics_days WHERE day = ?", yesterday); err != nil {
		return err
	}
	live := metrics.NewService(metrics.Options{DB: db, Authorizer: authz.System{}, Now: func() time.Time { return today.Add(5 * time.Minute) }})
	if err := once("metrics.snapshot, live capture", func() error {
		res, err := live.Snapshot(ctx)
		if err == nil && !res.Captured.Equal(yesterday) {
			err = fmt.Errorf("captured %v", res)
		}
		return err
	}); err != nil {
		return err
	}

	fmt.Fprintf(out, "\n%-44s %12s\n", "read (median of 5)", "time")
	two := metrics.TrendOptions{From: yesterday.AddDate(0, 0, -(metrics.MaxTrendDays - 1)), To: yesterday}
	monthly := two
	monthly.Interval = metrics.IntervalMonth
	for _, c := range []struct {
		name string
		f    func() error
	}{
		{"global dashboard", func() error { _, err := svc.Global(ctx, metrics.DashboardOptions{}); return err }},
		{"team dashboard, largest team", func() error { _, err := svc.Team(ctx, bigTeam, metrics.DashboardOptions{}); return err }},
		{"product dashboard (live), largest product", func() error { _, err := svc.Product(ctx, bigProduct); return err }},
		{"product dashboard (live), 50,000 findings", func() error { _, err := svc.Product(ctx, midProduct); return err }},
		{"global trends, 2 years daily", func() error { _, err := svc.GlobalTrends(ctx, two); return err }},
		{"global trends, 2 years monthly", func() error { _, err := svc.GlobalTrends(ctx, monthly); return err }},
		{"team trends, 2 years daily, largest team", func() error { _, err := svc.TeamTrends(ctx, bigTeam, two); return err }},
		{"product trends, 2 years daily", func() error { _, err := svc.ProductTrends(ctx, bigProduct, two); return err }},
	} {
		times := make([]time.Duration, measureRuns+1)
		for i := range times {
			start := time.Now()
			if err := c.f(); err != nil {
				return fmt.Errorf("%s: %w", c.name, err)
			}
			times[i] = time.Since(start)
		}
		times = times[1:] // warm-up
		slices.Sort(times)
		fmt.Fprintf(out, "%-44s %12s\n", c.name, format(times[len(times)/2]))
	}
	var daily, ttr int
	if err := db.QueryRowContext(ctx, "SELECT (SELECT COUNT(*) FROM metrics_daily), (SELECT COUNT(*) FROM metrics_daily_ttr)").Scan(&daily, &ttr); err != nil {
		return err
	}
	_, err := fmt.Fprintf(out, "\nmetrics_daily %d rows, metrics_daily_ttr %d rows\n", daily, ttr)
	return err
}
