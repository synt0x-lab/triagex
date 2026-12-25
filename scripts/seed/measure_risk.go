package main

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"io"
	"time"

	"github.com/go-sql-driver/mysql"

	"github.com/synt0x-lab/triagex/internal/auth"
	"github.com/synt0x-lab/triagex/internal/authz"
	"github.com/synt0x-lab/triagex/internal/catalog"
	"github.com/synt0x-lab/triagex/internal/config"
	"github.com/synt0x-lab/triagex/internal/finding"
	"github.com/synt0x-lab/triagex/internal/platform/database"
	"github.com/synt0x-lab/triagex/internal/risk"
	"github.com/synt0x-lab/triagex/internal/severity"
)

// measureRisk times the risk score on the seeded findings: a policy change
// that moves most scores and the recompute of every finding (target < 15 min with no
// transaction over 1 s), the recompute back to the policy before, and the list sorted
// and filtered by risk (target p95 < 1 s). It needs the default policy and no pending
// recompute, and restores both afterwards, except the audit events of the changes (the
// audit log is append-only) and the dashboard changes, which it removes.
func measureRisk(ctx context.Context, cfg config.DatabaseConfig, db *sql.DB, out io.Writer, part string) (err error) {
	var pending, revision int
	var document sql.NullString
	if err := db.QueryRowContext(ctx, "SELECT COUNT(*) FROM risk_recompute").Scan(&pending); err != nil {
		return err
	}
	if err := db.QueryRowContext(ctx, "SELECT revision, CAST(document AS CHAR) FROM risk_policy").Scan(&revision, &document); err != nil {
		return err
	}
	if pending > 0 || document.Valid {
		return errors.New("-measure-risk needs the default risk policy and no pending recompute")
	}
	var user, lastChange int64
	if err := db.QueryRowContext(ctx, "SELECT MIN(id) FROM users").Scan(&user); err != nil {
		return fmt.Errorf("-measure-risk changes the policy as the first user: %w", err)
	}
	if err := db.QueryRowContext(ctx, "SELECT COALESCE(MAX(id), 0) FROM metrics_changes").Scan(&lastChange); err != nil {
		return err
	}
	defer func() {
		ctx := context.WithoutCancel(ctx)
		for _, stmt := range []string{
			"DELETE FROM risk_recompute",
			"UPDATE risk_policy SET schema_version = NULL, document = NULL, revision = 0, updated_by = NULL, updated_at = NULL",
		} {
			if _, e := db.ExecContext(ctx, stmt); e != nil {
				err = errors.Join(err, e)
			}
		}
		if _, e := db.ExecContext(ctx, "DELETE FROM metrics_changes WHERE id > ?", lastChange); e != nil {
			err = errors.Join(err, e)
		}
	}()

	// The service runs on a pool whose transactions are timed.
	mc, err := mysql.ParseDSN(database.DSN(cfg))
	if err != nil {
		return err
	}
	connector, err := mysql.NewConnector(mc)
	if err != nil {
		return err
	}
	// Transactions over 300 ms are kept with their statements and reported with what
	// InnoDB did meanwhile.
	rec := &txRecorder{slowOver: 300 * time.Millisecond}
	tdb := sql.OpenDB(&timedConnector{Connector: connector, rec: rec})
	defer tdb.Close()
	tdb.SetMaxOpenConns(cfg.MaxOpenConns)
	tdb.SetMaxIdleConns(cfg.MaxIdleConns)
	svc := risk.NewService(risk.Options{DB: tdb, Authorizer: authz.System{}})
	actx := auth.WithPrincipal(ctx, auth.Principal{UserID: user, Username: "measure"})

	var findings int
	if err := db.QueryRowContext(ctx, "SELECT COUNT(*) FROM finding_risk").Scan(&findings); err != nil {
		return err
	}
	fmt.Fprintf(out, "risk score over %d findings\n", findings)

	changed := risk.DefaultPolicy()
	changed.Severity["high"] = 55
	changed.Severity["medium"] = 33
	changed.Exposure["internal"] = 105
	step := func(name string, p risk.Policy, revision int) error {
		start := time.Now()
		if _, err := svc.SetPolicy(actx, p, revision); err != nil {
			return fmt.Errorf("%s: setting the policy: %w", name, err)
		}
		set := time.Since(start)
		rec.reset()
		sampler, err := sampleInnoDB(ctx, db, time.Second)
		if err != nil {
			return fmt.Errorf("%s: sampling InnoDB: %w", name, err)
		}
		start = time.Now()
		products, err := svc.Recompute(ctx)
		took := time.Since(start)
		samples, serr := sampler.finish()
		if err != nil {
			return fmt.Errorf("%s: recomputing: %w", name, err)
		}
		if serr != nil {
			return fmt.Errorf("%s: sampling InnoDB: %w", name, serr)
		}
		tx := rec.stats()
		var p1 int
		if err := db.QueryRowContext(ctx, "SELECT COUNT(*) FROM finding_risk WHERE score >= 80").Scan(&p1); err != nil {
			return err
		}
		fmt.Fprintf(out, "  %-26s set %8s  recompute %10s (%d products)  tx %d, p99 %s, longest %s, over 1 s %d; P1 %d\n",
			name, set.Round(time.Millisecond), took.Round(time.Second), products,
			tx.count, tx.p99.Round(time.Millisecond), tx.longest.Round(time.Millisecond), tx.over, p1)
		reportSlow(out, rec.slowTxs(), samples, sampler.capacity, start, start.Add(took))
		return nil
	}
	if part == "list" {
		return measureRiskList(ctx, db, out)
	}
	if err := step("changed weights", changed, 0); err != nil {
		return err
	}
	if err := step("back to the defaults", risk.DefaultPolicy(), 1); err != nil {
		return err
	}
	wrong := 0
	if _, err := risk.Verify(ctx, db, func(risk.Inconsistency) error { wrong++; return nil }); err != nil {
		return fmt.Errorf("verifying the scores: %w", err)
	}
	if wrong > 0 {
		return fmt.Errorf("%d stored scores differ from the policy after the recompute", wrong)
	}
	if part == "recompute" {
		return nil
	}
	return measureRiskList(ctx, db, out)
}

// measureRiskList times the list sorted and filtered by risk.
func measureRiskList(ctx context.Context, db *sql.DB, out io.Writer) error {
	// The list.
	var bigProduct, bigTeam int64
	if err := db.QueryRowContext(ctx,
		"SELECT product_id FROM findings GROUP BY product_id ORDER BY COUNT(*) DESC LIMIT 1").Scan(&bigProduct); err != nil {
		return err
	}
	if err := db.QueryRowContext(ctx, `SELECT p.team_id FROM findings f JOIN products p ON p.id = f.product_id
		GROUP BY p.team_id ORDER BY COUNT(*) DESC LIMIT 1`).Scan(&bigTeam); err != nil {
		return err
	}
	var assignee int64
	if err := db.QueryRowContext(ctx, "SELECT COALESCE(MAX(assignee_id), 0) FROM findings").Scan(&assignee); err != nil {
		return err
	}
	list := finding.NewService(finding.Options{DB: db, Authorizer: authz.System{}})
	byRisk := finding.Sort{Key: finding.SortRisk, Desc: true}
	ascending := finding.Sort{Key: finding.SortRisk}
	high, mid := 80, 50
	p1, p12 := []risk.Priority{1}, []risk.Priority{1, 2}
	product, team := []int64{bigProduct}, []int64{bigTeam}
	fmt.Fprintf(out, "\nlist (median of %d, 50 rows)\n", measureRuns)
	cases := []struct {
		name string
		opts finding.ListOptions
	}{
		{"global, sort -risk", finding.ListOptions{Sort: byRisk}},
		{"global, sort -risk, active", finding.ListOptions{Sort: byRisk, Active: true}},
		{"global, sort risk", finding.ListOptions{Sort: ascending}},
		{"global, risk >= 80", finding.ListOptions{Sort: byRisk, RiskMin: &high}},
		{"global, p1, active", finding.ListOptions{Sort: byRisk, Priorities: p1, Active: true}},
		{"global, p1+p2, active", finding.ListOptions{Sort: byRisk, Priorities: p12, Active: true}},
		{"global, risk >= 50, critical", finding.ListOptions{Sort: byRisk, RiskMin: &mid, Severities: []severity.Level{severity.Critical}}},
		{"product, sort -risk", finding.ListOptions{ProductIDs: product, Sort: byRisk}},
		{"product, sort -risk, active", finding.ListOptions{ProductIDs: product, Sort: byRisk, Active: true}},
		{"product, p1", finding.ListOptions{ProductIDs: product, Sort: byRisk, Priorities: p1}},
		{"team, sort -risk", finding.ListOptions{TeamIDs: team, Sort: byRisk}},
		{"team, sort -risk, active", finding.ListOptions{TeamIDs: team, Sort: byRisk, Active: true}},
		{"team, risk >= 80, active", finding.ListOptions{TeamIDs: team, Sort: byRisk, RiskMin: &high, Active: true}},
		// Filters that keep the optimizer's join order (finding.riskFirst).
		{"global, production, active", finding.ListOptions{Sort: byRisk, Active: true, Environments: []catalog.Environment{catalog.EnvironmentProduction}}},
		{"product, internet facing", finding.ListOptions{ProductIDs: product, Sort: byRisk, Exposures: []catalog.Exposure{catalog.ExposureInternetFacing}}},
		{"global, assignee", finding.ListOptions{Sort: byRisk, AssigneeID: assignee}},
		{"global, search CVE-2021", finding.ListOptions{Sort: byRisk, Query: "CVE-2021-44228"}},
	}
	for i := range cases {
		c := &cases[i]
		d, cursor, err := timeList(ctx, list, c.opts)
		if err != nil {
			return fmt.Errorf("%s: %w", c.name, err)
		}
		line := fmt.Sprintf("  %-30s %10s", c.name, format(d))
		if cursor != "" {
			c.opts.Cursor = cursor
			d2, _, err := timeList(ctx, list, c.opts)
			if err != nil {
				return fmt.Errorf("%s, page 2: %w", c.name, err)
			}
			line += fmt.Sprintf("   page 2 %10s", format(d2))
		}
		fmt.Fprintln(out, line)
	}
	return nil
}
