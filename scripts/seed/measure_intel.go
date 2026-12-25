package main

import (
	"bufio"
	"bytes"
	"compress/gzip"
	"context"
	"database/sql"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/go-sql-driver/mysql"

	"github.com/synt0x-lab/triagex/internal/authz"
	"github.com/synt0x-lab/triagex/internal/config"
	"github.com/synt0x-lab/triagex/internal/finding"
	"github.com/synt0x-lab/triagex/internal/intel"
	"github.com/synt0x-lab/triagex/internal/platform/database"
	"github.com/synt0x-lab/triagex/internal/platform/jobs"
	"github.com/synt0x-lab/triagex/internal/risk"
	riskdb "github.com/synt0x-lab/triagex/internal/risk/db"
)

// measureIntel times vulnerability intelligence on the seeded findings:
// loading the real KEV catalog (target < 2 s) and EPSS file (about 420,000 CVEs) of
// dir, applying them to the findings (EPSS target < 2 min with no transaction over
// 1 s), a next-day EPSS file whose scores moved for some CVEs, and the list's KEV
// filter, EPSS filter and EPSS sort. It needs no intelligence loaded and removes what
// it writes (unless keep), except the audit events of the loads (the audit log is
// append-only).
func measureIntel(ctx context.Context, cfg config.DatabaseConfig, db *sql.DB, out io.Writer, dir string, keep bool) (err error) {
	var loads int
	if err := db.QueryRowContext(ctx, "SELECT COUNT(*) FROM intel_loads").Scan(&loads); err != nil {
		return err
	}
	if loads > 0 {
		return errors.New("-measure-intel needs no intelligence loaded; intel_loads has rows")
	}
	kevFile, err := os.ReadFile(filepath.Join(dir, "kev.json")) //nolint:gosec // the operator's directory
	if err != nil {
		return err
	}
	epssFile, err := os.ReadFile(filepath.Join(dir, "epss.csv.gz")) //nolint:gosec // the operator's directory
	if err != nil {
		return err
	}
	var lastJob, lastChange int64
	if err := db.QueryRowContext(ctx, "SELECT COALESCE(MAX(id), 0) FROM jobs").Scan(&lastJob); err != nil {
		return err
	}
	if err := db.QueryRowContext(ctx, "SELECT COALESCE(MAX(id), 0) FROM metrics_changes").Scan(&lastChange); err != nil {
		return err
	}
	defer func() {
		ctx := context.WithoutCancel(ctx)
		err = errors.Join(err, cleanupIntelJobs(ctx, db, lastJob, lastChange))
		if !keep {
			err = errors.Join(err, cleanupIntel(ctx, db, out))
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
	rec := &txRecorder{}
	tdb := sql.OpenDB(&timedConnector{Connector: connector, rec: rec})
	defer tdb.Close()
	tdb.SetMaxOpenConns(cfg.MaxOpenConns)
	tdb.SetMaxIdleConns(cfg.MaxIdleConns)
	svc := intel.NewService(intel.Options{
		DB: tdb, Authorizer: authz.System{}, Queue: jobs.NewQueue(tdb), Logger: slog.New(slog.NewTextHandler(io.Discard, nil)),
	})

	var withCVE int
	if err := db.QueryRowContext(ctx, "SELECT COUNT(*) FROM findings WHERE vulnerability_id <> ''").Scan(&withCVE); err != nil {
		return err
	}
	fmt.Fprintf(out, "vulnerability intelligence over %d findings with a vulnerability ID\n", withCVE)

	step := func(name string, kind intel.Kind, data []byte) error {
		rec.reset()
		start := time.Now()
		res, err := svc.Load(ctx, intel.LoadRequest{Kind: kind, Data: data, Source: intel.SourceCLI, Force: true})
		if err != nil {
			return fmt.Errorf("%s: loading: %w", name, err)
		}
		loaded := time.Since(start)
		start = time.Now()
		st, err := svc.Apply(ctx)
		if err != nil {
			return fmt.Errorf("%s: applying: %w", name, err)
		}
		applied := time.Since(start)
		tx := rec.stats()
		var rows int
		if err := db.QueryRowContext(ctx, "SELECT COUNT(*) FROM finding_intel").Scan(&rows); err != nil {
			return err
		}
		fmt.Fprintf(out, "  %-34s load %9s (%d entries)  apply %9s (%d CVEs changed, %d finding rows)  "+
			"tx %d, p99 %s, longest %s; finding_intel %d rows\n",
			name, loaded.Round(time.Millisecond), res.Load.Entries, applied.Round(time.Millisecond), st.CVEs, st.Findings,
			tx.count, tx.p99.Round(time.Millisecond), tx.longest.Round(time.Millisecond), rows)
		return nil
	}
	if err := step("KEV catalog (first)", intel.KindKEV, kevFile); err != nil {
		return err
	}
	if err := step("EPSS scores (first)", intel.KindEPSS, epssFile); err != nil {
		return err
	}
	next, moved, err := nextDayEPSS(epssFile, 16)
	if err != nil {
		return err
	}
	fmt.Fprintf(out, "  (next day: %d of the scores moved by a factor of 1.5)\n", moved)
	if err := step("EPSS scores (next day)", intel.KindEPSS, next); err != nil {
		return err
	}
	if err := step("EPSS scores (same scores again)", intel.KindEPSS, mustRedate(next, 1)); err != nil {
		return err
	}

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
	list := finding.NewService(finding.Options{DB: db, Authorizer: authz.System{}})
	yes, no := true, false
	half, tenth := int32(50), int32(10)
	product, team := []int64{bigProduct}, []int64{bigTeam}
	byEPSS := finding.Sort{Key: finding.SortEPSS, Desc: true}
	fmt.Fprintf(out, "\nlist (median of %d, 50 rows)\n", measureRuns)
	cases := []struct {
		name string
		opts finding.ListOptions
	}{
		{"global, kev", finding.ListOptions{KEV: &yes}},
		{"global, kev, active", finding.ListOptions{KEV: &yes, Active: true}},
		{"global, not kev", finding.ListOptions{KEV: &no}},
		{"global, epss >= 0.5", finding.ListOptions{EPSSMin: &half}},
		{"global, epss >= 0.1, active", finding.ListOptions{EPSSMin: &tenth, Active: true}},
		{"global, sort -epss", finding.ListOptions{Sort: byEPSS}},
		{"global, sort -epss, active", finding.ListOptions{Sort: byEPSS, Active: true}},
		{"product, kev", finding.ListOptions{ProductIDs: product, KEV: &yes}},
		{"product, sort -epss", finding.ListOptions{ProductIDs: product, Sort: byEPSS}},
		{"product, epss >= 0.5", finding.ListOptions{ProductIDs: product, EPSSMin: &half}},
		{"team, kev", finding.ListOptions{TeamIDs: team, KEV: &yes}},
		{"team, sort -epss", finding.ListOptions{TeamIDs: team, Sort: byEPSS}},
		{"team, sort -epss, active", finding.ListOptions{TeamIDs: team, Sort: byEPSS, Active: true}},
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

// nextDayEPSS returns the EPSS file one day later with every nth score multiplied by
// 1.5 (at most 1): the scores of some CVEs move every day.
func nextDayEPSS(gz []byte, nth int) ([]byte, int, error) {
	zr, err := gzip.NewReader(bytes.NewReader(gz))
	if err != nil {
		return nil, 0, err
	}
	var plain bytes.Buffer
	sc := bufio.NewScanner(zr)
	sc.Buffer(make([]byte, 64<<10), 64<<10)
	moved, row := 0, 0
	for sc.Scan() {
		line := sc.Text()
		if row >= 2 {
			if cve, rest, ok := strings.Cut(line, ","); ok && row%nth == 0 {
				score, pct, _ := strings.Cut(rest, ",")
				if f, err := strconv.ParseFloat(score, 64); err == nil {
					line = fmt.Sprintf("%s,%.5f,%s", cve, min(f*1.5, 1), pct)
					moved++
				}
			}
		}
		plain.WriteString(line)
		plain.WriteByte('\n')
		row++
	}
	if err := sc.Err(); err != nil {
		return nil, 0, err
	}
	return redate(plain.Bytes(), 1), moved, nil
}

// mustRedate moves the date of a gzip-compressed EPSS file by days.
func mustRedate(gz []byte, days int) []byte {
	zr, err := gzip.NewReader(bytes.NewReader(gz))
	if err != nil {
		panic(err)
	}
	plain, err := io.ReadAll(zr)
	if err != nil {
		panic(err)
	}
	return redate(plain, days)
}

// redate moves the score date of a plain EPSS file by days and compresses it.
func redate(plain []byte, days int) []byte {
	first, rest, _ := bytes.Cut(plain, []byte("\n"))
	head := string(first)
	if i := strings.Index(head, "score_date:"); i >= 0 {
		date := head[i+len("score_date:"):]
		if t, err := time.Parse(time.RFC3339, date); err == nil {
			head = head[:i] + "score_date:" + t.AddDate(0, 0, days).Format(time.RFC3339)
		}
	}
	var out bytes.Buffer
	zw := gzip.NewWriter(&out)
	_, _ = zw.Write([]byte(head + "\n"))
	_, _ = zw.Write(rest)
	_ = zw.Close()
	return out.Bytes()
}

// cleanupIntelJobs removes the intelligence jobs and dashboard changes the
// measurement queued, after lastJob and lastChange.
func cleanupIntelJobs(ctx context.Context, db *sql.DB, lastJob, lastChange int64) error {
	if _, err := db.ExecContext(ctx, "DELETE FROM jobs WHERE id > ? AND kind LIKE 'intel.%'", lastJob); err != nil {
		return err
	}
	_, err := db.ExecContext(ctx, "DELETE FROM metrics_changes WHERE id > ?", lastChange)
	return err
}

// cleanupIntel removes the loaded intelligence: the findings' values, the loads and
// their rows, and the state; then it scores every finding again without them, as
// the recompute job would.
func cleanupIntel(ctx context.Context, db *sql.DB, out io.Writer) (err error) {
	defer func() {
		if err == nil {
			err = rescoreAll(ctx, db, out)
		}
	}()
	start := time.Now()
	for _, table := range []string{"finding_intel", "epss_scores", "kev_entries"} {
		for {
			res, err := db.ExecContext(ctx, "DELETE FROM "+table+" LIMIT 10000") //nolint:gosec // constant table names
			if err != nil {
				return err
			}
			if n, _ := res.RowsAffected(); n == 0 {
				break
			}
		}
	}
	for _, stmt := range []string{
		`UPDATE intel_state SET current_load_id = NULL, findings_load_id = NULL, download_attempted_at = NULL,
			download_succeeded_at = NULL, download_error = '', download_failing_since = NULL, stale_notified_at = NULL,
			failure_notified_at = NULL`,
		"DELETE FROM intel_loads",
	} {
		if _, err := db.ExecContext(ctx, stmt); err != nil {
			return err
		}
	}
	fmt.Fprintf(out, "\ncleaned up in %s\n", time.Since(start).Round(time.Millisecond))
	return nil
}

// rescoreAll scores every finding again with the risk policy in force.
func rescoreAll(ctx context.Context, db *sql.DB, out io.Writer) error {
	start := time.Now()
	if err := riskdb.New(db).RequestRecomputeAll(ctx, riskdb.RequestRecomputeAllParams{RequestedAt: time.Now()}); err != nil {
		return err
	}
	n, err := risk.NewService(risk.Options{DB: db, Authorizer: authz.System{}}).Recompute(ctx)
	if err != nil {
		return err
	}
	fmt.Fprintf(out, "risk scores of %d products recomputed in %s\n", n, time.Since(start).Round(time.Second))
	return nil
}
