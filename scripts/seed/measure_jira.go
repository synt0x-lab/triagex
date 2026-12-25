package main

import (
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"slices"
	"strings"
	"time"

	"github.com/go-sql-driver/mysql"

	"github.com/synt0x-lab/triagex/internal/authz"
	"github.com/synt0x-lab/triagex/internal/config"
	"github.com/synt0x-lab/triagex/internal/jira"
	jiradb "github.com/synt0x-lab/triagex/internal/jira/db"
	"github.com/synt0x-lab/triagex/internal/jira/jiratest"
	"github.com/synt0x-lab/triagex/internal/platform/database"
	"github.com/synt0x-lab/triagex/internal/platform/jobs"
	"github.com/synt0x-lab/triagex/internal/platform/outbound"
	"github.com/synt0x-lab/triagex/internal/secrets"
)

// Sizes of the Jira synchronization measurement (end-of-M7 review point 2).
const (
	measureJiraIssues       = 20_000
	measureJiraFlipped      = 200 // issues whose findings changed state since TriageX last told Jira
	measureJiraBatch        = 100 // the synchronization's batch (jira.syncBatch)
	measureJiraConnName     = "measure-jira"
	measureJiraReconRepeats = 9
)

// Targets of the end-of-M7 review (server time, against a fake Jira without latency).
const (
	targetJiraRun        = 60 * time.Second
	targetJiraReconBatch = 100 * time.Millisecond
	targetJiraReconRun   = 5 * time.Second
	targetJiraTx         = time.Second
)

// measureJira times the Jira synchronization of one Data Center connection with
// 20,000 issues against the fake Jira of the tests (no latency, strict search): the
// first run, a steady run, the reconciliation query per batch and in all, a run with
// 200 issues to report, and the two runs after an issue was deleted in Jira (the
// first falls back to reading the batch one by one, the second must not). Every
// transaction of the service is timed at the driver. The Jira tables must be empty;
// everything the measurement writes is removed afterwards (findings are not changed).
func measureJira(ctx context.Context, cfg config.DatabaseConfig, db *sql.DB, out io.Writer) (err error) {
	for _, table := range []string{"jira_connections", "jira_issues"} {
		var n int
		if err := db.QueryRowContext(ctx, "SELECT COUNT(*) FROM (SELECT 1 FROM "+table+" LIMIT 1) t").Scan(&n); err != nil {
			return err
		}
		if n > 0 {
			return fmt.Errorf("-measure-jira needs empty Jira tables; %s has rows", table)
		}
	}
	var lastJob int64
	if err := db.QueryRowContext(ctx, "SELECT COALESCE(MAX(id), 0) FROM jobs").Scan(&lastJob); err != nil {
		return err
	}
	defer func() {
		err = errors.Join(err, cleanupJira(context.WithoutCancel(ctx), db, lastJob))
	}()

	ring, err := measureRing()
	if err != nil {
		return err
	}
	fake := jiratest.Start(false)
	defer fake.Close()
	fake.StrictSearch = true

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

	start := time.Now()
	connID, err := addMeasureJira(ctx, db, fake, ring)
	if err != nil {
		return err
	}
	fmt.Fprintf(out, "added a connection with %d issues (one finding each) in %s\n\n", measureJiraIssues,
		time.Since(start).Round(time.Millisecond))

	svc := jira.NewService(jira.Options{
		DB: tdb, Authorizer: authz.System{}, Secrets: ring, HTTP: outbound.New(fake.ClientConfig()),
		Queue: jobs.NewQueue(tdb), Logger: slog.New(slog.DiscardHandler), PublicURL: "https://triagex.example.com",
	})

	fmt.Fprintf(out, "%-40s %10s %10s %7s %10s %10s  %s\n", "case", "time", "target", "tx", "tx p99", "longest tx", "result")
	row := func(name string, d, target time.Duration, result string) {
		s := rec.stats()
		verdict := "ok"
		if d > target || s.longest > targetJiraTx {
			verdict = "MISSED"
		}
		fmt.Fprintf(out, "%-40s %10s %10s %7d %10s %10s  %s (%s)\n", name, d.Round(time.Millisecond), target,
			s.count, s.p99.Round(time.Millisecond), s.longest.Round(time.Millisecond), verdict, result)
	}
	sync := func(name string, check func(searches, reads, queued int) (string, bool)) error {
		mark := len(fake.Requests())
		var jobsBefore int
		if err := db.QueryRowContext(ctx, "SELECT COUNT(*) FROM jobs WHERE id > ? AND kind = ?", lastJob, jira.JobNotify).Scan(&jobsBefore); err != nil {
			return err
		}
		rec.reset()
		t := time.Now()
		if err := svc.Sync(ctx); err != nil {
			return err
		}
		d := time.Since(t)
		var searches, reads int
		for _, r := range fake.Requests()[mark:] {
			switch {
			case strings.HasPrefix(r.Path, "/rest/api/2/search"):
				searches++
			case strings.HasPrefix(r.Path, "/rest/api/2/issue/"):
				reads++
			}
		}
		var jobsAfter int
		if err := db.QueryRowContext(ctx, "SELECT COUNT(*) FROM jobs WHERE id > ? AND kind = ?", lastJob, jira.JobNotify).Scan(&jobsAfter); err != nil {
			return err
		}
		result, ok := check(searches, reads, jobsAfter-jobsBefore)
		if !ok {
			result += "; UNEXPECTED"
		}
		row(name, d, targetJiraRun, result)
		return nil
	}
	counts := func(searches, reads, queued int) string {
		return fmt.Sprintf("%d searches, %d single reads, %d comments queued", searches, reads, queued)
	}
	batches := (measureJiraIssues + measureJiraBatch - 1) / measureJiraBatch

	if err := sync("sync (first run)", func(s, r, q int) (string, bool) {
		return counts(s, r, q), s == batches && r == 0 && q == 0
	}); err != nil {
		return err
	}
	if err := sync("sync (steady state)", func(s, r, q int) (string, bool) {
		return counts(s, r, q), s == batches && r == 0 && q == 0
	}); err != nil {
		return err
	}

	// The reconciliation query alone, batch by batch, as the run reads it; repeated,
	// as every run repeats it, and reported as the median and slowest repetition.
	q := jiradb.New(tdb)
	var runs []time.Duration
	var longest time.Duration
	for range measureJiraReconRepeats {
		var total time.Duration
		var after int64
		for {
			t := time.Now()
			rows, err := q.ListIssuesToReport(ctx, jiradb.ListIssuesToReportParams{ConnectionID: connID, AfterID: after, Limit: measureJiraBatch})
			d := time.Since(t)
			if err != nil {
				return err
			}
			longest, total = max(longest, d), total+d
			if len(rows) < measureJiraBatch {
				break
			}
			after = rows[len(rows)-1].ID
		}
		runs = append(runs, total)
	}
	slices.Sort(runs)
	median := runs[len(runs)/2]
	verdict := "ok"
	if median > targetJiraReconBatch || runs[len(runs)-1] > targetJiraReconRun {
		verdict = "MISSED"
	}
	fmt.Fprintf(out, "%-40s %10s %10s %7s %10s %10s  %s (median of %d, slowest %s; one query, as nothing is to report)\n",
		"reconcile query (nothing to report)", median.Round(time.Millisecond), targetJiraReconBatch, "-", "-", "-", verdict,
		len(runs), longest.Round(time.Millisecond))

	// Findings of 200 issues changed state since TriageX last told Jira.
	if _, err := db.ExecContext(ctx, `UPDATE jira_issues SET reported_state = IF(reported_state = 'open', 'mitigated', 'open')
		WHERE connection_id = ? ORDER BY id LIMIT ?`, connID, measureJiraFlipped); err != nil {
		return err
	}
	if err := sync(fmt.Sprintf("sync (%d to report)", measureJiraFlipped), func(s, r, q int) (string, bool) {
		return counts(s, r, q), q == measureJiraFlipped
	}); err != nil {
		return err
	}

	// An issue deleted in Jira: the strict search refuses its batch once.
	var deleted string
	if err := db.QueryRowContext(ctx, "SELECT issue_key FROM jira_issues WHERE connection_id = ? ORDER BY id LIMIT 1 OFFSET 5000", connID).Scan(&deleted); err != nil {
		return err
	}
	fake.Delete(deleted)
	if err := sync("sync (an issue deleted in Jira)", func(s, r, q int) (string, bool) {
		return counts(s, r, q), s == batches && r == measureJiraBatch
	}); err != nil {
		return err
	}
	return sync("sync (after the deletion)", func(s, r, q int) (string, bool) {
		return counts(s, r, q), r == 0
	})
}

// measureRing is a key ring of one random key for the measurement's connection.
func measureRing() (*secrets.Ring, error) {
	key := make([]byte, 32)
	if _, err := rand.Read(key); err != nil {
		return nil, err
	}
	return secrets.Parse(strings.NewReader("measure:" + base64.StdEncoding.EncodeToString(key) + "\n"))
}

// addMeasureJira adds a Data Center connection to the fake, and measureJiraIssues
// issues in the fake and in TriageX, each linked to one finding spread over the
// whole database, reported in the finding's current state.
func addMeasureJira(ctx context.Context, db *sql.DB, fake *jiratest.Server, ring *secrets.Ring) (int64, error) {
	now := time.Now().UTC()
	res, err := db.ExecContext(ctx, `INSERT INTO jira_connections (name, base_url, kind, token_key_id, token_ciphertext, created_at, updated_at)
		VALUES (?, ?, 'data_center', '', '', ?, ?)`, measureJiraConnName, fake.URL, now, now)
	if err != nil {
		return 0, err
	}
	connID, _ := res.LastInsertId()
	sealed, err := ring.Seal(jira.PurposeToken, connID, []byte(jiratest.Token))
	if err != nil {
		return 0, err
	}
	if _, err := db.ExecContext(ctx, "UPDATE jira_connections SET token_key_id = ?, token_ciphertext = ? WHERE id = ?",
		sealed.KeyID, sealed.Data, connID); err != nil {
		return 0, err
	}

	var maxID int64
	if err := db.QueryRowContext(ctx, "SELECT COALESCE(MAX(id), 0) FROM findings").Scan(&maxID); err != nil {
		return 0, err
	}
	step := max(maxID/measureJiraIssues, 1)
	picks, err := measureJiraFindings(ctx, db, step)
	if err != nil {
		return 0, err
	}
	if len(picks) < measureJiraIssues {
		return 0, fmt.Errorf("found %d findings for %d issues", len(picks), measureJiraIssues)
	}

	const chunk = 1000
	for start := 0; start < len(picks); start += chunk {
		part := picks[start:min(start+chunk, len(picks))]
		var sb strings.Builder
		args := make([]any, 0, len(part)*6)
		var firstRemote string
		for i, p := range part {
			is := fake.Add("SEC", fmt.Sprintf("Measured issue %d", start+i))
			if i == 0 {
				firstRemote = is.ID
			}
			if i > 0 {
				sb.WriteString(",")
			}
			sb.WriteString("(?, ?, 'created', 'SEC', '1', ?, ?, ?, ?)")
			state := "mitigated"
			if p.open {
				state = "open"
			}
			args = append(args, connID, p.product, is.ID, is.Key, state, now)
		}
		if _, err := db.ExecContext(ctx, `INSERT INTO jira_issues (connection_id, product_id, state, project_key, issue_type_id,
			remote_id, issue_key, reported_state, created_at) VALUES `+sb.String(), args...); err != nil {
			return 0, err
		}
		var first int64
		if err := db.QueryRowContext(ctx, "SELECT id FROM jira_issues WHERE connection_id = ? AND remote_id = ?", connID, firstRemote).Scan(&first); err != nil {
			return 0, err
		}
		sb.Reset()
		links := make([]any, 0, len(part)*3)
		for i, p := range part {
			if i > 0 {
				sb.WriteString(",")
			}
			sb.WriteString("(?, ?, ?)")
			links = append(links, first+int64(i), p.id, connID)
		}
		if _, err := db.ExecContext(ctx, "INSERT INTO jira_issue_findings (issue_id, finding_id, connection_id) VALUES "+sb.String(), links...); err != nil {
			return 0, err
		}
	}
	return connID, nil
}

type jiraPick struct {
	id, product int64
	open        bool
}

// measureJiraFindings picks measureJiraIssues findings spread over the database.
func measureJiraFindings(ctx context.Context, db *sql.DB, step int64) ([]jiraPick, error) {
	rows, err := db.QueryContext(ctx, "SELECT id, product_id, open_count > 0 FROM findings WHERE id % ? = 0 ORDER BY id LIMIT ?", step, measureJiraIssues)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var picks []jiraPick
	for rows.Next() {
		var p jiraPick
		if err := rows.Scan(&p.id, &p.product, &p.open); err != nil {
			return nil, err
		}
		picks = append(picks, p)
	}
	return picks, rows.Err()
}

// cleanupJira removes everything the measurement wrote.
func cleanupJira(ctx context.Context, db *sql.DB, lastJob int64) error {
	var errs []error
	del := func(query string, args ...any) {
		for {
			res, err := db.ExecContext(ctx, query+" LIMIT 10000", args...)
			if err != nil {
				errs = append(errs, err)
				return
			}
			if n, _ := res.RowsAffected(); n < 10000 {
				return
			}
		}
	}
	del("DELETE FROM jobs WHERE id > ? AND kind LIKE 'jira.%'", lastJob)
	del("DELETE FROM jira_issue_findings")
	del("DELETE FROM jira_issues")
	del("DELETE FROM jira_connections WHERE name = ?", measureJiraConnName)
	return errors.Join(errs...)
}
