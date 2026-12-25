package main

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"slices"
	"strings"
	"time"

	"github.com/go-sql-driver/mysql"

	"github.com/synt0x-lab/triagex/internal/access"
	"github.com/synt0x-lab/triagex/internal/auth"
	"github.com/synt0x-lab/triagex/internal/authz"
	"github.com/synt0x-lab/triagex/internal/config"
	"github.com/synt0x-lab/triagex/internal/notify"
	"github.com/synt0x-lab/triagex/internal/platform/database"
	"github.com/synt0x-lab/triagex/internal/platform/jobs"
)

// Sizes of the notification measurement (end-of-M6 review point 3).
const (
	measureNotifyPrefix   = "measure-notify-"
	measureDigestPeople   = 1000 // people with a daily digest
	measureDigestProducts = 5    // digest items (products) per person
	measureBulkActions    = 10   // bulk assignments of measureBulkSize findings each
	measureBulkSize       = 500
	measureInbox          = 10_000 // notifications of one reader
	measureReads          = 20     // repetitions of each read
)

// Targets of the end-of-M6 review (server time).

const (
	targetDeadlineSteady = 10 * time.Second
	targetDeadlineFirst  = 60 * time.Second
	targetTx             = time.Second
	targetBatch          = time.Second
	targetBulk           = 30 * time.Second
	targetRead           = 50 * time.Millisecond
	targetDigest         = 60 * time.Second
)

// measureNotify times the notification paths at the size of the seeded database: the
// hourly deadline scan (first run and steady state), the dispatcher on bulk
// assignments, the unread count and the first page of a reader with 10,000
// notifications, and the daily digest of 1,000 people. It adds temporary people
// (a Team Owner and a Security Champion per team, the digest's people) and removes
// them and everything the measurement wrote afterwards; findings are not changed.
// Every transaction of the service is timed at the driver (txtimer.go). The
// notification tables must be empty, so that the clean-up can empty them again.
func measureNotify(ctx context.Context, cfg config.DatabaseConfig, db *sql.DB, out io.Writer) (err error) {
	for _, table := range []string{"notifications", "notification_digest_items", "notification_marks", "notification_outbox", "email_deliveries"} {
		var n int
		if err := db.QueryRowContext(ctx, "SELECT COUNT(*) FROM (SELECT 1 FROM "+table+" LIMIT 1) t").Scan(&n); err != nil {
			return err
		}
		if n > 0 {
			return fmt.Errorf("-measure-notify needs empty notification tables; %s has rows", table)
		}
	}
	var lastJob int64
	if err := db.QueryRowContext(ctx, "SELECT COALESCE(MAX(id), 0) FROM jobs").Scan(&lastJob); err != nil {
		return err
	}
	defer func() {
		err = errors.Join(err, cleanupNotify(context.WithoutCancel(ctx), db, lastJob))
	}()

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
	people, err := addMeasurePeople(ctx, db)
	if err != nil {
		return err
	}
	fmt.Fprintf(out, "added %d temporary people in %s\n", people.count, time.Since(start).Round(time.Millisecond))

	src := access.NewAssignmentSource(tdb)
	svc := notify.NewService(notify.Options{
		DB: tdb, Authorizer: authz.NewRBAC(src), Assignments: src, Reviewers: noReviewers{},
		Queue: jobs.NewQueue(tdb), Mailer: discardMailer{},
		Config: notify.Config{PublicURL: "https://triagex.example.com", DigestHour: 7},
		Logger: slog.New(slog.DiscardHandler),
	})

	var window int
	t := time.Now()
	if err := db.QueryRowContext(ctx, `SELECT COUNT(*) FROM findings
		WHERE sla_due_at >= UTC_TIMESTAMP(6) - INTERVAL 7 DAY AND sla_due_at < UTC_TIMESTAMP(6) + INTERVAL 91 DAY
		  AND counted_active_count > 0`).Scan(&window); err != nil {
		return err
	}
	fmt.Fprintf(out, "counted active findings in the deadline window: %d (counted in %s)\n\n", window, time.Since(t).Round(time.Millisecond))

	fmt.Fprintf(out, "%-38s %10s %10s %7s %10s %10s  %s\n", "case", "time", "target", "tx", "tx p99", "longest tx", "result")
	row := func(name string, d, target time.Duration, result string) {
		s := rec.stats()
		verdict := "ok"
		if d > target || (s.longest > targetTx && !strings.HasPrefix(name, "read")) {
			verdict = "MISSED"
		}
		fmt.Fprintf(out, "%-38s %10s %10s %7d %10s %10s  %s (%s)\n", name, d.Round(time.Millisecond), target,
			s.count, s.p99.Round(time.Millisecond), s.longest.Round(time.Millisecond), verdict, result)
	}

	// Deadline scan: the first run marks and announces every finding of the window, the
	// second finds everything marked.
	for _, c := range []struct {
		name   string
		target time.Duration
	}{{"deadlines (first run)", targetDeadlineFirst}, {"deadlines (steady state)", targetDeadlineSteady}} {
		rec.reset()
		t := time.Now()
		if err := svc.RunDeadlines(ctx); err != nil {
			return err
		}
		d := time.Since(t)
		var marks, notes, digest int
		if err := db.QueryRowContext(ctx, `SELECT (SELECT COUNT(*) FROM notification_marks),
			(SELECT COUNT(*) FROM notifications), (SELECT COUNT(*) FROM notification_digest_items)`).Scan(&marks, &notes, &digest); err != nil {
			return err
		}
		row(c.name, d, c.target, fmt.Sprintf("%d marks, %d notifications, %d digest items", marks, notes, digest))
	}

	// Dispatcher: bulk assignments of 500 findings each to one person of the team.
	n, err := addBulkAssignments(ctx, db, people)
	if err != nil {
		return err
	}
	rec.reset()
	t = time.Now()
	var slowest time.Duration
	batches := 0
	for {
		bt := time.Now()
		k, err := svc.Dispatch(ctx)
		if err != nil {
			return err
		}
		if k == 0 {
			break
		}
		batches++
		slowest = max(slowest, time.Since(bt))
	}
	d := time.Since(t)
	row(fmt.Sprintf("dispatch %d bulk events", n), d, targetBulk, fmt.Sprintf("%d batches", batches))
	rec.reset()
	verdict := "ok"
	if slowest > targetBatch {
		verdict = "MISSED"
	}
	fmt.Fprintf(out, "%-38s %10s %10s %7s %10s %10s  %s\n", "  slowest batch of 200", slowest.Round(time.Millisecond), targetBatch, "", "", "", verdict)

	// Reads of a reader with 10,000 notifications: a global Security Lead and a team
	// member (whose visible products are an IN list).
	readers := []struct {
		name string
		id   int64
	}{{"global role", people.lead}, {"team role", people.digest[0]}}
	for _, r := range readers {
		if err := addInbox(ctx, db, r.id, people.products); err != nil {
			return err
		}
		ctx := authz.WithCache(auth.WithPrincipal(ctx, auth.Principal{UserID: r.id, Username: "measure"}))
		for _, c := range []struct {
			name string
			fn   func() (int, error)
		}{
			{"unread count", func() (int, error) { return svc.UnreadCount(ctx) }},
			{"first page", func() (int, error) {
				p, err := svc.List(ctx, notify.ListOptions{Limit: 50})
				return len(p.Items), err
			}},
		} {
			times := make([]time.Duration, 0, measureReads)
			var got int
			for range measureReads {
				t := time.Now()
				if got, err = c.fn(); err != nil {
					return err
				}
				times = append(times, time.Since(t))
			}
			slices.Sort(times)
			rec.reset()
			row(fmt.Sprintf("read %s, %s", c.name, r.name), times[len(times)/2], targetRead,
				fmt.Sprintf("median of %d, slowest %s, %d", measureReads, times[len(times)-1].Round(time.Millisecond), got))
		}
	}

	// Daily digest of 1,000 people with items of five products each.
	if err := addDigestItems(ctx, db, people); err != nil {
		return err
	}
	rec.reset()
	t = time.Now()
	if err := svc.RunDigest(ctx); err != nil {
		return err
	}
	d = time.Since(t)
	var mails int
	if err := db.QueryRowContext(ctx, "SELECT COUNT(*) FROM email_deliveries WHERE kind = 'digest'").Scan(&mails); err != nil {
		return err
	}
	row(fmt.Sprintf("digest of %d people", measureDigestPeople), d, targetDigest, fmt.Sprintf("%d e-mails queued", mails))
	return nil
}

// measurePeople are the temporary people of the measurement.
type measurePeople struct {
	count int
	lead  int64
	// digest are team members, digestTeam their teams.
	digest     []int64
	digestTeam []int64
	// products of each team.
	products map[int64][]int64
}

// addMeasurePeople adds a Team Owner and a Security Champion to every team, who hear
// about unassigned deadlines, and measureDigestPeople team members round-robin over
// the teams; the seeded Security Lead is the global reader.
func addMeasurePeople(ctx context.Context, db *sql.DB) (measurePeople, error) {
	p := measurePeople{products: map[int64][]int64{}}
	if err := db.QueryRowContext(ctx, `SELECT u.id FROM users u JOIN role_assignments r ON r.user_id = u.id
		WHERE r.role = 'security_lead' AND r.scope_type = 'global' AND u.disabled_at IS NULL ORDER BY u.id LIMIT 1`).Scan(&p.lead); err != nil {
		return p, fmt.Errorf("finding the seeded Security Lead: %w", err)
	}
	rows, err := db.QueryContext(ctx, "SELECT id, team_id FROM products WHERE archived_at IS NULL ORDER BY id")
	if err != nil {
		return p, err
	}
	defer rows.Close()
	var teams []int64
	for rows.Next() {
		var product, team int64
		if err := rows.Scan(&product, &team); err != nil {
			return p, err
		}
		if _, ok := p.products[team]; !ok {
			teams = append(teams, team)
		}
		p.products[team] = append(p.products[team], product)
	}
	if err := rows.Err(); err != nil {
		return p, err
	}
	type person struct {
		name, role string
		team       int64
	}
	var all []person
	for _, team := range teams {
		all = append(all,
			person{fmt.Sprintf("owner-%d", team), "team_owner", team},
			person{fmt.Sprintf("champion-%d", team), "security_champion", team})
	}
	for i := range measureDigestPeople {
		all = append(all, person{fmt.Sprintf("member-%d", i), "team_member", teams[i%len(teams)]})
	}
	for from := 0; from < len(all); from += 500 {
		chunk := all[from:min(from+500, len(all))]
		var b strings.Builder
		b.WriteString("INSERT INTO users (username, display_name, email) VALUES ")
		args := make([]any, 0, len(chunk)*3)
		for i, x := range chunk {
			if i > 0 {
				b.WriteString(",")
			}
			b.WriteString("(?, ?, ?)")
			name := measureNotifyPrefix + x.name
			args = append(args, name, name, name+"@example.com")
		}
		if _, err := db.ExecContext(ctx, b.String(), args...); err != nil {
			return p, err
		}
	}
	for _, x := range all {
		var id int64
		if err := db.QueryRowContext(ctx, "SELECT id FROM users WHERE username = ?", measureNotifyPrefix+x.name).Scan(&id); err != nil {
			return p, err
		}
		if _, err := db.ExecContext(ctx, "INSERT INTO role_assignments (user_id, role, scope_type, team_id) VALUES (?, ?, 'team', ?)",
			id, x.role, x.team); err != nil {
			return p, err
		}
		if x.role == "team_member" {
			p.digest = append(p.digest, id)
			p.digestTeam = append(p.digestTeam, x.team)
		}
	}
	p.count = len(all)
	return p, nil
}

// addBulkAssignments writes the outbox events of measureBulkActions bulk assignments
// (the ten products with the most findings, 500 findings each, to a member of the
// product's team, by the Security Lead) and returns how many events it wrote.
func addBulkAssignments(ctx context.Context, db *sql.DB, p measurePeople) (int, error) {
	member := map[int64]int64{}
	for i, team := range p.digestTeam {
		if _, ok := member[team]; !ok {
			member[team] = p.digest[i]
		}
	}
	rows, err := db.QueryContext(ctx, `SELECT p.id, p.team_id FROM products p
		JOIN (SELECT product_id, COUNT(*) n FROM findings GROUP BY product_id ORDER BY n DESC LIMIT ?) f ON f.product_id = p.id`,
		measureBulkActions)
	if err != nil {
		return 0, err
	}
	defer rows.Close()
	type product struct{ id, team int64 }
	var products []product
	for rows.Next() {
		var x product
		if err := rows.Scan(&x.id, &x.team); err != nil {
			return 0, err
		}
		products = append(products, x)
	}
	if err := rows.Err(); err != nil {
		return 0, err
	}
	n := 0
	now := time.Now().UTC()
	for _, x := range products {
		res, err := db.ExecContext(ctx, `INSERT INTO notification_outbox (event, finding_id, product_id, actor_id, user_id, details, created_at)
			SELECT 'assignee_changed', f.id, f.product_id, ?, ?, '{}', ? FROM findings f WHERE f.product_id = ? ORDER BY f.id LIMIT ?`,
			p.lead, member[x.team], now, x.id, measureBulkSize)
		if err != nil {
			return 0, err
		}
		k, err := res.RowsAffected()
		if err != nil {
			return 0, err
		}
		n += int(k)
	}
	return n, nil
}

// addInbox gives a reader measureInbox notifications over the products, half unread.
func addInbox(ctx context.Context, db *sql.DB, user int64, products map[int64][]int64) error {
	var all []int64
	for _, ps := range products {
		all = append(all, ps...)
	}
	slices.Sort(all)
	now := time.Now().UTC()
	for from := 0; from < measureInbox; from += 1000 {
		var b strings.Builder
		b.WriteString("INSERT INTO notifications (user_id, kind, product_id, count, params, created_at, read_at) VALUES ")
		args := make([]any, 0, 5000)
		for i := from; i < min(from+1000, measureInbox); i++ {
			if i > from {
				b.WriteString(",")
			}
			b.WriteString("(?, 'sla_overdue', ?, 1, '{}', ?, ?)")
			var read any
			if i%2 == 0 {
				read = now
			}
			args = append(args, user, all[i%len(all)], now.Add(-time.Duration(measureInbox-i)*time.Minute), read)
		}
		if _, err := db.ExecContext(ctx, b.String(), args...); err != nil {
			return err
		}
	}
	return nil
}

// addDigestItems gives each digest person items of measureDigestProducts products of
// their team, first counted the day before.
func addDigestItems(ctx context.Context, db *sql.DB, p measurePeople) error {
	first := time.Now().UTC().Add(-25 * time.Hour)
	var b strings.Builder
	var args []any
	flush := func() error {
		if len(args) == 0 {
			return nil
		}
		_, err := db.ExecContext(ctx, "INSERT INTO notification_digest_items (user_id, product_id, kind, count, email, first_at) VALUES "+
			b.String()+" ON DUPLICATE KEY UPDATE count = count + 1", args...)
		b.Reset()
		args = args[:0]
		return err
	}
	for i, user := range p.digest {
		products := p.products[p.digestTeam[i]]
		for k := range min(measureDigestProducts, len(products)) {
			if len(args) > 0 {
				b.WriteString(",")
			}
			b.WriteString("(?, ?, 'sla_overdue', 3, TRUE, ?)")
			args = append(args, user, products[k], first)
		}
		if len(args) >= 3000 {
			if err := flush(); err != nil {
				return err
			}
		}
	}
	return flush()
}

// cleanupNotify removes what the measurement wrote: every row of the notification
// tables (empty before), the e-mail jobs it queued, and the temporary people.
func cleanupNotify(ctx context.Context, db *sql.DB, lastJob int64) error {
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
	del("DELETE FROM jobs WHERE id > ? AND kind LIKE 'notify.%'", lastJob)
	for _, table := range []string{"email_deliveries", "notifications", "notification_digest_items", "notification_marks", "notification_outbox"} {
		del("DELETE FROM " + table)
	}
	pattern := database.PrefixPattern(measureNotifyPrefix)
	del("DELETE FROM notification_preferences WHERE user_id IN (SELECT id FROM users WHERE username LIKE ?)", pattern)
	del("DELETE FROM role_assignments WHERE user_id IN (SELECT id FROM users WHERE username LIKE ?)", pattern)
	del("DELETE FROM users WHERE username LIKE ?", pattern)
	return errors.Join(errs...)
}

// noReviewers: the measurement writes no proposals.
type noReviewers struct{}

func (noReviewers) ProposalReviewers(context.Context, int64, map[int64][]authz.Assignment) ([]int64, error) {
	return nil, nil
}

// discardMailer lets the service queue e-mails, which the measurement never sends.
type discardMailer struct{}

func (discardMailer) Send(context.Context, string, string, string) error { return nil }
