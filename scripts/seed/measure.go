package main

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"io"
	"slices"
	"time"

	"github.com/synt0x-lab/triagex/internal/auth"
	"github.com/synt0x-lab/triagex/internal/authz"
	"github.com/synt0x-lab/triagex/internal/finding"
	"github.com/synt0x-lab/triagex/internal/importer/parser"
	"github.com/synt0x-lab/triagex/internal/severity"
)

// measureRuns is the number of timed runs per case (after one warm-up run).
const measureRuns = 5

// measure times the first page (and one deep page) of the main findings list
// requests through finding.Service.List, so that the numbers include the query
// building and the scope resolution, and prints the median per case; then the same
// for the proposal inbox.
func measure(ctx context.Context, db *sql.DB, out io.Writer) error {
	var bigProduct, bigTeam, smallProduct, version, member int64
	if err := db.QueryRowContext(ctx,
		"SELECT product_id FROM findings GROUP BY product_id ORDER BY COUNT(*) DESC LIMIT 1").Scan(&bigProduct); err != nil {
		return err
	}
	if err := db.QueryRowContext(ctx,
		"SELECT product_id FROM findings GROUP BY product_id ORDER BY COUNT(*), product_id LIMIT 1").Scan(&smallProduct); err != nil {
		return err
	}
	if err := db.QueryRowContext(ctx, `SELECT p.team_id FROM findings f JOIN products p ON p.id = f.product_id
		GROUP BY p.team_id ORDER BY COUNT(*) DESC LIMIT 1`).Scan(&bigTeam); err != nil {
		return err
	}
	if err := db.QueryRowContext(ctx, `SELECT o.version_id FROM occurrences o JOIN findings f ON f.id = o.finding_id
		WHERE f.product_id = ? GROUP BY o.version_id ORDER BY COUNT(*) DESC LIMIT 1`, bigProduct).Scan(&version); err != nil {
		return err
	}
	if err := db.QueryRowContext(ctx, `SELECT assignee_id FROM findings WHERE assignee_id IS NOT NULL
		GROUP BY assignee_id ORDER BY COUNT(*) DESC LIMIT 1`).Scan(&member); err != nil && !errors.Is(err, sql.ErrNoRows) {
		return err
	}
	var total, inProduct, inTeam, inVersion int
	for _, c := range []struct {
		n     *int
		query string
		arg   any
	}{
		{&total, "SELECT COUNT(*) FROM findings WHERE id > ?", 0},
		{&inProduct, "SELECT COUNT(*) FROM findings WHERE product_id = ?", bigProduct},
		{&inTeam, "SELECT COUNT(*) FROM findings f JOIN products p ON p.id = f.product_id WHERE p.team_id = ?", bigTeam},
		{&inVersion, "SELECT COUNT(*) FROM occurrences WHERE version_id = ?", version},
	} {
		if err := db.QueryRowContext(ctx, c.query, c.arg).Scan(c.n); err != nil {
			return err
		}
	}
	fmt.Fprintf(out, "%d findings; largest product %d (%d findings), largest team %d (%d), version %d (%d occurrences)\n\n",
		total, bigProduct, inProduct, bigTeam, inTeam, version, inVersion)

	svc := finding.NewService(finding.Options{DB: db, Authorizer: authz.System{}})
	product, team := []int64{bigProduct}, []int64{bigTeam}
	open := finding.StatusOpen
	bySeverity := finding.DefaultSort
	cases := []struct {
		name string
		opts finding.ListOptions
		deep bool // also time the 20th page
	}{
		{"global, default", finding.ListOptions{}, true},
		{"global, open", finding.ListOptions{Status: open}, false},
		{"global, active (UI default)", finding.ListOptions{Active: true}, true},
		{"global, active critical+high", finding.ListOptions{Active: true, Severities: []severity.Level{severity.Critical, severity.High}}, false},
		{"global, false positive", finding.ListOptions{Triage: []finding.TriageState{finding.TriageFalsePositive}}, false},
		{"global, risk accepted", finding.ListOptions{Triage: []finding.TriageState{finding.TriageRiskAccepted}}, false},
		{"global, unassigned active", finding.ListOptions{Active: true, Unassigned: true}, false},
		{"global, assigned to a member", finding.ListOptions{AssigneeID: member}, false},
		{"global, open critical+high", finding.ListOptions{Status: open, Severities: []severity.Level{severity.Critical, severity.High}}, false},
		{"global, open, last seen", finding.ListOptions{Status: open, Sort: finding.Sort{Key: finding.SortLastSeen, Desc: true}}, false},
		{"global, by ID", finding.ListOptions{Sort: finding.Sort{Key: finding.SortID, Desc: true}}, false},
		{"large product, default", finding.ListOptions{ProductIDs: product}, true},
		{"large product, open", finding.ListOptions{ProductIDs: product, Status: open}, false},
		{"large product, active", finding.ListOptions{ProductIDs: product, Active: true}, true},
		{"large product, by ID", finding.ListOptions{ProductIDs: product, Sort: finding.Sort{Key: finding.SortID, Desc: true}}, false},
		{"large product, first seen asc", finding.ListOptions{ProductIDs: product, Sort: finding.Sort{Key: finding.SortFirstSeen}}, false},
		{"small product, default", finding.ListOptions{ProductIDs: []int64{smallProduct}}, false},
		{"large team, default", finding.ListOptions{TeamIDs: team}, true},
		{"large team, open", finding.ListOptions{TeamIDs: team, Status: open}, false},
		{"large team, active", finding.ListOptions{TeamIDs: team, Active: true}, true},
		{"large team, active, assigned", finding.ListOptions{TeamIDs: team, Active: true, AssigneeID: member}, false},
		{"large team, open, last seen", finding.ListOptions{TeamIDs: team, Status: open, Sort: finding.Sort{Key: finding.SortLastSeen, Desc: true}}, false},
		{"large team, kind weakness", finding.ListOptions{TeamIDs: team, Kinds: []parser.Kind{parser.KindWeakness}}, false},
		{"large team, tool CodeQL", finding.ListOptions{TeamIDs: team, Tools: []string{"CodeQL"}}, false},
		{"large team, tool Grype (rare)", finding.ListOptions{TeamIDs: team, Tools: []string{"Grype"}}, false},
		{"version, open", finding.ListOptions{VersionID: version, Status: open, Sort: bySeverity}, true},
		{"version, active", finding.ListOptions{VersionID: version, Active: true}, true},
		{"global, vulnerability ID", finding.ListOptions{Query: "CVE-2020-12345"}, false},
		{"global, package prefix", finding.ListOptions{Query: "pkg:generic/open"}, false},
		{"global, title words (rare)", finding.ListOptions{Query: "openssl overflow"}, false},
		{"global, title word (common)", finding.ListOptions{Query: "scripting"}, false},
		{"large team, title words", finding.ListOptions{TeamIDs: team, Query: "openssl overflow"}, false},
	}
	fmt.Fprintf(out, "%-36s %10s %10s\n", "case (median of 5, 50 rows)", "page 1", "page 20")
	for i := range cases {
		c := &cases[i]
		first, cursor, err := timeList(ctx, svc, c.opts)
		if err != nil {
			return fmt.Errorf("%s: %w", c.name, err)
		}
		deep := "-"
		if c.deep {
			// Walk to page 19, then time page 20.
			opts := c.opts
			opts.Cursor = cursor
			for range 18 {
				page, err := svc.List(ctx, withLimit(opts))
				if err != nil {
					return err
				}
				opts.Cursor = page.NextCursor
			}
			d, _, err := timeList(ctx, svc, opts)
			if err != nil {
				return fmt.Errorf("%s, page 20: %w", c.name, err)
			}
			deep = format(d)
		}
		fmt.Fprintf(out, "%-36s %10s %10s\n", c.name, format(first), deep)
	}
	return measureProposals(ctx, db, svc, out)
}

// measureProposals times the first page of the proposal inbox: everything pending
// for a global reviewer (the seeded lead, who proposes nothing), and the proposals
// of the member with the most.
func measureProposals(ctx context.Context, db *sql.DB, svc *finding.Service, out io.Writer) error {
	var reviewer, proposer int64
	if err := db.QueryRowContext(ctx, `SELECT user_id FROM role_assignments WHERE role = 'security_lead'
		ORDER BY user_id LIMIT 1`).Scan(&reviewer); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil
		}
		return err
	}
	if err := db.QueryRowContext(ctx, `SELECT proposed_by FROM triage_proposals
		GROUP BY proposed_by ORDER BY COUNT(*) DESC LIMIT 1`).Scan(&proposer); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil
		}
		return err
	}
	var pending int
	if err := db.QueryRowContext(ctx, "SELECT COUNT(*) FROM triage_proposals WHERE status = 'pending'").Scan(&pending); err != nil {
		return err
	}
	fmt.Fprintf(out, "\n%d pending proposals\n", pending)
	cases := []struct {
		name string
		user int64
		opts finding.ProposalListOptions
	}{
		{"proposals, global review", reviewer, finding.ProposalListOptions{View: finding.ProposalViewReview}},
		{"proposals, global rejected", reviewer, finding.ProposalListOptions{View: finding.ProposalViewReview, Status: finding.ProposalRejected}},
		{"proposals, a member's own", proposer, finding.ProposalListOptions{View: finding.ProposalViewMine}},
	}
	for _, c := range cases {
		ctx := auth.WithPrincipal(ctx, auth.Principal{UserID: c.user})
		c.opts.Limit = 50
		times := make([]time.Duration, measureRuns+1)
		for i := range times {
			start := time.Now()
			if _, err := svc.ListProposals(ctx, c.opts); err != nil {
				return fmt.Errorf("%s: %w", c.name, err)
			}
			times[i] = time.Since(start)
		}
		times = times[1:] // without the warm-up
		slices.Sort(times)
		fmt.Fprintf(out, "%-36s %10s\n", c.name, format(times[len(times)/2]))
	}
	return nil
}

func withLimit(o finding.ListOptions) finding.ListOptions {
	o.Limit = 50
	return o
}

// timeList returns the median time of a list request and the cursor of its next page.
func timeList(ctx context.Context, svc *finding.Service, opts finding.ListOptions) (time.Duration, string, error) {
	opts = withLimit(opts)
	page, err := svc.List(ctx, opts) // warm-up
	if err != nil {
		return 0, "", err
	}
	times := make([]time.Duration, measureRuns)
	for i := range times {
		start := time.Now()
		if _, err := svc.List(ctx, opts); err != nil {
			return 0, "", err
		}
		times[i] = time.Since(start)
	}
	slices.Sort(times)
	return times[len(times)/2], page.NextCursor, nil
}

func format(d time.Duration) string {
	return fmt.Sprintf("%.1f ms", float64(d.Microseconds())/1000)
}
