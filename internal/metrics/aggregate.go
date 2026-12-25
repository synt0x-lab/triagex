package metrics

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"time"

	"github.com/synt0x-lab/triagex/internal/metrics/db"
	"github.com/synt0x-lab/triagex/internal/risk"
	"github.com/synt0x-lab/triagex/internal/severity"
)

// productNumbers are the aggregates of one product at a time: what the summary
// stores and what the live product dashboard shows.
type productNumbers struct {
	Numbers
	// assets are the active and overdue findings per asset (live dashboard only).
	assets map[int64]*Ranked
	tools  map[string]*Counts
}

// aggregate computes the numbers of a product at now, with the windows ending on
// now's day. The three queries read without locks, each on its own connection of the
// pool and at the same time (q must not be bound to a transaction): they are
// independent, and together they are what the live product dashboard waits for. A
// change committed meanwhile has its own change row, so the summary catches up in the
// next run.
func aggregate(ctx context.Context, conn db.DBTX, productID int64, now time.Time) (*productNumbers, error) {
	q := db.New(conn)
	// The bands are those of the policy in force; a policy change recomputes every
	// product's scores and records a change, so the summaries follow.
	policy, err := risk.Current(ctx, conn)
	if err != nil {
		return nil, err
	}
	pr := policy.Priorities
	week, month := windows(dayOf(now))
	out := &productNumbers{assets: map[int64]*Ranked{}, tools: map[string]*Counts{}}

	var (
		wg                             sync.WaitGroup
		rows                           []db.AggregateAssetsRow
		triage                         []db.AggregateTriageRow
		tools                          []db.AggregateToolsRow
		kev                            []db.AggregateKEVRow
		bands                          []db.AggregatePrioritiesRow
		assetsErr, triageErr, toolsErr error
		kevErr, bandsErr               error
	)
	wg.Go(func() {
		rows, assetsErr = q.AggregateAssets(ctx, db.AggregateAssetsParams{
			Now: now, WeekFrom: week, MonthFrom: month, ProductID: productID,
		})
		if assetsErr != nil {
			assetsErr = fmt.Errorf("metrics: counting findings of product %d: %w", productID, assetsErr)
		}
	})
	wg.Go(func() {
		triage, triageErr = q.AggregateTriage(ctx, productID)
		if triageErr != nil {
			triageErr = fmt.Errorf("metrics: counting triage states of product %d: %w", productID, triageErr)
		}
	})
	wg.Go(func() {
		tools, toolsErr = q.AggregateTools(ctx, productID)
		if toolsErr != nil {
			toolsErr = fmt.Errorf("metrics: counting tools of product %d: %w", productID, toolsErr)
		}
	})
	wg.Go(func() {
		kev, kevErr = q.AggregateKEV(ctx, productID)
		if kevErr != nil {
			kevErr = fmt.Errorf("metrics: counting KEV findings of product %d: %w", productID, kevErr)
		}
	})
	wg.Go(func() {
		bands, bandsErr = q.AggregatePriorities(ctx, db.AggregatePrioritiesParams{
			P1: uint8(pr.P1), P2: uint8(pr.P2), P3: uint8(pr.P3), ProductID: productID, //nolint:gosec // G115: validated 1 to 100
		})
		if bandsErr != nil {
			bandsErr = fmt.Errorf("metrics: counting priority bands of product %d: %w", productID, bandsErr)
		}
	})
	wg.Wait()
	if err := errors.Join(assetsErr, triageErr, toolsErr, kevErr, bandsErr); err != nil {
		return nil, err
	}

	for _, r := range rows {
		var n Numbers
		n.Active.set(r.Severity, int(r.Active))
		n.Overdue.set(r.Severity, int(r.Overdue))
		n.DueSoon.set(r.Severity, int(r.DueSoon))
		n.NewWeek.set(r.Severity, int(r.NewWeek))
		n.NewMonth.set(r.Severity, int(r.NewMonth))
		n.MitigatedWeek.set(r.Severity, int(r.MitigatedWeek))
		n.MitigatedMonth.set(r.Severity, int(r.MitigatedMonth))
		out.add(&n)
		a := out.assets[r.AssetID]
		if a == nil {
			a = &Ranked{Asset: &AssetRef{ID: r.AssetID}}
			out.assets[r.AssetID] = a
		}
		a.Active.add(&n.Active)
		a.Overdue.add(&n.Overdue)
	}

	for _, r := range kev {
		out.KEV.set(r.Severity, int(r.Findings))
	}
	for _, r := range bands {
		for i, v := range []int64{r.P1, r.P2, r.P3, r.P4} {
			out.Priority[i].set(r.Severity, int(v))
		}
	}

	for _, r := range triage {
		if c := out.Triage.state(r.TriageState); c != nil {
			c.set(r.Severity, int(r.Findings))
		}
	}

	for _, r := range tools {
		c := out.tools[r.Tool]
		if c == nil {
			c = &Counts{}
			out.tools[r.Tool] = c
		}
		c.set(r.Severity, int(r.Active))
	}
	return out, nil
}

// severityRows converts numbers to the rows of metrics_severities: one per severity
// with a non-zero count.
func severityRows(productID int64, n *Numbers) []db.InsertSeverityParams {
	var out []db.InsertSeverityParams
	for i, l := range severity.Levels {
		r := db.InsertSeverityParams{
			ProductID: productID, Severity: string(l),
			Active: count(n.Active[i]), Overdue: count(n.Overdue[i]), DueSoon: count(n.DueSoon[i]),
			TriageNew: count(n.Triage.New[i]), TriageConfirmed: count(n.Triage.Confirmed[i]),
			TriageFalsePositive: count(n.Triage.FalsePositive[i]), TriageRiskAccepted: count(n.Triage.RiskAccepted[i]),
			TriageNotApplicable: count(n.Triage.NotApplicable[i]), TriageDuplicate: count(n.Triage.Duplicate[i]),
			NewWeek: count(n.NewWeek[i]), NewMonth: count(n.NewMonth[i]),
			MitigatedWeek: count(n.MitigatedWeek[i]), MitigatedMonth: count(n.MitigatedMonth[i]),
			Kev: count(n.KEV[i]),
			P1:  count(n.Priority[0][i]), P2: count(n.Priority[1][i]), P3: count(n.Priority[2][i]), P4: count(n.Priority[3][i]),
		}
		if r != (db.InsertSeverityParams{ProductID: productID, Severity: string(l)}) {
			out = append(out, r)
		}
	}
	return out
}

// numbersOf converts a row of metrics_severities back to numbers.
func numbersOf(r *db.MetricsSeverity) Numbers {
	var n Numbers
	set := func(c *Counts, v int32) { c.set(r.Severity, int(v)) }
	set(&n.Active, r.Active)
	set(&n.Overdue, r.Overdue)
	set(&n.DueSoon, r.DueSoon)
	set(&n.Triage.New, r.TriageNew)
	set(&n.Triage.Confirmed, r.TriageConfirmed)
	set(&n.Triage.FalsePositive, r.TriageFalsePositive)
	set(&n.Triage.RiskAccepted, r.TriageRiskAccepted)
	set(&n.Triage.NotApplicable, r.TriageNotApplicable)
	set(&n.Triage.Duplicate, r.TriageDuplicate)
	set(&n.NewWeek, r.NewWeek)
	set(&n.NewMonth, r.NewMonth)
	set(&n.MitigatedWeek, r.MitigatedWeek)
	set(&n.MitigatedMonth, r.MitigatedMonth)
	set(&n.KEV, r.Kev)
	set(&n.Priority[0], r.P1)
	set(&n.Priority[1], r.P2)
	set(&n.Priority[2], r.P3)
	set(&n.Priority[3], r.P4)
	return n
}

// count converts a count of findings to the INT of the summary tables; a product
// holds far fewer than 2^31 findings.
func count(n int) int32 {
	return int32(min(n, 1<<31-1)) //nolint:gosec // G115: bounded above.
}
