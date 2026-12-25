package metrics

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"slices"
	"time"

	"github.com/synt0x-lab/triagex/internal/metrics/db"
	"github.com/synt0x-lab/triagex/internal/platform/database"
	"github.com/synt0x-lab/triagex/internal/platform/jobs"
)

// JobRefresh is the kind of the periodic job that refreshes the dashboard
// summaries.
const JobRefresh = "metrics.refresh"

const (
	// refreshLock serializes runs: a full rebuild can outlast the job's period.
	refreshLock = "metrics/refresh"
	// changeBatch is the number of change rows read per query.
	changeBatch = 1000
	// productBatch is the number of products read per query of a full rebuild.
	productBatch = 500
)

// JobHandlers returns the handlers of the metrics package's jobs.
func (s *Service) JobHandlers() map[string]jobs.Handler {
	return map[string]jobs.Handler{
		JobRefresh: {Run: func(ctx context.Context, _ jobs.Job) error {
			_, err := s.Refresh(ctx)
			return err
		}},
		JobSnapshot: {Run: func(ctx context.Context, _ jobs.Job) error {
			_, err := s.Snapshot(ctx)
			return err
		}},
	}
}

// RefreshResult reports what a refresh did.
type RefreshResult struct {
	// Full is set when every product was rebuilt (the first run of a UTC day).
	Full bool
	// Products is the number of product summaries computed.
	Products int
	// Skipped is set when another run held the lock.
	Skipped bool
}

// Refresh brings the dashboard summaries up to date: once per UTC day it
// rebuilds every product, which moves the 7/30-day windows; every run refreshes the
// products with change rows and those whose SLA status changed by the clock since
// the previous run. A run that finds another one running returns at once.
func (s *Service) Refresh(ctx context.Context) (RefreshResult, error) {
	var res RefreshResult
	err := database.WithLock(ctx, s.db, refreshLock, 0, func() error {
		var err error
		res, err = s.refresh(ctx)
		return err
	})
	if errors.Is(err, database.ErrLockTimeout) {
		return RefreshResult{Skipped: true}, nil
	}
	return res, err
}

func (s *Service) refresh(ctx context.Context) (RefreshResult, error) {
	var res RefreshResult
	q := db.New(s.db)
	state, err := q.GetState(ctx)
	if err != nil {
		return res, fmt.Errorf("metrics: reading the refresh state: %w", err)
	}
	now := s.now()
	today := dayOf(now)

	// Products changed since their last refresh, read before anything is computed:
	// the rows are deleted by these IDs afterwards, so a change committed meanwhile
	// keeps its row for the next run.
	products := map[int64]bool{}
	var ids []int64
	for after := int64(0); ; {
		rows, err := q.ListChanges(ctx, db.ListChangesParams{AfterID: after, Limit: changeBatch})
		if err != nil {
			return res, fmt.Errorf("metrics: reading the change log: %w", err)
		}
		for _, r := range rows {
			ids = append(ids, r.ID)
			products[r.ProductID] = true
		}
		if len(rows) < changeBatch {
			break
		}
		after = rows[len(rows)-1].ID
	}

	if !state.FullDay.Valid || state.FullDay.Time.Before(today) {
		// The first run of a day rebuilds everything, which moves the 7/30-day
		// windows and covers the changes read above.
		n, err := s.rebuildAll(ctx, now)
		if err != nil {
			return res, err
		}
		if err := q.SetFullDay(ctx, sql.NullTime{Time: today, Valid: true}); err != nil {
			return res, fmt.Errorf("metrics: recording the full rebuild: %w", err)
		}
		res.Full, res.Products = true, n
	} else {
		// Products whose SLA status changed by the clock: due dates that passed, and
		// findings that came within their warning period. The first run
		// has no previous one and rebuilds everything.
		if state.LastRunAt.Valid {
			crossed, err := s.crossed(ctx, q, state.LastRunAt.Time, now)
			if err != nil {
				return res, err
			}
			for _, id := range crossed {
				products[id] = true
			}
		}
		ordered := make([]int64, 0, len(products))
		for id := range products {
			ordered = append(ordered, id)
		}
		slices.Sort(ordered)
		for _, id := range ordered {
			if err := s.refreshProduct(ctx, id, now); err != nil {
				return res, err
			}
			res.Products++
		}
	}
	for chunk := range slices.Chunk(ids, changeBatch) {
		if err := q.DeleteChanges(ctx, chunk); err != nil {
			return res, fmt.Errorf("metrics: removing read change rows: %w", err)
		}
	}
	if err := q.SetLastRun(ctx, sql.NullTime{Time: now, Valid: true}); err != nil {
		return res, fmt.Errorf("metrics: recording the refresh: %w", err)
	}
	return res, nil
}

// crossed returns the products with counted active findings whose SLA status changed
// by the clock in (since, now]: overdue when the due date passed, due soon when it
// came within the warning period. Warning periods are those of the current
// policies; findings still carrying an older one are recomputed, which records a
// change of their product anyway.
func (s *Service) crossed(ctx context.Context, q *db.Queries, since, now time.Time) ([]int64, error) {
	out, err := q.ListOverdueSince(ctx, db.ListOverdueSinceParams{FromTime: since, UntilTime: now})
	if err != nil {
		return nil, fmt.Errorf("metrics: reading findings that became overdue: %w", err)
	}
	warnings, err := q.ListWarningDays(ctx)
	if err != nil {
		return nil, fmt.Errorf("metrics: reading warning periods: %w", err)
	}
	for _, w := range warnings {
		if w <= 0 {
			continue // no due-soon period: only the overdue crossing above
		}
		d := time.Duration(w) * 24 * time.Hour
		ids, err := q.ListDueSoonSince(ctx, db.ListDueSoonSinceParams{
			FromTime: since.Add(d), UntilTime: now.Add(d), WarningDays: int32(w), //nolint:gosec // G115: at most sla.MaxWarningDays.
		})
		if err != nil {
			return nil, fmt.Errorf("metrics: reading findings that became due soon: %w", err)
		}
		out = append(out, ids...)
	}
	return out, nil
}

// rebuildAll refreshes every product; it returns how many.
func (s *Service) rebuildAll(ctx context.Context, now time.Time) (int, error) {
	q := db.New(s.db)
	n := 0
	for after := int64(0); ; {
		ids, err := q.ListProductIDs(ctx, db.ListProductIDsParams{AfterID: after, Limit: productBatch})
		if err != nil {
			return n, fmt.Errorf("metrics: reading products: %w", err)
		}
		for _, id := range ids {
			if err := s.refreshProduct(ctx, id, now); err != nil {
				return n, err
			}
			n++
		}
		if len(ids) < productBatch {
			return n, nil
		}
		after = ids[len(ids)-1]
	}
}

// refreshProduct replaces the summary of a product with its aggregates at now. A
// product deleted meanwhile is skipped; its summary rows went with it.
func (s *Service) refreshProduct(ctx context.Context, productID int64, now time.Time) error {
	q := db.New(s.db)
	exists, err := q.ProductExists(ctx, productID)
	if err != nil {
		return fmt.Errorf("metrics: reading product %d: %w", productID, err)
	}
	if !exists {
		return nil
	}
	n, err := aggregate(ctx, s.db, productID, now)
	if err != nil {
		return err
	}
	compliance, err := q.AggregateCompliance(ctx, db.AggregateComplianceParams{ProductID: productID, Now: now})
	if err != nil {
		return fmt.Errorf("metrics: computing the SLA compliance of product %d: %w", productID, err)
	}
	return database.InTx(ctx, s.db, func(tx *sql.Tx) error {
		q := db.New(tx)
		// SLA compliance by due month.
		if err := q.DeleteCompliance(ctx, productID); err != nil {
			return fmt.Errorf("metrics: replacing the SLA compliance of product %d: %w", productID, err)
		}
		for _, c := range compliance {
			if err := q.InsertCompliance(ctx, db.InsertComplianceParams{
				ProductID: productID, Month: c.Month, Severity: c.Severity,
				Met: count(int(c.Met)), Late: count(int(c.Late)), Open: count(int(c.Open)),
			}); err != nil {
				return fmt.Errorf("metrics: writing the SLA compliance of product %d: %w", productID, err)
			}
		}
		if err := q.DeleteSeverities(ctx, productID); err != nil {
			return fmt.Errorf("metrics: replacing the summary of product %d: %w", productID, err)
		}
		if err := q.DeleteTools(ctx, productID); err != nil {
			return fmt.Errorf("metrics: replacing the summary of product %d: %w", productID, err)
		}
		for _, r := range severityRows(productID, &n.Numbers) {
			if err := q.InsertSeverity(ctx, r); err != nil {
				return fmt.Errorf("metrics: writing the summary of product %d: %w", productID, err)
			}
		}
		for tool, c := range n.tools {
			for i, v := range c {
				if v == 0 {
					continue
				}
				if err := q.InsertTool(ctx, db.InsertToolParams{
					ProductID: productID, Tool: tool, Severity: string(levelAt(i)), Active: count(v),
				}); err != nil {
					return fmt.Errorf("metrics: writing the summary of product %d: %w", productID, err)
				}
			}
		}
		if err := q.SetRefreshed(ctx, db.SetRefreshedParams{ProductID: productID, RefreshedAt: now, Day: dayOf(now)}); err != nil {
			return fmt.Errorf("metrics: writing the summary of product %d: %w", productID, err)
		}
		return nil
	})
}
