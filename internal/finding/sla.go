package finding

import (
	"context"
	"database/sql"
	"fmt"
	"time"

	"github.com/synt0x-lab/triagex/internal/finding/db"
	"github.com/synt0x-lab/triagex/internal/platform/database"
	"github.com/synt0x-lab/triagex/internal/sla"
)

// JobSLARecompute is the kind of the periodic job that recomputes the SLA days and
// counts of findings after changes of a policy, a criticality or a version's state, and
// after an asset, product or team was archived or restored.
const JobSLARecompute = "sla.recompute"

const (
	// slaBatch is the number of findings recomputed per transaction.
	slaBatch = 1000
	// slaRequests is the number of pending products read per round.
	slaRequests = 50
)

// RecomputeSLA works off the pending recompute requests: for each product, the SLA
// days and occurrence counts of all its findings are recomputed from the policy,
// criticalities, version states and archivings in force, in batches. A request is removed only
// if no newer one arrived meanwhile, so a change during the recompute is never lost.
// It returns the number of products recomputed.
func (s *Service) RecomputeSLA(ctx context.Context) (int, error) {
	q := db.New(s.db)
	n := 0
	for {
		reqs, err := q.ListSLARecompute(ctx, slaRequests)
		if err != nil {
			return n, fmt.Errorf("finding: reading SLA recompute requests: %w", err)
		}
		for _, r := range reqs {
			if err := s.recomputeProduct(ctx, r.ProductID); err != nil {
				return n, err
			}
			if err := q.FinishSLARecompute(ctx, db.FinishSLARecomputeParams(r)); err != nil {
				return n, fmt.Errorf("finding: finishing the SLA recompute of product %d: %w", r.ProductID, err)
			}
			n++
		}
		if len(reqs) < slaRequests {
			return n, nil
		}
	}
}

// recomputeProduct recomputes the findings of a product in batches by ID, each in its
// own short transaction that reads the policy in force, so that a newer change wins.
func (s *Service) recomputeProduct(ctx context.Context, productID int64) error {
	q := db.New(s.db)
	for after := int64(0); ; {
		ids, err := q.ListProductFindingIDs(ctx, db.ListProductFindingIDsParams{ProductID: productID, AfterID: after, Limit: slaBatch})
		if err != nil {
			return fmt.Errorf("finding: reading findings of product %d: %w", productID, err)
		}
		if len(ids) == 0 {
			return nil
		}
		if err := s.recomputeBatch(ctx, productID, ids); err != nil {
			return err
		}
		after = ids[len(ids)-1]
	}
}

// recomputeBatch recounts and recomputes the SLA days of findings of a product. The
// findings are locked first (in ID order, like imports and triage), so that the
// recount sees every occurrence change committed before it.
func (s *Service) recomputeBatch(ctx context.Context, productID int64, ids []int64) error {
	var err error
	for range deadlockAttempts {
		err = database.InTxWith(ctx, s.db, database.ReadCommitted, func(tx *sql.Tx) error {
			q := db.New(tx)
			if _, err := q.LockFindings(ctx, ids); err != nil {
				return fmt.Errorf("finding: locking findings: %w", err)
			}
			if _, err := q.RecountFindings(ctx, ids); err != nil {
				return fmt.Errorf("finding: counting occurrences: %w", err)
			}
			p, err := slaPolicyOf(ctx, q, productID)
			if err != nil {
				return err
			}
			if err := setSLADays(ctx, q, productID, &p, ids); err != nil {
				return err
			}
			return recordChange(ctx, q, productID)
		})
		if !database.IsDeadlock(err) {
			return err
		}
	}
	return err
}

// setSLADays sets the SLA days of findings of a product from the policy, after their
// effective severity changed (imports, overrides) or the policy or a criticality
// changed (the recompute job). The caller holds the findings' locks.
// Fixed findings are left as they are.
func setSLADays(ctx context.Context, q *db.Queries, productID int64, p *sla.Policy, ids []int64) error {
	if len(ids) == 0 {
		return nil
	}
	if _, err := q.SetSLADays(ctx, db.SetSLADaysParams{
		Matrix: p.Matrix(), WarningDays: int32(p.WarningDays), //nolint:gosec // G115: at most sla.MaxWarningDays.
		ProductID: productID, Ids: ids,
	}); err != nil {
		return fmt.Errorf("finding: setting SLA days: %w", err)
	}
	return nil
}

// extendSLAGrace starts the grace period of a locked finding if one of its risk
// acceptances ended at endedAt in the caller's transaction: the finding is
// active again and gets the policy's grace days, but no new SLA.
func extendSLAGrace(ctx context.Context, q *db.Queries, productID, findingID int64, endedAt time.Time) error {
	p, err := slaPolicyOf(ctx, q, productID)
	if err != nil {
		return err
	}
	if _, err := q.ExtendSLAGrace(ctx, db.ExtendSLAGraceParams{
		GraceUntil: sql.NullTime{Time: sla.GraceUntil(nil, endedAt, p.GraceDays), Valid: true},
		ID:         findingID,
		EndedAt:    sql.NullTime{Time: endedAt, Valid: true},
	}); err != nil {
		return fmt.Errorf("finding: starting the SLA grace period of finding %d: %w", findingID, err)
	}
	return nil
}
