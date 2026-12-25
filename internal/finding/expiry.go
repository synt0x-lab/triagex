package finding

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"time"

	"github.com/synt0x-lab/triagex/internal/finding/db"
	"github.com/synt0x-lab/triagex/internal/platform/database"
	"github.com/synt0x-lab/triagex/internal/platform/jobs"
)

// JobExpire is the kind of the periodic job that ends expired risk acceptances.
const JobExpire = "triage.expire"

// expiryBatch is the number of expired decisions read per round.
const expiryBatch = 100

// JobHandlers returns the handlers of the finding package's jobs.
func (s *Service) JobHandlers() map[string]jobs.Handler {
	return map[string]jobs.Handler{
		JobExpire: {Run: func(ctx context.Context, _ jobs.Job) error {
			_, err := s.ExpireRiskAcceptances(ctx)
			return err
		}},
		JobSLARecompute: {Run: func(ctx context.Context, _ jobs.Job) error {
			_, err := s.RecomputeSLA(ctx)
			return err
		}},
	}
}

// ExpireRiskAcceptances ends the risk acceptances whose expiry has passed:
// their versions, and the finding's default if they were it, become
// confirmed without a decision, so open findings are active again. Each finding is
// changed in its own short transaction. It returns the number of decisions ended.
func (s *Service) ExpireRiskAcceptances(ctx context.Context) (int, error) {
	q := db.New(s.db)
	n := 0
	for {
		now := s.now()
		rows, err := q.ListExpiredDecisions(ctx, db.ListExpiredDecisionsParams{
			Now: sql.NullTime{Time: now, Valid: true}, Limit: expiryBatch,
		})
		if err != nil {
			return n, fmt.Errorf("finding: reading expired risk acceptances: %w", err)
		}
		for _, r := range rows {
			ended, err := s.expire(ctx, r.FindingID, r.ID)
			if err != nil {
				return n, err
			}
			if ended {
				n++
			}
		}
		if len(rows) < expiryBatch {
			return n, nil
		}
	}
}

// expire ends one expired risk acceptance, unless it ended meanwhile.
func (s *Service) expire(ctx context.Context, findingID, decisionID int64) (bool, error) {
	var ended bool
	var err error
	for range deadlockAttempts {
		ended = false
		// READ COMMITTED like triage changes (see Service.triage).
		err = database.InTxWith(ctx, s.db, database.ReadCommitted, func(tx *sql.Tx) error {
			q := db.New(tx)
			f, err := q.LockFindingForTriage(ctx, findingID)
			if err != nil {
				return fmt.Errorf("finding: locking finding %d: %w", findingID, err)
			}
			d, err := q.GetOpenDecisionForUpdate(ctx, decisionID)
			if errors.Is(err, sql.ErrNoRows) {
				return nil // replaced or expired meanwhile
			}
			if err != nil {
				return fmt.Errorf("finding: locking decision %d: %w", decisionID, err)
			}
			now := s.now()
			if !d.ExpiresAt.Valid || d.ExpiresAt.Time.After(now) {
				return nil
			}
			if _, err := q.ExpireOccurrences(ctx, sql.NullInt64{Int64: decisionID, Valid: true}); err != nil {
				return fmt.Errorf("finding: expiring decision %d: %w", decisionID, err)
			}
			if f.DecisionID.Int64 == decisionID {
				if err := q.SetFindingTriageDefault(ctx, db.SetFindingTriageDefaultParams{
					TriageState: string(TriageConfirmed), ID: findingID,
				}); err != nil {
					return fmt.Errorf("finding: updating finding %d: %w", findingID, err)
				}
			}
			if _, err := q.EndDecision(ctx, db.EndDecisionParams{
				EndedAt:   sql.NullTime{Time: now, Valid: true},
				EndReason: sql.NullString{String: "expired", Valid: true},
				ID:        decisionID,
			}); err != nil {
				return fmt.Errorf("finding: ending decision %d: %w", decisionID, err)
			}
			if _, err := q.RecountFindings(ctx, []int64{findingID}); err != nil {
				return fmt.Errorf("finding: counting occurrences: %w", err)
			}
			// Active again: a grace period, not a new SLA.
			if err := extendSLAGrace(ctx, q, f.ProductID, findingID, now); err != nil {
				return err
			}
			if err := q.BumpTriageRevision(ctx, findingID); err != nil {
				return fmt.Errorf("finding: updating finding %d: %w", findingID, err)
			}
			if err := recordChange(ctx, q, f.ProductID); err != nil {
				return err
			}
			ended = true
			return insertEvent(ctx, q, findingID, 0, EventRiskAcceptanceExpired, map[string]any{
				"decision_id": decisionID, "expires_at": d.ExpiresAt.Time.Format(time.RFC3339Nano),
			}, now)
		})
		if !database.IsDeadlock(err) {
			return ended, err
		}
	}
	return false, err
}
