package assign

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"

	"github.com/synt0x-lab/triagex/internal/assign/db"
	"github.com/synt0x-lab/triagex/internal/audit"
	"github.com/synt0x-lab/triagex/internal/auth"
	"github.com/synt0x-lab/triagex/internal/authz"
	"github.com/synt0x-lab/triagex/internal/finding"
	"github.com/synt0x-lab/triagex/internal/platform/database"
	"github.com/synt0x-lab/triagex/internal/platform/jobs"
)

// JobApply applies a product's rules to its open findings without an assignee.
const JobApply = "assign.apply"

// applyBatch is the number of findings decided and written per transaction.
const applyBatch = 500

// applyAttempts: a failed run is repeated from the start, which assigns only what
// is still unassigned.
const applyAttempts = 3

type applyPayload struct {
	ProductID int64 `json:"product_id"`
}

// JobHandlers returns the handlers of the assignment jobs.
func (s *Service) JobHandlers() map[string]jobs.Handler {
	return map[string]jobs.Handler{
		JobApply: {Run: s.runApply, Failed: s.applyFailed},
	}
}

// Apply queues the application of a product's rules to its open findings without an
// assignee (catalog.manage; audited). Only one application of a product runs at a
// time (409 apply_running).
func (s *Service) Apply(ctx context.Context, productID int64) (ProductRules, error) {
	q := db.New(s.db)
	p, err := s.product(ctx, q, productID, authz.CatalogManage)
	if err != nil {
		return ProductRules{}, err
	}
	actor, _ := auth.PrincipalFrom(ctx)
	err = database.InTx(ctx, s.db, func(tx *sql.Tx) error {
		q := db.New(tx)
		locked, err := q.LockProduct(ctx, productID)
		if errors.Is(err, sql.ErrNoRows) {
			return ErrNotFound
		}
		if err != nil {
			return fmt.Errorf("assign: locking product %d: %w", productID, err)
		}
		if locked.TeamID != p.TeamID {
			if _, err := s.product(ctx, q, productID, authz.CatalogManage); err != nil {
				return err
			}
		}
		if locked.ArchivedAt.Valid {
			return &ConflictError{Reason: ReasonArchived}
		}
		state, err := q.GetRunStateForUpdate(ctx, productID)
		switch {
		case errors.Is(err, sql.ErrNoRows):
		case err != nil:
			return fmt.Errorf("assign: reading the run of product %d: %w", productID, err)
		case state == RunQueued || state == RunRunning:
			return &ConflictError{Reason: ReasonApplyRunning}
		}
		if err := q.UpsertQueuedRun(ctx, db.UpsertQueuedRunParams{
			ProductID: productID, RequestedBy: nullID(actor.UserID), RequestedAt: s.now(),
		}); err != nil {
			return fmt.Errorf("assign: queuing the run of product %d: %w", productID, err)
		}
		if _, err := s.queue.Enqueue(ctx, tx, JobApply, applyPayload{ProductID: productID}, jobs.EnqueueOptions{MaxAttempts: applyAttempts}); err != nil {
			return err
		}
		return s.record(ctx, tx, audit.ActionAssignmentRulesApply, productID, nil)
	})
	if err != nil {
		return ProductRules{}, err
	}
	return s.read(ctx, db.New(s.db), p)
}

func (s *Service) runApply(ctx context.Context, job jobs.Job) error {
	var pl applyPayload
	if err := job.Decode(&pl); err != nil {
		return jobs.Permanent(err)
	}
	q := db.New(s.db)
	if err := q.StartRun(ctx, pl.ProductID); err != nil {
		return fmt.Errorf("assign: starting the run of product %d: %w", pl.ProductID, err)
	}
	m, err := s.newMatcher(ctx, s.db, pl.ProductID)
	if errors.Is(err, sql.ErrNoRows) {
		return nil // the product was deleted
	}
	if err != nil {
		return err
	}
	var examined, assigned int
	var after int64
	for {
		candidates, err := s.findings.RuleCandidates(ctx, pl.ProductID, after, applyBatch)
		if err != nil {
			return err
		}
		if len(candidates) == 0 {
			break
		}
		decisions := make([]finding.RuleDecision, 0, len(candidates))
		for i := range candidates {
			c := &candidates[i]
			a, err := m.Assign(ctx, c.AssetID, &c.Location)
			if err != nil {
				return err
			}
			if a.UserID != 0 {
				decisions = append(decisions, finding.RuleDecision{FindingID: c.ID, RuleAssignment: a})
			}
		}
		n, err := s.findings.AssignByRules(ctx, pl.ProductID, decisions)
		if err != nil {
			return err
		}
		examined += len(candidates)
		assigned += n
		after = candidates[len(candidates)-1].ID
		if err := s.progress(ctx, q, pl.ProductID, examined, assigned, m.Summary()); err != nil {
			return err
		}
	}
	if err := s.progress(ctx, q, pl.ProductID, examined, assigned, m.Summary()); err != nil {
		return err
	}
	if err := q.FinishRun(ctx, db.FinishRunParams{State: RunDone, FinishedAt: nullTime(s.now()), ProductID: pl.ProductID}); err != nil {
		return fmt.Errorf("assign: finishing the run of product %d: %w", pl.ProductID, err)
	}
	return nil
}

func (s *Service) progress(ctx context.Context, q *db.Queries, productID int64, examined, assigned int, sum Summary) error {
	raw, err := json.Marshal(sum)
	if err != nil {
		return fmt.Errorf("assign: encoding the run summary: %w", err)
	}
	if err := q.UpdateRunProgress(ctx, db.UpdateRunProgressParams{
		Examined: int32(examined), Assigned: int32(assigned), Skipped: raw, ProductID: productID, //nolint:gosec // G115: findings of one product
	}); err != nil {
		return fmt.Errorf("assign: recording the progress of product %d: %w", productID, err)
	}
	return nil
}

func (s *Service) applyFailed(ctx context.Context, tx *sql.Tx, job jobs.Job, cause error) error {
	var pl applyPayload
	if err := job.Decode(&pl); err != nil {
		return nil //nolint:nilerr // a payload that does not decode names no run
	}
	s.log.ErrorContext(ctx, "applying assignment rules failed", "product_id", pl.ProductID, "error", cause)
	if err := db.New(tx).FinishRun(ctx, db.FinishRunParams{State: RunFailed, FinishedAt: nullTime(s.now()), ProductID: pl.ProductID}); err != nil {
		return fmt.Errorf("assign: recording the failed run of product %d: %w", pl.ProductID, err)
	}
	return nil
}
