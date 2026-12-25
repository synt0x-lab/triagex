package finding

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"time"

	"github.com/synt0x-lab/triagex/internal/authz"
	"github.com/synt0x-lab/triagex/internal/finding/db"
)

// Bulk actions change up to MaxBulkItems findings with one request. Each
// finding goes through the checks of the single-finding operation in its own triage
// transaction, so a bulk action holds one finding lock at a time and every finding
// gets an outcome of its own.

// MaxBulkItems bounds the findings of one bulk action.
const MaxBulkItems = 500

// BulkOutcome is what a bulk action did with one finding.
type BulkOutcome string

// Bulk outcomes (part of the API contract).
const (
	BulkApplied  BulkOutcome = "applied"
	BulkProposed BulkOutcome = "proposed"
	// BulkUnchanged: the finding already was as requested (an assignee).
	BulkUnchanged BulkOutcome = "unchanged"
	BulkForbidden BulkOutcome = "forbidden"
	// BulkConflict: a stale revision or a pending proposal (Reason, Revision).
	BulkConflict BulkOutcome = "conflict"
	// BulkInvalid: the change is invalid for this finding (Field, Reason), e.g. a
	// risk acceptance beyond the limit for its severity.
	BulkInvalid  BulkOutcome = "invalid"
	BulkNotFound BulkOutcome = "not_found"
)

// BulkOutcomes lists all outcomes.
var BulkOutcomes = []BulkOutcome{BulkApplied, BulkProposed, BulkUnchanged, BulkForbidden, BulkConflict, BulkInvalid, BulkNotFound}

// BulkMode says what a bulk decision does where the caller may not apply it.
type BulkMode string

// Bulk decision modes.
const (
	// BulkModeApply applies where the policy allows it; elsewhere the outcome is
	// forbidden.
	BulkModeApply BulkMode = "apply"
	// BulkModePropose proposes for every finding.
	BulkModePropose BulkMode = "propose"
	// BulkModeAuto applies where allowed and proposes elsewhere.
	BulkModeAuto BulkMode = "auto"
)

// BulkModes lists all modes.
var BulkModes = []BulkMode{BulkModeApply, BulkModePropose, BulkModeAuto}

// BulkItem is a finding of a bulk action and the triage revision the change is
// based on.
type BulkItem struct {
	ID       int64
	Revision int
}

// BulkResult is the outcome of a bulk action for one finding.
type BulkResult struct {
	ID      int64
	Outcome BulkOutcome
	// Reason explains conflicts (a conflict reason) and invalid changes; Field names
	// the invalid input.
	Reason string
	Field  string
	// Revision is the finding's current triage revision of a conflict.
	Revision int
}

// BulkDecision is a decision for many findings: always for all versions, never a
// duplicate (every duplicate needs its own original).
type BulkDecision struct {
	State         TriageState
	Justification string
	ExpiresAt     time.Time
	Mode          BulkMode
}

// BulkDecide applies or proposes a decision for each finding, as Mode says, and
// returns the outcome per finding in the order of items.
func (s *Service) BulkDecide(ctx context.Context, items []BulkItem, d BulkDecision) ([]BulkResult, error) {
	userID, err := actor(ctx)
	if err != nil {
		return nil, err
	}
	ids := make([]int64, len(items))
	for i, it := range items {
		ids[i] = it.ID
	}
	if err := checkBulkIDs(ids, "items"); err != nil {
		return nil, err
	}
	switch {
	case d.Mode != BulkModeApply && d.Mode != BulkModePropose && d.Mode != BulkModeAuto:
		return nil, &ValidationError{Field: "mode", Reason: "must be apply, propose or auto"}
	case d.State == TriageDuplicate:
		return nil, &ValidationError{Field: "state", Reason: "duplicates are decided one at a time"}
	}
	base := DecisionInput{State: d.State, Justification: d.Justification, ExpiresAt: d.ExpiresAt, Scope: ScopeAll}
	if err := base.normalize(s.now()); err != nil {
		return nil, err
	}
	return bulk(ctx, ids, func(i int, id int64) (BulkOutcome, error) {
		in := base
		in.Revision = items[i].Revision
		outcome := BulkApplied
		err := s.triage(ctx, id, triagePerms, &in.Revision, func(tx *sql.Tx, q *db.Queries, f *lockedFinding, now time.Time) (bool, error) {
			g, err := s.governance(ctx, q, f)
			if err != nil {
				return false, err
			}
			propose := d.Mode == BulkModePropose
			if d.Mode == BulkModeAuto {
				propose = g.policy.evaluate(g.caps, decisionChange(in.State), f.level()) == OutcomePropose
			}
			if propose {
				outcome = BulkProposed
				return true, proposeLocked(ctx, tx, q, f, g, &ProposalInput{Kind: ProposalDecision, Decision: in}, userID, now)
			}
			outcome = BulkApplied
			return true, decideLocked(ctx, tx, q, f, g, &in, userID, now)
		})
		return outcome, err
	})
}

// BulkAssign sets (or with userID 0 clears) the assignee of each finding.
func (s *Service) BulkAssign(ctx context.Context, items []BulkItem, userID int64) ([]BulkResult, error) {
	ids := make([]int64, len(items))
	for i, it := range items {
		ids[i] = it.ID
	}
	if err := checkBulkIDs(ids, "items"); err != nil {
		return nil, err
	}
	if userID < 0 {
		return nil, &ValidationError{Field: "user_id", Reason: "must be a user ID"}
	}
	return bulk(ctx, ids, func(i int, id int64) (BulkOutcome, error) {
		changed, err := s.assign(ctx, id, userID, items[i].Revision)
		if !changed {
			return BulkUnchanged, err
		}
		return BulkApplied, err
	})
}

// BulkComment adds the same comment to each finding.
func (s *Service) BulkComment(ctx context.Context, ids []int64, body string) ([]BulkResult, error) {
	if err := checkBulkIDs(ids, "finding_ids"); err != nil {
		return nil, err
	}
	body, err := normalizeComment(body)
	if err != nil {
		return nil, err
	}
	return bulk(ctx, ids, func(_ int, id int64) (BulkOutcome, error) {
		_, err := s.addComment(ctx, id, body, nil)
		return BulkApplied, err
	})
}

// checkBulkIDs checks the findings of a bulk action: 1 to MaxBulkItems distinct IDs.
func checkBulkIDs(ids []int64, field string) error {
	if len(ids) == 0 || len(ids) > MaxBulkItems {
		return &ValidationError{Field: field, Reason: fmt.Sprintf("must list 1 to %d findings", MaxBulkItems)}
	}
	seen := make(map[int64]bool, len(ids))
	for _, id := range ids {
		if id <= 0 {
			return &ValidationError{Field: field, Reason: "finding IDs must be positive"}
		}
		if seen[id] {
			return &ValidationError{Field: field, Reason: fmt.Sprintf("finding %d is listed twice", id)}
		}
		seen[id] = true
	}
	return nil
}

// bulk runs fn for each finding and turns its error into the finding's outcome. An
// error that is not about the finding (the database, a canceled request) stops the
// bulk action; the findings changed before it keep their changes.
func bulk(ctx context.Context, ids []int64, fn func(i int, id int64) (BulkOutcome, error)) ([]BulkResult, error) {
	out := make([]BulkResult, 0, len(ids))
	for i, id := range ids {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		outcome, err := fn(i, id)
		r, err := bulkResult(id, outcome, err)
		if err != nil {
			return nil, fmt.Errorf("finding: bulk action stopped at finding %d of %d: %w", i+1, len(ids), err)
		}
		out = append(out, r)
	}
	return out, nil
}

// bulkResult maps the error of one finding's change to its outcome; errors that are
// not about the finding are returned.
func bulkResult(id int64, ok BulkOutcome, err error) (BulkResult, error) {
	var (
		ce *ConflictError
		ve *ValidationError
	)
	r := BulkResult{ID: id, Outcome: ok}
	switch {
	case err == nil:
	case errors.Is(err, ErrNotFound):
		r.Outcome = BulkNotFound
	case errors.Is(err, authz.ErrForbidden):
		r.Outcome = BulkForbidden
	case errors.As(err, &ce):
		r.Outcome, r.Reason, r.Revision = BulkConflict, ce.Reason, ce.Revision
	case errors.As(err, &ve):
		r.Outcome, r.Field, r.Reason = BulkInvalid, ve.Field, ve.Reason
	default:
		return BulkResult{}, err
	}
	return r, nil
}
