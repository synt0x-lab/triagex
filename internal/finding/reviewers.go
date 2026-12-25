package finding

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"slices"
	"strings"

	"github.com/synt0x-lab/triagex/internal/authz"
	"github.com/synt0x-lab/triagex/internal/finding/db"
)

// ProposalReviewers returns, of the candidates (people with their role
// assignments), those who may approve or reject the pending proposal under its
// product's approval policy, risk-acceptance limits included, ordered by
// ID; none when the proposal is no longer pending. The proposer is never a reviewer.
// It authorizes nothing: the notification dispatcher asks it for people
// it has found, without a caller.
func (s *Service) ProposalReviewers(ctx context.Context, proposalID int64, candidates map[int64][]authz.Assignment) ([]int64, error) {
	q := db.New(s.db)
	items, err := s.proposalsByID(ctx, q, []int64{proposalID})
	if err != nil || len(items) == 0 || items[0].Status != ProposalPending {
		return nil, err
	}
	p := &items[0]
	policy, err := s.policyOf(ctx, q, p.Finding.Product.ID)
	if err != nil {
		return nil, err
	}
	res := authz.Product(p.Finding.Product.TeamID, p.Finding.Product.ID)
	change, level := p.change()
	var out []int64
	for uid, as := range candidates {
		if uid == p.ProposedBy.ID {
			continue
		}
		if policy.approves(capabilitiesOf(as, res), change, level) {
			out = append(out, uid)
		}
	}
	slices.Sort(out)
	return out, nil
}

// capabilitiesOf returns the triage capabilities that assignments grant on res,
// like Service.capabilities for the caller.
func capabilitiesOf(as []authz.Assignment, res authz.Resource) capabilities {
	return capabilities{
		triage:  authz.Allows(as, authz.FindingTriage, res),
		approve: authz.Allows(as, authz.FindingTriageApprove, res),
		propose: authz.Allows(as, authz.FindingTriagePropose, res),
		exceed:  authz.Allows(as, authz.TriagePolicyManage, res),
	}
}

// MentionableUsers returns the people the caller may mention in a comment on the
// finding (finding.comment): the people who can see it, filtered by q.
func (s *Service) MentionableUsers(ctx context.Context, id int64, q string, limit int) ([]UserRef, error) {
	row, err := db.New(s.db).GetFinding(ctx, id)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, fmt.Errorf("finding: reading finding %d: %w", id, err)
	}
	res := authz.Product(row.TeamID, row.ProductID)
	if err := s.authorize(ctx, authz.FindingComment, res); err != nil {
		return nil, err
	}
	if limit <= 0 || limit > 50 {
		limit = 20
	}
	return s.people.ListAssignable(ctx, res, strings.TrimSpace(q), limit)
}
