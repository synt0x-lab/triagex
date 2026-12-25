package app

import (
	"context"

	"github.com/synt0x-lab/triagex/internal/access"
	"github.com/synt0x-lab/triagex/internal/authz"
	"github.com/synt0x-lab/triagex/internal/finding"
)

// assignees answers the finding service's questions about assignees (finding.People)
// from the access package, which owns users and role assignments: a finding can be
// assigned to the people who can see it.
type assignees struct {
	people *access.People
}

var _ finding.People = assignees{}

func (a assignees) Assignable(ctx context.Context, userID int64, res authz.Resource) (bool, error) {
	return a.people.Has(ctx, userID, authz.FindingView, res)
}

func (a assignees) ListAssignable(ctx context.Context, res authz.Resource, q string, limit int) ([]finding.UserRef, error) {
	people, err := a.people.With(ctx, authz.FindingView, res, q, limit)
	if err != nil {
		return nil, err
	}
	out := make([]finding.UserRef, 0, len(people))
	for _, p := range people {
		out = append(out, finding.UserRef{ID: p.ID, Username: p.Username, DisplayName: p.DisplayName})
	}
	return out, nil
}
