package access

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"time"

	"github.com/synt0x-lab/triagex/internal/access/db"
	"github.com/synt0x-lab/triagex/internal/authz"
	"github.com/synt0x-lab/triagex/internal/user"
)

// AssignmentSource reads role assignments for authorization decisions. It
// implements authz.AssignmentSource.
type AssignmentSource struct {
	q *db.Queries
}

var _ authz.AssignmentSource = (*AssignmentSource)(nil)

// NewAssignmentSource returns an AssignmentSource reading from conn.
func NewAssignmentSource(conn db.DBTX) *AssignmentSource {
	return &AssignmentSource{q: db.New(conn)}
}

// AssignmentsOf returns the role assignments of a user.
func (s *AssignmentSource) AssignmentsOf(ctx context.Context, userID int64) ([]authz.Assignment, error) {
	rows, err := s.q.ListAssignmentsOfUser(ctx, userID)
	if err != nil {
		return nil, fmt.Errorf("access: reading role assignments of user %d: %w", userID, err)
	}
	out := make([]authz.Assignment, 0, len(rows))
	for _, r := range rows {
		out = append(out, authz.Assignment{
			ID:            r.ID,
			Role:          authz.Role(r.Role),
			Scope:         authz.Scope{Type: authz.ScopeType(r.ScopeType), ID: r.ScopeID},
			ProductTeamID: r.ProductTeamID,
		})
	}
	return out, nil
}

// assignmentRow is the common shape of the assignment list and get queries.
type assignmentRow db.GetAssignmentRow

func (r assignmentRow) toAssignment() Assignment {
	a := Assignment{
		ID: r.ID,
		User: UserRef{
			ID: r.UserID, Username: r.Username, DisplayName: r.DisplayName, Disabled: r.DisabledAt.Valid,
			ServiceAccount: user.Kind(r.UserKind) == user.KindService,
		},
		Role:      authz.Role(r.Role),
		Scope:     authz.Scope{Type: authz.ScopeType(r.ScopeType), ID: r.ScopeID},
		CreatedAt: r.CreatedAt,
		Source:    r.Source,
	}
	switch a.Scope.Type {
	case authz.ScopeTeam:
		a.Team = &ScopeRef{ID: r.ScopeID, Slug: r.TeamSlug.String, Name: r.TeamName.String, TeamID: r.ScopeID}
	case authz.ScopeProduct:
		a.Product = &ScopeRef{ID: r.ScopeID, Slug: r.ProductSlug.String, Name: r.ProductName.String, TeamID: r.ProductTeamID.Int64}
	}
	return a
}

// resource returns the authorization resource of a scope.
func resource(s authz.Scope, productTeamID int64) authz.Resource {
	switch s.Type {
	case authz.ScopeTeam:
		return authz.Team(s.ID)
	case authz.ScopeProduct:
		return authz.Product(productTeamID, s.ID)
	default:
		return authz.Global
	}
}

// userView returns what the caller may see of an account; admin selects the
// details for user administrators. A lockout that has expired by now is left out.
func userView(a user.Account, admin bool, now time.Time) User {
	u := User{
		ID:          a.ID,
		Username:    a.Username,
		DisplayName: a.DisplayName,
		Email:       a.Email,
		Disabled:    a.Disabled,
	}
	if admin {
		u.Admin = &UserAdminInfo{
			HasPassword:        a.HasPassword,
			PasswordMustChange: a.PasswordMustChange,
			MFAEnrolled:        a.MFAEnrolled,
			LastLoginAt:        a.LastLoginAt,
			CreatedAt:          a.CreatedAt,
			DisabledReason:     a.DisabledReason,
		}
		if a.LockedUntil.After(now) {
			u.Admin.LockedUntil = a.LockedUntil
		}
	}
	return u
}

// readErr maps "no rows" and user.ErrNotFound to ErrNotFound and wraps other errors.
func readErr(err error, what string, id int64) error {
	if errors.Is(err, sql.ErrNoRows) || errors.Is(err, user.ErrNotFound) {
		return ErrNotFound
	}
	return fmt.Errorf("access: reading %s %d: %w", what, id, err)
}
