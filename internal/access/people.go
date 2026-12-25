package access

import (
	"context"
	"database/sql"
	"errors"
	"fmt"

	"github.com/synt0x-lab/triagex/internal/access/db"
	"github.com/synt0x-lab/triagex/internal/authz"
	"github.com/synt0x-lab/triagex/internal/platform/database"
	"github.com/synt0x-lab/triagex/internal/user"
)

// Person is an active person (a human user, not a service account).
type Person struct {
	ID          int64
	Username    string
	DisplayName string
}

// People answers which people hold a permission on a resource, for features that
// pick people, such as assigning findings. It does not authorize the
// caller: the feature asking does.
type People struct {
	q   *db.Queries
	src *AssignmentSource
}

// NewPeople returns People reading from conn.
func NewPeople(conn db.DBTX) *People {
	return &People{q: db.New(conn), src: NewAssignmentSource(conn)}
}

// Has reports whether the user is an active person holding perm on res, decided
// like a request of that user (authz.Allows).
func (p *People) Has(ctx context.Context, userID int64, perm authz.Permission, res authz.Resource) (bool, error) {
	st, err := p.q.GetPersonState(ctx, userID)
	if errors.Is(err, sql.ErrNoRows) {
		return false, nil
	}
	if err != nil {
		return false, fmt.Errorf("access: reading user %d: %w", userID, err)
	}
	if user.Kind(st.Kind) != user.KindHuman || st.DisabledAt.Valid {
		return false, nil
	}
	as, err := p.src.AssignmentsOf(ctx, userID)
	if err != nil {
		return false, err
	}
	return authz.Allows(as, perm, res), nil
}

// With returns up to limit active people holding perm on the product res whose
// username or display name contains q, ordered by display name. perm must be a
// permission tied to scopes (not user.view).
func (p *People) With(ctx context.Context, perm authz.Permission, res authz.Resource, q string, limit int) ([]Person, error) {
	var roles []string
	for _, r := range authz.Roles {
		if r.Has(perm) && !r.Machine() {
			roles = append(roles, string(r))
		}
	}
	if len(roles) == 0 || limit <= 0 {
		return []Person{}, nil
	}
	rows, err := p.q.ListPeopleWithRoles(ctx, db.ListPeopleWithRolesParams{
		Roles:     roles,
		TeamID:    sql.NullInt64{Int64: res.TeamID, Valid: res.TeamID != 0},
		ProductID: sql.NullInt64{Int64: res.ProductID, Valid: res.ProductID != 0},
		Pattern:   database.ContainsPattern(q),
		Limit:     int32(min(limit, 200)),
	})
	if err != nil {
		return nil, fmt.Errorf("access: listing people with %s: %w", perm, err)
	}
	out := make([]Person, 0, len(rows))
	for _, r := range rows {
		out = append(out, Person{ID: r.ID, Username: r.Username, DisplayName: r.DisplayName})
	}
	return out, nil
}
