package authz

import (
	"context"
	"slices"
	"sync"

	"github.com/synt0x-lab/triagex/internal/auth"
)

// Assignment is a role granted to a user in a scope, as needed for decisions.
type Assignment struct {
	ID    int64
	Role  Role
	Scope Scope
	// ProductTeamID is the team of the product of a product-scoped assignment.
	// It lets a product-scoped user see the team that owns the product.
	ProductTeamID int64
}

// AssignmentSource loads the role assignments of a user.
type AssignmentSource interface {
	AssignmentsOf(ctx context.Context, userID int64) ([]Assignment, error)
}

// RBAC is the role-based Authorizer: a caller has a permission on a resource if
// one of their role assignments includes the permission and its scope covers the
// resource. Assignments are read on every request (cached per request with
// WithCache), so grants and revocations take effect immediately.
type RBAC struct {
	src AssignmentSource
}

var _ Authorizer = (*RBAC)(nil)

// NewRBAC returns a role-based authorizer reading assignments from src.
func NewRBAC(src AssignmentSource) *RBAC {
	return &RBAC{src: src}
}

// Authorize implements Authorizer.
func (p *RBAC) Authorize(ctx context.Context, perm Permission, res Resource) error {
	as, err := p.Assignments(ctx)
	if err != nil {
		return err
	}
	if !Allows(as, perm, res) {
		return ErrForbidden
	}
	return nil
}

// Scope implements Authorizer.
func (p *RBAC) Scope(ctx context.Context, perm Permission) (Filter, error) {
	as, err := p.Assignments(ctx)
	if err != nil {
		return Filter{}, err
	}
	return ScopeOf(as, perm), nil
}

// Assignments returns the role assignments of the caller.
func (p *RBAC) Assignments(ctx context.Context) ([]Assignment, error) {
	pr, ok := auth.PrincipalFrom(ctx)
	if !ok {
		return nil, ErrUnauthenticated
	}
	if c, ok := ctx.Value(cacheKey{}).(*cache); ok {
		return c.load(ctx, pr.UserID, p.src)
	}
	return p.src.AssignmentsOf(ctx, pr.UserID)
}

// Privileged reports whether the caller holds a privileged role in any scope
// (Role.Privileged), using the per-request cache like every decision.
func (p *RBAC) Privileged(ctx context.Context) (bool, error) {
	as, err := p.Assignments(ctx)
	if err != nil {
		return false, err
	}
	return Privileged(as), nil
}

// Privileged reports whether one of the assignments is of a privileged role.
func Privileged(as []Assignment) bool {
	for i := range as {
		if as[i].Role.Privileged() {
			return true
		}
	}
	return false
}

// Allows reports whether the assignments grant perm on res.
func Allows(as []Assignment, perm Permission, res Resource) bool {
	for i := range as {
		if as[i].Role.Has(perm) && covers(as[i], perm, res) {
			return true
		}
	}
	return false
}

// covers reports whether the scope of a grants perm on res.
func covers(a Assignment, perm Permission, res Resource) bool {
	if unscoped[perm] {
		return true
	}
	switch a.Scope.Type {
	case ScopeGlobal:
		return true
	case ScopeTeam:
		return res.TeamID != 0 && res.TeamID == a.Scope.ID
	case ScopeProduct:
		if res.ProductID != 0 {
			return res.ProductID == a.Scope.ID
		}
		// Seeing a product includes seeing (the name of) the team that owns it,
		// but no other permission on the team.
		return perm == CatalogView && res.TeamID != 0 && res.TeamID == a.ProductTeamID
	default:
		return false
	}
}

// ScopeOf returns where the assignments grant perm.
func ScopeOf(as []Assignment, perm Permission) Filter {
	var f Filter
	for i := range as {
		a := &as[i]
		if !a.Role.Has(perm) {
			continue
		}
		if unscoped[perm] || a.Scope.Type == ScopeGlobal {
			return Filter{All: true}
		}
		switch a.Scope.Type {
		case ScopeTeam:
			f.TeamIDs = append(f.TeamIDs, a.Scope.ID)
		case ScopeProduct:
			f.ProductIDs = append(f.ProductIDs, a.Scope.ID)
		}
	}
	f.TeamIDs = sortedUnique(f.TeamIDs)
	f.ProductIDs = sortedUnique(f.ProductIDs)
	return f
}

// Grant is a permission in a scope, the expanded form of role assignments that
// clients use to decide which actions to offer.
type Grant struct {
	Permission Permission
	Scope      Scope
}

// Grants expands assignments into the permissions they grant, without duplicates.
// A global grant makes scoped grants of the same permission redundant; they are
// left out.
func Grants(as []Assignment) []Grant {
	global := map[Permission]bool{}
	for i := range as {
		for _, perm := range as[i].Role.Permissions() {
			if unscoped[perm] || as[i].Scope.Type == ScopeGlobal {
				global[perm] = true
			}
		}
	}
	seen := map[Grant]bool{}
	var out []Grant
	for _, perm := range Permissions {
		if global[perm] {
			out = append(out, Grant{Permission: perm, Scope: GlobalScope})
			continue
		}
		for i := range as {
			g := Grant{Permission: perm, Scope: as[i].Scope}
			if as[i].Role.Has(perm) && !seen[g] {
				seen[g] = true
				out = append(out, g)
			}
		}
	}
	return out
}

func sortedUnique(ids []int64) []int64 {
	slices.Sort(ids)
	return slices.Compact(ids)
}

type cacheKey struct{}

// cache holds the assignments of the caller for the duration of a request.
type cache struct {
	mu     sync.Mutex
	userID int64
	loaded bool
	as     []Assignment
}

// WithCache returns a context in which RBAC reads the caller's assignments at
// most once. The HTTP layer installs it per request; a request is short enough
// that changes made during it need not be visible to it.
func WithCache(ctx context.Context) context.Context {
	return context.WithValue(ctx, cacheKey{}, &cache{})
}

func (c *cache) load(ctx context.Context, userID int64, src AssignmentSource) ([]Assignment, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.loaded && c.userID == userID {
		return c.as, nil
	}
	as, err := src.AssignmentsOf(ctx, userID)
	if err != nil {
		return nil, err
	}
	c.userID, c.loaded, c.as = userID, true, as
	return as, nil
}
