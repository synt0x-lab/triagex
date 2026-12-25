//go:build integration

package access_test

import (
	"slices"
	"testing"

	"github.com/synt0x-lab/triagex/internal/access"
	"github.com/synt0x-lab/triagex/internal/authz"
	"github.com/synt0x-lab/triagex/internal/catalog"
)

// TestPeople checks who counts as a person with a permission on a product: active
// humans with a role granting it in a scope covering the product.
func TestPeople(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	teamA, teamB := e.team(t, "a"), e.team(t, "b")
	productA, err := e.sysCatalog.CreateProduct(e.ctx, catalog.ProductInput{TeamID: teamA.ID, Slug: "pa", Name: "PA"})
	if err != nil {
		t.Fatal(err)
	}
	productB, err := e.sysCatalog.CreateProduct(e.ctx, catalog.ProductInput{TeamID: teamB.ID, Slug: "pb", Name: "PB"})
	if err != nil {
		t.Fatal(err)
	}

	lead, _ := e.user(t, "lead")
	e.grant(t, lead, authz.RoleSecurityLead, authz.Scope{Type: authz.ScopeGlobal})
	member, _ := e.user(t, "member")
	e.grant(t, member, authz.RoleTeamMember, authz.Scope{Type: authz.ScopeTeam, ID: teamA.ID})
	viewer, _ := e.user(t, "viewer")
	e.grant(t, viewer, authz.RoleTeamViewer, authz.Scope{Type: authz.ScopeProduct, ID: productA.ID})
	analystB, _ := e.user(t, "analyst")
	e.grant(t, analystB, authz.RoleSecurityAnalyst, authz.Scope{Type: authz.ScopeProduct, ID: productB.ID})
	admin, _ := e.user(t, "admin")
	e.grant(t, admin, authz.RoleInstanceAdmin, authz.Scope{Type: authz.ScopeGlobal})
	disabled, _ := e.user(t, "disabled")
	e.grant(t, disabled, authz.RoleTeamMember, authz.Scope{Type: authz.ScopeTeam, ID: teamA.ID})
	if _, err := e.db.ExecContext(e.ctx, "UPDATE users SET disabled_at = NOW(6) WHERE id = ?", disabled); err != nil {
		t.Fatal(err)
	}
	// A service account given a person's role behind the API's back still is no person.
	res, err := e.db.ExecContext(e.ctx, "INSERT INTO users (username, display_name, kind) VALUES ('ci', 'ci', 'service')")
	if err != nil {
		t.Fatal(err)
	}
	service, _ := res.LastInsertId()
	if _, err := e.db.ExecContext(e.ctx, "INSERT INTO role_assignments (user_id, role, scope_type, team_id) VALUES (?, 'team_member', 'team', ?)",
		service, teamA.ID); err != nil {
		t.Fatal(err)
	}

	people := access.NewPeople(e.db)
	resA := authz.Product(teamA.ID, productA.ID)
	for _, tt := range []struct {
		user int64
		want bool
	}{
		{lead, true},
		{member, true},
		{viewer, true},
		{analystB, false},
		{admin, false},
		{disabled, false},
		{service, false},
		{999999, false},
	} {
		if got, err := people.Has(e.ctx, tt.user, authz.FindingView, resA); err != nil || got != tt.want {
			t.Errorf("Has(%d) = %v, %v, want %v", tt.user, got, err, tt.want)
		}
	}

	names := func(perm authz.Permission, res authz.Resource, q string, limit int) []string {
		t.Helper()
		ps, err := people.With(e.ctx, perm, res, q, limit)
		if err != nil {
			t.Fatal(err)
		}
		out := make([]string, 0, len(ps))
		for _, p := range ps {
			out = append(out, p.Username)
		}
		return out
	}
	for _, tt := range []struct {
		name  string
		perm  authz.Permission
		res   authz.Resource
		q     string
		limit int
		want  []string
	}{
		{"viewers of A", authz.FindingView, resA, "", 20, []string{"lead", "member", "viewer"}},
		{"viewers of B", authz.FindingView, authz.Product(teamB.ID, productB.ID), "", 20, []string{"analyst", "lead"}},
		{"triagers of A", authz.FindingTriage, resA, "", 20, []string{"lead"}},
		{"search", authz.FindingView, resA, "EMB", 20, []string{"member"}},
		{"wildcards are literal", authz.FindingView, resA, "%", 20, []string{}},
		{"limit", authz.FindingView, resA, "", 2, []string{"lead", "member"}},
	} {
		if got := names(tt.perm, tt.res, tt.q, tt.limit); !slices.Equal(got, tt.want) {
			t.Errorf("%s: With() = %v, want %v", tt.name, got, tt.want)
		}
	}
}
