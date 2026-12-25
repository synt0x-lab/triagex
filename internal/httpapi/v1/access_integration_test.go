//go:build integration

package v1_test

import (
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"testing"

	"github.com/danielgtaylor/huma/v2"
	"github.com/danielgtaylor/huma/v2/humatest"

	"github.com/synt0x-lab/triagex/internal/access"
	"github.com/synt0x-lab/triagex/internal/auth"
	"github.com/synt0x-lab/triagex/internal/authz"
	"github.com/synt0x-lab/triagex/internal/catalog"
	"github.com/synt0x-lab/triagex/internal/config"
	v1 "github.com/synt0x-lab/triagex/internal/httpapi/v1"
	"github.com/synt0x-lab/triagex/internal/platform/database/dbtest"
)

// accessEnv serves the v1 API with the production authorization policy.
type accessEnv struct {
	deps   v1.Deps
	system *access.Service
	auth   *auth.Service
}

func newAccessEnv(t *testing.T) *accessEnv {
	t.Helper()
	db := dbtest.OpenMigrated(t)
	authSvc := auth.NewService(auth.Options{DB: db, Config: config.Default().Auth, Logger: slog.New(slog.NewTextHandler(io.Discard, nil))})
	rbac := authz.NewRBAC(access.NewAssignmentSource(db))
	return &accessEnv{
		deps: v1.Deps{
			Catalog: catalog.NewService(catalog.Options{DB: db, Authorizer: rbac}),
			Access:  access.NewService(access.Options{DB: db, Auth: authSvc, Authorizer: rbac}),
		},
		system: access.NewService(access.Options{DB: db, Auth: authSvc, Authorizer: authz.System{}}),
		auth:   authSvc,
	}
}

// as returns the API as seen by the logged-in user u.
func (e *accessEnv) as(t *testing.T, u v1.User) humatest.TestAPI {
	t.Helper()
	_, api := humatest.New(t)
	api.UseMiddleware(func(ctx huma.Context, next func(huma.Context)) {
		p := auth.Principal{UserID: u.ID, Username: u.Username, DisplayName: u.DisplayName}
		next(huma.WithContext(ctx, authz.WithCache(auth.WithPrincipal(ctx.Context(), p))))
	})
	v1.Register(api, e.deps)
	return api
}

// user creates a user through the CLI path.
func (e *accessEnv) user(t *testing.T, username string) v1.User {
	t.Helper()
	u, err := e.auth.CreateUser(t.Context(), auth.NewUser{Username: username, DisplayName: username, Password: "correct horse battery staple"})
	if err != nil {
		t.Fatal(err)
	}
	return v1.User{ID: u.ID, Username: u.Username, DisplayName: u.DisplayName}
}

func hasGrant(info v1.SessionInfo, perm, scopeType string, scopeID int64) bool {
	for _, g := range info.User.Permissions {
		if g.Permission == perm && g.ScopeType == scopeType && g.ScopeID == scopeID {
			return true
		}
	}
	return false
}

func TestAccessAPI(t *testing.T) {
	t.Parallel()
	e := newAccessEnv(t)
	rootUser := e.user(t, "root")
	if _, err := e.system.Grant(t.Context(), access.AssignmentInput{UserID: rootUser.ID, Role: authz.RoleInstanceAdmin, Scope: authz.GlobalScope}); err != nil {
		t.Fatal(err)
	}
	root := e.as(t, rootUser)

	// The session lists the permissions of the user.
	resp := root.Get("/auth/session")
	expect(t, resp, http.StatusOK)
	if info := decode[v1.SessionInfo](t, resp.Body.String()); !hasGrant(info, "user.manage", "global", 0) || hasGrant(info, "catalog.manage", "global", 0) {
		t.Errorf("admin session permissions = %+v", info.User.Permissions)
	}

	// Users.
	resp = root.Post("/users", map[string]any{"username": "bob", "display_name": "Bob", "password": "correct horse battery staple"})
	expect(t, resp, http.StatusCreated)
	bob := decode[v1.User](t, resp.Body.String())
	if bob.Admin == nil || !bob.Admin.HasPassword {
		t.Errorf("created user = %+v", bob)
	}
	resp = root.Post("/users", map[string]any{"username": "bob", "display_name": "Bob", "password": "correct horse battery staple"})
	expectReason(t, resp, http.StatusConflict, access.ReasonUsernameTaken, "body.username")
	resp = root.Post("/users", map[string]any{"username": "carol", "display_name": "Carol", "password": "short"})
	expectReason(t, resp, http.StatusUnprocessableEntity, "too_short", "body.password")
	resp = root.Post("/users", map[string]any{"username": "carol", "display_name": "Carol", "email": "nope", "password": "correct horse battery staple"})
	expectReason(t, resp, http.StatusUnprocessableEntity, "invalid", "body.email")

	resp = root.Patch(fmt.Sprintf("/users/%d", rootUser.ID), map[string]any{"disabled": true})
	expectReason(t, resp, http.StatusConflict, access.ReasonSelf, "body.disabled")
	resp = root.Post(fmt.Sprintf("/users/%d/password", bob.ID), map[string]any{"password": "another long passphrase"})
	expect(t, resp, http.StatusNoContent)

	// Roles.
	resp = root.Get("/roles")
	expect(t, resp, http.StatusOK)
	if roles := decode[struct{ Items []v1.RoleInfo }](t, resp.Body.String()); len(roles.Items) != len(authz.Roles) {
		t.Errorf("roles = %+v", roles)
	}

	resp = root.Post("/teams", map[string]any{"slug": "payments", "name": "Payments"})
	expect(t, resp, http.StatusCreated)
	team := decode[v1.Team](t, resp.Body.String())

	grant := map[string]any{"user_id": bob.ID, "role": "team_owner", "scope_type": "team", "scope_id": team.ID}
	resp = root.Post("/role-assignments", grant)
	expect(t, resp, http.StatusCreated)
	assignment := decode[v1.RoleAssignment](t, resp.Body.String())
	if assignment.Team == nil || assignment.Team.Slug != "payments" || assignment.User.Username != "bob" {
		t.Errorf("assignment = %+v", assignment)
	}
	resp = root.Post("/role-assignments", grant)
	expectReason(t, resp, http.StatusConflict, access.ReasonAssignmentExists, "")
	resp = root.Post("/role-assignments", map[string]any{"user_id": bob.ID, "role": "superuser", "scope_type": "global"})
	expect(t, resp, http.StatusUnprocessableEntity) // rejected by the schema
	resp = root.Post("/role-assignments", map[string]any{"user_id": bob.ID, "role": "team_owner", "scope_type": "global"})
	expectReason(t, resp, http.StatusUnprocessableEntity, "invalid", "body.scope_type")

	// Bob, a team owner: sees users without account details, cannot manage them.
	bobAPI := e.as(t, bob)
	resp = bobAPI.Get("/auth/session")
	if info := decode[v1.SessionInfo](t, resp.Body.String()); !hasGrant(info, "catalog.manage", "team", team.ID) || !hasGrant(info, "user.view", "global", 0) {
		t.Errorf("team owner session permissions = %+v", info.User.Permissions)
	}
	resp = bobAPI.Get("/users")
	expect(t, resp, http.StatusOK)
	for _, u := range decode[v1.UserList](t, resp.Body.String()).Items {
		if u.Admin != nil {
			t.Errorf("team owner sees account details of %s", u.Username)
		}
	}
	resp = bobAPI.Post("/users", map[string]any{"username": "eve", "display_name": "Eve", "password": "correct horse battery staple"})
	expect(t, resp, http.StatusForbidden)
	resp = bobAPI.Get(fmt.Sprintf("/role-assignments?team_id=%d", team.ID))
	expect(t, resp, http.StatusOK)
	if list := decode[v1.RoleAssignmentList](t, resp.Body.String()); len(list.Items) != 1 {
		t.Errorf("team assignments = %+v", list.Items)
	}
	resp = bobAPI.Get("/role-assignments")
	for _, a := range decode[v1.RoleAssignmentList](t, resp.Body.String()).Items {
		if a.ScopeType == "global" {
			t.Errorf("team owner sees global assignment %+v", a)
		}
	}
	resp = bobAPI.Post("/products", map[string]any{"team_id": team.ID, "slug": "checkout", "name": "Checkout"})
	expect(t, resp, http.StatusCreated)
	resp = bobAPI.Post("/teams", map[string]any{"slug": "other", "name": "Other"})
	expect(t, resp, http.StatusForbidden)

	// The last instance administrator cannot lose the role.
	resp = root.Get(fmt.Sprintf("/role-assignments?user_id=%d", rootUser.ID))
	own := decode[v1.RoleAssignmentList](t, resp.Body.String())
	if len(own.Items) != 1 {
		t.Fatalf("root assignments = %+v", own.Items)
	}
	resp = root.Delete(fmt.Sprintf("/role-assignments/%d", own.Items[0].ID))
	expectReason(t, resp, http.StatusConflict, access.ReasonLastAdmin, "")

	resp = root.Delete(fmt.Sprintf("/role-assignments/%d", assignment.ID))
	expect(t, resp, http.StatusNoContent)
	resp = bobAPI.Get(fmt.Sprintf("/teams/%d", team.ID))
	expect(t, resp, http.StatusNotFound)
}
