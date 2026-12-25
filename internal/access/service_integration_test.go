//go:build integration

package access_test

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"sync"
	"testing"

	"github.com/synt0x-lab/triagex/internal/access"
	"github.com/synt0x-lab/triagex/internal/audit"
	"github.com/synt0x-lab/triagex/internal/auth"
	"github.com/synt0x-lab/triagex/internal/authz"
	"github.com/synt0x-lab/triagex/internal/catalog"
	"github.com/synt0x-lab/triagex/internal/config"
	"github.com/synt0x-lab/triagex/internal/platform/database/dbtest"
	"github.com/synt0x-lab/triagex/internal/platform/requestmeta"
)

const password = "correct horse battery staple"

// env wires the services as the server does: RBAC decisions on the stored
// role assignments. system bypasses role checks like the CLI.
type env struct {
	db      *sql.DB
	auth    *auth.Service
	access  *access.Service
	system  *access.Service
	catalog *catalog.Service
	// sysCatalog sets up teams and products without role checks.
	sysCatalog *catalog.Service
	ctx        context.Context
}

func newEnv(t *testing.T) *env {
	t.Helper()
	db := dbtest.OpenMigrated(t)
	authSvc := auth.NewService(auth.Options{DB: db, Config: config.Default().Auth, Logger: slog.New(slog.NewTextHandler(io.Discard, nil))})
	rbac := authz.NewRBAC(access.NewAssignmentSource(db))
	return &env{
		db:         db,
		auth:       authSvc,
		access:     access.NewService(access.Options{DB: db, Auth: authSvc, Authorizer: rbac}),
		system:     access.NewService(access.Options{DB: db, Auth: authSvc, Authorizer: authz.System{}}),
		catalog:    catalog.NewService(catalog.Options{DB: db, Authorizer: rbac}),
		sysCatalog: catalog.NewService(catalog.Options{DB: db, Authorizer: authz.System{}}),
		ctx:        requestmeta.With(t.Context(), requestmeta.Meta{RequestID: "req-1", ClientIP: "192.0.2.1"}),
	}
}

// user creates a user and returns a context in which it is the caller.
func (e *env) user(t *testing.T, username string) (int64, context.Context) {
	t.Helper()
	u, err := e.auth.CreateUser(e.ctx, auth.NewUser{Username: username, DisplayName: username, Password: password})
	if err != nil {
		t.Fatalf("CreateUser(%s) error = %v", username, err)
	}
	return u.ID, auth.WithPrincipal(e.ctx, auth.Principal{UserID: u.ID, Username: u.Username})
}

// grant assigns a role without role checks (like `triagex role grant`).
func (e *env) grant(t *testing.T, userID int64, role authz.Role, scope authz.Scope) access.Assignment {
	t.Helper()
	a, err := e.system.Grant(e.ctx, access.AssignmentInput{UserID: userID, Role: role, Scope: scope})
	if err != nil {
		t.Fatalf("Grant(%d, %s, %+v) error = %v", userID, role, scope, err)
	}
	return a
}

func (e *env) team(t *testing.T, slug string) catalog.Team {
	t.Helper()
	team, err := e.sysCatalog.CreateTeam(e.ctx, catalog.TeamInput{Slug: slug, Name: slug})
	if err != nil {
		t.Fatalf("CreateTeam(%s) error = %v", slug, err)
	}
	return team
}

func wantConflict(t *testing.T, err error, reason string) {
	t.Helper()
	var ce *access.ConflictError
	if !errors.As(err, &ce) || ce.Reason != reason {
		t.Fatalf("error = %v, want conflict %q", err, reason)
	}
}

func wantValidation(t *testing.T, err error, field string) {
	t.Helper()
	var ve *access.ValidationError
	if !errors.As(err, &ve) || ve.Field != field {
		t.Fatalf("error = %v, want validation error on %q", err, field)
	}
}

func TestUserAdministration(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	rootID, root := e.user(t, "root")
	e.grant(t, rootID, authz.RoleInstanceAdmin, authz.GlobalScope)
	_, nobody := e.user(t, "nobody")

	bob, err := e.access.CreateUser(root, auth.NewUser{Username: "Bob", DisplayName: "Bob", Email: "bob@example.com", Password: password})
	if err != nil {
		t.Fatalf("CreateUser() error = %v", err)
	}
	if bob.Username != "bob" || bob.Admin == nil || !bob.Admin.HasPassword {
		t.Errorf("created user = %+v", bob)
	}
	_, err = e.access.CreateUser(root, auth.NewUser{Username: "bob", DisplayName: "Bob 2", Password: password})
	wantConflict(t, err, access.ReasonUsernameTaken)
	_, err = e.access.CreateUser(root, auth.NewUser{Username: "bob2", DisplayName: "Bob 2", Email: "BOB@example.com", Password: password})
	wantConflict(t, err, access.ReasonEmailTaken)

	// Users without a role neither see nor manage users.
	if _, err := e.access.ListUsers(nobody, access.UserListOptions{}); !errors.Is(err, authz.ErrForbidden) {
		t.Errorf("ListUsers(no role) error = %v, want ErrForbidden", err)
	}
	if _, err := e.access.GetUser(nobody, bob.ID); !errors.Is(err, access.ErrNotFound) {
		t.Errorf("GetUser(no role) error = %v, want ErrNotFound", err)
	}
	if _, err := e.access.CreateUser(nobody, auth.NewUser{Username: "eve", DisplayName: "Eve", Password: password}); !errors.Is(err, authz.ErrForbidden) {
		t.Errorf("CreateUser(no role) error = %v, want ErrForbidden", err)
	}

	// Search, pagination, admin details.
	page, err := e.access.ListUsers(root, access.UserListOptions{Query: "o", Limit: 2})
	if err != nil || len(page.Items) != 2 || page.NextCursor == "" || page.Items[0].Username != "bob" {
		t.Fatalf("ListUsers(page 1) = %+v, %v", page, err)
	}
	page, err = e.access.ListUsers(root, access.UserListOptions{Query: "o", Limit: 2, Cursor: page.NextCursor})
	if err != nil || len(page.Items) != 1 || page.Items[0].Username != "root" || page.NextCursor != "" {
		t.Fatalf("ListUsers(page 2) = %+v, %v", page, err)
	}
	if page.Items[0].Admin == nil {
		t.Error("administrator does not see account details")
	}

	// Profile changes are audited with old and new values.
	name, email := "Robert", ""
	updated, err := e.access.UpdateUser(root, bob.ID, access.UserPatch{DisplayName: &name, Email: &email})
	if err != nil || updated.DisplayName != "Robert" || updated.Email != "" {
		t.Fatalf("UpdateUser() = %+v, %v", updated, err)
	}
	ev := lastEvent(t, e)
	if ev.Action != audit.ActionUserUpdate || ev.ActorName != "root" || !json.Valid(ev.Details) {
		t.Errorf("audit event = %+v", ev)
	}
	bad := "not an address"
	_, err = e.access.UpdateUser(root, bob.ID, access.UserPatch{Email: &bad})
	if err == nil {
		t.Error("UpdateUser(invalid e-mail) succeeded")
	}

	// Disabling ends all sessions; administrators cannot disable or reset themselves.
	login, err := e.auth.Login(e.ctx, "bob", password)
	sess := login.Session
	if err != nil {
		t.Fatal(err)
	}
	disabled := true
	if _, err := e.access.UpdateUser(root, bob.ID, access.UserPatch{Disabled: &disabled}); err != nil {
		t.Fatalf("UpdateUser(disable) error = %v", err)
	}
	if _, err := e.auth.Authenticate(e.ctx, sess.Token); !errors.Is(err, auth.ErrUnauthenticated) {
		t.Errorf("session of disabled user still valid: %v", err)
	}
	if lastEvent(t, e).Action != audit.ActionUserDisable {
		t.Error("disabling not audited")
	}
	_, err = e.access.UpdateUser(root, rootID, access.UserPatch{Disabled: &disabled})
	wantConflict(t, err, access.ReasonSelf)
	wantConflict(t, e.access.ResetPassword(root, rootID, "another long password"), access.ReasonSelf)

	// Disabled users are hidden from the list unless requested.
	page, _ = e.access.ListUsers(root, access.UserListOptions{Query: "bob"})
	if len(page.Items) != 0 {
		t.Errorf("disabled user listed by default: %+v", page.Items)
	}
	page, _ = e.access.ListUsers(root, access.UserListOptions{Query: "bob", IncludeDisabled: true})
	if len(page.Items) != 1 || !page.Items[0].Disabled {
		t.Errorf("ListUsers(include disabled) = %+v", page.Items)
	}

	// Re-enabled with a reset password, bob can log in again.
	enabled := false
	if _, err := e.access.UpdateUser(root, bob.ID, access.UserPatch{Disabled: &enabled}); err != nil {
		t.Fatal(err)
	}
	if err := e.access.ResetPassword(root, bob.ID, "a brand new passphrase"); err != nil {
		t.Fatalf("ResetPassword() error = %v", err)
	}
	if _, err := e.auth.Login(e.ctx, "bob", "a brand new passphrase"); err != nil {
		t.Errorf("Login(after reset) error = %v", err)
	}
	if err := e.access.ResetPassword(root, 999999, password); !errors.Is(err, access.ErrNotFound) {
		t.Errorf("ResetPassword(unknown) error = %v, want ErrNotFound", err)
	}
}

func TestLastAdminIsProtected(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	rootID, root := e.user(t, "root")
	rootAdmin := e.grant(t, rootID, authz.RoleInstanceAdmin, authz.GlobalScope)
	carolID, carol := e.user(t, "carol")

	wantConflict(t, e.access.Revoke(root, rootAdmin.ID), access.ReasonLastAdmin)
	// Also the CLI cannot remove the last administrator.
	wantConflict(t, e.system.Revoke(e.ctx, rootAdmin.ID), access.ReasonLastAdmin)

	carolAdmin, err := e.access.Grant(root, access.AssignmentInput{UserID: carolID, Role: authz.RoleInstanceAdmin, Scope: authz.GlobalScope})
	if err != nil {
		t.Fatalf("Grant(admin to carol) error = %v", err)
	}
	disabled := true
	if _, err := e.access.UpdateUser(carol, rootID, access.UserPatch{Disabled: &disabled}); err != nil {
		t.Fatalf("disabling one of two admins: %v", err)
	}
	// root is disabled, so carol is the last active administrator, also for root's
	// (stale) assignment.
	wantConflict(t, e.system.Revoke(e.ctx, carolAdmin.ID), access.ReasonLastAdmin)
	if err := e.system.Revoke(e.ctx, rootAdmin.ID); err != nil {
		t.Errorf("revoking the admin role of a disabled user: %v", err)
	}
}

func TestConcurrentAdminRemoval(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	aliceID, _ := e.user(t, "alice")
	bobID, _ := e.user(t, "bob")
	aliceAdmin := e.grant(t, aliceID, authz.RoleInstanceAdmin, authz.GlobalScope)
	bobAdmin := e.grant(t, bobID, authz.RoleInstanceAdmin, authz.GlobalScope)

	// Both administrator roles are revoked at the same time (through the CLI path,
	// so that only the lock and not the authorization decides). Each revocation
	// alone is allowed; without locking both could succeed and leave the instance
	// without an administrator.
	var wg sync.WaitGroup
	errs := make([]error, 2)
	wg.Go(func() { errs[0] = e.system.Revoke(e.ctx, aliceAdmin.ID) })
	wg.Go(func() { errs[1] = e.system.Revoke(e.ctx, bobAdmin.ID) })
	wg.Wait()

	failed := 0
	for _, err := range errs {
		if err != nil {
			wantConflict(t, err, access.ReasonLastAdmin)
			failed++
		}
	}
	if failed != 1 {
		t.Errorf("errors = %v, want exactly one last_admin conflict", errs)
	}
	left, err := e.system.ListAssignments(e.ctx, access.AssignmentListOptions{})
	if err != nil || len(left.Items) != 1 {
		t.Errorf("assignments left = %+v, %v; want one administrator", left.Items, err)
	}
}

func TestTeamOwnerDelegation(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	leadID, lead := e.user(t, "lead")
	e.grant(t, leadID, authz.RoleSecurityLead, authz.GlobalScope)
	ownerID, owner := e.user(t, "owner")
	devID, dev := e.user(t, "dev")
	_, outsider := e.user(t, "outsider")

	payments, err := e.catalog.CreateTeam(lead, catalog.TeamInput{Slug: "payments", Name: "Payments"})
	if err != nil {
		t.Fatalf("security lead cannot create teams: %v", err)
	}
	other, _ := e.catalog.CreateTeam(lead, catalog.TeamInput{Slug: "other", Name: "Other"})

	// The security lead cannot hand out team roles, only security roles.
	_, err = e.access.Grant(lead, access.AssignmentInput{UserID: ownerID, Role: authz.RoleTeamOwner, Scope: authz.TeamScope(payments.ID)})
	if !errors.Is(err, authz.ErrForbidden) {
		t.Fatalf("Grant(lead → team_owner) error = %v, want ErrForbidden", err)
	}
	e.grant(t, ownerID, authz.RoleTeamOwner, authz.TeamScope(payments.ID))

	// The team owner manages the team's content and members, nothing else.
	if _, err := e.catalog.CreateProduct(owner, catalog.ProductInput{TeamID: payments.ID, Slug: "checkout", Name: "Checkout"}); err != nil {
		t.Errorf("team owner cannot create products: %v", err)
	}
	if _, err := e.catalog.CreateTeam(owner, catalog.TeamInput{Slug: "x", Name: "X"}); !errors.Is(err, authz.ErrForbidden) {
		t.Errorf("CreateTeam(team owner) error = %v, want ErrForbidden", err)
	}
	if _, err := e.catalog.UpdateTeam(owner, payments.ID, catalog.TeamPatch{Name: ptr("Renamed")}); !errors.Is(err, authz.ErrForbidden) {
		t.Errorf("UpdateTeam(team owner) error = %v, want ErrForbidden", err)
	}
	if _, err := e.catalog.GetTeam(owner, other.ID); !errors.Is(err, catalog.ErrNotFound) {
		t.Errorf("GetTeam(other team) error = %v, want ErrNotFound", err)
	}

	member, err := e.access.Grant(owner, access.AssignmentInput{UserID: devID, Role: authz.RoleTeamMember, Scope: authz.TeamScope(payments.ID)})
	if err != nil {
		t.Fatalf("Grant(owner → team_member) error = %v", err)
	}
	_, err = e.access.Grant(owner, access.AssignmentInput{UserID: devID, Role: authz.RoleTeamMember, Scope: authz.TeamScope(payments.ID)})
	wantConflict(t, err, access.ReasonAssignmentExists)
	_, err = e.access.Grant(owner, access.AssignmentInput{UserID: devID, Role: authz.RoleSecurityChampion, Scope: authz.TeamScope(payments.ID)})
	if !errors.Is(err, authz.ErrForbidden) {
		t.Errorf("Grant(owner → champion) error = %v, want ErrForbidden", err)
	}
	// A team the owner cannot see is reported as unknown, not as forbidden.
	_, err = e.access.Grant(owner, access.AssignmentInput{UserID: devID, Role: authz.RoleTeamMember, Scope: authz.TeamScope(other.ID)})
	wantValidation(t, err, "scope_id")
	_, err = e.access.Grant(owner, access.AssignmentInput{UserID: devID, Role: authz.RoleTeamOwner, Scope: authz.ProductScope(1)})
	wantValidation(t, err, "scope_type")
	_, err = e.access.Grant(owner, access.AssignmentInput{UserID: 999999, Role: authz.RoleTeamMember, Scope: authz.TeamScope(payments.ID)})
	wantValidation(t, err, "user_id")

	// Members see who has access to their team, but not global assignments.
	list, err := e.access.ListAssignments(dev, access.AssignmentListOptions{TeamID: payments.ID})
	if err != nil || len(list.Items) != 2 {
		t.Fatalf("ListAssignments(member, team) = %+v, %v; want owner and member", list.Items, err)
	}
	if list.Items[0].Team == nil || list.Items[0].Team.Slug != "payments" {
		t.Errorf("assignment scope = %+v", list.Items[0])
	}
	all, _ := e.access.ListAssignments(dev, access.AssignmentListOptions{})
	for _, a := range all.Items {
		if a.Scope.Type == authz.ScopeGlobal {
			t.Errorf("member sees global assignment %+v", a)
		}
	}
	if none, _ := e.access.ListAssignments(outsider, access.AssignmentListOptions{TeamID: payments.ID}); len(none.Items) != 0 {
		t.Errorf("outsider sees team assignments: %+v", none.Items)
	}
	if err := e.access.Revoke(outsider, member.ID); !errors.Is(err, access.ErrNotFound) {
		t.Errorf("Revoke(outsider) error = %v, want ErrNotFound", err)
	}
	// Members see but cannot change the membership.
	if err := e.access.Revoke(dev, member.ID); !errors.Is(err, authz.ErrForbidden) {
		t.Errorf("Revoke(member, own) error = %v, want ErrForbidden", err)
	}
	if err := e.access.Revoke(owner, member.ID); err != nil {
		t.Errorf("Revoke(owner) error = %v", err)
	}
	if _, err := e.catalog.GetTeam(dev, payments.ID); !errors.Is(err, catalog.ErrNotFound) {
		t.Errorf("revoked member still sees the team: %v", err)
	}

	// Granting oneself a role is marked in the audit log.
	if _, err := e.access.Grant(lead, access.AssignmentInput{UserID: leadID, Role: authz.RoleSecurityAuditor, Scope: authz.GlobalScope}); err != nil {
		t.Fatal(err)
	}
	ev := lastEvent(t, e)
	var details map[string]any
	_ = json.Unmarshal(ev.Details, &details)
	if ev.Action != audit.ActionRoleGrant || details["self"] != true || details["role"] != "security_auditor" {
		t.Errorf("self-grant audit event = %+v %v", ev, details)
	}
}

func TestProductScope(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	team := e.team(t, "payments")
	viewerID, viewer := e.user(t, "viewer")

	product, err := e.sysCatalog.CreateProduct(e.ctx, catalog.ProductInput{TeamID: team.ID, Slug: "checkout", Name: "Checkout"})
	if err != nil {
		t.Fatal(err)
	}
	sibling, _ := e.sysCatalog.CreateProduct(e.ctx, catalog.ProductInput{TeamID: team.ID, Slug: "billing", Name: "Billing"})
	e.grant(t, viewerID, authz.RoleTeamViewer, authz.ProductScope(product.ID))

	if _, err := e.catalog.GetProduct(viewer, product.ID); err != nil {
		t.Errorf("product viewer cannot see the product: %v", err)
	}
	if _, err := e.catalog.GetProduct(viewer, sibling.ID); !errors.Is(err, catalog.ErrNotFound) {
		t.Errorf("product viewer sees a sibling product: %v", err)
	}
	if _, err := e.catalog.GetTeam(viewer, team.ID); err != nil {
		t.Errorf("product viewer cannot see the owning team: %v", err)
	}
	products, _ := e.catalog.ListProducts(viewer, catalog.ProductListOptions{})
	if len(products.Items) != 1 || products.Items[0].ID != product.ID {
		t.Errorf("ListProducts(product viewer) = %+v", products.Items)
	}
}

func TestScopeLifecycle(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	sysCatalog := e.sysCatalog
	team := e.team(t, "payments")
	product, _ := sysCatalog.CreateProduct(e.ctx, catalog.ProductInput{TeamID: team.ID, Slug: "checkout", Name: "Checkout"})
	userID, _ := e.user(t, "dev")
	e.grant(t, userID, authz.RoleTeamMember, authz.TeamScope(team.ID))
	e.grant(t, userID, authz.RoleTeamViewer, authz.ProductScope(product.ID))

	// No new access to archived objects.
	if _, err := sysCatalog.UpdateTeam(e.ctx, team.ID, catalog.TeamPatch{Archived: ptr(true)}); err != nil {
		t.Fatal(err)
	}
	_, err := e.system.Grant(e.ctx, access.AssignmentInput{UserID: userID, Role: authz.RoleTeamOwner, Scope: authz.TeamScope(team.ID)})
	wantConflict(t, err, access.ReasonScopeArchived)
	_, err = e.system.Grant(e.ctx, access.AssignmentInput{UserID: userID, Role: authz.RoleTeamMember, Scope: authz.ProductScope(product.ID)})
	wantConflict(t, err, access.ReasonScopeArchived)

	// Deleting a product or team removes the assignments on it, and says so.
	if err := sysCatalog.DeleteProduct(e.ctx, product.ID); err != nil {
		t.Fatalf("DeleteProduct() error = %v", err)
	}
	if err := sysCatalog.DeleteTeam(e.ctx, team.ID); err != nil {
		t.Fatalf("DeleteTeam() error = %v", err)
	}
	ev := lastEvent(t, e)
	var details map[string]any
	_ = json.Unmarshal(ev.Details, &details)
	if ev.Action != audit.ActionTeamDelete || details["role_assignments_removed"] != float64(1) {
		t.Errorf("team deletion event = %+v %v", ev, details)
	}
	left, _ := e.system.ListAssignments(e.ctx, access.AssignmentListOptions{UserID: userID})
	if len(left.Items) != 0 {
		t.Errorf("assignments left after deletion: %+v", left.Items)
	}
}

func TestGrants(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	team := e.team(t, "payments")
	id, ctx := e.user(t, "owner")
	e.grant(t, id, authz.RoleTeamOwner, authz.TeamScope(team.ID))

	grants, err := e.access.Grants(ctx)
	if err != nil {
		t.Fatal(err)
	}
	want := map[authz.Grant]bool{
		{Permission: authz.CatalogManage, Scope: authz.TeamScope(team.ID)}:  true,
		{Permission: authz.RoleAssignTeam, Scope: authz.TeamScope(team.ID)}: true,
		{Permission: authz.UserView, Scope: authz.GlobalScope}:              true,
	}
	for _, g := range grants {
		delete(want, g)
	}
	if len(want) != 0 {
		t.Errorf("Grants() = %+v, missing %+v", grants, want)
	}
	if _, err := e.access.Grants(e.ctx); !errors.Is(err, authz.ErrUnauthenticated) {
		t.Errorf("Grants(anonymous) error = %v", err)
	}
}

func lastEvent(t *testing.T, e *env) audit.Entry {
	t.Helper()
	events, err := audit.Recent(e.ctx, e.db, 1)
	if err != nil || len(events) != 1 {
		t.Fatalf("audit.Recent() = %v, %v", events, err)
	}
	return events[0]
}

func ptr[T any](v T) *T { return &v }
