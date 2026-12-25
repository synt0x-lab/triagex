//go:build integration

package access_test

import (
	"errors"
	"io"
	"log/slog"
	"testing"

	"github.com/synt0x-lab/triagex/internal/access"
	"github.com/synt0x-lab/triagex/internal/auth"
	"github.com/synt0x-lab/triagex/internal/auth/oidctest"
	"github.com/synt0x-lab/triagex/internal/authz"
	"github.com/synt0x-lab/triagex/internal/catalog"
	"github.com/synt0x-lab/triagex/internal/config"
	"github.com/synt0x-lab/triagex/internal/platform/database/dbtest"
	"github.com/synt0x-lab/triagex/internal/platform/requestmeta"
)

// ssoEnv is an env whose auth service has single sign-on against a test identity
// provider.
type ssoEnv struct {
	*env
	idp *oidctest.Provider
}

func newSSOEnv(t *testing.T) *ssoEnv {
	t.Helper()
	db := dbtest.OpenMigrated(t)
	idp := oidctest.New(t)
	cfg := config.Default().Auth
	cfg.OIDC.Issuer, cfg.OIDC.ClientID, cfg.OIDC.ClientSecret, cfg.OIDC.AllowHTTP = idp.URL, oidctest.ClientID, oidctest.ClientSecret, true
	authSvc := auth.NewService(auth.Options{
		DB: db, Config: cfg, Logger: slog.New(slog.NewTextHandler(io.Discard, nil)),
		Secrets: dbtest.Secrets(), PublicURL: "https://triagex.test",
	})
	rbac := authz.NewRBAC(access.NewAssignmentSource(db))
	return &ssoEnv{env: &env{
		db:         db,
		auth:       authSvc,
		access:     access.NewService(access.Options{DB: db, Auth: authSvc, Authorizer: rbac}),
		system:     access.NewService(access.Options{DB: db, Auth: authSvc, Authorizer: authz.System{}}),
		catalog:    catalog.NewService(catalog.Options{DB: db, Authorizer: rbac}),
		sysCatalog: catalog.NewService(catalog.Options{DB: db, Authorizer: authz.System{}}),
		ctx:        requestmeta.With(t.Context(), requestmeta.Meta{RequestID: "req-1", ClientIP: "192.0.2.1"}),
	}, idp: idp}
}

// ssoLogin logs a person in through the identity provider and returns their user ID.
func (e *ssoEnv) ssoLogin(t *testing.T, sub string, groups ...string) int64 {
	t.Helper()
	return e.ssoSession(t, sub, groups...).Principal.UserID
}

// ssoSession logs a person in through the identity provider and returns the session.
func (e *ssoEnv) ssoSession(t *testing.T, sub string, groups ...string) auth.Session {
	t.Helper()
	e.idp.LoginAs(sub, map[string]any{"preferred_username": sub, "groups": groups})
	start, err := e.auth.StartSSO(e.ctx, "/")
	if err != nil {
		t.Fatal(err)
	}
	code, state := e.idp.Authorize(t, start.URL)
	res, err := e.auth.CompleteSSO(e.ctx, auth.SSOCallback{Token: start.Token, State: state, Code: code})
	if err != nil {
		t.Fatalf("SSO login of %s: %v", sub, err)
	}
	return res.Session
}

// roles returns the sources of the role assignments of a user by "role@scope type".
func (e *ssoEnv) roles(t *testing.T, userID int64) map[string]string {
	t.Helper()
	page, err := e.system.ListAssignments(e.ctx, access.AssignmentListOptions{UserID: userID, Limit: 100})
	if err != nil {
		t.Fatal(err)
	}
	out := map[string]string{}
	for i := range page.Items {
		a := &page.Items[i]
		out[string(a.Role)+"@"+string(a.Scope.Type)] = a.Source
	}
	return out
}

func TestGroupMappings(t *testing.T) {
	t.Parallel()
	e := newSSOEnv(t)
	adminID, admin := e.user(t, "admin")
	e.grant(t, adminID, authz.RoleInstanceAdmin, authz.GlobalScope)
	_, nobody := e.user(t, "nobody")
	team := e.team(t, "payments")

	// Only user.manage in the global scope; groups never make administrators.
	if _, err := e.access.ListGroupMappings(nobody); !errors.Is(err, authz.ErrForbidden) {
		t.Errorf("ListGroupMappings() without user.manage error = %v", err)
	}
	for _, role := range []authz.Role{authz.RoleInstanceAdmin, authz.RoleServiceAccount} {
		_, err := e.access.CreateGroupMapping(admin, access.GroupMappingInput{Group: "ops", Role: role, Scope: authz.GlobalScope})
		var ve *access.ValidationError
		if !errors.As(err, &ve) || ve.Field != "role" {
			t.Errorf("mapping to %s error = %v, want a validation error of role", role, err)
		}
	}
	if _, err := e.access.CreateGroupMapping(admin, access.GroupMappingInput{Group: "bad\ngroup", Role: authz.RoleTeamViewer, Scope: authz.TeamScope(team.ID)}); err == nil {
		t.Error("a group name with a line break was accepted")
	}

	member, err := e.access.CreateGroupMapping(admin, access.GroupMappingInput{Group: "pay-dev", Role: authz.RoleTeamMember, Scope: authz.TeamScope(team.ID)})
	if err != nil {
		t.Fatal(err)
	}
	if member.Team == nil || member.Team.ID != team.ID {
		t.Errorf("created mapping = %+v", member)
	}
	_, err = e.access.CreateGroupMapping(admin, access.GroupMappingInput{Group: "pay-dev", Role: authz.RoleTeamMember, Scope: authz.TeamScope(team.ID)})
	wantConflict(t, err, access.ReasonMappingExists)
	viewer, err := e.access.CreateGroupMapping(admin, access.GroupMappingInput{Group: "pay-dev", Role: authz.RoleTeamViewer, Scope: authz.TeamScope(team.ID)})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := e.access.CreateGroupMapping(admin, access.GroupMappingInput{Group: "readers", Role: authz.RoleTeamViewer, Scope: authz.TeamScope(team.ID)}); err != nil {
		t.Fatal(err)
	}

	carol := e.ssoLogin(t, "carol", "pay-dev")
	dave := e.ssoLogin(t, "dave", "pay-dev", "readers")
	if got := e.roles(t, carol); got["team_member@team"] != access.SourceOIDC || got["team_viewer@team"] != access.SourceOIDC {
		t.Fatalf("roles of carol = %v", got)
	}
	// Roles of group mappings follow the identity provider, not a revocation by hand.
	page, err := e.system.ListAssignments(e.ctx, access.AssignmentListOptions{UserID: carol, Limit: 10})
	if err != nil {
		t.Fatal(err)
	}
	wantConflict(t, e.access.Revoke(admin, page.Items[0].ID), access.ReasonManagedBySSO)

	// Deleting a mapping takes its roles at once, except where another mapping of
	// the holder's groups still gives the role.
	if err := e.access.DeleteGroupMapping(admin, viewer.ID); err != nil {
		t.Fatal(err)
	}
	if got := e.roles(t, carol); len(got) != 1 || got["team_member@team"] != access.SourceOIDC {
		t.Errorf("roles of carol after the viewer mapping was deleted = %v", got)
	}
	if got := e.roles(t, dave); got["team_viewer@team"] != access.SourceOIDC {
		t.Errorf("dave lost team_viewer, which the readers mapping still gives: %v", got)
	}
	if err := e.access.DeleteGroupMapping(admin, viewer.ID); !errors.Is(err, access.ErrNotFound) {
		t.Errorf("deleting a deleted mapping error = %v", err)
	}

	// Deleting the team deletes its mappings (and the roles on it) with it.
	if err := e.sysCatalog.DeleteTeam(e.ctx, team.ID); err != nil {
		t.Fatal(err)
	}
	mappings, err := e.access.ListGroupMappings(admin)
	if err != nil || len(mappings) != 0 {
		t.Errorf("mappings after the team was deleted = %v, %v", mappings, err)
	}
}

func TestLinkingIdentities(t *testing.T) {
	t.Parallel()
	e := newSSOEnv(t)
	adminID, admin := e.user(t, "admin")
	e.grant(t, adminID, authz.RoleInstanceAdmin, authz.GlobalScope)
	bobID, _ := e.user(t, "bob")
	eveID, _ := e.user(t, "eve")
	team := e.team(t, "payments")
	e.grant(t, bobID, authz.RoleTeamOwner, authz.TeamScope(team.ID))
	if _, err := e.access.CreateGroupMapping(admin, access.GroupMappingInput{Group: "pay-dev", Role: authz.RoleTeamMember, Scope: authz.TeamScope(team.ID)}); err != nil {
		t.Fatal(err)
	}

	// A prepared link: the first SSO login uses the account and keeps its roles.
	u, err := e.access.LinkIdentity(admin, bobID, "sub-bob")
	if err != nil {
		t.Fatal(err)
	}
	if u.Admin == nil || u.Admin.Identity == nil || u.Admin.Identity.Subject != "sub-bob" || !u.Admin.Identity.LastLoginAt.IsZero() {
		t.Fatalf("linked user = %+v", u.Admin)
	}
	_, err = e.access.LinkIdentity(admin, bobID, "sub-other")
	wantConflict(t, err, access.ReasonIdentityExists)
	_, err = e.access.LinkIdentity(admin, eveID, "sub-bob")
	wantConflict(t, err, access.ReasonIdentityTaken)
	if got := e.ssoLogin(t, "sub-bob", "pay-dev"); got != bobID {
		t.Fatalf("the SSO login went to user %d, want bob (%d)", got, bobID)
	}
	if got := e.roles(t, bobID); got["team_owner@team"] != access.SourceManual || got["team_member@team"] != access.SourceOIDC {
		t.Errorf("roles of bob = %v", got)
	}

	// The profile of a linked user comes from the identity provider.
	name := "Robert"
	_, err = e.access.UpdateUser(admin, bobID, access.UserPatch{DisplayName: &name})
	wantConflict(t, err, access.ReasonManagedBySSO)

	// A linked person logs in through the identity provider only, and an
	// administrator cannot set their password.
	if _, err := e.auth.Login(e.ctx, "bob", password); !errors.Is(err, auth.ErrInvalidCredentials) {
		t.Errorf("bob's password login error = %v, want invalid credentials", err)
	}
	wantConflict(t, e.access.ResetPassword(admin, bobID, "a-new-long-password-42"), access.ReasonManagedBySSO)

	// Unlinking ends the sessions and the roles of group mappings, not the manual
	// ones, and restores the password login.
	sess := e.ssoSession(t, "sub-bob", "pay-dev")
	_, err = e.access.UnlinkIdentity(admin, adminID)
	wantConflict(t, err, access.ReasonSelf)
	if _, err := e.access.UnlinkIdentity(admin, bobID); err != nil {
		t.Fatal(err)
	}
	if _, err := e.auth.Authenticate(e.ctx, sess.Token); err == nil {
		t.Error("bob's session survived the unlinking")
	}
	if got := e.roles(t, bobID); len(got) != 1 || got["team_owner@team"] != access.SourceManual {
		t.Errorf("roles of bob after unlinking = %v", got)
	}
	if _, err := e.access.UnlinkIdentity(admin, bobID); !errors.Is(err, access.ErrNotFound) {
		t.Errorf("unlinking again error = %v", err)
	}
	if _, err := e.auth.Login(e.ctx, "bob", password); err != nil {
		t.Errorf("bob's password login after unlinking error = %v", err)
	}
	if err := e.access.ResetPassword(admin, bobID, "a-new-long-password-42"); err != nil {
		t.Errorf("password reset after unlinking error = %v", err)
	}
}

func TestInactiveSSOAccountsInTheUserList(t *testing.T) {
	t.Parallel()
	e := newSSOEnv(t)
	adminID, admin := e.user(t, "admin")
	e.grant(t, adminID, authz.RoleInstanceAdmin, authz.GlobalScope)
	bobID, _ := e.user(t, "bob")
	carolID, _ := e.user(t, "carol")
	daveID, _ := e.user(t, "dave")
	if _, err := e.access.LinkIdentity(admin, bobID, "sub-bob"); err != nil {
		t.Fatal(err)
	}
	if _, err := e.db.ExecContext(e.ctx, "UPDATE user_identities SET created_at = NOW(6) - INTERVAL 100 DAY WHERE user_id = ?", bobID); err != nil {
		t.Fatal(err)
	}
	if _, err := e.access.LinkIdentity(admin, carolID, "sub-carol"); err != nil {
		t.Fatal(err)
	}
	e.ssoLogin(t, "sub-carol")
	disabled := true
	if _, err := e.access.UpdateUser(admin, daveID, access.UserPatch{Disabled: &disabled}); err != nil {
		t.Fatal(err)
	}
	if n, err := e.auth.DisableInactive(e.ctx); err != nil || n != 1 {
		t.Fatalf("DisableInactive() = %d, %v; want 1 (bob)", n, err)
	}

	all, err := e.access.ListUsers(admin, access.UserListOptions{IncludeDisabled: true, Limit: 50})
	if err != nil {
		t.Fatal(err)
	}
	byName := map[string]access.User{}
	for _, u := range all.Items {
		byName[u.Username] = u
	}
	if a := byName["bob"].Admin; a == nil || a.DisabledReason != "sso_inactive" || a.Identity == nil || !a.Identity.LastLoginAt.IsZero() {
		t.Errorf("bob = %+v", a)
	}
	if a := byName["carol"].Admin; a == nil || a.DisabledReason != "" || a.Identity == nil || a.Identity.LastLoginAt.IsZero() {
		t.Errorf("carol = %+v", a)
	}
	if a := byName["dave"].Admin; a == nil || a.DisabledReason != "manual" || a.Identity != nil {
		t.Errorf("dave = %+v", a)
	}

	inactive, err := e.access.ListUsers(admin, access.UserListOptions{OnlySSOInactive: true, Limit: 50})
	if err != nil {
		t.Fatal(err)
	}
	if len(inactive.Items) != 1 || inactive.Items[0].ID != bobID {
		t.Errorf("inactive list = %+v", inactive.Items)
	}

	// An administrator enables bob again: the next run does not disable him at once.
	enabled := false
	if _, err := e.access.UpdateUser(admin, bobID, access.UserPatch{Disabled: &enabled}); err != nil {
		t.Fatal(err)
	}
	if n, err := e.auth.DisableInactive(e.ctx); err != nil || n != 0 {
		t.Errorf("run after enabling by hand = %d, %v; want 0", n, err)
	}

	// The setting is part of the authentication settings.
	days := 30
	st, err := e.access.UpdateAuthSettings(admin, access.AuthSettings{MFA: auth.MFARequiredForPrivileged, SSOInactiveDays: &days})
	if err != nil || st.SSOInactiveDays == nil || *st.SSOInactiveDays != 30 {
		t.Fatalf("UpdateAuthSettings() = %+v, %v", st, err)
	}
	bad := -1
	_, err = e.access.UpdateAuthSettings(admin, access.AuthSettings{MFA: auth.MFARequiredForPrivileged, SSOInactiveDays: &bad})
	var ve *access.ValidationError
	if !errors.As(err, &ve) || ve.Field != "sso_inactive_days" {
		t.Errorf("UpdateAuthSettings(-1) error = %v", err)
	}
}

func TestSSOSettingsWithoutSingleSignOn(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	adminID, admin := e.user(t, "admin")
	e.grant(t, adminID, authz.RoleInstanceAdmin, authz.GlobalScope)
	bobID, _ := e.user(t, "bob")
	team := e.team(t, "payments")

	_, err := e.access.CreateGroupMapping(admin, access.GroupMappingInput{Group: "g", Role: authz.RoleTeamViewer, Scope: authz.TeamScope(team.ID)})
	wantConflict(t, err, access.ReasonSSODisabled)
	_, err = e.access.LinkIdentity(admin, bobID, "sub")
	wantConflict(t, err, access.ReasonSSODisabled)
	_, err = e.access.UpdateAuthSettings(admin, access.AuthSettings{MFA: auth.MFAOptional, LocalLogin: auth.LocalLoginInstanceAdminsOnly})
	wantConflict(t, err, access.ReasonSSODisabled)
	got, err := e.access.GetAuthSettings(admin)
	if err != nil || got.SSOEnabled || got.LocalLogin != auth.LocalLoginEveryone {
		t.Errorf("GetAuthSettings() = %+v, %v", got, err)
	}
}
