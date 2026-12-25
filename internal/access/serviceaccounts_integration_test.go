//go:build integration

package access_test

import (
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"strings"
	"testing"
	"time"

	"github.com/synt0x-lab/triagex/internal/access"
	"github.com/synt0x-lab/triagex/internal/audit"
	"github.com/synt0x-lab/triagex/internal/auth"
	"github.com/synt0x-lab/triagex/internal/authz"
	"github.com/synt0x-lab/triagex/internal/catalog"
	"github.com/synt0x-lab/triagex/internal/config"
)

func TestServiceAccountsOfATeam(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	payments := e.team(t, "payments")
	other := e.team(t, "other")
	checkout, err := e.sysCatalog.CreateProduct(e.ctx, catalog.ProductInput{TeamID: payments.ID, Slug: "checkout", Name: "Checkout"})
	if err != nil {
		t.Fatal(err)
	}
	foreign, _ := e.sysCatalog.CreateProduct(e.ctx, catalog.ProductInput{TeamID: other.ID, Slug: "foreign", Name: "Foreign"})
	ownerID, owner := e.user(t, "owner")
	e.grant(t, ownerID, authz.RoleTeamOwner, authz.TeamScope(payments.ID))
	memberID, member := e.user(t, "member")
	e.grant(t, memberID, authz.RoleTeamMember, authz.TeamScope(payments.ID))

	// Team owners create service accounts for their own team only.
	sa, err := e.access.CreateServiceAccount(owner, access.ServiceAccountInput{Username: "Payments-CI", DisplayName: "Payments CI", TeamID: payments.ID})
	if err != nil {
		t.Fatalf("CreateServiceAccount(owner) error = %v", err)
	}
	if sa.Username != "payments-ci" || sa.Team == nil || sa.Team.Slug != "payments" {
		t.Errorf("service account = %+v", sa)
	}
	_, err = e.access.CreateServiceAccount(owner, access.ServiceAccountInput{Username: "other-ci", DisplayName: "X", TeamID: other.ID})
	wantValidation(t, err, "team_id")
	if _, err := e.access.CreateServiceAccount(owner, access.ServiceAccountInput{Username: "global-ci", DisplayName: "X"}); !errors.Is(err, authz.ErrForbidden) {
		t.Errorf("CreateServiceAccount(owner, instance-level) error = %v, want ErrForbidden", err)
	}
	_, err = e.access.CreateServiceAccount(owner, access.ServiceAccountInput{Username: "owner", DisplayName: "Clash", TeamID: payments.ID})
	wantConflict(t, err, access.ReasonUsernameTaken)
	if _, err := e.access.CreateServiceAccount(member, access.ServiceAccountInput{Username: "m-ci", DisplayName: "X", TeamID: payments.ID}); !errors.Is(err, authz.ErrForbidden) {
		t.Errorf("CreateServiceAccount(member) error = %v, want ErrForbidden", err)
	}

	// Only those who manage them see service accounts.
	if list, err := e.access.ListServiceAccounts(owner, access.ServiceAccountListOptions{}); err != nil || len(list.Items) != 1 {
		t.Errorf("ListServiceAccounts(owner) = %+v, %v", list.Items, err)
	}
	if list, _ := e.access.ListServiceAccounts(member, access.ServiceAccountListOptions{}); len(list.Items) != 0 {
		t.Errorf("member sees service accounts: %+v", list.Items)
	}
	if _, err := e.access.GetServiceAccount(member, sa.ID); !errors.Is(err, access.ErrNotFound) {
		t.Errorf("GetServiceAccount(member) error = %v, want ErrNotFound", err)
	}

	// Machine roles only, within the team, granted by the team owner.
	if _, err := e.access.Grant(owner, access.AssignmentInput{UserID: sa.ID, Role: authz.RoleServiceAccount, Scope: authz.ProductScope(checkout.ID)}); err != nil {
		t.Fatalf("Grant(service_account on product) error = %v", err)
	}
	_, err = e.access.Grant(owner, access.AssignmentInput{UserID: sa.ID, Role: authz.RoleTeamMember, Scope: authz.TeamScope(payments.ID)})
	wantValidation(t, err, "role")
	_, err = e.access.Grant(owner, access.AssignmentInput{UserID: memberID, Role: authz.RoleServiceAccount, Scope: authz.TeamScope(payments.ID)})
	wantValidation(t, err, "role")
	_, err = e.system.Grant(e.ctx, access.AssignmentInput{UserID: sa.ID, Role: authz.RoleServiceAccount, Scope: authz.ProductScope(foreign.ID)})
	wantValidation(t, err, "scope_id")
	_, err = e.system.Grant(e.ctx, access.AssignmentInput{UserID: sa.ID, Role: authz.RoleServiceAccount, Scope: authz.GlobalScope})
	wantValidation(t, err, "scope_id")
	if _, err := e.access.Grant(member, access.AssignmentInput{UserID: sa.ID, Role: authz.RoleServiceAccount, Scope: authz.TeamScope(payments.ID)}); !errors.Is(err, authz.ErrForbidden) {
		t.Errorf("Grant(member → service_account) error = %v, want ErrForbidden", err)
	}

	// Service accounts are not people.
	if _, err := e.access.GetUser(owner, sa.ID); !errors.Is(err, access.ErrNotFound) {
		t.Errorf("GetUser(service account) error = %v, want ErrNotFound", err)
	}
	if users, _ := e.system.ListUsers(e.ctx, access.UserListOptions{IncludeDisabled: true}); len(users.Items) != 2 {
		t.Errorf("ListUsers() = %+v, want only the two people", users.Items)
	}
	if err := e.system.ResetPassword(e.ctx, sa.ID, password); !errors.Is(err, access.ErrNotFound) {
		t.Errorf("ResetPassword(service account) error = %v, want ErrNotFound", err)
	}
	if err := e.auth.SetPassword(e.ctx, "payments-ci", password, false); !errors.Is(err, auth.ErrServiceAccount) {
		t.Errorf("SetPassword(service account) error = %v, want ErrServiceAccount", err)
	}
	if _, err := e.auth.Login(e.ctx, "payments-ci", password); !errors.Is(err, auth.ErrInvalidCredentials) {
		t.Errorf("Login(service account) error = %v", err)
	}
	assignments, _ := e.access.ListAssignments(owner, access.AssignmentListOptions{UserID: sa.ID})
	if len(assignments.Items) != 1 || !assignments.Items[0].User.ServiceAccount {
		t.Errorf("assignments of the service account = %+v", assignments.Items)
	}

	// A team with service accounts is not empty.
	if err := e.sysCatalog.DeleteProduct(e.ctx, foreign.ID); err != nil {
		t.Fatal(err)
	}
	if err := e.sysCatalog.DeleteTeam(e.ctx, other.ID); err != nil {
		t.Errorf("DeleteTeam(without service accounts) error = %v", err)
	}
	if err := e.sysCatalog.DeleteProduct(e.ctx, checkout.ID); err != nil {
		t.Fatal(err)
	}
	var ce *catalog.ConflictError
	if err := e.sysCatalog.DeleteTeam(e.ctx, payments.ID); !errors.As(err, &ce) || ce.Reason != catalog.ReasonNotEmpty {
		t.Errorf("DeleteTeam(with service account) error = %v, want not_empty", err)
	}

	// No new service accounts in archived teams.
	if _, err := e.sysCatalog.UpdateTeam(e.ctx, payments.ID, catalog.TeamPatch{Archived: ptr(true)}); err != nil {
		t.Fatal(err)
	}
	_, err = e.access.CreateServiceAccount(owner, access.ServiceAccountInput{Username: "late-ci", DisplayName: "Late", TeamID: payments.ID})
	wantConflict(t, err, access.ReasonScopeArchived)
}

func TestAPITokenLifecycle(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	team := e.team(t, "payments")
	product, _ := e.sysCatalog.CreateProduct(e.ctx, catalog.ProductInput{TeamID: team.ID, Slug: "checkout", Name: "Checkout"})
	ownerID, owner := e.user(t, "owner")
	e.grant(t, ownerID, authz.RoleTeamOwner, authz.TeamScope(team.ID))
	_, outsider := e.user(t, "outsider")

	sa, err := e.access.CreateServiceAccount(owner, access.ServiceAccountInput{Username: "ci", DisplayName: "CI", TeamID: team.ID})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := e.access.Grant(owner, access.AssignmentInput{UserID: sa.ID, Role: authz.RoleServiceAccount, Scope: authz.ProductScope(product.ID)}); err != nil {
		t.Fatal(err)
	}

	now := time.Now()
	_, err = e.access.CreateToken(owner, sa.ID, access.TokenInput{Name: "gha", ExpiresAt: now.Add(time.Minute)})
	wantValidation(t, err, "expires_at")
	_, err = e.access.CreateToken(owner, sa.ID, access.TokenInput{Name: "gha", ExpiresAt: now.AddDate(2, 0, 0)})
	wantValidation(t, err, "expires_at")
	_, err = e.access.CreateToken(owner, sa.ID, access.TokenInput{Name: " ", ExpiresAt: now.AddDate(0, 1, 0)})
	wantValidation(t, err, "name")
	if _, err := e.access.CreateToken(outsider, sa.ID, access.TokenInput{Name: "x", ExpiresAt: now.AddDate(0, 1, 0)}); !errors.Is(err, access.ErrNotFound) {
		t.Errorf("CreateToken(outsider) error = %v, want ErrNotFound", err)
	}

	tok, err := e.access.CreateToken(owner, sa.ID, access.TokenInput{Name: "gha", ExpiresAt: now.AddDate(0, 3, 0)})
	if err != nil {
		t.Fatalf("CreateToken() error = %v", err)
	}
	if len(tok.Secret) != auth.APITokenLength || tok.Hint != tok.Secret[:len(tok.Hint)] || tok.CreatedBy.ID != ownerID {
		t.Errorf("token = %+v", tok)
	}
	_, err = e.access.CreateToken(owner, sa.ID, access.TokenInput{Name: "gha", ExpiresAt: now.AddDate(0, 3, 0)})
	wantConflict(t, err, access.ReasonTokenNameTaken)
	ev := lastEvent(t, e)
	if ev.Action != audit.ActionTokenCreate || ev.ActorUserID != ownerID {
		t.Errorf("token creation event = %+v", ev)
	}
	if strings.Contains(string(ev.Details), tok.Secret[len(tok.Hint):]) {
		t.Error("the audit log contains the token")
	}

	// The token authenticates as the service account, with its roles.
	p, err := e.auth.AuthenticateToken(e.ctx, tok.Secret)
	if err != nil || p.UserID != sa.ID || !p.ServiceAccount || p.TokenID != tok.ID || p.HasSession() {
		t.Fatalf("AuthenticateToken() = %+v, %v", p, err)
	}
	pipeline := auth.WithPrincipal(e.ctx, p)
	if _, err := e.catalog.GetProduct(pipeline, product.ID); err != nil {
		t.Errorf("pipeline cannot see its product: %v", err)
	}
	if _, err := e.catalog.CreateProduct(pipeline, catalog.ProductInput{TeamID: team.ID, Slug: "x", Name: "X"}); !errors.Is(err, catalog.ErrNotFound) && !errors.Is(err, authz.ErrForbidden) {
		t.Errorf("pipeline created a product: %v", err)
	}
	if _, err := e.access.CreateToken(pipeline, sa.ID, access.TokenInput{Name: "more", ExpiresAt: now.AddDate(0, 1, 0)}); !errors.Is(err, access.ErrNotFound) {
		t.Errorf("pipeline created a token for itself: %v", err)
	}
	tokens, err := e.access.ListTokens(owner, sa.ID)
	if err != nil || len(tokens) != 1 || tokens[0].LastUsedAt.IsZero() || tokens[0].LastUsedIP != "192.0.2.1" || tokens[0].CreatedBy.Username != "owner" {
		t.Errorf("ListTokens() = %+v, %v", tokens, err)
	}
	if _, err := e.auth.Logout(pipeline, p); !errors.Is(err, auth.ErrNoSession) {
		t.Errorf("Logout(token) error = %v, want ErrNoSession", err)
	}

	// Disabling suspends the tokens; enabling restores them.
	if _, err := e.access.UpdateServiceAccount(owner, sa.ID, access.ServiceAccountPatch{Disabled: ptr(true)}); err != nil {
		t.Fatal(err)
	}
	if _, err := e.auth.AuthenticateToken(e.ctx, tok.Secret); !errors.Is(err, auth.ErrUnauthenticated) {
		t.Errorf("token of a disabled service account: %v", err)
	}
	if _, err := e.access.UpdateServiceAccount(owner, sa.ID, access.ServiceAccountPatch{Disabled: ptr(false), DisplayName: ptr("CI pipeline")}); err != nil {
		t.Fatal(err)
	}
	if _, err := e.auth.AuthenticateToken(e.ctx, tok.Secret); err != nil {
		t.Errorf("token after enabling: %v", err)
	}

	// Expiry.
	later := auth.NewService(auth.Options{
		DB: e.db, Config: config.Default().Auth, Logger: slog.New(slog.NewTextHandler(io.Discard, nil)),
		Now: func() time.Time { return now.AddDate(0, 3, 1) },
	})
	if _, err := later.AuthenticateToken(e.ctx, tok.Secret); !errors.Is(err, auth.ErrUnauthenticated) {
		t.Errorf("expired token: %v", err)
	}

	// Revocation.
	if err := e.access.RevokeToken(outsider, sa.ID, tok.ID); !errors.Is(err, access.ErrNotFound) {
		t.Errorf("RevokeToken(outsider) error = %v, want ErrNotFound", err)
	}
	if err := e.access.RevokeToken(owner, sa.ID, tok.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := e.auth.AuthenticateToken(e.ctx, tok.Secret); !errors.Is(err, auth.ErrUnauthenticated) {
		t.Errorf("revoked token: %v", err)
	}
	if err := e.access.RevokeToken(owner, sa.ID, tok.ID); !errors.Is(err, access.ErrNotFound) {
		t.Errorf("RevokeToken(again) error = %v, want ErrNotFound", err)
	}

	// Deleting the service account removes its tokens and roles, and says so.
	second, err := e.access.CreateToken(owner, sa.ID, access.TokenInput{Name: "second", ExpiresAt: now.AddDate(0, 1, 0)})
	if err != nil {
		t.Fatal(err)
	}
	if err := e.access.DeleteServiceAccount(owner, sa.ID); err != nil {
		t.Fatalf("DeleteServiceAccount() error = %v", err)
	}
	if _, err := e.auth.AuthenticateToken(e.ctx, second.Secret); !errors.Is(err, auth.ErrUnauthenticated) {
		t.Errorf("token of a deleted service account: %v", err)
	}
	ev = lastEvent(t, e)
	var details map[string]any
	_ = json.Unmarshal(ev.Details, &details)
	if ev.Action != audit.ActionServiceAccountDelete || details["tokens_revoked"] != float64(1) || details["role_assignments_removed"] != float64(1) {
		t.Errorf("deletion event = %+v %v", ev, details)
	}
	if err := e.sysCatalog.DeleteProduct(e.ctx, product.ID); err != nil {
		t.Fatal(err)
	}
	if err := e.sysCatalog.DeleteTeam(e.ctx, team.ID); err != nil {
		t.Errorf("DeleteTeam() after deleting its service account: %v", err)
	}
}

func TestInstanceServiceAccount(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	adminID, admin := e.user(t, "admin")
	e.grant(t, adminID, authz.RoleInstanceAdmin, authz.GlobalScope)
	team := e.team(t, "payments")

	scanner, err := e.access.CreateServiceAccount(admin, access.ServiceAccountInput{Username: "scanner", DisplayName: "Central scanner"})
	if err != nil {
		t.Fatalf("CreateServiceAccount(instance-level) error = %v", err)
	}
	if scanner.Team != nil {
		t.Errorf("instance-level service account has a team: %+v", scanner)
	}
	for _, scope := range []authz.Scope{authz.GlobalScope, authz.TeamScope(team.ID)} {
		if _, err := e.access.Grant(admin, access.AssignmentInput{UserID: scanner.ID, Role: authz.RoleServiceAccount, Scope: scope}); err != nil {
			t.Errorf("Grant(%+v) error = %v", scope, err)
		}
	}
	// Team owners do not see instance-level service accounts.
	ownerID, owner := e.user(t, "owner")
	e.grant(t, ownerID, authz.RoleTeamOwner, authz.TeamScope(team.ID))
	if _, err := e.access.GetServiceAccount(owner, scanner.ID); !errors.Is(err, access.ErrNotFound) {
		t.Errorf("GetServiceAccount(team owner, instance-level) error = %v", err)
	}
	if list, _ := e.access.ListServiceAccounts(admin, access.ServiceAccountListOptions{TeamID: team.ID}); len(list.Items) != 0 {
		t.Errorf("team filter lists instance-level accounts: %+v", list.Items)
	}
}
