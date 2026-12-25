//go:build integration

package httpapi_test

import (
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/synt0x-lab/triagex/internal/access"
	"github.com/synt0x-lab/triagex/internal/auditlog"
	"github.com/synt0x-lab/triagex/internal/auth"
	"github.com/synt0x-lab/triagex/internal/authz"
	"github.com/synt0x-lab/triagex/internal/catalog"
	"github.com/synt0x-lab/triagex/internal/config"
	"github.com/synt0x-lab/triagex/internal/httpapi"
	"github.com/synt0x-lab/triagex/internal/httpapi/middleware"
	v1 "github.com/synt0x-lab/triagex/internal/httpapi/v1"
	"github.com/synt0x-lab/triagex/internal/platform/database/dbtest"
)

const password = "correct horse battery staple"

// TestServiceAccountEndToEnd drives the production router: a team owner logs in,
// creates a service account with a token, and a pipeline uses the token behind a
// trusted reverse proxy. The audit log records the token and the client address.
func TestServiceAccountEndToEnd(t *testing.T) {
	t.Parallel()
	db := dbtest.OpenMigrated(t)
	ctx := t.Context()
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	cfg := config.Default().Auth
	authSvc := auth.NewService(auth.Options{DB: db, Config: cfg, Logger: logger})
	rbac := authz.NewRBAC(access.NewAssignmentSource(db))
	system := access.NewService(access.Options{DB: db, Auth: authSvc, Authorizer: authz.System{}})
	sysCatalog := catalog.NewService(catalog.Options{DB: db, Authorizer: authz.System{}})

	h, _, err := httpapi.NewRouter(httpapi.Options{
		Logger:   logger,
		Auth:     authSvc,
		Cookie:   v1.SessionCookie{Secure: true},
		Catalog:  catalog.NewService(catalog.Options{DB: db, Authorizer: rbac}),
		Access:   access.NewService(access.Options{DB: db, Auth: authSvc, Authorizer: rbac}),
		AuditLog: auditlog.NewService(db, rbac),
		ClientIP: middleware.NewClientIP([]netip.Prefix{netip.MustParsePrefix("10.0.0.0/8")}, config.HeaderXForwardedFor),
	})
	if err != nil {
		t.Fatal(err)
	}

	team, err := sysCatalog.CreateTeam(ctx, catalog.TeamInput{Slug: "payments", Name: "Payments"})
	if err != nil {
		t.Fatal(err)
	}
	product, _ := sysCatalog.CreateProduct(ctx, catalog.ProductInput{TeamID: team.ID, Slug: "checkout", Name: "Checkout"})
	for _, u := range []struct {
		name string
		role authz.Role
	}{{"owner", authz.RoleTeamOwner}, {"admin", authz.RoleInstanceAdmin}} {
		created, err := authSvc.CreateUser(ctx, auth.NewUser{Username: u.name, DisplayName: u.name, Password: password})
		if err != nil {
			t.Fatal(err)
		}
		scope := authz.TeamScope(team.ID)
		if u.role == authz.RoleInstanceAdmin {
			scope = authz.GlobalScope
		}
		if _, err := system.Grant(ctx, access.AssignmentInput{UserID: created.ID, Role: u.role, Scope: scope}); err != nil {
			t.Fatal(err)
		}
	}

	call := func(method, path, body string, prepare func(*http.Request)) *httptest.ResponseRecorder {
		t.Helper()
		var r io.Reader = http.NoBody
		if body != "" {
			r = strings.NewReader(body)
		}
		req := httptest.NewRequest(method, httpapi.APIPrefix+path, r)
		req.Header.Set("Content-Type", "application/json")
		if prepare != nil {
			prepare(req)
		}
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		return rec
	}
	login := func(username string) func(*http.Request) {
		rec := call(http.MethodPost, "/auth/login", fmt.Sprintf(`{"username":%q,"password":%q}`, username, password), nil)
		if rec.Code != http.StatusOK {
			t.Fatalf("login %s: %d %s", username, rec.Code, rec.Body)
		}
		cookie := rec.Result().Cookies()[0]
		return func(r *http.Request) { r.AddCookie(cookie) }
	}
	owner := login("owner")

	rec := call(http.MethodPost, "/service-accounts", fmt.Sprintf(`{"username":"payments-ci","display_name":"CI","team_id":%d}`, team.ID), owner)
	if rec.Code != http.StatusCreated {
		t.Fatalf("create service account: %d %s", rec.Code, rec.Body)
	}
	var sa v1.ServiceAccount
	_ = json.Unmarshal(rec.Body.Bytes(), &sa)
	rec = call(http.MethodPost, "/role-assignments",
		fmt.Sprintf(`{"user_id":%d,"role":"service_account","scope_type":"product","scope_id":%d}`, sa.ID, product.ID), owner)
	if rec.Code != http.StatusCreated {
		t.Fatalf("grant: %d %s", rec.Code, rec.Body)
	}
	expires := time.Now().Add(30 * 24 * time.Hour).UTC().Format(time.RFC3339)
	rec = call(http.MethodPost, fmt.Sprintf("/service-accounts/%d/tokens", sa.ID), fmt.Sprintf(`{"name":"gha","expires_at":%q}`, expires), owner)
	if rec.Code != http.StatusCreated {
		t.Fatalf("create token: %d %s", rec.Code, rec.Body)
	}
	var tok v1.CreatedAPIToken
	_ = json.Unmarshal(rec.Body.Bytes(), &tok)
	if !strings.HasPrefix(tok.Token, auth.APITokenPrefix) {
		t.Fatalf("token = %+v", tok)
	}

	// The pipeline, behind a trusted reverse proxy.
	pipeline := func(r *http.Request) {
		r.RemoteAddr = "10.0.0.5:4321"
		r.Header.Set("X-Forwarded-For", "203.0.113.50")
		r.Header.Set("Authorization", "Bearer "+tok.Token)
	}
	rec = call(http.MethodGet, "/auth/session", "", pipeline)
	var info v1.SessionInfo
	_ = json.Unmarshal(rec.Body.Bytes(), &info)
	if rec.Code != http.StatusOK || !info.User.ServiceAccount || info.User.ID != sa.ID {
		t.Fatalf("session with token: %d %s", rec.Code, rec.Body)
	}
	if rec = call(http.MethodGet, fmt.Sprintf("/products/%d", product.ID), "", pipeline); rec.Code != http.StatusOK {
		t.Errorf("product with token: %d %s", rec.Code, rec.Body)
	}
	if rec = call(http.MethodGet, "/users", "", pipeline); rec.Code != http.StatusForbidden {
		t.Errorf("users with token: %d, want 403", rec.Code)
	}
	if rec = call(http.MethodPost, "/auth/logout", "", pipeline); rec.Code != http.StatusForbidden {
		t.Errorf("logout with token: %d, want 403", rec.Code)
	}
	if rec = call(http.MethodGet, "/audit-events", "", pipeline); rec.Code != http.StatusForbidden {
		t.Errorf("audit log with token: %d, want 403", rec.Code)
	}
	if rec = call(http.MethodGet, "/audit-events", "", owner); rec.Code != http.StatusForbidden {
		t.Errorf("audit log as team owner: %d, want 403", rec.Code)
	}

	// The token's last use carries the client address resolved behind the proxy.
	rec = call(http.MethodGet, fmt.Sprintf("/service-accounts/%d/tokens", sa.ID), "", owner)
	var tokens struct{ Items []v1.APIToken }
	_ = json.Unmarshal(rec.Body.Bytes(), &tokens)
	if len(tokens.Items) != 1 || tokens.Items[0].LastUsedIP != "203.0.113.50" || tokens.Items[0].LastUsedAt == nil {
		t.Errorf("tokens = %s", rec.Body)
	}

	// Revoked tokens are rejected at once.
	if rec = call(http.MethodDelete, fmt.Sprintf("/service-accounts/%d/tokens/%d", sa.ID, tok.ID), "", owner); rec.Code != http.StatusNoContent {
		t.Fatalf("revoke: %d %s", rec.Code, rec.Body)
	}
	rec = call(http.MethodGet, "/auth/session", "", pipeline)
	if rec.Code != http.StatusUnauthorized || rec.Header().Get("WWW-Authenticate") == "" {
		t.Errorf("revoked token: %d, WWW-Authenticate %q", rec.Code, rec.Header().Get("WWW-Authenticate"))
	}

	// The administrator reads the audit log.
	admin := login("admin")
	rec = call(http.MethodGet, "/audit-events?category=token", "", admin)
	var events v1.AuditEventList
	_ = json.Unmarshal(rec.Body.Bytes(), &events)
	if rec.Code != http.StatusOK || len(events.Items) != 2 || events.Items[0].Action != "token.revoke" ||
		events.Items[0].Actor.Name != "owner" || events.Items[0].Details["name"] != "gha" {
		t.Errorf("token events: %d %s", rec.Code, rec.Body)
	}
	rec = call(http.MethodGet, "/audit-events?category=nope", "", admin)
	if rec.Code != http.StatusUnprocessableEntity {
		t.Errorf("invalid category: %d", rec.Code)
	}
}
