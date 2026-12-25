//go:build integration

package httpapi_test

import (
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/synt0x-lab/triagex/internal/access"
	"github.com/synt0x-lab/triagex/internal/auditlog"
	"github.com/synt0x-lab/triagex/internal/auth"
	"github.com/synt0x-lab/triagex/internal/auth/oidctest"
	"github.com/synt0x-lab/triagex/internal/authz"
	"github.com/synt0x-lab/triagex/internal/catalog"
	"github.com/synt0x-lab/triagex/internal/config"
	"github.com/synt0x-lab/triagex/internal/httpapi"
	v1 "github.com/synt0x-lab/triagex/internal/httpapi/v1"
	"github.com/synt0x-lab/triagex/internal/platform/database/dbtest"
)

// TestSingleSignOnEndToEnd drives the production router through an SSO login
// against the test identity provider: an administrator maps a group to a
// team role, a person logs in through the browser redirects and gets the role, the
// administrator's deletion of the mapping takes the role at once, and the person's
// profile and identity are managed by the identity provider.
func TestSingleSignOnEndToEnd(t *testing.T) {
	t.Parallel()
	db := dbtest.OpenMigrated(t)
	ctx := t.Context()
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	idp := oidctest.New(t)
	cfg := config.Default().Auth
	cfg.OIDC.Issuer, cfg.OIDC.ClientID, cfg.OIDC.ClientSecret, cfg.OIDC.AllowHTTP = idp.URL, oidctest.ClientID, oidctest.ClientSecret, true
	cfg.OIDC.ButtonLabel = "Acme login"
	authSvc := auth.NewService(auth.Options{DB: db, Config: cfg, Logger: logger, Secrets: dbtest.Secrets(), PublicURL: "https://triagex.test"})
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
	})
	if err != nil {
		t.Fatal(err)
	}
	team, err := sysCatalog.CreateTeam(ctx, catalog.TeamInput{Slug: "payments", Name: "Payments"})
	if err != nil {
		t.Fatal(err)
	}
	admin, err := authSvc.CreateUser(ctx, auth.NewUser{Username: "admin", DisplayName: "Admin", Password: password})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := system.Grant(ctx, access.AssignmentInput{UserID: admin.ID, Role: authz.RoleInstanceAdmin, Scope: authz.GlobalScope}); err != nil {
		t.Fatal(err)
	}
	if _, err := system.Grant(ctx, access.AssignmentInput{UserID: admin.ID, Role: authz.RoleSecurityLead, Scope: authz.GlobalScope}); err != nil {
		t.Fatal(err)
	}

	call := func(method, path, body string, cookies ...*http.Cookie) *httptest.ResponseRecorder {
		t.Helper()
		req := httptest.NewRequestWithContext(ctx, method, path, strings.NewReader(body))
		if body != "" {
			req.Header.Set("Content-Type", "application/json")
		}
		for _, c := range cookies {
			req.AddCookie(c)
		}
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		return rec
	}
	cookieOf := func(rec *httptest.ResponseRecorder, name string) *http.Cookie {
		for _, c := range rec.Result().Cookies() {
			if c.Name == name {
				return c
			}
		}
		return nil
	}

	// The login page learns about single sign-on without a session.
	if rec := call(http.MethodGet, "/api/v1/auth/config", ""); rec.Code != http.StatusOK ||
		!strings.Contains(rec.Body.String(), `"enabled":true`) || !strings.Contains(rec.Body.String(), "Acme login") {
		t.Fatalf("auth config: %d %s", rec.Code, rec.Body)
	}

	adminLogin := call(http.MethodPost, "/api/v1/auth/login", `{"username":"admin","password":"`+password+`"}`)
	adminSession := cookieOf(adminLogin, "__Host-triagex_session")
	if adminSession == nil {
		t.Fatalf("admin login: %d %s", adminLogin.Code, adminLogin.Body)
	}
	// Instance administrators cannot be made by a group.
	if rec := call(http.MethodPost, "/api/v1/settings/group-mappings", `{"group":"ops","role":"instance_admin","scope_type":"global"}`, adminSession); rec.Code != http.StatusUnprocessableEntity {
		t.Errorf("mapping to instance_admin: %d %s", rec.Code, rec.Body)
	}
	rec := call(http.MethodPost, "/api/v1/settings/group-mappings",
		fmt.Sprintf(`{"group":"pay-dev","role":"team_member","scope_type":"team","scope_id":%d}`, team.ID), adminSession)
	if rec.Code != http.StatusCreated {
		t.Fatalf("create mapping: %d %s", rec.Code, rec.Body)
	}
	var mapping struct{ ID int64 }
	_ = json.Unmarshal(rec.Body.Bytes(), &mapping)

	// The browser: start, identity provider, callback.
	ssoLogin := func(t *testing.T, sub string, claims map[string]any) *httptest.ResponseRecorder {
		t.Helper()
		idp.LoginAs(sub, claims)
		start := call(http.MethodGet, "/api/v1/auth/oidc/start?return_to=%2Ffindings%3Fseverity%3Dcritical", "")
		loginCookie := cookieOf(start, "__Host-triagex_oidc")
		if start.Code != http.StatusFound || loginCookie == nil || !loginCookie.HttpOnly || !loginCookie.Secure || loginCookie.SameSite != http.SameSiteLaxMode {
			t.Fatalf("start: %d, cookie %+v", start.Code, loginCookie)
		}
		code, state := idp.Authorize(t, start.Header().Get("Location"))
		return call(http.MethodGet, "/api/v1/auth/oidc/callback?"+url.Values{"code": {code}, "state": {state}}.Encode(), "", loginCookie)
	}
	cb := ssoLogin(t, "u-carol", map[string]any{"preferred_username": "carol", "email": "carol@example.com", "name": "Carol", "groups": []string{"pay-dev"}})
	session := cookieOf(cb, "__Host-triagex_session")
	if cb.Code != http.StatusFound || cb.Header().Get("Location") != "/findings?severity=critical" || session == nil {
		t.Fatalf("callback: %d to %q, session %v", cb.Code, cb.Header().Get("Location"), session)
	}
	if c := cookieOf(cb, "__Host-triagex_oidc"); c == nil || c.MaxAge >= 0 {
		t.Error("the login cookie was not cleared")
	}
	rec = call(http.MethodGet, "/api/v1/auth/session", "", session)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"sso":true`) ||
		!strings.Contains(rec.Body.String(), fmt.Sprintf(`"permission":"finding.view","scope_type":"team","scope_id":%d`, team.ID)) {
		t.Fatalf("session: %d %s", rec.Code, rec.Body)
	}
	var carol struct {
		User struct{ ID int64 } `json:"user"`
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &carol)

	// The administrator sees where the role comes from and the identity.
	rec = call(http.MethodGet, fmt.Sprintf("/api/v1/role-assignments?user_id=%d", carol.User.ID), "", adminSession)
	if !strings.Contains(rec.Body.String(), `"source":"oidc"`) {
		t.Errorf("assignments of carol: %s", rec.Body)
	}
	rec = call(http.MethodGet, fmt.Sprintf("/api/v1/users/%d", carol.User.ID), "", adminSession)
	if !strings.Contains(rec.Body.String(), `"subject":"u-carol"`) {
		t.Errorf("carol: %s", rec.Body)
	}
	// The profile comes from the identity provider.
	if rec := call(http.MethodPatch, fmt.Sprintf("/api/v1/users/%d", carol.User.ID), `{"email":"other@example.com"}`, adminSession); rec.Code != http.StatusConflict ||
		!strings.Contains(rec.Body.String(), "managed_by_sso") {
		t.Errorf("changing carol's e-mail: %d %s", rec.Code, rec.Body)
	}

	// Deleting the mapping takes the role at once.
	if rec := call(http.MethodDelete, fmt.Sprintf("/api/v1/settings/group-mappings/%d", mapping.ID), "", adminSession); rec.Code != http.StatusNoContent {
		t.Fatalf("delete mapping: %d %s", rec.Code, rec.Body)
	}
	rec = call(http.MethodGet, "/api/v1/auth/session", "", session)
	if strings.Contains(rec.Body.String(), `"finding.view"`) {
		t.Errorf("carol keeps finding.view after the mapping was deleted: %s", rec.Body)
	}

	// A forged state lands on the login page with the reason.
	idp.LoginAs("u-carol", nil)
	start := call(http.MethodGet, "/api/v1/auth/oidc/start", "")
	code, _ := idp.Authorize(t, start.Header().Get("Location"))
	rec = call(http.MethodGet, "/api/v1/auth/oidc/callback?"+url.Values{"code": {code}, "state": {"forged"}}.Encode(), "", cookieOf(start, "__Host-triagex_oidc"))
	if rec.Code != http.StatusFound || rec.Header().Get("Location") != "/login?sso_error=failed" || cookieOf(rec, "__Host-triagex_session") != nil {
		t.Errorf("forged state: %d to %q", rec.Code, rec.Header().Get("Location"))
	}

	// Logout returns the identity provider's logout address.
	rec = call(http.MethodPost, "/api/v1/auth/logout", "", session)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"logout_url":"`+idp.URL+`/logout?`) {
		t.Errorf("logout: %d %s", rec.Code, rec.Body)
	}

	// Unlinking ends the person's sessions; a prepared link logs in to the account.
	again := cookieOf(ssoLogin(t, "u-carol", nil), "__Host-triagex_session")
	if rec := call(http.MethodDelete, fmt.Sprintf("/api/v1/users/%d/identity", carol.User.ID), "", adminSession); rec.Code != http.StatusOK {
		t.Fatalf("unlink: %d %s", rec.Code, rec.Body)
	}
	if rec := call(http.MethodGet, "/api/v1/auth/session", "", again); rec.Code != http.StatusUnauthorized {
		t.Errorf("session after unlinking: %d", rec.Code)
	}
	if rec := call(http.MethodPut, fmt.Sprintf("/api/v1/users/%d/identity", carol.User.ID), `{"subject":"u-carol-2"}`, adminSession); rec.Code != http.StatusOK {
		t.Fatalf("link: %d %s", rec.Code, rec.Body)
	}
	rec = call(http.MethodGet, "/api/v1/auth/session", "", cookieOf(ssoLogin(t, "u-carol-2", nil), "__Host-triagex_session"))
	if !strings.Contains(rec.Body.String(), fmt.Sprintf(`"id":%d`, carol.User.ID)) {
		t.Errorf("login with the prepared link: %s", rec.Body)
	}
}
