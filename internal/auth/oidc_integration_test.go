//go:build integration

package auth_test

import (
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/synt0x-lab/triagex/internal/audit"
	"github.com/synt0x-lab/triagex/internal/auth"
	"github.com/synt0x-lab/triagex/internal/auth/oidctest"
	"github.com/synt0x-lab/triagex/internal/config"
	"github.com/synt0x-lab/triagex/internal/platform/database/dbtest"
	"github.com/synt0x-lab/triagex/internal/platform/requestmeta"
)

const publicURL = "https://triagex.test"

type ssoEnv struct {
	*env
	idp *oidctest.Provider
}

// newSSOEnv returns a fresh database, a test identity provider and a service with
// single sign-on configured; adjust changes the configuration.
func newSSOEnv(t *testing.T, adjust func(*config.OIDCConfig)) *ssoEnv {
	t.Helper()
	db := dbtest.OpenMigrated(t)
	clk := &clock{now: time.Date(2026, 12, 6, 9, 0, 0, 0, time.UTC)}
	idp := oidctest.New(t)
	idp.Now = clk.Now
	cfg := config.Default().Auth
	cfg.OIDC.Issuer, cfg.OIDC.ClientID, cfg.OIDC.ClientSecret = idp.URL, oidctest.ClientID, oidctest.ClientSecret
	cfg.OIDC.AllowHTTP = true
	if adjust != nil {
		adjust(&cfg.OIDC)
	}
	svc := auth.NewService(auth.Options{
		DB: db, Config: cfg, Logger: slog.New(slog.NewTextHandler(io.Discard, nil)), Now: clk.Now,
		Secrets: dbtest.Secrets(), PublicURL: publicURL,
	})
	ctx := requestmeta.With(t.Context(), requestmeta.Meta{RequestID: "req-1", ClientIP: "192.0.2.10", UserAgent: "test"})
	return &ssoEnv{env: &env{db: db, svc: svc, clock: clk, ctx: ctx}, idp: idp}
}

// login runs a whole SSO login for the person of idp.LoginAs.
func (e *ssoEnv) login(t *testing.T) (auth.SSOResult, error) {
	t.Helper()
	start, err := e.svc.StartSSO(e.ctx, "/findings?severity=critical")
	if err != nil {
		t.Fatalf("StartSSO() error = %v", err)
	}
	code, state := e.idp.Authorize(t, start.URL)
	return e.svc.CompleteSSO(e.ctx, auth.SSOCallback{Token: start.Token, State: state, Code: code})
}

// detail returns a string detail of an audit event.
func detail(t *testing.T, ev audit.Entry, key string) any {
	t.Helper()
	var d map[string]any
	if err := json.Unmarshal(ev.Details, &d); err != nil {
		t.Fatal(err)
	}
	return d[key]
}

func ssoReason(err error) string {
	var se *auth.SSOError
	if errors.As(err, &se) {
		return se.Reason
	}
	return ""
}

func (e *env) exec(t *testing.T, query string, args ...any) int64 {
	t.Helper()
	res, err := e.db.ExecContext(e.ctx, query, args...)
	if err != nil {
		t.Fatalf("%s: %v", query, err)
	}
	id, _ := res.LastInsertId()
	return id
}

func TestSSOCreatesAnAccountAndASession(t *testing.T) {
	t.Parallel()
	e := newSSOEnv(t, nil)
	if _, err := e.svc.SetMFAPolicy(e.ctx, auth.MFARequiredForAll); err != nil {
		t.Fatal(err)
	}
	e.idp.LoginAs("u-1", map[string]any{
		"preferred_username": "Bob.Builder@Example.com", "email": "Bob@Example.com", "email_verified": true, "name": "Bob Builder",
	})
	res, err := e.login(t)
	if err != nil {
		t.Fatalf("CompleteSSO() error = %v", err)
	}
	if res.ReturnPath != "/findings?severity=critical" {
		t.Errorf("return path = %q", res.ReturnPath)
	}
	p, err := e.svc.Authenticate(e.ctx, res.Session.Token)
	if err != nil {
		t.Fatalf("Authenticate() error = %v", err)
	}
	if p.Username != "bob.builder" || p.DisplayName != "Bob Builder" || !p.SSO() {
		t.Errorf("principal = %+v, sso %v", p, p.SSO())
	}
	// The identity provider is responsible for the second factor of SSO logins.
	if r := p.ResolveMFA(true).Restriction(); r != auth.RestrictionNone {
		t.Errorf("restriction of an SSO session = %q, want none", r)
	}
	if n := e.count(t, "SELECT COUNT(*) FROM users WHERE username = 'bob.builder' AND email = 'bob@example.com' AND password_hash IS NULL"); n != 1 {
		t.Errorf("created accounts = %d", n)
	}
	if ev := e.lastEvent(t); ev.Action != audit.ActionLogin || detail(t, ev, "method") != "oidc" {
		t.Errorf("last event = %s %s", ev.Action, ev.Details)
	}

	// The second login uses the same account and copies a changed profile.
	e.idp.LoginAs("u-1", map[string]any{"preferred_username": "bob", "email": "bob@new.example.com", "name": "Bob B."})
	res2, err := e.login(t)
	if err != nil {
		t.Fatalf("second CompleteSSO() error = %v", err)
	}
	if res2.Session.Principal.UserID != p.UserID {
		t.Errorf("second login user = %d, want %d", res2.Session.Principal.UserID, p.UserID)
	}
	if n := e.count(t, "SELECT COUNT(*) FROM users WHERE id = ? AND email = 'bob@new.example.com' AND display_name = 'Bob B.'", p.UserID); n != 1 {
		t.Error("profile not copied from the identity provider")
	}
}

func TestSSOChecksTheIDToken(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name       string
		adjust     func(*config.OIDCConfig)
		breakToken func(*oidctest.Provider)
		reason     string
	}{
		{name: "other audience", breakToken: func(p *oidctest.Provider) {
			p.MutateNextToken(func(c map[string]any) { c["aud"] = "someone-else" })
		}, reason: auth.SSOFailed},
		{name: "other issuer", breakToken: func(p *oidctest.Provider) {
			p.MutateNextToken(func(c map[string]any) { c["iss"] = "https://evil.example" })
		}, reason: auth.SSOFailed},
		{name: "expired", breakToken: func(p *oidctest.Provider) {
			p.MutateNextToken(func(c map[string]any) { c["exp"] = time.Date(2026, 12, 6, 8, 0, 0, 0, time.UTC).Unix() })
		}, reason: auth.SSOFailed},
		{name: "other nonce", breakToken: func(p *oidctest.Provider) {
			p.MutateNextToken(func(c map[string]any) { c["nonce"] = "replayed" })
		}, reason: auth.SSOFailed},
		{name: "no nonce", breakToken: func(p *oidctest.Provider) {
			p.MutateNextToken(func(c map[string]any) { delete(c, "nonce") })
		}, reason: auth.SSOFailed},
		{name: "unknown key", breakToken: func(p *oidctest.Provider) { p.SignNextTokenWithUnknownKey() }, reason: auth.SSOFailed},
		{name: "no subject", breakToken: func(p *oidctest.Provider) {
			p.MutateNextToken(func(c map[string]any) { delete(c, "sub") })
		}, reason: auth.SSOFailed},
		{name: "groups not a list", breakToken: func(p *oidctest.Provider) {
			p.MutateNextToken(func(c map[string]any) { c["groups"] = map[string]any{"a": 1} })
		}, reason: auth.SSOFailed},
		{name: "required acr missing", adjust: func(c *config.OIDCConfig) { c.RequiredACR = "mfa" }, breakToken: func(p *oidctest.Provider) {
			p.MutateNextToken(func(c map[string]any) { c["acr"] = "pwd" })
		}, reason: auth.SSODenied},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			e := newSSOEnv(t, tt.adjust)
			e.idp.LoginAs("u-1", map[string]any{"email": "x@example.com"})
			tt.breakToken(e.idp)
			_, err := e.login(t)
			if got := ssoReason(err); got != tt.reason {
				t.Fatalf("CompleteSSO() error = %v, want reason %s", err, tt.reason)
			}
			if n := e.count(t, "SELECT COUNT(*) FROM sessions"); n != 0 {
				t.Errorf("sessions = %d, want 0", n)
			}
			if n := e.count(t, "SELECT COUNT(*) FROM users"); n != 0 {
				t.Errorf("accounts = %d, want 0", n)
			}
			if ev := e.lastEvent(t); ev.Action != audit.ActionSSOFailure || detail(t, ev, "reason") != tt.reason {
				t.Errorf("last event = %s %s", ev.Action, ev.Details)
			}
		})
	}
}

func TestSSOAcceptsTheRequiredACR(t *testing.T) {
	t.Parallel()
	e := newSSOEnv(t, func(c *config.OIDCConfig) { c.RequiredACR = "mfa" })
	e.idp.LoginAs("u-1", nil) // the test provider answers acr_values with that acr
	if _, err := e.login(t); err != nil {
		t.Fatalf("CompleteSSO() error = %v", err)
	}
}

func TestSSOBindsTheCallbackToTheBrowser(t *testing.T) {
	t.Parallel()
	e := newSSOEnv(t, nil)
	e.idp.LoginAs("u-1", nil)

	t.Run("other state", func(t *testing.T) {
		start, err := e.svc.StartSSO(e.ctx, "/")
		if err != nil {
			t.Fatal(err)
		}
		code, _ := e.idp.Authorize(t, start.URL)
		_, err = e.svc.CompleteSSO(e.ctx, auth.SSOCallback{Token: start.Token, State: "forged", Code: code})
		if ssoReason(err) != auth.SSOFailed {
			t.Errorf("error = %v, want failed", err)
		}
	})
	t.Run("no cookie", func(t *testing.T) {
		start, _ := e.svc.StartSSO(e.ctx, "/")
		code, state := e.idp.Authorize(t, start.URL)
		_, err := e.svc.CompleteSSO(e.ctx, auth.SSOCallback{State: state, Code: code})
		if ssoReason(err) != auth.SSOExpired {
			t.Errorf("error = %v, want expired", err)
		}
	})
	t.Run("replayed callback", func(t *testing.T) {
		start, _ := e.svc.StartSSO(e.ctx, "/")
		code, state := e.idp.Authorize(t, start.URL)
		cb := auth.SSOCallback{Token: start.Token, State: state, Code: code}
		if _, err := e.svc.CompleteSSO(e.ctx, cb); err != nil {
			t.Fatalf("first callback: %v", err)
		}
		if _, err := e.svc.CompleteSSO(e.ctx, cb); ssoReason(err) != auth.SSOExpired {
			t.Errorf("replay error = %v, want expired", err)
		}
	})
	t.Run("too late", func(t *testing.T) {
		start, _ := e.svc.StartSSO(e.ctx, "/")
		code, state := e.idp.Authorize(t, start.URL)
		e.clock.Advance(11 * time.Minute)
		_, err := e.svc.CompleteSSO(e.ctx, auth.SSOCallback{Token: start.Token, State: state, Code: code})
		if ssoReason(err) != auth.SSOExpired {
			t.Errorf("error = %v, want expired", err)
		}
	})
	t.Run("identity provider error", func(t *testing.T) {
		start, _ := e.svc.StartSSO(e.ctx, "/")
		_, state := e.idp.Authorize(t, start.URL)
		before := e.idp.TokenRequests()
		_, err := e.svc.CompleteSSO(e.ctx, auth.SSOCallback{Token: start.Token, State: state, Error: "access_denied"})
		if ssoReason(err) != auth.SSODenied {
			t.Errorf("error = %v, want denied", err)
		}
		if e.idp.TokenRequests() != before {
			t.Error("the code was redeemed after an error of the identity provider")
		}
	})
}

func TestSSOStartUsesPKCEAndLocalReturnPaths(t *testing.T) {
	t.Parallel()
	e := newSSOEnv(t, func(c *config.OIDCConfig) { c.RequiredACR = "mfa" })
	start, err := e.svc.StartSSO(e.ctx, "https://evil.example/phish")
	if err != nil {
		t.Fatal(err)
	}
	u, err := url.Parse(start.URL)
	if err != nil {
		t.Fatal(err)
	}
	q := u.Query()
	for k, want := range map[string]string{
		"client_id": oidctest.ClientID, "response_type": "code", "code_challenge_method": "S256",
		"redirect_uri": publicURL + auth.CallbackPath, "acr_values": "mfa",
	} {
		if q.Get(k) != want {
			t.Errorf("%s = %q, want %q", k, q.Get(k), want)
		}
	}
	if q.Get("nonce") == "" || q.Get("state") == "" || q.Get("code_challenge") == "" || !strings.Contains(q.Get("scope"), "openid") {
		t.Errorf("authorization request %v lacks nonce, state, challenge or scope", q)
	}
	if n := e.count(t, "SELECT COUNT(*) FROM oidc_logins WHERE return_path = '/'"); n != 1 {
		t.Error("a return path to another site was kept")
	}
	for in, want := range map[string]string{
		"/findings?x=1": "/findings?x=1", "//evil.example": "/", "/\\evil.example": "/", "": "/",
		"javascript:alert(1)": "/", "/a\r\nb": "/",
	} {
		if got := auth.LocalPath(in); got != want {
			t.Errorf("LocalPath(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestSSOLinksExistingAccountsOnlyWhenAllowed(t *testing.T) {
	t.Parallel()
	for _, tt := range []struct {
		name     string
		link     bool
		verified any
		reason   string
	}{
		{name: "linking off", link: false, verified: true, reason: auth.SSOAccountExists},
		{name: "unverified address", link: true, verified: false, reason: auth.SSOAccountExists},
		{name: "verified as string", link: true, verified: "true"},
		{name: "verified", link: true, verified: true},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			e := newSSOEnv(t, func(c *config.OIDCConfig) { c.LinkExistingByEmail = tt.link })
			alice, err := e.svc.CreateUser(e.ctx, auth.NewUser{Username: "alice", DisplayName: "Alice", Email: "alice@example.com", Password: password})
			if err != nil {
				t.Fatal(err)
			}
			e.idp.LoginAs("u-alice", map[string]any{"email": "Alice@example.com", "email_verified": tt.verified})
			res, err := e.login(t)
			if tt.reason != "" {
				if ssoReason(err) != tt.reason {
					t.Fatalf("error = %v, want %s", err, tt.reason)
				}
				if n := e.count(t, "SELECT COUNT(*) FROM user_identities"); n != 0 {
					t.Errorf("identities = %d, want 0", n)
				}
				return
			}
			if err != nil {
				t.Fatalf("CompleteSSO() error = %v", err)
			}
			if res.Session.Principal.UserID != alice.ID {
				t.Errorf("logged in as %d, want alice %d", res.Session.Principal.UserID, alice.ID)
			}
			if n := e.count(t, "SELECT COUNT(*) FROM audit_events WHERE action = 'user.identity_link'"); n != 1 {
				t.Errorf("identity_link events = %d", n)
			}
		})
	}
}

func TestSSOWithoutAccountCreation(t *testing.T) {
	t.Parallel()
	e := newSSOEnv(t, func(c *config.OIDCConfig) { c.CreateAccounts = false })
	e.idp.LoginAs("u-new", map[string]any{"email": "new@example.com"})
	if _, err := e.login(t); ssoReason(err) != auth.SSONotProvisioned {
		t.Fatalf("error = %v, want not_provisioned", err)
	}
	// An identity linked beforehand logs in.
	alice := e.createAlice(t)
	e.exec(t, "INSERT INTO user_identities (user_id, issuer, subject, group_names, created_at) VALUES (?, ?, 'u-alice', '[]', NOW(6))", alice.ID, e.idp.URL)
	e.idp.LoginAs("u-alice", nil)
	res, err := e.login(t)
	if err != nil || res.Session.Principal.UserID != alice.ID {
		t.Fatalf("CompleteSSO() = %+v, %v; want alice", res.Session.Principal, err)
	}
}

func TestSSORefusesDisabledAccounts(t *testing.T) {
	t.Parallel()
	e := newSSOEnv(t, nil)
	e.idp.LoginAs("u-1", nil)
	res, err := e.login(t)
	if err != nil {
		t.Fatal(err)
	}
	e.exec(t, "UPDATE users SET disabled_at = NOW(6) WHERE id = ?", res.Session.Principal.UserID)
	if _, err := e.login(t); ssoReason(err) != auth.SSOAccountDisabled {
		t.Fatalf("error = %v, want disabled", err)
	}
}

func TestSSOSynchronizesRolesFromGroups(t *testing.T) {
	t.Parallel()
	e := newSSOEnv(t, nil)
	team := e.exec(t, "INSERT INTO teams (slug, name) VALUES ('payments', 'Payments')")
	archived := e.exec(t, "INSERT INTO teams (slug, name, archived_at) VALUES ('old', 'Old', NOW(6))")
	e.exec(t, "INSERT INTO oidc_group_mappings (group_name, role, scope_type, team_id) VALUES ('pay-dev', 'team_member', 'team', ?)", team)
	e.exec(t, "INSERT INTO oidc_group_mappings (group_name, role, scope_type, team_id) VALUES ('pay-lead', 'team_owner', 'team', ?)", team)
	e.exec(t, "INSERT INTO oidc_group_mappings (group_name, role, scope_type) VALUES ('sec', 'security_analyst', 'global')")
	e.exec(t, "INSERT INTO oidc_group_mappings (group_name, role, scope_type, team_id) VALUES ('pay-dev', 'team_viewer', 'team', ?)", archived)

	e.idp.LoginAs("u-1", map[string]any{"groups": []string{"pay-dev", "pay-lead", "unmapped"}})
	res, err := e.login(t)
	if err != nil {
		t.Fatal(err)
	}
	uid := res.Session.Principal.UserID
	roles := func() map[string]string {
		rows, err := e.db.QueryContext(e.ctx, "SELECT role, source FROM role_assignments WHERE user_id = ? ORDER BY role", uid)
		if err != nil {
			t.Fatal(err)
		}
		defer rows.Close()
		out := map[string]string{}
		for rows.Next() {
			var r, s string
			if err := rows.Scan(&r, &s); err != nil {
				t.Fatal(err)
			}
			out[r] = s
		}
		if err := rows.Err(); err != nil {
			t.Fatal(err)
		}
		return out
	}
	if got := roles(); len(got) != 2 || got["team_member"] != "oidc" || got["team_owner"] != "oidc" {
		t.Fatalf("roles after the first login = %v", got)
	}
	// A role held by hand is not taken over or removed by the synchronization.
	e.exec(t, "INSERT INTO role_assignments (user_id, role, scope_type) VALUES (?, 'security_analyst', 'global')", uid)

	e.idp.LoginAs("u-1", map[string]any{"groups": []string{"pay-dev", "sec"}})
	if _, err := e.login(t); err != nil {
		t.Fatal(err)
	}
	if got := roles(); len(got) != 2 || got["team_member"] != "oidc" || got["security_analyst"] != "manual" {
		t.Fatalf("roles after the second login = %v", got)
	}
	if n := e.count(t, "SELECT COUNT(*) FROM audit_events WHERE action = 'role.revoke' AND JSON_EXTRACT(details, '$.role') = 'team_owner' AND JSON_EXTRACT(details, '$.source') = 'oidc'"); n != 1 {
		t.Errorf("revocation events = %d, want 1", n)
	}
	if n := e.count(t, "SELECT COUNT(*) FROM audit_events WHERE action = 'role.grant' AND JSON_EXTRACT(details, '$.source') = 'oidc'"); n != 2 {
		t.Errorf("grant events = %d, want 2", n)
	}

	e.idp.LoginAs("u-1", map[string]any{})
	if _, err := e.login(t); err != nil {
		t.Fatal(err)
	}
	if got := roles(); len(got) != 1 || got["security_analyst"] != "manual" {
		t.Fatalf("roles without groups = %v", got)
	}
}

func TestLocalLoginCanBeLimitedToInstanceAdmins(t *testing.T) {
	t.Parallel()
	plain := newEnv(t)
	if _, err := plain.svc.SetLocalLogin(plain.ctx, auth.LocalLoginInstanceAdminsOnly); !errors.Is(err, auth.ErrLocalLoginNeedsSSO) {
		t.Fatalf("SetLocalLogin() without SSO error = %v", err)
	}

	e := newSSOEnv(t, nil)
	alice := e.createAlice(t)
	admin, err := e.svc.CreateUser(e.ctx, auth.NewUser{Username: "root", DisplayName: "Root", Password: password})
	if err != nil {
		t.Fatal(err)
	}
	e.exec(t, "INSERT INTO role_assignments (user_id, role, scope_type) VALUES (?, 'instance_admin', 'global')", admin.ID)
	if changed, err := e.svc.SetLocalLogin(e.ctx, auth.LocalLoginInstanceAdminsOnly); err != nil || !changed {
		t.Fatalf("SetLocalLogin() = %v, %v", changed, err)
	}
	if _, err := e.svc.Login(e.ctx, "alice", password); !errors.Is(err, auth.ErrInvalidCredentials) {
		t.Errorf("alice's password login error = %v, want invalid credentials", err)
	}
	if ev := e.lastEvent(t); detail(t, ev, "reason") != "local_login_disabled" || ev.ActorUserID != alice.ID {
		t.Errorf("last event = %s %s", ev.Action, ev.Details)
	}
	if _, err := e.svc.Login(e.ctx, "root", password); err != nil {
		t.Errorf("administrator's password login error = %v", err)
	}
}

func TestSSOLogoutReturnsTheIdentityProvidersLogout(t *testing.T) {
	t.Parallel()
	e := newSSOEnv(t, nil)
	e.idp.LoginAs("u-1", nil)
	res, err := e.login(t)
	if err != nil {
		t.Fatal(err)
	}
	if n := e.count(t, "SELECT COUNT(*) FROM sessions WHERE auth_method = 'oidc' AND id_token_key_id <> '' AND LENGTH(id_token_ciphertext) > 0"); n != 1 {
		t.Fatal("the ID token hint was not kept encrypted")
	}
	p, err := e.svc.Authenticate(e.ctx, res.Session.Token)
	if err != nil {
		t.Fatal(err)
	}
	next, err := e.svc.Logout(e.ctx, p)
	if err != nil {
		t.Fatal(err)
	}
	u, err := url.Parse(next)
	if err != nil || !strings.HasPrefix(next, e.idp.URL+"/logout?") {
		t.Fatalf("logout URL = %q", next)
	}
	if u.Query().Get("id_token_hint") == "" || u.Query().Get("post_logout_redirect_uri") != publicURL+"/login" {
		t.Errorf("logout URL query = %v", u.Query())
	}

	// Password sessions have none.
	e.createAlice(t)
	lr, err := e.svc.Login(e.ctx, "alice", password)
	if err != nil {
		t.Fatal(err)
	}
	if next, err := e.svc.Logout(e.ctx, lr.Session.Principal); err != nil || next != "" {
		t.Errorf("password session logout = %q, %v", next, err)
	}
}
