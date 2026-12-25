package httpapi

import (
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/danielgtaylor/huma/v2"

	"github.com/synt0x-lab/triagex/internal/auth"
	v1 "github.com/synt0x-lab/triagex/internal/httpapi/v1"
)

const validToken = "valid-token"

// fakeAuth accepts the password "secret" and the token validToken.
type fakeAuth struct {
	// loggedOut is atomic: parallel subtests log out through one router.
	loggedOut atomic.Bool
}

var alice = auth.Principal{UserID: 7, Username: "alice", DisplayName: "Alice"}

// challengeToken is the login challenge of bob, who has a second factor.
const challengeToken = "challenge-token"

func (f *fakeAuth) Login(_ context.Context, username, password string) (auth.LoginResult, error) {
	switch {
	case password != "secret":
	case username == "alice":
		return auth.LoginResult{Session: auth.Session{Token: validToken, Principal: alice}}, nil
	case username == "bob":
		return auth.LoginResult{Challenge: auth.Challenge{Token: challengeToken, ExpiresAt: time.Now().Add(5 * time.Minute)}}, nil
	}
	return auth.LoginResult{}, auth.ErrInvalidCredentials
}

// CompleteMFA accepts the code 123456 for bob's challenge. The real checks are
// covered by the integration tests of the service.
func (f *fakeAuth) CompleteMFA(_ context.Context, token string, proof auth.Proof) (auth.Session, error) {
	if token != challengeToken || proof.Code != "123456" {
		return auth.Session{}, auth.ErrInvalidCredentials
	}
	return auth.Session{Token: validToken, Principal: alice}, nil
}

func (f *fakeAuth) MFAStatus(context.Context, auth.Principal) (auth.MFAStatus, error) {
	return auth.MFAStatus{}, nil
}

func (f *fakeAuth) StartTOTP(context.Context, auth.Principal, string, auth.Proof) (auth.Enrollment, error) {
	return auth.Enrollment{}, auth.ErrNoSession
}

func (f *fakeAuth) ConfirmTOTP(context.Context, auth.Principal, string) ([]string, error) {
	return nil, auth.ErrNoSession
}

func (f *fakeAuth) RegenerateRecoveryCodes(context.Context, auth.Principal, string, auth.Proof) ([]string, error) {
	return nil, auth.ErrNoSession
}

func (f *fakeAuth) RemoveMFA(context.Context, auth.Principal, string, auth.Proof) error {
	return auth.ErrNoSession
}

func (f *fakeAuth) Logout(context.Context, auth.Principal) (string, error) {
	f.loggedOut.Store(true)
	return "", nil
}

func (f *fakeAuth) SSOEnabled() bool       { return false }
func (f *fakeAuth) SSOButtonLabel() string { return "" }

func (f *fakeAuth) LocalLoginSetting(context.Context) (auth.LocalLogin, error) {
	return auth.LocalLoginEveryone, nil
}

func (f *fakeAuth) StartSSO(context.Context, string) (auth.SSOStart, error) {
	return auth.SSOStart{}, auth.ErrSSODisabled
}

func (f *fakeAuth) CompleteSSO(context.Context, auth.SSOCallback) (auth.SSOResult, error) {
	return auth.SSOResult{}, auth.ErrSSODisabled
}

func (f *fakeAuth) ChangePassword(_ context.Context, _ auth.Principal, current, next string) error {
	switch {
	case current != "secret":
		return auth.ErrInvalidCredentials
	case len(next) < 12:
		return &auth.PasswordPolicyError{Reason: auth.PasswordTooShort, MinLength: 12}
	}
	return nil
}

func (f *fakeAuth) Authenticate(_ context.Context, token string) (auth.Principal, error) {
	if token != validToken {
		return auth.Principal{}, auth.ErrUnauthenticated
	}
	return alice, nil
}

const validAPIToken = "tgx_valid"

// pipeline is the service account authenticated by validAPIToken.
var pipeline = auth.Principal{UserID: 9, Username: "ci", DisplayName: "CI", ServiceAccount: true, TokenID: 42}

func (f *fakeAuth) AuthenticateToken(_ context.Context, token string) (auth.Principal, error) {
	if token != validAPIToken {
		return auth.Principal{}, auth.ErrUnauthenticated
	}
	return pipeline, nil
}

func withBearer(req *http.Request, token string) *http.Request {
	req.Header.Set("Authorization", "Bearer "+token)
	return req
}

func TestAPITokenAuthenticates(t *testing.T) {
	t.Parallel()
	h, _ := newAuthRouter(t, &fakeAuth{})

	rec := serve(h, withBearer(httptest.NewRequest(http.MethodGet, APIPrefix+"/auth/session", http.NoBody), validAPIToken))
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200; body: %s", rec.Code, rec.Body)
	}
	var body v1.SessionInfo
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil || body.User.ID != 9 || !body.User.ServiceAccount {
		t.Errorf("body = %s, err = %v", rec.Body, err)
	}
}

func TestInvalidAPITokenDoesNotFallBackToCookie(t *testing.T) {
	t.Parallel()
	h, _ := newAuthRouter(t, &fakeAuth{})

	for _, header := range []string{"Bearer wrong", "Basic YWxpY2U6c2VjcmV0", "Bearer"} {
		req := withSession(httptest.NewRequest(http.MethodGet, APIPrefix+"/auth/session", http.NoBody), validToken)
		req.Header.Set("Authorization", header)
		rec := serve(h, req)
		if rec.Code != http.StatusUnauthorized {
			t.Errorf("%q: status = %d, want 401", header, rec.Code)
		}
		if got := rec.Header().Get("WWW-Authenticate"); got != invalidTokenChallenge {
			t.Errorf("%q: WWW-Authenticate = %q", header, got)
		}
	}
}

func TestSessionOnlyOperationsRejectAPITokens(t *testing.T) {
	t.Parallel()
	svc := &fakeAuth{}
	h, api := newAuthRouter(t, svc)

	for _, path := range []string{"/auth/logout", "/auth/password"} {
		req := withBearer(httptest.NewRequest(http.MethodPost, APIPrefix+path,
			strings.NewReader(`{"current_password":"secret","new_password":"a long new password"}`)), validAPIToken)
		if rec := serve(h, req); rec.Code != http.StatusForbidden {
			t.Errorf("POST %s with API token: status = %d, want 403", path, rec.Code)
		}
	}
	if svc.loggedOut.Load() {
		t.Error("logout ran for an API token")
	}

	// The description documents that these operations need a session.
	for _, path := range []string{"/auth/logout", "/auth/password"} {
		op := api.OpenAPI().Paths[path].Post
		if !v1.IsSessionOnly(op) || len(op.Security) != 1 || op.Security[0][v1.SessionScheme] == nil {
			t.Errorf("%s: session-only = %v, security = %v", path, v1.IsSessionOnly(op), op.Security)
		}
	}
}

func newAuthRouter(t *testing.T, svc AuthService) (http.Handler, huma.API) {
	t.Helper()
	h, api, err := NewRouter(Options{
		Logger: slog.New(slog.NewTextHandler(io.Discard, nil)),
		Auth:   svc,
		Cookie: v1.SessionCookie{Secure: true},
	})
	if err != nil {
		t.Fatal(err)
	}
	return h, api
}

func serve(h http.Handler, req *http.Request) *httptest.ResponseRecorder {
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	return rec
}

func withSession(req *http.Request, token string) *http.Request {
	req.AddCookie(&http.Cookie{Name: "__Host-triagex_session", Value: token})
	return req
}

// TestEveryOperationRequiresAuthentication walks the whole API description: every
// operation that is not explicitly public must answer 401 without a session. A new
// operation therefore cannot be exposed by accident.
func TestEveryOperationRequiresAuthentication(t *testing.T) {
	t.Parallel()
	h, api := newAuthRouter(t, &fakeAuth{})

	// The SSO operations are opened by the browser before a session exists.
	public := map[string]bool{"login": true, "login-mfa": true, "get-auth-config": true, "sso-start": true, "sso-callback": true}
	checked := 0
	for path, item := range api.OpenAPI().Paths {
		for method, op := range map[string]*huma.Operation{
			http.MethodGet: item.Get, http.MethodPost: item.Post, http.MethodPut: item.Put,
			http.MethodPatch: item.Patch, http.MethodDelete: item.Delete,
		} {
			if op == nil {
				continue
			}
			checked++
			if v1.IsPublic(op) != public[op.OperationID] {
				t.Errorf("%s: public = %v, want %v (update the allowlist deliberately)", op.OperationID, v1.IsPublic(op), public[op.OperationID])
			}
			if public[op.OperationID] {
				continue
			}

			url := APIPrefix + strings.NewReplacer("{", "", "}", "").Replace(path)
			rec := serve(h, httptest.NewRequest(method, url, strings.NewReader("{}")))
			if rec.Code != http.StatusUnauthorized {
				t.Errorf("%s %s without session: status = %d, want 401", method, path, rec.Code)
			}
			rec = serve(h, withBearer(httptest.NewRequest(method, url, strings.NewReader("{}")), "tgx_revoked"))
			if rec.Code != http.StatusUnauthorized {
				t.Errorf("%s %s with an invalid API token: status = %d, want 401", method, path, rec.Code)
			}
		}
	}
	if checked < 4 {
		t.Fatalf("only %d operations found; is the API registered?", checked)
	}
}

func TestLoginSetsHardenedCookie(t *testing.T) {
	t.Parallel()
	h, _ := newAuthRouter(t, &fakeAuth{})

	req := httptest.NewRequest(http.MethodPost, APIPrefix+"/auth/login",
		strings.NewReader(`{"username":"alice","password":"secret"}`))
	req.Header.Set("Content-Type", "application/json")
	rec := serve(h, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200; body: %s", rec.Code, rec.Body)
	}
	cookies := rec.Result().Cookies()
	if len(cookies) != 1 {
		t.Fatalf("got %d cookies, want 1", len(cookies))
	}
	c := cookies[0]
	if c.Name != "__Host-triagex_session" || c.Value != validToken || c.Path != "/" || c.Domain != "" ||
		!c.Secure || !c.HttpOnly || c.SameSite != http.SameSiteLaxMode {
		t.Errorf("cookie = %+v, want __Host- prefixed, Secure, HttpOnly, SameSite=Lax, Path=/", c)
	}

	var body v1.LoginResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil || body.Status != v1.LoginAuthenticated ||
		body.Session == nil || body.Session.User.Username != "alice" {
		t.Errorf("body = %s, err = %v", rec.Body, err)
	}
}

// TestLoginWithFactorSetsOnlyChallengeCookie: a correct password of a user with a
// second factor gives no session, only the hardened challenge cookie.
func TestLoginWithFactorSetsOnlyChallengeCookie(t *testing.T) {
	t.Parallel()
	h, _ := newAuthRouter(t, &fakeAuth{})

	req := httptest.NewRequest(http.MethodPost, APIPrefix+"/auth/login",
		strings.NewReader(`{"username":"bob","password":"secret"}`))
	req.Header.Set("Content-Type", "application/json")
	rec := serve(h, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d; body: %s", rec.Code, rec.Body)
	}
	var body v1.LoginResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil || body.Status != v1.LoginMFARequired || body.Session != nil {
		t.Errorf("body = %s, err = %v", rec.Body, err)
	}
	cookies := rec.Result().Cookies()
	if len(cookies) != 1 {
		t.Fatalf("got %d cookies, want 1", len(cookies))
	}
	c := cookies[0]
	if c.Name != "__Host-triagex_mfa" || c.Value != challengeToken || c.Path != "/" || c.Domain != "" ||
		!c.Secure || !c.HttpOnly || c.SameSite != http.SameSiteLaxMode || c.MaxAge <= 0 || c.MaxAge > 300 {
		t.Errorf("cookie = %+v, want __Host- prefixed, Secure, HttpOnly, SameSite=Lax, Path=/, at most five minutes", c)
	}

	// The challenge is no session: it authorizes nothing.
	req = httptest.NewRequest(http.MethodGet, APIPrefix+"/auth/session", http.NoBody)
	req.AddCookie(&http.Cookie{Name: "__Host-triagex_mfa", Value: challengeToken})
	if rec := serve(h, req); rec.Code != http.StatusUnauthorized {
		t.Errorf("get-session with the challenge cookie: %d, want 401", rec.Code)
	}

	// The second step reads the challenge cookie and clears it.
	req = httptest.NewRequest(http.MethodPost, APIPrefix+"/auth/login/mfa", strings.NewReader(`{"code":"123456"}`))
	req.Header.Set("Content-Type", "application/json")
	req.AddCookie(&http.Cookie{Name: "__Host-triagex_mfa", Value: challengeToken})
	rec = serve(h, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("login-mfa: %d %s", rec.Code, rec.Body)
	}
	names := map[string]int{}
	for _, c := range rec.Result().Cookies() {
		names[c.Name] = c.MaxAge
	}
	if names["__Host-triagex_session"] != 0 || names["__Host-triagex_mfa"] >= 0 || len(names) != 2 {
		t.Errorf("login-mfa cookies = %v, want the session cookie and a deleted challenge cookie", names)
	}
}

// TestRestrictedAllowList pins the operations that restricted sessions (a forced
// password change or MFA enrollment) may call, like the public allowlist: everything
// else answers 403 for them (checked against the real stack by the authorization
// matrix).
func TestRestrictedAllowList(t *testing.T) {
	t.Parallel()
	_, api := newAuthRouter(t, &fakeAuth{})
	want := map[auth.Restriction][]string{
		auth.RestrictionPasswordChange: {"change-password", "get-session", "logout"},
		auth.RestrictionMFAEnrollment: {
			"change-password", "confirm-totp-enrollment", "get-mfa", "get-session", "logout", "start-totp-enrollment",
		},
	}
	for r, ids := range want {
		var got []string
		for _, item := range api.OpenAPI().Paths {
			for _, op := range []*huma.Operation{item.Get, item.Post, item.Put, item.Patch, item.Delete} {
				if op != nil && v1.AllowsRestriction(op, r) {
					got = append(got, op.OperationID)
				}
			}
		}
		slices.Sort(got)
		if !slices.Equal(got, ids) {
			t.Errorf("%s: allowed operations = %v, want %v (update the allowlist deliberately)", r, got, ids)
		}
	}
}

func TestLoginFailureIsGeneric(t *testing.T) {
	t.Parallel()
	h, _ := newAuthRouter(t, &fakeAuth{})

	req := httptest.NewRequest(http.MethodPost, APIPrefix+"/auth/login",
		strings.NewReader(`{"username":"alice","password":"wrong"}`))
	rec := serve(h, req)

	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("status = %d, want 401", rec.Code)
	}
	if len(rec.Result().Cookies()) != 0 {
		t.Error("failed login must not set a cookie")
	}
}

func TestSessionCookieAuthenticates(t *testing.T) {
	t.Parallel()
	h, _ := newAuthRouter(t, &fakeAuth{})

	rec := serve(h, withSession(httptest.NewRequest(http.MethodGet, APIPrefix+"/auth/session", http.NoBody), validToken))
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200", rec.Code)
	}
	var body v1.SessionInfo
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil || body.User.ID != 7 {
		t.Errorf("body = %s, err = %v", rec.Body, err)
	}
}

func TestStaleSessionCookieIsCleared(t *testing.T) {
	t.Parallel()
	h, _ := newAuthRouter(t, &fakeAuth{})

	rec := serve(h, withSession(httptest.NewRequest(http.MethodGet, APIPrefix+"/auth/session", http.NoBody), "expired"))
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("status = %d, want 401", rec.Code)
	}
	cookies := rec.Result().Cookies()
	if len(cookies) != 1 || cookies[0].MaxAge >= 0 {
		t.Errorf("cookies = %+v, want one deleting cookie", cookies)
	}
}

func TestLogoutClearsCookie(t *testing.T) {
	t.Parallel()
	svc := &fakeAuth{}
	h, _ := newAuthRouter(t, svc)

	rec := serve(h, withSession(httptest.NewRequest(http.MethodPost, APIPrefix+"/auth/logout", http.NoBody), validToken))
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200", rec.Code)
	}
	if !svc.loggedOut.Load() {
		t.Error("session was not ended")
	}
	cookies := rec.Result().Cookies()
	if len(cookies) != 1 || cookies[0].MaxAge >= 0 {
		t.Errorf("cookies = %+v, want one deleting cookie", cookies)
	}
}

func TestChangePasswordErrors(t *testing.T) {
	t.Parallel()
	h, _ := newAuthRouter(t, &fakeAuth{})

	tests := []struct {
		name       string
		body       string
		wantStatus int
		wantReason string
	}{
		{name: "success", body: `{"current_password":"secret","new_password":"a long new password"}`, wantStatus: http.StatusNoContent},
		{name: "wrong current", body: `{"current_password":"nope","new_password":"a long new password"}`, wantStatus: http.StatusUnprocessableEntity, wantReason: "wrong_password"},
		{name: "policy", body: `{"current_password":"secret","new_password":"short"}`, wantStatus: http.StatusUnprocessableEntity, wantReason: auth.PasswordTooShort},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			req := withSession(httptest.NewRequest(http.MethodPost, APIPrefix+"/auth/password", strings.NewReader(tt.body)), validToken)
			rec := serve(h, req)
			if rec.Code != tt.wantStatus {
				t.Fatalf("status = %d, want %d; body: %s", rec.Code, tt.wantStatus, rec.Body)
			}
			if tt.wantReason == "" {
				return
			}
			var problem struct {
				Errors []struct {
					Value map[string]any `json:"value"`
				} `json:"errors"`
			}
			if err := json.Unmarshal(rec.Body.Bytes(), &problem); err != nil || len(problem.Errors) != 1 ||
				problem.Errors[0].Value["reason"] != tt.wantReason {
				t.Errorf("body = %s, want reason %q", rec.Body, tt.wantReason)
			}
		})
	}
}

func TestCrossOriginRequestsAreRejected(t *testing.T) {
	t.Parallel()
	h, _ := newAuthRouter(t, &fakeAuth{})

	tests := []struct {
		name    string
		method  string
		headers map[string]string
		want    int
	}{
		{name: "cross-site POST", method: http.MethodPost, headers: map[string]string{"Sec-Fetch-Site": "cross-site"}, want: http.StatusForbidden},
		{name: "foreign Origin POST", method: http.MethodPost, headers: map[string]string{"Origin": "https://evil.example"}, want: http.StatusForbidden},
		{name: "same-origin POST", method: http.MethodPost, headers: map[string]string{"Sec-Fetch-Site": "same-origin"}, want: http.StatusOK},
		{name: "non-browser POST", method: http.MethodPost, want: http.StatusOK},
		{name: "cross-site GET is safe", method: http.MethodGet, headers: map[string]string{"Sec-Fetch-Site": "cross-site"}, want: http.StatusOK},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			path := APIPrefix + "/auth/logout"
			if tt.method == http.MethodGet {
				path = APIPrefix + "/auth/session"
			}
			req := withSession(httptest.NewRequest(tt.method, path, http.NoBody), validToken)
			for k, v := range tt.headers {
				req.Header.Set(k, v)
			}
			if rec := serve(h, req); rec.Code != tt.want {
				t.Errorf("status = %d, want %d", rec.Code, tt.want)
			}
		})
	}
}
