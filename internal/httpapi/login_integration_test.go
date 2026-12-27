//go:build integration

package httpapi_test

import (
	"fmt"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"testing"

	"github.com/synt0x-lab/triagex/internal/auth"
	"github.com/synt0x-lab/triagex/internal/config"
	"github.com/synt0x-lab/triagex/internal/httpapi"
	"github.com/synt0x-lab/triagex/internal/httpapi/middleware"
	v1 "github.com/synt0x-lab/triagex/internal/httpapi/v1"
	"github.com/synt0x-lab/triagex/internal/platform/database/dbtest"
)

// newLoginRouter builds the router with the real authentication service and the accounts
// names, whose password is password.
func newLoginRouter(t *testing.T, names ...string) http.Handler {
	t.Helper()
	svc := auth.NewService(auth.Options{DB: dbtest.OpenMigrated(t), Config: config.Default().Auth, Secrets: dbtest.Secrets()})
	for _, name := range names {
		_, err := svc.CreateUser(t.Context(), auth.NewUser{Username: name, DisplayName: name, Password: password})
		check(t, err)
	}
	h, _, err := httpapi.NewRouter(httpapi.Options{Logger: slog.New(slog.DiscardHandler), Auth: svc, Cookie: v1.SessionCookie{Secure: true}})
	check(t, err)
	return h
}

// sendLogin sends the login form, from a browser that has cookies already.
func sendLogin(t *testing.T, h http.Handler, username, secret string, cookies ...*http.Cookie) *httptest.ResponseRecorder {
	t.Helper()
	req := httptest.NewRequestWithContext(t.Context(), http.MethodPost, httpapi.APIPrefix+"/auth/login",
		strings.NewReader(fmt.Sprintf(`{"username":%q,"password":%q}`, username, secret)))
	req.Header.Set("Content-Type", "application/json")
	for _, c := range cookies {
		req.AddCookie(c)
	}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	return rec
}

// TestFailedLoginsLookTheSame checks that a failed login does not tell whether the account
// exists: the status, all headers and the body are the same for both, also after the
// failures locked the account. TestLoginFailuresCostTheSame (package auth) checks the time.
func TestFailedLoginsLookTheSame(t *testing.T) {
	t.Parallel()
	h := newLoginRouter(t, "alice")

	type answer struct {
		status int
		header http.Header
		body   string
	}
	failed := func(username string) answer {
		rec := sendLogin(t, h, username, "not the password")
		if rec.Header().Get(middleware.RequestIDHeader) == "" {
			t.Errorf("%s: no %s", username, middleware.RequestIDHeader)
		}
		// Every request has an ID of its own. Nothing else may differ.
		rec.Header().Del(middleware.RequestIDHeader)
		return answer{rec.Code, rec.Header(), rec.Body.String()}
	}
	for i := range config.Default().Auth.LoginMaxFailures + 2 {
		known, unknown := failed("alice"), failed("nobody")
		if known.status != http.StatusUnauthorized {
			t.Fatalf("failure %d: %d %s, want 401", i+1, known.status, known.body)
		}
		if !reflect.DeepEqual(known, unknown) {
			t.Errorf("failure %d: the answers differ\n  existing account: %+v\n  unknown name:     %+v", i+1, known, unknown)
		}
	}
	if rec := sendLogin(t, h, "alice", password); rec.Code != http.StatusUnauthorized {
		t.Errorf("login after the failures: %d, want 401; the account was never locked", rec.Code)
	}
}

// TestLoginGivesNewSessionID checks that a login never goes on with the session ID that the
// browser had before. Otherwise somebody who put a known ID into the browser would be
// signed in as the victim (session fixation).
func TestLoginGivesNewSessionID(t *testing.T) {
	t.Parallel()
	h := newLoginRouter(t, "alice", "mallory")
	name := v1.SessionCookie{Secure: true}.Name()

	login := func(t *testing.T, username string, before ...*http.Cookie) *http.Cookie {
		t.Helper()
		rec := sendLogin(t, h, username, password, before...)
		if rec.Code != http.StatusOK {
			t.Fatalf("login %s: %d %s", username, rec.Code, rec.Body)
		}
		var session *http.Cookie
		for _, c := range rec.Result().Cookies() { // the browser keeps the last one
			if c.Name == name {
				session = c
			}
		}
		if session == nil || session.Value == "" {
			t.Fatalf("login %s gave no session cookie: %v", username, rec.Header())
		}
		return session
	}
	signedInAs := func(c *http.Cookie, username string) bool {
		req := httptest.NewRequestWithContext(t.Context(), http.MethodGet, httpapi.APIPrefix+"/auth/session", http.NoBody)
		req.AddCookie(c)
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		return rec.Code == http.StatusOK && strings.Contains(rec.Body.String(), `"username":"`+username+`"`)
	}

	live := login(t, "mallory")
	if !signedInAs(live, "mallory") {
		t.Fatal("the session of mallory does not work")
	}
	for _, tt := range []struct {
		name   string
		before *http.Cookie
	}{
		// 43 characters, as a real one has: another length would be refused unread.
		{"an invented ID", v1.SessionCookie{Secure: true}.New(strings.Repeat("A", len(live.Value)))},
		{"the ID of a live session", live},
	} {
		t.Run(tt.name, func(t *testing.T) {
			after := login(t, "alice", tt.before)
			if after.Value == tt.before.Value {
				t.Error("the login kept the session ID that the browser had before")
			}
			if !signedInAs(after, "alice") {
				t.Error("the new session does not work")
			}
			if signedInAs(tt.before, "alice") {
				t.Error("the session ID from before the login is signed in as alice")
			}
		})
	}
}
