//go:build integration

package auth_test

import (
	"bytes"
	"context"
	"crypto/sha1"
	"encoding/hex"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/synt0x-lab/triagex/internal/audit"
	"github.com/synt0x-lab/triagex/internal/auth"
	"github.com/synt0x-lab/triagex/internal/config"
	"github.com/synt0x-lab/triagex/internal/platform/database/dbtest"
	"github.com/synt0x-lab/triagex/internal/platform/requestmeta"
)

// newEnvWith is newEnv with a changed configuration and options.
func newEnvWith(t *testing.T, change func(*config.AuthConfig, *auth.Options)) *env {
	t.Helper()
	e := newEnv(t)
	cfg := config.Default().Auth
	opts := auth.Options{DB: e.db, Now: e.clock.Now, Secrets: dbtest.Secrets()}
	change(&cfg, &opts)
	opts.Config = cfg
	e.svc = auth.NewService(opts)
	return e
}

func from(ctx context.Context, ip string) context.Context {
	return requestmeta.With(ctx, requestmeta.Meta{RequestID: "req-" + ip, ClientIP: ip})
}

func countEvents(t *testing.T, e *env, action string) int {
	t.Helper()
	var n int
	if err := e.db.QueryRowContext(e.ctx, "SELECT COUNT(*) FROM audit_events WHERE action = ?", action).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}

// TestClientThrottle: after auth.client_max_failures failures from one address (an
// IPv6 /64), every further attempt is refused for the rest of the window, whatever
// the username and also with the right password; other addresses are not affected.
func TestClientThrottle(t *testing.T) {
	t.Parallel()
	e := newEnvWith(t, func(c *config.AuthConfig, _ *auth.Options) { c.ClientMaxFailures = 6 })
	e.createAlice(t)

	attacker := from(e.ctx, "2001:db8:1:2::1")
	for i := range 6 {
		// Different addresses of the same /64, different usernames.
		ctx := from(e.ctx, fmt.Sprintf("2001:db8:1:2::%x", i+1))
		if _, err := e.svc.Login(ctx, fmt.Sprintf("victim%d", i), "Winter2026!"); !errors.Is(err, auth.ErrInvalidCredentials) {
			t.Fatalf("failure %d: %v, want invalid credentials", i+1, err)
		}
	}
	// The seventh attempt is refused before the password is looked at.
	_, err := e.svc.Login(from(e.ctx, "2001:db8:1:2:ffff::9"), "alice", password)
	var te *auth.ThrottledError
	if !errors.As(err, &te) || te.RetryAfter <= 0 || te.RetryAfter > 10*time.Minute {
		t.Fatalf("attempt over the limit: %v, want a throttled error with a retry time", err)
	}
	if _, err := e.svc.Login(attacker, "nobody", "x"); !errors.Is(err, auth.ErrThrottled) {
		t.Errorf("unknown user over the limit: %v, want throttled", err)
	}
	// One audit event per client and window.
	if n := countEvents(t, e, audit.ActionClientThrottled); n != 1 {
		t.Errorf("%d auth.client_throttled events, want 1", n)
	}
	// Throttled attempts are not counted as login failures, and other clients log in.
	if _, err := e.svc.Login(from(e.ctx, "2001:db8:1:3::1"), "alice", password); err != nil {
		t.Errorf("another /64: %v", err)
	}
	if _, err := e.svc.Login(from(e.ctx, "192.0.2.77"), "alice", password); err != nil {
		t.Errorf("another IPv4 address: %v", err)
	}
	// After the window the client may try again; a new window starts with a failure.
	e.clock.Advance(10 * time.Minute)
	if _, err := e.svc.Login(attacker, "alice", password); err != nil {
		t.Fatalf("after the window: %v", err)
	}
	if _, err := e.svc.Login(attacker, "alice", "wrong"); !errors.Is(err, auth.ErrInvalidCredentials) {
		t.Fatalf("a failure after the window: %v", err)
	}
	if _, err := e.svc.Login(attacker, "alice", password); err != nil {
		t.Errorf("one failure of a new window: %v", err)
	}

	// The cleanup job removes counters of passed windows only.
	if n, err := e.svc.DeleteExpiredThrottles(e.ctx); err != nil || n != 0 {
		t.Errorf("DeleteExpiredThrottles() in the window = %d, %v; want 0", n, err)
	}
	e.clock.Advance(10 * time.Minute)
	if n, err := e.svc.DeleteExpiredThrottles(e.ctx); err != nil || n != 1 {
		t.Errorf("DeleteExpiredThrottles() after the window = %d, %v; want 1", n, err)
	}
}

// TestChangePasswordCountsForClient: guessing the current password with a stolen
// session is limited like logins.
func TestChangePasswordCountsForClient(t *testing.T) {
	t.Parallel()
	e := newEnvWith(t, func(c *config.AuthConfig, _ *auth.Options) {
		c.ClientMaxFailures, c.LoginMaxFailures = 3, 3
	})
	e.createAlice(t)
	login, err := e.svc.Login(e.ctx, "alice", password)
	sess := login.Session
	if err != nil {
		t.Fatal(err)
	}
	for range 3 {
		if err := e.svc.ChangePassword(e.ctx, sess.Principal, "guess", "a much longer new passphrase"); !errors.Is(err, auth.ErrInvalidCredentials) {
			t.Fatalf("wrong current password: %v", err)
		}
	}
	if err := e.svc.ChangePassword(e.ctx, sess.Principal, password, "a much longer new passphrase"); !errors.Is(err, auth.ErrThrottled) {
		t.Errorf("over the limit: %v, want throttled", err)
	}
}

// TestSprayDetection: many failures against many usernames from many addresses raise
// one alert per window; failures against few usernames (one account under attack,
// which the lockout handles) do not.
func TestSprayDetection(t *testing.T) {
	t.Parallel()
	var logs bytes.Buffer
	e := newEnvWith(t, func(c *config.AuthConfig, o *auth.Options) {
		c.SprayAlertFailures = 20
		o.Logger = slog.New(slog.NewTextHandler(&logs, nil))
	})
	fail := func(i int, username string) {
		t.Helper()
		ctx := from(e.ctx, fmt.Sprintf("198.51.100.%d", i%250+1))
		if _, err := e.svc.Login(ctx, username, "Spring2026!"); !errors.Is(err, auth.ErrInvalidCredentials) {
			t.Fatalf("failure %d: %v", i, err)
		}
	}

	// Planted near miss: 30 failures against 19 usernames.
	for i := range 30 {
		fail(i, fmt.Sprintf("user%d", i%19))
	}
	e.clock.Advance(16 * time.Second)
	fail(30, "user0")
	if n := countEvents(t, e, audit.ActionSpraySuspected); n != 0 {
		t.Fatalf("19 usernames: %d alerts, want none", n)
	}

	// Spraying: one more username makes 20.
	fail(31, "user19")
	e.clock.Advance(16 * time.Second)
	fail(32, "user20")
	if n := countEvents(t, e, audit.ActionSpraySuspected); n != 1 {
		t.Fatalf("spraying: %d alerts, want 1", n)
	}
	if !strings.Contains(logs.String(), "level=ERROR") || !strings.Contains(logs.String(), "suspected password spraying") {
		t.Errorf("no error log line:\n%s", logs.String())
	}
	// Further failures in the same window do not repeat the alert.
	e.clock.Advance(16 * time.Second)
	fail(33, "user21")
	if n := countEvents(t, e, audit.ActionSpraySuspected); n != 1 {
		t.Errorf("same window: %d alerts, want 1", n)
	}
	// Nobody was locked out: the accounts do not exist, and a real user logs in.
	e.createAlice(t)
	if _, err := e.svc.Login(from(e.ctx, "203.0.113.5"), "alice", password); err != nil {
		t.Errorf("login during spraying: %v", err)
	}
}

// TestCommonPasswordsRejected: every way of setting a password refuses the embedded
// common passwords, in any letter case.
func TestCommonPasswordsRejected(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	alice := e.createAlice(t)
	isBreached := func(err error) bool {
		var pe *auth.PasswordPolicyError
		return errors.As(err, &pe) && pe.Reason == auth.PasswordBreached
	}
	// At least auth.password_min_length (12) characters, so that the length check passes.
	listed := []string{"qwerty123456", "QWERTY123456", "1qaz2wsx3edc", "Q1w2e3r4t5y6"}
	for _, pw := range listed {
		if _, err := e.svc.CreateUser(e.ctx, auth.NewUser{Username: "bob", DisplayName: "Bob", Password: pw}); !isBreached(err) {
			t.Errorf("CreateUser(%q): %v, want breached", pw, err)
		}
		if err := e.svc.ResetPassword(e.ctx, alice.ID, pw); !isBreached(err) {
			t.Errorf("ResetPassword(%q): %v, want breached", pw, err)
		}
	}
	login, err := e.svc.Login(e.ctx, "alice", password)
	sess := login.Session
	if err != nil {
		t.Fatal(err)
	}
	if err := e.svc.ChangePassword(e.ctx, sess.Principal, password, listed[3]); !isBreached(err) {
		t.Errorf("ChangePassword: %v, want breached", err)
	}
}

// hibpServer answers range requests like the Pwned Passwords API for the given
// breached passwords, with padding entries, and records the requested paths.
func hibpServer(t *testing.T, breached ...string) (*httptest.Server, *[]string) {
	t.Helper()
	var paths []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		paths = append(paths, r.URL.Path)
		prefix := strings.TrimPrefix(r.URL.Path, "/range/")
		fmt.Fprintln(w, "0000000000000000000000000000000000A:0") // padding
		for _, pw := range breached {
			sum := sha1.Sum([]byte(pw))
			d := strings.ToUpper(hex.EncodeToString(sum[:]))
			if d[:5] == prefix {
				fmt.Fprintf(w, "%s:42\r\n", d[5:])
			}
		}
	}))
	t.Cleanup(srv.Close)
	return srv, &paths
}

// TestBreachedPasswordAPI: with auth.breached_password_api, passwords known to the
// range API are refused; only a five-character prefix leaves the server; an
// unreachable API does not block the change (fail open, warning logged).
func TestBreachedPasswordAPI(t *testing.T) {
	t.Parallel()
	const leaked = "my leaked but long passphrase"
	srv, paths := hibpServer(t, leaked)
	var logs bytes.Buffer
	hibp := &auth.HIBP{URL: srv.URL + "/range/", Client: srv.Client()}
	e := newEnvWith(t, func(c *config.AuthConfig, o *auth.Options) {
		c.BreachedPasswordAPI = true
		o.Breach = hibp
		o.Logger = slog.New(slog.NewTextHandler(&logs, nil))
	})

	var pe *auth.PasswordPolicyError
	if _, err := e.svc.CreateUser(e.ctx, auth.NewUser{Username: "bob", DisplayName: "Bob", Password: leaked}); !errors.As(err, &pe) || pe.Reason != auth.PasswordBreached {
		t.Fatalf("leaked password: %v, want breached", err)
	}
	if _, err := e.svc.CreateUser(e.ctx, auth.NewUser{Username: "bob", DisplayName: "Bob", Password: password}); err != nil {
		t.Fatalf("unknown password: %v", err)
	}
	for _, p := range *paths {
		if len(p) != len("/range/")+5 {
			t.Errorf("request path %q: more than a five-character prefix left the server", p)
		}
	}

	srv.Close()
	if _, err := e.svc.CreateUser(e.ctx, auth.NewUser{Username: "carol", DisplayName: "Carol", Password: leaked}); err != nil {
		t.Errorf("API unreachable: %v, want the password accepted", err)
	}
	if !strings.Contains(logs.String(), "level=WARN") || !strings.Contains(logs.String(), "breached-password API") {
		t.Errorf("no warning logged:\n%s", logs.String())
	}
}
