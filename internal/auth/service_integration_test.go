//go:build integration

package auth_test

import (
	"context"
	"database/sql"
	"errors"
	"io"
	"log/slog"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/synt0x-lab/triagex/internal/audit"
	"github.com/synt0x-lab/triagex/internal/auth"
	"github.com/synt0x-lab/triagex/internal/config"
	"github.com/synt0x-lab/triagex/internal/platform/database/dbtest"
	"github.com/synt0x-lab/triagex/internal/platform/requestmeta"
	"github.com/synt0x-lab/triagex/internal/user"
)

const password = "correct horse battery staple"

// clock is a manually advanced time source.
type clock struct {
	mu  sync.Mutex
	now time.Time
}

func (c *clock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.now
}

func (c *clock) Advance(d time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.now = c.now.Add(d)
}

type env struct {
	db    *sql.DB
	svc   *auth.Service
	clock *clock
	ctx   context.Context
}

// newEnv returns a fresh database and service. One MySQL container per test keeps
// the tests independent; they run in parallel.
func newEnv(t *testing.T) *env {
	t.Helper()
	db := dbtest.OpenMigrated(t)
	clk := &clock{now: time.Date(2026, 11, 10, 9, 0, 0, 0, time.UTC)}
	cfg := config.Default().Auth
	svc := auth.NewService(auth.Options{
		DB:      db,
		Config:  cfg,
		Logger:  slog.New(slog.NewTextHandler(io.Discard, nil)),
		Now:     clk.Now,
		Secrets: dbtest.Secrets(),
	})
	ctx := requestmeta.With(t.Context(), requestmeta.Meta{RequestID: "req-1", ClientIP: "192.0.2.10", UserAgent: "test"})
	return &env{db: db, svc: svc, clock: clk, ctx: ctx}
}

// createAlice creates the user "alice" with the test password.
func (e *env) createAlice(t *testing.T) user.User {
	t.Helper()
	u, err := e.svc.CreateUser(e.ctx, auth.NewUser{Username: "alice", DisplayName: "Alice", Password: password})
	if err != nil {
		t.Fatalf("CreateUser() error = %v", err)
	}
	return u
}

func (e *env) lastEvent(t *testing.T) audit.Entry {
	t.Helper()
	events, err := audit.Recent(e.ctx, e.db, 1)
	if err != nil || len(events) == 0 {
		t.Fatalf("audit.Recent() = %v, %v", events, err)
	}
	return events[0]
}

func TestLoginAndSessionLifecycle(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	alice := e.createAlice(t)

	// Usernames are case-insensitive at login.
	login, err := e.svc.Login(e.ctx, " Alice ", password)
	sess := login.Session
	if err != nil {
		t.Fatalf("Login() error = %v", err)
	}
	if sess.Principal.UserID != alice.ID || sess.Token == "" {
		t.Fatalf("Login() = %+v", sess)
	}
	ev := e.lastEvent(t)
	if ev.Action != audit.ActionLogin || ev.Outcome != audit.OutcomeSuccess || ev.ActorUserID != alice.ID ||
		ev.ClientIP != "192.0.2.10" || ev.RequestID != "req-1" {
		t.Errorf("audit event = %+v", ev)
	}

	// The database stores only the token's hash, never the token.
	var stored int
	if err := e.db.QueryRowContext(e.ctx, "SELECT COUNT(*) FROM sessions WHERE id = ?", sess.Token).Scan(&stored); err != nil || stored != 0 {
		t.Errorf("token found in sessions table (count %d, err %v)", stored, err)
	}

	p, err := e.svc.Authenticate(e.ctx, sess.Token)
	if err != nil || p.Username != "alice" {
		t.Fatalf("Authenticate() = %+v, %v", p, err)
	}

	if _, err := e.svc.Logout(e.ctx, p); err != nil {
		t.Fatalf("Logout() error = %v", err)
	}
	if _, err := e.svc.Authenticate(e.ctx, sess.Token); !errors.Is(err, auth.ErrUnauthenticated) {
		t.Errorf("Authenticate() after logout error = %v, want ErrUnauthenticated", err)
	}
}

func TestAuthenticateRejectsGarbageTokens(t *testing.T) {
	t.Parallel()
	e := newEnv(t)

	for _, token := range []string{"", "x", strings.Repeat("A", 43), strings.Repeat("!", 43)} {
		if _, err := e.svc.Authenticate(e.ctx, token); !errors.Is(err, auth.ErrUnauthenticated) {
			t.Errorf("Authenticate(%q) error = %v, want ErrUnauthenticated", token, err)
		}
	}
}

func TestSessionIdleTimeoutAndActivity(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	e.createAlice(t)
	login, _ := e.svc.Login(e.ctx, "alice", password)
	sess := login.Session

	// Activity every 50 minutes keeps the session alive beyond the 1h idle timeout.
	for range 3 {
		e.clock.Advance(50 * time.Minute)
		if _, err := e.svc.Authenticate(e.ctx, sess.Token); err != nil {
			t.Fatalf("Authenticate() while active error = %v", err)
		}
	}
	e.clock.Advance(61 * time.Minute)
	if _, err := e.svc.Authenticate(e.ctx, sess.Token); !errors.Is(err, auth.ErrUnauthenticated) {
		t.Errorf("Authenticate() after idle timeout error = %v, want ErrUnauthenticated", err)
	}

	n, err := e.svc.DeleteExpiredSessions(e.ctx)
	if err != nil || n != 1 {
		t.Errorf("DeleteExpiredSessions() = %d, %v; want 1", n, err)
	}
}

func TestSessionAbsoluteLifetime(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	e.createAlice(t)
	login, _ := e.svc.Login(e.ctx, "alice", password)
	sess := login.Session

	// Constant activity cannot extend a session beyond its 12h maximum lifetime.
	for elapsed := time.Duration(0); elapsed < 12*time.Hour-30*time.Minute; elapsed += 30 * time.Minute {
		e.clock.Advance(30 * time.Minute)
		if _, err := e.svc.Authenticate(e.ctx, sess.Token); err != nil {
			t.Fatalf("Authenticate() at %v error = %v", elapsed, err)
		}
	}
	e.clock.Advance(time.Hour)
	if _, err := e.svc.Authenticate(e.ctx, sess.Token); !errors.Is(err, auth.ErrUnauthenticated) {
		t.Errorf("Authenticate() after max lifetime error = %v, want ErrUnauthenticated", err)
	}
}

func TestLoginFailuresAreGenericAndAudited(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	e.createAlice(t)

	tests := []struct {
		username, password, reason string
	}{
		{username: "alice", password: "wrong password", reason: "wrong_password"},
		{username: "nobody", password: password, reason: "unknown_user"},
		{username: "not a valid name!", password: password, reason: "invalid_username"},
	}
	for _, tt := range tests {
		if _, err := e.svc.Login(e.ctx, tt.username, tt.password); !errors.Is(err, auth.ErrInvalidCredentials) {
			t.Errorf("Login(%q) error = %v, want ErrInvalidCredentials", tt.username, err)
		}
		ev := e.lastEvent(t)
		if ev.Action != audit.ActionLogin || ev.Outcome != audit.OutcomeFailure ||
			!strings.Contains(string(ev.Details), tt.reason) {
			t.Errorf("Login(%q) audit event = %+v, want failure with reason %q", tt.username, ev, tt.reason)
		}
	}
}

func TestLoginLockout(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	e.createAlice(t)

	// Five failures (the default threshold) lock the account for one minute ...
	for range 5 {
		_, _ = e.svc.Login(e.ctx, "alice", "wrong password")
	}
	// ... during which even the correct password is rejected, with the same error.
	if _, err := e.svc.Login(e.ctx, "alice", password); !errors.Is(err, auth.ErrInvalidCredentials) {
		t.Fatalf("Login() while locked error = %v, want ErrInvalidCredentials", err)
	}
	if ev := e.lastEvent(t); ev.Outcome != audit.OutcomeDenied || !strings.Contains(string(ev.Details), "locked") {
		t.Errorf("audit event = %+v, want denied/locked", ev)
	}

	// After the lockout, one more failure locks for twice as long.
	e.clock.Advance(61 * time.Second)
	_, _ = e.svc.Login(e.ctx, "alice", "wrong password")
	e.clock.Advance(61 * time.Second)
	if _, err := e.svc.Login(e.ctx, "alice", password); !errors.Is(err, auth.ErrInvalidCredentials) {
		t.Fatalf("Login() during doubled lockout error = %v, want ErrInvalidCredentials", err)
	}

	// Once it has expired, the correct password works and resets the counter.
	e.clock.Advance(time.Minute)
	if _, err := e.svc.Login(e.ctx, "alice", password); err != nil {
		t.Fatalf("Login() after lockout error = %v", err)
	}
	acct, _ := user.NewMySQLStore(e.db).GetByUsername(e.ctx, "alice")
	if acct.FailedLogins != 0 || !acct.LockedUntil.IsZero() {
		t.Errorf("throttling state not reset: failed=%d locked_until=%v", acct.FailedLogins, acct.LockedUntil)
	}
}

func TestDisabledUserCannotLoginAndLosesSessions(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	alice := e.createAlice(t)
	login, _ := e.svc.Login(e.ctx, "alice", password)
	sess := login.Session

	// Disabling is part of the user administration (later); simulate it directly.
	if _, err := e.db.ExecContext(e.ctx, "UPDATE users SET disabled_at = ? WHERE id = ?", e.clock.Now(), alice.ID); err != nil {
		t.Fatal(err)
	}

	if _, err := e.svc.Authenticate(e.ctx, sess.Token); !errors.Is(err, auth.ErrUnauthenticated) {
		t.Errorf("Authenticate() of disabled user error = %v, want ErrUnauthenticated", err)
	}
	if _, err := e.svc.Login(e.ctx, "alice", password); !errors.Is(err, auth.ErrInvalidCredentials) {
		t.Errorf("Login() of disabled user error = %v, want ErrInvalidCredentials", err)
	}
}

func TestChangePassword(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	e.createAlice(t)
	login1, _ := e.svc.Login(e.ctx, "alice", password)
	login2, _ := e.svc.Login(e.ctx, "alice", password)
	current, other := login1.Session, login2.Session

	// Wrong current password.
	err := e.svc.ChangePassword(e.ctx, current.Principal, "wrong password", "a brand new passphrase")
	if !errors.Is(err, auth.ErrInvalidCredentials) {
		t.Fatalf("ChangePassword(wrong current) error = %v, want ErrInvalidCredentials", err)
	}
	// Policy violation.
	var pe *auth.PasswordPolicyError
	if err := e.svc.ChangePassword(e.ctx, current.Principal, password, "short"); !errors.As(err, &pe) {
		t.Fatalf("ChangePassword(short) error = %v, want PasswordPolicyError", err)
	}

	if err := e.svc.ChangePassword(e.ctx, current.Principal, password, "a brand new passphrase"); err != nil {
		t.Fatalf("ChangePassword() error = %v", err)
	}
	// The current session survives, every other session is ended.
	if _, err := e.svc.Authenticate(e.ctx, current.Token); err != nil {
		t.Errorf("current session ended: %v", err)
	}
	if _, err := e.svc.Authenticate(e.ctx, other.Token); !errors.Is(err, auth.ErrUnauthenticated) {
		t.Errorf("other session still valid: %v", err)
	}
	if _, err := e.svc.Login(e.ctx, "alice", "a brand new passphrase"); err != nil {
		t.Errorf("Login() with new password error = %v", err)
	}
}

func TestSetPasswordLiftsLockoutAndEndsSessions(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	e.createAlice(t)
	login, _ := e.svc.Login(e.ctx, "alice", password)
	sess := login.Session
	for range 5 {
		_, _ = e.svc.Login(e.ctx, "alice", "wrong password")
	}

	if err := e.svc.SetPassword(e.ctx, "alice", "reset by the administrator", false); err != nil {
		t.Fatalf("SetPassword() error = %v", err)
	}
	if _, err := e.svc.Authenticate(e.ctx, sess.Token); !errors.Is(err, auth.ErrUnauthenticated) {
		t.Errorf("session survived the password reset: %v", err)
	}
	if _, err := e.svc.Login(e.ctx, "alice", "reset by the administrator"); err != nil {
		t.Errorf("Login() after reset error = %v", err)
	}
	// The newest event is the successful login; the reset comes right before it.
	ev, err := audit.Recent(e.ctx, e.db, 2)
	if err != nil || len(ev) != 2 {
		t.Fatalf("audit.Recent() = %v, %v", ev, err)
	}
	if ev[1].Action != audit.ActionUserPasswordSet || ev[1].ActorName != "system" {
		t.Errorf("audit event = %+v, want user.password_set by system", ev[1])
	}
}

func TestCreateUserValidation(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	e.createAlice(t)

	tests := []struct {
		name string
		in   auth.NewUser
		want func(error) bool
	}{
		{
			name: "duplicate username (case-insensitive)",
			in:   auth.NewUser{Username: "ALICE", DisplayName: "A", Password: password},
			want: func(err error) bool { return errors.Is(err, user.ErrUsernameTaken) },
		},
		{
			name: "invalid username",
			in:   auth.NewUser{Username: "a b", DisplayName: "A", Password: password},
			want: func(err error) bool { var ve *user.ValidationError; return errors.As(err, &ve) },
		},
		{
			name: "password contains username",
			in:   auth.NewUser{Username: "bob", DisplayName: "B", Password: "bob-has-a-long-password"},
			want: func(err error) bool { var pe *auth.PasswordPolicyError; return errors.As(err, &pe) },
		},
	}
	for _, tt := range tests {
		if _, err := e.svc.CreateUser(e.ctx, tt.in); !tt.want(err) {
			t.Errorf("%s: CreateUser() error = %v", tt.name, err)
		}
	}

	if _, err := e.svc.CreateUser(e.ctx, auth.NewUser{Username: "carol", Email: "Carol@Example.com", DisplayName: "C", Password: password}); err != nil {
		t.Fatal(err)
	}
	_, err := e.svc.CreateUser(e.ctx, auth.NewUser{Username: "carol2", Email: "carol@example.com", DisplayName: "C", Password: password})
	if !errors.Is(err, user.ErrEmailTaken) {
		t.Errorf("duplicate e-mail error = %v, want ErrEmailTaken", err)
	}
}
