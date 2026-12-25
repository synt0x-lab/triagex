//go:build integration

package auth_test

import (
	"errors"
	"testing"
	"time"

	"github.com/synt0x-lab/triagex/internal/auth"
)

// Leavers of single sign-on (end-of-M7 review): accounts linked to an identity
// provider log in only through it, and are disabled by default after 90 days
// without an SSO login.

func TestPasswordLoginOfSSOAccountsIsRefused(t *testing.T) {
	t.Parallel()
	e := newSSOEnv(t, nil)
	alice := e.createAlice(t)
	admin, err := e.svc.CreateUser(e.ctx, auth.NewUser{Username: "root", DisplayName: "Root", Password: password})
	if err != nil {
		t.Fatal(err)
	}
	e.exec(t, "INSERT INTO role_assignments (user_id, role, scope_type) VALUES (?, 'instance_admin', 'global')", admin.ID)
	for _, id := range []int64{alice.ID, admin.ID} {
		e.exec(t, "INSERT INTO user_identities (user_id, issuer, subject, group_names, created_at) VALUES (?, ?, CONCAT('s-', ?), '[]', NOW(6))",
			id, e.idp.URL, id)
	}

	// With the default local login setting (everyone).
	if _, err := e.svc.Login(e.ctx, "alice", password); !errors.Is(err, auth.ErrInvalidCredentials) {
		t.Errorf("alice's password login error = %v, want invalid credentials", err)
	}
	if ev := e.lastEvent(t); detail(t, ev, "reason") != "sso_account" || ev.ActorUserID != alice.ID {
		t.Errorf("last event = %s %s", ev.Action, ev.Details)
	}
	if _, err := e.svc.Login(e.ctx, "root", password); err != nil {
		t.Errorf("administrator's password login error = %v", err)
	}

	// An identity of another issuer (single sign-on moved) does not count.
	e.exec(t, "UPDATE user_identities SET issuer = 'https://old.example.com' WHERE user_id = ?", alice.ID)
	if _, err := e.svc.Login(e.ctx, "alice", password); err != nil {
		t.Errorf("password login with an identity of another issuer error = %v", err)
	}
	// Unlinking restores the password login; the hash was kept.
	e.exec(t, "DELETE FROM user_identities WHERE user_id = ?", alice.ID)
	if _, err := e.svc.Login(e.ctx, "alice", password); err != nil {
		t.Errorf("password login after unlinking error = %v", err)
	}

	// Without single sign-on configured, identities are not looked at.
	plain := newEnv(t)
	bob, err := plain.svc.CreateUser(plain.ctx, auth.NewUser{Username: "bob", DisplayName: "Bob", Password: password})
	if err != nil {
		t.Fatal(err)
	}
	plain.exec(t, "INSERT INTO user_identities (user_id, issuer, subject, group_names, created_at) VALUES (?, 'https://idp.example.com', 's-bob', '[]', NOW(6))", bob.ID)
	if _, err := plain.svc.Login(plain.ctx, "bob", password); err != nil {
		t.Errorf("password login without SSO configured error = %v", err)
	}
}

// inactiveEnv has people with identities whose last SSO login was days ago.
type inactiveEnv struct {
	*ssoEnv
}

// person creates a person with an identity whose last SSO login was daysAgo days
// ago (never when negative: linked daysAgo days ago), and a session.
func (e inactiveEnv) person(t *testing.T, name string, daysAgo int, linkedOnly bool) int64 {
	t.Helper()
	u, err := e.svc.CreateUser(e.ctx, auth.NewUser{Username: name, DisplayName: name, Password: password})
	if err != nil {
		t.Fatal(err)
	}
	at := e.clock.Now().AddDate(0, 0, -daysAgo)
	if linkedOnly {
		e.exec(t, "INSERT INTO user_identities (user_id, issuer, subject, group_names, created_at) VALUES (?, ?, ?, '[]', ?)", u.ID, e.idp.URL, "s-"+name, at)
	} else {
		e.exec(t, "INSERT INTO user_identities (user_id, issuer, subject, group_names, created_at, last_login_at) VALUES (?, ?, ?, '[]', ?, ?)",
			u.ID, e.idp.URL, "s-"+name, at.AddDate(0, 0, -30), at)
	}
	e.exec(t, "INSERT INTO sessions (id, user_id, created_at, last_seen_at, expires_at, client_ip, user_agent) VALUES (RANDOM_BYTES(32), ?, ?, ?, ?, '192.0.2.1', 'test')",
		u.ID, e.clock.Now(), e.clock.Now(), e.clock.Now().Add(time.Hour))
	return u.ID
}

func (e inactiveEnv) disabled(t *testing.T, id int64) string {
	t.Helper()
	var reason string
	if err := e.db.QueryRowContext(e.ctx, "SELECT COALESCE(IF(disabled_at IS NULL, '', disabled_reason), 'null') FROM users WHERE id = ?", id).Scan(&reason); err != nil {
		t.Fatal(err)
	}
	return reason
}

func TestInactiveSSOAccountsAreDisabled(t *testing.T) {
	t.Parallel()
	e := inactiveEnv{newSSOEnv(t, nil)}
	gone := e.person(t, "gone", 91, false)
	recent := e.person(t, "recent", 89, false)
	linked := e.person(t, "linked", 91, true) // linked by an administrator, never used
	fresh := e.person(t, "fresh", 10, true)
	admin := e.person(t, "admin", 400, false)
	e.exec(t, "INSERT INTO role_assignments (user_id, role, scope_type) VALUES (?, 'instance_admin', 'global')", admin)
	reenabled := e.person(t, "reenabled", 200, false)
	e.exec(t, "UPDATE users SET enabled_at = ? WHERE id = ?", e.clock.Now().AddDate(0, 0, -1), reenabled)
	local, err := e.svc.CreateUser(e.ctx, auth.NewUser{Username: "local", DisplayName: "Local", Password: password})
	if err != nil {
		t.Fatal(err)
	}
	e.exec(t, "UPDATE users SET created_at = ? WHERE id = ?", e.clock.Now().AddDate(-1, 0, 0), local.ID)
	other := e.person(t, "other", 300, false)
	e.exec(t, "UPDATE user_identities SET issuer = 'https://old.example.com' WHERE user_id = ?", other)

	n, err := e.svc.DisableInactive(e.ctx)
	if err != nil || n != 2 {
		t.Fatalf("DisableInactive() = %d, %v; want 2", n, err)
	}
	want := map[int64]string{gone: "sso_inactive", linked: "sso_inactive", recent: "", fresh: "", admin: "", reenabled: "", local.ID: "", other: ""}
	for id, w := range want {
		if got := e.disabled(t, id); got != w {
			t.Errorf("user %d disabled = %q, want %q", id, got, w)
		}
	}
	if n := e.count(t, "SELECT COUNT(*) FROM sessions WHERE user_id IN (?, ?)", gone, linked); n != 0 {
		t.Errorf("sessions of disabled people = %d, want 0", n)
	}
	if n := e.count(t, "SELECT COUNT(*) FROM sessions WHERE user_id = ?", recent); n != 1 {
		t.Errorf("sessions of an active person = %d, want 1", n)
	}
	if n := e.count(t, `SELECT COUNT(*) FROM audit_events WHERE action = 'user.disable' AND actor_user_id IS NULL AND actor_name = 'system'
		AND JSON_EXTRACT(details, '$.reason') = 'sso_inactive' AND JSON_EXTRACT(details, '$.sessions_ended') = 1`); n != 2 {
		t.Errorf("disable events = %d, want 2", n)
	}
	if n := e.count(t, "SELECT COUNT(*) FROM notification_outbox WHERE event = 'accounts_disabled_inactive' AND JSON_EXTRACT(details, '$.accounts') = 2 AND JSON_EXTRACT(details, '$.days') = 90"); n != 1 {
		t.Errorf("outbox events = %d, want 1", n)
	}

	// A second run finds nobody; switched off, nobody either.
	if n, err := e.svc.DisableInactive(e.ctx); err != nil || n != 0 {
		t.Errorf("second run = %d, %v; want 0", n, err)
	}
	e.clock.Advance(5 * 24 * time.Hour)
	if _, err := e.svc.SetSSOInactiveDays(e.ctx, 0); err != nil {
		t.Fatal(err)
	}
	if n, err := e.svc.DisableInactive(e.ctx); err != nil || n != 0 {
		t.Errorf("run switched off = %d, %v; want 0", n, err)
	}
	if _, err := e.svc.SetSSOInactiveDays(e.ctx, 90); err != nil {
		t.Fatal(err)
	}
	if n, err := e.svc.DisableInactive(e.ctx); err != nil || n != 1 {
		t.Errorf("run after 5 days = %d, %v; want 1 (recent)", n, err)
	}
}

func TestInactiveSSOAccountsInBatches(t *testing.T) {
	t.Parallel()
	e := inactiveEnv{newSSOEnv(t, nil)}
	e.exec(t, `INSERT INTO users (kind, username, display_name, created_at)
		WITH RECURSIVE n (i) AS (SELECT 1 UNION ALL SELECT i + 1 FROM n WHERE i < 250)
		SELECT 'human', CONCAT('p', i), CONCAT('P', i), ? FROM n`, e.clock.Now().AddDate(-1, 0, 0))
	e.exec(t, "INSERT INTO user_identities (user_id, issuer, subject, group_names, created_at) SELECT id, ?, username, '[]', created_at FROM users", e.idp.URL)
	n, err := e.svc.DisableInactive(e.ctx)
	if err != nil || n != 250 {
		t.Fatalf("DisableInactive() = %d, %v; want 250", n, err)
	}
	if n := e.count(t, "SELECT CAST(SUM(JSON_EXTRACT(details, '$.accounts')) AS SIGNED) FROM notification_outbox WHERE event = 'accounts_disabled_inactive'"); n != 250 {
		t.Errorf("accounts in outbox events = %d, want 250", n)
	}
}

func TestInactiveDisablingNeedsSSO(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	alice := e.createAlice(t)
	e.exec(t, "INSERT INTO user_identities (user_id, issuer, subject, group_names, created_at) VALUES (?, 'https://idp.example.com', 's', '[]', '2020-01-01')", alice.ID)
	if n, err := e.svc.DisableInactive(e.ctx); err != nil || n != 0 {
		t.Errorf("DisableInactive() without SSO = %d, %v; want 0", n, err)
	}
}

func TestSSOLoginEnablesInactiveAccountsOnly(t *testing.T) {
	t.Parallel()
	e := inactiveEnv{newSSOEnv(t, nil)}
	gone := e.person(t, "gone", 120, false)
	if n, err := e.svc.DisableInactive(e.ctx); err != nil || n != 1 {
		t.Fatalf("DisableInactive() = %d, %v", n, err)
	}
	e.idp.LoginAs("s-gone", nil)
	res, err := e.login(t)
	if err != nil {
		t.Fatalf("SSO login of an inactive account error = %v", err)
	}
	if res.Session.Principal.UserID != gone {
		t.Fatalf("logged in as %d, want %d", res.Session.Principal.UserID, gone)
	}
	if got := e.disabled(t, gone); got != "" {
		t.Errorf("disabled after the SSO login = %q", got)
	}
	if n := e.count(t, `SELECT COUNT(*) FROM audit_events WHERE action = 'user.enable' AND actor_user_id = ?
		AND JSON_EXTRACT(details, '$.reason') = 'sso_login'`, gone); n != 1 {
		t.Errorf("enable events = %d, want 1", n)
	}
	// The next run counts from this login.
	if n, err := e.svc.DisableInactive(e.ctx); err != nil || n != 0 {
		t.Errorf("run after the login = %d, %v; want 0", n, err)
	}

	// Disabled by hand: stays disabled.
	e.exec(t, "UPDATE users SET disabled_at = NOW(6), disabled_reason = 'manual' WHERE id = ?", gone)
	if _, err := e.login(t); ssoReason(err) != auth.SSOAccountDisabled {
		t.Errorf("SSO login of an account disabled by hand error = %v, want disabled", err)
	}
	if got := e.disabled(t, gone); got != "manual" {
		t.Errorf("disabled = %q, want manual", got)
	}
}

func TestSSOInactiveDaysSetting(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	if d, err := e.svc.SSOInactiveDays(e.ctx); err != nil || d != auth.DefaultSSOInactiveDays {
		t.Fatalf("default = %d, %v", d, err)
	}
	for _, bad := range []int{-1, auth.MaxSSOInactiveDays + 1} {
		if _, err := e.svc.SetSSOInactiveDays(e.ctx, bad); !errors.Is(err, auth.ErrSSOInactiveDays) {
			t.Errorf("SetSSOInactiveDays(%d) error = %v", bad, err)
		}
	}
	if changed, err := e.svc.SetSSOInactiveDays(e.ctx, 30); err != nil || !changed {
		t.Fatalf("SetSSOInactiveDays(30) = %v, %v", changed, err)
	}
	if changed, err := e.svc.SetSSOInactiveDays(e.ctx, 30); err != nil || changed {
		t.Errorf("unchanged = %v, %v", changed, err)
	}
	if ev := e.lastEvent(t); ev.Action != "settings.auth_update" {
		t.Errorf("last event = %s", ev.Action)
	}
	if d, err := e.svc.SSOInactiveDays(e.ctx); err != nil || d != 30 {
		t.Errorf("setting = %d, %v", d, err)
	}
}
