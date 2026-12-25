//go:build integration

package auth_test

import (
	"errors"
	"maps"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/synt0x-lab/triagex/internal/auth"
	"github.com/synt0x-lab/triagex/internal/auth/oidctest"
	"github.com/synt0x-lab/triagex/internal/config"
	"github.com/synt0x-lab/triagex/internal/platform/database/dbtest"
	"github.com/synt0x-lab/triagex/internal/platform/requestmeta"
)

// TestLoginFailuresCostTheSame: every login that answers "invalid credentials" does the
// same work, so that its time does not tell whether the username exists, in which state
// the account is, or whether the password was right. The work is counted, not timed:
// one Argon2id derivation with the current parameters, and the same number of
// database statements of every kind.
func TestLoginFailuresCostTheSame(t *testing.T) {
	t.Parallel()
	const issuer = "https://idp.example.com"
	const maxFailures = 3
	db := dbtest.OpenMigrated(t)
	// One connection: its status variables count the statements of the login.
	db.SetMaxOpenConns(1)
	ctx := requestmeta.With(t.Context(), requestmeta.Meta{ClientIP: "192.0.2.10"})

	hasher := auth.NewPasswordHasher()
	var derivations []string
	auth.CountDerivations(hasher, func(params string) { derivations = append(derivations, params) })
	now := time.Date(2026, 11, 10, 9, 0, 0, 0, time.UTC)
	service := func(sso bool) *auth.Service {
		cfg := config.Default().Auth
		cfg.LoginMaxFailures, cfg.ClientMaxFailures = maxFailures, 1000
		if sso {
			cfg.OIDC.Issuer, cfg.OIDC.ClientID, cfg.OIDC.ClientSecret = issuer, oidctest.ClientID, oidctest.ClientSecret
		}
		svc := auth.NewService(auth.Options{
			DB: db, Config: cfg, Now: func() time.Time { return now }, Hasher: hasher, Secrets: dbtest.Secrets(), PublicURL: "https://triagex.test",
		})
		// The spraying detector runs with the first failure and then not for a while.
		if _, err := svc.Login(ctx, "warm-up", password); !errors.Is(err, auth.ErrInvalidCredentials) {
			t.Fatal(err)
		}
		return svc
	}
	exec := func(query string, args ...any) {
		t.Helper()
		if _, err := db.ExecContext(ctx, query, args...); err != nil {
			t.Fatal(err)
		}
	}
	plain, sso := service(false), service(true)
	for _, name := range []string{"person", "victim", "root", "locked", "disabled", "nopassword", "linked"} {
		if _, err := plain.CreateUser(ctx, auth.NewUser{Username: name, DisplayName: name, Password: password}); err != nil {
			t.Fatal(err)
		}
	}
	exec("INSERT INTO role_assignments (user_id, role, scope_type) SELECT id, 'instance_admin', 'global' FROM users WHERE username = 'root'")
	exec("UPDATE users SET locked_until = ? WHERE username = 'locked'", now.Add(time.Hour))
	exec("UPDATE users SET disabled_at = ? WHERE username = 'disabled'", now)
	exec("UPDATE users SET password_hash = NULL WHERE username = 'nopassword'")
	// The next wrong password locks the account.
	exec("UPDATE users SET failed_logins = ? WHERE username = 'victim'", maxFailures-1)
	exec("INSERT INTO users (kind, username, display_name) VALUES ('service', 'robot', 'Robot')")
	exec("INSERT INTO user_identities (user_id, issuer, subject, group_names, created_at) SELECT id, ?, 's-1', '[]', NOW(6) FROM users WHERE username = 'linked'", issuer)

	statements := func() map[string]int {
		t.Helper()
		rows, err := db.QueryContext(ctx, "SHOW SESSION STATUS LIKE 'Com\\_%'")
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = rows.Close() }()
		out := map[string]int{}
		for rows.Next() {
			var name, value string
			if err := rows.Scan(&name, &value); err != nil {
				t.Fatal(err)
			}
			if n, err := strconv.Atoi(value); err == nil && name != "Com_show_status" {
				out[strings.TrimPrefix(name, "Com_")] = n
			}
		}
		if err := rows.Err(); err != nil {
			t.Fatal(err)
		}
		return out
	}

	type attempt struct{ username, password, reason string }
	attempts := []attempt{
		// The reference is the first one.
		{"person", "not the password", "wrong_password"},
		{"victim", "not the password", "wrong_password"}, // locks the account
		{"root", "not the password", "wrong_password"},
		{"linked", "not the password", "wrong_password"},
		{"nobody", password, "unknown_user"},
		{"no such name!", password, "invalid_username"},
		{"locked", password, "locked"},
		{"locked", "not the password", "locked"},
		{"disabled", password, "disabled"},
		{"nopassword", password, "no_password"},
		{"robot", password, "service_account"},
	}
	check := func(name string, svc *auth.Service, attempts []attempt) {
		var reference map[string]int
		for _, a := range attempts {
			derivations = nil
			before := statements()
			_, err := svc.Login(ctx, a.username, a.password)
			work := statements()
			maps.DeleteFunc(work, func(k string, v int) bool { return v == before[k] })
			for k := range work {
				work[k] -= before[k]
			}
			if !errors.Is(err, auth.ErrInvalidCredentials) {
				t.Errorf("%s, %s (%s): %v, want invalid credentials", name, a.username, a.reason, err)
				continue
			}
			var reason string
			if err := db.QueryRowContext(ctx, "SELECT JSON_UNQUOTE(details->'$.reason') FROM audit_events ORDER BY seq DESC LIMIT 1").Scan(&reason); err != nil || reason != a.reason {
				t.Errorf("%s, %s: audited reason %q (%v), want %q", name, a.username, reason, err, a.reason)
			}
			if want := []string{"m=19456,t=2,p=1,salt=16,key=32"}; !slices.Equal(derivations, want) {
				t.Errorf("%s, %s (%s): Argon2id derivations %v, want %v", name, a.username, a.reason, derivations, want)
			}
			if reference == nil {
				reference = work
				if work["update"] == 0 || work["insert"] == 0 || work["select"] == 0 {
					t.Fatalf("%s: the statements were not counted: %v", name, work)
				}
			}
			if !maps.Equal(work, reference) {
				t.Errorf("%s, %s (%s): statements %v, want those of a wrong password %v", name, a.username, a.reason, work, reference)
			}
		}
	}
	check("local accounts", plain, attempts)
	exec("UPDATE users SET failed_logins = 0, locked_until = NULL WHERE username IN ('person', 'victim', 'root', 'linked')")
	exec("UPDATE users SET failed_logins = ? WHERE username = 'victim'", maxFailures-1)
	check("single sign-on", sso, append(attempts, attempt{"linked", password, "sso_account"}))
	if _, err := sso.SetLocalLogin(ctx, auth.LocalLoginInstanceAdminsOnly); err != nil {
		t.Fatal(err)
	}
	check("administrators only", sso, []attempt{
		{"root", "not the password", "wrong_password"},
		{"person", "not the password", "wrong_password"},
		{"person", password, "local_login_disabled"},
		{"nobody", password, "unknown_user"},
	})
}
