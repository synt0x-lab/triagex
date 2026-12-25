package auth

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"

	"github.com/synt0x-lab/triagex/internal/audit"
	"github.com/synt0x-lab/triagex/internal/auth/db"
	"github.com/synt0x-lab/triagex/internal/platform/database"
	"github.com/synt0x-lab/triagex/internal/settings"
)

// LocalLogin is the instance setting that decides who may log in with a password
// once single sign-on is rolled out.
type LocalLogin string

// Values of the local login setting.
const (
	// LocalLoginEveryone: every person with a password may log in with it (default).
	LocalLoginEveryone LocalLogin = "everyone"
	// LocalLoginInstanceAdminsOnly: only instance administrators log in with a
	// password (break glass); everyone else uses single sign-on. Without single
	// sign-on configured, the setting has no effect.
	LocalLoginInstanceAdminsOnly LocalLogin = "instance_admins_only"
)

// SettingLocalLogin is the key of the setting in instance_settings.
const SettingLocalLogin = "auth.local_login"

// ErrLocalLoginNeedsSSO is returned when local login would be limited without single
// sign-on configured.
var ErrLocalLoginNeedsSSO = errors.New("auth: local login can only be limited when single sign-on is configured")

// ParseLocalLogin validates a value of the setting.
func ParseLocalLogin(s string) (LocalLogin, error) {
	switch v := LocalLogin(s); v {
	case LocalLoginEveryone, LocalLoginInstanceAdminsOnly:
		return v, nil
	}
	return "", fmt.Errorf("auth: unknown local login setting %q (use everyone or instance_admins_only)", s)
}

// LocalLoginSetting returns the stored setting (the default when never stored).
func (s *Service) LocalLoginSetting(ctx context.Context) (LocalLogin, error) {
	return localLogin(ctx, s.db)
}

func localLogin(ctx context.Context, conn db.DBTX) (LocalLogin, error) {
	v, err := settings.NewMySQLStore(conn).Get(ctx, SettingLocalLogin)
	if errors.Is(err, settings.ErrNotFound) {
		return LocalLoginEveryone, nil
	}
	if err != nil {
		return "", err
	}
	// A stored value that is not a known string falls back to the default, like a
	// missing one.
	var str string
	if err := json.Unmarshal(v, &str); err != nil {
		str = ""
	}
	switch l := LocalLogin(str); l {
	case LocalLoginEveryone, LocalLoginInstanceAdminsOnly:
		return l, nil
	}
	return LocalLoginEveryone, nil
}

// SetLocalLogin changes the setting and audits the change. It does not authorize
// the caller. It reports whether the value changed.
func (s *Service) SetLocalLogin(ctx context.Context, v LocalLogin) (bool, error) {
	if _, err := ParseLocalLogin(string(v)); err != nil {
		return false, err
	}
	if v == LocalLoginInstanceAdminsOnly && s.oidc == nil {
		return false, ErrLocalLoginNeedsSSO
	}
	changed := false
	err := database.InTx(ctx, s.db, func(tx *sql.Tx) error {
		store := settings.NewMySQLStore(tx)
		old := LocalLoginEveryone
		raw, err := store.GetForUpdate(ctx, SettingLocalLogin)
		switch {
		case errors.Is(err, settings.ErrNotFound):
		case err != nil:
			return err
		default:
			var str string
			if json.Unmarshal(raw, &str) == nil {
				if l, err := ParseLocalLogin(str); err == nil {
					old = l
				}
			}
		}
		value, err := json.Marshal(string(v))
		if err != nil {
			return err
		}
		if err := store.Set(ctx, SettingLocalLogin, value); err != nil {
			return err
		}
		if old == v {
			return nil
		}
		changed = true
		actorID, actorName := actor(ctx)
		return s.audit.Record(ctx, tx, audit.Event{
			Action:      audit.ActionSettingsAuthUpdate,
			Outcome:     audit.OutcomeSuccess,
			ActorUserID: actorID,
			ActorName:   actorName,
			Details:     map[string]any{"changes": map[string]any{"local_login": map[string]any{"from": old, "to": v}}},
		})
	})
	return changed, err
}

// passwordLoginRefused returns why the person may not log in with a password, or ""
// when they may. Without single sign-on configured, everyone may. With it, instance
// administrators always may (break glass); everyone else may not when the setting
// limits local login (local_login_disabled) or when they have an identity
// of the identity provider (sso_account): a person who left the company
// and was removed from the identity provider must not keep a way in. The password
// is kept, and unlinking the identity restores the password login.
//
// It runs the same queries for everyone, also for the user ID 0 of an unknown
// username, so that its time does not tell who is an administrator (see login).
func (s *Service) passwordLoginRefused(ctx context.Context, userID int64) (string, error) {
	if s.oidc == nil {
		return "", nil
	}
	q := db.New(s.db)
	admin, err := q.IsInstanceAdmin(ctx, userID)
	if err != nil {
		return "", fmt.Errorf("auth: reading roles: %w", err)
	}
	l, err := localLogin(ctx, s.db)
	if err != nil {
		return "", err
	}
	linked, err := q.HasIdentity(ctx, db.HasIdentityParams{UserID: userID, Issuer: s.oidc.cfg.Issuer})
	if err != nil {
		return "", fmt.Errorf("auth: reading identities: %w", err)
	}
	switch {
	case admin:
		return "", nil
	case l == LocalLoginInstanceAdminsOnly:
		return "local_login_disabled", nil
	case linked:
		return "sso_account", nil
	}
	return "", nil
}
