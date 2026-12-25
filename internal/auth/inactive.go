package auth

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"strconv"
	"time"

	"github.com/synt0x-lab/triagex/internal/audit"
	"github.com/synt0x-lab/triagex/internal/auth/db"
	"github.com/synt0x-lab/triagex/internal/notify/outbox"
	"github.com/synt0x-lab/triagex/internal/platform/database"
	"github.com/synt0x-lab/triagex/internal/settings"
	"github.com/synt0x-lab/triagex/internal/user"
)

// Leavers of single sign-on: people with an SSO identity who have not
// logged in through it for the setting's days are disabled by a daily job, so that a
// person removed from the identity provider loses access to TriageX within that time
// without an administrator. The next SSO login enables the account again.
const (
	// SettingSSOInactiveDays is the key of the setting in instance_settings.
	SettingSSOInactiveDays = "auth.sso_inactive_days"
	// DefaultSSOInactiveDays is the setting when it was never stored.
	DefaultSSOInactiveDays = 90
	// MaxSSOInactiveDays bounds the setting (10 years); 0 switches the job off.
	MaxSSOInactiveDays = 3650

	// JobDisableInactive is the kind of the daily job.
	JobDisableInactive = "auth.disable_inactive"

	// disableBatch is the number of people disabled per transaction.
	disableBatch = 100
)

// ErrSSOInactiveDays is returned for a setting out of range.
var ErrSSOInactiveDays = fmt.Errorf("auth: the SSO inactivity must be 0 (off) to %d days", MaxSSOInactiveDays)

// SSOInactiveDays returns the setting (the default when never stored or not a number
// in range).
func (s *Service) SSOInactiveDays(ctx context.Context) (int, error) {
	return ssoInactiveDays(ctx, s.db)
}

func ssoInactiveDays(ctx context.Context, conn db.DBTX) (int, error) {
	v, err := settings.NewMySQLStore(conn).Get(ctx, SettingSSOInactiveDays)
	if errors.Is(err, settings.ErrNotFound) {
		return DefaultSSOInactiveDays, nil
	}
	if err != nil {
		return 0, err
	}
	// A stored value that is not a number in range falls back to the default, like
	// a missing one.
	n := DefaultSSOInactiveDays
	var stored int
	if json.Unmarshal(v, &stored) == nil && stored >= 0 && stored <= MaxSSOInactiveDays {
		n = stored
	}
	return n, nil
}

// SetSSOInactiveDays changes the setting and audits the change. It does not authorize
// the caller. It reports whether the value changed. The setting can be stored
// without single sign-on configured; it has no effect then.
func (s *Service) SetSSOInactiveDays(ctx context.Context, days int) (bool, error) {
	if days < 0 || days > MaxSSOInactiveDays {
		return false, ErrSSOInactiveDays
	}
	changed := false
	err := database.InTx(ctx, s.db, func(tx *sql.Tx) error {
		store := settings.NewMySQLStore(tx)
		old := DefaultSSOInactiveDays
		raw, err := store.GetForUpdate(ctx, SettingSSOInactiveDays)
		switch {
		case errors.Is(err, settings.ErrNotFound):
		case err != nil:
			return err
		default:
			var n int
			if json.Unmarshal(raw, &n) == nil && n >= 0 && n <= MaxSSOInactiveDays {
				old = n
			}
		}
		value, err := json.Marshal(days)
		if err != nil {
			return err
		}
		if err := store.Set(ctx, SettingSSOInactiveDays, value); err != nil {
			return err
		}
		if old == days {
			return nil
		}
		changed = true
		actorID, actorName := actor(ctx)
		return s.audit.Record(ctx, tx, audit.Event{
			Action:      audit.ActionSettingsAuthUpdate,
			Outcome:     audit.OutcomeSuccess,
			ActorUserID: actorID,
			ActorName:   actorName,
			Details:     map[string]any{"changes": map[string]any{"sso_inactive_days": map[string]any{"from": old, "to": days}}},
		})
	})
	return changed, err
}

// DisableInactive disables the people with an identity of the configured identity
// provider who are not instance administrators and whose last SSO login (the linking
// of the identity before the first one) and the last time an administrator enabled
// them are older than the setting. It uses the normal disabling: the sessions end, the
// person is no longer assignable and their e-mails are skipped. Each disabling is
// audited with the actor system; the Security Leads and instance administrators are
// notified. It returns how many people were disabled; without single sign-on or with
// the setting 0 it does nothing.
func (s *Service) DisableInactive(ctx context.Context) (int, error) {
	if s.oidc == nil {
		return 0, nil
	}
	days, err := s.SSOInactiveDays(ctx)
	if err != nil || days == 0 {
		return 0, err
	}
	now := s.now()
	cutoff := now.AddDate(0, 0, -days)
	total := 0
	var after int64
	for {
		n, last, err := s.disableInactiveBatch(ctx, after, cutoff, days, now)
		total += n
		if err != nil || last == 0 {
			return total, err
		}
		after = last
	}
}

// disableInactiveBatch disables one batch after the ID after in one transaction. It
// returns how many it disabled and the last ID it read, 0 when the list is done.
func (s *Service) disableInactiveBatch(ctx context.Context, after int64, cutoff time.Time, days int, now time.Time) (int, int64, error) {
	disabled, last := 0, int64(0)
	err := database.InTx(ctx, s.db, func(tx *sql.Tx) error {
		disabled, last = 0, 0
		q := db.New(tx)
		rows, err := q.ListInactiveSSOUsers(ctx, db.ListInactiveSSOUsersParams{
			Issuer: s.oidc.cfg.Issuer, AfterID: after, Cutoff: sql.NullTime{Time: cutoff, Valid: true}, Limit: disableBatch,
		})
		if err != nil {
			return fmt.Errorf("auth: listing inactive SSO accounts: %w", err)
		}
		if len(rows) == disableBatch {
			last = rows[len(rows)-1].ID
		}
		var events []audit.Event
		for _, r := range rows {
			n, err := q.DisableInactiveUser(ctx, db.DisableInactiveUserParams{DisabledAt: sql.NullTime{Time: now, Valid: true}, ID: r.ID})
			if err != nil {
				return fmt.Errorf("auth: disabling user %d: %w", r.ID, err)
			}
			if n != 1 {
				continue // disabled meanwhile
			}
			ended, err := EndSessions(ctx, tx, r.ID)
			if err != nil {
				return err
			}
			disabled++
			events = append(events, audit.Event{
				Action:     audit.ActionUserDisable,
				Outcome:    audit.OutcomeSuccess,
				ActorName:  systemActor,
				TargetType: audit.TargetTypeUser,
				TargetID:   strconv.FormatInt(r.ID, 10),
				Details: map[string]any{
					"username": r.Username, "sessions_ended": ended,
					"reason": string(user.DisabledSSOInactive), "inactive_days": days,
				},
			})
		}
		if disabled == 0 {
			return nil
		}
		if err := outbox.Record(ctx, tx, outbox.Event{
			Event:   outbox.EventAccountsDisabledInactive,
			Details: map[string]any{"accounts": disabled, "days": days},
		}, now); err != nil {
			return err
		}
		// The audit events come last: recording locks the chain head until commit.
		for _, e := range events {
			if err := s.audit.Record(ctx, tx, e); err != nil {
				return err
			}
		}
		return nil
	})
	if err != nil {
		return 0, 0, err
	}
	return disabled, last, nil
}
