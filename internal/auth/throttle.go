package auth

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"log/slog"
	"net/netip"
	"time"

	"github.com/synt0x-lab/triagex/internal/audit"
	"github.com/synt0x-lab/triagex/internal/auth/db"
	"github.com/synt0x-lab/triagex/internal/platform/database"
	"github.com/synt0x-lab/triagex/internal/platform/jobs"
	"github.com/synt0x-lab/triagex/internal/platform/requestmeta"
)

// Login protection across accounts: the per-account lockout cannot slow
// down one password tried against many accounts. Failures are therefore also counted
// per client address, and the whole instance is watched for spraying.

// ErrThrottled is matched by a *ThrottledError.
var ErrThrottled = errors.New("auth: too many failed attempts from this client")

// ThrottledError is returned for login attempts (and password changes) from a
// client address that exceeded auth.client_max_failures.
type ThrottledError struct {
	// RetryAfter is the time until the client's window ends.
	RetryAfter time.Duration
}

func (e *ThrottledError) Error() string { return ErrThrottled.Error() }

// Is makes errors.Is(err, ErrThrottled) match.
func (e *ThrottledError) Is(target error) bool { return target == ErrThrottled }

// JobCleanupThrottle is the kind of the periodic job that deletes passed counters.
const JobCleanupThrottle = "auth.login_throttle_cleanup"

const (
	// sprayWindow is the period the spraying detector looks at.
	sprayWindow = 10 * time.Minute
	// sprayMinUsernames is the number of distinct usernames that makes many failures
	// spraying rather than one account under attack (which the lockout handles).
	sprayMinUsernames = 20
	// sprayCheckInterval limits how often one instance runs the detector's query.
	sprayCheckInterval = 15 * time.Second
)

// ClientKey returns the key that failures of a client address are counted under: the
// address itself, or its /64 network for IPv6 (one subscriber usually holds a whole
// /64). It is "" for a missing or unparsable address, which is not throttled: the
// HTTP layer always sets one, the CLI has none.
func ClientKey(clientIP string) string {
	addr, err := netip.ParseAddr(clientIP)
	if err != nil {
		return ""
	}
	addr = addr.WithZone("").Unmap()
	if addr.Is4() {
		return addr.String()
	}
	p, err := addr.Prefix(64)
	if err != nil {
		return ""
	}
	return p.String()
}

// checkClient refuses a client that exceeded the failure limit in its window. It runs
// before the user lookup and before any password hashing, the same for every
// username. attempted names the account the attempt was for, for the audit log.
func (s *Service) checkClient(ctx context.Context, attempted string) error {
	key := ClientKey(requestmeta.From(ctx).ClientIP)
	if key == "" {
		return nil
	}
	row, err := db.New(s.db).GetClientThrottle(ctx, key)
	switch {
	case errors.Is(err, sql.ErrNoRows):
		return nil
	case err != nil:
		return fmt.Errorf("auth: reading the client's failures: %w", err)
	}
	now := s.now()
	end := row.WindowStart.Add(s.cfg.ClientWindow)
	if !now.Before(end) || int(row.Failures) < s.cfg.ClientMaxFailures {
		return nil
	}
	if err := s.auditThrottled(ctx, key, row, attempted); err != nil {
		// The client is refused either way; a lost alert must not let it through.
		s.logger.WarnContext(ctx, "recording a throttled client failed", slog.Any("error", err))
	}
	return &ThrottledError{RetryAfter: end.Sub(now)}
}

// auditThrottled records the first throttled attempt of a client's window.
func (s *Service) auditThrottled(ctx context.Context, key string, row db.GetClientThrottleRow, attempted string) error {
	return database.InTx(ctx, s.db, func(tx *sql.Tx) error {
		n, err := db.New(tx).MarkClientThrottleAudited(ctx, db.MarkClientThrottleAuditedParams{ClientKey: key, WindowStart: row.WindowStart})
		if err != nil || n == 0 {
			return err
		}
		return s.audit.Record(ctx, tx, audit.Event{
			Action:    audit.ActionClientThrottled,
			Outcome:   audit.OutcomeDenied,
			ActorName: attempted,
			Details: map[string]any{
				"client": key, "failures": row.Failures, "window_start": row.WindowStart,
				"window_end": row.WindowStart.Add(s.cfg.ClientWindow),
			},
		})
	})
}

// recordClientFailure counts a failed attempt of the request's client.
func (s *Service) recordClientFailure(ctx context.Context) error {
	key := ClientKey(requestmeta.From(ctx).ClientIP)
	if key == "" {
		return nil
	}
	now := s.now()
	if err := db.New(s.db).RecordClientFailure(ctx, db.RecordClientFailureParams{
		ClientKey: key, Now: now, WindowCutoff: now.Add(-s.cfg.ClientWindow),
	}); err != nil {
		return fmt.Errorf("auth: counting the client's failure: %w", err)
	}
	return nil
}

// detectSpray reports suspected password spraying: more than auth.spray_alert_failures
// failed logins of the whole instance within sprayWindow, against at least
// sprayMinUsernames usernames. It writes one audit event and one error log line per
// window (across instances) and locks nobody out: a global lockout would let anyone
// lock out everybody. Errors are logged; they never fail the login.
func (s *Service) detectSpray(ctx context.Context) {
	now := s.now()
	last := s.sprayChecked.Load()
	if last != 0 && now.Sub(time.Unix(0, last)) < sprayCheckInterval {
		return
	}
	if !s.sprayChecked.CompareAndSwap(last, now.UnixNano()) {
		return // another request of this instance is checking
	}
	since := now.Add(-sprayWindow)
	c, err := db.New(s.db).CountRecentLoginFailures(ctx, since)
	if err != nil {
		s.logger.WarnContext(ctx, "checking for password spraying failed", slog.Any("error", err))
		return
	}
	if c.Failures <= int64(s.cfg.SprayAlertFailures) || c.Usernames < sprayMinUsernames {
		return
	}
	recorded, err := s.audit.RecordFirst(context.WithoutCancel(ctx), s.db, audit.Event{
		Action:  audit.ActionSpraySuspected,
		Outcome: audit.OutcomeFailure,
		Details: map[string]any{
			"failures": c.Failures, "usernames": c.Usernames, "window_minutes": int(sprayWindow / time.Minute),
		},
	}, since)
	if err != nil {
		s.logger.WarnContext(ctx, "recording suspected password spraying failed", slog.Any("error", err))
		return
	}
	if recorded {
		s.logger.ErrorContext(ctx, "suspected password spraying: many failed logins against many accounts; "+
			"see the audit log (auth.login failures) for the client addresses",
			slog.Int64("failures", c.Failures), slog.Int64("usernames", c.Usernames), slog.Duration("window", sprayWindow))
	}
}

// DeleteExpiredThrottles removes failure counters whose window has passed.
func (s *Service) DeleteExpiredThrottles(ctx context.Context) (int64, error) {
	n, err := db.New(s.db).DeleteExpiredClientThrottles(ctx, s.now().Add(-s.cfg.ClientWindow))
	if err != nil {
		return 0, fmt.Errorf("auth: deleting passed failure counters: %w", err)
	}
	return n, nil
}

// JobHandlers returns the handlers of the authentication jobs.
func (s *Service) JobHandlers() map[string]jobs.Handler {
	return map[string]jobs.Handler{
		JobCleanupThrottle: {Run: func(ctx context.Context, _ jobs.Job) error {
			_, err := s.DeleteExpiredThrottles(ctx)
			return err
		}},
		JobDisableInactive: {Run: func(ctx context.Context, _ jobs.Job) error {
			_, err := s.DisableInactive(ctx)
			return err
		}},
	}
}
