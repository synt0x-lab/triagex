package audit

import (
	"context"
	"database/sql"
	"encoding/hex"
	"errors"
	"fmt"
	"log/slog"
	"time"

	"github.com/synt0x-lab/triagex/internal/audit/db"
	"github.com/synt0x-lab/triagex/internal/platform/database"
)

// forwardLock is the named lock of the instance that forwards: one at a time, the
// others wait to take over.
const forwardLock = "audit/forward"

// forwardBatch is the number of events forwarded per round.
const forwardBatch = 500

// Forwarder writes every committed audit event, with its seq and hash, to the
// application log (audit.forward: log). Shipped off the host, the log is the external
// anchor of the chain: it shows what the chain contained at the time, so a later
// truncation or rewrite by database root stands out. Events are forwarded in chain
// order from the position stored in audit_state, so events written while no server
// ran (CLI commands) are forwarded at the next start; an event can be logged twice
// after a crash, never skipped.
type Forwarder struct {
	DB     *sql.DB
	Logger *slog.Logger
	// Interval is how often new events are looked for.
	Interval time.Duration
}

// Run forwards events until ctx ends.
func (f *Forwarder) Run(ctx context.Context) {
	for ctx.Err() == nil {
		if err := f.runLocked(ctx); err != nil && ctx.Err() == nil {
			f.Logger.WarnContext(ctx, "forwarding audit events failed; retrying", slog.Any("error", err))
			sleep(ctx, f.Interval)
		}
	}
}

// runLocked waits for the forwarding lock and forwards while it holds it.
func (f *Forwarder) runLocked(ctx context.Context) error {
	locker, err := database.NewLocker(ctx, f.DB)
	if err != nil {
		return err
	}
	defer func() { _ = locker.Close() }()
	for {
		err := locker.Lock(ctx, forwardLock, time.Minute)
		if err == nil {
			break
		}
		if !errors.Is(err, database.ErrLockTimeout) {
			return err
		}
	}
	for ctx.Err() == nil {
		n, err := f.ForwardOnce(ctx)
		if err != nil {
			return err
		}
		if n < forwardBatch {
			sleep(ctx, f.Interval)
		}
	}
	return nil
}

// ForwardOnce logs the next batch of events and returns their number.
func (f *Forwarder) ForwardOnce(ctx context.Context) (int, error) {
	q := db.New(f.DB)
	cursor, err := q.GetState(ctx, "forwarded")
	if err != nil {
		return 0, fmt.Errorf("audit: reading the forwarding position: %w", err)
	}
	rows, err := q.ListChain(ctx, db.ListChainParams{AfterSeq: cursor.Seq, Limit: forwardBatch})
	if err != nil {
		return 0, fmt.Errorf("audit: reading events to forward: %w", err)
	}
	for i := range rows {
		r := &rows[i]
		f.Logger.LogAttrs(ctx, slog.LevelInfo, "audit event",
			slog.Int64("seq", r.Seq),
			slog.String("hash", hex.EncodeToString(r.Hash)),
			slog.String("key_id", r.KeyID),
			slog.Int64("id", r.ID),
			slog.Time("occurred_at", r.OccurredAt),
			slog.String("action", r.Action),
			slog.String("outcome", r.Outcome),
			slog.Int64("actor_user_id", r.ActorUserID.Int64),
			slog.String("actor_name", r.ActorName),
			slog.Int64("token_id", r.TokenID.Int64),
			slog.String("target_type", r.TargetType),
			slog.String("target_id", r.TargetID),
			slog.String("client_ip", r.ClientIp),
			slog.String("request_id", r.RequestID),
			slog.Any("details", r.Details),
		)
	}
	if len(rows) == 0 {
		return 0, nil
	}
	if err := q.SetForwarded(ctx, rows[len(rows)-1].Seq); err != nil {
		return 0, fmt.Errorf("audit: storing the forwarding position: %w", err)
	}
	return len(rows), nil
}

func sleep(ctx context.Context, d time.Duration) {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
	case <-t.C:
	}
}
