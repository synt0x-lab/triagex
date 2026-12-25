package intel

import (
	"context"
	"database/sql"
	"fmt"
	"time"

	"github.com/synt0x-lab/triagex/internal/intel/db"
	"github.com/synt0x-lab/triagex/internal/notify/outbox"
	"github.com/synt0x-lab/triagex/internal/platform/database"
)

const (
	// FailureNotice is how long the download must fail before Instance Admins are told.
	FailureNotice = 3 * 24 * time.Hour
	// abandonedAfter: a load still being written after this was abandoned.
	abandonedAfter = time.Hour
)

// Problems of the intelligence that Instance Admins are told about once (outbox
// details).
const (
	ProblemStale    = "stale"
	ProblemDownload = "download_failing"
)

// Check runs hourly: it tells Instance Admins once when data is stale or the
// download has failed for three days (until a new load, or a successful download),
// discards abandoned loads and deletes the rows of loads nobody uses.
func (s *Service) Check(ctx context.Context) error {
	q := db.New(s.db)
	now := s.now()
	if _, err := q.DiscardAbandoned(ctx, now.Add(-abandonedAfter)); err != nil {
		return fmt.Errorf("intel: discarding abandoned loads: %w", err)
	}
	if err := s.deleteUnused(ctx, q); err != nil {
		return err
	}
	states, err := q.GetStates(ctx)
	if err != nil {
		return fmt.Errorf("intel: reading the state: %w", err)
	}
	enabled, err := s.downloadEnabled(ctx, s.db)
	if err != nil {
		return err
	}
	for i := range states {
		st := &states[i]
		k := Kind(st.Kind)
		if st.CurrentLoadID.Valid && !st.StaleNotifiedAt.Valid {
			cur, err := q.GetLoad(ctx, st.CurrentLoadID.Int64)
			if err != nil {
				return fmt.Errorf("intel: reading the current load: %w", err)
			}
			if age := now.Sub(cur.FileDate); age > StaleAfter(k) {
				if err := s.announce(ctx, k, ProblemStale, age, func(q *db.Queries) error {
					return q.MarkStaleNotified(ctx, db.MarkStaleNotifiedParams{At: sql.NullTime{Time: now, Valid: true}, Kind: st.Kind})
				}); err != nil {
					return err
				}
			}
		}
		if enabled && st.DownloadFailingSince.Valid && !st.FailureNotifiedAt.Valid {
			if age := now.Sub(st.DownloadFailingSince.Time); age >= FailureNotice {
				if err := s.announce(ctx, k, ProblemDownload, age, func(q *db.Queries) error {
					return q.MarkFailureNotified(ctx, db.MarkFailureNotifiedParams{At: sql.NullTime{Time: now, Valid: true}, Kind: st.Kind})
				}); err != nil {
					return err
				}
			}
		}
	}
	return nil
}

// announce records a problem for the notification dispatcher and marks it told, in
// one transaction.
func (s *Service) announce(ctx context.Context, k Kind, problem string, age time.Duration, mark func(*db.Queries) error) error {
	return database.InTx(ctx, s.db, func(tx *sql.Tx) error {
		if err := mark(db.New(tx)); err != nil {
			return fmt.Errorf("intel: marking the %s problem: %w", k, err)
		}
		return outbox.Record(ctx, tx, outbox.Event{
			Event:   outbox.EventIntelProblem,
			Details: map[string]any{"kind": string(k), "problem": problem, "days": int(age / (24 * time.Hour))},
		}, s.now())
	})
}

// deleteUnused deletes the rows of replaced and discarded loads in batches, then
// forgets old load records (the audit log keeps every load).
func (s *Service) deleteUnused(ctx context.Context, q *db.Queries) error {
	unused, err := q.ListUnusedLoads(ctx)
	if err != nil {
		return fmt.Errorf("intel: listing unused loads: %w", err)
	}
	for _, l := range unused {
		del := q.DeleteKEVRows
		if Kind(l.Kind) == KindEPSS {
			del = q.DeleteEPSSRows
		}
		for {
			n, err := del(ctx, l.ID)
			if err != nil {
				return fmt.Errorf("intel: deleting the rows of load %d: %w", l.ID, err)
			}
			if n == 0 {
				break
			}
		}
	}
	if _, err := q.PruneLoads(ctx); err != nil {
		return fmt.Errorf("intel: pruning loads: %w", err)
	}
	return nil
}
