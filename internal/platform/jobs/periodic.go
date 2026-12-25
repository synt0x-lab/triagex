package jobs

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"strconv"
	"time"

	"github.com/synt0x-lab/triagex/internal/platform/jobs/db"
)

// Periodic is a job that the runner enqueues once per interval. Every instance
// schedules it; the unique key "<kind>@<start of the interval>" lets only one of them
// enqueue it per interval. Its handler gets an empty payload and must be idempotent:
// instances with skewed clocks can run it twice around an interval boundary.
type Periodic struct {
	Kind  string
	Every time.Duration
}

// uniqueKey returns the unique key of the interval that contains now.
func (p Periodic) uniqueKey(now time.Time) string {
	return p.Kind + "@" + strconv.FormatInt(now.UTC().Truncate(p.Every).Unix(), 10)
}

// defaultScheduleInterval is how often the runner tries to enqueue periodic jobs: the
// shortest interval a periodic job may have, so that a job of every minute runs every
// minute. An attempt for a job whose interval has not ended is one refused
// insert.
const defaultScheduleInterval = time.Minute

// shortestEvery returns the shortest interval of the periodic jobs, zero without any.
func shortestEvery(periodic []Periodic) time.Duration {
	var out time.Duration
	for _, p := range periodic {
		if out == 0 || p.Every < out {
			out = p.Every
		}
	}
	return out
}

// schedule enqueues the due periodic jobs at start and then every ScheduleInterval.
func (r *Runner) schedule() {
	defer r.wg.Done()
	ticker := time.NewTicker(r.cfg.ScheduleInterval)
	defer ticker.Stop()
	for {
		r.enqueuePeriodic()
		select {
		case <-r.stop:
			return
		case <-ticker.C:
		}
	}
}

func (r *Runner) enqueuePeriodic() {
	ctx, cancel := context.WithTimeout(r.jobsCtx, stateTimeout)
	defer cancel()
	enqueued := false
	for _, p := range r.cfg.Periodic {
		_, err := r.q.Enqueue(ctx, r.q.db, p.Kind, struct{}{}, EnqueueOptions{UniqueKey: p.uniqueKey(time.Now())})
		switch {
		case err == nil:
			enqueued = true
		case errors.Is(err, ErrDuplicate):
		default:
			r.log.WarnContext(ctx, "scheduling periodic job failed", "kind", p.Kind, "error", err)
		}
	}
	if enqueued {
		r.q.Notify()
	}
}

// KindPrune is the kind of the job that deletes old finished jobs.
const KindPrune = "jobs.prune"

// pruneBatch is the number of jobs deleted per statement.
const pruneBatch = 1000

// PruneHandler returns the handler of KindPrune: it deletes succeeded jobs that
// finished longer than succeeded ago and dead jobs that died longer than dead ago.
// Unique keys of periodic jobs are freed with their jobs, which is harmless because
// their interval is over.
func (q *Queue) PruneHandler(succeeded, dead time.Duration, log *slog.Logger) Handler {
	return Handler{Run: func(ctx context.Context, _ Job) error {
		for state, age := range map[State]time.Duration{StateSucceeded: succeeded, StateDead: dead} {
			n, err := q.prune(ctx, state, age)
			if err != nil {
				return err
			}
			if n > 0 {
				log.InfoContext(ctx, "pruned finished jobs", "state", state, "deleted", n)
			}
		}
		return nil
	}}
}

// prune deletes jobs of state that finished more than age ago and returns how many.
func (q *Queue) prune(ctx context.Context, state State, age time.Duration) (int64, error) {
	var total int64
	for {
		n, err := db.New(q.db).PruneJobs(ctx, db.PruneJobsParams{
			State: string(state), AgeUs: age.Microseconds(), Limit: pruneBatch,
		})
		if err != nil {
			return total, fmt.Errorf("jobs: pruning %s jobs: %w", state, err)
		}
		total += n
		if n < pruneBatch {
			return total, nil
		}
		if err := ctx.Err(); err != nil {
			return total, err
		}
	}
}
