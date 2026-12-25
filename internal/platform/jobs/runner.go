package jobs

import (
	"context"
	crand "crypto/rand"
	"database/sql"
	"encoding/hex"
	"errors"
	"fmt"
	"log/slog"
	"math/rand/v2"
	"os"
	"slices"
	"strconv"
	"sync"
	"time"

	"github.com/synt0x-lab/triagex/internal/platform/jobs/db"
)

// Causes of a canceled job context.
var (
	errShutdown  = errors.New("jobs: runner stopped")
	errLeaseLost = errors.New("jobs: lease lost")
	// errLeaseExpired is recorded for jobs whose worker stopped renewing the lease.
	errLeaseExpired = errors.New("worker stopped responding (lease expired)")
)

// stateTimeout bounds the database updates that record a job's outcome. They use a
// context that is not canceled by shutdown, so that outcomes are not lost.
const stateTimeout = 30 * time.Second

// Config configures a Runner.
type Config struct {
	// Workers is the number of jobs run in parallel.
	Workers int
	// PollInterval is how often idle workers look for due jobs (they are also woken
	// by Queue.Notify).
	PollInterval time.Duration
	// Lease is how long a claimed job stays reserved without renewal. Running jobs
	// renew it every Lease/3; expired leases are checked every Lease/4.
	Lease time.Duration
	// Backoff returns the delay before the next attempt after attempt n failed.
	// Default: 10s doubled per attempt, at most 1h, with ±20% jitter.
	Backoff func(attempt int) time.Duration
	// Periodic jobs are enqueued once per interval (see Periodic). Each needs a handler.
	Periodic []Periodic
	// ScheduleInterval is how often due periodic jobs are enqueued (default 1m, the
	// shortest interval a periodic job may have). Longer than a job's interval, the job
	// runs less often than it says; the runner warns.
	ScheduleInterval time.Duration
	Logger           *slog.Logger
}

// DefaultBackoff is the default retry delay after attempt n (1-based) failed.
func DefaultBackoff(attempt int) time.Duration {
	d := 10 * time.Second << min(max(attempt-1, 0), 10)
	d = min(d, time.Hour)
	jitter := 0.8 + 0.4*rand.Float64() //nolint:gosec // G404: jitter needs no cryptographic randomness.
	return time.Duration(float64(d) * jitter)
}

// Runner runs the workers of one process.
type Runner struct {
	q        *Queue
	cfg      Config
	log      *slog.Logger
	handlers map[string]Handler
	kinds    []string
	instance string

	stop       chan struct{}
	jobsCtx    context.Context // the parent of all job contexts, canceled by Stop
	cancelJobs context.CancelCauseFunc
	wg         sync.WaitGroup
	startOnce  sync.Once
	stopOnce   sync.Once
}

// NewRunner returns a runner for the given handlers, keyed by job kind. Workers only
// claim jobs of these kinds.
func NewRunner(q *Queue, cfg Config, handlers map[string]Handler) *Runner {
	if cfg.Workers <= 0 {
		cfg.Workers = 1
	}
	if cfg.PollInterval <= 0 {
		cfg.PollInterval = time.Second
	}
	if cfg.Lease <= 0 {
		cfg.Lease = 5 * time.Minute
	}
	if cfg.Backoff == nil {
		cfg.Backoff = DefaultBackoff
	}
	if cfg.Logger == nil {
		cfg.Logger = slog.Default()
	}
	if cfg.ScheduleInterval <= 0 {
		cfg.ScheduleInterval = defaultScheduleInterval
	}
	if shortest := shortestEvery(cfg.Periodic); shortest > 0 && cfg.ScheduleInterval > shortest {
		cfg.Logger.Warn("periodic jobs are scheduled less often than their interval",
			"component", "jobs", "schedule_interval", cfg.ScheduleInterval, "shortest_interval", shortest)
	}
	for _, p := range cfg.Periodic {
		if _, ok := handlers[p.Kind]; !ok || p.Every < time.Minute {
			panic(fmt.Sprintf("jobs: periodic job %q needs a handler and an interval of at least 1m", p.Kind))
		}
	}
	kinds := make([]string, 0, len(handlers))
	for kind := range handlers {
		kinds = append(kinds, kind)
	}
	slices.Sort(kinds)
	return &Runner{
		q:        q,
		cfg:      cfg,
		log:      cfg.Logger.With("component", "jobs"),
		handlers: handlers,
		kinds:    kinds,
		instance: instanceID(),
		stop:     make(chan struct{}),
	}
}

// Start starts the workers and the reaper. ctx provides values (not cancellation)
// for the job contexts; use Stop to stop the runner.
func (r *Runner) Start(ctx context.Context) {
	r.startOnce.Do(func() {
		r.jobsCtx, r.cancelJobs = context.WithCancelCause(context.WithoutCancel(ctx))
		if len(r.kinds) == 0 {
			return
		}
		r.wg.Add(r.cfg.Workers + 1)
		for i := range r.cfg.Workers {
			go r.work(i + 1)
		}
		go r.reap()
		if len(r.cfg.Periodic) > 0 {
			r.wg.Add(1)
			go r.schedule()
		}
		r.log.InfoContext(ctx, "job runner started", "workers", r.cfg.Workers, "kinds", r.kinds, "instance", r.instance)
	})
}

// Stop stops claiming jobs and waits for running jobs until ctx is done. Jobs still
// running then are canceled; they go back to the queue without counting the attempt.
// Stop returns ctx.Err() if it had to cancel jobs.
func (r *Runner) Stop(ctx context.Context) error {
	var err error
	r.stopOnce.Do(func() {
		close(r.stop)
		done := make(chan struct{})
		go func() { r.wg.Wait(); close(done) }()
		select {
		case <-done:
		case <-ctx.Done():
			err = ctx.Err()
			r.log.WarnContext(ctx, "canceling running jobs")
			if r.cancelJobs != nil {
				r.cancelJobs(errShutdown)
			}
			<-done
		}
		if r.cancelJobs != nil {
			r.cancelJobs(errShutdown)
		}
		r.log.Info("job runner stopped")
	})
	return err
}

func (r *Runner) stopping() bool {
	select {
	case <-r.stop:
		return true
	default:
		return false
	}
}

// wait blocks until a notification, the poll interval or Stop; false means Stop.
func (r *Runner) wait() bool {
	select {
	case <-r.stop:
		return false
	case <-r.q.wake:
		return true
	case <-time.After(r.cfg.PollInterval):
		return true
	}
}

func (r *Runner) work(worker int) {
	defer r.wg.Done()
	for !r.stopping() {
		job, lock, ok, err := r.claim(worker)
		if err != nil {
			r.log.ErrorContext(r.jobsCtx, "claiming a job failed", "error", err)
		}
		if !ok {
			if !r.wait() {
				return
			}
			continue
		}
		// More jobs may be due: let another idle worker look.
		r.q.Notify()
		r.execute(job, lock)
	}
}

// claim reserves the next due job. The lock token identifies this claim.
func (r *Runner) claim(worker int) (Job, string, bool, error) {
	ctx, cancel := context.WithTimeout(r.jobsCtx, stateTimeout)
	defer cancel()
	tx, err := r.q.db.BeginTx(ctx, &sql.TxOptions{Isolation: sql.LevelReadCommitted})
	if err != nil {
		return Job{}, "", false, fmt.Errorf("beginning transaction: %w", err)
	}
	defer func() { _ = tx.Rollback() }()

	qtx := db.New(tx)
	row, err := qtx.SelectDueJob(ctx, r.kinds)
	if errors.Is(err, sql.ErrNoRows) {
		return Job{}, "", false, nil
	}
	if err != nil {
		return Job{}, "", false, fmt.Errorf("selecting a due job: %w", err)
	}
	lock := r.instance + "/" + strconv.Itoa(worker) + "/" + randomHex(4)
	if err := qtx.MarkJobRunning(ctx, db.MarkJobRunningParams{LockedBy: lock, LeaseUs: r.cfg.Lease.Microseconds(), ID: row.ID}); err != nil {
		return Job{}, "", false, fmt.Errorf("marking job %d running: %w", row.ID, err)
	}
	if err := tx.Commit(); err != nil {
		return Job{}, "", false, fmt.Errorf("committing claim of job %d: %w", row.ID, err)
	}
	return Job{
		ID:          row.ID,
		Kind:        row.Kind,
		Payload:     row.Payload,
		Attempt:     int(row.Attempts) + 1,
		MaxAttempts: int(row.MaxAttempts),
	}, lock, true, nil
}

// execute runs a claimed job and records its outcome.
func (r *Runner) execute(job Job, lock string) {
	log := r.log.With("job_id", job.ID, "kind", job.Kind, "attempt", job.Attempt)
	ctx, cancel := context.WithCancelCause(r.jobsCtx)
	defer cancel(nil)

	renewDone := make(chan struct{})
	renewStop := make(chan struct{})
	go func() {
		defer close(renewDone)
		r.renew(ctx, cancel, job.ID, lock, renewStop, log)
	}()
	started := time.Now()
	err := r.call(ctx, job)
	close(renewStop)
	<-renewDone

	cause := context.Cause(ctx)
	sctx, scancel := context.WithTimeout(context.WithoutCancel(r.jobsCtx), stateTimeout)
	defer scancel()
	q := db.New(r.q.db)
	elapsed := time.Since(started).Round(time.Millisecond)

	switch {
	case errors.Is(cause, errLeaseLost):
		log.WarnContext(sctx, "job lease lost; its outcome is discarded", "error", err)
	case err == nil:
		r.check(sctx, log, "completing job", func() (int64, error) {
			return q.CompleteJob(sctx, db.CompleteJobParams{ID: job.ID, LockedBy: lock})
		})
		log.InfoContext(sctx, "job succeeded", "duration", elapsed)
	case errors.Is(cause, errShutdown):
		r.check(sctx, log, "releasing job", func() (int64, error) {
			return q.ReleaseJob(sctx, db.ReleaseJobParams{ID: job.ID, LockedBy: lock})
		})
		log.InfoContext(sctx, "job interrupted by shutdown; requeued")
	case IsPermanent(err) || job.Attempt >= job.MaxAttempts:
		log.WarnContext(sctx, "job failed permanently", "error", err, "duration", elapsed)
		r.giveUp(sctx, log, job, lock, err, false)
	default:
		delay := max(r.cfg.Backoff(job.Attempt), retryDelay(err))
		log.WarnContext(sctx, "job failed; will retry", "error", err, "retry_in", delay.Round(time.Second))
		r.check(sctx, log, "scheduling retry", func() (int64, error) {
			return q.RetryJob(sctx, db.RetryJobParams{
				LastError: errorText(err), DelayUs: delay.Microseconds(), ID: job.ID, LockedBy: lock,
			})
		})
	}
}

// call runs the handler; a panic fails the job permanently instead of the worker.
func (r *Runner) call(ctx context.Context, job Job) (err error) {
	defer func() {
		if v := recover(); v != nil {
			err = Permanent(fmt.Errorf("panic in %s handler: %v", job.Kind, v))
		}
	}()
	return r.handlers[job.Kind].Run(ctx, job)
}

// renew extends the lease every Lease/3 until stop is closed. If the job is no longer
// ours (the reaper took it after a long database outage), the job is canceled.
func (r *Runner) renew(ctx context.Context, cancel context.CancelCauseFunc, id int64, lock string, stop <-chan struct{}, log *slog.Logger) {
	t := time.NewTicker(max(r.cfg.Lease/3, 10*time.Millisecond))
	defer t.Stop()
	q := db.New(r.q.db)
	for {
		select {
		case <-stop:
			return
		case <-ctx.Done():
			return
		case <-t.C:
			n, err := q.ExtendJobLease(ctx, db.ExtendJobLeaseParams{LeaseUs: r.cfg.Lease.Microseconds(), ID: id, LockedBy: lock})
			switch {
			case err != nil:
				log.WarnContext(ctx, "extending job lease failed", "error", err)
			case n == 0:
				cancel(errLeaseLost)
				return
			}
		}
	}
}

// giveUp marks the job dead and calls its Failed hook in the same transaction.
// expiredOnly guards the reaper against jobs whose lease was renewed meanwhile.
func (r *Runner) giveUp(ctx context.Context, log *slog.Logger, job Job, lock string, cause error, expiredOnly bool) {
	kill := func(tx db.DBTX) (int64, error) {
		return db.New(tx).KillJob(ctx, db.KillJobParams{
			LastError: errorText(cause), ID: job.ID, LockedBy: lock, ExpiredOnly: flag(expiredOnly),
		})
	}
	failed := r.handlers[job.Kind].Failed
	if failed != nil {
		err := r.inTx(ctx, func(tx *sql.Tx) error {
			n, err := kill(tx)
			if err != nil || n == 0 {
				return err
			}
			return failed(ctx, tx, job, cause)
		})
		if err == nil {
			return
		}
		log.ErrorContext(ctx, "recording job failure failed", "error", err)
	}
	r.check(ctx, log, "marking job dead", func() (int64, error) { return kill(r.q.db) })
}

func (r *Runner) inTx(ctx context.Context, fn func(tx *sql.Tx) error) error {
	tx, err := r.q.db.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("beginning transaction: %w", err)
	}
	defer func() { _ = tx.Rollback() }()
	if err := fn(tx); err != nil {
		return err
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("committing: %w", err)
	}
	return nil
}

// check runs a guarded state update and logs failures; 0 rows means the job was taken
// over meanwhile (its lease expired and the reaper requeued it).
func (r *Runner) check(ctx context.Context, log *slog.Logger, what string, update func() (int64, error)) {
	n, err := update()
	switch {
	case err != nil:
		log.ErrorContext(ctx, what+" failed", "error", err)
	case n == 0:
		log.WarnContext(ctx, what+": the job is no longer held by this worker")
	}
}

// reap retries or gives up jobs whose lease expired, every Lease/4.
func (r *Runner) reap() {
	defer r.wg.Done()
	t := time.NewTicker(max(r.cfg.Lease/4, 10*time.Millisecond))
	defer t.Stop()
	for {
		select {
		case <-r.stop:
			return
		case <-t.C:
			r.reapOnce()
		}
	}
}

func (r *Runner) reapOnce() {
	ctx, cancel := context.WithTimeout(context.WithoutCancel(r.jobsCtx), stateTimeout)
	defer cancel()
	q := db.New(r.q.db)
	rows, err := q.ListExpiredJobs(ctx, r.kinds)
	if err != nil {
		r.log.ErrorContext(ctx, "listing expired jobs failed", "error", err)
		return
	}
	for _, row := range rows {
		job := Job{ID: row.ID, Kind: row.Kind, Payload: row.Payload, Attempt: int(row.Attempts), MaxAttempts: int(row.MaxAttempts)}
		log := r.log.With("job_id", job.ID, "kind", job.Kind, "attempt", job.Attempt, "locked_by", row.LockedBy)
		if job.Attempt >= job.MaxAttempts {
			log.WarnContext(ctx, "job lease expired on its last attempt; giving up")
			r.giveUp(ctx, log, job, row.LockedBy, errLeaseExpired, true)
			continue
		}
		log.WarnContext(ctx, "job lease expired; requeued")
		if _, err := q.RetryJob(ctx, db.RetryJobParams{
			LastError: errLeaseExpired.Error(), DelayUs: 0, ID: job.ID, LockedBy: row.LockedBy, ExpiredOnly: 1,
		}); err != nil {
			log.ErrorContext(ctx, "requeueing expired job failed", "error", err)
		}
	}
	if len(rows) > 0 {
		r.q.Notify()
	}
}

func flag(b bool) int64 {
	if b {
		return 1
	}
	return 0
}

// instanceID identifies this process in locked_by: host name, process ID and a random
// suffix (container restarts reuse PIDs).
func instanceID() string {
	host, err := os.Hostname()
	if err != nil || host == "" {
		host = "unknown"
	}
	if len(host) > 64 {
		host = host[:64]
	}
	return host + ":" + strconv.Itoa(os.Getpid()) + ":" + randomHex(3)
}

func randomHex(n int) string {
	b := make([]byte, n)
	_, _ = crand.Read(b) // crypto/rand.Read never fails (Go 1.24+)
	return hex.EncodeToString(b)
}
