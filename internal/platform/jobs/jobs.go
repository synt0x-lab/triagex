// Package jobs is a background job queue stored in MySQL.
//
// Jobs are enqueued in the transaction of the change that needs them, so a change is
// never committed without its job. Workers claim due jobs with SELECT … FOR UPDATE
// SKIP LOCKED under READ COMMITTED, so workers and instances sharing a database never
// block each other. A claimed job holds a lease that its worker renews while the job
// runs; when a worker dies, the lease expires and the reaper retries the job.
//
// All times come from the database clock (NOW(6), UTC per session), so instances with
// skewed clocks agree on run_at and lease expiry. Every state change of a running job
// is guarded by its lock token (locked_by): a worker that lost its lease cannot
// overwrite the state set by the reaper or the job's next owner.
//
// Delivery is at least once: a job can run again after a crash or a lost lease, so
// handlers must be idempotent.
package jobs

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/synt0x-lab/triagex/internal/platform/database"
	"github.com/synt0x-lab/triagex/internal/platform/jobs/db"
)

// DefaultMaxAttempts is the number of attempts of a job enqueued without MaxAttempts.
const DefaultMaxAttempts = 5

// maxErrorLength is the length of jobs.last_error (characters).
const maxErrorLength = 2000

// ErrDuplicate is returned by Enqueue when a job with the same unique key exists.
var ErrDuplicate = errors.New("jobs: a job with this unique key exists")

// Job is a claimed job as passed to its handler.
type Job struct {
	ID      int64
	Kind    string
	Payload json.RawMessage
	// Attempt is 1 for the first run.
	Attempt     int
	MaxAttempts int
}

// Decode unmarshals the payload into v.
func (j Job) Decode(v any) error {
	if err := json.Unmarshal(j.Payload, v); err != nil {
		return Permanent(fmt.Errorf("jobs: decoding payload of %s job %d: %w", j.Kind, j.ID, err))
	}
	return nil
}

// Handler processes the jobs of one kind.
type Handler struct {
	// Run does the work. A nil error completes the job. An error retries it with
	// backoff, unless it is permanent (see Permanent) or the attempts are exhausted.
	// ctx is canceled when the server shuts down or the job's lease is lost.
	Run func(ctx context.Context, job Job) error
	// Failed is optional. It is called in the transaction that gives the job up — a
	// permanent error, the last attempt failed, or the worker running the last
	// attempt died — so that the job's owner can record the failure atomically.
	// If it returns an error, the job is given up without it (and the error logged).
	Failed func(ctx context.Context, tx *sql.Tx, job Job, cause error) error
}

// permanentError marks an error that retrying cannot fix.
type permanentError struct{ err error }

func (e permanentError) Error() string { return e.err.Error() }
func (e permanentError) Unwrap() error { return e.err }

// Permanent marks err as permanent: the job fails at once instead of being retried.
func Permanent(err error) error {
	if err == nil {
		return nil
	}
	return permanentError{err: err}
}

// IsPermanent reports whether err was marked with Permanent.
func IsPermanent(err error) bool {
	var p permanentError
	return errors.As(err, &p)
}

// retryAfterError asks for the next attempt not before a delay, e.g. the Retry-After
// of a rate-limited API.
type retryAfterError struct {
	err   error
	delay time.Duration
}

func (e retryAfterError) Error() string { return e.err.Error() }
func (e retryAfterError) Unwrap() error { return e.err }

// RetryAfter marks err as retryable not before delay: the runner waits for the
// longer of delay and its backoff. Attempts still count.
func RetryAfter(err error, delay time.Duration) error {
	if err == nil {
		return nil
	}
	return retryAfterError{err: err, delay: delay}
}

// retryDelay returns the delay requested with RetryAfter, 0 without one.
func retryDelay(err error) time.Duration {
	var r retryAfterError
	if errors.As(err, &r) {
		return r.delay
	}
	return 0
}

// EnqueueOptions are optional settings of a new job.
type EnqueueOptions struct {
	// Delay postpones the first run.
	Delay time.Duration
	// MaxAttempts defaults to DefaultMaxAttempts.
	MaxAttempts int
	// UniqueKey deduplicates jobs: while a job with the key exists (in any state,
	// until it is pruned), Enqueue returns ErrDuplicate. Periodic jobs use keys such
	// as "retention:2026-11-14" so that only one instance enqueues them. A job queued
	// for a change must name the change in its key ("license.reevaluate@revision:4",
	// "intel.apply@load:17"): a fixed key would still be taken after the first job ran
	// and silently drop every later change's job; test it with two changes.
	UniqueKey string
}

// Queue enqueues jobs and wakes the local runner.
type Queue struct {
	db   *sql.DB
	wake chan struct{}
}

// NewQueue returns a queue on db.
func NewQueue(sqlDB *sql.DB) *Queue {
	return &Queue{db: sqlDB, wake: make(chan struct{}, 1)}
}

// Enqueue adds a job. Pass the transaction of the change that needs the job, and call
// Notify after it is committed so that a local worker starts at once instead of at
// its next poll.
func (q *Queue) Enqueue(ctx context.Context, tx db.DBTX, kind string, payload any, opts EnqueueOptions) (int64, error) {
	data, err := json.Marshal(payload)
	if err != nil {
		return 0, fmt.Errorf("jobs: encoding %s payload: %w", kind, err)
	}
	if opts.MaxAttempts <= 0 {
		opts.MaxAttempts = DefaultMaxAttempts
	}
	id, err := db.New(tx).InsertJob(ctx, db.InsertJobParams{
		Kind:        kind,
		Payload:     data,
		DelayUs:     max(opts.Delay, 0).Microseconds(),
		MaxAttempts: int32(min(opts.MaxAttempts, 1000)), //nolint:gosec // G115: bounded above.
		UniqueKey:   sql.NullString{String: opts.UniqueKey, Valid: opts.UniqueKey != ""},
	})
	if database.DuplicateKeyName(err) == "uq_jobs_unique_key" {
		return 0, ErrDuplicate
	}
	if err != nil {
		return 0, fmt.Errorf("jobs: enqueueing %s: %w", kind, err)
	}
	return id, nil
}

// Notify wakes an idle local worker. It never blocks.
func (q *Queue) Notify() {
	select {
	case q.wake <- struct{}{}:
	default:
	}
}

// State is the state of a job.
type State string

// Job states.
const (
	StatePending   State = "pending"
	StateRunning   State = "running"
	StateSucceeded State = "succeeded"
	StateDead      State = "dead"
)

// Info is the stored state of a job, for inspection and tests.
type Info struct {
	ID          int64
	Kind        string
	State       State
	Attempts    int
	MaxAttempts int
	LastError   string
	RunAt       time.Time
	FinishedAt  time.Time
}

// Get returns the stored state of a job.
func (q *Queue) Get(ctx context.Context, id int64) (Info, error) {
	r, err := db.New(q.db).GetJob(ctx, id)
	if err != nil {
		return Info{}, fmt.Errorf("jobs: reading job %d: %w", id, err)
	}
	return Info{
		ID:          r.ID,
		Kind:        r.Kind,
		State:       State(r.State),
		Attempts:    int(r.Attempts),
		MaxAttempts: int(r.MaxAttempts),
		LastError:   r.LastError,
		RunAt:       r.RunAt,
		FinishedAt:  r.FinishedAt.Time,
	}, nil
}

// errorText bounds an error message to the column length.
func errorText(err error) string {
	s := err.Error()
	if utf8.RuneCountInString(s) <= maxErrorLength {
		return s
	}
	var b strings.Builder
	n := 0
	for _, r := range s {
		if n == maxErrorLength-1 {
			break
		}
		b.WriteRune(r)
		n++
	}
	b.WriteString("…")
	return b.String()
}
