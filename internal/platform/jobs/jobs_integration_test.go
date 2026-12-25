//go:build integration

package jobs_test

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/synt0x-lab/triagex/internal/platform/database/dbtest"
	"github.com/synt0x-lab/triagex/internal/platform/jobs"
)

const kind = "test.echo"

type payload struct {
	N int `json:"n"`
}

func testConfig() jobs.Config {
	return jobs.Config{
		Workers:      2,
		PollInterval: 20 * time.Millisecond,
		Lease:        300 * time.Millisecond,
		Backoff:      func(int) time.Duration { return 0 },
		Logger:       slog.New(slog.NewTextHandler(io.Discard, nil)),
	}
}

func start(t *testing.T, q *jobs.Queue, cfg jobs.Config, h jobs.Handler) {
	t.Helper()
	r := jobs.NewRunner(q, cfg, map[string]jobs.Handler{kind: h})
	r.Start(t.Context())
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = r.Stop(ctx)
	})
}

func enqueue(t *testing.T, q *jobs.Queue, sqlDB *sql.DB, n int, opts jobs.EnqueueOptions) int64 {
	t.Helper()
	id, err := q.Enqueue(t.Context(), sqlDB, kind, payload{N: n}, opts)
	if err != nil {
		t.Fatal(err)
	}
	q.Notify()
	return id
}

// waitState polls until the job reaches state.
func waitState(t *testing.T, q *jobs.Queue, id int64, state jobs.State) jobs.Info {
	t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	for {
		info, err := q.Get(t.Context(), id)
		if err != nil {
			t.Fatal(err)
		}
		if info.State == state {
			return info
		}
		if time.Now().After(deadline) {
			t.Fatalf("job %d: state %s (last error %q), want %s", id, info.State, info.LastError, state)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

// failures records Failed hook calls in the hook's transaction.
func failuresTable(t *testing.T, sqlDB *sql.DB) func(context.Context, *sql.Tx, jobs.Job, error) error {
	t.Helper()
	// A test-only table: created as root, the application account has DML only.
	if _, err := dbtest.Root(t, sqlDB).ExecContext(t.Context(), "CREATE TABLE failures (job_id BIGINT NOT NULL, cause VARCHAR(255) NOT NULL)"); err != nil {
		t.Fatal(err)
	}
	return func(ctx context.Context, tx *sql.Tx, job jobs.Job, cause error) error {
		_, err := tx.ExecContext(ctx, "INSERT INTO failures VALUES (?, ?)", job.ID, cause.Error())
		return err
	}
}

func failureCauses(t *testing.T, sqlDB *sql.DB, id int64) []string {
	t.Helper()
	rows, err := sqlDB.QueryContext(t.Context(), "SELECT cause FROM failures WHERE job_id = ?", id)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	var causes []string
	for rows.Next() {
		var c string
		if err := rows.Scan(&c); err != nil {
			t.Fatal(err)
		}
		causes = append(causes, c)
	}
	if err := rows.Err(); err != nil {
		t.Fatal(err)
	}
	return causes
}

func TestJobRunsAndSucceeds(t *testing.T) {
	t.Parallel()
	sqlDB := dbtest.OpenMigrated(t)
	q := jobs.NewQueue(sqlDB)
	got := make(chan jobs.Job, 1)
	start(t, q, testConfig(), jobs.Handler{Run: func(_ context.Context, job jobs.Job) error {
		var p payload
		if err := job.Decode(&p); err != nil {
			return err
		}
		if p.N != 42 {
			return jobs.Permanent(fmt.Errorf("payload %+v", p))
		}
		got <- job
		return nil
	}})

	id := enqueue(t, q, sqlDB, 42, jobs.EnqueueOptions{})
	info := waitState(t, q, id, jobs.StateSucceeded)
	job := <-got
	if job.ID != id || job.Attempt != 1 || job.MaxAttempts != jobs.DefaultMaxAttempts || info.Attempts != 1 || info.FinishedAt.IsZero() {
		t.Errorf("job = %+v, info = %+v", job, info)
	}
}

func TestEnqueueIsTransactional(t *testing.T) {
	t.Parallel()
	sqlDB := dbtest.OpenMigrated(t)
	q := jobs.NewQueue(sqlDB)
	ctx := t.Context()

	tx, err := sqlDB.BeginTx(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	id, err := q.Enqueue(ctx, tx, kind, payload{}, jobs.EnqueueOptions{})
	if err != nil {
		t.Fatal(err)
	}
	_ = tx.Rollback()
	if _, err := q.Get(ctx, id); !errors.Is(err, sql.ErrNoRows) {
		t.Errorf("Get() after rollback error = %v", err)
	}

	opts := jobs.EnqueueOptions{UniqueKey: "daily:2026-11-14"}
	enqueue(t, q, sqlDB, 1, opts)
	if _, err := q.Enqueue(ctx, sqlDB, kind, payload{}, opts); !errors.Is(err, jobs.ErrDuplicate) {
		t.Errorf("second Enqueue() error = %v, want ErrDuplicate", err)
	}
}

func TestDelayedJobWaits(t *testing.T) {
	t.Parallel()
	sqlDB := dbtest.OpenMigrated(t)
	q := jobs.NewQueue(sqlDB)
	var ran atomic.Bool
	start(t, q, testConfig(), jobs.Handler{Run: func(context.Context, jobs.Job) error { ran.Store(true); return nil }})

	id := enqueue(t, q, sqlDB, 1, jobs.EnqueueOptions{Delay: time.Hour})
	time.Sleep(200 * time.Millisecond)
	if info, _ := q.Get(t.Context(), id); ran.Load() || info.State != jobs.StatePending {
		t.Errorf("delayed job ran: %+v", info)
	}
}

func TestRetryThenSuccess(t *testing.T) {
	t.Parallel()
	sqlDB := dbtest.OpenMigrated(t)
	q := jobs.NewQueue(sqlDB)
	var calls atomic.Int32
	start(t, q, testConfig(), jobs.Handler{Run: func(context.Context, jobs.Job) error {
		if calls.Add(1) == 1 {
			return errors.New("database hiccup")
		}
		return nil
	}})

	id := enqueue(t, q, sqlDB, 1, jobs.EnqueueOptions{})
	info := waitState(t, q, id, jobs.StateSucceeded)
	if info.Attempts != 2 || calls.Load() != 2 || info.LastError != "" {
		t.Errorf("info = %+v, calls = %d", info, calls.Load())
	}
}

func TestRetryIsDelayedByBackoff(t *testing.T) {
	t.Parallel()
	sqlDB := dbtest.OpenMigrated(t)
	q := jobs.NewQueue(sqlDB)
	cfg := testConfig()
	cfg.Backoff = func(int) time.Duration { return time.Hour }
	var calls atomic.Int32
	start(t, q, cfg, jobs.Handler{Run: func(context.Context, jobs.Job) error {
		calls.Add(1)
		return errors.New("transient")
	}})

	id := enqueue(t, q, sqlDB, 1, jobs.EnqueueOptions{})
	deadline := time.Now().Add(10 * time.Second)
	for {
		info, err := q.Get(t.Context(), id)
		if err != nil {
			t.Fatal(err)
		}
		if info.State == jobs.StatePending && info.Attempts == 1 {
			if info.LastError != "transient" || time.Until(info.RunAt) < 50*time.Minute {
				t.Errorf("retry = %+v", info)
			}
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("no retry scheduled: %+v", info)
		}
		time.Sleep(10 * time.Millisecond)
	}
	time.Sleep(100 * time.Millisecond)
	if calls.Load() != 1 {
		t.Errorf("calls = %d, want 1", calls.Load())
	}
}

func TestPermanentErrorAndPanicFailAtOnce(t *testing.T) {
	t.Parallel()
	sqlDB := dbtest.OpenMigrated(t)
	q := jobs.NewQueue(sqlDB)
	start(t, q, testConfig(), jobs.Handler{
		Run: func(_ context.Context, job jobs.Job) error {
			var p payload
			_ = job.Decode(&p)
			if p.N == 1 {
				return jobs.Permanent(errors.New("invalid report"))
			}
			panic("parser bug")
		},
		Failed: failuresTable(t, sqlDB),
	})

	permanent := enqueue(t, q, sqlDB, 1, jobs.EnqueueOptions{})
	panicked := enqueue(t, q, sqlDB, 2, jobs.EnqueueOptions{})
	if info := waitState(t, q, permanent, jobs.StateDead); info.Attempts != 1 || info.LastError != "invalid report" {
		t.Errorf("permanent: %+v", info)
	}
	if info := waitState(t, q, panicked, jobs.StateDead); info.Attempts != 1 || !strings.Contains(info.LastError, "panic in test.echo handler: parser bug") {
		t.Errorf("panicked: %+v", info)
	}
	if c := failureCauses(t, sqlDB, permanent); len(c) != 1 || c[0] != "invalid report" {
		t.Errorf("Failed calls = %q", c)
	}
	if c := failureCauses(t, sqlDB, panicked); len(c) != 1 {
		t.Errorf("Failed calls = %q", c)
	}
}

func TestExhaustedAttempts(t *testing.T) {
	t.Parallel()
	sqlDB := dbtest.OpenMigrated(t)
	q := jobs.NewQueue(sqlDB)
	start(t, q, testConfig(), jobs.Handler{
		Run:    func(_ context.Context, job jobs.Job) error { return fmt.Errorf("attempt %d failed", job.Attempt) },
		Failed: failuresTable(t, sqlDB),
	})

	id := enqueue(t, q, sqlDB, 1, jobs.EnqueueOptions{MaxAttempts: 3})
	info := waitState(t, q, id, jobs.StateDead)
	if info.Attempts != 3 || info.LastError != "attempt 3 failed" {
		t.Errorf("info = %+v", info)
	}
	if c := failureCauses(t, sqlDB, id); len(c) != 1 || c[0] != "attempt 3 failed" {
		t.Errorf("Failed calls = %q", c)
	}
}

func TestFailedHookErrorStillKillsJob(t *testing.T) {
	t.Parallel()
	sqlDB := dbtest.OpenMigrated(t)
	q := jobs.NewQueue(sqlDB)
	start(t, q, testConfig(), jobs.Handler{
		Run:    func(context.Context, jobs.Job) error { return jobs.Permanent(errors.New("bad")) },
		Failed: func(context.Context, *sql.Tx, jobs.Job, error) error { return errors.New("hook broken") },
	})
	id := enqueue(t, q, sqlDB, 1, jobs.EnqueueOptions{})
	waitState(t, q, id, jobs.StateDead)
}

// crash simulates a worker that claimed the job and died: the job is running with an
// expired lease.
func crash(t *testing.T, sqlDB *sql.DB, id int64, attempts int) {
	t.Helper()
	if _, err := sqlDB.ExecContext(t.Context(),
		`UPDATE jobs SET state = 'running', attempts = ?, locked_by = 'dead-host:1:abc/1/x',
		 locked_until = NOW(6) - INTERVAL 1 SECOND WHERE id = ?`, attempts, id); err != nil {
		t.Fatal(err)
	}
}

func TestExpiredLeaseIsRetried(t *testing.T) {
	t.Parallel()
	sqlDB := dbtest.OpenMigrated(t)
	q := jobs.NewQueue(sqlDB)
	failed := failuresTable(t, sqlDB)

	retried, err := q.Enqueue(t.Context(), sqlDB, kind, payload{N: 1}, jobs.EnqueueOptions{MaxAttempts: 3})
	if err != nil {
		t.Fatal(err)
	}
	lastAttempt, err := q.Enqueue(t.Context(), sqlDB, kind, payload{N: 2}, jobs.EnqueueOptions{MaxAttempts: 3})
	if err != nil {
		t.Fatal(err)
	}
	crash(t, sqlDB, retried, 1)
	crash(t, sqlDB, lastAttempt, 3)

	start(t, q, testConfig(), jobs.Handler{Run: func(context.Context, jobs.Job) error { return nil }, Failed: failed})

	if info := waitState(t, q, retried, jobs.StateSucceeded); info.Attempts != 2 {
		t.Errorf("retried: %+v", info)
	}
	info := waitState(t, q, lastAttempt, jobs.StateDead)
	if info.Attempts != 3 || !strings.Contains(info.LastError, "lease expired") {
		t.Errorf("last attempt: %+v", info)
	}
	if c := failureCauses(t, sqlDB, lastAttempt); len(c) != 1 || !strings.Contains(c[0], "lease expired") {
		t.Errorf("Failed calls = %q", c)
	}
}

func TestLongJobKeepsItsLease(t *testing.T) {
	t.Parallel()
	sqlDB := dbtest.OpenMigrated(t)
	q := jobs.NewQueue(sqlDB)
	var calls atomic.Int32
	// Runs for three leases: renewal must keep the reaper away.
	start(t, q, testConfig(), jobs.Handler{Run: func(ctx context.Context, _ jobs.Job) error {
		calls.Add(1)
		select {
		case <-time.After(900 * time.Millisecond):
			return nil
		case <-ctx.Done():
			return ctx.Err()
		}
	}})

	id := enqueue(t, q, sqlDB, 1, jobs.EnqueueOptions{})
	if info := waitState(t, q, id, jobs.StateSucceeded); info.Attempts != 1 || calls.Load() != 1 {
		t.Errorf("info = %+v, calls = %d", info, calls.Load())
	}
}

func TestLostLeaseCancelsJob(t *testing.T) {
	t.Parallel()
	sqlDB := dbtest.OpenMigrated(t)
	q := jobs.NewQueue(sqlDB)
	running := make(chan struct{})
	canceled := make(chan error, 1)
	start(t, q, testConfig(), jobs.Handler{Run: func(ctx context.Context, _ jobs.Job) error {
		close(running)
		<-ctx.Done()
		canceled <- context.Cause(ctx)
		return ctx.Err()
	}})

	id := enqueue(t, q, sqlDB, 1, jobs.EnqueueOptions{})
	<-running
	// Another owner took the job over (as the reaper of another instance would).
	if _, err := sqlDB.ExecContext(t.Context(), "UPDATE jobs SET locked_by = 'other' WHERE id = ?", id); err != nil {
		t.Fatal(err)
	}
	select {
	case cause := <-canceled:
		if cause == nil || !strings.Contains(cause.Error(), "lease lost") {
			t.Errorf("cause = %v", cause)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("job not canceled after losing its lease")
	}
	time.Sleep(50 * time.Millisecond)
	// The outcome was discarded: the new owner's state is untouched.
	if info, _ := q.Get(t.Context(), id); info.State != jobs.StateRunning {
		t.Errorf("state = %s, want running", info.State)
	}
}

func TestStopRequeuesInterruptedJobs(t *testing.T) {
	t.Parallel()
	sqlDB := dbtest.OpenMigrated(t)
	q := jobs.NewQueue(sqlDB)
	running := make(chan struct{})
	r := jobs.NewRunner(q, testConfig(), map[string]jobs.Handler{kind: {Run: func(ctx context.Context, _ jobs.Job) error {
		close(running)
		<-ctx.Done()
		return ctx.Err()
	}}})
	r.Start(t.Context())

	id := enqueue(t, q, sqlDB, 1, jobs.EnqueueOptions{})
	<-running
	ctx, cancel := context.WithTimeout(t.Context(), 100*time.Millisecond)
	defer cancel()
	if err := r.Stop(ctx); !errors.Is(err, context.DeadlineExceeded) {
		t.Errorf("Stop() error = %v, want DeadlineExceeded", err)
	}
	info, err := q.Get(t.Context(), id)
	if err != nil {
		t.Fatal(err)
	}
	if info.State != jobs.StatePending || info.Attempts != 0 {
		t.Errorf("interrupted job = %+v, want pending with 0 attempts", info)
	}
}

func TestStopWaitsForRunningJobs(t *testing.T) {
	t.Parallel()
	sqlDB := dbtest.OpenMigrated(t)
	q := jobs.NewQueue(sqlDB)
	running := make(chan struct{})
	r := jobs.NewRunner(q, testConfig(), map[string]jobs.Handler{kind: {Run: func(context.Context, jobs.Job) error {
		close(running)
		time.Sleep(200 * time.Millisecond)
		return nil
	}}})
	r.Start(t.Context())

	id := enqueue(t, q, sqlDB, 1, jobs.EnqueueOptions{})
	<-running
	if err := r.Stop(t.Context()); err != nil {
		t.Errorf("Stop() error = %v", err)
	}
	if info, _ := q.Get(t.Context(), id); info.State != jobs.StateSucceeded {
		t.Errorf("state = %s, want succeeded", info.State)
	}
}

// TestConcurrentRunnersRunEachJobOnce runs two runners (two instances) against one
// database: every job must run exactly once.
func TestConcurrentRunnersRunEachJobOnce(t *testing.T) {
	t.Parallel()
	sqlDB := dbtest.OpenMigrated(t)
	const n = 60
	var mu sync.Mutex
	runs := map[int]int{}
	handler := jobs.Handler{Run: func(_ context.Context, job jobs.Job) error {
		var p payload
		if err := job.Decode(&p); err != nil {
			return err
		}
		mu.Lock()
		runs[p.N]++
		mu.Unlock()
		time.Sleep(5 * time.Millisecond)
		return nil
	}}
	q1, q2 := jobs.NewQueue(sqlDB), jobs.NewQueue(sqlDB)
	cfg := testConfig()
	cfg.Workers = 4
	// Exactly once holds only while leases are renewed in time (jobs run at least
	// once): with the 300 ms of testConfig, a loaded machine (the whole
	// integration suite in parallel) let a lease expire and a job run twice. This test
	// is about claiming, not expiry, so it gets a lease no scheduler delay reaches.
	cfg.Lease = 5 * time.Second
	start(t, q1, cfg, handler)
	start(t, q2, cfg, handler)

	ids := make([]int64, n)
	for i := range n {
		ids[i] = enqueue(t, q1, sqlDB, i, jobs.EnqueueOptions{})
	}
	for _, id := range ids {
		waitState(t, q1, id, jobs.StateSucceeded)
	}
	mu.Lock()
	defer mu.Unlock()
	for i := range n {
		if runs[i] != 1 {
			t.Errorf("job %d ran %d times", i, runs[i])
		}
	}
}

func TestRunnerIgnoresUnknownKinds(t *testing.T) {
	t.Parallel()
	sqlDB := dbtest.OpenMigrated(t)
	q := jobs.NewQueue(sqlDB)
	start(t, q, testConfig(), jobs.Handler{Run: func(context.Context, jobs.Job) error { return nil }})
	id, err := q.Enqueue(t.Context(), sqlDB, "other.kind", payload{}, jobs.EnqueueOptions{})
	if err != nil {
		t.Fatal(err)
	}
	q.Notify()
	time.Sleep(150 * time.Millisecond)
	if info, _ := q.Get(t.Context(), id); info.State != jobs.StatePending {
		t.Errorf("state = %s, want pending", info.State)
	}
}

// TestPeriodicJobs runs two "instances" with the same periodic job: it is enqueued
// once per interval, whichever instance schedules it first.
func TestPeriodicJobs(t *testing.T) {
	t.Parallel()
	sqlDB := dbtest.OpenMigrated(t)
	q := jobs.NewQueue(sqlDB)
	var runs atomic.Int32
	cfg := testConfig()
	cfg.Periodic = []jobs.Periodic{{Kind: kind, Every: time.Hour}}
	cfg.ScheduleInterval = 50 * time.Millisecond
	h := jobs.Handler{Run: func(context.Context, jobs.Job) error { runs.Add(1); return nil }}
	start(t, q, cfg, h)
	start(t, jobs.NewQueue(sqlDB), cfg, h)

	deadline := time.Now().Add(5 * time.Second)
	for runs.Load() == 0 && time.Now().Before(deadline) {
		time.Sleep(20 * time.Millisecond)
	}
	time.Sleep(500 * time.Millisecond) // several more scheduling rounds of both instances
	var n int
	var key string
	if err := sqlDB.QueryRowContext(t.Context(), "SELECT COUNT(*), MAX(unique_key) FROM jobs WHERE kind = ?", kind).Scan(&n, &key); err != nil {
		t.Fatal(err)
	}
	// One interval can straddle the test only if it started just before a full hour.
	if runs.Load() < 1 || n < 1 || n > 2 || int(runs.Load()) != n || !strings.HasPrefix(key, kind+"@") {
		t.Errorf("runs = %d, jobs = %d (key %q); want one per interval", runs.Load(), n, key)
	}
}

func TestPeriodicJobNeedsHandler(t *testing.T) {
	t.Parallel()
	defer func() {
		if recover() == nil {
			t.Error("NewRunner() accepted a periodic job without handler")
		}
	}()
	cfg := testConfig()
	cfg.Periodic = []jobs.Periodic{{Kind: "unknown", Every: time.Hour}}
	jobs.NewRunner(jobs.NewQueue(nil), cfg, map[string]jobs.Handler{kind: {}})
}

func TestPrune(t *testing.T) {
	t.Parallel()
	sqlDB := dbtest.OpenMigrated(t)
	q := jobs.NewQueue(sqlDB)
	ctx := t.Context()
	// Old and recent jobs in every state.
	ages := map[string]string{"ancient": "INTERVAL 40 DAY", "old": "INTERVAL 10 DAY", "recent": "INTERVAL 1 HOUR"}
	for _, state := range []string{"pending", "running", "succeeded", "dead"} {
		for name, age := range ages {
			_, err := sqlDB.ExecContext(ctx, `INSERT INTO jobs (kind, payload, state, run_at, max_attempts, created_at, updated_at, finished_at)
				VALUES (?, '{}', ?, NOW(6), 1, NOW(6), NOW(6), IF(? IN ('succeeded', 'dead'), NOW(6) - `+age+`, NULL))`,
				state+"-"+name, state, state)
			if err != nil {
				t.Fatal(err)
			}
		}
	}
	h := q.PruneHandler(7*24*time.Hour, 30*24*time.Hour, slog.New(slog.NewTextHandler(io.Discard, nil)))
	if err := h.Run(ctx, jobs.Job{}); err != nil {
		t.Fatal(err)
	}
	rows, err := sqlDB.QueryContext(ctx, "SELECT kind FROM jobs ORDER BY kind")
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	var left []string
	for rows.Next() {
		var k string
		if err := rows.Scan(&k); err != nil {
			t.Fatal(err)
		}
		left = append(left, k)
	}
	if err := rows.Err(); err != nil {
		t.Fatal(err)
	}
	want := "dead-old dead-recent pending-ancient pending-old pending-recent running-ancient running-old running-recent succeeded-recent"
	if got := strings.Join(left, " "); got != want {
		t.Errorf("jobs left = %s\nwant          %s", got, want)
	}
}
