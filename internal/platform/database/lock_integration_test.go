//go:build integration

package database_test

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/synt0x-lab/triagex/internal/platform/database"
	"github.com/synt0x-lab/triagex/internal/platform/database/dbtest"
)

func TestLocker(t *testing.T) {
	t.Parallel()
	db := dbtest.OpenMigrated(t)
	ctx := t.Context()
	newLocker := func() *database.Locker {
		l, err := database.NewLocker(ctx, db)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = l.Close() })
		return l
	}
	a, b := newLocker(), newLocker()

	if err := a.Lock(ctx, "import/asset/1", time.Second); err != nil {
		t.Fatal(err)
	}
	// Another session waits and times out; other names are independent.
	start := time.Now()
	if err := b.Lock(ctx, "import/asset/1", time.Second); !errors.Is(err, database.ErrLockTimeout) {
		t.Errorf("Lock() of a taken lock = %v, want ErrLockTimeout", err)
	}
	if waited := time.Since(start); waited < 900*time.Millisecond {
		t.Errorf("gave up after %s, want about 1s", waited)
	}
	if err := b.Lock(ctx, "import/asset/2", time.Second); err != nil {
		t.Errorf("Lock() of another name = %v", err)
	}

	// A waiting session gets the lock once it is released.
	got := make(chan error, 1)
	go func() { got <- b.Lock(ctx, "import/asset/1", 10*time.Second) }()
	time.Sleep(200 * time.Millisecond)
	if err := a.Unlock(ctx, "import/asset/1"); err != nil {
		t.Fatal(err)
	}
	if err := <-got; err != nil {
		t.Errorf("Lock() after release = %v", err)
	}

	// Close releases all locks of the session.
	if err := b.Close(); err != nil {
		t.Fatal(err)
	}
	if err := a.Lock(ctx, "import/asset/1", time.Second); err != nil {
		t.Errorf("Lock() after the holder closed = %v", err)
	}
	if err := a.Lock(ctx, "import/asset/2", time.Second); err != nil {
		t.Errorf("Lock() of the holder's second lock after close = %v", err)
	}

	// Waiting ends with the context.
	c := newLocker()
	cctx, cancel := context.WithTimeout(ctx, 300*time.Millisecond)
	defer cancel()
	if err := c.Lock(cctx, "import/asset/1", time.Minute); err == nil || errors.Is(err, database.ErrLockTimeout) {
		t.Errorf("Lock() with an ending context = %v, want the context's error", err)
	}
}

func TestWithLock(t *testing.T) {
	t.Parallel()
	db := dbtest.OpenMigrated(t)
	ctx := t.Context()
	holder, err := database.NewLocker(ctx, db)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = holder.Close() }()
	if err := holder.Lock(ctx, "import/storage/1", time.Second); err != nil {
		t.Fatal(err)
	}
	ran := false
	err = database.WithLock(ctx, db, "import/storage/1", time.Second, func() error { ran = true; return nil })
	if !errors.Is(err, database.ErrLockTimeout) || ran {
		t.Errorf("WithLock() of a taken lock = %v, ran %v; want ErrLockTimeout without running", err, ran)
	}
	_ = holder.Unlock(ctx, "import/storage/1")
	want := errors.New("from fn")
	if err := database.WithLock(ctx, db, "import/storage/1", time.Second, func() error { return want }); !errors.Is(err, want) {
		t.Errorf("WithLock() = %v, want fn's error", err)
	}
	// Released afterwards.
	if err := holder.Lock(ctx, "import/storage/1", time.Second); err != nil {
		t.Errorf("Lock() after WithLock = %v", err)
	}
}

// TestQueryTimeout: MAX_EXECUTION_TIME stops a slow SELECT with the error that
// IsQueryTimeout recognizes.
func TestQueryTimeout(t *testing.T) {
	t.Parallel()
	db := dbtest.OpenMigrated(t)
	// A cross join of the schema's columns with itself takes far longer than 1 ms.
	q := "SELECT " + database.MaxExecutionTimeHint(time.Millisecond) +
		"COUNT(*) FROM information_schema.columns a, information_schema.columns b, information_schema.columns c"
	var n int64
	err := db.QueryRowContext(t.Context(), q).Scan(&n)
	if !database.IsQueryTimeout(err) {
		t.Errorf("slow query = %v (count %d), want a query timeout", err, n)
	}
}
