package finding

import (
	"errors"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/synt0x-lab/triagex/internal/platform/database"
)

func TestSearchLimiter(t *testing.T) {
	t.Parallel()
	l := newSearchLimiter()

	// One per user.
	release1, err := l.acquire(1)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := l.acquire(1); !errors.Is(err, ErrSearchBusy) {
		t.Errorf("second search of user 1 = %v, want ErrSearchBusy", err)
	}

	// Four per instance.
	var releases []func()
	for user := int64(2); user <= 4; user++ {
		r, err := l.acquire(user)
		if err != nil {
			t.Fatalf("search of user %d = %v", user, err)
		}
		releases = append(releases, r)
	}
	if _, err := l.acquire(5); !errors.Is(err, ErrSearchBusy) {
		t.Errorf("fifth search of the instance = %v, want ErrSearchBusy", err)
	}

	// Releasing frees both counts; releasing twice frees once.
	release1()
	release1()
	if _, err := l.acquire(1); err != nil {
		t.Errorf("search of user 1 after release = %v", err)
	}
	if _, err := l.acquire(5); !errors.Is(err, ErrSearchBusy) {
		t.Errorf("search beyond the instance limit after a double release = %v, want ErrSearchBusy", err)
	}
	for _, r := range releases {
		r()
	}
	if l.total != 1 || len(l.perUser) != 1 {
		t.Errorf("after releasing: total %d, users %v; want only user 1", l.total, l.perUser)
	}
}

// TestSearchLimiterConcurrent: under contention never more than the bounds run.
func TestSearchLimiterConcurrent(t *testing.T) {
	t.Parallel()
	l := newSearchLimiter()
	var (
		mu      sync.Mutex
		running int
		peak    int
		wg      sync.WaitGroup
	)
	for user := range int64(16) {
		for range 4 {
			wg.Go(func() {
				release, err := l.acquire(user)
				if err != nil {
					return
				}
				mu.Lock()
				running++
				peak = max(peak, running)
				mu.Unlock()
				time.Sleep(time.Millisecond)
				mu.Lock()
				running--
				mu.Unlock()
				release()
			})
		}
	}
	wg.Wait()
	if peak > maxSearchesPerInstance {
		t.Errorf("%d searches ran at once, want at most %d", peak, maxSearchesPerInstance)
	}
	if l.total != 0 || len(l.perUser) != 0 {
		t.Errorf("after all searches: total %d, users %v", l.total, l.perUser)
	}
}

func TestExportLimiter(t *testing.T) {
	t.Parallel()
	l := newExportLimiter()
	release, err := l.acquire(1)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := l.acquire(1); !errors.Is(err, ErrExportBusy) {
		t.Errorf("second export of user 1 = %v, want ErrExportBusy", err)
	}
	for user := int64(2); user <= maxExportsPerInstance; user++ {
		if _, err := l.acquire(user); err != nil {
			t.Fatalf("export of user %d = %v", user, err)
		}
	}
	if _, err := l.acquire(99); !errors.Is(err, ErrExportBusy) {
		t.Errorf("export beyond the instance limit = %v, want ErrExportBusy", err)
	}
	release()
	if _, err := l.acquire(99); err != nil {
		t.Errorf("export after a release = %v", err)
	}
}

func TestListQueryHint(t *testing.T) {
	t.Parallel()
	q := buildList(&ListOptions{Sort: DefaultSort}, &listPlan{products: []int64{1}}, false, listKey{}, 51, time.Time{})
	got := withHint(q.sql, database.MaxExecutionTimeHint(10*time.Second))
	// Statement-wide hints only work in the outermost SELECT.
	if !strings.HasPrefix(got, "SELECT /*+ MAX_EXECUTION_TIME(10000) */ l.id,") {
		t.Errorf("list query starts with %q", got[:min(len(got), 60)])
	}
	if strings.Count(got, "MAX_EXECUTION_TIME") != 1 {
		t.Error("the hint is in the query more than once")
	}
	if withHint(q.sql, "") != q.sql {
		t.Error("an empty hint changed the query")
	}
}
