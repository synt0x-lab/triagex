package metrics_test

import (
	"errors"
	"fmt"
	"testing"
	"time"

	"github.com/go-sql-driver/mysql"

	"github.com/synt0x-lab/triagex/internal/metrics"
)

func TestLiveLimiter(t *testing.T) {
	t.Parallel()
	s := metrics.NewService(metrics.Options{})
	release1, err := s.Acquire(1)
	if err != nil {
		t.Fatal(err)
	}
	// One per user.
	if _, err := s.Acquire(1); !errors.Is(err, metrics.ErrBusy) {
		t.Errorf("second for user 1 = %v, want ErrBusy", err)
	}
	// Four per instance.
	var releases []func()
	for u := int64(2); u <= 4; u++ {
		r, err := s.Acquire(u)
		if err != nil {
			t.Fatalf("user %d: %v", u, err)
		}
		releases = append(releases, r)
	}
	if _, err := s.Acquire(5); !errors.Is(err, metrics.ErrBusy) {
		t.Errorf("fifth = %v, want ErrBusy", err)
	}
	// Releasing frees the place, once.
	release1()
	release1()
	r, err := s.Acquire(5)
	if err != nil {
		t.Fatalf("after a release: %v", err)
	}
	if _, err := s.Acquire(1); !errors.Is(err, metrics.ErrBusy) {
		t.Errorf("double release counted twice: %v", err)
	}
	r()
	for _, r := range releases {
		r()
	}
	if r, err := s.Acquire(1); err != nil {
		t.Errorf("after all releases: %v", err)
	} else {
		r()
	}
}

func TestHint(t *testing.T) {
	t.Parallel()
	q := "-- name: X :many\n\n\nSELECT a FROM t WHERE b IN (SELECT c FROM u)"
	if got, want := metrics.Hinted(q, 10*time.Second), "-- name: X :many\n\n\nSELECT /*+ MAX_EXECUTION_TIME(10000) */ a FROM t WHERE b IN (SELECT c FROM u)"; got != want {
		t.Errorf("hinted = %q, want %q", got, want)
	}
	if got := metrics.Hinted(q, 0); got != q {
		t.Errorf("without a timeout = %q", got)
	}
}

func TestTimeoutError(t *testing.T) {
	t.Parallel()
	stopped := fmt.Errorf("metrics: reading: %w", &mysql.MySQLError{Number: 3024, Message: "maximum statement execution time exceeded"})
	if err := metrics.TimeoutErr(stopped); !errors.Is(err, metrics.ErrQueryTimeout) {
		t.Errorf("stopped query = %v, want ErrQueryTimeout", err)
	}
	other := &mysql.MySQLError{Number: 1146}
	if err := metrics.TimeoutErr(other); !errors.Is(err, other) {
		t.Errorf("other error = %v", err)
	}
}
