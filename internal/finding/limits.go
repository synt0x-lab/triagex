package finding

import (
	"sync"
)

// Bounds on expensive work by authorized users. They are constants: unlike
// the storage and catalog quotas, no legitimate workflow needs more.
const (
	// MaxCommentsPerFinding bounds the comments of a finding, deleted ones included
	// (they stay as placeholders).
	MaxCommentsPerFinding = 1000
	// maxSearchesPerUser and maxSearchesPerInstance bound the concurrent full-text
	// searches: one takes 1–2 s on a million findings.
	maxSearchesPerUser     = 1
	maxSearchesPerInstance = 4
	// maxExportsPerUser and maxExportsPerInstance bound the concurrent exports:
	// each holds a database connection and a read view for up to a minute.
	maxExportsPerUser     = 1
	maxExportsPerInstance = 3
)

// limiter counts expensive operations running in this instance, per user and in
// total. It never waits: an operation that does not fit fails with busy, so that a
// client cannot pile up blocked requests. The bounds are per server process; with
// several instances behind a load balancer they multiply.
type limiter struct {
	perUserMax, totalMax int
	busy                 error

	mu      sync.Mutex
	total   int
	perUser map[int64]int
}

// newSearchLimiter bounds the full-text searches.
func newSearchLimiter() *limiter {
	return &limiter{perUserMax: maxSearchesPerUser, totalMax: maxSearchesPerInstance, busy: ErrSearchBusy}
}

// newExportLimiter bounds the exports.
func newExportLimiter() *limiter {
	return &limiter{perUserMax: maxExportsPerUser, totalMax: maxExportsPerInstance, busy: ErrExportBusy}
}

// acquire reserves an operation for user; the returned function releases it and may
// be called more than once.
func (l *limiter) acquire(user int64) (func(), error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.total >= l.totalMax || l.perUser[user] >= l.perUserMax {
		return nil, l.busy
	}
	if l.perUser == nil {
		l.perUser = map[int64]int{}
	}
	l.total++
	l.perUser[user]++
	var once sync.Once
	return func() {
		once.Do(func() {
			l.mu.Lock()
			defer l.mu.Unlock()
			l.total--
			l.perUser[user]--
			if l.perUser[user] == 0 {
				delete(l.perUser, user)
			}
		})
	}, nil
}
