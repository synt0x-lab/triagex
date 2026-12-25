package metrics

import (
	"errors"
	"sync"
	"time"

	"github.com/synt0x-lab/triagex/internal/metrics/db"
	"github.com/synt0x-lab/triagex/internal/platform/database"
)

// Bounds on the dashboard and trend reads. The jobs are not bounded: they
// must finish on the largest products.
var (
	// ErrQueryTimeout: a dashboard or trend read ran longer than database.query_timeout.
	ErrQueryTimeout = errors.New("metrics: query timed out")
	// ErrBusy: the caller already runs a live product dashboard, or the instance runs
	// as many as it allows; the request may be repeated.
	ErrBusy = errors.New("metrics: too many live dashboards")
)

// Reason codes of ErrQueryTimeout and ErrBusy (part of the API contract).
const (
	ReasonQueryTimeout = "query_timeout"
	ReasonBusy         = "busy"
)

// maxLivePerUser and maxLivePerInstance bound the concurrent live product dashboards:
// one takes seconds on a product with half a million findings and holds up to three
// pooled connections meanwhile (Performance). Like the full-text searches,
// constants: no legitimate workflow needs more.
const (
	maxLivePerUser     = 1
	maxLivePerInstance = 4
)

// liveLimiter counts the live product dashboards running in this instance. It never
// waits: a request that does not fit fails with ErrBusy, so that a client cannot pile
// up blocked requests that hold connections.
type liveLimiter struct {
	mu      sync.Mutex
	total   int
	perUser map[int64]int
}

// acquire reserves a live dashboard for user; the returned function releases it.
func (l *liveLimiter) acquire(user int64) (func(), error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.total >= maxLivePerInstance || l.perUser[user] >= maxLivePerUser {
		return nil, ErrBusy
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

// newReader returns the connection the dashboard and trend reads use: base with every
// SELECT bounded by MAX_EXECUTION_TIME(timeout), or base itself for timeout <= 0.
func newReader(base db.DBTX, timeout time.Duration) db.DBTX {
	return database.TimedReader(base, timeout)
}

// timeoutErr maps a query stopped by MAX_EXECUTION_TIME to ErrQueryTimeout.
func timeoutErr(err error) error {
	if database.IsQueryTimeout(err) {
		return ErrQueryTimeout
	}
	return err
}
