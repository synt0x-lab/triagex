package metrics

import (
	"context"
	"database/sql"
	"time"

	"github.com/synt0x-lab/triagex/internal/authz"
	"github.com/synt0x-lab/triagex/internal/metrics/db"
	"github.com/synt0x-lab/triagex/internal/platform/database"
)

// NewReadOnlyService returns a service for the dashboard and trend reads only. Its job
// database is nil, so a read path that bypasses the bounded reader panics, and every
// query reaches record after the timeout hint was added.
func NewReadOnlyService(conn *sql.DB, az authz.Authorizer, now func() time.Time, timeout time.Duration, record func(query string)) *Service {
	s := NewService(Options{Authorizer: az, Now: now})
	s.reader = newReader(recorder{DBTX: conn, record: record}, timeout)
	return s
}

type recorder struct {
	db.DBTX
	record func(string)
}

func (r recorder) ExecContext(ctx context.Context, query string, args ...any) (sql.Result, error) {
	r.record(query)
	return r.DBTX.ExecContext(ctx, query, args...)
}

func (r recorder) QueryContext(ctx context.Context, query string, args ...any) (*sql.Rows, error) {
	r.record(query)
	return r.DBTX.QueryContext(ctx, query, args...)
}

func (r recorder) QueryRowContext(ctx context.Context, query string, args ...any) *sql.Row {
	r.record(query)
	return r.DBTX.QueryRowContext(ctx, query, args...)
}

// Acquire exposes the live-dashboard limiter.
func (s *Service) Acquire(user int64) (func(), error) { return s.live.acquire(user) }

// Hinted exposes the timeout hint of the reader.
func Hinted(query string, timeout time.Duration) string {
	return database.WithExecutionTimeHint(query, timeout)
}

// TimeoutErr exposes the mapping of stopped queries.
func TimeoutErr(err error) error { return timeoutErr(err) }
