package database

import (
	"context"
	"database/sql"
	"strings"
	"time"
)

// DBTX is what sqlc's generated queries run on (*sql.DB, *sql.Tx); every package's
// generated db.DBTX has the same method set.
type DBTX interface {
	ExecContext(ctx context.Context, query string, args ...any) (sql.Result, error)
	PrepareContext(ctx context.Context, query string) (*sql.Stmt, error)
	QueryContext(ctx context.Context, query string, args ...any) (*sql.Rows, error)
	QueryRowContext(ctx context.Context, query string, args ...any) *sql.Row
}

// TimedReader returns base with every query bounded by MAX_EXECUTION_TIME(timeout),
// or base itself for timeout <= 0. It is meant for read paths: the hint
// is put after the first SELECT of each query, which in sqlc's queries is the
// outermost one (they start with their "-- name:" comment and the SELECT).
func TimedReader(base DBTX, timeout time.Duration) DBTX {
	if timeout <= 0 {
		return base
	}
	return timedReader{DBTX: base, hint: MaxExecutionTimeHint(timeout)}
}

// WithExecutionTimeHint returns query as TimedReader(timeout) sends it.
func WithExecutionTimeHint(query string, timeout time.Duration) string {
	if timeout <= 0 {
		return query
	}
	return timedReader{hint: MaxExecutionTimeHint(timeout)}.hinted(query)
}

type timedReader struct {
	DBTX
	hint string
}

func (r timedReader) hinted(query string) string {
	i := strings.Index(query, "SELECT ")
	if i < 0 {
		return query
	}
	i += len("SELECT ")
	return query[:i] + r.hint + query[i:]
}

func (r timedReader) QueryContext(ctx context.Context, query string, args ...any) (*sql.Rows, error) {
	return r.DBTX.QueryContext(ctx, r.hinted(query), args...)
}

func (r timedReader) QueryRowContext(ctx context.Context, query string, args ...any) *sql.Row {
	return r.DBTX.QueryRowContext(ctx, r.hinted(query), args...)
}
