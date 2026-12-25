package main

import (
	"context"
	"database/sql/driver"
	"slices"
	"sort"
	"strings"
	"sync"
	"time"
)

// txRecorder records how long the transactions of a connection pool stay open, from
// BeginTx to Commit or Rollback: the time a job holds its locks and its read view.
type txRecorder struct {
	mu        sync.Mutex
	durations []time.Duration
	// slowOver, if set, keeps the statements of transactions longer than it (slow).
	slowOver time.Duration
	slow     []slowTx
}

// slowTx is a transaction longer than txRecorder.slowOver, with the time of each
// statement (a query until its rows were closed) and of the commit.
type slowTx struct {
	start time.Time
	total time.Duration
	steps []txStep
}

// txStep is a statement of a slow transaction.
type txStep struct {
	what string
	took time.Duration
}

func (r *txRecorder) add(t *timedTx, d time.Duration) {
	r.mu.Lock()
	r.durations = append(r.durations, d)
	if r.slowOver > 0 && d > r.slowOver {
		r.slow = append(r.slow, slowTx{start: t.start, total: d, steps: t.steps})
	}
	r.mu.Unlock()
}

// reset forgets what was recorded.
func (r *txRecorder) reset() {
	r.mu.Lock()
	r.durations, r.slow = nil, nil
	r.mu.Unlock()
}

// slowTxs returns the slow transactions recorded.
func (r *txRecorder) slowTxs() []slowTx {
	r.mu.Lock()
	defer r.mu.Unlock()
	return slices.Clone(r.slow)
}

// txStats summarize recorded transactions.
type txStats struct {
	count        int
	p99, longest time.Duration
	// over is the number of transactions longer than a second.
	over int
}

func (r *txRecorder) stats() txStats {
	r.mu.Lock()
	d := slices.Clone(r.durations)
	r.mu.Unlock()
	if len(d) == 0 {
		return txStats{}
	}
	slices.Sort(d)
	over := len(d) - sort.Search(len(d), func(i int) bool { return d[i] > time.Second })
	return txStats{count: len(d), p99: d[(len(d)*99)/100], longest: d[len(d)-1], over: over}
}

// timedConnector wraps a driver connector so that every transaction of its pool is
// recorded. It forwards the optional interfaces of the MySQL driver's connections, so
// database/sql uses the same code paths as without it.
type timedConnector struct {
	driver.Connector
	rec *txRecorder
}

func (c *timedConnector) Connect(ctx context.Context) (driver.Conn, error) {
	conn, err := c.Connector.Connect(ctx)
	if err != nil {
		return nil, err
	}
	return &timedConn{Conn: conn, rec: c.rec}, nil
}

type timedConn struct {
	driver.Conn
	rec *txRecorder
	// tx is the open transaction of the connection, if any.
	tx *timedTx
}

// step records a statement of the open transaction.
func (c *timedConn) step(query string, start time.Time) {
	if c.tx == nil || c.rec.slowOver == 0 {
		return
	}
	q := strings.Join(strings.Fields(query), " ")
	if len(q) > 70 {
		q = q[:70]
	}
	c.tx.steps = append(c.tx.steps, txStep{what: q, took: time.Since(start)})
}

var (
	_ driver.ConnBeginTx        = (*timedConn)(nil)
	_ driver.ConnPrepareContext = (*timedConn)(nil)
	_ driver.QueryerContext     = (*timedConn)(nil)
	_ driver.ExecerContext      = (*timedConn)(nil)
	_ driver.Pinger             = (*timedConn)(nil)
	_ driver.SessionResetter    = (*timedConn)(nil)
	_ driver.Validator          = (*timedConn)(nil)
	_ driver.NamedValueChecker  = (*timedConn)(nil)
)

func (c *timedConn) BeginTx(ctx context.Context, opts driver.TxOptions) (driver.Tx, error) {
	start := time.Now()
	tx, err := c.Conn.(driver.ConnBeginTx).BeginTx(ctx, opts)
	if err != nil {
		return nil, err
	}
	c.tx = &timedTx{Tx: tx, start: start, rec: c.rec, conn: c}
	return c.tx, nil
}

func (c *timedConn) PrepareContext(ctx context.Context, query string) (driver.Stmt, error) {
	stmt, err := c.Conn.(driver.ConnPrepareContext).PrepareContext(ctx, query)
	if err != nil || c.rec.slowOver == 0 {
		return stmt, err
	}
	return &timedStmt{Stmt: stmt, conn: c, query: query}, nil
}

// timedStmt records the statements that database/sql prepares (queries with
// arguments, unless the driver interpolates them) as steps of the open transaction.
type timedStmt struct {
	driver.Stmt
	conn  *timedConn
	query string
}

var (
	_ driver.StmtExecContext  = (*timedStmt)(nil)
	_ driver.StmtQueryContext = (*timedStmt)(nil)
)

func (s *timedStmt) ExecContext(ctx context.Context, args []driver.NamedValue) (driver.Result, error) {
	start := time.Now()
	res, err := s.Stmt.(driver.StmtExecContext).ExecContext(ctx, args)
	s.conn.step(s.query, start)
	return res, err
}

func (s *timedStmt) QueryContext(ctx context.Context, args []driver.NamedValue) (driver.Rows, error) {
	start := time.Now()
	rows, err := s.Stmt.(driver.StmtQueryContext).QueryContext(ctx, args)
	if err != nil || s.conn.tx == nil {
		return rows, err
	}
	return &timedRows{Rows: rows, done: func() { s.conn.step(s.query, start) }}, nil
}

func (c *timedConn) QueryContext(ctx context.Context, query string, args []driver.NamedValue) (driver.Rows, error) {
	start := time.Now()
	rows, err := c.Conn.(driver.QueryerContext).QueryContext(ctx, query, args)
	if err != nil || c.tx == nil || c.rec.slowOver == 0 {
		return rows, err
	}
	return &timedRows{Rows: rows, done: func() { c.step(query, start) }}, nil
}

func (c *timedConn) ExecContext(ctx context.Context, query string, args []driver.NamedValue) (driver.Result, error) {
	start := time.Now()
	res, err := c.Conn.(driver.ExecerContext).ExecContext(ctx, query, args)
	c.step(query, start)
	return res, err
}

// timedRows records its query as a step when it is closed.
type timedRows struct {
	driver.Rows
	done func()
}

func (r *timedRows) Close() error {
	err := r.Rows.Close()
	r.done()
	return err
}

func (c *timedConn) Ping(ctx context.Context) error { return c.Conn.(driver.Pinger).Ping(ctx) }

func (c *timedConn) ResetSession(ctx context.Context) error {
	return c.Conn.(driver.SessionResetter).ResetSession(ctx)
}

func (c *timedConn) IsValid() bool { return c.Conn.(driver.Validator).IsValid() }

func (c *timedConn) CheckNamedValue(nv *driver.NamedValue) error {
	return c.Conn.(driver.NamedValueChecker).CheckNamedValue(nv)
}

type timedTx struct {
	driver.Tx
	start time.Time
	rec   *txRecorder
	conn  *timedConn
	steps []txStep
}

func (t *timedTx) Commit() error {
	start := time.Now()
	err := t.Tx.Commit()
	t.steps = append(t.steps, txStep{what: "COMMIT", took: time.Since(start)})
	t.conn.tx = nil
	t.rec.add(t, time.Since(t.start))
	return err
}

func (t *timedTx) Rollback() error {
	err := t.Tx.Rollback()
	t.conn.tx = nil
	t.rec.add(t, time.Since(t.start))
	return err
}
