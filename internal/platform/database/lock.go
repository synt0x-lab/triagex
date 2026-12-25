package database

import (
	"context"
	"database/sql"
	"database/sql/driver"
	"errors"
	"fmt"
	"time"
)

// ErrLockTimeout is returned when a named lock could not be acquired in time.
var ErrLockTimeout = errors.New("database: timed out waiting for a named lock")

// lockPoll is the longest single GET_LOCK wait, so that cancellation is noticed.
const lockPoll = 2 * time.Second

// lockName maps a name to a MySQL lock name. Lock names are server-wide (64
// characters at most), so the name is hashed together with the database name: two
// TriageX instances on one server, or parallel tests on throwaway databases, never
// share a lock.
const lockName = "CONCAT('triagex:', LEFT(SHA2(CONCAT(DATABASE(), '/', ?), 256), 48))"

// Locker holds MySQL named locks (GET_LOCK) on a dedicated connection. Named locks
// belong to the session, not to a transaction: the work they protect may run on any
// connection of the pool while the Locker holds them. Locks are released by Unlock,
// by Close, or by the server when the connection ends (e.g. the process dies).
type Locker struct {
	conn *sql.Conn
}

// NewLocker reserves a connection of db for named locks. The caller must Close it.
func NewLocker(ctx context.Context, db *sql.DB) (*Locker, error) {
	conn, err := db.Conn(ctx)
	if err != nil {
		return nil, fmt.Errorf("database: reserving a connection for locks: %w", err)
	}
	return &Locker{conn: conn}, nil
}

// Lock acquires the named lock, waiting at most wait. It fails with ErrLockTimeout
// when the lock stays taken and with the context's error when ctx ends.
func (l *Locker) Lock(ctx context.Context, name string, wait time.Duration) error {
	deadline := time.Now().Add(wait)
	for {
		step := min(time.Until(deadline), lockPoll)
		if step < time.Second {
			step = time.Second // GET_LOCK waits whole seconds
		}
		var got sql.NullInt64
		err := l.conn.QueryRowContext(ctx, "SELECT GET_LOCK("+lockName+", ?)", name, int(step/time.Second)).Scan(&got)
		switch {
		case err != nil:
			return fmt.Errorf("database: acquiring lock %q: %w", name, err)
		case !got.Valid:
			return fmt.Errorf("database: acquiring lock %q failed", name)
		case got.Int64 == 1:
			return nil
		case !time.Now().Before(deadline):
			return fmt.Errorf("%w %q", ErrLockTimeout, name)
		}
	}
}

// Unlock releases the named lock.
func (l *Locker) Unlock(ctx context.Context, name string) error {
	if _, err := l.conn.ExecContext(ctx, "DO RELEASE_LOCK("+lockName+")", name); err != nil {
		return fmt.Errorf("database: releasing lock %q: %w", name, err)
	}
	return nil
}

// WithLock runs fn while holding the named lock, on a connection reserved for the
// lock; fn may use any connection of db. It fails with ErrLockTimeout when the lock
// stays taken for wait.
func WithLock(ctx context.Context, db *sql.DB, name string, wait time.Duration, fn func() error) error {
	l, err := NewLocker(ctx, db)
	if err != nil {
		return err
	}
	defer func() { _ = l.Close() }()
	if err := l.Lock(ctx, name, wait); err != nil {
		return err
	}
	return fn()
}

// Close releases all locks and returns the connection to the pool. If the locks
// cannot be released, the connection is discarded instead, which releases them on
// the server.
func (l *Locker) Close() error {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if _, err := l.conn.ExecContext(ctx, "DO RELEASE_ALL_LOCKS()"); err != nil {
		// Returning driver.ErrBadConn from Raw makes database/sql close the connection.
		_ = l.conn.Raw(func(any) error { return driver.ErrBadConn })
	}
	return l.conn.Close()
}
