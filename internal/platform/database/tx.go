package database

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/go-sql-driver/mysql"
)

// InTx runs fn in a transaction. The transaction is committed if fn returns nil
// and rolled back otherwise (including when fn panics).
func InTx(ctx context.Context, db *sql.DB, fn func(tx *sql.Tx) error) error {
	return InTxWith(ctx, db, nil, fn)
}

// ReadCommitted are the options of transactions that serialize through row locks
// they take explicitly and must not take gap locks, which would conflict with the
// inserts of concurrent transactions.
var ReadCommitted = &sql.TxOptions{Isolation: sql.LevelReadCommitted}

// InTxWith is InTx with transaction options (nil for the defaults).
func InTxWith(ctx context.Context, db *sql.DB, opts *sql.TxOptions, fn func(tx *sql.Tx) error) error {
	tx, err := db.BeginTx(ctx, opts)
	if err != nil {
		return fmt.Errorf("beginning transaction: %w", err)
	}
	committed := false
	defer func() {
		// Also runs when fn panics. Rollback after Commit is a no-op.
		if !committed {
			_ = tx.Rollback()
		}
	}()

	if err := fn(tx); err != nil {
		return err
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("committing transaction: %w", err)
	}
	committed = true
	return nil
}

// MySQL error numbers.
const (
	mysqlDuplicateEntry   = 1062 // ER_DUP_ENTRY
	mysqlRowIsReferenced  = 1451 // ER_ROW_IS_REFERENCED_2
	mysqlNoReferencedRow  = 1452 // ER_NO_REFERENCED_ROW_2
	mysqlDeadlock         = 1213 // ER_LOCK_DEADLOCK
	mysqlQueryTimeout     = 3024 // ER_QUERY_TIMEOUT
	mysqlLockNowait       = 3572 // ER_LOCK_NOWAIT
	duplicateKeyMarker    = " for key '"
	duplicateKeyMarkerEnd = "'"
)

// IsDuplicateKey reports whether err is a unique key violation.
func IsDuplicateKey(err error) bool {
	return mysqlErrorNumber(err) == mysqlDuplicateEntry
}

// DuplicateKeyName returns the name of the unique index that err violates
// (without the table prefix), or "" if err is not a unique key violation.
func DuplicateKeyName(err error) string {
	var me *mysql.MySQLError
	if !errors.As(err, &me) || me.Number != mysqlDuplicateEntry {
		return ""
	}
	// "Duplicate entry 'x' for key 'teams.uq_teams_slug'"
	i := strings.LastIndex(me.Message, duplicateKeyMarker)
	if i < 0 {
		return ""
	}
	key := strings.TrimSuffix(me.Message[i+len(duplicateKeyMarker):], duplicateKeyMarkerEnd)
	if _, name, ok := strings.Cut(key, "."); ok {
		return name
	}
	return key
}

// IsRowReferenced reports whether err is a foreign key violation because the
// deleted or updated row is still referenced by a child row.
func IsRowReferenced(err error) bool {
	return mysqlErrorNumber(err) == mysqlRowIsReferenced
}

// IsMissingReference reports whether err is a foreign key violation because the
// referenced parent row does not exist.
func IsMissingReference(err error) bool {
	return mysqlErrorNumber(err) == mysqlNoReferencedRow
}

// IsDeadlock reports whether err means that InnoDB rolled the transaction back to
// break a deadlock; the whole transaction may be retried.
func IsDeadlock(err error) bool {
	return mysqlErrorNumber(err) == mysqlDeadlock
}

// IsLockNowait reports whether err means that a locking read with NOWAIT found the
// row locked by another transaction.
func IsLockNowait(err error) bool {
	return mysqlErrorNumber(err) == mysqlLockNowait
}

// IsQueryTimeout reports whether err means that MySQL stopped a SELECT because it ran
// longer than its MAX_EXECUTION_TIME.
func IsQueryTimeout(err error) bool {
	return mysqlErrorNumber(err) == mysqlQueryTimeout
}

// MaxExecutionTimeHint returns the optimizer hint that bounds a SELECT to d
// (MAX_EXECUTION_TIME, whole milliseconds, at least 1), or "" for d <= 0. It belongs
// right after the SELECT keyword of the outermost query.
func MaxExecutionTimeHint(d time.Duration) string {
	if d <= 0 {
		return ""
	}
	return fmt.Sprintf("/*+ MAX_EXECUTION_TIME(%d) */ ", max(d.Milliseconds(), 1))
}

func mysqlErrorNumber(err error) uint16 {
	var me *mysql.MySQLError
	if errors.As(err, &me) {
		return me.Number
	}
	return 0
}
