package database

import (
	"errors"
	"fmt"
	"testing"
	"time"

	"github.com/go-sql-driver/mysql"
)

func TestMySQLErrorClassification(t *testing.T) {
	t.Parallel()
	dup := fmt.Errorf("wrapped: %w", &mysql.MySQLError{Number: 1062, Message: "Duplicate entry 'x' for key 'teams.uq_teams_slug'"})
	referenced := &mysql.MySQLError{Number: 1451, Message: "Cannot delete or update a parent row"}
	missing := &mysql.MySQLError{Number: 1452, Message: "Cannot add or update a child row"}
	other := errors.New("boom")

	if !IsDuplicateKey(dup) || IsDuplicateKey(referenced) || IsDuplicateKey(other) {
		t.Error("IsDuplicateKey misclassifies errors")
	}
	if got := DuplicateKeyName(dup); got != "uq_teams_slug" {
		t.Errorf("DuplicateKeyName() = %q, want uq_teams_slug", got)
	}
	if got := DuplicateKeyName(other); got != "" {
		t.Errorf("DuplicateKeyName(non-MySQL) = %q, want empty", got)
	}
	if !IsRowReferenced(referenced) || IsRowReferenced(missing) {
		t.Error("IsRowReferenced misclassifies errors")
	}
	if !IsMissingReference(missing) || IsMissingReference(referenced) {
		t.Error("IsMissingReference misclassifies errors")
	}
	deadlock := fmt.Errorf("wrapped: %w", &mysql.MySQLError{Number: 1213, Message: "Deadlock found when trying to get lock"})
	if !IsDeadlock(deadlock) || IsDeadlock(dup) || IsDeadlock(other) {
		t.Error("IsDeadlock misclassifies errors")
	}
	timeout := fmt.Errorf("wrapped: %w", &mysql.MySQLError{Number: 3024, Message: "Query execution was interrupted, maximum statement execution time exceeded"})
	if !IsQueryTimeout(timeout) || IsQueryTimeout(deadlock) || IsQueryTimeout(other) {
		t.Error("IsQueryTimeout misclassifies errors")
	}
}

func TestMaxExecutionTimeHint(t *testing.T) {
	t.Parallel()
	for d, want := range map[time.Duration]string{
		0:                       "",
		-time.Second:            "",
		10 * time.Second:        "/*+ MAX_EXECUTION_TIME(10000) */ ",
		1500 * time.Microsecond: "/*+ MAX_EXECUTION_TIME(1) */ ",
		time.Microsecond:        "/*+ MAX_EXECUTION_TIME(1) */ ", // never 0, which means "no limit"
	} {
		if got := MaxExecutionTimeHint(d); got != want {
			t.Errorf("MaxExecutionTimeHint(%v) = %q, want %q", d, got, want)
		}
	}
}
