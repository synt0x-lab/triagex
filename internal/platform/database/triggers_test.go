package database

import (
	"errors"
	"strings"
	"testing"

	"github.com/go-sql-driver/mysql"
)

// TestExplainTriggerError: a migration that fails because the migration account may
// not create triggers with the binary log on says what to change.
func TestExplainTriggerError(t *testing.T) {
	t.Parallel()

	err := explainTriggerError(&mysql.MySQLError{Number: mysqlNoSuperBinlog, Message: "You do not have the SUPER privilege and binary logging is enabled"})
	if !strings.Contains(err.Error(), "log_bin_trust_function_creators=ON") {
		t.Errorf("error = %v, want the setting to change", err)
	}
	var me *mysql.MySQLError
	if !errors.As(err, &me) || me.Number != mysqlNoSuperBinlog {
		t.Errorf("error = %v, want the MySQL error wrapped", err)
	}
	other := &mysql.MySQLError{Number: 1064, Message: "syntax"}
	if got := explainTriggerError(other); got.Error() != other.Error() {
		t.Errorf("other errors: %v, want unchanged", got)
	}
}

// TestTriggerNames: every trigger created is dropped by the down migration.
func TestTriggerNames(t *testing.T) {
	t.Parallel()

	if len(triggerStatements) != len(triggerNames) {
		t.Fatalf("%d triggers created, %d dropped", len(triggerStatements), len(triggerNames))
	}
	for i, stmt := range triggerStatements {
		if !strings.HasPrefix(stmt, "CREATE TRIGGER "+triggerNames[i]+" ") {
			t.Errorf("trigger %d: %.60s..., want %s", i, stmt, triggerNames[i])
		}
	}
}
