//go:build integration

package database_test

import (
	"context"
	"database/sql"
	"database/sql/driver"
	"errors"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/go-sql-driver/mysql"

	"github.com/synt0x-lab/triagex/internal/audit"
	"github.com/synt0x-lab/triagex/internal/platform/database"
	"github.com/synt0x-lab/triagex/internal/platform/database/dbtest"
)

// MySQL error numbers of the checks below.
const (
	errSignal         = 1644 // SIGNAL SQLSTATE '45000' of a trigger
	errTableAccess    = 1142 // command denied to user for table
	errDBAccess       = 1044 // access denied for user to database
	errSpecificAccess = 1227 // access denied; you need the X privilege
)

func mysqlNumber(err error) uint16 {
	var me *mysql.MySQLError
	if errors.As(err, &me) {
		return me.Number
	}
	return 0
}

// TestApplicationAccountIsDMLOnly: the account the server runs as can read and write
// rows but neither change the schema nor drop the triggers, and the
// startup check sees the difference to root.
func TestApplicationAccountIsDMLOnly(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	app := dbtest.OpenMigrated(t)
	root := dbtest.Root(t, app)

	for _, stmt := range []string{
		"ALTER TABLE audit_events ADD COLUMN forged INT",
		"DROP TRIGGER trg_audit_events_update",
		"DROP TABLE finding_events",
		"CREATE TABLE shadow (id INT)",
		"TRUNCATE TABLE audit_events",
		"CREATE TRIGGER trg_noop BEFORE INSERT ON audit_events FOR EACH ROW SET @x = 1",
	} {
		_, err := app.ExecContext(ctx, stmt)
		if n := mysqlNumber(err); n != errTableAccess && n != errDBAccess && n != errSpecificAccess {
			t.Errorf("%s as the application account: error %v, want access denied", stmt, err)
		}
	}

	excess, err := database.ExcessGrants(ctx, app)
	if err != nil {
		t.Fatal(err)
	}
	if len(excess) != 0 {
		t.Errorf("ExcessGrants(application account) = %q, want none", excess)
	}
	// Planted violation: root has everything, and the check says so.
	if excess, err := database.ExcessGrants(ctx, root); err != nil || len(excess) == 0 {
		t.Errorf("ExcessGrants(root) = %q, %v; want excess grants", excess, err)
	}
}

// TestHistoryIsAppendOnly: the triggers refuse changes and deletions of the audit
// log, the finding history and the version rows of decisions and proposals, for the
// application account and for root; a decision can only be ended, once.
func TestHistoryIsAppendOnly(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	app := dbtest.OpenMigrated(t)
	root := dbtest.Root(t, app)

	// Rows without their parents: the triggers do not depend on them.
	conn, err := root.Conn(ctx)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Date(2026, 11, 1, 12, 0, 0, 0, time.UTC)
	for _, stmt := range []string{
		"SET foreign_key_checks = 0",
		"INSERT INTO finding_events (id, finding_id, type, details, created_at) VALUES (1, 1, 'created', '{}', ?)",
		"INSERT INTO triage_decisions (id, finding_id, state, version_scope, decided_by, created_at) VALUES (1, 1, 'confirmed', 'all', 1, ?)",
		"INSERT INTO triage_decision_versions (decision_id, version_id) VALUES (1, 1)",
		"INSERT INTO triage_proposal_versions (proposal_id, version_id) VALUES (1, 1)",
	} {
		args := []any{}
		if strings.Contains(stmt, "?") {
			args = append(args, now)
		}
		if _, err := conn.ExecContext(ctx, stmt, args...); err != nil {
			t.Fatalf("%s: %v", stmt, err)
		}
	}
	_ = conn.Close()
	if err := audit.NewRecorder(nil).Record(ctx, app, audit.Event{Action: "test.event", Outcome: audit.OutcomeSuccess}); err != nil {
		t.Fatal(err)
	}

	refused := []string{
		"UPDATE audit_events SET outcome = 'failure'",
		"UPDATE audit_events SET outcome = outcome",
		"UPDATE audit_events SET seq = NULL, key_id = NULL, hash = NULL",
		"UPDATE audit_events SET seq = seq + 1, key_id = 'k9', hash = UNHEX(SHA2('forged', 256))",
		"DELETE FROM audit_events",
		"UPDATE finding_events SET type = 'forged'",
		"DELETE FROM finding_events",
		"UPDATE triage_decision_versions SET version_id = 2",
		"DELETE FROM triage_decision_versions",
		"UPDATE triage_proposal_versions SET version_id = 2",
		"DELETE FROM triage_proposal_versions",
		"UPDATE triage_decisions SET state = 'false_positive'",
		"UPDATE triage_decisions SET justification = 'forged', ended_at = NOW(6), end_reason = 'replaced'",
		"UPDATE triage_decisions SET ended_at = NOW(6)",
		"DELETE FROM triage_decisions",
		"INSERT INTO audit_events (occurred_at, action, outcome, details) VALUES (NOW(6), 'forged', 'success', '{}')",
	}
	for name, db := range map[string]*sql.DB{"application account": app, "root": root} {
		for _, stmt := range refused {
			if _, err := db.ExecContext(ctx, stmt); mysqlNumber(err) != errSignal {
				t.Errorf("%s as %s: error %v, want the trigger's refusal", stmt, name, err)
			}
		}
		// Without strict mode, NOT NULL alone would store implicit defaults.
		conn, err := db.Conn(ctx)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := conn.ExecContext(ctx, "SET SESSION sql_mode = ''"); err != nil {
			t.Fatal(err)
		}
		if _, err := conn.ExecContext(ctx, "INSERT INTO audit_events (occurred_at, action, outcome, details) VALUES (NOW(6), 'forged', 'success', '{}')"); mysqlNumber(err) != errSignal {
			t.Errorf("an unsealed event without strict mode as %s: error %v, want the trigger's refusal", name, err)
		}
		// Not returned to the pool with the changed mode.
		_ = conn.Raw(func(any) error { return driver.ErrBadConn })
		_ = conn.Close()
	}

	// Ending a decision is the one change allowed, and only once.
	if _, err := app.ExecContext(ctx, "UPDATE triage_decisions SET ended_at = ?, end_reason = 'replaced' WHERE id = 1", now); err != nil {
		t.Fatalf("ending a decision: %v", err)
	}
	if _, err := app.ExecContext(ctx, "UPDATE triage_decisions SET ended_at = ?, end_reason = 'expired' WHERE id = 1", now.Add(time.Hour)); mysqlNumber(err) != errSignal {
		t.Errorf("ending a decision twice: error %v, want the trigger's refusal", err)
	}
}

// mutableColumns are the columns the update triggers let change, of the tables that
// allow some updates; the triggers of the other tables refuse every update.
var mutableColumns = map[string][]string{
	"triage_decisions": {"ended_at", "end_reason"},
}

// uncoveredColumns returns the columns of the tables with a guarded update that the
// trigger does not compare (NEW.c <=> OLD.c), as table.column.
func uncoveredColumns(ctx context.Context, t *testing.T, db *sql.DB) []string {
	t.Helper()
	var missing []string
	for table, mutable := range mutableColumns {
		var body string
		if err := db.QueryRowContext(ctx,
			`SELECT ACTION_STATEMENT FROM information_schema.TRIGGERS
			 WHERE TRIGGER_SCHEMA = DATABASE() AND TRIGGER_NAME = ?`, "trg_"+table+"_update").Scan(&body); err != nil {
			t.Fatalf("reading trigger of %s: %v", table, err)
		}
		for _, col := range columnsOf(ctx, t, db, table) {
			if !slices.Contains(mutable, col) && !strings.Contains(body, "NEW."+col+" <=> OLD."+col) {
				missing = append(missing, table+"."+col)
			}
		}
	}
	slices.Sort(missing)
	return missing
}

func columnsOf(ctx context.Context, t *testing.T, db *sql.DB, table string) []string {
	t.Helper()
	rows, err := db.QueryContext(ctx,
		`SELECT COLUMN_NAME FROM information_schema.COLUMNS
		 WHERE TABLE_SCHEMA = DATABASE() AND TABLE_NAME = ? ORDER BY ORDINAL_POSITION`, table)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = rows.Close() }()
	var cols []string
	for rows.Next() {
		var col string
		if err := rows.Scan(&col); err != nil {
			t.Fatal(err)
		}
		cols = append(cols, col)
	}
	if err := rows.Err(); err != nil {
		t.Fatal(err)
	}
	return cols
}

// TestTriggersCoverAllColumns: a column added to the decisions must be added to the
// update trigger's comparison, or it could be changed freely.
func TestTriggersCoverAllColumns(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	app := dbtest.OpenMigrated(t)
	root := dbtest.Root(t, app)

	if missing := uncoveredColumns(ctx, t, root); len(missing) != 0 {
		t.Fatalf("columns not compared by the update triggers: %v", missing)
	}
	// Planted violation: a new column the triggers do not know.
	if _, err := root.ExecContext(ctx, "ALTER TABLE triage_decisions ADD COLUMN note VARCHAR(10) NULL"); err != nil {
		t.Fatal(err)
	}
	if missing := uncoveredColumns(ctx, t, root); !slices.Equal(missing, []string{"triage_decisions.note"}) {
		t.Errorf("after adding a column: uncovered = %v, want [triage_decisions.note]", missing)
	}
}
