package database

import (
	"context"
	"database/sql"
	"fmt"
	"strings"

	"github.com/pressly/goose/v3"
)

// triggersVersion is the migration that creates the append-only triggers. It is a Go
// migration because sqlc reads the SQL migrations as the schema
// and cannot parse CREATE TRIGGER. Later SQL migrations continue the numbering after it.
const triggersVersion = 2

// The triggers make the audit log, the finding history and the decision and proposal
// rows append-only for every account, including the application's own: a stolen
// application password or an SQL injection cannot rewrite history, and the
// application account (DML only) cannot drop them. TestTriggersCoverAllColumns keeps
// the column list of trg_triage_decisions_update complete when columns are added.
var triggerStatements = []string{
	// Events must be sealed. The columns are NOT NULL, but a session without strict mode
	// would store their implicit defaults instead of failing; the trigger sees the NULLs.
	`CREATE TRIGGER trg_audit_events_insert BEFORE INSERT ON audit_events FOR EACH ROW
BEGIN
    IF NEW.seq IS NULL OR NEW.key_id IS NULL OR NEW.hash IS NULL THEN
        SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT = 'audit_events: events must be sealed';
    END IF;
END`,
	appendOnly("audit_events", "UPDATE", "events are append-only"),
	appendOnly("audit_events", "DELETE", "events are append-only"),
	appendOnly("finding_events", "UPDATE", "the history is append-only"),
	appendOnly("finding_events", "DELETE", "the history is append-only"),
	appendOnly("triage_decision_versions", "UPDATE", "rows are append-only"),
	appendOnly("triage_decision_versions", "DELETE", "rows are append-only"),
	appendOnly("triage_proposal_versions", "UPDATE", "rows are append-only"),
	appendOnly("triage_proposal_versions", "DELETE", "rows are append-only"),
	// A decision only ends: ended_at and end_reason go from NULL to a value once.
	`CREATE TRIGGER trg_triage_decisions_update BEFORE UPDATE ON triage_decisions FOR EACH ROW
BEGIN
    IF OLD.ended_at IS NOT NULL OR OLD.end_reason IS NOT NULL OR NEW.ended_at IS NULL OR NEW.end_reason IS NULL
        OR NOT (NEW.id <=> OLD.id AND NEW.finding_id <=> OLD.finding_id AND NEW.state <=> OLD.state
            AND NEW.justification <=> OLD.justification AND NEW.expires_at <=> OLD.expires_at
            AND NEW.duplicate_of_id <=> OLD.duplicate_of_id AND NEW.version_scope <=> OLD.version_scope
            AND NEW.decided_by <=> OLD.decided_by AND NEW.approved_by <=> OLD.approved_by
            AND NEW.proposal_id <=> OLD.proposal_id AND NEW.created_at <=> OLD.created_at) THEN
        SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT = 'triage_decisions: decisions only end';
    END IF;
END`,
	appendOnly("triage_decisions", "DELETE", "decisions are kept"),
}

// triggerNames are the triggers of triggerStatements, dropped in reverse order.
var triggerNames = []string{
	"trg_audit_events_insert", "trg_audit_events_update", "trg_audit_events_delete",
	"trg_finding_events_update", "trg_finding_events_delete",
	"trg_triage_decision_versions_update", "trg_triage_decision_versions_delete",
	"trg_triage_proposal_versions_update", "trg_triage_proposal_versions_delete",
	"trg_triage_decisions_update", "trg_triage_decisions_delete",
}

// appendOnly is a trigger that refuses every UPDATE or DELETE of table.
func appendOnly(table, event, reason string) string {
	return fmt.Sprintf(`CREATE TRIGGER trg_%[1]s_%[2]s BEFORE %[3]s ON %[1]s FOR EACH ROW
BEGIN
    SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT = '%[1]s: %[4]s';
END`, table, strings.ToLower(event), event, reason)
}

// triggersMigration creates and drops the triggers.
func triggersMigration() *goose.Migration {
	return goose.NewGoMigration(triggersVersion,
		&goose.GoFunc{RunTx: func(ctx context.Context, tx *sql.Tx) error {
			for _, stmt := range triggerStatements {
				if _, err := tx.ExecContext(ctx, stmt); err != nil {
					return fmt.Errorf("creating trigger: %w", explainTriggerError(err))
				}
			}
			return nil
		}},
		&goose.GoFunc{RunTx: func(ctx context.Context, tx *sql.Tx) error {
			for i := len(triggerNames) - 1; i >= 0; i-- {
				if _, err := tx.ExecContext(ctx, "DROP TRIGGER IF EXISTS "+triggerNames[i]); err != nil {
					return fmt.Errorf("dropping trigger %s: %w", triggerNames[i], err)
				}
			}
			return nil
		}},
	)
}

// mysqlNoSuperBinlog is ER_BINLOG_CREATE_ROUTINE_NEED_SUPER: creating a trigger
// without SUPER while the binary log is on.
const mysqlNoSuperBinlog = 1419

// explainTriggerError adds what to do to the error MySQL gives when triggers cannot
// be created because of the binary log.
func explainTriggerError(err error) error {
	if mysqlErrorNumber(err) != mysqlNoSuperBinlog {
		return err
	}
	return fmt.Errorf("%w: the migration account may not create triggers while the binary log is on; "+
		"set log_bin_trust_function_creators=ON on the server (a parameter group on managed databases), "+
		"see docs/guides/operations.md", err)
}
