// Package outbox records the events that people are notified about.
//
// A change writes its event with Record in its own transaction, so that the event is
// committed or rolled back with the change; the notification dispatcher (package
// notify) delivers it later. The package depends on nothing but the database, so that
// packages below authorization, such as auth, can record events too.
package outbox

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"time"

	"github.com/synt0x-lab/triagex/internal/notify/outbox/db"
)

// Events that are not finding events (finding events use their history type).
const (
	// EventScanHeld: a scan held mitigations for confirmation. Details:
	// scan_id; UserID is the uploader.
	EventScanHeld = "scan_held"
	// EventVersionEndOfLife: a version was set to end of life. Details:
	// version_id, asset_id.
	EventVersionEndOfLife = "version_end_of_life"
	// EventVersionArchived: the archiving job archived versions of a product that had
	// active occurrences, one event per product and transaction. Details:
	// versions (how many), open (their active occurrences), version_id (the first).
	EventVersionArchived = "version_archived"
	// EventArchived: a person archived an asset, a product or a team that had findings
	// which counted for SLAs and dashboards. ProductID is 0 for a team. Details:
	// asset_id or team_id (neither: the product), findings (how many stopped counting),
	// overdue (the overdue ones of them).
	EventArchived = "archived"
	// EventAccountSecurity: a credential of a person changed. Details:
	// action (the audit action); UserID is the account holder.
	EventAccountSecurity = "account_security"
	// EventAccountsDisabledInactive: the daily job disabled people who had not logged
	// in through single sign-on for a while, one event per transaction.
	// Details: accounts (how many), days (the setting).
	EventAccountsDisabledInactive = "accounts_disabled_inactive"
	// EventIntelProblem: vulnerability intelligence became stale, or its download has
	// failed for three days; recorded once until it recovers. Details: kind
	// (kev, epss), problem (stale, download_failing), days (the age or how long the
	// download has failed).
	EventIntelProblem = "intel_problem"
)

// Event is something people are notified about. Details hold IDs and enumerations
// only, never text written by people or tools: the dispatcher reads current values
// when it delivers.
type Event struct {
	// Event is a finding event type or one of the Event constants.
	Event     string
	FindingID int64
	ProductID int64
	// ActorID is the person who caused the event; 0 for the system and the CLI.
	ActorID int64
	// UserID is the person the event is about, where there is one.
	UserID  int64
	Details map[string]any
}

// Record writes e to the outbox in conn, the transaction of the change. at is the
// time of the change.
func Record(ctx context.Context, conn db.DBTX, e Event, at time.Time) error {
	details := e.Details
	if details == nil {
		details = map[string]any{}
	}
	raw, err := json.Marshal(details)
	if err != nil {
		return fmt.Errorf("outbox: encoding %s details: %w", e.Event, err)
	}
	if err := db.New(conn).InsertOutbox(ctx, db.InsertOutboxParams{
		Event:     e.Event,
		FindingID: nullID(e.FindingID),
		ProductID: nullID(e.ProductID),
		ActorID:   nullID(e.ActorID),
		UserID:    nullID(e.UserID),
		Details:   raw,
		CreatedAt: at.UTC(),
	}); err != nil {
		return fmt.Errorf("outbox: recording %s: %w", e.Event, err)
	}
	return nil
}

func nullID(id int64) sql.NullInt64 { return sql.NullInt64{Int64: id, Valid: id != 0} }
