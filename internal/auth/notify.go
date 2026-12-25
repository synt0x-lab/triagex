package auth

import (
	"context"
	"database/sql"

	"github.com/synt0x-lab/triagex/internal/audit"
	"github.com/synt0x-lab/triagex/internal/notify/outbox"
)

// recordAccount records a change of a person's credentials: the account holder is
// notified, also by e-mail, and the change is audited. The audit record
// comes last because it locks the chain head until commit.
func (s *Service) recordAccount(ctx context.Context, tx *sql.Tx, userID int64, e audit.Event) error {
	if err := outbox.Record(ctx, tx, outbox.Event{
		Event: outbox.EventAccountSecurity, ActorID: e.ActorUserID, UserID: userID,
		Details: map[string]any{"action": e.Action},
	}, s.now()); err != nil {
		return err
	}
	return s.audit.Record(ctx, tx, e)
}
