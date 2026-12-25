package finding

import (
	"context"
	"fmt"

	"github.com/synt0x-lab/triagex/internal/finding/db"
)

// recordChange records in the caller's transaction that findings of a product
// changed, so that the metrics.refresh job refreshes the product's dashboard summary.
// Every transaction that changes findings calls it: imports, held
// confirmations, triage changes, the expiry job and the SLA recompute.
func recordChange(ctx context.Context, q *db.Queries, productID int64) error {
	if err := q.RecordMetricsChange(ctx, productID); err != nil {
		return fmt.Errorf("finding: recording a change of product %d: %w", productID, err)
	}
	return nil
}
