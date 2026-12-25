package finding

import (
	"context"
	"database/sql"
	"fmt"
	"strings"

	"github.com/synt0x-lab/triagex/internal/intel"
)

// intelLoads are the current KEV and EPSS loads; zero when none.
type intelLoads struct {
	kev, epss int64
}

// applyIntel records the KEV flag and EPSS band of new findings in finding_intel from
// the current loads.
// The loads are read FOR SHARE once per import and the lock is held until the
// import commits: the intel.apply job makes a new load current only when no import
// holds it, so every finding written with the old load's values is committed when
// the job compares the loads and updates the findings of the changed CVEs.
//
// authz: unscoped: import: the findings were just created by the import of a scan the
// uploader was authorized for; the statements are built from constants.
func (imp *Import) applyIntel(ctx context.Context, ids []int64) error {
	if len(ids) == 0 {
		return nil
	}
	if imp.intel == nil {
		loads, err := currentIntelLoads(ctx, imp.tx)
		if err != nil {
			return fmt.Errorf("finding: reading the intelligence loads: %w", err)
		}
		imp.intel = loads
	}
	if imp.intel.kev == 0 && imp.intel.epss == 0 {
		return nil
	}
	args := make([]any, 0, len(ids)+2)
	args = append(args, imp.intel.kev, imp.intel.epss)
	for _, id := range ids {
		args = append(args, id)
	}
	//nolint:gosec // G202: only placeholders are concatenated; values are bound.
	if _, err := imp.tx.ExecContext(ctx, `INSERT INTO finding_intel (finding_id, product_id, vulnerability_id, kev, epss_band)
SELECT f.id, f.product_id, f.vulnerability_id, k.cve IS NOT NULL, e.band
FROM findings f
    LEFT JOIN kev_entries k ON k.load_id = ? AND k.cve = f.vulnerability_id
    LEFT JOIN epss_scores e ON e.load_id = ? AND e.cve = f.vulnerability_id
WHERE f.id IN (`+strings.TrimSuffix(strings.Repeat("?,", len(ids)), ",")+`)
  AND (k.cve IS NOT NULL OR e.band IS NOT NULL)`, args...); err != nil {
		return fmt.Errorf("finding: setting the intelligence of new findings: %w", err)
	}
	return nil
}

// currentIntelLoads reads the current loads, holding the state rows FOR SHARE until
// the import commits: the intel.apply job cannot switch to a newer load meanwhile, so
// the findings it diffs include these.
func currentIntelLoads(ctx context.Context, tx *sql.Tx) (*intelLoads, error) {
	rows, err := tx.QueryContext(ctx, intel.ImportLock)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	loads := &intelLoads{}
	for rows.Next() {
		var kind string
		var id sql.NullInt64
		if err := rows.Scan(&kind, &id); err != nil {
			return nil, err
		}
		switch kind {
		case "kev":
			loads.kev = id.Int64
		case "epss":
			loads.epss = id.Int64
		}
	}
	return loads, rows.Err()
}
