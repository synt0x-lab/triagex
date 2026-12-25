package risk

import (
	"context"
	"database/sql"
	"fmt"
)

// verifyChunk is the number of finding IDs checked per statement.
const verifyChunk = 50_000

// Inconsistency is a finding whose stored score is missing or differs from the score
// with the policy in force, outside a pending recompute.
type Inconsistency struct {
	FindingID int64
	// Stored is -1 without a row; ProductID is the row's, FindingProductID the
	// finding's.
	Stored, Score               int
	ProductID, FindingProductID int64
}

// Verify compares the stored scores with the scores of the policy in force, chunk by
// chunk of finding IDs, and reports every finding that does not match. Products
// waiting for the recompute job are skipped: their scores follow the previous
// weights until it runs. It returns the highest finding ID checked. Read-only; a
// finding changed while it runs may be reported once.
//
// authz: unscoped: cli: an instance check of `triagex findings verify`; the statement
// is built from constants and the validated policy.
func Verify(ctx context.Context, conn *sql.DB, report func(Inconsistency) error) (int64, error) {
	p, err := Current(ctx, conn)
	if err != nil {
		return 0, err
	}
	tagIDs := map[int64]int{}
	if len(p.Tags) > 0 {
		args := make([]any, 0, len(p.Tags))
		for name := range p.Tags {
			args = append(args, name)
		}
		ids, err := tagsByName(ctx, conn, args)
		if err != nil {
			return 0, err
		}
		for id, name := range ids {
			tagIDs[id] = p.Tags[name]
		}
	}
	var maxID int64
	if err := conn.QueryRowContext(ctx, "SELECT COALESCE(MAX(id), 0) FROM findings").Scan(&maxID); err != nil {
		return 0, fmt.Errorf("risk: reading the last finding: %w", err)
	}
	q := "SELECT f.id, f.product_id AS finding_product, COALESCE(fr.score, -1) AS stored_score, COALESCE(fr.product_id, 0) AS risk_product, " +
		p.scoreSQL(tagIDs) + " AS score\n" +
		fromSQL + "\nLEFT JOIN finding_risk fr ON fr.finding_id = f.id\n" +
		"WHERE f.id > ? AND f.id <= ?\n" +
		"  AND NOT EXISTS (SELECT 1 FROM risk_recompute rr WHERE rr.product_id = f.product_id)\n" +
		"HAVING score <> stored_score OR finding_product <> risk_product\nORDER BY f.id"
	for after := int64(0); after < maxID; after += verifyChunk {
		found, err := inconsistencies(ctx, conn, q, after, min(after+verifyChunk, maxID))
		if err != nil {
			return 0, fmt.Errorf("risk: checking findings after %d: %w", after, err)
		}
		for _, i := range found {
			if err := report(i); err != nil {
				return 0, err
			}
		}
	}
	return maxID, nil
}

// tagsByName returns the IDs of the named tags.
func tagsByName(ctx context.Context, conn *sql.DB, names []any) (map[int64]string, error) {
	//nolint:gosec // G202: only placeholders are concatenated; values are bound.
	rows, err := conn.QueryContext(ctx, "SELECT id, name FROM tags WHERE name IN ("+placeholders(len(names))+")", names...)
	if err != nil {
		return nil, fmt.Errorf("risk: reading tags: %w", err)
	}
	defer rows.Close()
	out := map[int64]string{}
	for rows.Next() {
		var id int64
		var name string
		if err := rows.Scan(&id, &name); err != nil {
			return nil, err
		}
		out[id] = name
	}
	return out, rows.Err()
}

// inconsistencies runs the check q over the findings with IDs in (from, to].
func inconsistencies(ctx context.Context, conn *sql.DB, q string, from, to int64) ([]Inconsistency, error) {
	rows, err := conn.QueryContext(ctx, q, from, to)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var found []Inconsistency
	for rows.Next() {
		var i Inconsistency
		if err := rows.Scan(&i.FindingID, &i.FindingProductID, &i.Stored, &i.ProductID, &i.Score); err != nil {
			return nil, err
		}
		found = append(found, i)
	}
	return found, rows.Err()
}
