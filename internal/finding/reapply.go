package finding

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"slices"

	"github.com/synt0x-lab/triagex/internal/finding/db"
	"github.com/synt0x-lab/triagex/internal/importer/parser"
)

// ErrNoScope means that a scope to re-apply has no scan.
var ErrNoScope = errors.New("finding: the scope has no scan")

// ReapplyParams identify the scope whose findings of one kind are re-applied.
type ReapplyParams struct {
	ProductID int64
	AssetID   int64
	VersionID int64
	Format    parser.Format
	Tool      string
	// Kind is the kind of the findings re-applied; others stay as they are.
	Kind parser.Kind
	// Reason is recorded with the history events ("license_policy").
	Reason string
}

// BeginReapply starts re-applying the findings of one kind of a scope in tx, as if
// its last scan had reported them: the license policy changed, so the same
// components give other license findings. Add every finding of that kind the scope
// reports now, then Finish: findings no longer reported are mitigated, findings
// reported again are reopened or created, as by the scope's last scan; but what is
// created is first seen now: a license finding that a stricter policy creates is due
// from the change, not from a scan that may be months old. Unlike an import, nothing
// is superseded or held, and only sources of the kind are closed. The caller holds the asset's import lock; it fails with ErrNoScope when
// the scope has no scan.
func (s *Service) BeginReapply(ctx context.Context, tx *sql.Tx, p ReapplyParams) (*Import, error) {
	if p.ProductID == 0 || p.AssetID == 0 || p.VersionID == 0 || p.Tool == "" || !p.Kind.Valid() {
		return nil, errors.New("finding: re-apply parameters are incomplete")
	}
	q := db.New(tx)
	row, err := q.GetScopeForUpdate(ctx, db.GetScopeForUpdateParams{VersionID: p.VersionID, Format: string(p.Format), Tool: p.Tool})
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNoScope
	}
	if err != nil {
		return nil, fmt.Errorf("finding: reading scope %q: %w", p.Tool, err)
	}
	now := s.now()
	imp := &Import{
		tx: tx, q: q,
		p: ImportParams{
			ScanID: row.LastScanID, UploadedAt: row.LastUploadedAt, ProductID: p.ProductID, AssetID: p.AssetID,
			VersionID: p.VersionID, Format: p.Format, Tools: []string{p.Tool}, CloseMissing: true,
		},
		scopes:      map[string]int64{p.Tool: row.ID},
		seen:        make(map[[32]byte]struct{}),
		occurrences: make(map[int64]int64),
		batch:       make([]pending, 0, batchSize),
		now:         now,
		seenAt:      now,
		kind:        p.Kind,
		reason:      p.Reason,
		touched:     map[int64]struct{}{},
	}
	if imp.sla, err = slaPolicyOf(ctx, q, p.ProductID); err != nil {
		return nil, err
	}
	return imp, nil
}

// closeUntouched closes the sources of the re-applied kind that the scope reported
// and the re-application did not: they are marked absent, and their occurrences that
// no source reports any more are mitigated.
func (imp *Import) closeUntouched(ctx context.Context, scopeID int64) error {
	rows, err := imp.q.ListPresentSourcesOfKind(ctx, db.ListPresentSourcesOfKindParams{ScopeID: scopeID, Kind: string(imp.kind)})
	if err != nil {
		return fmt.Errorf("finding: reading the sources of scope %d: %w", scopeID, err)
	}
	rows = slices.DeleteFunc(rows, func(r db.ListPresentSourcesOfKindRow) bool {
		_, ok := imp.touched[r.SourceID]
		return ok
	})
	for len(rows) > 0 {
		n := min(len(rows), closeBatchSize)
		chunk := rows[:n]
		rows = rows[n:]
		args := make([]any, 0, 1+2*len(chunk))
		args = append(args, imp.p.ScanID)
		var occurrences []int64
		for _, r := range chunk {
			args = append(args, r.OccurrenceID, r.SourceID)
			if len(occurrences) == 0 || occurrences[len(occurrences)-1] != r.OccurrenceID {
				occurrences = append(occurrences, r.OccurrenceID) // rows are ordered by occurrence
			}
		}
		//nolint:gosec // G202: only placeholders are concatenated; values are bound.
		query := "UPDATE occurrence_sources SET present = FALSE, last_scan_id = ? WHERE (occurrence_id, source_id) IN (" +
			pairs(len(chunk)) + ")"
		if _, err := imp.tx.ExecContext(ctx, query, args...); err != nil {
			return fmt.Errorf("finding: marking sources absent: %w", err)
		}
		if err := imp.mitigate(ctx, occurrences); err != nil {
			return err
		}
	}
	return nil
}
