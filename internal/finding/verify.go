package finding

import (
	"context"
	"database/sql"
	"fmt"

	"github.com/synt0x-lab/triagex/internal/finding/db"
)

// verifyChunk is the number of finding IDs checked per query.
const verifyChunk = 10_000

// Inconsistency is a finding whose summary columns do not match
// its asset and occurrences.
type Inconsistency struct {
	FindingID int64
	// Stored and actual values.
	ProductID, AssetProductID   int64
	OccurrenceCount, Occurrence int
	OpenCount, Open             int
	ActiveCount, Active         int
	// Active occurrences on versions that count: active or maintained, of an asset
	// that is not archived, nor its product or team.
	CountedActiveCount, CountedActive int
	// When the last occurrence was mitigated, while none is open, and
	// whether that is wrong.
	MitigatedAt      sql.NullTime
	MitigatedAtWrong bool
	// The fix state over the active occurrences, and the number of the
	// finding's occurrences whose fix state does not match their present sources.
	FixState, ActualFixState string
	WrongOccurrenceFixStates int
}

// Verify compares the summary columns of all findings with the assets and
// occurrences they are derived from and calls report for every mismatch. It reads
// in chunks of IDs, without locking, so it can run on a live instance; findings
// changed by an import while it runs may be reported spuriously (run it again).
// It returns the number of findings checked.
func (s *Service) Verify(ctx context.Context, report func(Inconsistency) error) (int64, error) {
	q := db.New(s.db)
	maxID, err := q.MaxFindingID(ctx)
	if err != nil {
		return 0, fmt.Errorf("finding: reading the last finding: %w", err)
	}
	for after := int64(0); after < maxID; after += verifyChunk {
		rows, err := q.ListInconsistentFindings(ctx, db.ListInconsistentFindingsParams{
			AfterID: after, UntilID: min(after+verifyChunk, maxID),
		})
		if err != nil {
			return 0, fmt.Errorf("finding: checking findings after %d: %w", after, err)
		}
		for i := range rows {
			r := &rows[i]
			if err := report(Inconsistency{
				FindingID: r.ID, ProductID: r.ProductID, AssetProductID: r.AssetProductID,
				OccurrenceCount: int(r.OccurrenceCount), Occurrence: int(r.ActualOccurrences),
				OpenCount: int(r.OpenCount), Open: int(r.ActualOpen),
				ActiveCount: int(r.ActiveCount), Active: int(r.ActualActive),
				CountedActiveCount: int(r.CountedActiveCount), CountedActive: int(r.ActualCountedActive),
				MitigatedAt: r.MitigatedAt, MitigatedAtWrong: r.MitigatedAtWrong == 1,
				FixState: r.FixState, ActualFixState: r.ActualFixState,
				WrongOccurrenceFixStates: int(r.WrongOccurrenceFixStates),
			}); err != nil {
				return 0, err
			}
		}
	}
	return maxID, nil
}

// SourceTypeInconsistency is a finding with an unknown source type, or whose source
// type does not match its manual_findings row.
type SourceTypeInconsistency struct {
	FindingID    int64
	SourceType   string
	HasManualRow bool
}

// VerifySourceTypes checks the source types of all findings, which the application
// keeps (the column has no CHECK), and calls report for every mismatch. It
// reads in chunks of IDs without locking, like Verify, and returns the number of
// findings checked.
func (s *Service) VerifySourceTypes(ctx context.Context, report func(SourceTypeInconsistency) error) (int64, error) {
	q := db.New(s.db)
	maxID, err := q.MaxFindingID(ctx)
	if err != nil {
		return 0, fmt.Errorf("finding: reading the last finding: %w", err)
	}
	for after := int64(0); after < maxID; after += verifyChunk {
		rows, err := q.ListWrongSourceTypes(ctx, db.ListWrongSourceTypesParams{AfterID: after, UntilID: min(after+verifyChunk, maxID)})
		if err != nil {
			return 0, fmt.Errorf("finding: checking source types after %d: %w", after, err)
		}
		for _, r := range rows {
			if err := report(SourceTypeInconsistency{FindingID: r.ID, SourceType: r.SourceType, HasManualRow: r.HasManualRow == 1}); err != nil {
				return 0, err
			}
		}
	}
	return maxID, nil
}
