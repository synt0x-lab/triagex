package assign

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"slices"
	"time"
	"unicode/utf8"

	"github.com/synt0x-lab/triagex/internal/assign/db"
)

// ValidateCodeowners checks a CODEOWNERS file uploaded with a scan: at most
// MaxCodeownersSize bytes of UTF-8 text. Invalid lines are not an error; they are
// counted when the scan is processed.
func ValidateCodeowners(content []byte) error {
	switch {
	case len(content) == 0:
		return &ValidationError{Field: "codeowners", Reason: "is empty"}
	case len(content) > MaxCodeownersSize:
		return &ValidationError{Field: "codeowners", Reason: fmt.Sprintf("is larger than %d bytes", MaxCodeownersSize)}
	case !utf8.Valid(content) || slices.Contains(content, 0):
		return &ValidationError{Field: "codeowners", Reason: "is not a UTF-8 text file"}
	}
	return nil
}

// ImportScan is a scan being applied.
type ImportScan struct {
	ScanID     int64
	ProductID  int64
	UploadedAt time.Time
}

// Import assigns the new findings of one scan (finding.Assigner).
type Import struct {
	*Matcher
	tx         *sql.Tx
	scan       ImportScan
	codeowners []byte
}

// ForImport prepares the assignment of the findings that a scan creates, in the
// transaction that applies the scan. It reads the product's rules and the CODEOWNERS
// file uploaded with the scan, if any.
func (s *Service) ForImport(ctx context.Context, tx *sql.Tx, scan ImportScan) (*Import, error) {
	m, err := s.newMatcher(ctx, tx, scan.ProductID)
	if err != nil {
		return nil, err
	}
	imp := &Import{Matcher: m, tx: tx, scan: scan}
	content, err := db.New(tx).GetScanCodeowners(ctx, scan.ScanID)
	switch {
	case errors.Is(err, sql.ErrNoRows):
	case err != nil:
		return nil, fmt.Errorf("assign: reading the CODEOWNERS file of scan %d: %w", scan.ScanID, err)
	default:
		imp.codeowners = content
		co := ParseCodeowners(content)
		m.summary.CodeownersReceived = true
		m.summary.InvalidLines = co.Invalid
	}
	return imp, nil
}

// Adopt makes the scan's CODEOWNERS file the file of the assets the scan is applied
// to, unless a later scan already brought one (the latest upload wins), and removes
// the scan's copy. It must be called before the findings are added.
func (i *Import) Adopt(ctx context.Context, assetIDs []int64) error {
	if i.codeowners == nil {
		return nil
	}
	q := db.New(i.tx)
	ids := slices.Clone(assetIDs)
	slices.Sort(ids) // a fixed lock order
	for _, id := range slices.Compact(ids) {
		if err := q.AdoptCodeowners(ctx, db.AdoptCodeownersParams{
			AssetID: id, ScanID: nullID(i.scan.ScanID), UploadedAt: i.scan.UploadedAt, Content: i.codeowners,
		}); err != nil {
			return fmt.Errorf("assign: storing the CODEOWNERS file of asset %d: %w", id, err)
		}
		delete(i.Matcher.codeowners, id)
	}
	if err := q.DeleteScanCodeowners(ctx, i.scan.ScanID); err != nil {
		return fmt.Errorf("assign: removing the CODEOWNERS file of scan %d: %w", i.scan.ScanID, err)
	}
	return nil
}
