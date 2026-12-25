package finding

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"time"

	"github.com/synt0x-lab/triagex/internal/authz"
	"github.com/synt0x-lab/triagex/internal/finding/db"
	"github.com/synt0x-lab/triagex/internal/importer/parser"
	"github.com/synt0x-lab/triagex/internal/platform/pagination"
	"github.com/synt0x-lab/triagex/internal/severity"
)

// HeldStatus is the state of a scan's held mitigations as a whole.
type HeldStatus string

// Held statuses.
const (
	// HeldPending: waiting for confirmation; the occurrences stay open.
	HeldPending HeldStatus = "held"
	// HeldConfirmed: a person confirmed; the occurrences were mitigated.
	HeldConfirmed HeldStatus = "confirmed"
	// HeldDiscarded: a person discarded them; nothing was mitigated.
	HeldDiscarded HeldStatus = "discarded"
	// HeldVoid: a newer scan of the held scopes was applied and decided instead.
	HeldVoid HeldStatus = "void"
)

// HeldStatuses lists all held statuses.
var HeldStatuses = []HeldStatus{HeldPending, HeldConfirmed, HeldDiscarded, HeldVoid}

// MitigationsView selects the occurrences of ScanMitigations.
type MitigationsView string

// Mitigation views.
const (
	// MitigationsMitigated: the occurrences the scan mitigated (directly, or by a
	// confirmation of its held mitigations), with their current status.
	MitigationsMitigated MitigationsView = "mitigated"
	// MitigationsHeld: the occurrences the scan would have mitigated, when it was held.
	MitigationsHeld MitigationsView = "held"
)

// ScanMitigation is an occurrence a scan mitigated or held.
type ScanMitigation struct {
	OccurrenceID int64
	Finding      GateFinding
	Kind         parser.Kind
	// Status is the occurrence's current status; it may have reopened since.
	Status      Status
	MitigatedAt time.Time
	// ConfirmedBy is set when the mitigation was held and confirmed.
	ConfirmedBy *UserRef
}

// ScanMitigationOptions page ScanMitigations.
type ScanMitigationOptions struct {
	View   MitigationsView
	Limit  int
	Cursor string
}

// ScanMitigations lists the occurrences a scan mitigated or held, by
// occurrence. The caller needs scan.view on the scan's product (else ErrNotFound)
// and finding.view (else authz.ErrForbidden), like for gates.
func (s *Service) ScanMitigations(ctx context.Context, scanID int64, opts ScanMitigationOptions) (pagination.Page[ScanMitigation], error) {
	empty := pagination.Page[ScanMitigation]{Items: []ScanMitigation{}}
	if opts.View != MitigationsMitigated && opts.View != MitigationsHeld {
		return empty, &ValidationError{Field: "view", Reason: "must be mitigated or held"}
	}
	var after struct {
		I int64 `json:"i"`
	}
	if _, err := pagination.Decode(opts.Cursor, &after); err != nil || after.I < 0 {
		return empty, &ValidationError{Field: "cursor", Reason: "is not a cursor returned by this list"}
	}
	q := db.New(s.db)
	if _, err := s.scanForFindings(ctx, q, scanID); err != nil {
		return empty, err
	}
	limit := pagination.Limit(opts.Limit)
	items := make([]ScanMitigation, 0, limit+1)
	if opts.View == MitigationsMitigated {
		rows, err := q.ListScanMitigated(ctx, db.ListScanMitigatedParams{ScanID: scanID, AfterID: after.I, Limit: int32(limit + 1)}) //nolint:gosec // G115: at most pagination.MaxLimit
		if err != nil {
			return empty, fmt.Errorf("finding: listing mitigations of scan %d: %w", scanID, err)
		}
		for i := range rows {
			r := &rows[i]
			m := ScanMitigation{
				OccurrenceID: r.OccurrenceID, Kind: parser.Kind(r.Kind), Status: Status(r.Status), MitigatedAt: r.MitigatedAt.Time,
				Finding: GateFinding{
					ID: r.FindingID, Title: r.Title, Severity: severity.Level(r.EffectiveSeverity),
					VulnerabilityID: r.VulnerabilityID, Package: r.Package,
				},
			}
			if r.MitigationConfirmedBy.Valid {
				m.ConfirmedBy = &UserRef{
					ID: r.MitigationConfirmedBy.Int64, Username: r.ConfirmerUsername, DisplayName: r.ConfirmerDisplayName,
					Disabled: r.ConfirmerDisabledAt.Valid,
				}
			}
			items = append(items, m)
		}
	} else {
		rows, err := q.ListScanHeld(ctx, db.ListScanHeldParams{ScanID: scanID, AfterID: after.I, Limit: int32(limit + 1)}) //nolint:gosec // G115: at most pagination.MaxLimit
		if err != nil {
			return empty, fmt.Errorf("finding: listing held mitigations of scan %d: %w", scanID, err)
		}
		for i := range rows {
			r := &rows[i]
			items = append(items, ScanMitigation{
				OccurrenceID: r.OccurrenceID, Kind: parser.Kind(r.Kind), Status: Status(r.Status), MitigatedAt: r.MitigatedAt.Time,
				Finding: GateFinding{
					ID: r.FindingID, Title: r.Title, Severity: severity.Level(r.EffectiveSeverity),
					VulnerabilityID: r.VulnerabilityID, Package: r.Package,
				},
			})
		}
	}
	return pagination.Build(items, limit, func(m ScanMitigation) ScanMitigation { return m }, func(m ScanMitigation) any {
		return struct {
			I int64 `json:"i"`
		}{m.OccurrenceID}
	}), nil
}

// scanForFindings reads a scan for an operation on its findings: scan.view on its
// product (else ErrNotFound) and finding.view (else authz.ErrForbidden).
func (s *Service) scanForFindings(ctx context.Context, q *db.Queries, scanID int64) (db.GetScanForGateRow, error) {
	scan, err := q.GetScanForGate(ctx, scanID)
	if errors.Is(err, sql.ErrNoRows) {
		return scan, ErrNotFound
	}
	if err != nil {
		return scan, fmt.Errorf("finding: reading scan %d: %w", scanID, err)
	}
	res := authz.Product(scan.TeamID, scan.ProductID)
	switch err := s.authz.Authorize(ctx, authz.ScanView, res); {
	case errors.Is(err, authz.ErrForbidden):
		return scan, ErrNotFound
	case err != nil:
		return scan, err
	}
	if err := s.authz.Authorize(ctx, authz.FindingView, res); err != nil {
		return scan, err
	}
	return scan, nil
}
