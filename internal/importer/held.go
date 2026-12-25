package importer

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"slices"
	"time"

	"github.com/synt0x-lab/triagex/internal/audit"
	"github.com/synt0x-lab/triagex/internal/auth"
	"github.com/synt0x-lab/triagex/internal/authz"
	"github.com/synt0x-lab/triagex/internal/finding"
	"github.com/synt0x-lab/triagex/internal/importer/db"
	"github.com/synt0x-lab/triagex/internal/platform/database"
)

// heldLockWait bounds how long a confirmation waits for a running import of the
// same asset before it answers ReasonImportRunning.
const heldLockWait = 20 * time.Second

// heldPerms may confirm and discard held mitigations: the people who decide about
// findings, security roles and champions.
var heldPerms = []authz.Permission{authz.FindingTriage, authz.FindingTriageApprove}

// ConfirmHeld applies the held mitigations of a scan: the occurrences it
// would have mitigated are mitigated now, recording the confirming person. It needs
// finding.triage or finding.triage.approve on the product, and never the uploader.
func (s *Service) ConfirmHeld(ctx context.Context, id int64) (Scan, error) {
	return s.resolveHeld(ctx, id, finding.HeldConfirmed)
}

// DiscardHeld drops the held mitigations of a scan: the occurrences stay open. Same
// permissions as ConfirmHeld.
func (s *Service) DiscardHeld(ctx context.Context, id int64) (Scan, error) {
	return s.resolveHeld(ctx, id, finding.HeldDiscarded)
}

func (s *Service) resolveHeld(ctx context.Context, id int64, to finding.HeldStatus) (Scan, error) {
	p, ok := auth.PrincipalFrom(ctx)
	if !ok {
		return Scan{}, authz.ErrUnauthenticated
	}
	scan, err := s.Get(ctx, id)
	if err != nil {
		return Scan{}, err
	}
	if err := s.authorizeHeld(ctx, &scan, p.UserID); err != nil {
		return Scan{}, err
	}
	if scan.Held == nil || scan.Held.Status != finding.HeldPending {
		return Scan{}, &ConflictError{Reason: ReasonNotHeld}
	}

	// Imports and confirmations change the detection status of an asset one at a
	// time (finding.ConfirmHeld).
	locker, err := database.NewLocker(ctx, s.db)
	if err != nil {
		return Scan{}, err
	}
	defer func() { _ = locker.Close() }()
	// The held mitigations may span the scan's targets: all their assets
	// are locked, in ID order like imports.
	assets := make([]int64, 0, len(scan.Targets))
	for _, t := range scan.Targets {
		assets = append(assets, t.Asset.ID)
	}
	slices.Sort(assets)
	for _, id := range slices.Compact(assets) {
		if err := locker.Lock(ctx, finding.AssetLock(id), heldLockWait); err != nil {
			if errors.Is(err, database.ErrLockTimeout) {
				return Scan{}, &ConflictError{Reason: ReasonImportRunning}
			}
			return Scan{}, err
		}
	}

	err = database.InTx(ctx, s.db, func(tx *sql.Tx) error {
		q := db.New(tx)
		row, err := q.LockHeldScan(ctx, id)
		if err != nil {
			return readErr(err, id)
		}
		if !row.HeldStatus.Valid || finding.HeldStatus(row.HeldStatus.String) != finding.HeldPending || len(scan.Targets) == 0 {
			return &ConflictError{Reason: ReasonNotHeld}
		}
		details := map[string]any{"product_id": row.ProductID, "held": row.MitigationsHeld}
		action := audit.ActionScanMitigationsDiscard
		if to == finding.HeldConfirmed {
			action = audit.ActionScanMitigationsConfirm
			n, err := s.findings.ConfirmHeld(ctx, tx, finding.HeldParams{
				ScanID: id, ProductID: scan.Product.ID, UploadedAt: row.UploadedAt, By: p.UserID,
			})
			if errors.Is(err, finding.ErrHeldSuperseded) {
				return &ConflictError{Reason: ReasonNotHeld}
			}
			if err != nil {
				return err
			}
			details["mitigated"] = n
		} else if err := s.findings.DiscardHeld(ctx, tx, id); err != nil {
			return err
		}
		switch n, err := q.ResolveHeldScan(ctx, db.ResolveHeldScanParams{
			HeldStatus: sql.NullString{String: string(to), Valid: true},
			ResolvedBy: sql.NullInt64{Int64: p.UserID, Valid: true},
			ResolvedAt: nullTime(s.now()), ID: id,
		}); {
		case err != nil:
			return fmt.Errorf("importer: resolving the hold of scan %d: %w", id, err)
		case n != 1:
			return fmt.Errorf("importer: resolving the hold of scan %d changed %d rows", id, n)
		}
		// Last: the audit record locks the chain head until commit.
		return s.record(ctx, tx, action, id, details)
	})
	if err != nil {
		return Scan{}, err
	}
	return s.read(ctx, s.db, id)
}

// authorizeHeld checks that the caller may confirm or discard the held mitigations
// of a visible scan: finding.triage or finding.triage.approve on its product, and
// not its uploader (for a token upload, the service account).
func (s *Service) authorizeHeld(ctx context.Context, scan *Scan, userID int64) error {
	res := authz.Product(scan.Product.TeamID, scan.Product.ID)
	allowed := false
	for _, perm := range heldPerms {
		switch err := s.authz.Authorize(ctx, perm, res); {
		case err == nil:
			allowed = true
		case !errors.Is(err, authz.ErrForbidden):
			return err
		}
	}
	switch {
	case !allowed:
		return authz.ErrForbidden
	case scan.UploadedBy == userID:
		return ErrOwnUpload
	}
	return nil
}
