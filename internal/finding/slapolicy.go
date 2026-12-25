package finding

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"strconv"
	"time"

	"github.com/synt0x-lab/triagex/internal/audit"
	"github.com/synt0x-lab/triagex/internal/auth"
	"github.com/synt0x-lab/triagex/internal/authz"
	"github.com/synt0x-lab/triagex/internal/finding/db"
	"github.com/synt0x-lab/triagex/internal/platform/database"
	"github.com/synt0x-lab/triagex/internal/sla"
)

// StoredSLAPolicy is an SLA policy as stored: the instance policy or the
// policy of a product.
type StoredSLAPolicy struct {
	sla.Policy
	// ProductID is 0 for the instance policy.
	ProductID int64
	// Inherited is set when a product has no policy of its own and Policy is the
	// instance policy.
	Inherited bool
	// Revision changes with every edit (optimistic concurrency).
	Revision int
	// UpdatedBy is nil for the policy seeded by the migration.
	UpdatedBy *UserRef
	UpdatedAt time.Time
	// RecomputePending is set while the due dates of the product's findings (of any
	// product, for the instance policy) are being recomputed after a change.
	RecomputePending bool
}

// slaPolicyOf returns the SLA policy in force for a product.
func slaPolicyOf(ctx context.Context, q *db.Queries, productID int64) (sla.Policy, error) {
	sp, err := effectiveSLAPolicy(ctx, q, productID)
	return sp.Policy, err
}

func effectiveSLAPolicy(ctx context.Context, q *db.Queries, productID int64) (StoredSLAPolicy, error) {
	row, err := q.GetEffectiveSLAPolicy(ctx, productID)
	if err != nil {
		// The migration seeds the instance policy, so even a missing row is an error.
		return StoredSLAPolicy{}, fmt.Errorf("finding: reading the SLA policy of product %d: %w", productID, err)
	}
	var p sla.Policy
	if err := json.Unmarshal(row.Document, &p); err != nil {
		return StoredSLAPolicy{}, fmt.Errorf("finding: decoding SLA policy %d: %w", row.ID, err)
	}
	if err := p.Validate(); err != nil {
		return StoredSLAPolicy{}, fmt.Errorf("finding: SLA policy %d is invalid: %w", row.ID, err)
	}
	sp := StoredSLAPolicy{
		Policy: p, ProductID: row.ProductID.Int64, Inherited: productID != 0 && !row.ProductID.Valid,
		Revision: int(row.Revision), UpdatedAt: row.UpdatedAt,
	}
	if row.UpdatedBy.Valid {
		sp.UpdatedBy = &UserRef{
			ID: row.UpdatedBy.Int64, Username: row.UpdatedByUsername, DisplayName: row.UpdatedByDisplayName,
			Disabled: row.UpdatedByDisabledAt.Valid,
		}
	}
	if sp.Inherited {
		sp.ProductID = productID
	}
	sp.RecomputePending, err = q.SLARecomputePending(ctx, db.SLARecomputePendingParams{ProductID: productID})
	if err != nil {
		return StoredSLAPolicy{}, fmt.Errorf("finding: reading pending SLA recomputes: %w", err)
	}
	return sp, nil
}

// InstanceSLAPolicy returns the instance SLA policy (sla_policy.manage).
func (s *Service) InstanceSLAPolicy(ctx context.Context) (StoredSLAPolicy, error) {
	if err := s.authz.Authorize(ctx, authz.SLAPolicyManage, authz.Global); err != nil {
		return StoredSLAPolicy{}, err
	}
	return effectiveSLAPolicy(ctx, db.New(s.db), 0)
}

// SetInstanceSLAPolicy replaces the instance SLA policy (sla_policy.manage); revision
// is the revision the change is based on. The due dates of the findings of every
// product without its own policy are recomputed in the background.
func (s *Service) SetInstanceSLAPolicy(ctx context.Context, p sla.Policy, revision int) (StoredSLAPolicy, error) {
	if err := s.authz.Authorize(ctx, authz.SLAPolicyManage, authz.Global); err != nil {
		return StoredSLAPolicy{}, err
	}
	if err := s.writeSLAPolicy(ctx, 0, &p, revision); err != nil {
		return StoredSLAPolicy{}, err
	}
	return effectiveSLAPolicy(ctx, db.New(s.db), 0)
}

// ProductSLAPolicy returns the SLA policy in force for a product, its own or the
// inherited instance policy. Everybody who sees the product's findings may read it,
// so that teams know their deadlines.
func (s *Service) ProductSLAPolicy(ctx context.Context, productID int64) (StoredSLAPolicy, error) {
	q := db.New(s.db)
	if err := s.authorizeProduct(ctx, q, productID, authz.FindingView); err != nil {
		return StoredSLAPolicy{}, err
	}
	return effectiveSLAPolicy(ctx, q, productID)
}

// SetProductSLAPolicy sets the SLA policy of a product (sla_policy.manage); revision 0
// creates it, otherwise it is the revision of the product's policy the change is based
// on.
func (s *Service) SetProductSLAPolicy(ctx context.Context, productID int64, p sla.Policy, revision int) (StoredSLAPolicy, error) {
	q := db.New(s.db)
	if err := s.authorizeProduct(ctx, q, productID, authz.SLAPolicyManage); err != nil {
		return StoredSLAPolicy{}, err
	}
	if err := s.writeSLAPolicy(ctx, productID, &p, revision); err != nil {
		return StoredSLAPolicy{}, err
	}
	return effectiveSLAPolicy(ctx, q, productID)
}

// DeleteProductSLAPolicy removes the SLA policy of a product, which then inherits the
// instance policy (sla_policy.manage). Without a policy nothing changes.
func (s *Service) DeleteProductSLAPolicy(ctx context.Context, productID int64) (StoredSLAPolicy, error) {
	q := db.New(s.db)
	if err := s.authorizeProduct(ctx, q, productID, authz.SLAPolicyManage); err != nil {
		return StoredSLAPolicy{}, err
	}
	err := database.InTx(ctx, s.db, func(tx *sql.Tx) error {
		q := db.New(tx)
		cur, err := q.GetSLAPolicyForUpdate(ctx, productID)
		if errors.Is(err, sql.ErrNoRows) {
			return nil
		}
		if err != nil {
			return fmt.Errorf("finding: reading the SLA policy of product %d: %w", productID, err)
		}
		if err := q.DeleteSLAPolicy(ctx, cur.ID); err != nil {
			return fmt.Errorf("finding: deleting the SLA policy of product %d: %w", productID, err)
		}
		if err := requestSLARecompute(ctx, q, productID, s.now()); err != nil {
			return err
		}
		return s.recordSLAPolicy(ctx, tx, audit.ActionSLAPolicyDelete, productID, map[string]any{"from": cur.Document})
	})
	if err != nil {
		return StoredSLAPolicy{}, err
	}
	return effectiveSLAPolicy(ctx, q, productID)
}

// writeSLAPolicy validates and stores an SLA policy (productID 0: the instance policy)
// in a transaction holding its row lock, requests the recompute of the affected
// findings and records the change in the audit log.
func (s *Service) writeSLAPolicy(ctx context.Context, productID int64, p *sla.Policy, revision int) error {
	userID, err := actor(ctx)
	if err != nil {
		return err
	}
	if err := slaValidation(p.Validate()); err != nil {
		return err
	}
	doc, err := json.Marshal(p)
	if err != nil {
		return fmt.Errorf("finding: encoding SLA policy: %w", err)
	}
	return database.InTx(ctx, s.db, func(tx *sql.Tx) error {
		q := db.New(tx)
		now := s.now()
		by := sql.NullInt64{Int64: userID, Valid: true}
		details := map[string]any{"to": json.RawMessage(doc)}
		cur, err := q.GetSLAPolicyForUpdate(ctx, productID)
		switch {
		case errors.Is(err, sql.ErrNoRows) && productID != 0:
			if revision != 0 {
				return &ConflictError{Reason: ReasonStaleRevision}
			}
			err := q.InsertSLAPolicy(ctx, db.InsertSLAPolicyParams{
				ProductID: sql.NullInt64{Int64: productID, Valid: true}, SchemaVersion: sla.SchemaVersion,
				Document: doc, UpdatedBy: by, UpdatedAt: now,
			})
			if database.IsDuplicateKey(err) {
				return &ConflictError{Reason: ReasonStaleRevision}
			}
			if err != nil {
				return fmt.Errorf("finding: storing the SLA policy of product %d: %w", productID, err)
			}
		case err != nil:
			return fmt.Errorf("finding: reading SLA policy: %w", err)
		case revision != int(cur.Revision):
			return &ConflictError{Reason: ReasonStaleRevision, Revision: int(cur.Revision)}
		default:
			if err := q.UpdateSLAPolicy(ctx, db.UpdateSLAPolicyParams{
				SchemaVersion: sla.SchemaVersion, Document: doc, UpdatedBy: by, UpdatedAt: now, ID: cur.ID,
			}); err != nil {
				return fmt.Errorf("finding: storing SLA policy %d: %w", cur.ID, err)
			}
			details["from"] = cur.Document
		}
		if productID == 0 {
			if err := q.RequestSLARecomputeOfInheriting(ctx, db.RequestSLARecomputeOfInheritingParams{RequestedAt: now}); err != nil {
				return fmt.Errorf("finding: requesting the SLA recompute: %w", err)
			}
		} else if err := requestSLARecompute(ctx, q, productID, now); err != nil {
			return err
		}
		return s.recordSLAPolicy(ctx, tx, audit.ActionSLAPolicyUpdate, productID, details)
	})
}

// requestSLARecompute asks the sla.recompute job to recompute the SLA days and counts
// of a product's findings.
func requestSLARecompute(ctx context.Context, q *db.Queries, productID int64, now time.Time) error {
	if err := q.RequestSLARecompute(ctx, db.RequestSLARecomputeParams{ProductID: productID, RequestedAt: now}); err != nil {
		return fmt.Errorf("finding: requesting the SLA recompute of product %d: %w", productID, err)
	}
	return nil
}

// slaValidation turns a policy validation error into this package's ValidationError,
// which the API reports as invalid input.
func slaValidation(err error) error {
	var ve *sla.ValidationError
	if errors.As(err, &ve) {
		return &ValidationError{Field: ve.Field, Reason: ve.Reason}
	}
	return err
}

// recordSLAPolicy writes an audit event about the SLA policy of a product (0: the
// instance policy).
func (s *Service) recordSLAPolicy(ctx context.Context, tx *sql.Tx, action string, productID int64, details map[string]any) error {
	e := audit.Event{Action: action, Outcome: audit.OutcomeSuccess, Details: details}
	if p, ok := auth.PrincipalFrom(ctx); ok {
		e.ActorUserID, e.ActorName = p.UserID, p.Username
	}
	if productID == 0 {
		e.TargetType = audit.TargetTypeInstance
	} else {
		e.TargetType, e.TargetID = audit.TargetTypeProduct, strconv.FormatInt(productID, 10)
	}
	return s.audit.Record(ctx, tx, e)
}
