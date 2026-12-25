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
)

// StoredPolicy is an approval policy as stored: the instance default or the policy
// of a product.
type StoredPolicy struct {
	Policy
	// ProductID is 0 for the instance default.
	ProductID int64
	// Inherited is set when a product has no policy of its own and Policy is the
	// instance default.
	Inherited bool
	// Revision changes with every edit (optimistic concurrency).
	Revision int
	// UpdatedBy is nil for the default seeded by the migration.
	UpdatedBy *UserRef
	UpdatedAt time.Time
}

// policyOf returns the policy in force for a product: its own, else the default.
func (s *Service) policyOf(ctx context.Context, q *db.Queries, productID int64) (Policy, error) {
	sp, err := effectivePolicy(ctx, q, productID)
	return sp.Policy, err
}

func effectivePolicy(ctx context.Context, q *db.Queries, productID int64) (StoredPolicy, error) {
	row, err := q.GetEffectivePolicy(ctx, productID)
	if err != nil {
		// The migration seeds the default, so even a missing row is an error.
		return StoredPolicy{}, fmt.Errorf("finding: reading the triage policy of product %d: %w", productID, err)
	}
	var p Policy
	if err := json.Unmarshal(row.Document, &p); err != nil {
		return StoredPolicy{}, fmt.Errorf("finding: decoding triage policy %d: %w", row.ID, err)
	}
	if err := p.Validate(); err != nil {
		return StoredPolicy{}, fmt.Errorf("finding: triage policy %d is invalid: %w", row.ID, err)
	}
	sp := StoredPolicy{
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
	return sp, nil
}

// InstancePolicy returns the instance default policy (triage_policy.manage).
func (s *Service) InstancePolicy(ctx context.Context) (StoredPolicy, error) {
	if err := s.authz.Authorize(ctx, authz.TriagePolicyManage, authz.Global); err != nil {
		return StoredPolicy{}, err
	}
	return effectivePolicy(ctx, db.New(s.db), 0)
}

// SetInstancePolicy replaces the instance default policy (triage_policy.manage);
// revision is the revision the change is based on.
func (s *Service) SetInstancePolicy(ctx context.Context, p Policy, revision int) (StoredPolicy, error) {
	if err := s.authz.Authorize(ctx, authz.TriagePolicyManage, authz.Global); err != nil {
		return StoredPolicy{}, err
	}
	if err := s.writePolicy(ctx, 0, &p, revision); err != nil {
		return StoredPolicy{}, err
	}
	return effectivePolicy(ctx, db.New(s.db), 0)
}

// ProductPolicy returns the policy in force for a product, its own or the inherited
// default. Everybody who sees the product's findings may read it, so that teams know
// their rules.
func (s *Service) ProductPolicy(ctx context.Context, productID int64) (StoredPolicy, error) {
	q := db.New(s.db)
	if err := s.authorizeProduct(ctx, q, productID, authz.FindingView); err != nil {
		return StoredPolicy{}, err
	}
	return effectivePolicy(ctx, q, productID)
}

// SetProductPolicy sets the policy of a product (triage_policy.manage); revision 0
// creates it, otherwise it is the revision of the product's policy the change is
// based on.
func (s *Service) SetProductPolicy(ctx context.Context, productID int64, p Policy, revision int) (StoredPolicy, error) {
	q := db.New(s.db)
	if err := s.authorizeProduct(ctx, q, productID, authz.TriagePolicyManage); err != nil {
		return StoredPolicy{}, err
	}
	if err := s.writePolicy(ctx, productID, &p, revision); err != nil {
		return StoredPolicy{}, err
	}
	return effectivePolicy(ctx, q, productID)
}

// DeleteProductPolicy removes the policy of a product, which then inherits the
// instance default (triage_policy.manage). Without a policy nothing changes.
func (s *Service) DeleteProductPolicy(ctx context.Context, productID int64) (StoredPolicy, error) {
	q := db.New(s.db)
	if err := s.authorizeProduct(ctx, q, productID, authz.TriagePolicyManage); err != nil {
		return StoredPolicy{}, err
	}
	err := database.InTx(ctx, s.db, func(tx *sql.Tx) error {
		q := db.New(tx)
		cur, err := q.GetPolicyForUpdate(ctx, productID)
		if errors.Is(err, sql.ErrNoRows) {
			return nil
		}
		if err != nil {
			return fmt.Errorf("finding: reading the triage policy of product %d: %w", productID, err)
		}
		if err := q.DeletePolicy(ctx, cur.ID); err != nil {
			return fmt.Errorf("finding: deleting the triage policy of product %d: %w", productID, err)
		}
		return s.recordPolicy(ctx, tx, audit.ActionTriagePolicyDelete, productID, map[string]any{"from": cur.Document})
	})
	if err != nil {
		return StoredPolicy{}, err
	}
	return effectivePolicy(ctx, q, productID)
}

// authorizeProduct checks perm on a product whose findings the caller sees (else
// ErrNotFound).
func (s *Service) authorizeProduct(ctx context.Context, q *db.Queries, productID int64, perm authz.Permission) error {
	team, err := q.GetProductTeam(ctx, productID)
	if errors.Is(err, sql.ErrNoRows) {
		return ErrNotFound
	}
	if err != nil {
		return fmt.Errorf("finding: reading product %d: %w", productID, err)
	}
	return s.authorize(ctx, perm, authz.Product(team, productID))
}

// writePolicy validates and stores a policy (productID 0: the default) in a
// transaction holding its row lock, and records the change in the audit log.
func (s *Service) writePolicy(ctx context.Context, productID int64, p *Policy, revision int) error {
	userID, err := actor(ctx)
	if err != nil {
		return err
	}
	if err := p.Validate(); err != nil {
		return err
	}
	doc, err := json.Marshal(p)
	if err != nil {
		return fmt.Errorf("finding: encoding triage policy: %w", err)
	}
	return database.InTx(ctx, s.db, func(tx *sql.Tx) error {
		q := db.New(tx)
		now := s.now()
		by := sql.NullInt64{Int64: userID, Valid: true}
		cur, err := q.GetPolicyForUpdate(ctx, productID)
		switch {
		case errors.Is(err, sql.ErrNoRows) && productID != 0:
			if revision != 0 {
				return &ConflictError{Reason: ReasonStaleRevision}
			}
			err := q.InsertPolicy(ctx, db.InsertPolicyParams{
				ProductID: sql.NullInt64{Int64: productID, Valid: true}, SchemaVersion: PolicySchemaVersion,
				Document: doc, UpdatedBy: by, UpdatedAt: now,
			})
			if database.IsDuplicateKey(err) {
				return &ConflictError{Reason: ReasonStaleRevision}
			}
			if err != nil {
				return fmt.Errorf("finding: storing the triage policy of product %d: %w", productID, err)
			}
			return s.recordPolicy(ctx, tx, audit.ActionTriagePolicyUpdate, productID, map[string]any{"to": json.RawMessage(doc)})
		case err != nil:
			return fmt.Errorf("finding: reading triage policy: %w", err)
		case revision != int(cur.Revision):
			return &ConflictError{Reason: ReasonStaleRevision, Revision: int(cur.Revision)}
		}
		if err := q.UpdatePolicy(ctx, db.UpdatePolicyParams{
			SchemaVersion: PolicySchemaVersion, Document: doc, UpdatedBy: by, UpdatedAt: now, ID: cur.ID,
		}); err != nil {
			return fmt.Errorf("finding: storing triage policy %d: %w", cur.ID, err)
		}
		return s.recordPolicy(ctx, tx, audit.ActionTriagePolicyUpdate, productID, map[string]any{
			"from": cur.Document, "to": json.RawMessage(doc),
		})
	})
}

// recordPolicy writes an audit event about the policy of a product (0: the default).
func (s *Service) recordPolicy(ctx context.Context, tx *sql.Tx, action string, productID int64, details map[string]any) error {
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
