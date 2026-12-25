package catalog

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"strconv"
	"time"

	"github.com/synt0x-lab/triagex/internal/audit"
	"github.com/synt0x-lab/triagex/internal/auth"
	"github.com/synt0x-lab/triagex/internal/authz"
	"github.com/synt0x-lab/triagex/internal/catalog/db"
	"github.com/synt0x-lab/triagex/internal/risk"
)

// Service implements the catalog use cases. Every method authorizes the caller
// identified by ctx.
//
// Objects the caller may not see are reported as ErrNotFound, so that their
// existence is not revealed; changes the caller may see but not make fail with
// authz.ErrForbidden.
type Service struct {
	db     *sql.DB
	authz  authz.Authorizer
	audit  *audit.Recorder
	limits Limits
	now    func() time.Time
}

// Limits bound the catalog and the stored reports of products. Zero
// fields do not limit.
type Limits struct {
	// ReportQuota is the default quota of a product's stored reports in bytes
	// (import.product_quota); products may override it.
	ReportQuota int64
	// MaxAssetsPerProduct bounds the assets of a product, archived ones included.
	MaxAssetsPerProduct int
	// MaxActiveVersionsPerAsset bounds the versions of an asset that are not archived.
	MaxActiveVersionsPerAsset int
}

// Options configure a Service.
type Options struct {
	DB         *sql.DB
	Authorizer authz.Authorizer
	Limits     Limits
	// Now is the clock; nil means time.Now.
	Now func() time.Time
}

// NewService returns a catalog service.
func NewService(opts Options) *Service {
	now := opts.Now
	if now == nil {
		now = time.Now
	}
	return &Service{
		db:     opts.DB,
		authz:  opts.Authorizer,
		audit:  audit.NewRecorder(now),
		limits: opts.Limits,
		now:    func() time.Time { return now().UTC() },
	}
}

// Limits returns the limits of the service.
func (s *Service) Limits() Limits { return s.limits }

// canView checks that the caller may see res and hides the object otherwise.
func (s *Service) canView(ctx context.Context, res authz.Resource) error {
	err := s.authz.Authorize(ctx, authz.CatalogView, res)
	if errors.Is(err, authz.ErrForbidden) {
		return ErrNotFound
	}
	return err
}

// canChange checks that the caller may see res (hiding it otherwise) and has perm on it.
func (s *Service) canChange(ctx context.Context, perm authz.Permission, res authz.Resource) error {
	if err := s.canView(ctx, res); err != nil {
		return err
	}
	return s.authz.Authorize(ctx, perm, res)
}

// Actor is the account on whose behalf a change is made when that is not the caller
// of a request, e.g. the uploader of a scan whose import runs as a background job.
type Actor struct {
	UserID int64
	Name   string
}

// event is an audit event about a catalog object.
type event struct {
	action     string
	targetType string
	targetID   int64
	details    map[string]any
	// actor overrides the caller identified by the context.
	actor *Actor
}

// record writes an audit event in tx on behalf of the caller (or e.actor).
func (s *Service) record(ctx context.Context, tx *sql.Tx, e event) error {
	actorID, actorName := int64(0), "system"
	if p, ok := auth.PrincipalFrom(ctx); ok {
		actorID, actorName = p.UserID, p.Username
	}
	if e.actor != nil {
		actorID, actorName = e.actor.UserID, e.actor.Name
	}
	return s.audit.Record(ctx, tx, audit.Event{
		Action:      e.action,
		Outcome:     audit.OutcomeSuccess,
		ActorUserID: actorID,
		ActorName:   actorName,
		TargetType:  e.targetType,
		TargetID:    strconv.FormatInt(e.targetID, 10),
		Details:     e.details,
	})
}

// recordUpdate records the field changes and the archiving state change of an
// update as separate events. Nothing is recorded when nothing changed.
func (s *Service) recordUpdate(ctx context.Context, tx *sql.Tx, targetType string, id int64, c changes, archive archiveChange, actions [3]string) error {
	if len(c) > 0 {
		if err := s.record(ctx, tx, event{action: actions[0], targetType: targetType, targetID: id, details: map[string]any{"changes": map[string]any(c)}}); err != nil {
			return err
		}
	}
	switch archive {
	case archiveNone:
		return nil
	case archiveArchive:
		return s.record(ctx, tx, event{action: actions[1], targetType: targetType, targetID: id})
	default:
		return s.record(ctx, tx, event{action: actions[2], targetType: targetType, targetID: id})
	}
}

// changes collects the fields modified by an update for the audit log.
type changes map[string]any

// requestSLARecompute asks the sla.recompute job to recompute the SLA days and counts
// of a product's findings after a change in the caller's transaction.
func (s *Service) requestSLARecompute(ctx context.Context, q *db.Queries, productID int64) error {
	if err := q.RequestSLARecompute(ctx, db.RequestSLARecomputeParams{ProductID: productID, RequestedAt: s.now()}); err != nil {
		return fmt.Errorf("catalog: requesting the SLA recompute of product %d: %w", productID, err)
	}
	return nil
}

// requestRiskRecompute asks the risk.recompute job to score a product's findings
// again after a change of their context in the caller's transaction.
func (s *Service) requestRiskRecompute(ctx context.Context, tx *sql.Tx, productID int64) error {
	return risk.RequestRecompute(ctx, tx, s.now(), productID)
}

// riskContextChanged reports whether an update changed one of the fields.
func riskContextChanged(c changes, fields ...string) bool {
	for _, f := range fields {
		if _, ok := c[f]; ok {
			return true
		}
	}
	return false
}

func (c changes) add(field string, from, to any) {
	if from != to {
		c[field] = map[string]any{"from": from, "to": to}
	}
}

// archiveChange is the effect of an update on the archiving state.
type archiveChange int

const (
	archiveNone archiveChange = iota
	archiveArchive
	archiveRestore
)

// applyArchived resolves the requested archiving state against the current one.
// It returns the new archived_at value and what changed.
func applyArchived(current time.Time, requested *bool, now time.Time) (time.Time, archiveChange) {
	switch {
	case requested == nil || *requested == !current.IsZero():
		return current, archiveNone
	case *requested:
		return now, archiveArchive
	default:
		return time.Time{}, archiveRestore
	}
}

// checkWritable rejects changes to archived objects. Restoring is allowed, also
// together with other changes in the same request. Updates that change nothing
// are accepted.
func checkWritable(archived bool, change archiveChange, c changes) error {
	if archived && change != archiveRestore && len(c) > 0 {
		return &ConflictError{Reason: ReasonArchived}
	}
	return nil
}
