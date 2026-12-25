package assign

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"log/slog"
	"strconv"
	"time"

	"github.com/synt0x-lab/triagex/internal/assign/db"
	"github.com/synt0x-lab/triagex/internal/audit"
	"github.com/synt0x-lab/triagex/internal/auth"
	"github.com/synt0x-lab/triagex/internal/authz"
	"github.com/synt0x-lab/triagex/internal/finding"
	"github.com/synt0x-lab/triagex/internal/platform/jobs"
)

// MaxRules bounds the rules of a product.
const MaxRules = 500

// Errors.
var (
	// ErrNotFound: the object does not exist or the caller cannot see it.
	ErrNotFound = errors.New("assign: not found")
)

// ValidationError is invalid input.
type ValidationError struct {
	Field  string
	Reason string
}

func (e *ValidationError) Error() string { return "assign: invalid " + e.Field + ": " + e.Reason }

// Conflict reasons.
const (
	ReasonArchived     = "archived"
	ReasonApplyRunning = "apply_running"
)

// ConflictError is a conflict with the current state.
type ConflictError struct {
	Reason string
}

func (e *ConflictError) Error() string { return "assign: conflict: " + e.Reason }

// Options configure a Service.
type Options struct {
	DB         *sql.DB
	Authorizer authz.Authorizer
	// People decides who may be assigned: active people who can see the product's
	// findings.
	People   finding.People
	Findings *finding.Service
	Queue    *jobs.Queue
	Logger   *slog.Logger
	Now      func() time.Time
}

// Service stores the assignment rules of products and applies them.
type Service struct {
	db       *sql.DB
	authz    authz.Authorizer
	people   finding.People
	findings *finding.Service
	queue    *jobs.Queue
	log      *slog.Logger
	audit    *audit.Recorder
	now      func() time.Time
}

// NewService returns the assignment rules service.
func NewService(o Options) *Service {
	if o.Now == nil {
		o.Now = time.Now
	}
	if o.Logger == nil {
		o.Logger = slog.Default()
	}
	now := func() time.Time { return o.Now().UTC().Truncate(time.Microsecond) }
	return &Service{
		db: o.DB, authz: o.Authorizer, people: o.People, findings: o.Findings, queue: o.Queue, log: o.Logger,
		audit: audit.NewRecorder(now), now: now,
	}
}

// product reads a product and authorizes the caller: catalog.view (else
// ErrNotFound), then perm (else authz.ErrForbidden).
func (s *Service) product(ctx context.Context, q *db.Queries, id int64, perm authz.Permission) (db.GetProductRow, error) {
	p, err := q.GetProduct(ctx, id)
	if errors.Is(err, sql.ErrNoRows) {
		return p, ErrNotFound
	}
	if err != nil {
		return p, fmt.Errorf("assign: reading product %d: %w", id, err)
	}
	res := authz.Product(p.TeamID, p.ID)
	if err := s.authz.Authorize(ctx, authz.CatalogView, res); errors.Is(err, authz.ErrForbidden) {
		return p, ErrNotFound
	} else if err != nil {
		return p, err
	}
	if perm != authz.CatalogView {
		if err := s.authz.Authorize(ctx, perm, res); err != nil {
			return p, err
		}
	}
	return p, nil
}

// record writes an audit event on behalf of the caller in tx.
func (s *Service) record(ctx context.Context, tx *sql.Tx, action string, productID int64, details map[string]any) error {
	var actorID int64
	actorName := "system"
	if p, ok := auth.PrincipalFrom(ctx); ok {
		actorID, actorName = p.UserID, p.Username
	}
	return s.audit.Record(ctx, tx, audit.Event{
		Action: action, Outcome: audit.OutcomeSuccess, ActorUserID: actorID, ActorName: actorName,
		TargetType: audit.TargetTypeProduct, TargetID: strconv.FormatInt(productID, 10), Details: details,
	})
}

func nullID(id int64) sql.NullInt64 { return sql.NullInt64{Int64: id, Valid: id != 0} }

func nullTime(t time.Time) sql.NullTime { return sql.NullTime{Time: t, Valid: true} }
