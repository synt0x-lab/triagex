// Package auditlog implements reading the audit log: authorization, filters and
// pagination over the events that package audit records. It is separate from
// package audit because recording happens below authentication (package auth
// records logins), while reading needs package authz, which depends on auth.
package auditlog

import (
	"context"
	"database/sql"
	"slices"
	"strings"
	"time"

	"github.com/synt0x-lab/triagex/internal/audit"
	"github.com/synt0x-lab/triagex/internal/authz"
	"github.com/synt0x-lab/triagex/internal/platform/pagination"
)

// ValidationError reports an invalid filter value.
type ValidationError struct {
	Field  string
	Reason string
}

func (e *ValidationError) Error() string {
	return "auditlog: invalid " + e.Field + ": " + e.Reason
}

// maxFilterLength bounds free-text filter values (the column sizes).
const maxFilterLength = 64

// Service reads the audit log on behalf of the caller identified by ctx.
type Service struct {
	db    *sql.DB
	authz authz.Authorizer
}

// NewService returns an audit log reader.
func NewService(db *sql.DB, authorizer authz.Authorizer) *Service {
	return &Service{db: db, authz: authorizer}
}

// ListOptions filter and page the audit log. Zero values do not filter.
type ListOptions struct {
	// Category is an action prefix, one of audit.Categories.
	Category    string
	Action      string
	Outcome     audit.Outcome
	ActorUserID int64
	// TargetType and TargetID select the events about one object; TargetID
	// requires TargetType.
	TargetType string
	TargetID   string
	// From and To bound the time: From <= occurred_at < To.
	From, To time.Time
	Limit    int
	Cursor   string
}

// eventKey is the keyset pagination key: newest first by time, then by ID.
type eventKey struct {
	At time.Time `json:"t"`
	ID int64     `json:"i"`
}

// List returns audit events newest first. It requires audit.view in the global
// scope.
func (s *Service) List(ctx context.Context, opts ListOptions) (pagination.Page[audit.Entry], error) {
	if err := s.authz.Authorize(ctx, authz.AuditView, authz.Global); err != nil {
		return pagination.Page[audit.Entry]{}, err
	}
	if err := validate(&opts); err != nil {
		return pagination.Page[audit.Entry]{}, err
	}
	var after eventKey
	if _, err := pagination.Decode(opts.Cursor, &after); err != nil {
		return pagination.Page[audit.Entry]{}, &ValidationError{Field: "cursor", Reason: "is not a cursor returned by this list"}
	}
	limit := pagination.Limit(opts.Limit)

	rows, err := audit.List(ctx, s.db, audit.Filter{
		Category:    opts.Category,
		Action:      opts.Action,
		Outcome:     opts.Outcome,
		ActorUserID: opts.ActorUserID,
		TargetType:  opts.TargetType,
		TargetID:    opts.TargetID,
		From:        opts.From,
		To:          opts.To,
		BeforeAt:    after.At,
		BeforeID:    after.ID,
		Limit:       int32(limit + 1), //nolint:gosec // G115: limit is at most pagination.MaxLimit.
	})
	if err != nil {
		return pagination.Page[audit.Entry]{}, err
	}
	return pagination.Build(rows, limit,
		func(e audit.Entry) audit.Entry { return e },
		func(e audit.Entry) any { return eventKey{At: e.OccurredAt, ID: e.ID} },
	), nil
}

func validate(o *ListOptions) error {
	o.Action = strings.TrimSpace(o.Action)
	o.TargetType = strings.TrimSpace(o.TargetType)
	o.TargetID = strings.TrimSpace(o.TargetID)
	switch {
	case o.Category != "" && !slices.Contains(audit.Categories, o.Category):
		return &ValidationError{Field: "category", Reason: "unknown category"}
	case o.Outcome != "" && !slices.Contains(audit.Outcomes, o.Outcome):
		return &ValidationError{Field: "outcome", Reason: "unknown outcome"}
	case len(o.Action) > maxFilterLength:
		return &ValidationError{Field: "action", Reason: "must be at most 64 characters"}
	case len(o.TargetType) > maxFilterLength:
		return &ValidationError{Field: "target_type", Reason: "must be at most 64 characters"}
	case len(o.TargetID) > maxFilterLength:
		return &ValidationError{Field: "target_id", Reason: "must be at most 64 characters"}
	case o.TargetID != "" && o.TargetType == "":
		return &ValidationError{Field: "target_id", Reason: "requires target_type"}
	case !o.From.IsZero() && !o.To.IsZero() && !o.From.Before(o.To):
		return &ValidationError{Field: "to", Reason: "must be after from"}
	}
	o.From, o.To = o.From.UTC(), o.To.UTC()
	return nil
}
