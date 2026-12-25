// Package assessment keeps assessments: penetration tests, red team
// exercises, code reviews, audits and bug bounty programs of one or more products,
// with their scope, rules of engagement, testers and files, and the drafts testers
// write during them. Publishing drafts turns them into manual findings (package
// manual); the drafts' files become the findings' evidence.
//
// Who sees what:
//   - an assessment: whoever sees findings of one of its products (finding.view), and
//     its testers;
//   - drafts: whoever manages assessments of the draft's product (assessment.manage),
//     and testers of the assessment who may enter findings there (finding.create);
//     both write them;
//   - changing an assessment, deleting it and publishing drafts: assessment.manage,
//     on every product of the assessment for the assessment itself, on the draft's
//     product for a publication.
package assessment

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"log/slog"
	"time"

	"github.com/synt0x-lab/triagex/internal/assessment/db"
	"github.com/synt0x-lab/triagex/internal/attachment"
	"github.com/synt0x-lab/triagex/internal/audit"
	"github.com/synt0x-lab/triagex/internal/auth"
	"github.com/synt0x-lab/triagex/internal/authz"
	"github.com/synt0x-lab/triagex/internal/finding"
	"github.com/synt0x-lab/triagex/internal/manual"
)

// Type is the kind of an assessment.
type Type string

// Types.
const (
	TypePentest    Type = "pentest"
	TypeRedTeam    Type = "red_team"
	TypeCodeReview Type = "code_review"
	TypeAudit      Type = "audit"
	TypeBugBounty  Type = "bug_bounty"
	TypeOther      Type = "other"
)

// Types lists all types.
var Types = []Type{TypePentest, TypeRedTeam, TypeCodeReview, TypeAudit, TypeBugBounty, TypeOther}

// Status is where an assessment stands. Drafts are written until it is completed.
type Status string

// Statuses.
const (
	StatusPlanned    Status = "planned"
	StatusInProgress Status = "in_progress"
	StatusReporting  Status = "reporting"
	StatusCompleted  Status = "completed"
)

// Statuses lists all statuses.
var Statuses = []Status{StatusPlanned, StatusInProgress, StatusReporting, StatusCompleted}

// Limits.
const (
	MaxName     = 200
	MaxProducts = 20
	MaxAssets   = 200
	MaxTesters  = 50
	// MaxTesterName bounds the name of an external tester (characters).
	MaxTesterName = 128
	// MaxDrafts bounds the drafts of an assessment that are not deleted.
	MaxDrafts = 1000
	// MaxPublish bounds the drafts one publication publishes.
	MaxPublish = 200
)

// Errors.
var (
	// ErrNotFound: no such assessment or draft, or one the caller may not see.
	ErrNotFound = errors.New("assessment: not found")
	// ErrBusy: an import of an asset held its lock for too long; retry.
	ErrBusy = manual.ErrBusy
)

// ValidationError is invalid input (the content of drafts is checked by the finding
// package with the same type).
type ValidationError = finding.ValidationError

// ConflictError is a change that the current state does not allow.
type ConflictError struct {
	Reason string
	// Revision is the current revision, for stale changes.
	Revision int
}

func (e *ConflictError) Error() string { return "assessment: conflict: " + e.Reason }

// Conflict reasons.
const (
	ReasonStale = "stale_revision"
	// ReasonHasPublished: an assessment with published findings is not deleted.
	ReasonHasPublished = "has_published"
	// ReasonProductHasDrafts: a product with drafts stays in the assessment.
	ReasonProductHasDrafts = "product_has_drafts"
	// ReasonCompleted: drafts of a completed assessment are not written.
	ReasonCompleted = "assessment_completed"
	// ReasonPublished: a published draft is read-only.
	ReasonPublished = attachment.ReasonPublished
	// ReasonLimitReached: the assessment has MaxDrafts drafts.
	ReasonLimitReached = "limit_reached"
)

// Options configure a Service.
type Options struct {
	DB         *sql.DB
	Authorizer authz.Authorizer
	Manual     *manual.Service
	Logger     *slog.Logger
	Now        func() time.Time
}

// Service manages assessments and drafts for the caller identified by ctx. It is
// also the attachment.Gate of the files of drafts and assessments.
type Service struct {
	db     *sql.DB
	authz  authz.Authorizer
	manual *manual.Service
	audit  *audit.Recorder
	log    *slog.Logger
	now    func() time.Time
}

// NewService returns a Service.
func NewService(o Options) *Service {
	now := o.Now
	if now == nil {
		now = time.Now
	}
	if o.Logger == nil {
		o.Logger = slog.Default()
	}
	return &Service{
		db: o.DB, authz: o.Authorizer, manual: o.Manual, audit: audit.NewRecorder(now), log: o.Logger,
		now: func() time.Time { return now().UTC().Truncate(time.Microsecond) },
	}
}

// UserRef identifies a person.
type UserRef = finding.UserRef

// ProductRef is a product of an assessment.
type ProductRef struct {
	ID, TeamID int64
	Slug, Name string
}

// AssetRef is an asset in the scope of an assessment.
type AssetRef struct {
	ID, ProductID int64
	Name, Type    string
}

// Tester is a TriageX user (User set) or the name of an external person.
type Tester struct {
	User *UserRef
	Name string
}

// Access is what the caller may do with an assessment.
type Access struct {
	// Manage: change, delete (assessment.manage on every product).
	Manage bool
	// Tester: the caller is a listed tester.
	Tester bool
	// ManageIn are the products where the caller manages assessments: they publish
	// drafts there. WriteIn are the products where the caller writes drafts.
	ManageIn []int64
	WriteIn  []int64
}

// access is the caller's access to an assessment, per product.
type access struct {
	Access
	products []ProductRef
	manageIn map[int64]bool
	writeIn  map[int64]bool
	view     map[int64]bool // finding.view
}

func (a *access) writes(productID int64) bool  { return a.writeIn[productID] }
func (a *access) manages(productID int64) bool { return a.manageIn[productID] }

// caller returns the authenticated person; service accounts do not take part in
// assessments.
func caller(ctx context.Context) (auth.Principal, error) {
	p, ok := auth.PrincipalFrom(ctx)
	if !ok || p.UserID == 0 || p.ServiceAccount {
		return auth.Principal{}, authz.ErrForbidden
	}
	return p, nil
}

// can reports whether the caller has perm on res; only ErrForbidden means no.
func (s *Service) can(ctx context.Context, perm authz.Permission, res authz.Resource) (bool, error) {
	err := s.authz.Authorize(ctx, perm, res)
	if errors.Is(err, authz.ErrForbidden) {
		return false, nil
	}
	return err == nil, err
}

// accessOf reads the products and testers of an assessment and decides the caller's
// access; ErrNotFound when the caller does not see it.
func (s *Service) accessOf(ctx context.Context, q *db.Queries, id int64, p auth.Principal) (access, error) {
	rows, err := q.ListAssessmentProducts(ctx, id)
	if err != nil {
		return access{}, fmt.Errorf("assessment: reading the products of assessment %d: %w", id, err)
	}
	tester, err := q.IsTester(ctx, db.IsTesterParams{AssessmentID: id, UserID: sql.NullInt64{Int64: p.UserID, Valid: true}})
	if err != nil {
		return access{}, fmt.Errorf("assessment: reading the testers of assessment %d: %w", id, err)
	}
	a := access{
		products: make([]ProductRef, 0, len(rows)),
		manageIn: map[int64]bool{}, writeIn: map[int64]bool{}, view: map[int64]bool{},
	}
	a.Tester = tester
	a.Manage = len(rows) > 0
	seen := tester
	for _, r := range rows {
		a.products = append(a.products, ProductRef{ID: r.ProductID, TeamID: r.TeamID, Slug: r.Slug, Name: r.Name})
		res := authz.Product(r.TeamID, r.ProductID)
		view, err := s.can(ctx, authz.FindingView, res)
		if err != nil {
			return access{}, err
		}
		manage, err := s.can(ctx, authz.AssessmentManage, res)
		if err != nil {
			return access{}, err
		}
		create := false
		if tester && !manage {
			if create, err = s.can(ctx, authz.FindingCreate, res); err != nil {
				return access{}, err
			}
		}
		seen = seen || view
		a.view[r.ProductID] = view
		a.manageIn[r.ProductID] = manage
		a.writeIn[r.ProductID] = manage || create
		a.Manage = a.Manage && manage
		if manage {
			a.ManageIn = append(a.ManageIn, r.ProductID)
		}
		if manage || create {
			a.WriteIn = append(a.WriteIn, r.ProductID)
		}
	}
	if !seen {
		return access{}, ErrNotFound
	}
	return a, nil
}

// Draft implements attachment.Gate: the writers of a draft see and change its files.
func (s *Service) Draft(ctx context.Context, q attachment.DBTX, draftID int64, write bool) (attachment.Draft, error) {
	p, err := caller(ctx)
	if err != nil {
		return attachment.Draft{}, attachment.ErrNotFound
	}
	dq := db.New(q)
	d, err := dq.GetDraft(ctx, draftID)
	if errors.Is(err, sql.ErrNoRows) {
		return attachment.Draft{}, attachment.ErrNotFound
	}
	if err != nil {
		return attachment.Draft{}, fmt.Errorf("assessment: reading draft %d: %w", draftID, err)
	}
	a, err := s.accessOf(ctx, dq, d.AssessmentID, p)
	if errors.Is(err, ErrNotFound) || (err == nil && !a.writes(d.ProductID)) {
		return attachment.Draft{}, attachment.ErrNotFound
	}
	if err != nil {
		return attachment.Draft{}, err
	}
	if write {
		locked, err := dq.LockDraft(ctx, draftID)
		if errors.Is(err, sql.ErrNoRows) {
			return attachment.Draft{}, attachment.ErrNotFound
		}
		if err != nil {
			return attachment.Draft{}, fmt.Errorf("assessment: locking draft %d: %w", draftID, err)
		}
		if locked.FindingID.Valid {
			return attachment.Draft{}, &attachment.ConflictError{Reason: attachment.ReasonPublished}
		}
		if locked.ProductID != d.ProductID {
			return attachment.Draft{}, attachment.ErrNotFound // moved meanwhile: try again
		}
		if Status(d.AssessmentStatus) == StatusCompleted {
			return attachment.Draft{}, &attachment.ConflictError{Reason: ReasonCompleted}
		}
	}
	return attachment.Draft{ProductID: d.ProductID, ReportQuota: d.ReportQuota.Int64}, nil
}

// Assessment implements attachment.Gate: whoever sees an assessment sees its files,
// its managers change them.
func (s *Service) Assessment(ctx context.Context, q attachment.DBTX, assessmentID int64, write bool) error {
	p, err := caller(ctx)
	if err != nil {
		return attachment.ErrNotFound
	}
	dq := db.New(q)
	if _, err := dq.GetAssessment(ctx, assessmentID); errors.Is(err, sql.ErrNoRows) {
		return attachment.ErrNotFound
	} else if err != nil {
		return fmt.Errorf("assessment: reading assessment %d: %w", assessmentID, err)
	}
	a, err := s.accessOf(ctx, dq, assessmentID, p)
	if errors.Is(err, ErrNotFound) {
		return attachment.ErrNotFound
	}
	if err != nil {
		return err
	}
	if !write {
		return nil
	}
	if !a.Manage {
		return authz.ErrForbidden
	}
	if _, err := dq.LockAssessment(ctx, assessmentID); errors.Is(err, sql.ErrNoRows) {
		return attachment.ErrNotFound
	} else if err != nil {
		return fmt.Errorf("assessment: locking assessment %d: %w", assessmentID, err)
	}
	return nil
}

var _ attachment.Gate = (*Service)(nil)
