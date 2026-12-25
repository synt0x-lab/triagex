// Package attachment keeps files on findings: evidence on comments, triage
// decisions and proposals, and evidence of manual findings. It also keeps
// the files of drafts and assessments, which belong to no finding yet.
//
// A file is uploaded first and is then pending: it belongs to its uploader and its
// finding only. The change that uses it (a comment, a decision, a proposal) binds it
// in its own transaction with Bind; files nobody binds within PendingLifetime are
// removed by JobCleanup. Bound files never move, except that the files of a draft
// become evidence of the finding it is published as (MoveToFinding). Files of drafts
// and assessments are bound at once; the assessment package decides who sees and
// changes them (Gate). Removing a file keeps its row as a placeholder and deletes
// the file from storage once the removal is committed.
//
// Files are accepted by their content, never by the client's media type: images,
// PDF, UTF-8 text and archives whose extension agrees with the content (detect.go).
// They are stored unchanged, with their SHA-256, through the storage abstraction
// and count against the product's storage quota together with its reports; files of
// assessments belong to no product and are bounded by their number only.
package attachment

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"log/slog"
	"time"

	"github.com/synt0x-lab/triagex/internal/attachment/db"
	"github.com/synt0x-lab/triagex/internal/audit"
	"github.com/synt0x-lab/triagex/internal/authz"
	"github.com/synt0x-lab/triagex/internal/platform/jobs"
	"github.com/synt0x-lab/triagex/internal/platform/storage"
)

// Limits of attachments.
const (
	// MaxPerParent bounds the files of one comment, decision or proposal.
	MaxPerParent = 10
	// MaxPerFinding bounds the files of a finding that are not removed, pending ones
	// included.
	MaxPerFinding = 200
	// MaxPerDraft bounds the files of a draft that are not removed.
	MaxPerDraft = 50
	// MaxPerAssessment bounds the files of an assessment that are not removed.
	MaxPerAssessment = 50
	// MaxPendingPerPerson bounds a person's pending files across findings.
	MaxPendingPerPerson = 50
	// PendingLifetime is how long a pending file waits to be bound.
	PendingLifetime = 24 * time.Hour
	// MaxReason bounds the reason of a purge (characters).
	MaxReason = 1000
	// DefaultMaxSize is the default of attachments.max_size.
	DefaultMaxSize int64 = 25 << 20
)

// JobCleanup is the kind of the job that removes pending files nobody bound and
// deletes the files of removed attachments from storage.
const JobCleanup = "attachment.cleanup"

// EventRemoved is the finding history event of a bound file that was removed (with
// its comment, by its uploader or purged by the security team). Its details name the
// attachment, the file, the removal and, for purges, the reason.
const EventRemoved = "attachment_removed"

// Removal is how an attachment was removed.
type Removal string

// Removals.
const (
	// RemovalDeleted: by its uploader, or with its comment.
	RemovalDeleted Removal = "deleted"
	// RemovalPurged: by the security team (global finding.triage), with a reason.
	RemovalPurged Removal = "purged"
	// RemovalExpired: pending for longer than PendingLifetime.
	RemovalExpired Removal = "expired"
)

// ParentType is what a bound file belongs to.
type ParentType string

// Parent types.
const (
	ParentComment  ParentType = "comment"
	ParentDecision ParentType = "decision"
	ParentProposal ParentType = "proposal"
	// ParentEvidence: evidence of a manual finding; the ID is the finding's.
	ParentEvidence ParentType = "evidence"
	// ParentDraft and ParentAssessment: a file of a draft or an assessment.
	ParentDraft      ParentType = "draft"
	ParentAssessment ParentType = "assessment"
)

// Parent is what a bound file belongs to: a comment, decision or proposal of a
// finding, the finding itself (evidence), a draft or an assessment.
type Parent struct {
	Type ParentType
	ID   int64
}

// DBTX runs the statements of a Gate, in the caller's transaction when there is one.
type DBTX = db.DBTX

// Draft is a draft's product, as a Gate returns it.
type Draft struct {
	ProductID int64
	// ReportQuota is the product's own storage quota, 0 for the instance's.
	ReportQuota int64
}

// Gate decides who sees and changes the files of drafts and assessments;
// the assessment package implements it. Both methods fail with ErrNotFound when the
// caller may not see the draft or assessment and with authz.ErrForbidden when write
// is set and they may not change it. With write, they lock the row of the draft or
// assessment in q's transaction for the rest of it, and Draft fails with a
// ConflictError ReasonPublished for a published draft.
type Gate interface {
	Draft(ctx context.Context, q DBTX, draftID int64, write bool) (Draft, error)
	Assessment(ctx context.Context, q DBTX, assessmentID int64, write bool) error
}

// Errors.
var (
	// ErrNotFound: no such attachment, or one the caller may not see (a pending file
	// of someone else is not found either).
	ErrNotFound = errors.New("attachment: not found")
	// ErrRemoved: the attachment was removed; only its placeholder is left.
	ErrRemoved = errors.New("attachment: removed")
	// ErrTooLarge: the file is larger than attachments.max_size.
	ErrTooLarge = errors.New("attachment: file too large")
)

// ValidationError is invalid input.
type ValidationError struct {
	Field  string
	Reason string
}

func (e *ValidationError) Error() string {
	return "attachment: invalid " + e.Field + ": " + e.Reason
}

// Conflict reasons (409).
const (
	// ReasonLimitReached: a count limit (per parent, finding or person) is reached.
	ReasonLimitReached = "limit_reached"
	// ReasonKept: files of decisions and proposals, and evidence of manual findings,
	// cannot be deleted by their uploader; only a purge removes them.
	ReasonKept = "attachment_kept"
	// ReasonPublished: the draft was published; its files are evidence of the finding.
	ReasonPublished = "draft_published"
	// ReasonNotPurgeable: only files of findings are purged; files of drafts and
	// assessments are deleted by whoever may change them.
	ReasonNotPurgeable = "not_purgeable"
)

// ConflictError is a change that the attachment's state does not allow.
type ConflictError struct {
	Reason string
}

func (e *ConflictError) Error() string { return "attachment: conflict: " + e.Reason }

// QuotaError is an upload that would exceed the product's storage quota.
type QuotaError struct {
	// Used is what the product's reports and attachments take, Quota its quota
	// (bytes).
	Used, Quota int64
}

func (e *QuotaError) Error() string {
	return fmt.Sprintf("attachment: storage quota of the product exceeded (%d of %d bytes used)", e.Used, e.Quota)
}

// ErrBusy reports that the product's storage lock was not free in time; retry.
var ErrBusy = errors.New("attachment: storage busy")

// Options configure a Service.
type Options struct {
	DB         *sql.DB
	Authorizer authz.Authorizer
	Store      storage.Store
	// MaxSize bounds one file (attachments.max_size); 0 means DefaultMaxSize.
	MaxSize int64
	// ProductQuota is the instance's storage quota per product (import.product_quota);
	// 0 means none.
	ProductQuota int64
	// Gate authorizes the files of drafts and assessments; without it they are not
	// found.
	Gate   Gate
	Logger *slog.Logger
	Now    func() time.Time
}

// Service uploads, lists, delivers and removes attachments.
type Service struct {
	db      *sql.DB
	authz   authz.Authorizer
	gate    Gate
	store   storage.Store
	audit   *audit.Recorder
	maxSize int64
	quota   int64
	log     *slog.Logger
	now     func() time.Time
}

// NewService returns a Service.
func NewService(o Options) *Service {
	if o.Now == nil {
		o.Now = time.Now
	}
	if o.MaxSize <= 0 {
		o.MaxSize = DefaultMaxSize
	}
	if o.Logger == nil {
		o.Logger = slog.Default()
	}
	return &Service{
		db: o.DB, authz: o.Authorizer, gate: o.Gate, store: o.Store, audit: audit.NewRecorder(o.Now),
		maxSize: o.MaxSize, quota: o.ProductQuota, log: o.Logger, now: o.Now,
	}
}

// MaxSize is the largest file the service accepts.
func (s *Service) MaxSize() int64 { return s.maxSize }

// JobHandlers returns the handlers of the service's jobs.
func (s *Service) JobHandlers() map[string]jobs.Handler {
	return map[string]jobs.Handler{
		JobCleanup: {Run: func(ctx context.Context, _ jobs.Job) error {
			_, err := s.Cleanup(ctx)
			return err
		}},
	}
}

// UserRef identifies a person.
type UserRef struct {
	ID          int64
	Username    string
	DisplayName string
	Disabled    bool
}

// Attachment is a file on a finding, a draft or an assessment, or the placeholder of
// a removed one.
type Attachment struct {
	ID int64
	// FindingID is 0 for the files of drafts and assessments.
	FindingID int64
	// DraftID is the draft of a draft's file, and the origin of evidence published
	// from a draft; AssessmentID the assessment of an assessment's file.
	DraftID      int64
	AssessmentID int64
	// Parent is nil while the file is pending.
	Parent     *Parent
	FileName   string
	Kind       Kind
	MediaType  string
	Size       int64
	SHA256     []byte
	Width      int
	Height     int
	UploadedBy UserRef
	CreatedAt  time.Time
	BoundAt    time.Time
	// Removal is empty unless the file was removed; RemovedBy is nil for the system
	// (expired files).
	Removal       Removal
	RemovedAt     time.Time
	RemovedBy     *UserRef
	RemovalReason string
}

// Pending reports whether the file waits to be bound.
func (a *Attachment) Pending() bool { return a.Parent == nil && a.Removal == "" }

// Previewable reports whether the file is an image that can be shown inline.
func (a *Attachment) Previewable() bool { return a.Kind == KindImage && a.Removal == "" }

// parents are the parent columns of an attachment row.
type parents struct {
	finding, comment, decision, proposal, draft, assessment sql.NullInt64
	evidence                                                bool
}

func (p parents) parent() *Parent {
	switch {
	case p.comment.Valid:
		return &Parent{Type: ParentComment, ID: p.comment.Int64}
	case p.decision.Valid:
		return &Parent{Type: ParentDecision, ID: p.decision.Int64}
	case p.proposal.Valid:
		return &Parent{Type: ParentProposal, ID: p.proposal.Int64}
	case p.evidence:
		return &Parent{Type: ParentEvidence, ID: p.finding.Int64}
	case p.draft.Valid:
		return &Parent{Type: ParentDraft, ID: p.draft.Int64}
	case p.assessment.Valid:
		return &Parent{Type: ParentAssessment, ID: p.assessment.Int64}
	default:
		return nil
	}
}

// ownedByFinding reports whether the file is a finding's (pending or bound to it),
// rather than a draft's or an assessment's.
func (p parents) ownedByFinding() bool { return p.finding.Valid }

func remover(id sql.NullInt64, username, displayName sql.NullString, disabledAt sql.NullTime) *UserRef {
	if !id.Valid {
		return nil
	}
	return &UserRef{ID: id.Int64, Username: username.String, DisplayName: displayName.String, Disabled: disabledAt.Valid}
}
