package attachment

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"io"
	"strconv"

	"github.com/synt0x-lab/triagex/internal/attachment/db"
	"github.com/synt0x-lab/triagex/internal/audit"
	"github.com/synt0x-lab/triagex/internal/authz"
	"github.com/synt0x-lab/triagex/internal/platform/storage"
)

// List returns the bound files of a finding, removed ones as placeholders, and the
// caller's pending files of it, oldest first (finding.view).
func (s *Service) List(ctx context.Context, findingID int64) ([]Attachment, error) {
	p, err := caller(ctx)
	if err != nil {
		return nil, err
	}
	q := db.New(s.db)
	if _, err := s.authorizeTarget(ctx, q, findingID); err != nil {
		return nil, err
	}
	rows, err := q.ListFindingAttachments(ctx, db.ListFindingAttachmentsParams{
		FindingID: sql.NullInt64{Int64: findingID, Valid: true}, CallerID: p.UserID,
	})
	if err != nil {
		return nil, fmt.Errorf("attachment: listing the files of finding %d: %w", findingID, err)
	}
	return fromListRows(rows), nil
}

// ListDraft returns the files of a draft before it is published, removed ones as
// placeholders, oldest first; whoever may see the draft sees them (Gate). The files
// of a published draft are evidence of its finding (List).
func (s *Service) ListDraft(ctx context.Context, draftID int64) ([]Attachment, error) {
	if _, err := s.gateDraft(ctx, s.db, draftID, false); err != nil {
		return nil, err
	}
	return s.listOwner(ctx, db.ListOwnerAttachmentsParams{DraftID: sql.NullInt64{Int64: draftID, Valid: true}})
}

// ListAssessment returns the files of an assessment, removed ones as placeholders,
// oldest first; whoever may see the assessment sees them (Gate).
func (s *Service) ListAssessment(ctx context.Context, assessmentID int64) ([]Attachment, error) {
	if err := s.gateAssessment(ctx, s.db, assessmentID, false); err != nil {
		return nil, err
	}
	return s.listOwner(ctx, db.ListOwnerAttachmentsParams{AssessmentID: sql.NullInt64{Int64: assessmentID, Valid: true}})
}

func (s *Service) listOwner(ctx context.Context, params db.ListOwnerAttachmentsParams) ([]Attachment, error) {
	rows, err := db.New(s.db).ListOwnerAttachments(ctx, params)
	if err != nil {
		return nil, fmt.Errorf("attachment: listing files: %w", err)
	}
	out := make([]db.ListFindingAttachmentsRow, len(rows))
	for i := range rows {
		out[i] = db.ListFindingAttachmentsRow(rows[i])
	}
	return fromListRows(out), nil
}

// gateDraft and gateAssessment ask the Gate; without one, drafts and assessments
// have no files anybody sees.
func (s *Service) gateDraft(ctx context.Context, q DBTX, draftID int64, write bool) (Draft, error) {
	if s.gate == nil {
		return Draft{}, ErrNotFound
	}
	return s.gate.Draft(ctx, q, draftID, write)
}

func (s *Service) gateAssessment(ctx context.Context, q DBTX, assessmentID int64, write bool) error {
	if s.gate == nil {
		return ErrNotFound
	}
	return s.gate.Assessment(ctx, q, assessmentID, write)
}

func fromListRows(rows []db.ListFindingAttachmentsRow) []Attachment {
	out := make([]Attachment, 0, len(rows))
	for i := range rows {
		r := &rows[i]
		pa := parents{
			finding: r.FindingID, comment: r.CommentID, decision: r.DecisionID, proposal: r.ProposalID,
			draft: r.DraftID, assessment: r.AssessmentID, evidence: r.Evidence,
		}
		out = append(out, Attachment{
			ID: r.ID, FindingID: r.FindingID.Int64, DraftID: r.DraftID.Int64, AssessmentID: r.AssessmentID.Int64,
			Parent:   pa.parent(),
			FileName: r.FileName, Kind: Kind(r.Kind), MediaType: r.MediaType, Size: r.Size, SHA256: r.Sha256,
			Width: int(r.ImageWidth.Int32), Height: int(r.ImageHeight.Int32),
			UploadedBy: UserRef{ID: r.UploadedBy, Username: r.UploaderUsername, DisplayName: r.UploaderDisplayName, Disabled: r.UploaderDisabledAt.Valid},
			CreatedAt:  r.CreatedAt, BoundAt: r.BoundAt.Time,
			Removal: Removal(r.Removal.String), RemovedAt: r.RemovedAt.Time,
			RemovedBy:     remover(r.RemovedBy, r.RemoverUsername, r.RemoverDisplayName, r.RemoverDisabledAt),
			RemovalReason: r.RemovalReason,
		})
	}
	return out
}

// Get returns one attachment (finding.view, or the Gate for drafts and assessments; a
// pending file only to its uploader).
func (s *Service) Get(ctx context.Context, id int64) (Attachment, error) {
	a, _, err := s.authorizedRow(ctx, id)
	return a, err
}

// get returns an attachment without authorization.
func (s *Service) get(ctx context.Context, id int64) (Attachment, error) {
	row, err := db.New(s.db).GetAttachment(ctx, id)
	if errors.Is(err, sql.ErrNoRows) {
		return Attachment{}, ErrNotFound
	}
	if err != nil {
		return Attachment{}, fmt.Errorf("attachment: reading attachment %d: %w", id, err)
	}
	return fromRow(&row), nil
}

func rowParents(r *db.GetAttachmentRow) parents {
	return parents{
		finding: r.FindingID, comment: r.CommentID, decision: r.DecisionID, proposal: r.ProposalID,
		draft: r.DraftID, assessment: r.AssessmentID, evidence: r.Evidence,
	}
}

func fromRow(r *db.GetAttachmentRow) Attachment {
	return Attachment{
		ID: r.ID, FindingID: r.FindingID.Int64, DraftID: r.DraftID.Int64, AssessmentID: r.AssessmentID.Int64,
		Parent:   rowParents(r).parent(),
		FileName: r.FileName, Kind: Kind(r.Kind), MediaType: r.MediaType, Size: r.Size, SHA256: r.Sha256,
		Width: int(r.ImageWidth.Int32), Height: int(r.ImageHeight.Int32),
		UploadedBy: UserRef{ID: r.UploadedBy, Username: r.UploaderUsername, DisplayName: r.UploaderDisplayName, Disabled: r.UploaderDisabledAt.Valid},
		CreatedAt:  r.CreatedAt, BoundAt: r.BoundAt.Time,
		Removal: Removal(r.Removal.String), RemovedAt: r.RemovedAt.Time,
		RemovedBy:     remover(r.RemovedBy, r.RemoverUsername, r.RemoverDisplayName, r.RemoverDisabledAt),
		RemovalReason: r.RemovalReason,
	}
}

// authorizedRow reads an attachment the caller may see: finding.view on the product
// of a finding's file, and pending files only for their uploader; the Gate for the
// files of drafts and assessments (ErrNotFound otherwise).
func (s *Service) authorizedRow(ctx context.Context, id int64) (Attachment, *db.GetAttachmentRow, error) {
	p, err := caller(ctx)
	if err != nil {
		return Attachment{}, nil, err
	}
	row, err := db.New(s.db).GetAttachment(ctx, id)
	if errors.Is(err, sql.ErrNoRows) {
		return Attachment{}, nil, ErrNotFound
	}
	if err != nil {
		return Attachment{}, nil, fmt.Errorf("attachment: reading attachment %d: %w", id, err)
	}
	switch {
	case row.FindingID.Valid:
		err = s.authorizeAny(ctx, authz.Product(row.TeamID.Int64, row.ProductID.Int64))
	case row.DraftID.Valid:
		_, err = s.gateDraft(ctx, s.db, row.DraftID.Int64, false)
	case row.AssessmentID.Valid:
		err = s.gateAssessment(ctx, s.db, row.AssessmentID.Int64, false)
	default:
		err = ErrNotFound
	}
	if err != nil {
		return Attachment{}, nil, err
	}
	a := fromRow(&row)
	if !row.BoundAt.Valid && (row.UploadedBy != p.UserID || row.RemovedAt.Valid) {
		return Attachment{}, nil, ErrNotFound
	}
	return a, &row, nil
}

// Open returns an attachment and its content for a download, which is audited
// before the first byte is sent. Removed files are ErrRemoved.
func (s *Service) Open(ctx context.Context, id int64) (Attachment, io.ReadCloser, error) {
	a, row, err := s.authorizedRow(ctx, id)
	if err != nil {
		return Attachment{}, nil, err
	}
	if a.Removal != "" || !row.StorageKey.Valid {
		return a, nil, ErrRemoved
	}
	f, err := s.open(ctx, row.StorageKey.String)
	if err != nil {
		return a, nil, err
	}
	p, _ := caller(ctx)
	if err := s.audit.Record(ctx, s.db, audit.Event{
		Action: audit.ActionAttachmentDownload, Outcome: audit.OutcomeSuccess,
		ActorUserID: p.UserID, ActorName: p.Username,
		TargetType: audit.TargetTypeAttachment, TargetID: strconv.FormatInt(id, 10),
		Details: ownerDetails(row.FindingID, row.ProductID, row.DraftID, row.AssessmentID, map[string]any{"file_name": a.FileName}),
	}); err != nil {
		_ = f.Close()
		return a, nil, fmt.Errorf("attachment: auditing a download: %w", err)
	}
	return a, f, nil
}

// OpenPreview returns an image attachment and its content for an inline preview.
// Previews are not audited: the finding page shows them like the comment or decision
// they belong to. Other kinds are ErrNotFound.
func (s *Service) OpenPreview(ctx context.Context, id int64) (Attachment, io.ReadCloser, error) {
	a, row, err := s.authorizedRow(ctx, id)
	if err != nil {
		return Attachment{}, nil, err
	}
	if a.Kind != KindImage {
		return a, nil, ErrNotFound
	}
	if a.Removal != "" || !row.StorageKey.Valid {
		return a, nil, ErrRemoved
	}
	f, err := s.open(ctx, row.StorageKey.String)
	if err != nil {
		return a, nil, err
	}
	return a, f, nil
}

func (s *Service) open(ctx context.Context, key string) (io.ReadCloser, error) {
	f, err := s.store.Open(ctx, key)
	if errors.Is(err, storage.ErrNotFound) {
		// A recorded file that is not in storage: the storage directory was changed
		// outside TriageX. Reported, not hidden.
		s.log.ErrorContext(ctx, "an attachment file is missing from storage", "key", key)
		return nil, ErrRemoved
	}
	if err != nil {
		return nil, fmt.Errorf("attachment: opening file: %w", err)
	}
	return f, nil
}

// ownerDetails adds what a file belongs to to the details of its audit events.
func ownerDetails(finding, product, draft, assessment sql.NullInt64, details map[string]any) map[string]any {
	for k, v := range map[string]sql.NullInt64{
		"finding_id": finding, "product_id": product, "draft_id": draft, "assessment_id": assessment,
	} {
		if v.Valid {
			details[k] = v.Int64
		}
	}
	return details
}
