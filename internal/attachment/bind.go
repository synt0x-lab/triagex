package attachment

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"slices"
	"time"

	"github.com/synt0x-lab/triagex/internal/attachment/db"
)

// NormalizeIDs checks the attachment IDs of a change before its transaction: at most
// MaxPerParent distinct positive IDs, sorted. A nil result means none.
func NormalizeIDs(ids []int64) ([]int64, error) {
	if len(ids) == 0 {
		return nil, nil
	}
	out := slices.Clone(ids)
	slices.Sort(out)
	out = slices.Compact(out)
	if len(out) != len(ids) {
		return nil, &ValidationError{Field: "attachment_ids", Reason: "must not repeat an attachment"}
	}
	if out[0] <= 0 {
		return nil, &ValidationError{Field: "attachment_ids", Reason: "must be attachment IDs"}
	}
	if len(out) > MaxPerParent {
		return nil, &ValidationError{Field: "attachment_ids", Reason: fmt.Sprintf("must have at most %d attachments", MaxPerParent)}
	}
	return out, nil
}

// Bind binds pending files to a comment, decision or proposal of a finding in the
// transaction that creates or changes it, or as evidence of a manual finding
// (ParentEvidence). ids must come from NormalizeIDs. Every
// file must be a pending file of uploaderID on findingID (ValidationError on
// attachment_ids otherwise, and nothing is bound); a comment keeps at most
// MaxPerParent files, also across edits. The caller has authorized the change and
// holds the finding's row lock.
func Bind(ctx context.Context, tx *sql.Tx, findingID, uploaderID int64, parent Parent, ids []int64, now time.Time) error {
	if len(ids) == 0 {
		return nil
	}
	q := db.New(tx)
	params := db.BindAttachmentsParams{
		BoundAt: sql.NullTime{Time: now, Valid: true}, Ids: ids,
		FindingID: sql.NullInt64{Int64: findingID, Valid: true}, UploadedBy: uploaderID,
	}
	ref := sql.NullInt64{Int64: parent.ID, Valid: true}
	switch parent.Type {
	case ParentComment:
		params.CommentID = ref
		n, err := q.CountCommentAttachments(ctx, ref)
		if err != nil {
			return fmt.Errorf("attachment: counting the files of comment %d: %w", parent.ID, err)
		}
		if n+int64(len(ids)) > MaxPerParent {
			return &ValidationError{Field: "attachment_ids", Reason: fmt.Sprintf("a comment has at most %d attachments", MaxPerParent)}
		}
	case ParentDecision:
		params.DecisionID = ref
	case ParentProposal:
		params.ProposalID = ref
	case ParentEvidence:
		// The finding's own limit (MaxPerFinding) bounds its evidence.
		params.Evidence = true
	default:
		return fmt.Errorf("attachment: unknown parent type %q", parent.Type)
	}
	n, err := q.BindAttachments(ctx, params)
	if err != nil {
		return fmt.Errorf("attachment: binding files: %w", err)
	}
	if n != int64(len(ids)) {
		// The statement's changes are rolled back with the caller's transaction.
		return &ValidationError{Field: "attachment_ids", Reason: "must name your pending attachments of this finding"}
	}
	return nil
}

// MoveToFinding makes the files of a draft evidence of the finding it was published
// as, in the transaction publishing it, and returns how many moved. The
// draft and the finding have the same product, so the storage quota is unchanged.
// The caller has authorized the publication and holds the draft's row lock, which
// uploads to the draft take too (Gate).
func MoveToFinding(ctx context.Context, tx *sql.Tx, draftID, findingID int64) (int64, error) {
	n, err := db.New(tx).MoveDraftAttachments(ctx, db.MoveDraftAttachmentsParams{
		FindingID: sql.NullInt64{Int64: findingID, Valid: true}, DraftID: sql.NullInt64{Int64: draftID, Valid: true},
	})
	if err != nil {
		return 0, fmt.Errorf("attachment: moving the files of draft %d: %w", draftID, err)
	}
	return n, nil
}

// RemoveWithComment removes the files of a comment that is deleted, in the
// transaction deleting it, and returns their IDs. Their files are deleted from
// storage by JobCleanup.
func RemoveWithComment(ctx context.Context, tx *sql.Tx, commentID, actorID int64, now time.Time) ([]int64, error) {
	q := db.New(tx)
	ref := sql.NullInt64{Int64: commentID, Valid: true}
	ids, err := q.LockCommentAttachments(ctx, ref)
	if err != nil {
		return nil, fmt.Errorf("attachment: reading the files of comment %d: %w", commentID, err)
	}
	if len(ids) == 0 {
		return nil, nil
	}
	if _, err := q.MarkCommentAttachmentsRemoved(ctx, db.MarkCommentAttachmentsRemovedParams{
		RemovedAt: sql.NullTime{Time: now, Valid: true}, RemovedBy: sql.NullInt64{Int64: actorID, Valid: true}, CommentID: ref,
	}); err != nil {
		return nil, fmt.Errorf("attachment: removing the files of comment %d: %w", commentID, err)
	}
	return ids, nil
}

// RemoveOwned removes the files of a draft or an assessment that is deleted (exactly
// one ID is set), in the transaction deleting it, and returns how many.
// Their files are deleted from storage by JobCleanup; the deletion of the draft or
// assessment is audited by its caller.
func RemoveOwned(ctx context.Context, tx *sql.Tx, draftID, assessmentID, actorID int64, now time.Time) (int64, error) {
	if (draftID == 0) == (assessmentID == 0) {
		return 0, errors.New("attachment: RemoveOwned needs a draft or an assessment")
	}
	n, err := db.New(tx).RemoveOwnerAttachments(ctx, db.RemoveOwnerAttachmentsParams{
		RemovedAt: sql.NullTime{Time: now, Valid: true}, RemovedBy: sql.NullInt64{Int64: actorID, Valid: true},
		DraftID: sql.NullInt64{Int64: draftID, Valid: draftID != 0}, AssessmentID: sql.NullInt64{Int64: assessmentID, Valid: assessmentID != 0},
	})
	if err != nil {
		return 0, fmt.Errorf("attachment: removing files: %w", err)
	}
	return n, nil
}
