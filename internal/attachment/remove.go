package attachment

import (
	"context"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"unicode/utf8"

	"github.com/synt0x-lab/triagex/internal/attachment/db"
	"github.com/synt0x-lab/triagex/internal/audit"
	"github.com/synt0x-lab/triagex/internal/authz"
	"github.com/synt0x-lab/triagex/internal/platform/database"
)

// Delete removes one of the caller's files: a pending file, or a file of their
// comment that is not deleted (finding.comment). Files of decisions and proposals
// are evidence of the decision and stay (ConflictError attachment_kept), as does the
// evidence of manual findings; only a purge removes them. Files of drafts and
// assessments are deleted by whoever may change the draft or assessment (Gate),
// whoever uploaded them. The row stays as a placeholder and the file is deleted from
// storage; audited, and recorded in the finding's history for bound files.
func (s *Service) Delete(ctx context.Context, id int64) error {
	return s.remove(ctx, id, "")
}

// Purge removes any bound file of a finding for a reason (a screenshot that shows a
// password): holders of finding.triage in the global scope only. Files of drafts
// and assessments are deleted instead (ConflictError not_purgeable). Pending files are
// seen by their uploader alone, who deletes them or lets them expire.
// Audited with the reason, and recorded in the finding's history for bound files.
func (s *Service) Purge(ctx context.Context, id int64, reason string) error {
	reason = strings.TrimSpace(reason)
	switch {
	case reason == "":
		return &ValidationError{Field: "reason", Reason: "is required"}
	case utf8.RuneCountInString(reason) > MaxReason:
		return &ValidationError{Field: "reason", Reason: fmt.Sprintf("must have at most %d characters", MaxReason)}
	}
	return s.remove(ctx, id, reason)
}

// remove deletes (no reason) or purges (with a reason) an attachment.
func (s *Service) remove(ctx context.Context, id int64, reason string) error {
	p, err := caller(ctx)
	if err != nil {
		return err
	}
	purge := reason != ""
	a, _, err := s.authorizedRow(ctx, id)
	if err != nil {
		return err
	}
	if a.Removal != "" {
		return ErrRemoved
	}
	ownedByFinding := a.FindingID != 0
	if purge && !ownedByFinding {
		return &ConflictError{Reason: ReasonNotPurgeable}
	}
	if purge {
		if err := s.authz.Authorize(ctx, authz.FindingTriage, authz.Global); err != nil {
			return err
		}
	}

	var key string
	err = database.InTxWith(ctx, s.db, database.ReadCommitted, func(tx *sql.Tx) error {
		q := db.New(tx)
		// The draft's or assessment's row is locked before the file's, in the order
		// of uploads and publications.
		switch {
		case ownedByFinding:
		case a.DraftID != 0:
			if _, err := s.gateDraft(ctx, tx, a.DraftID, true); err != nil {
				return err
			}
		case a.AssessmentID != 0:
			if err := s.gateAssessment(ctx, tx, a.AssessmentID, true); err != nil {
				return err
			}
		}
		row, err := q.LockAttachment(ctx, id)
		if errors.Is(err, sql.ErrNoRows) {
			return ErrNotFound
		}
		if err != nil {
			return fmt.Errorf("attachment: locking attachment %d: %w", id, err)
		}
		if row.RemovedAt.Valid {
			return ErrRemoved
		}
		pa := parents{
			finding: row.FindingID, comment: row.CommentID, decision: row.DecisionID, proposal: row.ProposalID,
			draft: row.DraftID, assessment: row.AssessmentID, evidence: row.Evidence,
		}
		if pa.ownedByFinding() != ownedByFinding {
			// A draft's file became evidence before the draft's lock was taken; the
			// Gate reports the publication, this is the same race seen later.
			return &ConflictError{Reason: ReasonPublished}
		}
		removal := RemovalPurged
		switch {
		case !ownedByFinding:
			removal = RemovalDeleted
		case !purge:
			removal = RemovalDeleted
			if row.UploadedBy != p.UserID {
				return authz.ErrForbidden
			}
			switch {
			case row.DecisionID.Valid, row.ProposalID.Valid, row.Evidence:
				return &ConflictError{Reason: ReasonKept}
			case row.CommentID.Valid:
				// The comment's author edits it with finding.comment.
				if _, err := s.authorizeTarget(ctx, q, row.FindingID.Int64, authz.FindingComment); err != nil {
					return err
				}
			}
		}
		now := s.now()
		if _, err := q.RemoveAttachment(ctx, db.RemoveAttachmentParams{
			Removal: sql.NullString{String: string(removal), Valid: true}, RemovedAt: sql.NullTime{Time: now, Valid: true},
			RemovedBy: sql.NullInt64{Int64: p.UserID, Valid: true}, RemovalReason: reason, ID: id,
		}); err != nil {
			return fmt.Errorf("attachment: removing attachment %d: %w", id, err)
		}
		if row.BoundAt.Valid && ownedByFinding {
			details := map[string]any{
				"attachment_id": id, "file_name": row.FileName, "removal": removal,
			}
			if parent := pa.parent(); parent != nil {
				details["parent_type"], details["parent_id"] = parent.Type, parent.ID
			}
			if purge {
				details["reason"] = reason
			}
			raw, err := json.Marshal(details)
			if err != nil {
				return fmt.Errorf("attachment: encoding event details: %w", err)
			}
			if err := q.InsertFindingEvent(ctx, db.InsertFindingEventParams{
				FindingID: row.FindingID.Int64, ActorID: sql.NullInt64{Int64: p.UserID, Valid: true},
				Type: EventRemoved, Details: raw, CreatedAt: now,
			}); err != nil {
				return fmt.Errorf("attachment: recording event: %w", err)
			}
		}
		action := audit.ActionAttachmentDelete
		auditDetails := ownerDetails(row.FindingID, row.ProductID, row.DraftID, row.AssessmentID, map[string]any{
			"file_name": row.FileName, "size": row.Size, "sha256": hex.EncodeToString(row.Sha256), "pending": !row.BoundAt.Valid,
		})
		if purge {
			action = audit.ActionAttachmentPurge
			auditDetails["reason"] = reason
		}
		key = row.StorageKey.String
		return s.audit.Record(ctx, tx, audit.Event{
			Action: action, Outcome: audit.OutcomeSuccess, ActorUserID: p.UserID, ActorName: p.Username,
			TargetType: audit.TargetTypeAttachment, TargetID: strconv.FormatInt(id, 10), Details: auditDetails,
		})
	})
	if err != nil {
		return err
	}
	s.deleteRemoved(ctx, id, key)
	return nil
}

// deleteRemoved deletes the file of a removed attachment and forgets its key; on
// failure JobCleanup tries again.
func (s *Service) deleteRemoved(ctx context.Context, id int64, key string) {
	if key == "" {
		return
	}
	ctx = context.WithoutCancel(ctx)
	if err := s.store.Delete(ctx, key); err != nil {
		s.log.ErrorContext(ctx, "deleting an attachment file failed", "attachment_id", id, "error", err)
		return
	}
	if err := db.New(s.db).ClearStorageKey(ctx, id); err != nil {
		s.log.ErrorContext(ctx, "forgetting a deleted attachment file failed", "attachment_id", id, "error", err)
	}
}

// cleanupBatch is how many files one cleanup step deletes.
const cleanupBatch = 500

// CleanupResult counts what a cleanup run did.
type CleanupResult struct {
	Expired, Deleted int
}

// Cleanup removes pending files older than PendingLifetime and deletes the files of
// removed attachments from storage (JobCleanup).
func (s *Service) Cleanup(ctx context.Context) (CleanupResult, error) {
	var res CleanupResult
	q := db.New(s.db)
	cutoff := s.now().Add(-PendingLifetime)
	for {
		n, err := q.ExpirePending(ctx, db.ExpirePendingParams{
			RemovedAt: sql.NullTime{Time: s.now(), Valid: true}, Cutoff: cutoff,
		})
		if err != nil {
			return res, fmt.Errorf("attachment: expiring pending files: %w", err)
		}
		res.Expired += int(n)
		if n < cleanupBatch {
			break
		}
	}
	for {
		rows, err := q.ListFilesToDelete(ctx, cleanupBatch)
		if err != nil {
			return res, fmt.Errorf("attachment: listing removed files: %w", err)
		}
		for _, r := range rows {
			if err := s.store.Delete(ctx, r.StorageKey.String); err != nil {
				return res, fmt.Errorf("attachment: deleting the file of attachment %d: %w", r.ID, err)
			}
			if err := q.ClearStorageKey(ctx, r.ID); err != nil {
				return res, fmt.Errorf("attachment: forgetting the file of attachment %d: %w", r.ID, err)
			}
			res.Deleted++
		}
		if len(rows) < cleanupBatch {
			break
		}
	}
	if res.Expired > 0 || res.Deleted > 0 {
		s.log.InfoContext(ctx, "attachment cleanup", "expired", res.Expired, "deleted", res.Deleted)
	}
	return res, nil
}
