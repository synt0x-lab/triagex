-- Attachments of findings, drafts and assessments.

-- name: GetFindingTarget :one
-- GetFindingTarget returns the product and team of a finding, which decide who may
-- attach files to it and see them.
-- authz: by Service.authorizeTarget: on the returned product
SELECT f.id, f.product_id, p.team_id, p.report_quota
FROM findings f
JOIN products p ON p.id = f.product_id
WHERE f.id = ?;

-- name: GetStorageUsage :one
-- GetStorageUsage returns the bytes a product keeps in storage: its reports that
-- retention has not deleted and its attachments whose files exist. The
-- importer and the catalog sum the same two parts.
-- authz: by Service.Upload: finding.comment or a triage permission on the product, under its storage lock
SELECT CAST(
    (SELECT COALESCE(SUM(s.report_size), 0) FROM scans s WHERE s.product_id = sqlc.arg(product_id) AND s.report_deleted_at IS NULL)
    + (SELECT COALESCE(SUM(a.size), 0) FROM attachments a WHERE a.product_id = sqlc.arg(product_id_of_attachments) AND a.storage_key IS NOT NULL)
    AS SIGNED) AS used;

-- name: LockUploader :one
-- LockUploader serializes the pending attachments of one person.
SELECT id
FROM users
WHERE id = ?
FOR UPDATE;

-- name: CountPending :one
-- authz: by LockUploader: the caller's own pending files
SELECT COUNT(*)
FROM attachments
WHERE uploaded_by = ? AND bound_at IS NULL AND removed_at IS NULL;

-- name: CountFindingAttachments :one
-- CountFindingAttachments counts the files of a finding that are not removed, bound
-- or pending.
-- authz: by Service.Upload: finding.comment or a triage permission on the finding's product
SELECT COUNT(*)
FROM attachments
WHERE finding_id = ? AND removed_at IS NULL;

-- name: CountDraftAttachments :one
-- CountDraftAttachments counts the files of a draft that are not removed.
-- authz: by Service.record: the draft's writers, checked by the Gate in the same transaction
SELECT COUNT(*)
FROM attachments
WHERE draft_id = ? AND NOT evidence AND removed_at IS NULL;

-- name: CountAssessmentAttachments :one
-- authz: by Service.record: the assessment's managers, checked by the Gate in the same transaction
SELECT COUNT(*)
FROM attachments
WHERE assessment_id = ? AND removed_at IS NULL;

-- name: InsertAttachment :execlastid
-- InsertAttachment records a stored file: pending on a finding, or bound at once to a
-- draft or an assessment.
-- authz: by Service.record: finding.comment or a triage permission on the finding's product, or the Gate for drafts and assessments
INSERT INTO attachments (finding_id, product_id, draft_id, assessment_id, uploaded_by, file_name, kind, media_type,
                         size, sha256, image_width, image_height, storage_key, created_at, bound_at)
VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?);

-- name: GetAttachment :one
-- authz: by Service.authorizedRow: finding.view on the returned product (the Gate for drafts and assessments); pending files only for their uploader
SELECT a.id, a.finding_id, a.product_id, p.team_id, a.uploaded_by, a.comment_id, a.decision_id, a.proposal_id,
       a.draft_id, a.assessment_id, a.evidence, a.file_name, a.kind, a.media_type, a.size, a.sha256, a.image_width, a.image_height, a.storage_key,
       a.created_at, a.bound_at, a.removal, a.removed_at, a.removed_by, a.removal_reason,
       u.username AS uploader_username, u.display_name AS uploader_display_name, u.disabled_at AS uploader_disabled_at,
       r.username AS remover_username, r.display_name AS remover_display_name, r.disabled_at AS remover_disabled_at
FROM attachments a
LEFT JOIN products p ON p.id = a.product_id
JOIN users u ON u.id = a.uploaded_by
LEFT JOIN users r ON r.id = a.removed_by
WHERE a.id = ?;

-- name: LockAttachment :one
-- authz: by Service.authorizedRow: finding.view on the product before the lock; the change is checked after it
SELECT a.id, a.finding_id, a.product_id, a.uploaded_by, a.comment_id, a.decision_id, a.proposal_id,
       a.draft_id, a.assessment_id, a.evidence, a.file_name, a.size, a.sha256, a.storage_key, a.bound_at, a.removed_at
FROM attachments a
WHERE a.id = ?
FOR UPDATE;

-- name: ListFindingAttachments :many
-- ListFindingAttachments returns the bound files of a finding (removed ones as
-- placeholders) and the caller's pending files of it, oldest first.
-- authz: by Service.List: finding.view on the finding's product; pending files only of the caller
SELECT a.id, a.finding_id, a.product_id, a.uploaded_by, a.comment_id, a.decision_id, a.proposal_id,
       a.draft_id, a.assessment_id, a.evidence,
       a.file_name, a.kind, a.media_type, a.size, a.sha256, a.image_width, a.image_height,
       a.created_at, a.bound_at, a.removal, a.removed_at, a.removed_by, a.removal_reason,
       u.username AS uploader_username, u.display_name AS uploader_display_name, u.disabled_at AS uploader_disabled_at,
       r.username AS remover_username, r.display_name AS remover_display_name, r.disabled_at AS remover_disabled_at
FROM attachments a
JOIN users u ON u.id = a.uploaded_by
LEFT JOIN users r ON r.id = a.removed_by
WHERE a.finding_id = sqlc.arg(finding_id)
  AND (a.bound_at IS NOT NULL OR (a.uploaded_by = sqlc.arg(caller_id) AND a.removed_at IS NULL))
ORDER BY a.id
LIMIT 1000;

-- name: ListOwnerAttachments :many
-- ListOwnerAttachments returns the files of a draft (before it is published) or of
-- an assessment, removed ones as placeholders, oldest first.
-- authz: by Service.ListDraft: the Gate decides who reads the draft or the assessment
SELECT a.id, a.finding_id, a.product_id, a.uploaded_by, a.comment_id, a.decision_id, a.proposal_id,
       a.draft_id, a.assessment_id, a.evidence,
       a.file_name, a.kind, a.media_type, a.size, a.sha256, a.image_width, a.image_height,
       a.created_at, a.bound_at, a.removal, a.removed_at, a.removed_by, a.removal_reason,
       u.username AS uploader_username, u.display_name AS uploader_display_name, u.disabled_at AS uploader_disabled_at,
       r.username AS remover_username, r.display_name AS remover_display_name, r.disabled_at AS remover_disabled_at
FROM attachments a
JOIN users u ON u.id = a.uploaded_by
LEFT JOIN users r ON r.id = a.removed_by
WHERE (a.draft_id = sqlc.narg(draft_id) AND NOT a.evidence)
   OR a.assessment_id = sqlc.narg(assessment_id)
ORDER BY a.id
LIMIT 1000;

-- name: BindAttachments :execrows
-- BindAttachments binds pending files of the caller on a finding to one parent; the
-- caller compares the rows changed with the IDs given.
-- authz: by Bind: the transaction of the parent's change, authorized for the caller on the finding
UPDATE attachments
SET comment_id = sqlc.narg(comment_id), decision_id = sqlc.narg(decision_id), proposal_id = sqlc.narg(proposal_id),
    evidence = sqlc.arg(evidence), bound_at = sqlc.arg(bound_at)
WHERE id IN (sqlc.slice(ids))
  AND finding_id = sqlc.arg(finding_id)
  AND uploaded_by = sqlc.arg(uploaded_by)
  AND bound_at IS NULL
  AND removed_at IS NULL;

-- name: CountCommentAttachments :one
-- authz: by Bind: the transaction of the comment's change, authorized for its author
SELECT COUNT(*)
FROM attachments
WHERE comment_id = ? AND removed_at IS NULL;

-- name: RemoveAttachment :execrows
-- authz: by Service.remove: the uploader of a pending or comment file, or global finding.triage
UPDATE attachments
SET removal = sqlc.arg(removal), removed_at = sqlc.arg(removed_at), removed_by = sqlc.narg(removed_by),
    removal_reason = sqlc.arg(removal_reason)
WHERE id = sqlc.arg(id) AND removed_at IS NULL;

-- name: LockCommentAttachments :many
-- LockCommentAttachments locks the files of a deleted comment before they are
-- removed with it.
-- authz: by RemoveWithComment: the transaction deleting the comment, authorized for its author
SELECT id
FROM attachments
WHERE comment_id = ? AND removed_at IS NULL
FOR UPDATE;

-- name: MarkCommentAttachmentsRemoved :execrows
-- authz: by RemoveWithComment: the transaction deleting the comment, authorized for its author
UPDATE attachments
SET removal = 'deleted', removed_at = sqlc.arg(removed_at), removed_by = sqlc.arg(removed_by)
WHERE comment_id = sqlc.arg(comment_id) AND removed_at IS NULL;

-- name: MoveDraftAttachments :execrows
-- MoveDraftAttachments makes the files of a published draft evidence of its finding;
-- they keep the draft as their origin. Removed files stay with the draft.
-- authz: by MoveToFinding: the transaction publishing the draft, authorized for the caller
UPDATE attachments
SET finding_id = sqlc.arg(finding_id),
    evidence   = TRUE
WHERE draft_id = sqlc.arg(draft_id)
  AND NOT evidence
  AND removed_at IS NULL;

-- name: RemoveOwnerAttachments :execrows
-- RemoveOwnerAttachments removes the files of a deleted draft or assessment;
-- JobCleanup deletes them from storage.
-- authz: by RemoveOwned: the transaction deleting the draft or assessment, authorized for the caller
UPDATE attachments
SET removal = 'deleted', removed_at = sqlc.arg(removed_at), removed_by = sqlc.arg(removed_by)
WHERE ((draft_id = sqlc.narg(draft_id) AND NOT evidence) OR assessment_id = sqlc.narg(assessment_id))
  AND removed_at IS NULL;

-- name: ExpirePending :execrows
-- ExpirePending removes pending files uploaded before the cutoff, a batch at a time.
-- authz: unscoped: job: attachment.cleanup removes files nobody bound within a day
UPDATE attachments
SET removal = 'expired', removed_at = sqlc.arg(removed_at)
WHERE bound_at IS NULL AND removed_at IS NULL AND created_at < sqlc.arg(cutoff)
ORDER BY id
LIMIT 500;

-- name: ListFilesToDelete :many
-- authz: unscoped: job: attachment.cleanup deletes the files of removed attachments
SELECT id, storage_key
FROM attachments
WHERE removed_at IS NOT NULL AND storage_key IS NOT NULL
ORDER BY id
LIMIT ?;

-- name: ClearStorageKey :exec
-- authz: unscoped: job: the file of a removed attachment was deleted from storage
UPDATE attachments
SET storage_key = NULL
WHERE id = ? AND removed_at IS NOT NULL;

-- name: InsertFindingEvent :exec
-- InsertFindingEvent records the removal of a bound file in the finding's history.
-- authz: by Service.remove: authorized for the caller on the finding
INSERT INTO finding_events (finding_id, version_id, actor_id, type, details, created_at)
VALUES (?, NULL, ?, ?, ?, ?);
