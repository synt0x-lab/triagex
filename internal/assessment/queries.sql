-- Assessments and their drafts.

-- name: InsertAssessment :execlastid
-- authz: by Service.Create: assessment.manage on every product of the assessment
INSERT INTO assessments (name, type, status, starts_on, ends_on, scope, rules, revision, created_by, created_at,
                         updated_at)
VALUES (?, ?, ?, ?, ?, ?, ?, 0, ?, ?, ?);

-- name: GetAssessment :one
-- authz: by Service.accessOf: finding.view on one of its products, or a listed tester
SELECT a.id, a.name, a.type, a.status, a.starts_on, a.ends_on, a.scope, a.rules, a.revision, a.created_by,
       COALESCE(u.username, '') AS creator_username, COALESCE(u.display_name, '') AS creator_display_name,
       u.disabled_at AS creator_disabled_at, a.created_at, a.updated_at
FROM assessments a
         LEFT JOIN users u ON u.id = a.created_by
WHERE a.id = ?
  AND a.deleted_at IS NULL;

-- name: LockAssessment :one
-- authz: by Service.accessOf: the change authorized before the lock, again after it
SELECT id, status, revision
FROM assessments
WHERE id = ?
  AND deleted_at IS NULL
FOR UPDATE;

-- name: UpdateAssessment :execrows
-- authz: by Service.Update: assessment.manage on every product of the assessment, before and after
UPDATE assessments
SET name       = sqlc.arg(name),
    type       = sqlc.arg(type),
    status     = sqlc.arg(status),
    starts_on  = sqlc.narg(starts_on),
    ends_on    = sqlc.narg(ends_on),
    scope      = sqlc.arg(scope),
    rules      = sqlc.arg(rules),
    revision   = revision + 1,
    updated_at = sqlc.arg(updated_at)
WHERE id = sqlc.arg(id);

-- name: DeleteAssessment :execrows
-- authz: by Service.Delete: assessment.manage on every product of the assessment
UPDATE assessments
SET deleted_at = sqlc.arg(deleted_at),
    deleted_by = sqlc.arg(deleted_by)
WHERE id = sqlc.arg(id)
  AND deleted_at IS NULL;

-- name: DeleteDraftsOfAssessment :execrows
-- authz: by Service.Delete: assessment.manage on every product of the assessment
UPDATE assessment_drafts
SET deleted_at = sqlc.arg(deleted_at),
    deleted_by = sqlc.arg(deleted_by)
WHERE assessment_id = sqlc.arg(assessment_id)
  AND deleted_at IS NULL
  AND finding_id IS NULL;

-- name: ListDraftIDsOfAssessment :many
-- authz: by Service.Delete: assessment.manage on every product of the assessment
SELECT id
FROM assessment_drafts
WHERE assessment_id = ?
  AND deleted_at IS NULL;

-- name: CountPublished :one
-- CountPublished counts the findings published from an assessment.
-- authz: by Service.accessOf: authorized for the assessment
SELECT COUNT(*)
FROM manual_findings
WHERE assessment_id = ?;

-- name: ListAssessmentProducts :many
-- authz: by Service.accessOf: the products of an assessment decide who sees it
SELECT ap.product_id, p.team_id, p.slug, p.name
FROM assessment_products ap
         JOIN products p ON p.id = ap.product_id
WHERE ap.assessment_id = ?
ORDER BY p.name, p.id;

-- name: InsertAssessmentProduct :exec
-- authz: by Service.Create: assessment.manage on the product
INSERT INTO assessment_products (assessment_id, product_id)
VALUES (?, ?);

-- name: DeleteAssessmentProduct :execrows
-- authz: by Service.Update: assessment.manage on the product
DELETE
FROM assessment_products
WHERE assessment_id = ?
  AND product_id = ?;

-- name: CountDraftsOfProduct :one
-- CountDraftsOfProduct counts the drafts of an assessment in a product, deleted ones
-- included (they keep their product).
-- authz: by Service.Update: assessment.manage on the product
SELECT COUNT(*)
FROM assessment_drafts
WHERE assessment_id = ?
  AND product_id = ?;

-- name: ListAssessmentAssets :many
-- authz: by Service.accessOf: assets of the assessment's products
SELECT aa.asset_id, aa.product_id, a.name, a.type
FROM assessment_assets aa
         JOIN assets a ON a.id = aa.asset_id
WHERE aa.assessment_id = ?
ORDER BY a.name, a.id;

-- name: InsertAssessmentAsset :exec
-- authz: by Service.Create: assessment.manage on the asset's product
INSERT INTO assessment_assets (assessment_id, asset_id, product_id)
VALUES (?, ?, ?);

-- name: DeleteAssessmentAssets :execrows
-- authz: by Service.Update: assessment.manage on every product of the assessment
DELETE
FROM assessment_assets
WHERE assessment_id = ?;

-- name: GetAssetProduct :one
-- authz: by Service.Create: the product is checked against the assessment's, authorized
SELECT product_id
FROM assets
WHERE id = ?
  AND archived_at IS NULL;

-- name: ListTesters :many
-- authz: by Service.accessOf: the testers of an assessment decide who sees it
SELECT t.id, t.user_id, t.name, COALESCE(u.username, '') AS username, COALESCE(u.display_name, '') AS display_name,
       u.disabled_at
FROM assessment_testers t
         LEFT JOIN users u ON u.id = t.user_id
WHERE t.assessment_id = ?
ORDER BY t.id;

-- name: InsertTester :exec
-- authz: by Service.Create: assessment.manage on every product of the assessment
INSERT INTO assessment_testers (assessment_id, user_id, name)
VALUES (?, ?, ?);

-- name: DeleteTesters :execrows
-- authz: by Service.Update: assessment.manage on every product of the assessment
DELETE
FROM assessment_testers
WHERE assessment_id = ?;

-- name: IsTester :one
-- authz: by Service.accessOf: the caller's own membership
SELECT EXISTS (SELECT 1 FROM assessment_testers WHERE assessment_id = ? AND user_id = ?) AS tester;

-- name: ListAssessments :many
-- ListAssessments returns the assessments the caller sees: of a product in their
-- finding.view scope, or where they are a tester. Newest first.
SELECT a.id, a.name, a.type, a.status, a.starts_on, a.ends_on, a.created_at, a.updated_at,
       (SELECT COUNT(*) FROM assessment_drafts d
        WHERE d.assessment_id = a.id AND d.deleted_at IS NULL AND d.finding_id IS NULL) AS drafts,
       (SELECT COUNT(*) FROM manual_findings mf WHERE mf.assessment_id = a.id) AS published
FROM assessments a
WHERE a.deleted_at IS NULL
  AND (EXISTS (SELECT 1
               FROM assessment_products ap
                        JOIN products p ON p.id = ap.product_id
               WHERE ap.assessment_id = a.id
                 AND (CAST(sqlc.arg(all_visible) AS SIGNED) = 1
                   OR p.team_id IN (sqlc.slice(team_ids))
                   OR p.id IN (sqlc.slice(product_ids))))
    OR EXISTS (SELECT 1 FROM assessment_testers t WHERE t.assessment_id = a.id AND t.user_id = sqlc.arg(caller_id)))
  AND (sqlc.narg(status) IS NULL OR a.status = sqlc.narg(status))
  AND (sqlc.narg(product_id) IS NULL
    OR EXISTS (SELECT 1 FROM assessment_products ap WHERE ap.assessment_id = a.id AND ap.product_id = sqlc.narg(product_id)))
  AND (sqlc.narg(before_id) IS NULL OR a.id < sqlc.narg(before_id))
ORDER BY a.id DESC
LIMIT ?;

-- name: InsertDraft :execlastid
-- authz: by Service.CreateDraft: a writer of drafts of the assessment in the product
INSERT INTO assessment_drafts (assessment_id, product_id, asset_id, version_ids, kind, title, description, remediation,
                               refs, cwes, cvss_vector, cvss_version, cvss_score, severity, discovered_on, revision,
                               created_by, updated_by, created_at, updated_at)
VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 0, ?, ?, ?, ?);

-- name: GetDraft :one
-- authz: by Service.GetDraft: assessment.manage on the draft's product, or a tester with finding.create there
SELECT d.id, d.assessment_id, asm.status AS assessment_status, d.product_id, p.team_id, p.report_quota, d.asset_id,
       a.name AS asset_name,
       d.version_ids, d.kind, d.title, d.description, d.remediation, d.refs, d.cwes, d.cvss_vector, d.cvss_version,
       d.cvss_score, d.severity, d.discovered_on, d.revision, d.created_by,
       COALESCE(cu.username, '') AS creator_username, COALESCE(cu.display_name, '') AS creator_display_name,
       cu.disabled_at AS creator_disabled_at, d.updated_by,
       COALESCE(uu.username, '') AS updater_username, COALESCE(uu.display_name, '') AS updater_display_name,
       uu.disabled_at AS updater_disabled_at, d.created_at, d.updated_at, d.finding_id, d.published_at
FROM assessment_drafts d
         JOIN assessments asm ON asm.id = d.assessment_id
         JOIN products p ON p.id = d.product_id
         JOIN assets a ON a.id = d.asset_id
         LEFT JOIN users cu ON cu.id = d.created_by
         LEFT JOIN users uu ON uu.id = d.updated_by
WHERE d.id = ?
  AND d.deleted_at IS NULL
  AND asm.deleted_at IS NULL;

-- name: LockDraft :one
-- authz: by Service.lockDraft: the change authorized before the lock, again after it
SELECT id, assessment_id, product_id, revision, finding_id
FROM assessment_drafts
WHERE id = ?
  AND deleted_at IS NULL
FOR UPDATE;

-- name: LockDrafts :many
-- LockDrafts locks drafts of an assessment in ID order for a publication.
-- authz: by Service.Publish: assessment.manage on the product of every draft, checked after the lock
SELECT d.id, d.product_id, p.team_id, d.asset_id, d.version_ids, d.kind, d.title, d.description, d.remediation,
       d.refs, d.cwes, d.cvss_vector, d.severity, d.discovered_on, d.finding_id
FROM assessment_drafts d
         JOIN products p ON p.id = d.product_id
WHERE d.assessment_id = sqlc.arg(assessment_id)
  AND d.id IN (sqlc.slice(ids))
  AND d.deleted_at IS NULL
ORDER BY d.id
FOR UPDATE;

-- name: UpdateDraft :execrows
-- authz: by Service.UpdateDraft: a writer of drafts of the assessment in the product
UPDATE assessment_drafts
SET asset_id      = sqlc.arg(asset_id),
    version_ids   = sqlc.arg(version_ids),
    kind          = sqlc.arg(kind),
    title         = sqlc.arg(title),
    description   = sqlc.arg(description),
    remediation   = sqlc.arg(remediation),
    refs          = sqlc.arg(refs),
    cwes          = sqlc.arg(cwes),
    cvss_vector   = sqlc.arg(cvss_vector),
    cvss_version  = sqlc.arg(cvss_version),
    cvss_score    = sqlc.narg(cvss_score),
    severity      = sqlc.arg(severity),
    discovered_on = sqlc.narg(discovered_on),
    revision      = revision + 1,
    updated_by    = sqlc.arg(updated_by),
    updated_at    = sqlc.arg(updated_at)
WHERE id = sqlc.arg(id);

-- name: DeleteDraft :execrows
-- authz: by Service.DeleteDraft: a writer of drafts of the assessment in the product
UPDATE assessment_drafts
SET deleted_at = sqlc.arg(deleted_at),
    deleted_by = sqlc.arg(deleted_by)
WHERE id = sqlc.arg(id)
  AND deleted_at IS NULL
  AND finding_id IS NULL;

-- name: MarkDraftPublished :execrows
-- authz: by Service.Publish: assessment.manage on the draft's product
UPDATE assessment_drafts
SET finding_id   = sqlc.arg(finding_id),
    published_by = sqlc.arg(published_by),
    published_at = sqlc.arg(published_at)
WHERE id = sqlc.arg(id)
  AND finding_id IS NULL;

-- name: ListDrafts :many
-- ListDrafts returns the drafts of an assessment in the given products (the caller
-- filters by who may read them), published ones with their finding.
-- authz: by Service.ListDrafts: the products where the caller reads drafts of the assessment
SELECT d.id, d.product_id, d.asset_id, a.name AS asset_name, d.kind, d.title, d.severity, d.cvss_score,
       d.discovered_on, d.revision, d.created_by, COALESCE(cu.username, '') AS creator_username,
       COALESCE(cu.display_name, '') AS creator_display_name, cu.disabled_at AS creator_disabled_at,
       d.updated_at, d.finding_id, d.published_at,
       (SELECT COUNT(*) FROM attachments at WHERE at.draft_id = d.id AND NOT at.evidence AND at.removed_at IS NULL) AS files
FROM assessment_drafts d
         JOIN assets a ON a.id = d.asset_id
         LEFT JOIN users cu ON cu.id = d.created_by
WHERE d.assessment_id = sqlc.arg(assessment_id)
  AND d.product_id IN (sqlc.slice(product_ids))
  AND d.deleted_at IS NULL
ORDER BY d.id
LIMIT 1000;

-- name: CountDrafts :one
-- authz: by Service.CreateDraft: a writer of drafts of the assessment
SELECT COUNT(*)
FROM assessment_drafts
WHERE assessment_id = ?
  AND deleted_at IS NULL;

-- name: ListPublishedFindings :many
-- ListPublishedFindings returns the findings published from an assessment in the
-- given products (those the caller sees findings of).
-- authz: by Service.ListFindings: finding.view on the products given
SELECT f.id, f.product_id, f.title, f.kind, f.severity, f.effective_severity, f.open_count, f.active_count,
       mf.discovered_on, mf.created_at
FROM manual_findings mf
         JOIN findings f ON f.id = mf.finding_id
WHERE mf.assessment_id = sqlc.arg(assessment_id)
  AND mf.product_id IN (sqlc.slice(product_ids))
ORDER BY mf.finding_id
LIMIT 1000;

-- name: CountPeople :one
-- CountPeople counts the given IDs that are people (not service accounts).
SELECT COUNT(*)
FROM users
WHERE id IN (sqlc.slice(ids))
  AND kind = 'human';

-- name: GetProductTeam :one
-- authz: by Service.authorizeProducts: the returned team decides the authorization
SELECT team_id
FROM products
WHERE id = ?;
