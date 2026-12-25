-- Manual findings.

-- name: GetAssetTarget :one
-- GetAssetTarget returns an asset with its product and team, which decide who may
-- enter findings of it.
-- authz: by GetAsset: the caller authorizes on the returned product
SELECT a.id, a.product_id, p.team_id, a.default_version_id, a.archived_at
FROM assets a
         JOIN products p ON p.id = a.product_id
WHERE a.id = ?;

-- name: ListVersionsOfAsset :many
-- authz: by ResolveVersions: the asset's product, authorized by the caller
SELECT id, state
FROM versions
WHERE asset_id = sqlc.arg(asset_id)
  AND id IN (sqlc.slice(ids));

-- name: InsertManualScan :execlastid
-- InsertManualScan records a manual scan: no report (deleted at once,
-- without a retention reason), never queued, applied in the transaction creating it.
-- authz: by Service.Publish: finding.create, assessment.manage or finding.triage on the product, authorized by the caller
INSERT INTO scans (product_id, format, close_missing, status, tool_name, report_key, report_size, report_sha256,
                   report_compressed, report_deleted_at, contains_secrets, uploaded_by, uploader_name, uploaded_at,
                   started_at, stats)
VALUES (sqlc.arg(product_id), 'manual', FALSE, 'processing', 'manual', sqlc.arg(report_key), 0, sqlc.arg(report_sha256),
        FALSE, sqlc.arg(report_deleted_at), FALSE, sqlc.arg(uploaded_by), sqlc.arg(uploader_name), sqlc.arg(uploaded_at),
        sqlc.arg(started_at), '{}');

-- name: FinishManualScan :execrows
-- authz: by Service.Publish: the scan created in the same transaction
UPDATE scans
SET status      = 'succeeded',
    asset_id    = sqlc.narg(asset_id),
    version_id  = sqlc.narg(version_id),
    stats       = sqlc.arg(stats),
    finished_at = sqlc.arg(finished_at)
WHERE id = sqlc.arg(id);

-- name: InsertManualScanTarget :exec
-- authz: by Service.Publish: the scan created in the same transaction
INSERT INTO scan_targets (scan_id, version_id, asset_id, status, findings, changes, close_missing)
VALUES (?, ?, ?, 'applied', ?, ?, FALSE);

-- name: InsertManualFinding :exec
-- authz: by Service.Publish: the finding created in the same transaction
INSERT INTO manual_findings (finding_id, product_id, assessment_id, identity, discovered_on, created_by, revision,
                             created_at, updated_at)
VALUES (?, ?, ?, ?, ?, ?, 0, ?, ?);

-- name: GetFindingIDBySource :one
-- GetFindingIDBySource returns the finding a manual scan created for an identity.
-- authz: by Service.Publish: the finding created in the same transaction
SELECT finding_id
FROM finding_sources
WHERE asset_id = sqlc.arg(asset_id)
  AND fingerprint = sqlc.arg(fingerprint);

-- name: GetManualFinding :one
-- authz: by Service.authorizeFinding: finding.view on the returned product before the change's permission
SELECT mf.finding_id, mf.product_id, p.team_id, f.asset_id, mf.assessment_id, mf.identity, mf.discovered_on,
       mf.created_by, COALESCE(u.username, '') AS creator_username, COALESCE(u.display_name, '') AS creator_display_name,
       u.disabled_at AS creator_disabled_at, mf.revision, mf.created_at, mf.updated_at,
       COALESCE(asm.name, '') AS assessment_name
FROM manual_findings mf
         JOIN findings f ON f.id = mf.finding_id
         JOIN products p ON p.id = mf.product_id
         LEFT JOIN users u ON u.id = mf.created_by
         LEFT JOIN assessments asm ON asm.id = mf.assessment_id
WHERE mf.finding_id = ?;

-- name: LockManualFinding :one
-- authz: by Service.authorizeFinding: the change authorized before the lock
SELECT revision, product_id
FROM manual_findings
WHERE finding_id = ?
FOR UPDATE;

-- name: UpdateManualFinding :execrows
-- authz: by Service.authorizeFinding: finding.create on the finding's product
UPDATE manual_findings
SET discovered_on = sqlc.narg(discovered_on),
    revision      = revision + 1,
    updated_at    = sqlc.arg(updated_at)
WHERE finding_id = sqlc.arg(finding_id);

-- name: InsertRetest :execlastid
-- authz: by Service.authorizeFinding: finding.triage on the finding's product
INSERT INTO finding_retests (finding_id, product_id, version_id, result, note, scan_id, created_by, created_at)
VALUES (?, ?, ?, ?, ?, ?, ?, ?);

-- name: ListRetests :many
-- authz: by Service.authorizeFinding: finding.view on the finding's product
SELECT r.id, r.version_id, v.name AS version_name, r.result, r.note, r.scan_id, r.created_by,
       COALESCE(u.username, '') AS creator_username, COALESCE(u.display_name, '') AS creator_display_name,
       u.disabled_at AS creator_disabled_at, r.created_at
FROM finding_retests r
         JOIN versions v ON v.id = r.version_id
         LEFT JOIN users u ON u.id = r.created_by
WHERE r.finding_id = ?
ORDER BY r.id DESC
LIMIT 200;

-- name: ListOccurrenceVersions :many
-- ListOccurrenceVersions returns the versions a finding occurs in.
-- authz: by Service.authorizeFinding: finding.triage on the finding's product
SELECT version_id
FROM occurrences
WHERE finding_id = ?;

-- name: GetManualContent :one
-- authz: by Service.authorizeFinding: finding.view on the finding's product
SELECT kind, title, severity, severity_source, cvss_version, cvss_vector, cvss_score, details
FROM finding_sources
WHERE finding_id = ?
  AND format = 'manual';

-- name: MarkFindingManual :execrows
-- MarkFindingManual marks a finding a manual scan created as manual.
-- authz: by Service.Publish: the finding created in the same transaction
UPDATE findings
SET source_type = 'manual'
WHERE id = ?;
