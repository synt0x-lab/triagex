-- ---------------------------------------------------------------------------
-- Products (read only: uploads are authorized on the product they target)
-- ---------------------------------------------------------------------------

-- name: GetUploadProductByID :one
-- authz: by Service.findProduct: used only when the caller sees the product; PrepareUpload then checks scan.import
SELECT p.id, p.team_id, p.slug, p.auto_create_assets, p.report_quota, p.archived_at, t.archived_at AS team_archived_at
FROM products p
         JOIN teams t ON t.id = p.team_id
WHERE p.id = ?;

-- name: GetUploadProductBySlug :one
-- authz: by Service.PrepareUpload: scan.import on the returned product, invisible products are not found
SELECT p.id, p.team_id, p.slug, p.auto_create_assets, p.report_quota, p.archived_at, t.archived_at AS team_archived_at
FROM products p
         JOIN teams t ON t.id = p.team_id
WHERE p.slug = ?;

-- name: LockUploadProduct :one
-- LockUploadProduct keeps the product and its team from being archived, moved or
-- deleted until the scan is recorded.
-- authz: by Upload.Store: scan.import is checked again when the product moved to another team during the upload
SELECT p.team_id, p.report_quota, p.archived_at, t.archived_at AS team_archived_at
FROM products p
         JOIN teams t ON t.id = p.team_id
WHERE p.id = ?
FOR SHARE;

-- ---------------------------------------------------------------------------
-- Quotas
-- ---------------------------------------------------------------------------

-- name: GetUploadReportUsage :one
-- GetUploadReportUsage returns the bytes the product keeps in storage: its reports
-- not yet deleted by retention and its attachments whose files exist, as the
-- attachment package sums them.
-- authz: by Service.PrepareUpload: scan.import on the product; Upload.Store re-checks under the product's storage lock
SELECT CAST(
    (SELECT COALESCE(SUM(s.report_size), 0) FROM scans s WHERE s.product_id = sqlc.arg(product_id) AND s.report_deleted_at IS NULL)
    + (SELECT COALESCE(SUM(a.size), 0) FROM attachments a WHERE a.product_id = sqlc.arg(product_id_of_attachments) AND a.storage_key IS NOT NULL)
    AS SIGNED) AS used;

-- name: CountQueuedScans :one
-- authz: by Service.PrepareUpload: scan.import on the product; Upload.Store re-checks under the product's storage lock
SELECT COUNT(*)
FROM scans
WHERE product_id = ? AND status IN ('queued', 'processing');

-- name: LockUploadAccount :one
-- LockUploadAccount serializes the upload slots of one account.
SELECT id
FROM users
WHERE id = ?
FOR UPDATE;

-- name: DeleteExpiredUploadSlots :execrows
-- Slots of uploads that ended without releasing them (a crashed server).
DELETE FROM upload_slots
WHERE account_id = ? AND expires_at < NOW(6);

-- name: CountUploadSlots :one
SELECT COUNT(*)
FROM upload_slots
WHERE account_id = ?;

-- name: InsertUploadSlot :execlastid
INSERT INTO upload_slots (account_id, expires_at)
VALUES (sqlc.arg(account_id), DATE_ADD(NOW(6), INTERVAL CAST(sqlc.arg(lifetime_seconds) AS SIGNED) SECOND));

-- name: DeleteUploadSlot :execrows
DELETE FROM upload_slots
WHERE id = ? AND account_id = ?;

-- ---------------------------------------------------------------------------
-- Scans
-- ---------------------------------------------------------------------------

-- name: InsertScan :execlastid
-- authz: by LockUploadProduct
INSERT INTO scans (product_id, format, requested_asset_type, requested_asset, requested_version,
                   requested_version_kind, close_missing, status, report_key, report_size, report_sha256,
                   report_compressed, uploaded_by, uploader_name, token_id, token_name, uploaded_at, stats)
VALUES (sqlc.arg(product_id), sqlc.arg(format), sqlc.arg(requested_asset_type), sqlc.arg(requested_asset),
        sqlc.arg(requested_version), sqlc.arg(requested_version_kind), sqlc.arg(close_missing), 'queued',
        sqlc.arg(report_key), sqlc.arg(report_size), sqlc.arg(report_sha256), sqlc.arg(report_compressed),
        sqlc.narg(uploaded_by), sqlc.arg(uploader_name), sqlc.narg(token_id), sqlc.arg(token_name), sqlc.arg(uploaded_at),
        '{}');

-- name: GetScan :one
-- authz: by Service.Get: scan.view on the returned scan's product
SELECT s.id, s.product_id, p.slug AS product_slug, p.name AS product_name, p.team_id, s.asset_id,
       a.type AS asset_type, a.name AS asset_name, s.version_id, v.name AS version_name,
       s.format, s.requested_asset_type, s.requested_asset, s.requested_version, s.requested_version_kind,
       s.close_missing, s.status, s.tool_name, s.tool_version, s.report_key, s.report_size, s.report_sha256,
       s.report_compressed, s.report_deleted_at, s.report_deleted_reason, s.contains_secrets, s.uploaded_by, s.uploader_name, s.token_id,
       s.token_name, s.uploaded_at, s.started_at, s.finished_at, s.error_code, s.error_message, s.stats, s.mitigations_held,
       s.held_status, s.held_resolved_by, COALESCE(hu.username, '') AS held_resolver_username,
       COALESCE(hu.display_name, '') AS held_resolver_display_name, s.held_resolved_at,
       (SELECT COUNT(*) FROM scan_targets t WHERE t.scan_id = s.id) AS target_count
FROM scans s
         JOIN products p ON p.id = s.product_id
         LEFT JOIN assets a ON a.id = s.asset_id
         LEFT JOIN versions v ON v.id = s.version_id
         LEFT JOIN users hu ON hu.id = s.held_resolved_by
WHERE s.id = ?;

-- name: ListScanTargets :many
-- The versions a scan was applied to, by asset and version name.
-- authz: by Service.Get: scan.view on the scan's product
SELECT t.asset_id, a.type AS asset_type, a.name AS asset_name, t.version_id, v.name AS version_name,
       t.status, t.findings, COALESCE(t.changes, CAST('null' AS JSON)) AS changes, t.close_missing
FROM scan_targets t
         JOIN assets a ON a.id = t.asset_id
         JOIN versions v ON v.id = t.version_id
WHERE t.scan_id = ?
ORDER BY a.name, a.id, v.name, v.id;

-- name: InsertScanTarget :exec
-- InsertScanTarget records a version a scan was applied to, or left unchanged
-- because it was superseded there.
-- authz: unscoped: job: the processing job of a queued scan
INSERT INTO scan_targets (scan_id, version_id, asset_id, status, findings, changes, close_missing)
VALUES (?, ?, ?, ?, ?, ?, ?);

-- name: ListScans :many
-- Newest first; the keyset is (uploaded_at, id) descending.
SELECT s.id, s.product_id, p.slug AS product_slug, p.name AS product_name, p.team_id, s.asset_id,
       a.type AS asset_type, a.name AS asset_name, s.version_id, v.name AS version_name,
       s.format, s.requested_asset_type, s.requested_asset, s.requested_version, s.requested_version_kind,
       s.close_missing, s.status, s.tool_name, s.tool_version, s.report_key, s.report_size, s.report_sha256,
       s.report_compressed, s.report_deleted_at, s.report_deleted_reason, s.contains_secrets, s.uploaded_by, s.uploader_name, s.token_id,
       s.token_name, s.uploaded_at, s.started_at, s.finished_at, s.error_code, s.error_message, s.stats, s.mitigations_held,
       s.held_status, s.held_resolved_by, COALESCE(hu.username, '') AS held_resolver_username,
       COALESCE(hu.display_name, '') AS held_resolver_display_name, s.held_resolved_at,
       (SELECT COUNT(*) FROM scan_targets t WHERE t.scan_id = s.id) AS target_count
FROM scans s
         JOIN products p ON p.id = s.product_id
         LEFT JOIN assets a ON a.id = s.asset_id
         LEFT JOIN versions v ON v.id = s.version_id
         LEFT JOIN users hu ON hu.id = s.held_resolved_by
WHERE (CAST(sqlc.arg(all_visible) AS SIGNED) = 1
       OR p.team_id IN (sqlc.slice(team_ids))
       OR p.id IN (sqlc.slice(product_ids)))
  AND (sqlc.narg(product_id) IS NULL OR s.product_id = sqlc.narg(product_id))
  AND (sqlc.narg(asset_id) IS NULL
       OR EXISTS (SELECT 1 FROM scan_targets t WHERE t.scan_id = s.id AND t.asset_id = sqlc.narg(asset_id)))
  AND (sqlc.narg(version_id) IS NULL
       OR EXISTS (SELECT 1 FROM scan_targets t WHERE t.scan_id = s.id AND t.version_id = sqlc.narg(version_id)))
  AND (sqlc.narg(status) IS NULL OR s.status = sqlc.narg(status))
  AND (sqlc.narg(uploaded_by) IS NULL OR s.uploaded_by = sqlc.narg(uploaded_by))
  AND (sqlc.narg(held_status) IS NULL OR s.held_status = sqlc.narg(held_status))
  AND (sqlc.narg(before_at) IS NULL
       OR s.uploaded_at < sqlc.narg(before_at)
       OR (s.uploaded_at = sqlc.narg(before_at) AND s.id < sqlc.arg(before_id)))
ORDER BY s.uploaded_at DESC, s.id DESC
LIMIT ?;


-- name: GetScanForProcessing :one
-- authz: unscoped: job: the processing job of a queued scan; OpenReport reads the report key only after scan.report.read
SELECT id, product_id, format, requested_asset_type, requested_asset, requested_version, requested_version_kind,
       close_missing, status, report_key, report_compressed, uploaded_by, uploader_name, uploaded_at
FROM scans
WHERE id = ?;

-- name: SetScanContainsSecrets :execrows
-- SetScanContainsSecrets records what processing learned about the report: true as
-- soon as a secret is seen (so that a scan failing later is still known to have
-- secrets), false after the whole report was read without one.
-- authz: unscoped: job: the processing job of a queued scan
UPDATE scans
SET contains_secrets = sqlc.arg(contains_secrets)
WHERE id = sqlc.arg(id);

-- name: LockScanForProcessing :one
-- LockScanForProcessing keeps a second delivery of the scan's job from applying it
-- at the same time (the first one to commit wins; the other finds it finished).
-- authz: unscoped: job: the processing job of a queued scan
SELECT status
FROM scans
WHERE id = ?
FOR UPDATE;

-- name: StartScan :execrows
-- A retried job finds the scan still processing.
-- authz: unscoped: job: the processing job of a queued scan
UPDATE scans
SET status = 'processing',
    started_at = sqlc.arg(started_at),
    error_code = '',
    error_message = ''
WHERE id = sqlc.arg(id) AND status IN ('queued', 'processing');

-- name: FinishScan :execrows
-- FinishScan records the result of a processed scan: succeeded (applied) or
-- superseded (a later upload of the same scope was applied first).
-- authz: unscoped: job: the processing job of a queued scan
UPDATE scans
SET status = sqlc.arg(status),
    asset_id = sqlc.narg(asset_id),
    version_id = sqlc.narg(version_id),
    tool_name = sqlc.arg(tool_name),
    tool_version = sqlc.arg(tool_version),
    stats = sqlc.arg(stats),
    mitigations_held = sqlc.arg(mitigations_held),
    held_status = sqlc.narg(held_status),
    finished_at = sqlc.arg(finished_at)
WHERE id = sqlc.arg(id) AND status = 'processing';

-- name: FailScan :execrows
-- authz: unscoped: job: the processing job of a queued scan
UPDATE scans
SET status = 'failed',
    error_code = sqlc.arg(error_code),
    error_message = sqlc.arg(error_message),
    finished_at = sqlc.arg(finished_at)
WHERE id = sqlc.arg(id) AND status IN ('queued', 'processing');

-- name: LockHeldScan :one
-- LockHeldScan locks a scan whose held mitigations are confirmed or discarded.
-- authz: by Service.resolveHeld: finding.triage or finding.triage.approve on the returned scan's product
SELECT s.id, s.product_id, p.team_id, s.asset_id, s.version_id, s.uploaded_at, s.uploaded_by, s.held_status,
       s.mitigations_held
FROM scans s
         JOIN products p ON p.id = s.product_id
WHERE s.id = ?
FOR UPDATE;

-- name: ResolveHeldScan :execrows
-- authz: by Service.resolveHeld: finding.triage or finding.triage.approve on the scan's product
UPDATE scans
SET held_status      = sqlc.arg(held_status),
    held_resolved_by = sqlc.arg(resolved_by),
    held_resolved_at = sqlc.arg(resolved_at)
WHERE id = sqlc.arg(id) AND held_status = 'held';

-- name: ListExpiredReports :many
-- ListExpiredReports returns finished scans whose report is older than the cutoff,
-- except the last applied scan of each scan scope: its report is kept, so that the
-- current state of every scope can be reproduced.
-- authz: unscoped: job: report retention
SELECT s.id, s.report_key
FROM scans s
WHERE s.report_deleted_at IS NULL
  AND s.uploaded_at < sqlc.arg(cutoff)
  AND s.status IN ('succeeded', 'failed', 'superseded')
  AND NOT EXISTS (SELECT 1 FROM scan_scopes sc WHERE sc.last_scan_id = s.id)
ORDER BY s.uploaded_at, s.id
LIMIT ?;

-- name: ListExpiredSecretReports :many
-- ListExpiredSecretReports returns finished scans with secrets whose report is older
-- than the cutoff, including the last applied scan of each scan scope.
-- authz: unscoped: job: report retention
SELECT s.id, s.report_key
FROM scans s
WHERE s.contains_secrets = TRUE
  AND s.report_deleted_at IS NULL
  AND s.uploaded_at < sqlc.arg(cutoff)
  AND s.status IN ('succeeded', 'failed', 'superseded')
ORDER BY s.uploaded_at, s.id
LIMIT ?;

-- name: MarkReportDeleted :execrows
-- authz: unscoped: job: report retention
UPDATE scans
SET report_deleted_at     = sqlc.arg(deleted_at),
    report_deleted_reason = sqlc.arg(reason)
WHERE id = sqlc.arg(id) AND report_deleted_at IS NULL;

-- name: GetTokenName :one
-- The name of the caller's own API token, kept with the scan.
SELECT name
FROM api_tokens
WHERE id = ?;

-- ---------------------------------------------------------------------------
-- Assets (read only: an upload that names its asset is checked before storing)
-- ---------------------------------------------------------------------------

-- name: GetUploadAsset :one
-- authz: by Service.PrepareUpload: scan.import on the product the asset is looked up in
SELECT id, archived_at
FROM assets
WHERE product_id = ? AND type = ? AND identity_key = ?;

-- name: InsertScanCodeowners :exec
-- authz: by Upload.record: stored with the scan whose upload was authorized (scan.import on its product)
-- The CODEOWNERS file uploaded with a scan, until the scan is processed.
INSERT INTO scan_codeowners (scan_id, content) VALUES (?, ?);
