-- Assignment rules: the rules of a product, the CODEOWNERS files of its
-- assets and the last application of the rules.

-- name: GetProduct :one
-- authz: by Service.product: the product is read to authorize the caller on it
SELECT id, team_id, name, archived_at FROM products WHERE id = ?;

-- name: LockProduct :one
-- authz: by Service.product: locked after the caller was authorized on it
SELECT id, team_id, archived_at FROM products WHERE id = ? FOR UPDATE;

-- name: GetProductTeam :one
-- authz: unscoped: job: the team of a product whose rules are applied (import or assign.apply)
SELECT team_id FROM products WHERE id = ?;

-- name: ListRules :many
-- authz: by Service.product
SELECT r.id, r.position, r.pattern, r.asset_id, COALESCE(a.name, '') AS asset_name, COALESCE(a.type, '') AS asset_type,
       r.assignee_id, u.username AS assignee_username, u.display_name AS assignee_display_name,
       u.disabled_at AS assignee_disabled_at, r.created_at
FROM assignment_rules r
         JOIN users u ON u.id = r.assignee_id
         LEFT JOIN assets a ON a.id = r.asset_id
WHERE r.product_id = ?
ORDER BY r.position;

-- name: ListRulesForMatching :many
-- authz: unscoped: job: the rules of the product of an import or of assign.apply
SELECT position, pattern, asset_id, assignee_id
FROM assignment_rules
WHERE product_id = ?
ORDER BY position;

-- name: DeleteRules :exec
-- authz: by Service.product
DELETE FROM assignment_rules WHERE product_id = ?;

-- name: InsertRule :exec
-- authz: by Service.product
INSERT INTO assignment_rules (product_id, position, pattern, asset_id, assignee_id, created_at, created_by)
VALUES (?, ?, ?, ?, ?, ?, ?);

-- name: ListProductAssets :many
-- authz: by Service.product: the assets that rules of the product may name
SELECT id, archived_at FROM assets WHERE product_id = ? AND id IN (sqlc.slice(ids));

-- name: GetProductAsset :one
-- authz: by Service.product
SELECT id FROM assets WHERE product_id = ? AND id = ?;

-- name: ListCodeowners :many
-- authz: by Service.product
SELECT c.asset_id, a.name AS asset_name, a.type AS asset_type, c.scan_id, c.uploaded_at, c.content
FROM asset_codeowners c
         JOIN assets a ON a.id = c.asset_id
WHERE a.product_id = ?
ORDER BY a.name, a.id;

-- name: GetAssetCodeowners :one
-- authz: unscoped: job: the CODEOWNERS file of an asset of the product whose rules are applied
SELECT content FROM asset_codeowners WHERE asset_id = ?;

-- name: GetScanCodeowners :one
-- authz: unscoped: import: the CODEOWNERS file uploaded with a scan whose upload was authorized (scan.import on its product)
SELECT content FROM scan_codeowners WHERE scan_id = ?;

-- name: AdoptCodeowners :exec
-- authz: unscoped: import: the CODEOWNERS file of a scan becomes the file of an asset the scan was applied to, unless a later scan brought one
INSERT INTO asset_codeowners (asset_id, scan_id, uploaded_at, content)
VALUES (sqlc.arg(asset_id), sqlc.arg(scan_id), sqlc.arg(uploaded_at), sqlc.arg(content))
ON DUPLICATE KEY UPDATE
    content     = IF(asset_codeowners.uploaded_at <= VALUES(uploaded_at), VALUES(content), asset_codeowners.content),
    scan_id     = IF(asset_codeowners.uploaded_at <= VALUES(uploaded_at), VALUES(scan_id), asset_codeowners.scan_id),
    uploaded_at = GREATEST(asset_codeowners.uploaded_at, VALUES(uploaded_at));

-- name: DeleteScanCodeowners :exec
-- authz: unscoped: import: the scan was processed
DELETE FROM scan_codeowners WHERE scan_id = ?;

-- name: DeleteAssetCodeowners :execrows
-- authz: by Service.product
DELETE FROM asset_codeowners WHERE asset_id = ?;

-- name: GetPersonByUsername :one
-- People only; whether they may be assigned is decided by finding.People.
SELECT id FROM users WHERE username = ? AND kind = 'human';

-- name: GetPersonByEmail :one
SELECT id FROM users WHERE email = ? AND kind = 'human';

-- name: GetRun :one
-- authz: by Service.product
SELECT r.state, r.requested_by, COALESCE(u.username, '') AS requested_by_username,
       COALESCE(u.display_name, '') AS requested_by_display_name, r.requested_at, r.finished_at,
       r.examined, r.assigned, r.skipped
FROM assignment_runs r
         LEFT JOIN users u ON u.id = r.requested_by
WHERE r.product_id = ?;

-- name: GetRunStateForUpdate :one
-- authz: by Service.product
SELECT state FROM assignment_runs WHERE product_id = ? FOR UPDATE;

-- name: UpsertQueuedRun :exec
-- authz: by Service.product
INSERT INTO assignment_runs (product_id, state, requested_by, requested_at, finished_at, examined, assigned, skipped)
VALUES (sqlc.arg(product_id), 'queued', sqlc.arg(requested_by), sqlc.arg(requested_at), NULL, 0, 0, JSON_OBJECT())
ON DUPLICATE KEY UPDATE state = 'queued', requested_by = VALUES(requested_by), requested_at = VALUES(requested_at),
                        finished_at = NULL, examined = 0, assigned = 0, skipped = JSON_OBJECT();

-- name: StartRun :exec
-- authz: unscoped: job: assign.apply of the product
UPDATE assignment_runs SET state = 'running', examined = 0, assigned = 0, skipped = JSON_OBJECT() WHERE product_id = ?;

-- name: UpdateRunProgress :exec
-- authz: unscoped: job: assign.apply of the product
UPDATE assignment_runs SET examined = ?, assigned = ?, skipped = ? WHERE product_id = ?;

-- name: FinishRun :exec
-- authz: unscoped: job: assign.apply of the product
UPDATE assignment_runs SET state = ?, finished_at = ? WHERE product_id = ?;

-- name: ListUsersByID :many
SELECT id, username, display_name, disabled_at FROM users WHERE id IN (sqlc.slice(ids));
