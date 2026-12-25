-- name: GetPolicy :one
-- GetPolicy returns the instance risk policy. The document is read as text, empty until
-- it is set (NULL).
SELECT CAST(COALESCE(rp.document, '') AS CHAR) AS document, rp.revision, rp.updated_by, rp.updated_at,
       COALESCE(u.username, '')     AS updated_by_username,
       COALESCE(u.display_name, '') AS updated_by_display_name,
       u.disabled_at                AS updated_by_disabled_at
FROM risk_policy rp
         LEFT JOIN users u ON u.id = rp.updated_by
WHERE rp.id = 1;

-- name: GetPolicyForShare :one
-- GetPolicyForShare reads the policy that scores are computed with. The share lock
-- makes a policy change wait for the transactions that score with the old policy, so
-- that its recompute requests come after them.
SELECT CAST(COALESCE(document, '') AS CHAR) AS document
FROM risk_policy
WHERE id = 1
    FOR SHARE;

-- name: GetPolicyForUpdate :one
SELECT CAST(COALESCE(document, '') AS CHAR) AS document, revision
FROM risk_policy
WHERE id = 1
    FOR UPDATE;

-- name: UpdatePolicy :exec
UPDATE risk_policy
SET schema_version = ?,
    document       = ?,
    revision       = revision + 1,
    updated_by     = ?,
    updated_at     = ?
WHERE id = 1;

-- name: ExistingTags :many
-- ExistingTags returns which of the named tags exist, share-locked against their
-- deletion (catalog.DeleteTag refuses tags the policy weighs).
SELECT name
FROM tags
WHERE name IN (sqlc.slice(names))
    FOR SHARE;

-- name: TagIDs :many
-- TagIDs returns the IDs of the named tags.
SELECT id, name
FROM tags
WHERE name IN (sqlc.slice(names));

-- name: RequestRecompute :exec
-- RequestRecompute asks the risk.recompute job to score a product's findings again.
-- authz: by RequestRecompute: in the transaction of an authorized change of the product or its assets (catalog.Service.UpdateProduct, UpdateAsset)
INSERT INTO risk_recompute (product_id, requested_at)
VALUES (sqlc.arg(product_id), sqlc.arg(requested_at))
ON DUPLICATE KEY UPDATE generation = generation + 1, requested_at = sqlc.arg(requested_at);

-- name: RequestRecomputeAll :exec
-- RequestRecomputeAll asks the risk.recompute job to score every product's findings
-- again, after a policy change.
-- authz: by Service.SetPolicy: risk_policy.manage in the global scope
INSERT INTO risk_recompute (product_id, requested_at)
SELECT id, sqlc.arg(requested_at)
FROM products
ON DUPLICATE KEY UPDATE generation = generation + 1, requested_at = sqlc.arg(requested_at);

-- name: ListRecompute :many
-- authz: unscoped: job: risk.recompute
SELECT product_id, generation
FROM risk_recompute
ORDER BY requested_at, product_id
LIMIT ?;

-- name: ProductPending :one
-- ProductPending reports whether a product's findings wait to be scored again.
-- authz: by finding.Service.Gate: scan.view and finding.view on the gated scan's product
SELECT EXISTS (SELECT 1 FROM risk_recompute WHERE product_id = ?) AS pending;

-- name: CountRecompute :one
-- CountRecompute returns the number of products waiting for the job.
-- authz: by Load: a count without product data, read with the policy
SELECT COUNT(*)
FROM risk_recompute;

-- name: FinishRecompute :exec
-- FinishRecompute removes a request unless a newer one arrived meanwhile.
-- authz: unscoped: job: risk.recompute
DELETE FROM risk_recompute
WHERE product_id = ? AND generation = ?;

-- name: ListProductFindingIDs :many
-- authz: unscoped: job: risk.recompute
SELECT id
FROM findings
WHERE product_id = sqlc.arg(product_id)
  AND id > sqlc.arg(after_id)
ORDER BY id
LIMIT ?;

-- name: LockFindings :many
-- LockFindings locks findings in ID order, like imports and triage.
-- authz: unscoped: job: risk.recompute
SELECT id
FROM findings
WHERE id IN (sqlc.slice(ids))
ORDER BY id
    FOR UPDATE;

-- name: LockContext :many
-- LockContext share-locks the findings, their assets and products before they are
-- scored: a change of an asset's or product's context then waits for the scoring
-- transaction, and its recompute request sees the findings it scored.
-- authz: by Rescore: in the transaction of an import, a triage change, an intelligence load or the risk.recompute job, on the findings they change
SELECT f.id
FROM findings f
         JOIN assets a ON a.id = f.asset_id
         JOIN products p ON p.id = a.product_id
WHERE f.id IN (sqlc.slice(ids))
ORDER BY f.id
    FOR SHARE OF f, a, p;

-- name: RecordChange :exec
-- RecordChange marks a product's dashboard numbers as changed (the bands).
-- authz: unscoped: job: risk.recompute
INSERT INTO metrics_changes (product_id)
VALUES (?);
