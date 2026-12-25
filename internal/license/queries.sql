-- name: GetPolicy :one
-- GetPolicy returns the instance license policy and what was last evaluated.
-- The documents are read as text, empty until they are set (NULL).
SELECT lp.schema_version, CAST(COALESCE(lp.document, '') AS CHAR) AS document, lp.revision, lp.updated_by, lp.updated_at,
       lp.evaluated_revision, CAST(COALESCE(lp.evaluated_document, '') AS CHAR) AS evaluated_document, lp.evaluated_normalizer, lp.evaluated_at,
       COALESCE(u.username, '')     AS updated_by_username,
       COALESCE(u.display_name, '') AS updated_by_display_name,
       u.disabled_at                AS updated_by_disabled_at
FROM license_policy lp
         LEFT JOIN users u ON u.id = lp.updated_by
WHERE lp.id = 1;

-- name: GetPolicyForUpdate :one
SELECT CAST(COALESCE(document, '') AS CHAR) AS document, revision
FROM license_policy
WHERE id = 1
    FOR UPDATE;

-- name: UpdatePolicy :exec
UPDATE license_policy
SET schema_version = ?,
    document       = ?,
    revision       = revision + 1,
    updated_by     = ?,
    updated_at     = ?
WHERE id = 1;

-- name: SetEvaluated :exec
-- SetEvaluated records the policy the license.reevaluate job applied.
UPDATE license_policy
SET evaluated_revision   = ?,
    evaluated_document   = ?,
    evaluated_normalizer = ?,
    evaluated_at         = ?
WHERE id = 1;

-- name: ListLicenseTexts :many
-- ListLicenseTexts reads the licenses of version components in ID order, a chunk at
-- a time, to find the scopes a policy change affects.
-- authz: unscoped: job: license.reevaluate
SELECT id, version_id, format, tool, licenses
FROM version_components
WHERE id > ?
ORDER BY id
LIMIT ?;

-- name: ListScopesWithLicenseFindings :many
-- ListScopesWithLicenseFindings returns the scopes that report license findings, for
-- a full re-evaluation.
-- authz: unscoped: job: license.reevaluate
SELECT DISTINCT ss.version_id, ss.format, ss.tool
FROM finding_sources fs
         JOIN occurrence_sources os ON os.source_id = fs.id AND os.present = TRUE
         JOIN scan_scopes ss ON ss.id = os.scope_id
WHERE fs.kind = 'license';

-- name: GetVersionTarget :one
-- GetVersionTarget returns the asset, product and state of a version.
-- authz: unscoped: job: license.reevaluate
SELECT v.id, v.asset_id, a.product_id, v.state
FROM versions v
         JOIN assets a ON a.id = v.asset_id
WHERE v.id = ?;

-- name: ListScopeComponents :many
-- ListScopeComponents returns the components of a version in one scope.
-- authz: unscoped: job: license.reevaluate
SELECT c.package_key, c.ecosystem, c.name, vc.component_version, vc.package_url, vc.dependency, vc.licenses
FROM version_components vc
         JOIN components c ON c.id = vc.component_id
WHERE vc.version_id = ?
  AND vc.format = ?
  AND vc.tool = ?
ORDER BY c.package_key, vc.component_version;
