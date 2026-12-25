-- Queries of the components of versions. See internal/catalog/queries.sql
-- for the conventions (0/1 flags, visibility by all_visible and product_ids, keyset
-- pagination, authorization comments).

-- name: ListComponentIDs :many
-- The IDs of components by package key, after an upsert of the catalog.
SELECT id, package_key
FROM components
WHERE package_key IN (sqlc.slice(package_keys));

-- name: DeleteStaleVersionComponents :execrows
-- Removes the components of a scope that its latest full scan no longer lists.
-- authz: unscoped: import: the components of a scan whose upload was authorized (scan.import)
DELETE FROM version_components
WHERE version_id = ?
  AND format = ?
  AND tool = ?
  AND last_scan_id <> sqlc.arg(scan_id);

-- name: CountNewVersionComponents :one
-- The components a scan added to a scope.
-- authz: unscoped: import: the components of a scan whose upload was authorized (scan.import)
SELECT COUNT(*)
FROM version_components
WHERE version_id = ?
  AND format = ?
  AND tool = ?
  AND first_scan_id = sqlc.arg(scan_id);

-- name: SearchComponents :many
-- A page of the components whose package key, name or last name segment starts with
-- the pattern and that a version of the caller's products contains (archived versions
-- only on request), ordered by name. The counts are read for the page only
-- (CountComponentUsage), so that a broad search does not aggregate every match.
SELECT c.id, c.package_key, c.ecosystem, c.name
FROM components c
WHERE (c.package_key LIKE sqlc.arg(key_pattern) OR c.name LIKE sqlc.arg(name_pattern) OR c.short_name LIKE sqlc.arg(name_pattern))
  AND (sqlc.narg(after_name) IS NULL
       OR c.name > sqlc.narg(after_name)
       OR (c.name = sqlc.narg(after_name) AND c.id > sqlc.arg(after_id)))
  AND EXISTS (SELECT 1
              FROM version_components vc
                       JOIN versions v ON v.id = vc.version_id
              WHERE vc.component_id = c.id
                AND (CAST(sqlc.arg(all_visible) AS SIGNED) = 1 OR vc.product_id IN (sqlc.slice(product_ids)))
                AND (CAST(sqlc.arg(include_archived) AS SIGNED) = 1 OR v.state <> 'archived'))
ORDER BY c.name, c.id
LIMIT ?;

-- name: CountComponentUsage :many
-- How many component versions, products and versions of the caller's products contain
-- each of the components of a search page.
SELECT vc.component_id,
       COUNT(DISTINCT vc.component_version) AS component_versions,
       COUNT(DISTINCT vc.product_id)        AS products,
       COUNT(DISTINCT vc.version_id)        AS versions
FROM version_components vc
         JOIN versions v ON v.id = vc.version_id
WHERE vc.component_id IN (sqlc.slice(component_ids))
  AND (CAST(sqlc.arg(all_visible) AS SIGNED) = 1 OR vc.product_id IN (sqlc.slice(product_ids)))
  AND (CAST(sqlc.arg(include_archived) AS SIGNED) = 1 OR v.state <> 'archived')
GROUP BY vc.component_id;

-- name: GetComponent :one
-- A component of the catalog. Whether the caller may see it is decided by
-- CountComponentVersions: a component no visible version contains is not found.
SELECT id, package_key, ecosystem, name
FROM components
WHERE id = ?;

-- name: CountComponentVersions :one
-- How many versions of the caller's products contain the component.
SELECT COUNT(*)
FROM version_components vc
         JOIN versions v ON v.id = vc.version_id
WHERE vc.component_id = ?
  AND (CAST(sqlc.arg(all_visible) AS SIGNED) = 1 OR vc.product_id IN (sqlc.slice(product_ids)))
  AND (CAST(sqlc.arg(include_archived) AS SIGNED) = 1 OR v.state <> 'archived');

-- name: ListComponentContainers :many
-- The versions of the caller's products that contain a component, optionally of one
-- component version, in the order they were recorded (keyset on the row ID).
SELECT vc.id, vc.component_version, vc.package_url, vc.dependency, vc.licenses, vc.format, vc.tool,
       vc.version_id, v.name AS version_name, v.state AS version_state,
       vc.asset_id, a.type AS asset_type, a.name AS asset_name,
       vc.product_id, p.slug AS product_slug, p.name AS product_name,
       vc.last_scan_id
FROM version_components vc
         JOIN versions v ON v.id = vc.version_id
         JOIN assets a ON a.id = vc.asset_id
         JOIN products p ON p.id = vc.product_id
WHERE vc.component_id = ?
  AND (sqlc.narg(component_version) IS NULL OR vc.component_version = sqlc.narg(component_version))
  AND (CAST(sqlc.arg(all_visible) AS SIGNED) = 1 OR vc.product_id IN (sqlc.slice(product_ids)))
  AND (CAST(sqlc.arg(include_archived) AS SIGNED) = 1 OR v.state <> 'archived')
  AND vc.id > sqlc.arg(after_id)
ORDER BY vc.id
LIMIT ?;

-- name: ListComponentVersionCounts :many
-- The component versions of a component in the caller's products, with how many
-- versions contain each.
SELECT vc.component_version, COUNT(DISTINCT vc.version_id) AS versions
FROM version_components vc
         JOIN versions v ON v.id = vc.version_id
WHERE vc.component_id = ?
  AND (CAST(sqlc.arg(all_visible) AS SIGNED) = 1 OR vc.product_id IN (sqlc.slice(product_ids)))
  AND (CAST(sqlc.arg(include_archived) AS SIGNED) = 1 OR v.state <> 'archived')
GROUP BY vc.component_version
ORDER BY vc.component_version
LIMIT 1000;

-- name: ListVersionComponents :many
-- The components of a version, ordered by name and component version.
-- authz: by Service.authorizeVersion: finding.view (and finding.export to export) on the version's product
SELECT vc.id, vc.component_id, c.package_key, c.ecosystem, c.name, vc.component_version, vc.package_url,
       vc.dependency, vc.licenses, vc.format, vc.tool, vc.first_scan_id, vc.last_scan_id
FROM version_components vc
         JOIN components c ON c.id = vc.component_id
WHERE vc.version_id = ?
  AND (sqlc.narg(after_name) IS NULL
       OR c.name > sqlc.narg(after_name)
       OR (c.name = sqlc.narg(after_name) AND vc.id > sqlc.arg(after_id)))
ORDER BY c.name, vc.id
LIMIT ?;

-- name: ListProductIDsOfTeams :many
-- The component view filters by product: team scopes are resolved first.
-- authz: by Service.visibleProducts: the products of the caller's team scopes
SELECT id
FROM products
WHERE team_id IN (sqlc.slice(team_ids))
ORDER BY id;
