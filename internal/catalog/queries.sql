-- Queries of the catalog: teams, products, assets and versions.
--
-- Conventions (sqlc cannot type bare boolean parameters for MySQL):
-- - Boolean flags are passed as 0/1 and written CAST(sqlc.arg(x) AS SIGNED) = 1.
-- - Optional filters use sqlc.narg: NULL means "no filter".
-- - Lists use keyset pagination on (name, id): the first page passes a NULL
--   after_name, later pages the name and ID of the last row of the previous page.
-- - Visibility: all_visible = 1 lists everything; otherwise only rows in the given
--   teams or products (the scope of the caller's role assignments, see internal/authz).
--   An empty slice expands to IN (NULL), which matches nothing.
-- - Archived: a row counts as archived if it or any ancestor is archived.
-- - Authorization: a query on a team- or product-bound table either takes
--   the caller's scope (all_visible with team_ids/product_ids) or says what authorizes
--   its rows: "-- authz: by <query or function>" or
--   "-- authz: unscoped: job|import|cli|admin|login: <reason>". The convention is checked by
--   internal/platform/database/queryauthz_test.go.

-- ---------------------------------------------------------------------------
-- Teams
-- ---------------------------------------------------------------------------

-- name: ListTeams :many
-- ListTeams also lists the teams of products in the caller's scope, so that
-- product-scoped users can see which team owns their products.
SELECT t.id, t.slug, t.name, t.description, t.archived_at, t.created_at, t.updated_at
FROM teams t
WHERE (CAST(sqlc.arg(include_archived) AS SIGNED) = 1 OR t.archived_at IS NULL)
  AND (CAST(sqlc.arg(all_visible) AS SIGNED) = 1
       OR t.id IN (sqlc.slice(team_ids))
       OR EXISTS (SELECT 1 FROM products vp WHERE vp.team_id = t.id AND vp.id IN (sqlc.slice(product_ids))))
  AND t.name LIKE sqlc.arg(name_pattern)
  AND (sqlc.narg(after_name) IS NULL
       OR t.name > sqlc.narg(after_name)
       OR (t.name = sqlc.narg(after_name) AND t.id > sqlc.arg(after_id)))
ORDER BY t.name, t.id
LIMIT ?;

-- name: GetTeam :one
-- authz: by Service.canView: on the returned team; re-reads after a change are covered by that change
SELECT id, slug, name, description, archived_at, created_at, updated_at
FROM teams
WHERE id = ?;

-- name: GetTeamForUpdate :one
-- GetTeamForUpdate reads a team and locks it until the end of the transaction.
-- authz: by Service.canChange: team.manage on the locked team before it is used
SELECT id, slug, name, description, archived_at, created_at, updated_at
FROM teams
WHERE id = ?
FOR UPDATE;

-- name: GetTeamForShare :one
-- GetTeamForShare reads a team and prevents concurrent changes to it (e.g. archiving)
-- until the end of the transaction, while a child is created.
-- authz: by Service.lockTeamForChild: catalog.manage on the team before a product is added or moved to it
SELECT id, slug, name, description, archived_at, created_at, updated_at
FROM teams
WHERE id = ?
FOR SHARE;

-- name: CreateTeam :execlastid
-- authz: by Service.CreateTeam: team.create in the global scope
INSERT INTO teams (slug, name, description)
VALUES (?, ?, ?);

-- name: ListProductIDsOfTeam :many
-- authz: by GetTeamForUpdate
SELECT id
FROM products
WHERE team_id = ?
ORDER BY id;

-- name: LockProducts :many
-- LockProducts locks products by ID, without a gap that would stop new ones.
-- authz: by GetTeamForUpdate
SELECT id
FROM products
WHERE id IN (sqlc.slice('ids'))
ORDER BY id
FOR SHARE;

-- name: UpdateTeam :execrows
-- authz: by GetTeamForUpdate
UPDATE teams
SET slug = ?, name = ?, description = ?, archived_at = ?
WHERE id = ?;

-- name: DeleteTeamRoleAssignments :execrows
-- DeleteTeamRoleAssignments removes the role assignments on a team before the team
-- is deleted. Assignments are access configuration of the team, not content, so
-- they do not keep an otherwise empty team from being deleted.
-- authz: by GetTeamForUpdate
DELETE FROM role_assignments
WHERE team_id = ?;

-- name: DeleteTeamGroupMappings :execrows
-- DeleteTeamGroupMappings removes the SSO group mappings to the team
-- before the team is deleted, like its role assignments.
DELETE FROM oidc_group_mappings
WHERE team_id = ?;

-- name: DeleteTeamSavedFilters :execrows
-- DeleteTeamSavedFilters removes the team's shared saved filters before
-- the team is deleted: like role assignments, they are configuration, not content.
-- authz: by GetTeamForUpdate
DELETE FROM saved_filters
WHERE team_id = ?;

-- name: DeleteTeam :execrows
-- authz: by GetTeamForUpdate
DELETE FROM teams
WHERE id = ?;

-- ---------------------------------------------------------------------------
-- Products
-- ---------------------------------------------------------------------------

-- name: ListProducts :many
SELECT p.id, p.team_id, t.slug AS team_slug, t.name AS team_name, t.archived_at AS team_archived_at,
       p.slug, p.name, p.description, p.criticality, p.auto_create_assets, p.report_quota, p.archive_branch_days, p.archive_release_days, p.archived_at, p.created_at,
       p.updated_at
FROM products p
         JOIN teams t ON t.id = p.team_id
WHERE (CAST(sqlc.arg(include_archived) AS SIGNED) = 1 OR (p.archived_at IS NULL AND t.archived_at IS NULL))
  AND (CAST(sqlc.arg(all_visible) AS SIGNED) = 1
       OR p.team_id IN (sqlc.slice(team_ids))
       OR p.id IN (sqlc.slice(product_ids)))
  AND (sqlc.narg(team_id) IS NULL OR p.team_id = sqlc.narg(team_id))
  AND (CAST(sqlc.arg(any_tag) AS SIGNED) = 1
       OR EXISTS (SELECT 1 FROM product_tags pt WHERE pt.product_id = p.id AND pt.tag_id IN (sqlc.slice(tag_ids))))
  AND p.name LIKE sqlc.arg(name_pattern)
  AND (sqlc.narg(after_name) IS NULL
       OR p.name > sqlc.narg(after_name)
       OR (p.name = sqlc.narg(after_name) AND p.id > sqlc.arg(after_id)))
ORDER BY p.name, p.id
LIMIT ?;

-- name: GetProduct :one
-- authz: by Service.canView: on the returned product; re-reads after a change are covered by that change
SELECT p.id, p.team_id, t.slug AS team_slug, t.name AS team_name, t.archived_at AS team_archived_at,
       p.slug, p.name, p.description, p.criticality, p.auto_create_assets, p.report_quota, p.archive_branch_days, p.archive_release_days, p.archived_at, p.created_at,
       p.updated_at
FROM products p
         JOIN teams t ON t.id = p.team_id
WHERE p.id = ?;

-- name: GetProductForUpdate :one
-- GetProductForUpdate reads a product and locks it and its team until the end of
-- the transaction.
-- authz: by Service.canChange: catalog.manage on the locked product before it is used
SELECT p.id, p.team_id, t.slug AS team_slug, t.name AS team_name, t.archived_at AS team_archived_at,
       p.slug, p.name, p.description, p.criticality, p.auto_create_assets, p.report_quota, p.archive_branch_days, p.archive_release_days, p.archived_at, p.created_at,
       p.updated_at
FROM products p
         JOIN teams t ON t.id = p.team_id
WHERE p.id = ?
FOR UPDATE;

-- name: GetProductForShare :one
-- GetProductForShare reads a product and prevents concurrent changes to it and its
-- team until the end of the transaction, while a child is created.
-- authz: by Service.lockProductForChild: catalog.manage before an asset is added; ResolveImportTarget runs for an upload authorized with scan.import
SELECT p.id, p.team_id, t.slug AS team_slug, t.name AS team_name, t.archived_at AS team_archived_at,
       p.slug, p.name, p.description, p.criticality, p.auto_create_assets, p.report_quota, p.archive_branch_days, p.archive_release_days, p.archived_at, p.created_at,
       p.updated_at
FROM products p
         JOIN teams t ON t.id = p.team_id
WHERE p.id = ?
FOR SHARE;

-- name: CreateProduct :execlastid
-- authz: by GetTeamForShare
INSERT INTO products (team_id, slug, name, description, criticality, auto_create_assets)
VALUES (?, ?, ?, ?, ?, ?);

-- name: UpdateProduct :execrows
-- authz: by GetProductForUpdate
UPDATE products
SET team_id = ?, slug = ?, name = ?, description = ?, criticality = ?, auto_create_assets = ?, report_quota = ?,
    archived_at = ?
WHERE id = ?;

-- name: GetProductReportUsage :one
-- GetProductReportUsage returns the bytes the product keeps in storage: its reports
-- that retention has not deleted yet and its attachments whose files
-- exist. The importer and the attachment package sum the same parts.
-- authz: by GetProduct: computed only for a product the caller sees
SELECT CAST((SELECT COALESCE(SUM(s.report_size), 0) FROM scans s
             WHERE s.product_id = sqlc.arg(product_id) AND s.report_deleted_at IS NULL) AS SIGNED) AS reports,
       CAST((SELECT COALESCE(SUM(a.size), 0) FROM attachments a
             WHERE a.product_id = sqlc.arg(product_id_of_attachments) AND a.storage_key IS NOT NULL) AS SIGNED) AS attachments;

-- name: DeleteProductRoleAssignments :execrows
-- DeleteProductRoleAssignments removes the role assignments on a product before the
-- product is deleted (see DeleteTeamRoleAssignments).
-- authz: by GetProductForUpdate
DELETE FROM role_assignments
WHERE product_id = ?;

-- name: DeleteProductGroupMappings :execrows
-- DeleteProductGroupMappings removes the SSO group mappings to the product
-- before the product is deleted, like its role assignments.
DELETE FROM oidc_group_mappings
WHERE product_id = ?;

-- name: DeleteProductTriagePolicy :execrows
-- DeleteProductTriagePolicy removes the triage approval policy of a product before
-- the product is deleted; the product then needs no policy any more.
-- authz: by GetProductForUpdate
DELETE FROM triage_policies
WHERE product_id = ?;

-- name: DeleteProductSLAPolicy :execrows
-- DeleteProductSLAPolicy removes the SLA policy of a product before the product is
-- deleted.
-- authz: by GetProductForUpdate
DELETE FROM sla_policies
WHERE product_id = ?;

-- name: RequestSLARecompute :exec
-- RequestSLARecompute asks the sla.recompute job to recompute the SLA days and counts
-- of a product's findings: after a change of the product's or an asset's
-- criticality, of a version's state, or when the product or an asset is archived or
-- restored.
-- authz: by GetProductForUpdate: or by the asset or version lock of the authorized change
INSERT INTO sla_recompute (product_id, requested_at)
VALUES (sqlc.arg(product_id), sqlc.arg(requested_at))
ON DUPLICATE KEY UPDATE generation = generation + 1, requested_at = sqlc.arg(requested_at);

-- name: RequestSLARecomputeOfTeam :exec
-- RequestSLARecomputeOfTeam is RequestSLARecompute for every product of a team that is
-- archived or restored.
-- authz: by GetTeamForUpdate
INSERT INTO sla_recompute (product_id, requested_at)
SELECT p.id, sqlc.arg(requested_at)
FROM products p
WHERE p.team_id = sqlc.arg(team_id)
ON DUPLICATE KEY UPDATE generation = generation + 1, requested_at = sqlc.arg(requested_at);

-- name: CountFindingsOfAsset :one
-- CountFindingsOfAsset counts the findings of an asset that count for SLAs and
-- dashboards, and the overdue ones of them: what archiving the asset takes out.
-- authz: by Service.countAssetArchiving: catalog.manage is checked first
SELECT COUNT(*)                                                   AS findings,
       CAST(COALESCE(SUM(f.sla_due_at <= sqlc.arg(now)), 0) AS SIGNED) AS overdue
FROM findings f
WHERE f.asset_id = sqlc.arg(asset_id)
  AND f.counted_active_count > 0;

-- name: CountFindingsOfProduct :one
-- CountFindingsOfProduct is CountFindingsOfAsset for a product. Findings of archived
-- assets no longer count, also while their recount is pending.
-- authz: by Service.countProductArchiving: catalog.manage is checked first
SELECT COUNT(*)                                                   AS findings,
       CAST(COALESCE(SUM(f.sla_due_at <= sqlc.arg(now)), 0) AS SIGNED) AS overdue
FROM findings f
         JOIN assets a ON a.id = f.asset_id
WHERE f.product_id = sqlc.arg(product_id)
  AND f.counted_active_count > 0
  AND a.archived_at IS NULL;

-- name: CountFindingsOfTeam :one
-- CountFindingsOfTeam is CountFindingsOfProduct for the products of a team.
-- authz: by Service.countTeamArchiving: team.manage is checked first
SELECT COUNT(*)                                                   AS findings,
       CAST(COALESCE(SUM(f.sla_due_at <= sqlc.arg(now)), 0) AS SIGNED) AS overdue
FROM products p
         JOIN findings f ON f.product_id = p.id
         JOIN assets a ON a.id = f.asset_id
WHERE p.team_id = sqlc.arg(team_id)
  AND p.archived_at IS NULL
  AND f.counted_active_count > 0
  AND a.archived_at IS NULL;

-- name: DeleteProduct :execrows
-- authz: by GetProductForUpdate
DELETE FROM products
WHERE id = ?;

-- ---------------------------------------------------------------------------
-- Assets
-- ---------------------------------------------------------------------------

-- name: ListAssets :many
SELECT a.id, a.product_id, p.slug AS product_slug, p.name AS product_name,
       p.criticality AS product_criticality, p.archived_at AS product_archived_at,
       p.team_id, t.slug AS team_slug, t.name AS team_name, t.archived_at AS team_archived_at,
       a.type, a.name, a.identity_key, a.environment, a.exposure, a.criticality,
       a.default_version_id, v.name AS default_version_name,
       a.archived_at, a.created_at, a.updated_at
FROM assets a
         JOIN products p ON p.id = a.product_id
         JOIN teams t ON t.id = p.team_id
         LEFT JOIN versions v ON v.id = a.default_version_id
WHERE (CAST(sqlc.arg(include_archived) AS SIGNED) = 1
       OR (a.archived_at IS NULL AND p.archived_at IS NULL AND t.archived_at IS NULL))
  AND (CAST(sqlc.arg(all_visible) AS SIGNED) = 1
       OR p.team_id IN (sqlc.slice(team_ids))
       OR a.product_id IN (sqlc.slice(product_ids)))
  AND (sqlc.narg(product_id) IS NULL OR a.product_id = sqlc.narg(product_id))
  AND (sqlc.narg(asset_type) IS NULL OR a.type = sqlc.narg(asset_type))
  -- The effective tags: the asset's own and its product's.
  AND (CAST(sqlc.arg(any_tag) AS SIGNED) = 1
       OR EXISTS (SELECT 1 FROM asset_tags at WHERE at.asset_id = a.id AND at.tag_id IN (sqlc.slice(tag_ids)))
       OR EXISTS (SELECT 1 FROM product_tags pt WHERE pt.product_id = a.product_id AND pt.tag_id IN (sqlc.slice(product_tag_ids))))
  AND (a.name LIKE sqlc.arg(name_pattern) OR a.identity_key LIKE sqlc.arg(identity_pattern))
  AND (sqlc.narg(after_name) IS NULL
       OR a.name > sqlc.narg(after_name)
       OR (a.name = sqlc.narg(after_name) AND a.id > sqlc.arg(after_id)))
ORDER BY a.name, a.id
LIMIT ?;

-- name: GetAsset :one
-- authz: by Service.canView: on the returned asset; re-reads after a change are covered by that change
SELECT a.id, a.product_id, p.slug AS product_slug, p.name AS product_name,
       p.criticality AS product_criticality, p.archived_at AS product_archived_at,
       p.team_id, t.slug AS team_slug, t.name AS team_name, t.archived_at AS team_archived_at,
       a.type, a.name, a.identity_key, a.environment, a.exposure, a.criticality,
       a.default_version_id, v.name AS default_version_name,
       a.archived_at, a.created_at, a.updated_at
FROM assets a
         JOIN products p ON p.id = a.product_id
         JOIN teams t ON t.id = p.team_id
         LEFT JOIN versions v ON v.id = a.default_version_id
WHERE a.id = ?;

-- name: GetAssetForUpdate :one
-- GetAssetForUpdate reads an asset and locks it, its product, team and default
-- version until the end of the transaction.
-- authz: by Service.canChange: catalog.manage on the locked asset before it is used
SELECT a.id, a.product_id, p.slug AS product_slug, p.name AS product_name,
       p.criticality AS product_criticality, p.archived_at AS product_archived_at,
       p.team_id, t.slug AS team_slug, t.name AS team_name, t.archived_at AS team_archived_at,
       a.type, a.name, a.identity_key, a.environment, a.exposure, a.criticality,
       a.default_version_id, v.name AS default_version_name,
       a.archived_at, a.created_at, a.updated_at
FROM assets a
         JOIN products p ON p.id = a.product_id
         JOIN teams t ON t.id = p.team_id
         LEFT JOIN versions v ON v.id = a.default_version_id
WHERE a.id = ?
FOR UPDATE;

-- name: CreateAsset :execlastid
-- authz: by GetProductForShare
INSERT INTO assets (product_id, type, name, identity_key, environment, exposure, criticality)
VALUES (?, ?, ?, ?, ?, ?, ?);

-- name: CountProductAssets :one
-- CountProductAssets counts the assets of a product, archived ones included, while the
-- product's asset lock is held (catalog.max_assets_per_product).
-- authz: by GetProductForShare: catalog.manage, or an import authorized with scan.import
SELECT COUNT(*)
FROM assets
WHERE product_id = ?;

-- name: UpdateAsset :execrows
-- authz: by GetAssetForUpdate: or the asset created in the same transaction
UPDATE assets
SET name = ?, identity_key = ?, environment = ?, exposure = ?, criticality = ?,
    default_version_id = ?, archived_at = ?
WHERE id = ?;

-- name: DeleteAssetVersions :execrows
-- DeleteAssetVersions deletes all versions of an asset whose default version has
-- been cleared, as part of deleting the asset.
-- authz: by GetAssetForUpdate
DELETE FROM versions
WHERE asset_id = ?;

-- name: DeleteAsset :execrows
-- authz: by GetAssetForUpdate
DELETE FROM assets
WHERE id = ?;

-- ---------------------------------------------------------------------------
-- Versions
-- ---------------------------------------------------------------------------

-- name: ListVersions :many
-- authz: by Service.GetAsset: the caller sees the asset whose versions are listed
SELECT v.id, v.asset_id, v.name, v.kind, v.state, v.last_scan_at, v.archived_automatically, v.created_at, v.updated_at,
       CAST(v.id = COALESCE(a.default_version_id, 0) AS SIGNED) AS is_default
FROM versions v
         JOIN assets a ON a.id = v.asset_id
WHERE v.asset_id = sqlc.arg(asset_id)
  AND v.state IN (sqlc.slice(states))
  AND v.name LIKE sqlc.arg(name_pattern)
  AND (sqlc.narg(after_name) IS NULL
       OR v.name > sqlc.narg(after_name)
       OR (v.name = sqlc.narg(after_name) AND v.id > sqlc.arg(after_id)))
ORDER BY v.name, v.id
LIMIT ?;

-- name: GetVersion :one
-- authz: by Service.GetAsset: the caller sees the version's asset (GetVersion) or may change it (lockAssetForVersionChange)
SELECT v.id, v.asset_id, v.name, v.kind, v.state, v.last_scan_at, v.archived_automatically, v.created_at, v.updated_at,
       CAST(v.id = COALESCE(a.default_version_id, 0) AS SIGNED) AS is_default
FROM versions v
         JOIN assets a ON a.id = v.asset_id
WHERE v.id = ?;

-- name: GetVersionForUpdate :one
-- GetVersionForUpdate reads a version and locks it and its asset until the end of
-- the transaction.
-- authz: by GetAssetForUpdate: the asset is locked and authorized first; a version of another asset is rejected
SELECT v.id, v.asset_id, v.name, v.kind, v.state, v.last_scan_at, v.archived_automatically, v.created_at, v.updated_at,
       CAST(v.id = COALESCE(a.default_version_id, 0) AS SIGNED) AS is_default
FROM versions v
         JOIN assets a ON a.id = v.asset_id
WHERE v.id = ?
FOR UPDATE;

-- name: CreateVersion :execlastid
-- authz: by Service.lockAssetForVersionChange: catalog.manage on the asset; imports create versions for an upload authorized with scan.import
INSERT INTO versions (asset_id, name, kind, state)
VALUES (?, ?, ?, ?);

-- name: CountActiveVersions :one
-- CountActiveVersions counts the versions of an asset that are not archived, while the
-- asset row is locked (catalog.max_active_versions_per_asset).
-- authz: by GetAssetForUpdate: or GetImportAssetForUpdate for an import authorized with scan.import
SELECT COUNT(*)
FROM versions
WHERE asset_id = ? AND state <> 'archived';

-- name: UpdateVersion :execrows
-- UpdateVersion changes a version's kind and state; a changed state ends the mark of
-- an automatic archiving.
-- authz: by Service.lockVersion
UPDATE versions
SET kind                   = sqlc.arg(kind),
    archived_automatically = archived_automatically AND state = sqlc.arg(state),
    state                  = sqlc.arg(state)
WHERE id = sqlc.arg(id);

-- name: DeleteVersion :execrows
-- authz: by Service.lockVersion
DELETE FROM versions
WHERE id = ?;

-- ---------------------------------------------------------------------------
-- Import targets (asset and version resolution of scan imports)
-- ---------------------------------------------------------------------------
-- These queries read and lock only their own table: imports already hold the
-- product row in share mode, and a join would also lock it exclusively.

-- name: GetImportAssetForUpdate :one
-- authz: unscoped: import: resolves the asset of a scan whose upload was authorized (scan.import)
SELECT id, type, archived_at, default_version_id
FROM assets
WHERE product_id = ? AND type = ? AND identity_key = ?
FOR UPDATE;

-- name: GetImportVersionForUpdate :one
-- authz: unscoped: import: resolves the version of a scan whose upload was authorized (scan.import)
SELECT id, name, kind, state
FROM versions
WHERE asset_id = ? AND name = ?
FOR UPDATE;

-- name: SetImportVersionState :execrows
-- authz: unscoped: import: reactivates the version of a scan whose upload was authorized (scan.import)
UPDATE versions
SET state = ?, archived_automatically = FALSE
WHERE id = ?;

-- name: RecordVersionScan :execrows
-- RecordVersionScan keeps the upload time of the newest scan of a version,
-- while the import holds the asset's row lock.
-- authz: unscoped: import: the version of a scan whose upload was authorized (scan.import)
UPDATE versions
SET last_scan_at = GREATEST(COALESCE(last_scan_at, sqlc.arg(scanned_at)), sqlc.arg(scanned_at))
WHERE id = sqlc.arg(id);

-- ---------------------------------------------------------------------------
-- Version archiving
-- ---------------------------------------------------------------------------
-- A version is stale when it is active, not its asset's default version, its asset,
-- product and team are not archived, and its last scan (its creation, when it was
-- never scanned) is older than the threshold of its kind: the product's own, or the
-- instance's. A threshold of 0 never archives.

-- name: ListStaleVersions :many
-- ListStaleVersions returns the stale versions after after_id, by ID. STRAIGHT_JOIN
-- walks the versions by primary key and stops at the limit; joined first from the
-- products, MySQL evaluated every version for each batch.
-- authz: unscoped: job: catalog.archive_versions archives stale versions of every product
SELECT STRAIGHT_JOIN v.id, v.asset_id, a.product_id, v.name, v.kind, v.last_scan_at, v.created_at,
       CAST(IF(v.kind = 'branch', COALESCE(p.archive_branch_days, sqlc.arg(branch_days)),
               COALESCE(p.archive_release_days, sqlc.arg(release_days))) AS SIGNED) AS threshold_days
FROM versions v
         JOIN assets a ON a.id = v.asset_id
         JOIN products p ON p.id = a.product_id
         JOIN teams t ON t.id = p.team_id
WHERE v.id > sqlc.arg(after_id)
  AND v.state = 'active'
  AND v.id <> COALESCE(a.default_version_id, 0)
  AND a.archived_at IS NULL
  AND p.archived_at IS NULL
  AND t.archived_at IS NULL
  AND IF(v.kind = 'branch', COALESCE(p.archive_branch_days, sqlc.arg(branch_days)),
         COALESCE(p.archive_release_days, sqlc.arg(release_days))) > 0
  AND COALESCE(v.last_scan_at, v.created_at) < sqlc.arg(now) - INTERVAL
      IF(v.kind = 'branch', COALESCE(p.archive_branch_days, sqlc.arg(branch_days)),
         COALESCE(p.archive_release_days, sqlc.arg(release_days))) DAY
ORDER BY v.id
LIMIT ?;

-- name: GetStaleVersion :one
-- GetStaleVersion re-reads one version found stale, under its asset's row lock: no
-- row when it is no longer stale.
-- authz: unscoped: job: catalog.archive_versions re-checks a stale version
SELECT v.id, v.asset_id, a.product_id, v.name, v.kind, v.last_scan_at, v.created_at,
       CAST(IF(v.kind = 'branch', COALESCE(p.archive_branch_days, sqlc.arg(branch_days)),
               COALESCE(p.archive_release_days, sqlc.arg(release_days))) AS SIGNED) AS threshold_days
FROM versions v
         JOIN assets a ON a.id = v.asset_id
         JOIN products p ON p.id = a.product_id
         JOIN teams t ON t.id = p.team_id
WHERE v.id = sqlc.arg(id)
  AND v.state = 'active'
  AND v.id <> COALESCE(a.default_version_id, 0)
  AND a.archived_at IS NULL
  AND p.archived_at IS NULL
  AND t.archived_at IS NULL
  AND IF(v.kind = 'branch', COALESCE(p.archive_branch_days, sqlc.arg(branch_days)),
         COALESCE(p.archive_release_days, sqlc.arg(release_days))) > 0
  AND COALESCE(v.last_scan_at, v.created_at) < sqlc.arg(now) - INTERVAL
      IF(v.kind = 'branch', COALESCE(p.archive_branch_days, sqlc.arg(branch_days)),
         COALESCE(p.archive_release_days, sqlc.arg(release_days))) DAY;

-- name: CountActiveOccurrencesOfVersion :one
-- CountActiveOccurrencesOfVersion counts the open, untriaged or confirmed occurrences
-- of a version that the archiving job is about to archive, under its asset's row lock
-- (archivings of versions with open findings are announced).
-- authz: unscoped: job: catalog.archive_versions counts what an archiving hides
SELECT COUNT(*)
FROM occurrences o
WHERE o.version_id = ?
  AND o.status = 'open'
  AND o.triage_state IN ('new', 'confirmed');

-- name: ListStaleVersionDetails :many
-- ListStaleVersionDetails names the given stale versions for the preview.
-- authz: by Service.VersionArchivingPreview: settings.manage in the global scope, whose holder sees the whole catalog
SELECT v.id, v.name, v.kind, v.last_scan_at, v.created_at, a.id AS asset_id, a.name AS asset_name,
       p.id AS product_id, p.name AS product_name
FROM versions v
         JOIN assets a ON a.id = v.asset_id
         JOIN products p ON p.id = a.product_id
WHERE v.id IN (sqlc.slice(ids))
ORDER BY v.id;

-- name: ArchiveStaleVersion :execrows
-- ArchiveStaleVersion archives a version that is still active, while its asset's row
-- is locked; the caller re-checked that it is stale under that lock.
-- authz: unscoped: job: catalog.archive_versions
UPDATE versions
SET state = 'archived', archived_automatically = TRUE
WHERE id = ? AND state = 'active';

-- name: GetAssetLockForArchiving :one
-- GetAssetLockForArchiving locks an asset row before its versions are re-checked and
-- archived, in the order of every other version change (asset first).
-- authz: unscoped: job: catalog.archive_versions
SELECT id
FROM assets
WHERE id = ?
FOR UPDATE;

-- name: SetProductArchiving :execrows
-- authz: by Service.SetProductArchiving: catalog.manage on the locked product
UPDATE products
SET archive_branch_days = ?, archive_release_days = ?
WHERE id = ?;

-- ---------------------------------------------------------------------------
-- Tags
-- ---------------------------------------------------------------------------

-- name: ListTags :many
SELECT t.id, t.tag_key, t.tag_value, t.name, t.description, t.created_at, t.updated_at,
       COALESCE(cu.username, '') AS created_by_name, COALESCE(uu.username, '') AS updated_by_name
FROM tags t
         LEFT JOIN users cu ON cu.id = t.created_by
         LEFT JOIN users uu ON uu.id = t.updated_by
ORDER BY t.name;

-- name: GetTag :one
SELECT t.id, t.tag_key, t.tag_value, t.name, t.description, t.created_at, t.updated_at,
       COALESCE(cu.username, '') AS created_by_name, COALESCE(uu.username, '') AS updated_by_name
FROM tags t
         LEFT JOIN users cu ON cu.id = t.created_by
         LEFT JOIN users uu ON uu.id = t.updated_by
WHERE t.id = ?;

-- name: CountTagUsage :many
-- CountTagUsage counts the products and assets of every tag, across all teams.
-- authz: by Service.ListTags: only for tag.manage in the global scope
SELECT t.id,
       (SELECT COUNT(*) FROM product_tags pt WHERE pt.tag_id = t.id) AS products,
       (SELECT COUNT(*) FROM asset_tags at WHERE at.tag_id = t.id)   AS assets
FROM tags t;

-- name: LockTags :one
-- LockTags counts the tags and keeps others from adding one until the end of the
-- transaction (the instance's tag limit).
SELECT COUNT(*)
FROM tags
FOR UPDATE;

-- name: GetTagForUpdate :one
SELECT id, tag_key, tag_value, name, description
FROM tags
WHERE id = ?
FOR UPDATE;

-- name: ResolveTags :many
-- ResolveTags maps tag names to IDs; unknown names are missing from the result. The
-- shared lock keeps the tags from being deleted until the transaction ends.
SELECT id, name
FROM tags
WHERE name IN (sqlc.slice(names))
FOR SHARE;

-- name: FindTags :many
-- FindTags maps tag names to IDs for the list filters; unknown names are missing.
SELECT id, name
FROM tags
WHERE name IN (sqlc.slice(names));

-- name: CreateTag :execlastid
INSERT INTO tags (tag_key, tag_value, description, created_by, updated_by, created_at, updated_at)
VALUES (sqlc.arg(tag_key), sqlc.arg(tag_value), sqlc.arg(description), sqlc.narg(created_by), sqlc.narg(created_by),
        sqlc.arg(now), sqlc.arg(now));

-- name: UpdateTag :execrows
UPDATE tags
SET description = ?, updated_by = ?, updated_at = ?
WHERE id = ?;

-- name: UntagProducts :execrows
-- UntagProducts removes a tag from every product before the tag is deleted.
-- authz: by Service.DeleteTag: tag.manage in the global scope
DELETE FROM product_tags
WHERE tag_id = ?;

-- name: UntagAssets :execrows
-- UntagAssets removes a tag from every asset before the tag is deleted.
-- authz: by Service.DeleteTag: tag.manage in the global scope
DELETE FROM asset_tags
WHERE tag_id = ?;

-- name: DeleteTag :execrows
DELETE FROM tags
WHERE id = ?;

-- name: ListProductTags :many
-- ListProductTags returns the tag names of products, ordered by name.
-- authz: by Service.addProductTags: of products (and of the products of assets) the caller was authorized to read or change
SELECT pt.product_id, t.name
FROM product_tags pt
         JOIN tags t ON t.id = pt.tag_id
WHERE pt.product_id IN (sqlc.slice(product_ids))
ORDER BY pt.product_id, t.name;

-- name: ListAssetTags :many
-- ListAssetTags returns the tag names of assets, ordered by name.
-- authz: by Service.addAssetTags: of assets the caller was authorized to read or change
SELECT at.asset_id, t.name
FROM asset_tags at
         JOIN tags t ON t.id = at.tag_id
WHERE at.asset_id IN (sqlc.slice(asset_ids))
ORDER BY at.asset_id, t.name;

-- name: ClearProductTags :exec
-- authz: by GetProductForUpdate: or the product created in the same transaction
DELETE FROM product_tags
WHERE product_id = ?;

-- name: AddProductTags :exec
-- authz: by GetProductForUpdate: or the product created in the same transaction
INSERT INTO product_tags (product_id, tag_id)
SELECT sqlc.arg(product_id), t.id
FROM tags t
WHERE t.id IN (sqlc.slice(tag_ids));

-- name: ClearAssetTags :exec
-- authz: by GetAssetForUpdate: or the asset created in the same transaction
DELETE FROM asset_tags
WHERE asset_id = ?;

-- name: AddAssetTags :exec
-- authz: by GetAssetForUpdate: or the asset created in the same transaction
INSERT INTO asset_tags (asset_id, tag_id)
SELECT sqlc.arg(asset_id), t.id
FROM tags t
WHERE t.id IN (sqlc.slice(tag_ids));
