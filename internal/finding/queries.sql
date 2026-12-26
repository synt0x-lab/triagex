-- Queries of findings, sources and occurrences.
--
-- Multi-row inserts and upserts of the import are built in batch.go (sqlc cannot
-- generate statements with a variable number of rows); everything else is here.
-- Conventions as in internal/catalog/queries.sql.

-- ---------------------------------------------------------------------------
-- Import: scopes
-- ---------------------------------------------------------------------------

-- name: GetScopeForUpdate :one
-- authz: unscoped: import: applies a scan whose upload was authorized (scan.import on its product)
SELECT id, last_scan_id, last_uploaded_at
FROM scan_scopes
WHERE version_id = ? AND format = ? AND tool = ?
FOR UPDATE;

-- name: InsertScope :execlastid
-- authz: unscoped: import: applies a scan whose upload was authorized (scan.import on its product)
INSERT INTO scan_scopes (version_id, format, tool, last_scan_id, last_uploaded_at, updated_at)
VALUES (?, ?, ?, ?, ?, ?);

-- name: UpdateScope :execrows
-- authz: unscoped: import: applies a scan whose upload was authorized (scan.import on its product)
UPDATE scan_scopes
SET last_scan_id = ?, last_uploaded_at = ?, updated_at = ?
WHERE id = ?;

-- ---------------------------------------------------------------------------
-- Import: lookups by key (one batch at a time)
-- ---------------------------------------------------------------------------

-- name: ListSourcesByFingerprint :many
-- authz: unscoped: import: applies a scan whose upload was authorized (scan.import on its product)
SELECT id, finding_id, fingerprint
FROM finding_sources
WHERE asset_id = sqlc.arg(asset_id) AND fingerprint IN (sqlc.slice(fingerprints));

-- name: ListFindingsByDedupKey :many
-- authz: unscoped: import: applies a scan whose upload was authorized (scan.import on its product)
SELECT id, dedup_key
FROM findings
WHERE asset_id = sqlc.arg(asset_id) AND dedup_key IN (sqlc.slice(dedup_keys));

-- name: ListOccurrencesOfFindings :many
-- authz: unscoped: import: applies a scan whose upload was authorized (scan.import on its product)
SELECT id, finding_id, status
FROM occurrences
WHERE version_id = sqlc.arg(version_id) AND finding_id IN (sqlc.slice(finding_ids));

-- name: ListSourceSeverities :many
-- authz: unscoped: import: applies a scan whose upload was authorized (scan.import on its product)
SELECT finding_id, severity, severity_source
FROM finding_sources
WHERE finding_id IN (sqlc.slice(finding_ids));

-- name: TouchOccurrences :execrows
-- Scans of different scopes of a version may be applied out of upload order, so the
-- times only ever widen. MySQL assigns in order: last_scan_id before last_seen_at.
-- authz: unscoped: import: applies a scan whose upload was authorized (scan.import on its product)
UPDATE occurrences
SET first_seen_at = LEAST(first_seen_at, CAST(sqlc.arg(seen_at) AS DATETIME(6))),
    last_scan_id = IF(sqlc.arg(seen_at) >= last_seen_at, CAST(sqlc.arg(scan_id) AS SIGNED), last_scan_id),
    last_seen_at = GREATEST(last_seen_at, CAST(sqlc.arg(seen_at) AS DATETIME(6)))
WHERE id IN (sqlc.slice(ids));

-- name: ReopenOccurrences :execrows
-- authz: unscoped: import: applies a scan whose upload was authorized (scan.import on its product)
UPDATE occurrences
SET status = 'open',
    mitigated_at = NULL,
    reopened_at = sqlc.arg(reopened_at),
    reopened_scan_id = CAST(sqlc.arg(scan_id) AS SIGNED),
    reopen_count = reopen_count + 1,
    first_seen_at = LEAST(first_seen_at, CAST(sqlc.arg(seen_at) AS DATETIME(6))),
    last_scan_id = IF(sqlc.arg(seen_at) >= last_seen_at, CAST(sqlc.arg(scan_id) AS SIGNED), last_scan_id),
    last_seen_at = GREATEST(last_seen_at, CAST(sqlc.arg(seen_at) AS DATETIME(6)))
WHERE id IN (sqlc.slice(ids)) AND status = 'mitigated';

-- ---------------------------------------------------------------------------
-- Import: closing what a scope no longer reports
-- ---------------------------------------------------------------------------

-- name: ListMissingSources :many
-- ListMissingSources returns sources of a scope that are still present but were
-- not reported by the scan being applied.
-- authz: unscoped: import: applies a scan whose upload was authorized (scan.import on its product)
SELECT occurrence_id, source_id
FROM occurrence_sources
WHERE scope_id = sqlc.arg(scope_id) AND present = TRUE AND last_scan_id <> sqlc.arg(scan_id)
ORDER BY occurrence_id, source_id
LIMIT ?;

-- name: ListOccurrencesToMitigate :many
-- ListOccurrencesToMitigate returns the open occurrences among ids that no source
-- reports any more. Imports of an asset are serialized and triage never changes the
-- detection status, so the result stays valid until they are mitigated.
-- authz: unscoped: import: applies a scan whose upload was authorized (scan.import on its product)
SELECT o.id, o.finding_id, o.version_id
FROM occurrences o
WHERE o.id IN (sqlc.slice(ids))
  AND o.status = 'open'
  AND NOT EXISTS (SELECT 1 FROM occurrence_sources s WHERE s.occurrence_id = o.id AND s.present = TRUE)
ORDER BY o.id;

-- name: ListFindingsOfOccurrences :many
-- authz: unscoped: import: applies a scan whose upload was authorized (scan.import on its product)
SELECT DISTINCT finding_id
FROM occurrences
WHERE id IN (sqlc.slice(ids))
ORDER BY finding_id;

-- name: RefreshOccurrenceFixStates :execrows
-- RefreshOccurrenceFixStates derives the fix state of occurrences from their present
-- sources: available > none > unknown. The caller has locked their findings.
-- authz: unscoped: import: applies a scan whose upload was authorized (scan.import on its product)
UPDATE occurrences o
SET o.fix_state = ELT(COALESCE((SELECT MIN(FIELD(s.fix_state, 'available', 'none', 'unknown'))
                                FROM occurrence_sources s
                                WHERE s.occurrence_id = o.id AND s.present = TRUE), 3),
                      'available', 'none', 'unknown')
WHERE o.id IN (sqlc.slice(ids));

-- name: MitigateOccurrences :execrows
-- confirmed_by is the person who confirmed held mitigations, NULL for imports.
-- authz: unscoped: import: applies a scan whose upload was authorized (scan.import on its product); ConfirmHeld authorizes the confirmation
UPDATE occurrences
SET status = 'mitigated',
    mitigated_at = sqlc.arg(seen_at),
    last_scan_id = sqlc.arg(scan_id),
    mitigated_scan_id = CAST(sqlc.arg(scan_id) AS SIGNED),
    mitigation_confirmed_by = sqlc.narg(confirmed_by)
WHERE id IN (sqlc.slice(ids)) AND status = 'open';

-- ---------------------------------------------------------------------------
-- Held mitigations
-- ---------------------------------------------------------------------------

-- name: CountScopeMitigations :one
-- CountScopeMitigations counts the open occurrences of a scope that were open before
-- the scan (not created or reopened by it), and how many of them the scan would
-- mitigate: those that no source reports once the scope's sources the scan did not
-- report are absent. Run after the scan's findings were added.
-- authz: unscoped: import: applies a scan whose upload was authorized (scan.import on its product)
SELECT COUNT(DISTINCT s.occurrence_id) AS open_before,
       COUNT(DISTINCT CASE
                          WHEN s.last_scan_id <> sqlc.arg(scan_id) AND NOT EXISTS (
                              SELECT 1
                              FROM occurrence_sources s2
                              WHERE s2.occurrence_id = s.occurrence_id
                                AND s2.present = TRUE
                                AND (s2.scope_id <> s.scope_id OR s2.last_scan_id = sqlc.arg(scan_id)))
                              THEN s.occurrence_id END) AS mitigated
FROM occurrence_sources s
         JOIN occurrences o ON o.id = s.occurrence_id
WHERE s.scope_id = sqlc.arg(scope_id)
  AND s.present = TRUE
  AND o.status = 'open'
  AND o.first_scan_id <> sqlc.arg(scan_id)
  AND (o.reopened_scan_id IS NULL OR o.reopened_scan_id <> CAST(sqlc.arg(scan_id) AS SIGNED));

-- name: HoldScopeMitigations :execrows
-- HoldScopeMitigations stores the source changes the scan would make in a scope
-- instead of making them: every present source of the scope that the scan did not
-- report. mitigates marks the occurrences no other source reports.
-- authz: unscoped: import: applies a scan whose upload was authorized (scan.import on its product)
INSERT INTO held_mitigations (scan_id, occurrence_id, source_id, scope_id, mitigates)
SELECT CAST(sqlc.arg(scan_id) AS SIGNED), s.occurrence_id, s.source_id, s.scope_id,
       NOT EXISTS (SELECT 1
                   FROM occurrence_sources s2
                   WHERE s2.occurrence_id = s.occurrence_id
                     AND s2.present = TRUE
                     AND (s2.scope_id <> s.scope_id OR s2.last_scan_id = sqlc.arg(scan_id)))
FROM occurrence_sources s
WHERE s.scope_id = sqlc.arg(scope_id)
  AND s.present = TRUE
  AND s.last_scan_id <> sqlc.arg(scan_id);

-- name: VoidHeldMitigations :execrows
-- VoidHeldMitigations voids what is held in a scope when a newer scan of it is
-- applied: the newer scan decides.
-- authz: unscoped: import: applies a scan whose upload was authorized (scan.import on its product)
UPDATE held_mitigations
SET status = 'void'
WHERE scope_id = ? AND status = 'held';

-- name: VoidHeldScan :execrows
-- authz: unscoped: import: applies a scan whose upload was authorized (scan.import on its product)
UPDATE scans
SET held_status      = 'void',
    held_resolved_at = sqlc.arg(resolved_at)
WHERE id = sqlc.arg(id)
  AND held_status = 'held'
  AND NOT EXISTS (SELECT 1 FROM held_mitigations h WHERE h.scan_id = scans.id AND h.status = 'held');

-- name: LockHeldScopes :many
-- authz: by Service.ConfirmHeld: its caller (the importer's resolveHeld) authorizes finding.triage or finding.triage.approve on the scan's product
SELECT sc.id, sc.last_scan_id
FROM scan_scopes sc
WHERE sc.id IN (SELECT h.scope_id FROM held_mitigations h WHERE h.scan_id = ? AND h.status = 'held')
ORDER BY sc.id
FOR UPDATE;

-- name: ListHeldMitigationsBatch :many
-- The held source changes of a scan after the given key, in key order.
-- authz: by Service.ConfirmHeld: its caller (the importer's resolveHeld) authorizes finding.triage or finding.triage.approve on the scan's product
SELECT occurrence_id, source_id
FROM held_mitigations
WHERE scan_id = sqlc.arg(scan_id)
  AND status = 'held'
  AND (occurrence_id > sqlc.arg(after_occurrence) OR (occurrence_id = sqlc.arg(after_occurrence) AND source_id > sqlc.arg(after_source)))
ORDER BY occurrence_id, source_id
LIMIT ?;

-- name: ResolveHeldMitigations :execrows
-- authz: by Service.DiscardHeld: and ConfirmHeld, whose caller (the importer's resolveHeld) authorizes finding.triage or finding.triage.approve on the scan's product
UPDATE held_mitigations
SET status = sqlc.arg(status)
WHERE scan_id = sqlc.arg(scan_id) AND status = 'held';

-- name: LockFindings :many
-- LockFindings locks findings in ID order before their occurrences are changed: the
-- lock order of imports and triage. It returns the triage defaults that
-- new occurrences start with.
-- The sla.recompute job uses it too, before it recounts.
-- authz: unscoped: import: applies a scan whose upload was authorized (scan.import on its product), the sla.recompute job, or a change of a manual finding authorized by the manual package
SELECT id, triage_state, decision_id
FROM findings
WHERE id IN (sqlc.slice(ids))
ORDER BY id
FOR UPDATE;

-- ---------------------------------------------------------------------------
-- Summary columns of findings
-- ---------------------------------------------------------------------------

-- name: RecountFindings :execrows
-- RecountFindings recomputes the occurrence counts of findings from their occurrences.
-- authz: by Service.triage: the finding locked and authorized by the change; imports and the expiry job recount without a caller
UPDATE findings f
SET f.occurrence_count = (SELECT COUNT(*) FROM occurrences o WHERE o.finding_id = f.id),
    f.open_count       = (SELECT COUNT(*) FROM occurrences o WHERE o.finding_id = f.id AND o.status = 'open'),
    f.active_count     = (SELECT COUNT(*)
                          FROM occurrences o
                          WHERE o.finding_id = f.id
                            AND o.status = 'open'
                            AND o.triage_state IN ('new', 'confirmed')),
    -- Active occurrences on versions that count for SLAs and dashboards: active or
    -- maintained, and neither the asset nor its product or team is archived.
    f.counted_active_count = (SELECT COUNT(*)
                              FROM occurrences o
                                       JOIN versions v ON v.id = o.version_id
                                       JOIN assets a ON a.id = v.asset_id
                                       JOIN products p ON p.id = a.product_id
                                       JOIN teams t ON t.id = p.team_id
                              WHERE o.finding_id = f.id
                                AND o.status = 'open'
                                AND o.triage_state IN ('new', 'confirmed')
                                AND v.state IN ('active', 'maintained')
                                AND a.archived_at IS NULL
                                AND p.archived_at IS NULL
                                AND t.archived_at IS NULL),
    -- When the last occurrence was mitigated, while none is open; open_count
    -- above is already the new value (MySQL assigns left to right).
    f.mitigated_at = IF(f.open_count = 0,
                        (SELECT MAX(o.mitigated_at) FROM occurrences o WHERE o.finding_id = f.id),
                        NULL),
    -- Over the active occurrences: available > none > unknown.
    f.fix_state = ELT(COALESCE((SELECT MIN(FIELD(o.fix_state, 'available', 'none', 'unknown'))
                                FROM occurrences o
                                WHERE o.finding_id = f.id
                                  AND o.status = 'open'
                                  AND o.triage_state IN ('new', 'confirmed')), 3),
                      'available', 'none', 'unknown')
WHERE f.id IN (sqlc.slice(ids));

-- name: VersionCounts :one
-- VersionCounts reports whether the findings of a version count for SLAs and
-- dashboards, the condition of RecountFindings.
-- authz: unscoped: import: the version of a scan whose upload was authorized (scan.import)
SELECT CAST(v.state IN ('active', 'maintained')
    AND a.archived_at IS NULL AND p.archived_at IS NULL AND t.archived_at IS NULL AS SIGNED) AS counts
FROM versions v
         JOIN assets a ON a.id = v.asset_id
         JOIN products p ON p.id = a.product_id
         JOIN teams t ON t.id = p.team_id
WHERE v.id = ?;

-- name: VersionCountsForShare :one
-- VersionCountsForShare is VersionCounts, and keeps the answer from changing until the
-- end of the transaction.
-- authz: unscoped: import: the version of a scan whose upload was authorized (scan.import)
SELECT CAST(v.state IN ('active', 'maintained')
    AND a.archived_at IS NULL AND p.archived_at IS NULL AND t.archived_at IS NULL AS SIGNED) AS counts
FROM versions v
         JOIN assets a ON a.id = v.asset_id
         JOIN products p ON p.id = a.product_id
         JOIN teams t ON t.id = p.team_id
WHERE v.id = ?
FOR SHARE;

-- ---------------------------------------------------------------------------
-- Consistency check of the summary columns
-- ---------------------------------------------------------------------------

-- name: ListInconsistentFindings :many
-- ListInconsistentFindings returns the findings with after_id < id <= until_id whose
-- product or occurrence counts do not match the asset and occurrences, or whose fix
-- states (or those of their occurrences) do not match the occurrences (and sources).
-- authz: unscoped: cli: triagex findings verify
SELECT f.id, f.product_id, a.product_id AS asset_product_id, f.occurrence_count, f.open_count, f.active_count,
       CAST((SELECT COUNT(*) FROM occurrences o WHERE o.finding_id = f.id) AS SIGNED) AS actual_occurrences,
       CAST((SELECT COUNT(*) FROM occurrences o WHERE o.finding_id = f.id AND o.status = 'open') AS SIGNED) AS actual_open,
       CAST((SELECT COUNT(*)
             FROM occurrences o
             WHERE o.finding_id = f.id
               AND o.status = 'open'
               AND o.triage_state IN ('new', 'confirmed')) AS SIGNED) AS actual_active,
       f.counted_active_count,
       CAST((SELECT COUNT(*)
             FROM occurrences o
                      JOIN versions v ON v.id = o.version_id
             WHERE o.finding_id = f.id
               AND o.status = 'open'
               AND o.triage_state IN ('new', 'confirmed')
               AND v.state IN ('active', 'maintained')
               AND a.archived_at IS NULL
               AND p.archived_at IS NULL
               AND t.archived_at IS NULL) AS SIGNED) AS actual_counted_active,
       f.mitigated_at,
       CAST(NOT (f.mitigated_at <=> IF(f.open_count = 0,
                                       (SELECT MAX(o.mitigated_at) FROM occurrences o WHERE o.finding_id = f.id),
                                       NULL)) AS SIGNED) AS mitigated_at_wrong,
       f.fix_state,
       CAST(ELT(COALESCE((SELECT MIN(FIELD(o.fix_state, 'available', 'none', 'unknown'))
                          FROM occurrences o
                          WHERE o.finding_id = f.id
                            AND o.status = 'open'
                            AND o.triage_state IN ('new', 'confirmed')), 3),
                'available', 'none', 'unknown') AS CHAR) AS actual_fix_state,
       CAST((SELECT COUNT(*)
             FROM occurrences o
             WHERE o.finding_id = f.id
               AND o.fix_state <> ELT(COALESCE((SELECT MIN(FIELD(s.fix_state, 'available', 'none', 'unknown'))
                                                FROM occurrence_sources s
                                                WHERE s.occurrence_id = o.id AND s.present = TRUE), 3),
                                      'available', 'none', 'unknown')) AS SIGNED) AS wrong_occurrence_fix_states
FROM findings f
         JOIN assets a ON a.id = f.asset_id
         JOIN products p ON p.id = a.product_id
         JOIN teams t ON t.id = p.team_id
WHERE f.id > sqlc.arg(after_id) AND f.id <= sqlc.arg(until_id)
HAVING f.product_id <> asset_product_id OR f.occurrence_count <> actual_occurrences OR f.open_count <> actual_open
    OR f.active_count <> actual_active OR f.counted_active_count <> actual_counted_active
    OR mitigated_at_wrong = 1 OR f.fix_state <> actual_fix_state OR wrong_occurrence_fix_states > 0
ORDER BY f.id;

-- name: MaxFindingID :one
-- authz: unscoped: cli: triagex findings verify
SELECT CAST(COALESCE(MAX(id), 0) AS SIGNED) FROM findings;

-- ---------------------------------------------------------------------------
-- Reading
-- ---------------------------------------------------------------------------

-- name: ListProductIDsOfTeams :many
-- The finding list filters by product: team filters and team scopes are resolved first.
-- authz: by Service.listProducts: the products are intersected with the caller's scope before use
SELECT id
FROM products
WHERE team_id IN (sqlc.slice(team_ids))
ORDER BY id;

-- name: FindTagIDs :many
-- FindTagIDs resolves the tag names of the list's tag filter; unknown
-- names are missing.
SELECT id
FROM tags
WHERE name IN (sqlc.slice(names));

-- name: ListTaggedProducts :many
-- ListTaggedProducts returns the products with any of the tags.
-- authz: by Service.planProductTags: intersected with the caller's products there, and only a condition on assets of the caller's products in Service.planAssetFilter
SELECT DISTINCT product_id
FROM product_tags
WHERE tag_id IN (sqlc.slice(tag_ids));

-- name: CountMatchingAssets :many
-- CountMatchingAssets counts the assets of each product, and those matching the
-- environment, exposure and tag filters of the list: products without a
-- matching asset drop out, and products whose assets all match need no condition on
-- the asset. The tag condition is on the effective tags: the asset's own and its
-- product's (tagged_products).
-- authz: by Service.planAssetFilter: all_products only for a global scope, the caller's products otherwise
SELECT a.product_id,
       COUNT(*) AS assets,
       -- IF: an empty slice is IN (NULL), which is NULL rather than false.
       CAST(SUM(IF((CAST(sqlc.arg(any_environment) AS SIGNED) = 1 OR a.environment IN (sqlc.slice(environments)))
                AND (CAST(sqlc.arg(any_exposure) AS SIGNED) = 1 OR a.exposure IN (sqlc.slice(exposures)))
                AND (CAST(sqlc.arg(any_tag) AS SIGNED) = 1
                     OR a.product_id IN (sqlc.slice(tagged_products))
                     OR EXISTS (SELECT 1 FROM asset_tags at WHERE at.asset_id = a.id AND at.tag_id IN (sqlc.slice(tag_ids)))),
                   1, 0)) AS SIGNED) AS matching
FROM assets a
WHERE CAST(sqlc.arg(all_products) AS SIGNED) = 1 OR a.product_id IN (sqlc.slice(product_ids))
GROUP BY a.product_id;

-- name: GetFinding :one
-- authz: by Service.authorize: on the returned finding's product
SELECT f.id, f.asset_id, a.name AS asset_name, a.type AS asset_type, f.product_id, p.slug AS product_slug,
       p.name AS product_name, p.team_id, f.source_type, f.kind, f.title, f.rule_id, f.vulnerability_id, f.package,
       f.severity, f.severity_source, f.severity_override, f.severity_override_reason, f.severity_override_at,
       f.severity_override_by, COALESCE(ou.username, '') AS override_username,
       COALESCE(ou.display_name, '') AS override_display_name, ou.disabled_at AS override_disabled_at,
       f.severity_override_approved_by, COALESCE(oa.username, '') AS override_approver_username,
       COALESCE(oa.display_name, '') AS override_approver_display_name,
       oa.disabled_at AS override_approver_disabled_at,
       f.occurrence_count, f.open_count, f.active_count, f.triage_state, f.decision_id, f.triage_revision,
       f.pending_proposal_id, f.assignee_id, COALESCE(au.username, '') AS assignee_username,
       COALESCE(au.display_name, '') AS assignee_display_name, au.disabled_at AS assignee_disabled_at,
       CAST(EXISTS (SELECT 1 FROM occurrences o WHERE o.finding_id = f.id AND o.triage_state <> f.triage_state)
           AS SIGNED) AS triage_mixed,
       f.first_seen_at, f.last_seen_at, f.sla_days, f.sla_warning_days, f.sla_grace_until, f.sla_due_at,
       f.counted_active_count, f.fix_state, COALESCE(fi.kev, FALSE) AS kev,
       es.epss, es.percentile AS epss_percentile,
       ke.date_added AS kev_date_added, ke.due_date AS kev_due_date, ke.ransomware AS kev_ransomware,
       ke.vendor AS kev_vendor, ke.product AS kev_product, ke.name AS kev_name, ke.required_action AS kev_required_action,
       -- The risk score and its inputs.
       fr.score AS risk_score, COALESCE(CAST(fi.epss_band * 100 AS SIGNED), -1) AS epss_band,
       a.criticality AS asset_criticality, p.criticality AS product_criticality,
       a.exposure AS asset_exposure, a.environment AS asset_environment
FROM findings f
         JOIN assets a ON a.id = f.asset_id
         JOIN products p ON p.id = f.product_id
         LEFT JOIN finding_risk fr ON fr.finding_id = f.id
         LEFT JOIN users au ON au.id = f.assignee_id
         LEFT JOIN users ou ON ou.id = f.severity_override_by
         LEFT JOIN users oa ON oa.id = f.severity_override_approved_by
         -- Vulnerability intelligence: the finding's, and the current loads'.
         LEFT JOIN finding_intel fi ON fi.finding_id = f.id
         LEFT JOIN intel_state ies ON ies.kind = 'epss'
         LEFT JOIN epss_scores es ON es.load_id = ies.current_load_id AND es.cve = f.vulnerability_id
         LEFT JOIN intel_state iks ON iks.kind = 'kev'
         LEFT JOIN kev_entries ke ON ke.load_id = iks.current_load_id AND ke.cve = f.vulnerability_id
WHERE f.id = ?;

-- name: ListEffectiveTagsOfAsset :many
-- ListEffectiveTagsOfAsset returns the tags of an asset and of its product,
-- for the risk breakdown of its findings.
-- authz: by GetFinding: the asset of a finding the caller may view
SELECT t.name
FROM tags t
WHERE EXISTS (SELECT 1 FROM asset_tags xat WHERE xat.asset_id = sqlc.arg(asset_id) AND xat.tag_id = t.id)
   OR EXISTS (SELECT 1
              FROM product_tags xpt
                       JOIN assets xa ON xa.product_id = xpt.product_id
              WHERE xa.id = sqlc.arg(asset_id)
                AND xpt.tag_id = t.id)
ORDER BY t.name;

-- name: ListSourcesOfFinding :many
-- authz: by GetFinding
SELECT id, format, tool, kind, rule_id, title, tool_severity, severity, severity_source, confidence,
       cvss_version, cvss_vector, cvss_score, details, first_seen_at, last_seen_at, last_scan_id
FROM finding_sources
WHERE finding_id = ?
ORDER BY id;

-- name: ListToolsOfFindings :many
-- ListToolsOfFindings returns the tools that report each finding: the tool column of
-- an export.
-- authz: by Service.Export: the IDs are rows of an export batch, listed in the caller's finding.export scope
SELECT DISTINCT finding_id, tool
FROM finding_sources
WHERE finding_id IN (sqlc.slice(finding_ids))
ORDER BY finding_id, tool;

-- name: ListInstalledVersionsOfFindings :many
-- ListInstalledVersionsOfFindings returns the installed versions that the sources
-- still reporting each finding name, in every version or in one.
-- authz: by Service.Export: the IDs are rows of an export batch, listed in the caller's finding.export scope
SELECT DISTINCT o.finding_id, os.installed_version
FROM occurrences o
         JOIN occurrence_sources os ON os.occurrence_id = o.id
WHERE o.finding_id IN (sqlc.slice(finding_ids))
  AND (CAST(sqlc.arg(any_version) AS SIGNED) = 1 OR o.version_id = sqlc.arg(version_id))
  AND os.present
  AND os.installed_version <> ''
ORDER BY o.finding_id, os.installed_version;

-- name: GetVersionName :one
-- GetVersionName returns the name of the version an export lists.
-- authz: by Service.Export: read only once the export listed rows of the version, which are in the caller's finding.export scope
SELECT name
FROM versions
WHERE id = ?;

-- name: ListOccurrencesOfFinding :many
-- authz: by GetFinding
SELECT o.id, o.version_id, v.name AS version_name, v.state AS version_state, o.status, o.triage_state,
       o.decision_id, o.first_seen_at, o.last_seen_at, o.mitigated_at, o.reopened_at, o.reopen_count,
       o.first_scan_id, o.last_scan_id, o.mitigated_scan_id, o.mitigation_confirmed_by, o.fix_state,
       COALESCE(u.username, '') AS confirmer_username, COALESCE(u.display_name, '') AS confirmer_display_name,
       u.disabled_at AS confirmer_disabled_at
FROM occurrences o
         JOIN versions v ON v.id = o.version_id
         LEFT JOIN users u ON u.id = o.mitigation_confirmed_by
WHERE o.finding_id = ?
ORDER BY v.name, o.id;

-- name: ListOccurrenceSourcesOfFinding :many
-- What each source last reported in each version of the finding.
-- authz: by GetFinding
SELECT os.occurrence_id, os.source_id, os.present, os.installed_version, os.fixed_versions, os.fix_state,
       os.last_seen_at
FROM occurrence_sources os
         JOIN occurrences o ON o.id = os.occurrence_id
WHERE o.finding_id = ?
ORDER BY os.occurrence_id, os.source_id;

-- name: ListScansByID :many
-- authz: by GetFinding: the scans that detected the sources and occurrences of that finding
SELECT s.id, s.format, s.tool_name, s.status, s.uploaded_at, s.version_id,
       COALESCE(v.name, '') AS version_name, COALESCE(v.state, '') AS version_state,
       s.uploader_name, s.token_name, s.close_missing
FROM scans s
         LEFT JOIN versions v ON v.id = s.version_id
WHERE s.id IN (sqlc.slice(ids))
ORDER BY s.uploaded_at DESC, s.id DESC;

-- ---------------------------------------------------------------------------
-- Triage. Every change locks the finding first (LockFindingForTriage),
-- then changes its occurrences: the same order as imports.
-- ---------------------------------------------------------------------------

-- name: LockFindingForTriage :one
-- authz: by Service.triage: authorizeAny on the locked finding before the change runs; the expiry job locks without a caller
SELECT id, product_id, triage_state, decision_id, triage_revision, assignee_id, severity, severity_override,
       effective_severity, pending_proposal_id
FROM findings
WHERE id = ?
FOR UPDATE;

-- name: GetProductTeam :one
-- authz: by Service.authorize: returns the team that the decision about the product needs
SELECT team_id
FROM products
WHERE id = ?;

-- name: GetDuplicateTarget :one
-- authz: by checkDuplicateTarget: only a finding of the same product is accepted; any other ID is invalid like a missing one
-- counts: whether the finding is active (open, new or confirmed) in a version that counts,
-- read from the occurrences, because counted_active_count follows an archiving later.
SELECT f.id, f.product_id, f.triage_state, f.open_count, f.active_count,
       CAST(EXISTS (SELECT 1
                    FROM occurrences o
                             JOIN versions v ON v.id = o.version_id
                             JOIN assets a ON a.id = v.asset_id
                             JOIN products p ON p.id = a.product_id
                             JOIN teams t ON t.id = p.team_id
                    WHERE o.finding_id = f.id
                      AND o.status = 'open'
                      AND o.triage_state IN ('new', 'confirmed')
                      AND v.state IN ('active', 'maintained')
                      AND a.archived_at IS NULL
                      AND p.archived_at IS NULL
                      AND t.archived_at IS NULL) AS SIGNED) AS counts
FROM findings f
WHERE f.id = ?;

-- name: ListOccurrenceVersionIDs :many
-- authz: by LockFindingForTriage
SELECT version_id
FROM occurrences
WHERE finding_id = ?
ORDER BY version_id;

-- name: InsertDecision :execlastid
-- authz: by LockFindingForTriage
INSERT INTO triage_decisions (finding_id, state, justification, expires_at, duplicate_of_id, version_scope,
                              decided_by, approved_by, proposal_id, created_at)
VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?);

-- name: SetFindingTriageDefault :exec
-- authz: by LockFindingForTriage
UPDATE findings
SET triage_state = ?, decision_id = ?
WHERE id = ?;

-- name: SetTriageOfAllOccurrences :exec
-- authz: by LockFindingForTriage
UPDATE occurrences
SET triage_state = ?, decision_id = ?
WHERE finding_id = ?;

-- name: SetTriageOfVersions :execrows
-- authz: by LockFindingForTriage
UPDATE occurrences
SET triage_state = sqlc.arg(triage_state), decision_id = sqlc.arg(decision_id)
WHERE finding_id = sqlc.arg(finding_id) AND version_id IN (sqlc.slice(version_ids));

-- name: EndReplacedDecisions :execrows
-- EndReplacedDecisions ends the open decisions of a finding that govern no
-- occurrence any more and are not its default (keep_id).
-- authz: by LockFindingForTriage
UPDATE triage_decisions d
SET d.ended_at = sqlc.arg(ended_at), d.end_reason = 'replaced'
WHERE d.finding_id = sqlc.arg(finding_id)
  AND d.ended_at IS NULL
  AND d.id <> sqlc.arg(keep_id)
  AND NOT EXISTS (SELECT 1 FROM occurrences o WHERE o.decision_id = d.id);

-- name: BumpTriageRevision :exec
-- authz: by LockFindingForTriage
UPDATE findings
SET triage_revision = triage_revision + 1
WHERE id = ?;

-- name: SetSeverityOverride :exec
-- authz: by LockFindingForTriage
UPDATE findings
SET severity_override = ?, severity_override_reason = ?, severity_override_by = ?, severity_override_at = ?,
    severity_override_approved_by = ?
WHERE id = ?;

-- name: SetAssignee :exec
-- authz: by LockFindingForTriage
UPDATE findings
SET assignee_id = ?
WHERE id = ?;

-- name: ListOpenDecisionsOfFinding :many
-- authz: by GetFinding: originals of duplicates belong to the same product (checkDuplicateTarget)
SELECT d.id, d.state, d.justification, d.expires_at, d.duplicate_of_id, COALESCE(df.title, '') AS duplicate_of_title,
       d.version_scope, d.decided_by, u.username, u.display_name, u.disabled_at, d.approved_by,
       COALESCE(au.username, '') AS approver_username, COALESCE(au.display_name, '') AS approver_display_name,
       au.disabled_at AS approver_disabled_at, d.proposal_id, d.created_at
FROM triage_decisions d
         JOIN users u ON u.id = d.decided_by
         LEFT JOIN users au ON au.id = d.approved_by
         LEFT JOIN findings df ON df.id = d.duplicate_of_id
WHERE d.finding_id = ? AND d.ended_at IS NULL
ORDER BY d.id DESC;

-- name: ListDecisionVersions :many
-- authz: by ListOpenDecisionsOfFinding
SELECT decision_id, version_id
FROM triage_decision_versions
WHERE decision_id IN (sqlc.slice(decision_ids))
ORDER BY decision_id, version_id;

-- ---------------------------------------------------------------------------
-- Approval policies. product_key is 0 for the instance default.
-- ---------------------------------------------------------------------------

-- name: GetEffectivePolicy :one
-- GetEffectivePolicy returns the policy of a product, or the instance default if the
-- product has none.
-- authz: by Service.authorize: read for a product the caller was authorized on; product 0 is the instance default
SELECT tp.id, tp.product_id, tp.document, tp.revision, tp.updated_by, COALESCE(u.username, '') AS updated_by_username,
       COALESCE(u.display_name, '') AS updated_by_display_name, u.disabled_at AS updated_by_disabled_at, tp.updated_at
FROM triage_policies tp
         LEFT JOIN users u ON u.id = tp.updated_by
WHERE tp.product_key IN (0, sqlc.arg(product_id))
ORDER BY tp.product_key DESC
LIMIT 1;

-- name: GetPolicyForUpdate :one
-- authz: by Service.authorizeProduct: triage_policy.manage on the product (the instance default: in the global scope)
SELECT id, document, revision
FROM triage_policies
WHERE product_key = ?
FOR UPDATE;

-- name: InsertPolicy :exec
-- authz: by GetPolicyForUpdate
INSERT INTO triage_policies (product_id, schema_version, document, updated_by, updated_at)
VALUES (?, ?, ?, ?, ?);

-- name: UpdatePolicy :exec
-- authz: by GetPolicyForUpdate
UPDATE triage_policies
SET schema_version = ?, document = ?, revision = revision + 1, updated_by = ?, updated_at = ?
WHERE id = ?;

-- name: DeletePolicy :exec
-- authz: by GetPolicyForUpdate
DELETE FROM triage_policies
WHERE id = ?;

-- ---------------------------------------------------------------------------
-- SLA policies and due dates. product_key is 0 for the instance policy.
-- ---------------------------------------------------------------------------

-- name: GetEffectiveSLAPolicy :one
-- GetEffectiveSLAPolicy returns the SLA policy of a product, or the instance policy
-- if the product has none.
-- authz: by Service.authorizeProduct: read for a product the caller was authorized on, or by imports, triage changes and the recompute job of its findings; product 0 is the instance policy
SELECT sp.id, sp.product_id, sp.document, sp.revision, sp.updated_by, COALESCE(u.username, '') AS updated_by_username,
       COALESCE(u.display_name, '') AS updated_by_display_name, u.disabled_at AS updated_by_disabled_at, sp.updated_at
FROM sla_policies sp
         LEFT JOIN users u ON u.id = sp.updated_by
WHERE sp.product_key IN (0, sqlc.arg(product_id))
ORDER BY sp.product_key DESC
LIMIT 1;

-- name: GetSLAPolicyForUpdate :one
-- authz: by Service.authorizeProduct: sla_policy.manage on the product (the instance policy: in the global scope)
SELECT id, document, revision
FROM sla_policies
WHERE product_key = ?
FOR UPDATE;

-- name: InsertSLAPolicy :exec
-- authz: by GetSLAPolicyForUpdate
INSERT INTO sla_policies (product_id, schema_version, document, updated_by, updated_at)
VALUES (?, ?, ?, ?, ?);

-- name: UpdateSLAPolicy :exec
-- authz: by GetSLAPolicyForUpdate
UPDATE sla_policies
SET schema_version = ?, document = ?, revision = revision + 1, updated_by = ?, updated_at = ?
WHERE id = ?;

-- name: DeleteSLAPolicy :exec
-- authz: by GetSLAPolicyForUpdate
DELETE FROM sla_policies
WHERE id = ?;

-- name: RequestSLARecompute :exec
-- RequestSLARecompute asks the sla.recompute job to recompute the SLA days and counts
-- of a product's findings; a pending request gets a new generation.
-- authz: by GetSLAPolicyForUpdate
INSERT INTO sla_recompute (product_id, requested_at)
VALUES (sqlc.arg(product_id), sqlc.arg(requested_at))
ON DUPLICATE KEY UPDATE generation = generation + 1, requested_at = sqlc.arg(requested_at);

-- name: RequestSLARecomputeOfInheriting :exec
-- RequestSLARecomputeOfInheriting requests the recompute of every product without an
-- SLA policy of its own, after the instance policy changed.
-- authz: by GetSLAPolicyForUpdate: the instance policy, changed in the global scope
INSERT INTO sla_recompute (product_id, requested_at)
SELECT p.id, sqlc.arg(requested_at)
FROM products p
WHERE NOT EXISTS (SELECT 1 FROM sla_policies sp WHERE sp.product_id = p.id)
ON DUPLICATE KEY UPDATE generation = generation + 1, requested_at = sqlc.arg(requested_at);

-- name: SLARecomputePending :one
-- SLARecomputePending reports whether a recompute of the product (0: of any product)
-- is pending.
-- authz: by Service.authorizeProduct: for the product whose policy the caller reads
SELECT EXISTS (SELECT 1
               FROM sla_recompute
               WHERE CAST(sqlc.arg(product_id) AS SIGNED) = 0 OR product_id = sqlc.arg(product_id)) AS pending;

-- name: ListSLARecompute :many
-- authz: unscoped: job: sla.recompute works off the requests of authorized changes
SELECT product_id, generation
FROM sla_recompute
ORDER BY requested_at, product_id
LIMIT ?;

-- name: FinishSLARecompute :exec
-- FinishSLARecompute removes a request unless a newer one arrived meanwhile.
-- authz: unscoped: job: sla.recompute
DELETE FROM sla_recompute
WHERE product_id = ? AND generation = ?;

-- name: ListProductFindingIDs :many
-- ListProductFindingIDs returns the next findings of a product by ID.
-- authz: unscoped: job: sla.recompute
SELECT id
FROM findings
WHERE product_id = sqlc.arg(product_id)
  AND id > sqlc.arg(after_id)
ORDER BY id
LIMIT ?;

-- name: SetSLADays :execrows
-- SetSLADays sets the SLA days of findings of a product from a policy's matrix
-- (sla.Policy.Matrix: days keyed "<effective severity>/<criticality>", cells without
-- an SLA missing) and the asset's criticality, or the product's when the asset
-- inherits it.
-- Fixed findings (mitigated_at set) keep the SLA they were fixed under, so that later
-- policy or criticality changes cannot rewrite past outcomes; a reopened
-- finding is recounted before this runs.
-- authz: by Service.authorizeProduct: for findings locked by an authorized triage change, an import or the recompute job
UPDATE findings f
    JOIN assets a ON a.id = f.asset_id
    JOIN products p ON p.id = a.product_id
SET f.sla_days         = CAST(JSON_EXTRACT(CAST(sqlc.arg(matrix) AS JSON),
                                           CONCAT('$."', f.effective_severity, '/',
                                                  IF(a.criticality = 'inherit', p.criticality, a.criticality), '"'))
                              AS SIGNED),
    f.sla_warning_days = sqlc.arg(warning_days)
WHERE f.product_id = sqlc.arg(product_id)
  AND f.mitigated_at IS NULL
  AND f.id IN (sqlc.slice(ids));

-- name: ExtendSLAGrace :execrows
-- ExtendSLAGrace starts a grace period until grace_until (sla.GraceUntil) if a risk
-- acceptance of the finding ended at ended_at, in the caller's transaction; a longer
-- grace period that is still running is kept.
-- authz: by LockFindingForTriage
UPDATE findings f
SET f.sla_grace_until = IF(f.sla_grace_until > sqlc.arg(grace_until), f.sla_grace_until, sqlc.arg(grace_until))
WHERE f.id = sqlc.arg(id)
  AND EXISTS (SELECT 1
              FROM triage_decisions d
              WHERE d.finding_id = f.id
                AND d.state = 'risk_accepted'
                AND d.ended_at = sqlc.arg(ended_at));

-- ---------------------------------------------------------------------------
-- Proposals. Changes lock the finding first, then the proposal.
-- ---------------------------------------------------------------------------

-- name: InsertProposal :execlastid
-- authz: by LockFindingForTriage
INSERT INTO triage_proposals (finding_id, product_id, kind, state, justification, expires_at, duplicate_of_id,
                              version_scope, severity, proposed_by, created_at)
VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?);

-- name: SetPendingProposal :exec
-- authz: by LockFindingForTriage
UPDATE findings
SET pending_proposal_id = ?
WHERE id = ?;

-- name: GetProposalFinding :one
-- authz: by Service.resolveProposal: the proposal's finding is locked and authorized before the proposal is used
SELECT finding_id
FROM triage_proposals
WHERE id = ?;

-- name: LockProposal :one
-- authz: by LockFindingForTriage: a proposal of another finding is rejected
SELECT id, finding_id, kind, state, justification, expires_at, duplicate_of_id, version_scope, severity, proposed_by,
       status
FROM triage_proposals
WHERE id = ?
FOR UPDATE;

-- name: ResolveProposal :exec
-- authz: by LockProposal: or the pending proposal of the locked finding (supersede)
UPDATE triage_proposals
SET status = ?, resolved_by = ?, resolved_at = ?, resolution_reason = ?, decision_id = ?
WHERE id = ?;

-- name: ListProposalsByID :many
-- authz: by Service.ListProposals: IDs from the scoped proposal query, or the pending proposal of a finding the caller sees
SELECT pr.id, pr.finding_id, pr.kind, pr.state, pr.justification, pr.expires_at, pr.duplicate_of_id,
       COALESCE(df.title, '') AS duplicate_of_title, pr.version_scope, pr.severity, pr.proposed_by,
       pu.username AS proposer_username, pu.display_name AS proposer_display_name,
       pu.disabled_at AS proposer_disabled_at, pr.created_at, pr.status, pr.resolved_by,
       COALESCE(ru.username, '') AS resolver_username, COALESCE(ru.display_name, '') AS resolver_display_name,
       ru.disabled_at AS resolver_disabled_at, pr.resolved_at, pr.resolution_reason, pr.decision_id,
       f.title AS finding_title, f.effective_severity AS finding_severity, f.severity AS finding_resolved_severity,
       f.severity_override AS finding_severity_override, f.product_id, p.team_id, p.slug AS product_slug,
       p.name AS product_name
FROM triage_proposals pr
         JOIN findings f ON f.id = pr.finding_id
         JOIN products p ON p.id = f.product_id
         JOIN users pu ON pu.id = pr.proposed_by
         LEFT JOIN users ru ON ru.id = pr.resolved_by
         LEFT JOIN findings df ON df.id = pr.duplicate_of_id
WHERE pr.id IN (sqlc.slice(ids))
ORDER BY pr.id DESC;

-- name: ListProposalVersions :many
-- authz: by ListProposalsByID
SELECT proposal_id, version_id
FROM triage_proposal_versions
WHERE proposal_id IN (sqlc.slice(proposal_ids))
ORDER BY proposal_id, version_id;

-- name: ListInconsistentProposals :many
-- ListInconsistentProposals returns findings whose pending proposal is not pending
-- or belongs to another finding, and pending proposals their finding does not
-- reference.
-- authz: unscoped: cli: triagex findings verify
SELECT f.id AS finding_id, CAST(f.pending_proposal_id AS SIGNED) AS proposal_id
FROM triage_proposals pr
         JOIN findings f ON f.pending_proposal_id = pr.id
WHERE pr.status <> 'pending' OR pr.finding_id <> f.id
UNION ALL
SELECT pr.finding_id, pr.id
FROM triage_proposals pr
         JOIN findings f ON f.id = pr.finding_id
WHERE pr.status = 'pending' AND (f.pending_proposal_id IS NULL OR f.pending_proposal_id <> pr.id);

-- ---------------------------------------------------------------------------
-- Expiry of risk acceptances
-- ---------------------------------------------------------------------------

-- name: ListExpiredDecisions :many
-- authz: unscoped: job: expiry of risk acceptances
SELECT id, finding_id
FROM triage_decisions
WHERE ended_at IS NULL AND expires_at <= sqlc.arg(now)
ORDER BY expires_at, id
LIMIT ?;

-- name: GetOpenDecisionForUpdate :one
-- authz: unscoped: job: expiry of risk acceptances
SELECT id, finding_id, state, expires_at
FROM triage_decisions
WHERE id = ? AND ended_at IS NULL
FOR UPDATE;

-- name: ExpireOccurrences :execrows
-- authz: unscoped: job: expiry of risk acceptances
UPDATE occurrences
SET triage_state = 'confirmed', decision_id = NULL
WHERE decision_id = ?;

-- name: EndDecision :execrows
-- authz: unscoped: job: expiry of risk acceptances
UPDATE triage_decisions
SET ended_at = ?, end_reason = ?
WHERE id = ? AND ended_at IS NULL;

-- ---------------------------------------------------------------------------
-- History and comments
-- ---------------------------------------------------------------------------

-- name: InsertEvent :exec
-- authz: by Service.triage: events of changes authorized for their caller (triage, comments)
INSERT INTO finding_events (finding_id, version_id, actor_id, type, details, created_at)
VALUES (?, ?, ?, ?, ?, ?);

-- name: ListEvents :many
-- ListEvents returns the history of a finding before before_id, newest first.
-- authz: by Service.authorizeFinding: finding.view on the finding
SELECT e.id, e.version_id, COALESCE(v.name, '') AS version_name, e.actor_id,
       COALESCE(u.username, '') AS actor_username, COALESCE(u.display_name, '') AS actor_display_name,
       u.disabled_at AS actor_disabled_at, e.type, e.details, e.created_at
FROM finding_events e
         LEFT JOIN versions v ON v.id = e.version_id
         LEFT JOIN users u ON u.id = e.actor_id
WHERE e.finding_id = sqlc.arg(finding_id) AND e.id < sqlc.arg(before_id)
ORDER BY e.id DESC
LIMIT ?;

-- name: LockFindingForComment :one
-- LockFindingForComment serializes the comments of a finding, so that their number
-- is counted reliably (MaxCommentsPerFinding).
-- authz: by Service.authorizeFinding: finding.comment on the finding before it is locked
SELECT id
FROM findings
WHERE id = ?
FOR UPDATE;

-- name: CountComments :one
-- authz: by LockFindingForComment
SELECT COUNT(*)
FROM finding_comments
WHERE finding_id = ?;

-- name: InsertComment :execlastid
-- authz: by Service.authorizeFinding: finding.comment on the finding
INSERT INTO finding_comments (finding_id, author_id, body, created_at)
VALUES (?, ?, ?, ?);

-- name: GetCommentForUpdate :one
-- authz: by GetCommentFinding
SELECT id, finding_id, author_id, body, deleted_at
FROM finding_comments
WHERE id = ?
FOR UPDATE;

-- name: GetCommentFinding :one
-- authz: by Service.changeComment: finding.comment on the comment's product before the comment is locked
SELECT c.finding_id, f.product_id, p.team_id
FROM finding_comments c
         JOIN findings f ON f.id = c.finding_id
         JOIN products p ON p.id = f.product_id
WHERE c.id = ?;

-- name: UpdateCommentBody :exec
-- authz: by GetCommentForUpdate
UPDATE finding_comments
SET body = ?, edited_at = ?
WHERE id = ?;

-- name: DeleteComment :exec
-- authz: by GetCommentForUpdate
UPDATE finding_comments
SET deleted_at = ?
WHERE id = ?;

-- name: ListCommentsByID :many
-- authz: by ListEvents: comments named by the history of a finding the caller sees, or the caller's comment just changed
SELECT c.id, c.author_id, u.username, u.display_name, u.disabled_at, c.body, c.created_at, c.edited_at,
       c.deleted_at
FROM finding_comments c
         JOIN users u ON u.id = c.author_id
WHERE c.id IN (sqlc.slice(ids));

-- name: ListUsersByID :many
-- ListUsersByID returns the people named in history events (assignees).
SELECT id, username, display_name, disabled_at
FROM users
WHERE id IN (sqlc.slice(ids));

-- ---------------------------------------------------------------------------
-- Quality gates. A finding matches a gate rule in a version when its
-- occurrence there is active (open, new or confirmed) at or above the rule's
-- severity rank; unknown severity (rank 0) counts as critical and always matches.
-- New: the occurrence was detected first or reopened by the scan.
-- ---------------------------------------------------------------------------

-- name: GetScanForGate :one
-- authz: by Service.Gate: scan.view and finding.view on the returned scan's product
SELECT s.id, s.product_id, p.team_id, s.status, s.mitigations_held, s.held_status, s.format, s.stats
FROM scans s
         JOIN products p ON p.id = s.product_id
WHERE s.id = ?;

-- name: ListGateTargets :many
-- The versions a scan was applied to or superseded in, with their assets'
-- default versions (the baselines of introduced rules).
-- authz: by GetScanForGate: scan.view and finding.view on the scan's product (Service.Gate)
SELECT t.version_id, v.name AS version_name, t.asset_id, a.type AS asset_type, a.name AS asset_name,
       a.default_version_id, t.status
FROM scan_targets t
         JOIN versions v ON v.id = t.version_id
         JOIN assets a ON a.id = t.asset_id
WHERE t.scan_id = ?
ORDER BY a.name, a.id, v.name, v.id;

-- name: ListScanMitigated :many
-- The occurrences a scan mitigated (the last mitigation of each), by occurrence ID.
-- authz: by GetScanForGate: scan.view and finding.view on the scan's product (Service.ScanMitigations)
SELECT o.id AS occurrence_id, o.status, o.mitigated_at, f.id AS finding_id, f.title, f.kind, f.effective_severity,
       f.vulnerability_id, f.package, o.mitigation_confirmed_by,
       COALESCE(u.username, '') AS confirmer_username, COALESCE(u.display_name, '') AS confirmer_display_name,
       u.disabled_at AS confirmer_disabled_at
FROM occurrences o
         JOIN findings f ON f.id = o.finding_id
         LEFT JOIN users u ON u.id = o.mitigation_confirmed_by
WHERE o.mitigated_scan_id = CAST(sqlc.arg(scan_id) AS SIGNED) AND o.id > sqlc.arg(after_id)
ORDER BY o.id
LIMIT ?;

-- name: ListScanHeld :many
-- The occurrences a held scan would mitigate, by occurrence ID.
-- authz: by GetScanForGate: scan.view and finding.view on the scan's product (Service.ScanMitigations)
SELECT DISTINCT o.id AS occurrence_id, o.status, o.mitigated_at, f.id AS finding_id, f.title, f.kind,
                f.effective_severity, f.vulnerability_id, f.package
FROM held_mitigations h
         JOIN occurrences o ON o.id = h.occurrence_id
         JOIN findings f ON f.id = o.finding_id
WHERE h.scan_id = sqlc.arg(scan_id) AND h.mitigates = TRUE AND h.occurrence_id > sqlc.arg(after_id)
ORDER BY o.id
LIMIT ?;

-- name: CountActiveInVersion :one
-- authz: by GetScanForGate
SELECT COUNT(*)
FROM occurrences o
         JOIN findings f ON f.id = o.finding_id
         LEFT JOIN finding_intel fi ON fi.finding_id = f.id
         LEFT JOIN finding_risk fr ON fr.finding_id = f.id
WHERE o.version_id = sqlc.arg(version_id) AND o.triage_state IN ('new', 'confirmed') AND o.status = 'open'
  AND (f.severity_rank >= sqlc.arg(min_rank) OR f.severity_rank = 0)
  AND (COALESCE(fi.kev, FALSE) OR CAST(sqlc.arg(kev_only) AS UNSIGNED) = 0)
  AND (CAST(sqlc.arg(min_epss) AS SIGNED) < 0 OR fi.epss_band >= CAST(sqlc.arg(min_epss) AS SIGNED) / 100)
  AND (CAST(sqlc.arg(min_risk) AS SIGNED) < 0 OR fr.score >= CAST(sqlc.arg(min_risk) AS SIGNED));

-- name: ListActiveInVersion :many
-- authz: by GetScanForGate
SELECT f.id, f.title, f.effective_severity, o.triage_state, f.vulnerability_id, f.package
FROM occurrences o
         JOIN findings f ON f.id = o.finding_id
         LEFT JOIN finding_intel fi ON fi.finding_id = f.id
         LEFT JOIN finding_risk fr ON fr.finding_id = f.id
WHERE o.version_id = sqlc.arg(version_id) AND o.triage_state IN ('new', 'confirmed') AND o.status = 'open'
  AND (f.severity_rank >= sqlc.arg(min_rank) OR f.severity_rank = 0)
  AND (COALESCE(fi.kev, FALSE) OR CAST(sqlc.arg(kev_only) AS UNSIGNED) = 0)
  AND (CAST(sqlc.arg(min_epss) AS SIGNED) < 0 OR fi.epss_band >= CAST(sqlc.arg(min_epss) AS SIGNED) / 100)
  AND (CAST(sqlc.arg(min_risk) AS SIGNED) < 0 OR fr.score >= CAST(sqlc.arg(min_risk) AS SIGNED))
ORDER BY IF(f.severity_rank = 0, 6, f.severity_rank) DESC, f.id
LIMIT ?;

-- name: CountNewInVersion :one
-- authz: by GetScanForGate
SELECT COUNT(*)
FROM occurrences o
         JOIN findings f ON f.id = o.finding_id
         LEFT JOIN finding_intel fi ON fi.finding_id = f.id
         LEFT JOIN finding_risk fr ON fr.finding_id = f.id
WHERE o.version_id = sqlc.arg(version_id) AND o.triage_state IN ('new', 'confirmed') AND o.status = 'open'
  AND (o.first_scan_id = sqlc.arg(first_scan_id) OR o.reopened_scan_id = sqlc.arg(reopened_scan_id))
  AND (f.severity_rank >= sqlc.arg(min_rank) OR f.severity_rank = 0)
  AND (COALESCE(fi.kev, FALSE) OR CAST(sqlc.arg(kev_only) AS UNSIGNED) = 0)
  AND (CAST(sqlc.arg(min_epss) AS SIGNED) < 0 OR fi.epss_band >= CAST(sqlc.arg(min_epss) AS SIGNED) / 100)
  AND (CAST(sqlc.arg(min_risk) AS SIGNED) < 0 OR fr.score >= CAST(sqlc.arg(min_risk) AS SIGNED));

-- name: ListNewInVersion :many
-- authz: by GetScanForGate
SELECT f.id, f.title, f.effective_severity, o.triage_state, f.vulnerability_id, f.package
FROM occurrences o
         JOIN findings f ON f.id = o.finding_id
         LEFT JOIN finding_intel fi ON fi.finding_id = f.id
         LEFT JOIN finding_risk fr ON fr.finding_id = f.id
WHERE o.version_id = sqlc.arg(version_id) AND o.triage_state IN ('new', 'confirmed') AND o.status = 'open'
  AND (o.first_scan_id = sqlc.arg(first_scan_id) OR o.reopened_scan_id = sqlc.arg(reopened_scan_id))
  AND (f.severity_rank >= sqlc.arg(min_rank) OR f.severity_rank = 0)
  AND (COALESCE(fi.kev, FALSE) OR CAST(sqlc.arg(kev_only) AS UNSIGNED) = 0)
  AND (CAST(sqlc.arg(min_epss) AS SIGNED) < 0 OR fi.epss_band >= CAST(sqlc.arg(min_epss) AS SIGNED) / 100)
  AND (CAST(sqlc.arg(min_risk) AS SIGNED) < 0 OR fr.score >= CAST(sqlc.arg(min_risk) AS SIGNED))
ORDER BY IF(f.severity_rank = 0, 6, f.severity_rank) DESC, f.id
LIMIT ?;

-- name: CountOverdueInVersion :one
-- Active findings of the version whose SLA is overdue at now.
-- authz: by GetScanForGate
SELECT COUNT(*)
FROM occurrences o
         JOIN findings f ON f.id = o.finding_id
         LEFT JOIN finding_intel fi ON fi.finding_id = f.id
         LEFT JOIN finding_risk fr ON fr.finding_id = f.id
WHERE o.version_id = sqlc.arg(version_id) AND o.triage_state IN ('new', 'confirmed') AND o.status = 'open'
  AND f.counted_active_count > 0 AND f.sla_due_at <= sqlc.arg(now)
  AND (f.severity_rank >= sqlc.arg(min_rank) OR f.severity_rank = 0)
  AND (COALESCE(fi.kev, FALSE) OR CAST(sqlc.arg(kev_only) AS UNSIGNED) = 0)
  AND (CAST(sqlc.arg(min_epss) AS SIGNED) < 0 OR fi.epss_band >= CAST(sqlc.arg(min_epss) AS SIGNED) / 100)
  AND (CAST(sqlc.arg(min_risk) AS SIGNED) < 0 OR fr.score >= CAST(sqlc.arg(min_risk) AS SIGNED));

-- name: ListOverdueInVersion :many
-- authz: by GetScanForGate
SELECT f.id, f.title, f.effective_severity, o.triage_state, f.vulnerability_id, f.package
FROM occurrences o
         JOIN findings f ON f.id = o.finding_id
         LEFT JOIN finding_intel fi ON fi.finding_id = f.id
         LEFT JOIN finding_risk fr ON fr.finding_id = f.id
WHERE o.version_id = sqlc.arg(version_id) AND o.triage_state IN ('new', 'confirmed') AND o.status = 'open'
  AND f.counted_active_count > 0 AND f.sla_due_at <= sqlc.arg(now)
  AND (f.severity_rank >= sqlc.arg(min_rank) OR f.severity_rank = 0)
  AND (COALESCE(fi.kev, FALSE) OR CAST(sqlc.arg(kev_only) AS UNSIGNED) = 0)
  AND (CAST(sqlc.arg(min_epss) AS SIGNED) < 0 OR fi.epss_band >= CAST(sqlc.arg(min_epss) AS SIGNED) / 100)
  AND (CAST(sqlc.arg(min_risk) AS SIGNED) < 0 OR fr.score >= CAST(sqlc.arg(min_risk) AS SIGNED))
ORDER BY IF(f.severity_rank = 0, 6, f.severity_rank) DESC, f.id
LIMIT ?;

-- name: GetGateBaseline :one
-- A version of the scan's asset by ID (the default) or by exact name.
-- authz: by GetScanForGate: the asset of the gated scan (Service.Gate)
SELECT id, name
FROM versions
WHERE asset_id = sqlc.arg(asset_id)
  AND (id = sqlc.narg(id) OR name = sqlc.narg(name));

-- name: ListScopeTools :many
-- The format and tool of every scope of a version: what scanned it.
-- authz: by GetScanForGate: the baseline of the gated scan's asset (Service.Gate)
SELECT format, tool
FROM scan_scopes
WHERE version_id = ?;

-- name: CountIntroducedInVersion :one
-- Active findings of the version whose occurrence in the baseline is missing or
-- mitigated.
-- authz: by GetScanForGate
SELECT COUNT(*)
FROM occurrences o
         JOIN findings f ON f.id = o.finding_id
         LEFT JOIN finding_intel fi ON fi.finding_id = f.id
         LEFT JOIN finding_risk fr ON fr.finding_id = f.id
WHERE o.version_id = sqlc.arg(version_id) AND o.triage_state IN ('new', 'confirmed') AND o.status = 'open'
  AND (f.severity_rank >= sqlc.arg(min_rank) OR f.severity_rank = 0)
  AND (COALESCE(fi.kev, FALSE) OR CAST(sqlc.arg(kev_only) AS UNSIGNED) = 0)
  AND (CAST(sqlc.arg(min_epss) AS SIGNED) < 0 OR fi.epss_band >= CAST(sqlc.arg(min_epss) AS SIGNED) / 100)
  AND (CAST(sqlc.arg(min_risk) AS SIGNED) < 0 OR fr.score >= CAST(sqlc.arg(min_risk) AS SIGNED))
  AND NOT EXISTS (SELECT 1
                  FROM occurrences b
                  WHERE b.finding_id = o.finding_id AND b.version_id = sqlc.arg(baseline_id) AND b.status = 'open');

-- name: ListIntroducedInVersion :many
-- authz: by GetScanForGate
SELECT f.id, f.title, f.effective_severity, o.triage_state, f.vulnerability_id, f.package
FROM occurrences o
         JOIN findings f ON f.id = o.finding_id
         LEFT JOIN finding_intel fi ON fi.finding_id = f.id
         LEFT JOIN finding_risk fr ON fr.finding_id = f.id
WHERE o.version_id = sqlc.arg(version_id) AND o.triage_state IN ('new', 'confirmed') AND o.status = 'open'
  AND (f.severity_rank >= sqlc.arg(min_rank) OR f.severity_rank = 0)
  AND (COALESCE(fi.kev, FALSE) OR CAST(sqlc.arg(kev_only) AS UNSIGNED) = 0)
  AND (CAST(sqlc.arg(min_epss) AS SIGNED) < 0 OR fi.epss_band >= CAST(sqlc.arg(min_epss) AS SIGNED) / 100)
  AND (CAST(sqlc.arg(min_risk) AS SIGNED) < 0 OR fr.score >= CAST(sqlc.arg(min_risk) AS SIGNED))
  AND NOT EXISTS (SELECT 1
                  FROM occurrences b
                  WHERE b.finding_id = o.finding_id AND b.version_id = sqlc.arg(baseline_id) AND b.status = 'open')
ORDER BY IF(f.severity_rank = 0, 6, f.severity_rank) DESC, f.id
LIMIT ?;

-- ---------------------------------------------------------------------------
-- Saved filters: a query string of the list operation,
-- personal, of a team or of the instance.
-- ---------------------------------------------------------------------------

-- name: ListSavedFilters :many
-- ListSavedFilters returns the caller's personal filters, the instance filters and
-- the filters of the given teams and of the teams of the given products.
-- authz: by Service.SavedFilters: own filters, and teams from the caller's finding.view scope
SELECT sf.id,
       sf.scope,
       sf.team_id,
       t.name AS team_name,
       sf.name,
       sf.query,
       sf.created_at,
       sf.updated_at,
       sf.user_id,
       cu.username AS created_by_username,
       cu.display_name AS created_by_display_name,
       sf.updated_by,
       uu.username AS updated_by_username,
       uu.display_name AS updated_by_display_name
FROM saved_filters sf
         JOIN users cu ON cu.id = sf.user_id
         LEFT JOIN users uu ON uu.id = sf.updated_by
         LEFT JOIN teams t ON t.id = sf.team_id
WHERE (sf.scope = 'personal' AND sf.user_id = sqlc.arg(user_id))
   OR sf.scope = 'instance'
   OR (sf.scope = 'team' AND (sf.team_id IN (sqlc.slice(team_ids))
       OR sf.team_id IN (SELECT p.team_id FROM products p WHERE p.id IN (sqlc.slice(product_ids)))))
ORDER BY FIELD(sf.scope, 'personal', 'team', 'instance'), t.name, sf.team_id, sf.name, sf.id;

-- name: GetSavedFilter :one
-- authz: by Service.savedFilterFor: personal filters only for their owner, shared ones by their scope
SELECT sf.id,
       sf.scope,
       sf.team_id,
       t.name AS team_name,
       sf.name,
       sf.query,
       sf.created_at,
       sf.updated_at,
       sf.user_id,
       cu.username AS created_by_username,
       cu.display_name AS created_by_display_name,
       sf.updated_by,
       uu.username AS updated_by_username,
       uu.display_name AS updated_by_display_name
FROM saved_filters sf
         JOIN users cu ON cu.id = sf.user_id
         LEFT JOIN users uu ON uu.id = sf.updated_by
         LEFT JOIN teams t ON t.id = sf.team_id
WHERE sf.id = ?;

-- name: LockSavedFilter :one
-- authz: by Service.savedFilterFor
SELECT id, scope, team_id, user_id, name, query
FROM saved_filters
WHERE id = ?
FOR UPDATE;

-- name: CountPersonalFilters :one
-- authz: by person: the caller's own filters
SELECT COUNT(*)
FROM saved_filters
WHERE user_id = ? AND scope = 'personal';

-- name: CountTeamFilters :one
-- authz: by Service.authorizeScope: saved_filter.publish on the team
SELECT COUNT(*)
FROM saved_filters
WHERE scope = 'team' AND team_id = ?;

-- name: LockInstanceFilters :one
-- LockInstanceFilters counts the instance filters with next-key locks on their
-- index range, so that concurrent publications wait (the instance limit).
-- authz: by Service.authorizeScope: saved_filter.publish in the global scope
SELECT COUNT(*)
FROM saved_filters
WHERE scope = 'instance' AND team_id IS NULL
FOR UPDATE;

-- name: LockUserForSavedFilters :one
-- LockUserForSavedFilters serializes the personal saved-filter changes of a person, so
-- that the per-person limit holds under concurrent requests.
SELECT id
FROM users
WHERE id = ?
FOR UPDATE;

-- name: LockTeamForSavedFilters :one
-- LockTeamForSavedFilters serializes the filter changes of a team (the team limit).
-- authz: by Service.authorizeScope: saved_filter.publish on the team
SELECT id
FROM teams
WHERE id = ?
FOR UPDATE;

-- name: InsertSavedFilter :execlastid
-- authz: by Service.authorizeScope: the caller's own, or saved_filter.publish on the scope
INSERT INTO saved_filters (user_id, scope, team_id, name, query, created_at, updated_at, updated_by)
VALUES (?, ?, ?, ?, ?, ?, ?, ?);

-- name: UpdateSavedFilter :execrows
-- authz: by Service.savedFilterFor
UPDATE saved_filters
SET name = ?, query = ?, updated_at = ?, updated_by = ?
WHERE id = ?;

-- name: DeleteSavedFilter :execrows
-- authz: by Service.savedFilterFor
DELETE FROM saved_filters
WHERE id = ?;

-- name: TeamHasProducts :one
-- TeamHasProducts reports whether any of the given products belongs to the team.
-- authz: by Service.seesTeam: the products come from the caller's finding.view scope
SELECT EXISTS(SELECT 1 FROM products WHERE team_id = sqlc.arg(team_id) AND id IN (sqlc.slice(product_ids)));

-- name: GetTeamName :one
-- authz: by Service.seesTeam: the caller's finding.view covers the team
SELECT name
FROM teams
WHERE id = ?;

-- ---------------------------------------------------------------------------
-- Dashboards
-- ---------------------------------------------------------------------------

-- name: RecordMetricsChange :exec
-- RecordMetricsChange appends to the change log of the dashboards, in the transaction
-- that changed findings of the product: the metrics.refresh job then refreshes the
-- product's summary.
-- authz: unscoped: import: called by the import, the held-mitigation confirmation, triage changes, the expiry and SLA recompute jobs, each after its own authorization
INSERT INTO metrics_changes (product_id)
VALUES (?);

-- ---------------------------------------------------------------------------
-- Remediation view: the active vulnerabilities whose present sources
-- report a fix, grouped by package, installed version and fixed versions. A finding
-- has one occurrence per version, and the product view reads one version per asset,
-- so counted occurrences are findings.
-- ---------------------------------------------------------------------------

-- name: GetVersionProduct :one
-- authz: by Service.VersionRemediation: authorizes the returned product
SELECT v.id, a.product_id, p.team_id
FROM versions v
         JOIN assets a ON a.id = v.asset_id
         JOIN products p ON p.id = a.product_id
WHERE v.id = ?;

-- name: ListVersionRemediation :many
-- authz: by Service.VersionRemediation
SELECT f.package, os.installed_version, os.fixed_versions,
       CAST(COUNT(DISTINCT f.id) AS SIGNED) AS findings,
       CAST(COUNT(DISTINCT f.asset_id) AS SIGNED) AS assets,
       CAST(COUNT(DISTINCT IF(f.effective_severity = 'critical', f.id, NULL)) AS SIGNED) AS critical,
       CAST(COUNT(DISTINCT IF(f.effective_severity = 'high', f.id, NULL)) AS SIGNED) AS high,
       CAST(COUNT(DISTINCT IF(f.effective_severity = 'medium', f.id, NULL)) AS SIGNED) AS medium,
       CAST(COUNT(DISTINCT IF(f.effective_severity = 'low', f.id, NULL)) AS SIGNED) AS low,
       CAST(COUNT(DISTINCT IF(f.effective_severity = 'info', f.id, NULL)) AS SIGNED) AS info,
       CAST(COUNT(DISTINCT IF(f.effective_severity = 'unknown', f.id, NULL)) AS SIGNED) AS unknown
FROM occurrences o
         JOIN findings f ON f.id = o.finding_id
         JOIN occurrence_sources os ON os.occurrence_id = o.id
WHERE o.version_id = sqlc.arg(version_id)
  AND o.status = 'open'
  AND o.triage_state IN ('new', 'confirmed')
  -- Implied by the source's fix state (an occurrence has the best one of its present
  -- sources), but filtered in the index before the findings are read.
  AND o.fix_state = 'available'
  AND f.kind = 'vulnerability'
  AND os.present = TRUE
  AND os.fix_state = 'available'
GROUP BY f.package, os.installed_version, os.fixed_versions
ORDER BY critical DESC, high DESC, medium DESC, low DESC, info DESC, unknown DESC, findings DESC, f.package,
         os.installed_version, os.fixed_versions
LIMIT ?;

-- name: CountVersionFixStates :many
-- authz: by Service.VersionRemediation
SELECT o.fix_state, CAST(COUNT(*) AS SIGNED) AS findings
FROM occurrences o
         JOIN findings f ON f.id = o.finding_id
WHERE o.version_id = sqlc.arg(version_id)
  AND o.status = 'open'
  AND o.triage_state IN ('new', 'confirmed')
  AND f.kind = 'vulnerability'
GROUP BY o.fix_state;

-- name: ListProductRemediation :many
-- authz: by Service.ProductRemediation
SELECT f.package, os.installed_version, os.fixed_versions,
       CAST(COUNT(DISTINCT f.id) AS SIGNED) AS findings,
       CAST(COUNT(DISTINCT f.asset_id) AS SIGNED) AS assets,
       CAST(COUNT(DISTINCT IF(f.effective_severity = 'critical', f.id, NULL)) AS SIGNED) AS critical,
       CAST(COUNT(DISTINCT IF(f.effective_severity = 'high', f.id, NULL)) AS SIGNED) AS high,
       CAST(COUNT(DISTINCT IF(f.effective_severity = 'medium', f.id, NULL)) AS SIGNED) AS medium,
       CAST(COUNT(DISTINCT IF(f.effective_severity = 'low', f.id, NULL)) AS SIGNED) AS low,
       CAST(COUNT(DISTINCT IF(f.effective_severity = 'info', f.id, NULL)) AS SIGNED) AS info,
       CAST(COUNT(DISTINCT IF(f.effective_severity = 'unknown', f.id, NULL)) AS SIGNED) AS unknown
-- A join, not IN (subquery): a version is the default of one asset, and the semi-join
-- removed duplicates with a temporary table.
FROM assets a
         JOIN occurrences o ON o.version_id = a.default_version_id
         JOIN findings f ON f.id = o.finding_id
         JOIN occurrence_sources os ON os.occurrence_id = o.id
WHERE a.product_id = sqlc.arg(product_id)
  AND a.archived_at IS NULL
  AND o.status = 'open'
  AND o.triage_state IN ('new', 'confirmed')
  AND o.fix_state = 'available' -- see ListVersionRemediation
  AND f.kind = 'vulnerability'
  AND os.present = TRUE
  AND os.fix_state = 'available'
GROUP BY f.package, os.installed_version, os.fixed_versions
ORDER BY critical DESC, high DESC, medium DESC, low DESC, info DESC, unknown DESC, findings DESC, f.package,
         os.installed_version, os.fixed_versions
LIMIT ?;

-- name: CountProductFixStates :many
-- authz: by Service.ProductRemediation
SELECT o.fix_state, CAST(COUNT(*) AS SIGNED) AS findings
FROM assets a
         JOIN occurrences o ON o.version_id = a.default_version_id
         JOIN findings f ON f.id = o.finding_id
WHERE a.product_id = sqlc.arg(product_id)
  AND a.archived_at IS NULL
  AND o.status = 'open'
  AND o.triage_state IN ('new', 'confirmed')
  AND f.kind = 'vulnerability'
GROUP BY o.fix_state;

-- name: ListRuleCandidates :many
-- authz: unscoped: job: assign.apply of a product, requested with catalog.manage on it
-- The open findings of a product without an assignee, with the details
-- of their first source, whose location the rules match.
SELECT f.id, f.asset_id, s.details
FROM findings f
         JOIN finding_sources s ON s.id = (SELECT MIN(s2.id) FROM finding_sources s2 WHERE s2.finding_id = f.id)
WHERE f.product_id = sqlc.arg(product_id) AND f.id > sqlc.arg(after) AND f.assignee_id IS NULL AND f.open_count > 0
ORDER BY f.id
LIMIT ?;

-- name: LockUnassignedFindings :many
-- authz: unscoped: job: assign.apply of a product, requested with catalog.manage on it
SELECT id FROM findings
WHERE product_id = sqlc.arg(product_id) AND id IN (sqlc.slice(ids)) AND assignee_id IS NULL
ORDER BY id
FOR UPDATE;

-- name: ListPresentSourcesOfKind :many
-- ListPresentSourcesOfKind returns the sources of one kind that a scope reports, for
-- re-applying its findings of that kind.
-- authz: unscoped: job: license.reevaluate re-applies the license findings of scopes after a policy change
SELECT os.occurrence_id, os.source_id
FROM occurrence_sources os
         JOIN finding_sources fs ON fs.id = os.source_id
WHERE os.scope_id = sqlc.arg(scope_id)
  AND os.present = TRUE
  AND fs.kind = sqlc.arg(kind)
ORDER BY os.occurrence_id, os.source_id;

-- name: GetManualSource :one
-- GetManualSource returns the source of a manual finding with its
-- finding's asset and product.
-- authz: by LockManual: the caller authorized the change of the manual finding
SELECT fs.id, fs.fingerprint, fs.kind, fs.title, fs.severity, fs.severity_source, fs.cvss_version,
       fs.cvss_vector, fs.cvss_score, fs.details, f.asset_id, f.product_id
FROM finding_sources fs
         JOIN findings f ON f.id = fs.finding_id
WHERE fs.finding_id = ?
  AND fs.format = 'manual'
  AND f.source_type = 'manual'
FOR UPDATE;

-- name: MarkManualSourceAbsent :execrows
-- MarkManualSourceAbsent records that a retest no longer found a manual finding in a
-- version.
-- authz: by Import.MarkAbsent: the caller authorized the retest of the manual finding
UPDATE occurrence_sources os
    JOIN occurrences o ON o.id = os.occurrence_id
SET os.present      = FALSE,
    os.last_scan_id = sqlc.arg(scan_id)
WHERE o.finding_id = sqlc.arg(finding_id)
  AND o.version_id = sqlc.arg(version_id)
  AND os.source_id = sqlc.arg(source_id)
  AND os.present;

-- name: GetOccurrenceOfFinding :one
-- authz: by Import.MarkAbsent: the caller authorized the retest of the manual finding
SELECT id, status
FROM occurrences
WHERE finding_id = ?
  AND version_id = ?;

-- name: UpdateManualSourceContent :execrows
-- authz: by Service.EditManual: the caller authorized the change of the manual finding
UPDATE finding_sources
SET kind            = sqlc.arg(kind),
    title           = sqlc.arg(title),
    severity        = sqlc.arg(severity),
    severity_source = sqlc.arg(severity_source),
    cvss_version    = sqlc.arg(cvss_version),
    cvss_vector     = sqlc.arg(cvss_vector),
    cvss_score      = sqlc.narg(cvss_score),
    details         = sqlc.arg(details)
WHERE id = sqlc.arg(id);

-- name: UpdateManualFindingContent :execrows
-- authz: by Service.EditManual: the caller authorized the change of the manual finding
UPDATE findings
SET kind            = sqlc.arg(kind),
    title           = sqlc.arg(title),
    severity        = sqlc.arg(severity),
    severity_source = sqlc.arg(severity_source)
WHERE id = sqlc.arg(id);

-- name: ListWrongSourceTypes :many
-- ListWrongSourceTypes returns the findings with after_id < id <= until_id whose
-- source type is unknown (the CHECK was dropped) or does not match their
-- manual_findings row: manual findings have one, scanner findings none.
-- authz: unscoped: cli: triagex findings verify
SELECT f.id, f.source_type, CAST(mf.finding_id IS NOT NULL AS SIGNED) AS has_manual_row
FROM findings f
         LEFT JOIN manual_findings mf ON mf.finding_id = f.id
WHERE f.id > sqlc.arg(after_id)
  AND f.id <= sqlc.arg(until_id)
  AND (f.source_type NOT IN ('scanner', 'manual') OR (f.source_type = 'manual') <> (mf.finding_id IS NOT NULL))
ORDER BY f.id;
