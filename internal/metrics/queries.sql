-- Queries of the dashboards. The aggregates of one product serve both the
-- metrics.refresh job, which stores them as the product's summary, and the live
-- product dashboard, so the two cannot disagree on a definition.

-- ---------------------------------------------------------------------------
-- Aggregates of one product (live and for the summary)
-- ---------------------------------------------------------------------------

-- name: AggregateAssets :many
-- AggregateAssets counts a product's findings per asset and effective severity: the
-- counted active ones, their SLA status at now, and the findings first
-- seen and mitigated in the two windows.
-- authz: by Service.authorizeProduct: finding.view on the product for the live dashboard; the metrics.refresh job (Service.Refresh) for every product
SELECT f.asset_id,
       f.effective_severity                                                             AS severity,
       CAST(SUM(f.counted_active_count > 0) AS SIGNED)                                  AS active,
       CAST(SUM(f.counted_active_count > 0 AND f.sla_due_at IS NOT NULL
           AND f.sla_due_at <= CAST(sqlc.arg(now) AS DATETIME(6))) AS SIGNED) AS overdue,
       CAST(SUM(f.counted_active_count > 0 AND f.sla_due_at IS NOT NULL
           AND f.sla_due_at > CAST(sqlc.arg(now) AS DATETIME(6))
           AND f.sla_due_at < CAST(sqlc.arg(now) AS DATETIME(6)) + INTERVAL f.sla_warning_days DAY)
           AS SIGNED)                                                                   AS due_soon,
       CAST(SUM(f.first_seen_at >= CAST(sqlc.arg(week_from) AS DATETIME(6))) AS SIGNED)                      AS new_week,
       CAST(SUM(f.first_seen_at >= CAST(sqlc.arg(month_from) AS DATETIME(6))) AS SIGNED)                     AS new_month,
       CAST(SUM(f.mitigated_at IS NOT NULL AND f.mitigated_at >= CAST(sqlc.arg(week_from) AS DATETIME(6))) AS SIGNED)
                                                                                        AS mitigated_week,
       CAST(SUM(f.mitigated_at IS NOT NULL AND f.mitigated_at >= CAST(sqlc.arg(month_from) AS DATETIME(6))) AS SIGNED)
                                                                                        AS mitigated_month
FROM findings f
WHERE f.product_id = sqlc.arg(product_id)
GROUP BY f.asset_id, f.effective_severity;

-- name: AggregateKEV :many
-- AggregateKEV counts a product's counted active findings whose CVE is in the CISA
-- KEV catalog per effective severity; it starts from the few KEV rows of
-- finding_intel.
-- authz: by Service.authorizeProduct: like AggregateAssets
SELECT f.effective_severity AS severity, COUNT(*) AS findings
FROM finding_intel fi
         JOIN findings f ON f.id = fi.finding_id
WHERE fi.kev = TRUE
  AND fi.product_id = sqlc.arg(product_id)
  AND f.counted_active_count > 0
GROUP BY f.effective_severity;

-- name: AggregatePriorities :many
-- AggregatePriorities counts the counted active findings of a product per severity
-- and priority band; p1, p2 and p3 are the lowest scores of the bands.
-- authz: by Service.authorizeProduct: like AggregateAssets
SELECT f.effective_severity                                                AS severity,
       CAST(SUM(fr.score >= sqlc.arg(p1)) AS SIGNED)                          AS p1,
       CAST(SUM(fr.score >= sqlc.arg(p2) AND fr.score < sqlc.arg(p1)) AS SIGNED) AS p2,
       CAST(SUM(fr.score >= sqlc.arg(p3) AND fr.score < sqlc.arg(p2)) AS SIGNED) AS p3,
       CAST(SUM(fr.score < sqlc.arg(p3)) AS SIGNED)                           AS p4
FROM findings f
         JOIN finding_risk fr ON fr.finding_id = f.id
WHERE f.product_id = sqlc.arg(product_id)
  AND f.counted_active_count > 0
GROUP BY f.effective_severity;

-- name: AggregateTriage :many
-- AggregateTriage counts a product's open findings per effective severity and triage
-- state of their occurrences; a finding with occurrences in two states counts for
-- both (the findings list's status=open&triage=STATE).
-- authz: by Service.authorizeProduct: like AggregateAssets
SELECT f.effective_severity               AS severity,
       o.triage_state,
       CAST(COUNT(DISTINCT f.id) AS SIGNED) AS findings
FROM findings f
         JOIN occurrences o ON o.finding_id = f.id
WHERE f.product_id = sqlc.arg(product_id)
  AND f.open_count > 0
GROUP BY f.effective_severity, o.triage_state;

-- name: AggregateTools :many
-- AggregateTools counts a product's counted active findings per tool and effective
-- severity; a finding of two tools counts for both.
-- authz: by Service.authorizeProduct: like AggregateAssets
SELECT fs.tool,
       f.effective_severity               AS severity,
       CAST(COUNT(DISTINCT f.id) AS SIGNED) AS active
FROM findings f
         JOIN finding_sources fs ON fs.finding_id = f.id
WHERE f.product_id = sqlc.arg(product_id)
  AND f.counted_active_count > 0
GROUP BY fs.tool, f.effective_severity;

-- ---------------------------------------------------------------------------
-- The refresh job
-- ---------------------------------------------------------------------------

-- name: GetState :one
SELECT last_run_at, full_day
FROM metrics_state
WHERE id = 1;

-- name: SetLastRun :exec
UPDATE metrics_state
SET last_run_at = sqlc.arg(last_run_at)
WHERE id = 1;

-- name: SetFullDay :exec
UPDATE metrics_state
SET full_day = sqlc.arg(full_day)
WHERE id = 1;

-- name: ListChanges :many
-- authz: unscoped: job: metrics.refresh works off the change log written by authorized changes
SELECT id, product_id
FROM metrics_changes
WHERE id > sqlc.arg(after_id)
ORDER BY id
LIMIT ?;

-- name: DeleteChanges :exec
-- DeleteChanges removes the change rows the job has read, by ID: a row of a
-- transaction that commits meanwhile is not among them and stays for the next run.
-- authz: unscoped: job: metrics.refresh removes the change rows it has read
DELETE FROM metrics_changes
WHERE id IN (sqlc.slice(ids));

-- name: ListProductIDs :many
-- authz: unscoped: job: metrics.refresh rebuilds every product once a day
SELECT id
FROM products
WHERE id > sqlc.arg(after_id)
ORDER BY id
LIMIT ?;

-- name: ProductExists :one
-- authz: unscoped: job: metrics.refresh skips deleted products
SELECT EXISTS (SELECT 1 FROM products WHERE id = ?) AS found;

-- name: ListWarningDays :many
-- ListWarningDays returns the warning periods of the SLA policies.
-- authz: unscoped: job: metrics.refresh finds the findings whose SLA status changed by the clock
SELECT DISTINCT CAST(JSON_EXTRACT(document, '$.warning_days') AS SIGNED) AS warning_days
FROM sla_policies;

-- name: ListOverdueSince :many
-- ListOverdueSince returns the products with counted active findings that became
-- overdue in (from, until].
-- authz: unscoped: job: metrics.refresh
SELECT DISTINCT product_id
FROM findings
WHERE sla_due_at > CAST(sqlc.arg(from_time) AS DATETIME(6))
  AND sla_due_at <= CAST(sqlc.arg(until_time) AS DATETIME(6))
  AND counted_active_count > 0;

-- name: ListDueSoonSince :many
-- ListDueSoonSince returns the products with counted active findings of a warning
-- period that became due soon in (from, until]: due in (from, until] + warning days.
-- authz: unscoped: job: metrics.refresh
SELECT DISTINCT product_id
FROM findings
WHERE sla_due_at > CAST(sqlc.arg(from_time) AS DATETIME(6))
  AND sla_due_at <= CAST(sqlc.arg(until_time) AS DATETIME(6))
  AND sla_warning_days = sqlc.arg(warning_days)
  AND counted_active_count > 0;

-- name: DeleteSeverities :exec
-- authz: unscoped: job: metrics.refresh replaces a product's summary
DELETE FROM metrics_severities
WHERE product_id = ?;

-- name: DeleteTools :exec
-- authz: unscoped: job: metrics.refresh replaces a product's summary
DELETE FROM metrics_tools
WHERE product_id = ?;

-- name: InsertSeverity :exec
-- authz: unscoped: job: metrics.refresh
INSERT INTO metrics_severities (product_id, severity, active, overdue, due_soon, triage_new, triage_confirmed,
                                triage_false_positive, triage_risk_accepted, triage_not_applicable,
                                triage_duplicate, new_week, new_month, mitigated_week, mitigated_month, kev,
                                p1, p2, p3, p4)
VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?);

-- name: InsertTool :exec
-- authz: unscoped: job: metrics.refresh
INSERT INTO metrics_tools (product_id, tool, severity, active)
VALUES (?, ?, ?, ?);

-- name: SetRefreshed :exec
-- authz: unscoped: job: metrics.refresh
INSERT INTO metrics_products (product_id, refreshed_at, day)
VALUES (sqlc.arg(product_id), sqlc.arg(refreshed_at), sqlc.arg(day))
ON DUPLICATE KEY UPDATE refreshed_at = sqlc.arg(refreshed_at), day = sqlc.arg(day);

-- ---------------------------------------------------------------------------
-- Global and team dashboards: the summaries of the visible products
-- ---------------------------------------------------------------------------

-- name: ListSeverities :many
-- authz: by Service.Global: the caller's finding.view scope is global
SELECT product_id, severity, active, overdue, due_soon, triage_new, triage_confirmed, triage_false_positive,
       triage_risk_accepted, triage_not_applicable, triage_duplicate, new_week, new_month, mitigated_week,
       mitigated_month, kev, p1, p2, p3, p4
FROM metrics_severities;

-- name: ListSeveritiesOf :many
-- authz: by Service.summarize: product_ids are the caller's finding.view scope (Service.visibleProducts) or the visible products of a team (Service.Team)
SELECT product_id, severity, active, overdue, due_soon, triage_new, triage_confirmed, triage_false_positive,
       triage_risk_accepted, triage_not_applicable, triage_duplicate, new_week, new_month, mitigated_week,
       mitigated_month, kev, p1, p2, p3, p4
FROM metrics_severities
WHERE product_id IN (sqlc.slice(product_ids));

-- name: SumTools :many
-- authz: by Service.Global: the caller's finding.view scope is global
SELECT tool, severity, CAST(SUM(active) AS SIGNED) AS active
FROM metrics_tools
GROUP BY tool, severity;

-- name: SumToolsOf :many
-- authz: by Service.summarize: product_ids are the caller's finding.view scope (Service.visibleProducts) or the visible products of a team (Service.Team)
SELECT tool, severity, CAST(SUM(active) AS SIGNED) AS active
FROM metrics_tools
WHERE product_id IN (sqlc.slice(product_ids))
GROUP BY tool, severity;

-- name: CountProducts :one
-- authz: by Service.Global: the caller's finding.view scope is global
SELECT CAST(COUNT(*) AS SIGNED)
FROM products;

-- name: ListRefreshed :many
-- authz: by Service.Global: the caller's finding.view scope is global
SELECT product_id, refreshed_at, day
FROM metrics_products;

-- name: ListRefreshedOf :many
-- authz: by Service.summarize: product_ids are the caller's finding.view scope (Service.visibleProducts) or the visible products of a team (Service.Team)
SELECT product_id, refreshed_at, day
FROM metrics_products
WHERE product_id IN (sqlc.slice(product_ids));

-- ---------------------------------------------------------------------------
-- Scope and names
-- ---------------------------------------------------------------------------

-- name: GetTeam :one
-- authz: by Service.Team: the caller sees the team or some of its products, else 404
SELECT id, slug, name
FROM teams
WHERE id = ?;

-- name: GetProduct :one
-- authz: by Service.authorizeProduct
SELECT id, team_id, slug, name
FROM products
WHERE id = ?;

-- name: ListProductIDsOfTeams :many
-- authz: by Service.visibleProducts: the products are intersected with the caller's scope before use
SELECT id
FROM products
WHERE team_id IN (sqlc.slice(team_ids))
ORDER BY id;

-- name: ListTaggedProductIDs :many
-- ListTaggedProductIDs returns the products with any of the tags.
-- authz: by Service.filterByTags: the products are intersected with the caller's scope before use
SELECT DISTINCT pt.product_id
FROM product_tags pt
         JOIN tags t ON t.id = pt.tag_id
WHERE t.name IN (sqlc.slice(names))
ORDER BY pt.product_id;

-- name: ListProductsByID :many
-- authz: by Service.productRefs: names products already resolved from the caller's scope, or the product authorized by Service.authorizeProduct
SELECT p.id, p.slug, p.name, p.team_id, t.slug AS team_slug, t.name AS team_name
FROM products p
         JOIN teams t ON t.id = p.team_id
WHERE p.id IN (sqlc.slice(product_ids));

-- name: ListAssetsOfProduct :many
-- authz: by Service.authorizeProduct
SELECT id, type, name
FROM assets
WHERE product_id = sqlc.arg(product_id)
  AND id IN (sqlc.slice(ids));

-- ---------------------------------------------------------------------------
-- SLA compliance by due month, kept by metrics.refresh
-- ---------------------------------------------------------------------------

-- name: AggregateCompliance :many
-- AggregateCompliance counts a product's findings in SLA scope (a due date, and not
-- a false positive, not applicable or a duplicate) whose due date has passed, per due
-- month and effective severity: remediated in time, late, or still counted active.
-- authz: unscoped: job: metrics.refresh for every product
SELECT CAST(DATE_FORMAT(f.sla_due_at, '%Y-%m-01') AS DATE)                              AS month,
       f.effective_severity                                                           AS severity,
       CAST(SUM(f.mitigated_at IS NOT NULL AND f.mitigated_at <= f.sla_due_at) AS SIGNED) AS met,
       CAST(SUM(f.mitigated_at IS NOT NULL AND f.mitigated_at > f.sla_due_at) AS SIGNED)  AS late,
       CAST(SUM(f.mitigated_at IS NULL) AS SIGNED)                                     AS open
FROM findings f
WHERE f.product_id = sqlc.arg(product_id)
  AND f.sla_due_at IS NOT NULL
  AND f.sla_due_at <= CAST(sqlc.arg(now) AS DATETIME(6))
  AND f.triage_state NOT IN ('false_positive', 'not_applicable', 'duplicate')
  AND (f.mitigated_at IS NOT NULL OR f.counted_active_count > 0)
GROUP BY month, f.effective_severity;

-- name: DeleteCompliance :exec
-- authz: unscoped: job: metrics.refresh
DELETE
FROM metrics_compliance
WHERE product_id = ?;

-- name: InsertCompliance :exec
-- authz: unscoped: job: metrics.refresh
INSERT INTO metrics_compliance (product_id, month, severity, met, late, open)
VALUES (?, ?, ?, ?, ?, ?);

-- ---------------------------------------------------------------------------
-- Daily snapshots: the metrics.snapshot job and the backfill
-- ---------------------------------------------------------------------------

-- name: ListDays :many
-- ListDays lists the days written in [from_day, to_day] (a property of the instance).
SELECT day, reconstructed
FROM metrics_days
WHERE day BETWEEN sqlc.arg(from_day) AND sqlc.arg(to_day)
ORDER BY day;

-- name: LatestDay :many
SELECT day
FROM metrics_days
ORDER BY day DESC
LIMIT 1;

-- name: CaptureStates :many
-- CaptureStates counts a product's counted active findings per effective severity
-- now, and of those the ones overdue at the end of the day: due before day_end, the
-- next midnight.
-- authz: unscoped: job: metrics.snapshot for every product
SELECT f.effective_severity                                         AS severity,
       CAST(COUNT(*) AS SIGNED)                                     AS active,
       CAST(SUM(f.sla_due_at IS NOT NULL
           AND f.sla_due_at < CAST(sqlc.arg(day_end) AS DATETIME(6))) AS SIGNED) AS overdue
FROM findings f
WHERE f.product_id = sqlc.arg(product_id)
  AND f.counted_active_count > 0
GROUP BY f.effective_severity;

-- name: CountNewByDay :many
-- CountNewByDay counts a product's findings first seen per UTC day and effective
-- severity in [from_time, until_time).
-- authz: unscoped: job: metrics.snapshot for every product
SELECT CAST(f.first_seen_at AS DATE) AS day,
       f.effective_severity          AS severity,
       CAST(COUNT(*) AS SIGNED)      AS findings
FROM findings f
WHERE f.product_id = sqlc.arg(product_id)
  AND f.first_seen_at >= CAST(sqlc.arg(from_time) AS DATETIME(6))
  AND f.first_seen_at < CAST(sqlc.arg(until_time) AS DATETIME(6))
GROUP BY day, f.effective_severity;

-- name: ListMitigations :many
-- ListMitigations lists a product's findings whose last open occurrence was
-- mitigated in [from_time, until_time), with what remediation needs: first seen, the
-- due date and whether the finding is in SLA scope.
-- authz: unscoped: job: metrics.snapshot for every product
SELECT f.effective_severity                                                AS severity,
       f.first_seen_at,
       f.mitigated_at,
       f.sla_due_at,
       CAST(f.triage_state NOT IN ('false_positive', 'not_applicable', 'duplicate') AS SIGNED) AS in_scope
FROM findings f
WHERE f.product_id = sqlc.arg(product_id)
  AND f.mitigated_at >= CAST(sqlc.arg(from_time) AS DATETIME(6))
  AND f.mitigated_at < CAST(sqlc.arg(until_time) AS DATETIME(6));

-- name: ListCountedOccurrences :many
-- ListCountedOccurrences lists a product's occurrences that would make their finding
-- counted active while open (triage new or confirmed, on an active or maintained
-- version of an asset that is not archived, nor its product or team; today's states)
-- and were first seen before until_time, by finding.
-- authz: unscoped: job: metrics.snapshot reconstruction for every product
SELECT o.finding_id,
       o.version_id,
       o.first_seen_at,
       o.status,
       o.mitigated_at,
       f.effective_severity AS severity,
       f.sla_due_at
FROM occurrences o
         JOIN findings f ON f.id = o.finding_id
         JOIN versions v ON v.id = o.version_id
         JOIN assets a ON a.id = v.asset_id
         JOIN products p ON p.id = a.product_id
         JOIN teams t ON t.id = p.team_id
WHERE f.product_id = sqlc.arg(product_id)
  AND o.triage_state IN ('new', 'confirmed')
  AND v.state IN ('active', 'maintained')
  AND a.archived_at IS NULL
  AND p.archived_at IS NULL
  AND t.archived_at IS NULL
  AND o.first_seen_at < CAST(sqlc.arg(until_time) AS DATETIME(6))
ORDER BY o.finding_id, o.version_id;

-- name: ListOccurrenceEvents :many
-- ListOccurrenceEvents lists when a product's occurrences were mitigated and reopened,
-- before until_time, in order.
-- authz: unscoped: job: metrics.snapshot reconstruction for every product
SELECT e.finding_id,
       e.version_id,
       e.type,
       e.created_at
FROM finding_events e
         JOIN findings f ON f.id = e.finding_id
WHERE f.product_id = sqlc.arg(product_id)
  AND e.type IN ('occurrence_mitigated', 'occurrence_reopened')
  AND e.version_id IS NOT NULL
  AND e.created_at < CAST(sqlc.arg(until_time) AS DATETIME(6))
ORDER BY e.finding_id, e.version_id, e.id;

-- name: DeleteDaily :exec
-- authz: unscoped: job: metrics.snapshot
DELETE
FROM metrics_daily
WHERE product_id = sqlc.arg(product_id)
  AND day IN (sqlc.slice(days));

-- name: DeleteDailyTTR :exec
-- authz: unscoped: job: metrics.snapshot
DELETE
FROM metrics_daily_ttr
WHERE product_id = sqlc.arg(product_id)
  AND day IN (sqlc.slice(days));

-- name: InsertDaily :exec
-- authz: unscoped: job: metrics.snapshot
INSERT INTO metrics_daily (product_id, day, severity, active, overdue, new, mitigated, remediated, remediated_late)
VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?);

-- name: InsertDailyTTR :exec
-- authz: unscoped: job: metrics.snapshot
INSERT INTO metrics_daily_ttr (product_id, day, severity, bucket, findings)
VALUES (?, ?, ?, ?, ?);

-- name: DeleteInstanceDaily :exec
-- authz: unscoped: job: metrics.snapshot
DELETE
FROM metrics_instance_daily
WHERE day IN (sqlc.slice(days));

-- name: DeleteInstanceTTR :exec
-- authz: unscoped: job: metrics.snapshot
DELETE
FROM metrics_instance_ttr
WHERE day IN (sqlc.slice(days));

-- name: SumInstanceDaily :exec
-- authz: unscoped: job: metrics.snapshot sums every product into the instance rows
INSERT INTO metrics_instance_daily (day, severity, active, overdue, new, mitigated, remediated, remediated_late)
SELECT d.day, d.severity, SUM(d.active), SUM(d.overdue), SUM(d.new), SUM(d.mitigated), SUM(d.remediated),
       SUM(d.remediated_late)
FROM metrics_daily d
WHERE d.day IN (sqlc.slice(days))
GROUP BY d.day, d.severity;

-- name: SumInstanceTTR :exec
-- authz: unscoped: job: metrics.snapshot sums every product into the instance rows
INSERT INTO metrics_instance_ttr (day, severity, bucket, findings)
SELECT t.day, t.severity, t.bucket, SUM(t.findings)
FROM metrics_daily_ttr t
WHERE t.day IN (sqlc.slice(days))
GROUP BY t.day, t.severity, t.bucket;

-- name: DeleteDays :exec
DELETE
FROM metrics_days
WHERE day IN (sqlc.slice(days));

-- name: InsertDay :exec
INSERT INTO metrics_days (day, reconstructed, written_at)
VALUES (?, ?, ?);

-- ---------------------------------------------------------------------------
-- Trends of the visible products
-- ---------------------------------------------------------------------------

-- name: ListInstanceDaily :many
-- authz: by Service.trends: the caller's finding.view scope is global
SELECT day, severity, active, overdue, new, mitigated, remediated, remediated_late
FROM metrics_instance_daily
WHERE day BETWEEN sqlc.arg(from_day) AND sqlc.arg(to_day);

-- name: SumDailyOf :many
-- authz: by Service.trends: product_ids are the caller's finding.view scope (Service.visibleProducts), the visible products of a team (Service.Team) or the authorized product
SELECT day,
       severity,
       CAST(SUM(active) AS SIGNED)          AS active,
       CAST(SUM(overdue) AS SIGNED)         AS overdue,
       CAST(SUM(new) AS SIGNED)             AS new,
       CAST(SUM(mitigated) AS SIGNED)       AS mitigated,
       CAST(SUM(remediated) AS SIGNED)      AS remediated,
       CAST(SUM(remediated_late) AS SIGNED) AS remediated_late
FROM metrics_daily
WHERE product_id IN (sqlc.slice(product_ids))
  AND day BETWEEN sqlc.arg(from_day) AND sqlc.arg(to_day)
GROUP BY day, severity;

-- name: ListInstanceTTR :many
-- authz: by Service.trends: the caller's finding.view scope is global
SELECT day, severity, bucket, findings
FROM metrics_instance_ttr
WHERE day BETWEEN sqlc.arg(from_day) AND sqlc.arg(to_day);

-- name: SumTTROf :many
-- authz: by Service.trends: like SumDailyOf
SELECT day, severity, bucket, CAST(SUM(findings) AS SIGNED) AS findings
FROM metrics_daily_ttr
WHERE product_id IN (sqlc.slice(product_ids))
  AND day BETWEEN sqlc.arg(from_day) AND sqlc.arg(to_day)
GROUP BY day, severity, bucket;

-- name: SumCompliance :many
-- authz: by Service.trends: the caller's finding.view scope is global
SELECT month,
       severity,
       CAST(SUM(met) AS SIGNED)  AS met,
       CAST(SUM(late) AS SIGNED) AS late,
       CAST(SUM(open) AS SIGNED) AS open
FROM metrics_compliance
WHERE month BETWEEN sqlc.arg(from_month) AND sqlc.arg(to_month)
GROUP BY month, severity;

-- name: SumComplianceOf :many
-- authz: by Service.trends: like SumDailyOf
SELECT month,
       severity,
       CAST(SUM(met) AS SIGNED)  AS met,
       CAST(SUM(late) AS SIGNED) AS late,
       CAST(SUM(open) AS SIGNED) AS open
FROM metrics_compliance
WHERE product_id IN (sqlc.slice(product_ids))
  AND month BETWEEN sqlc.arg(from_month) AND sqlc.arg(to_month)
GROUP BY month, severity;
