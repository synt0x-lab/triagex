-- Vulnerability intelligence. The KEV and EPSS tables hold public data
-- without product data; only the queries that change findings are scope-bound, and
-- they run in the intel.apply job.

-- name: InsertLoad :execlastid
INSERT INTO intel_loads (kind, state, source, file_date, file_version, sha256, entries, loaded_by, actor_name, created_at)
VALUES (sqlc.arg(kind), 'loading', sqlc.arg(source), sqlc.arg(file_date), sqlc.arg(file_version), sqlc.arg(sha256),
        sqlc.arg(entries), sqlc.narg(loaded_by), sqlc.arg(actor_name), sqlc.arg(created_at));

-- name: SetLoadState :exec
UPDATE intel_loads
SET state = sqlc.arg(state)
WHERE id = sqlc.arg(id);

-- name: ActivateLoad :exec
UPDATE intel_loads
SET state = 'current', activated_at = sqlc.arg(activated_at)
WHERE id = sqlc.arg(id);

-- name: GetLoad :one
SELECT l.id, l.kind, l.state, l.source, l.file_date, l.file_version, l.sha256, l.entries, l.loaded_by,
       l.actor_name, l.created_at, l.activated_at
FROM intel_loads l
WHERE l.id = ?;

-- name: ListLoads :many
-- ListLoads returns the latest loads of a kind, newest first.
SELECT l.id, l.kind, l.state, l.source, l.file_date, l.file_version, l.sha256, l.entries, l.loaded_by,
       l.actor_name, l.created_at, l.activated_at
FROM intel_loads l
WHERE l.kind = sqlc.arg(kind)
ORDER BY l.id DESC
LIMIT ?;

-- name: LatestStaged :one
-- LatestStaged returns the newest staged load of a kind.
SELECT id, file_date
FROM intel_loads
WHERE kind = sqlc.arg(kind)
  AND state = 'staged'
ORDER BY id DESC
LIMIT 1;

-- name: DiscardStagedBefore :exec
-- DiscardStagedBefore discards staged loads older than the one about to be used.
UPDATE intel_loads
SET state = 'discarded'
WHERE kind = sqlc.arg(kind)
  AND state = 'staged'
  AND id < sqlc.arg(id);

-- name: DiscardAbandoned :execrows
-- DiscardAbandoned discards loads whose writing stopped (a crashed process).
UPDATE intel_loads
SET state = 'discarded'
WHERE state = 'loading'
  AND created_at < sqlc.arg(before);

-- name: ListUnusedLoads :many
-- ListUnusedLoads returns loads that are no longer used and may still have rows.
SELECT l.id, l.kind
FROM intel_loads l
WHERE l.state IN ('replaced', 'discarded')
  AND NOT EXISTS (SELECT 1
                  FROM intel_state s
                  WHERE s.current_load_id = l.id
                     OR s.findings_load_id = l.id)
  AND (EXISTS (SELECT 1 FROM kev_entries k WHERE k.load_id = l.id)
    OR EXISTS (SELECT 1 FROM epss_scores e WHERE e.load_id = l.id))
ORDER BY l.id;

-- name: DeleteKEVRows :execrows
DELETE
FROM kev_entries
WHERE load_id = ?
LIMIT 5000;

-- name: DeleteEPSSRows :execrows
DELETE
FROM epss_scores
WHERE load_id = ?
LIMIT 5000;

-- name: PruneLoads :execrows
-- PruneLoads deletes the records of unused loads beyond the newest 50 of each kind;
-- the audit log keeps every load.
DELETE l
FROM intel_loads l
         JOIN (SELECT id
               FROM (SELECT id, ROW_NUMBER() OVER (PARTITION BY kind ORDER BY id DESC) AS n
                     FROM intel_loads) ranked
               WHERE n > 50) old ON old.id = l.id
WHERE l.state IN ('replaced', 'discarded')
  AND NOT EXISTS (SELECT 1 FROM kev_entries k WHERE k.load_id = l.id)
  AND NOT EXISTS (SELECT 1 FROM epss_scores e WHERE e.load_id = l.id)
  AND NOT EXISTS (SELECT 1 FROM intel_state s WHERE s.current_load_id = l.id OR s.findings_load_id = l.id);

-- name: GetStates :many
SELECT kind, current_load_id, findings_load_id, download_attempted_at, download_succeeded_at, download_error,
       download_failing_since, stale_notified_at, failure_notified_at
FROM intel_state
ORDER BY kind;

-- name: ListApplied :many
-- ListApplied returns the file date of the load each kind's findings reflect; NULL
-- before the first load was applied to them.
SELECT s.kind, l.file_date
FROM intel_state s
         LEFT JOIN intel_loads l ON l.id = s.findings_load_id
ORDER BY s.kind;

-- name: GetStateForUpdate :one
-- GetStateForUpdate locks a kind's state without waiting: imports hold it FOR SHARE
-- while they insert findings, and a waiting exclusive lock would queue every new
-- import behind the longest running one.
SELECT kind, current_load_id, findings_load_id
FROM intel_state
WHERE kind = ?
FOR UPDATE NOWAIT;

-- name: SetCurrentLoad :exec
UPDATE intel_state
SET current_load_id   = sqlc.arg(load_id),
    stale_notified_at = NULL
WHERE kind = sqlc.arg(kind);

-- name: SetFindingsLoad :exec
UPDATE intel_state
SET findings_load_id = sqlc.arg(load_id)
WHERE kind = sqlc.arg(kind);

-- name: RecordDownloadSuccess :exec
UPDATE intel_state
SET download_attempted_at  = sqlc.arg(at),
    download_succeeded_at  = sqlc.arg(at),
    download_error         = '',
    download_failing_since = NULL,
    failure_notified_at    = NULL
WHERE kind = sqlc.arg(kind);

-- name: RecordDownloadFailure :exec
UPDATE intel_state
SET download_attempted_at  = sqlc.arg(at),
    download_error         = sqlc.arg(error),
    download_failing_since = COALESCE(download_failing_since, sqlc.arg(at))
WHERE kind = sqlc.arg(kind);

-- name: MarkStaleNotified :exec
UPDATE intel_state
SET stale_notified_at = sqlc.arg(at)
WHERE kind = sqlc.arg(kind);

-- name: MarkFailureNotified :exec
UPDATE intel_state
SET failure_notified_at = sqlc.arg(at)
WHERE kind = sqlc.arg(kind);

-- name: ClearDownloadFailure :exec
-- ClearDownloadFailure forgets a failing download when it is switched off.
UPDATE intel_state
SET download_error         = '',
    download_failing_since = NULL,
    failure_notified_at    = NULL;

-- name: CountKEV :one
SELECT COUNT(*)
FROM kev_entries
WHERE load_id = ?;

-- name: CountEPSS :one
SELECT COUNT(*)
FROM epss_scores
WHERE load_id = ?;

-- ---------------------------------------------------------------------------
-- What changed between the generation the findings reflect (old) and the current
-- one (new).
-- ---------------------------------------------------------------------------

-- name: ListKEVAdded :many
-- ListKEVAdded returns the CVEs of the new generation that the old one lacks (all of
-- them without an old one).
SELECT n.cve
FROM kev_entries n
WHERE n.load_id = sqlc.arg(new_load)
  AND NOT EXISTS (SELECT 1 FROM kev_entries o WHERE o.load_id = sqlc.narg(old_load) AND o.cve = n.cve)
ORDER BY n.cve;

-- name: ListKEVRemoved :many
SELECT o.cve
FROM kev_entries o
WHERE o.load_id = sqlc.arg(old_load)
  AND NOT EXISTS (SELECT 1 FROM kev_entries n WHERE n.load_id = sqlc.narg(new_load) AND n.cve = o.cve)
ORDER BY o.cve;

-- name: ListEPSSChunk :many
-- ListEPSSChunk returns a chunk of the new generation in CVE order with the old band
-- (NULL when the old generation has no score).
SELECT n.cve, n.band, o.band AS old_band
FROM epss_scores n
         LEFT JOIN epss_scores o ON o.load_id = sqlc.narg(old_load) AND o.cve = n.cve
WHERE n.load_id = sqlc.arg(new_load)
  AND n.cve > sqlc.arg(after)
ORDER BY n.cve
LIMIT ?;

-- name: ListEPSSRemovedChunk :many
-- ListEPSSRemovedChunk returns a chunk of the old generation in CVE order, with
-- whether the new generation still scores the CVE.
SELECT o.cve, EXISTS (SELECT 1 FROM epss_scores n WHERE n.load_id = sqlc.narg(new_load) AND n.cve = o.cve) AS kept
FROM epss_scores o
WHERE o.load_id = sqlc.arg(old_load)
  AND o.cve > sqlc.arg(after)
ORDER BY o.cve
LIMIT ?;

-- ---------------------------------------------------------------------------
-- Reads for the finding page and the list.
-- ---------------------------------------------------------------------------

-- name: GetKEVEntry :one
SELECT k.cve, k.date_added, k.due_date, k.ransomware, k.vendor, k.product, k.name, k.required_action
FROM kev_entries k
         JOIN intel_state s ON s.kind = 'kev' AND s.current_load_id = k.load_id
WHERE k.cve = ?;

-- name: GetEPSSScore :one
SELECT e.cve, e.epss, e.percentile
FROM epss_scores e
         JOIN intel_state s ON s.kind = 'epss' AND s.current_load_id = e.load_id
WHERE e.cve = ?;

-- name: ListEPSSScores :many
SELECT e.cve, e.epss, e.percentile
FROM epss_scores e
         JOIN intel_state s ON s.kind = 'epss' AND s.current_load_id = e.load_id
WHERE e.cve IN (sqlc.slice(cves));

-- name: ListKEVEntries :many
SELECT k.cve, k.date_added, k.due_date, k.ransomware
FROM kev_entries k
         JOIN intel_state s ON s.kind = 'kev' AND s.current_load_id = k.load_id
WHERE k.cve IN (sqlc.slice(cves));
