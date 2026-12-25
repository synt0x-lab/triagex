-- name: InsertJob :execlastid
-- Times come from the database clock and durations are microseconds (package doc).
INSERT INTO jobs (kind, payload, run_at, max_attempts, unique_key, created_at, updated_at)
VALUES (
    sqlc.arg(kind),
    sqlc.arg(payload),
    NOW(6) + INTERVAL CAST(sqlc.arg(delay_us) AS SIGNED) MICROSECOND,
    sqlc.arg(max_attempts),
    sqlc.narg(unique_key),
    NOW(6),
    NOW(6)
);

-- name: SelectDueJob :one
-- Runs under READ COMMITTED: SKIP LOCKED passes over jobs other workers are
-- claiming, and no gap locks are taken.
SELECT id, kind, payload, attempts, max_attempts
FROM jobs
WHERE state = 'pending'
  AND run_at <= NOW(6)
  AND kind IN (sqlc.slice(kinds))
ORDER BY run_at, id
LIMIT 1
FOR UPDATE SKIP LOCKED;

-- name: MarkJobRunning :exec
UPDATE jobs
SET state = 'running',
    attempts = attempts + 1,
    locked_by = sqlc.arg(locked_by),
    locked_until = NOW(6) + INTERVAL CAST(sqlc.arg(lease_us) AS SIGNED) MICROSECOND,
    updated_at = NOW(6)
WHERE id = sqlc.arg(id);

-- name: ExtendJobLease :execrows
UPDATE jobs
SET locked_until = NOW(6) + INTERVAL CAST(sqlc.arg(lease_us) AS SIGNED) MICROSECOND,
    updated_at = NOW(6)
WHERE id = sqlc.arg(id) AND state = 'running' AND locked_by = sqlc.arg(locked_by);

-- name: CompleteJob :execrows
UPDATE jobs
SET state = 'succeeded',
    locked_by = '',
    locked_until = NULL,
    last_error = '',
    finished_at = NOW(6),
    updated_at = NOW(6)
WHERE id = sqlc.arg(id) AND state = 'running' AND locked_by = sqlc.arg(locked_by);

-- name: RetryJob :execrows
-- expired_only: used by the reaper, which must not take a job whose owner renewed
-- the lease after the expired jobs were listed.
UPDATE jobs
SET state = 'pending',
    locked_by = '',
    locked_until = NULL,
    last_error = sqlc.arg(last_error),
    run_at = NOW(6) + INTERVAL CAST(sqlc.arg(delay_us) AS SIGNED) MICROSECOND,
    updated_at = NOW(6)
WHERE id = sqlc.arg(id)
  AND state = 'running'
  AND locked_by = sqlc.arg(locked_by)
  AND (CAST(sqlc.arg(expired_only) AS SIGNED) = 0 OR locked_until < NOW(6));

-- name: ReleaseJob :execrows
-- Shutdown: the job goes back to the queue and the interrupted attempt is not counted.
UPDATE jobs
SET state = 'pending',
    attempts = attempts - 1,
    locked_by = '',
    locked_until = NULL,
    run_at = NOW(6),
    updated_at = NOW(6)
WHERE id = sqlc.arg(id) AND state = 'running' AND locked_by = sqlc.arg(locked_by);

-- name: KillJob :execrows
UPDATE jobs
SET state = 'dead',
    locked_by = '',
    locked_until = NULL,
    last_error = sqlc.arg(last_error),
    finished_at = NOW(6),
    updated_at = NOW(6)
WHERE id = sqlc.arg(id)
  AND state = 'running'
  AND locked_by = sqlc.arg(locked_by)
  AND (CAST(sqlc.arg(expired_only) AS SIGNED) = 0 OR locked_until < NOW(6));

-- name: ListExpiredJobs :many
SELECT id, kind, payload, attempts, max_attempts, locked_by
FROM jobs
WHERE state = 'running'
  AND locked_until < NOW(6)
  AND kind IN (sqlc.slice(kinds))
ORDER BY locked_until, id
LIMIT 100;

-- name: GetJob :one
SELECT id, kind, payload, state, run_at, attempts, max_attempts, locked_by, locked_until,
       last_error, unique_key, created_at, updated_at, finished_at
FROM jobs
WHERE id = sqlc.arg(id);

-- name: PruneJobs :execrows
-- Deletes finished jobs of one state that finished before the cutoff, in batches.
DELETE FROM jobs
WHERE state = sqlc.arg(state)
  AND finished_at < NOW(6) - INTERVAL CAST(sqlc.arg(age_us) AS SIGNED) MICROSECOND
LIMIT ?;
