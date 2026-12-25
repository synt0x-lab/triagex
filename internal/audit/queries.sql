-- name: LockHead :one
-- LockHead locks the chain head until the end of the transaction: writers of the
-- audit log serialize here, so the order of the chain is the order of the commits.
SELECT seq, hash
FROM audit_state
WHERE name = 'head'
FOR UPDATE;

-- name: SetHead :exec
UPDATE audit_state
SET seq = sqlc.arg(seq), hash = sqlc.arg(hash)
WHERE name = 'head';

-- name: GetState :one
SELECT seq, hash
FROM audit_state
WHERE name = ?;

-- name: SetForwarded :exec
UPDATE audit_state
SET seq = sqlc.arg(seq)
WHERE name = 'forwarded';

-- name: InsertEvent :exec
-- InsertEvent appends a sealed event to the audit log.
INSERT INTO audit_events (seq, key_id, hash, occurred_at, action, outcome, actor_user_id, actor_name, token_id,
                          target_type, target_id, client_ip, request_id, details)
VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?);

-- name: CountUnsealedEvents :one
-- CountUnsealedEvents counts events outside the chain, which starts at seq 1. The
-- application, the columns (NOT NULL) and the insert trigger never let one in: an
-- account that can change the schema can, by making seq nullable again or without strict
-- mode, where a missing seq is stored as 0.
SELECT COUNT(*)
FROM audit_events
WHERE seq IS NULL OR seq < 1;

-- name: ListChain :many
-- ListChain returns sealed events in chain order after after_seq. A key or hash that is
-- NULL, which takes a changed schema, reads as empty: verify reports the event.
SELECT id, seq, COALESCE(key_id, '') AS key_id, COALESCE(hash, '') AS hash, occurred_at, action, outcome, actor_user_id, actor_name, token_id,
       target_type, target_id, client_ip, request_id, details
FROM audit_events
WHERE seq > CAST(sqlc.arg(after_seq) AS SIGNED)
ORDER BY seq
LIMIT ?;

-- name: LastDigest :one
-- LastDigest returns the details of the newest digest of the finding history.
SELECT details
FROM audit_events
WHERE action = 'finding_events.digest'
ORDER BY seq DESC
LIMIT 1;

-- name: CountDigestsOfDay :one
SELECT COUNT(*)
FROM audit_events
WHERE action = 'finding_events.digest'
  AND JSON_UNQUOTE(JSON_EXTRACT(details, '$.day')) = CAST(sqlc.arg(day) AS CHAR);

-- name: FirstFindingEventTime :one
-- FirstFindingEventTime returns the time of the oldest history event.
-- authz: unscoped: job: daily digest of the finding history (also read by audit verify)
SELECT created_at
FROM finding_events
ORDER BY created_at, id
LIMIT 1;

-- name: ListFindingEventsOfDay :many
-- ListFindingEventsOfDay returns the history rows created in [from, to) after
-- after_id, in ID order: the input of a daily digest.
-- authz: unscoped: job: daily digest of the finding history (also read by audit verify)
SELECT id, finding_id, version_id, actor_id, type, details, created_at
FROM finding_events
WHERE created_at >= sqlc.arg(from_at) AND created_at < sqlc.arg(to_at) AND id > sqlc.arg(after_id)
ORDER BY id
LIMIT ?;

-- name: ListRecentEvents :many
-- ListRecentEvents returns the newest events first.
SELECT id, occurred_at, action, outcome, actor_user_id, actor_name, token_id,
       target_type, target_id, client_ip, request_id, details
FROM audit_events
ORDER BY id DESC
LIMIT ?;

-- name: ListEvents :many
-- ListEvents returns events newest first with keyset pagination on (occurred_at, id):
-- the first page passes a NULL before_at. Every filter is optional (NULL means "no
-- filter"); action_pattern is a LIKE pattern for categories ("auth.%").
SELECT id, occurred_at, action, outcome, actor_user_id, actor_name, token_id,
       target_type, target_id, client_ip, request_id, details
FROM audit_events
WHERE (sqlc.narg(action_pattern) IS NULL OR action LIKE sqlc.narg(action_pattern))
  AND (sqlc.narg(action) IS NULL OR action = sqlc.narg(action))
  AND (sqlc.narg(outcome) IS NULL OR outcome = sqlc.narg(outcome))
  AND (sqlc.narg(actor_user_id) IS NULL OR actor_user_id = sqlc.narg(actor_user_id))
  AND (sqlc.narg(target_type) IS NULL OR target_type = sqlc.narg(target_type))
  AND (sqlc.narg(target_id) IS NULL OR target_id = sqlc.narg(target_id))
  AND (sqlc.narg(from_at) IS NULL OR occurred_at >= sqlc.narg(from_at))
  AND (sqlc.narg(to_at) IS NULL OR occurred_at < sqlc.narg(to_at))
  AND (sqlc.narg(before_at) IS NULL
    OR occurred_at < sqlc.narg(before_at)
    OR (occurred_at = sqlc.narg(before_at) AND id < sqlc.arg(before_id)))
ORDER BY occurred_at DESC, id DESC
LIMIT ?;

-- name: CountEventsSince :one
-- CountEventsSince counts the events of an action since a time (one-per-window
-- events such as alerts).
SELECT COUNT(*)
FROM audit_events
WHERE action = sqlc.arg(action) AND occurred_at >= sqlc.arg(since);