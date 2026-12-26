-- Queries of the notification dispatcher, jobs and reader.
--
-- The dispatcher and the jobs run without a caller: their queries on product-bound
-- tables are "unscoped: job", and every recipient is checked against their own role
-- assignments in Go before anything is written for them. The reader's queries take
-- the reader's finding.view scope (all_visible with team_ids / product_ids; an empty
-- slice expands to IN (NULL), which matches nothing) and their own user ID.

-- ---------------------------------------------------------------------------
-- Outbox

-- name: ClaimOutbox :many
-- ClaimOutbox locks the oldest events; other instances skip them.
SELECT id, event, finding_id, product_id, actor_id, user_id, details, created_at
FROM notification_outbox
ORDER BY id
LIMIT ? FOR UPDATE SKIP LOCKED;

-- name: DeleteOutbox :exec
DELETE
FROM notification_outbox
WHERE id IN (sqlc.slice(ids));

-- ---------------------------------------------------------------------------
-- Subjects

-- name: GetFindingSubject :one
-- authz: unscoped: job: the dispatcher reads the subject; recipients are checked by Dispatcher.allowed
SELECT f.id, f.title, f.effective_severity, f.assignee_id, p.id AS product_id, p.team_id, p.name AS product_name
FROM findings f
         JOIN products p ON p.id = f.product_id
WHERE f.id = ?;

-- name: GetProductSubject :one
-- authz: unscoped: job: the dispatcher reads the subject; recipients are checked by Dispatcher.allowed
SELECT id, team_id, name
FROM products
WHERE id = ?;

-- name: GetAssetSubject :one
-- authz: unscoped: job: the dispatcher reads the subject; recipients are checked by Dispatcher.allowed
SELECT id, name
FROM assets
WHERE id = ?;

-- name: GetTeamSubject :one
-- authz: unscoped: job: the dispatcher reads the subject; recipients are checked by Dispatcher.allowed
SELECT id, name
FROM teams
WHERE id = ?;

-- name: GetCommentSubject :one
-- authz: unscoped: job: the dispatcher reads mentions; recipients are checked by Dispatcher.allowed
SELECT id, finding_id, author_id, body, deleted_at
FROM finding_comments
WHERE id = ?;

-- name: GetProposalSubject :one
-- authz: unscoped: job: the dispatcher reads the proposer; recipients are checked by Dispatcher.allowed
SELECT id, finding_id, kind, proposed_by, status, resolved_by
FROM triage_proposals
WHERE id = ?;

-- name: GetVersionSubject :one
-- authz: unscoped: job: the dispatcher reads the subject; recipients are checked by Dispatcher.allowed
SELECT v.id, v.name, a.name AS asset_name
FROM versions v
         JOIN assets a ON a.id = v.asset_id
WHERE v.id = ?;

-- ---------------------------------------------------------------------------
-- People

-- name: GetPerson :one
-- GetPerson returns a user; the dispatcher delivers only to active people.
SELECT id, username, display_name, email, locale, kind, disabled_at
FROM users
WHERE id = ?;

-- name: ListPeopleByUsername :many
SELECT id, username, display_name, email, locale
FROM users
WHERE username IN (sqlc.slice(usernames))
  AND kind = 'human'
  AND disabled_at IS NULL;

-- name: ListRoleHolders :many
-- ListRoleHolders returns the active people holding one of the roles in a scope that
-- covers the product (global, its team or the product itself; NULL team and product:
-- global only).
-- authz: unscoped: job: recipients of a product's events; checked by Dispatcher.allowed
SELECT DISTINCT u.id
FROM users u
         JOIN role_assignments ra ON ra.user_id = u.id
WHERE u.kind = 'human'
  AND u.disabled_at IS NULL
  AND ra.role IN (sqlc.slice(roles))
  AND (ra.scope_type = 'global' OR ra.team_id = sqlc.narg(team_id) OR ra.product_id = sqlc.narg(product_id))
ORDER BY u.id;

-- ---------------------------------------------------------------------------
-- Preferences

-- name: ListPreferences :many
SELECT user_id, kind, delivery, email
FROM notification_preferences
WHERE user_id IN (sqlc.slice(user_ids));

-- name: UpsertPreference :exec
INSERT INTO notification_preferences (user_id, kind, delivery, email)
VALUES (?, ?, ?, ?)
ON DUPLICATE KEY UPDATE delivery = sqlc.arg(delivery), email = sqlc.arg(email);

-- name: SetLocale :exec
UPDATE users
SET locale = ?
WHERE id = ?
  AND kind = 'human';

-- ---------------------------------------------------------------------------
-- Delivery

-- name: InsertNotification :exec
-- authz: unscoped: job: written by the dispatcher and the digest for checked recipients
INSERT INTO notifications (user_id, kind, product_id, finding_id, count, params, created_at)
VALUES (?, ?, ?, ?, ?, ?, ?);

-- name: UpsertDigestItem :exec
-- authz: unscoped: job: written by the dispatcher and the deadline job for checked recipients
INSERT INTO notification_digest_items (user_id, product_id, kind, count, email, first_at)
VALUES (?, ?, ?, ?, ?, ?)
ON DUPLICATE KEY UPDATE count = count + sqlc.arg(count), email = email OR sqlc.arg(email);

-- name: CountRecentEmails :one
SELECT COUNT(*)
FROM email_deliveries
WHERE user_id = ?
  AND created_at >= ?;

-- name: InsertEmailDelivery :execlastid
INSERT INTO email_deliveries (user_id, kind, product_id, address, subject, body, created_at)
VALUES (?, ?, ?, ?, ?, ?, ?);

-- ---------------------------------------------------------------------------
-- Digest

-- name: ListDigestRecipients :many
-- authz: unscoped: job: the daily digest
SELECT DISTINCT user_id
FROM notification_digest_items
WHERE first_at < ?
ORDER BY user_id
LIMIT ?;

-- name: LockDigestItems :many
-- authz: unscoped: job: the daily digest of one person; recipients are checked by Digester.digestUser
SELECT d.product_id, d.kind, d.count, d.email, p.team_id, p.name AS product_name
FROM notification_digest_items d
         JOIN products p ON p.id = d.product_id
WHERE d.user_id = ?
  AND d.first_at < ?
ORDER BY p.name, d.product_id, d.kind
FOR UPDATE;

-- name: DeleteDigestItems :exec
-- authz: unscoped: job: the daily digest of one person
DELETE
FROM notification_digest_items
WHERE user_id = ?
  AND first_at < ?;

-- ---------------------------------------------------------------------------
-- Deadlines

-- name: ListDueFindings :many
-- ListDueFindings pages counted active findings due in [from, to) by due date that
-- are to be announced at now: due within their warning period or overdue, and not
-- marked for this due date yet (the scan reads the window on every run,
-- but returns only what it announces), with their deadline marks.
-- authz: unscoped: job: the hourly deadline scan
SELECT f.id,
       f.product_id,
       f.assignee_id,
       f.sla_due_at,
       f.sla_warning_days,
       ms.due_at AS due_soon_mark,
       mo.due_at AS overdue_mark
FROM findings f
         LEFT JOIN notification_marks ms ON ms.finding_id = f.id AND ms.kind = 'sla_due_soon'
         LEFT JOIN notification_marks mo ON mo.finding_id = f.id AND mo.kind = 'sla_overdue'
WHERE f.sla_due_at >= sqlc.arg(due_from)
  AND f.sla_due_at < sqlc.arg(due_to)
  AND (f.sla_due_at > sqlc.arg(after_due) OR (f.sla_due_at = sqlc.arg(after_due) AND f.id > sqlc.arg(after_id)))
  AND f.counted_active_count > 0
  AND f.sla_due_at - INTERVAL f.sla_warning_days DAY < sqlc.arg(now)
  AND (f.sla_due_at <= sqlc.arg(now) OR ms.due_at IS NULL OR ms.due_at <> f.sla_due_at)
  AND (f.sla_due_at > sqlc.arg(now) OR mo.due_at IS NULL OR mo.due_at <> f.sla_due_at)
ORDER BY f.sla_due_at, f.id
LIMIT ?;

-- name: ListExpiringAcceptances :many
-- ListExpiringAcceptances pages open risk acceptances expiring in (now, expires_until] by ID,
-- with their deadline mark.
-- authz: unscoped: job: the hourly deadline scan
SELECT d.id,
       d.finding_id,
       d.expires_at,
       d.decided_by,
       d.approved_by,
       f.product_id,
       m.due_at AS mark
FROM triage_decisions d
         JOIN findings f ON f.id = d.finding_id
         LEFT JOIN notification_marks m ON m.finding_id = d.finding_id AND m.kind = 'risk_acceptance_expiring'
WHERE d.ended_at IS NULL
  AND d.expires_at > sqlc.arg(now)
  AND d.expires_at <= sqlc.arg(expires_until)
  AND d.id > sqlc.arg(after_id)
ORDER BY d.id
LIMIT ?;

-- name: UpsertMark :exec
-- authz: unscoped: job: the hourly deadline scan
INSERT INTO notification_marks (finding_id, kind, due_at)
VALUES (?, ?, ?)
ON DUPLICATE KEY UPDATE due_at = sqlc.arg(due_at);

-- name: DeleteOldMarks :execrows
-- authz: unscoped: job: marks before the deadline window can no longer match
DELETE
FROM notification_marks
WHERE due_at < ?
LIMIT ?;

-- ---------------------------------------------------------------------------
-- Reader

-- name: ListNotifications :many
-- ListNotifications pages the reader's notifications newest first, only those whose
-- product the reader can still view.
SELECT n.id, n.kind, n.product_id, n.finding_id, n.count, n.params, n.created_at, n.read_at
FROM notifications n
         LEFT JOIN products p ON p.id = n.product_id
WHERE n.user_id = sqlc.arg(user_id)
  AND (n.product_id IS NULL
    OR CAST(sqlc.arg(all_visible) AS SIGNED) = 1
    OR p.team_id IN (sqlc.slice(team_ids))
    OR p.id IN (sqlc.slice(product_ids)))
  AND (CAST(sqlc.arg(unread_only) AS SIGNED) = 0 OR n.read_at IS NULL)
  AND n.id < sqlc.arg(before_id)
ORDER BY n.id DESC
LIMIT ?;

-- name: CountUnread :one
SELECT COUNT(*)
FROM notifications n
         LEFT JOIN products p ON p.id = n.product_id
WHERE n.user_id = sqlc.arg(user_id)
  AND n.read_at IS NULL
  AND (n.product_id IS NULL
    OR CAST(sqlc.arg(all_visible) AS SIGNED) = 1
    OR p.team_id IN (sqlc.slice(team_ids))
    OR p.id IN (sqlc.slice(product_ids)));

-- name: MarkRead :execrows
-- authz: by Service.MarkRead: the reader's own notifications
UPDATE notifications
SET read_at = sqlc.arg(read_at)
WHERE user_id = sqlc.arg(user_id)
  AND id IN (sqlc.slice(ids))
  AND read_at IS NULL;

-- name: MarkAllRead :execrows
-- authz: by Service.MarkRead: the reader's own notifications
UPDATE notifications
SET read_at = sqlc.arg(read_at)
WHERE user_id = sqlc.arg(user_id)
  AND read_at IS NULL;

-- name: DeleteOldNotifications :execrows
-- authz: unscoped: job: retention
DELETE
FROM notifications
WHERE created_at < ?
LIMIT ?;

-- ---------------------------------------------------------------------------
-- E-mail deliveries

-- name: GetDeliveryForSending :one
-- GetDeliveryForSending reads a delivery with what sendEmail re-checks before every
-- attempt: the person, the kind and the product's current team.
-- authz: unscoped: job: the notify.email job checks the recipient before sending
SELECT e.id,
       e.user_id,
       e.kind,
       e.product_id,
       e.address,
       e.subject,
       e.body,
       e.status,
       p.team_id AS product_team_id
FROM email_deliveries e
         LEFT JOIN products p ON p.id = e.product_id
WHERE e.id = ?;

-- name: MarkDeliverySent :exec
UPDATE email_deliveries
SET status = 'sent', attempts = attempts + 1, sent_at = ?, last_error = ''
WHERE id = ?;

-- name: MarkDeliveryAttempt :exec
UPDATE email_deliveries
SET attempts = attempts + 1, last_error = ?
WHERE id = ?;

-- name: MarkDeliverySkipped :execrows
-- MarkDeliverySkipped records that a pending delivery is not sent because its
-- recipient failed a check before the attempt.
UPDATE email_deliveries
SET status = 'skipped', skip_reason = ?
WHERE id = ?
  AND status = 'pending';

-- name: MarkDeliveryFailed :exec
UPDATE email_deliveries
SET status = 'failed', last_error = ?
WHERE id = ?
  AND status = 'pending';

-- name: ListDeliveries :many
-- ListDeliveries pages the deliveries newest first for instance administrators.
SELECT e.id, e.user_id, u.username, e.address, e.subject, e.status, e.attempts, e.last_error, e.skip_reason, e.created_at, e.sent_at
FROM email_deliveries e
         JOIN users u ON u.id = e.user_id
WHERE (sqlc.arg(status) = '' OR e.status = sqlc.arg(status))
  AND e.id < sqlc.arg(before_id)
ORDER BY e.id DESC
LIMIT ?;

-- name: DeleteOldDeliveries :execrows
DELETE
FROM email_deliveries
WHERE created_at < ?
LIMIT ?;
