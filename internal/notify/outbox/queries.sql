-- name: InsertOutbox :exec
-- InsertOutbox records an event for the notification dispatcher in the transaction
-- of the change that caused it.
INSERT INTO notification_outbox (event, finding_id, product_id, actor_id, user_id, details, created_at)
VALUES (?, ?, ?, ?, ?, ?, ?);
