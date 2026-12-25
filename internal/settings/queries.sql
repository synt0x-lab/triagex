-- name: GetSetting :one
-- GetSetting returns the JSON value of a single setting.
SELECT setting_value
FROM instance_settings
WHERE setting_key = ?;

-- name: ListSettings :many
-- ListSettings returns all settings ordered by key.
SELECT setting_key, setting_value, updated_at
FROM instance_settings
ORDER BY setting_key;

-- name: UpsertSetting :exec
-- UpsertSetting creates a setting or replaces its value.
-- The value is bound twice because sqlc's MySQL parser does not support the row
-- alias syntax (VALUES (...) AS new), and VALUES(col) is deprecated since MySQL 8.0.20.
INSERT INTO instance_settings (setting_key, setting_value)
VALUES (sqlc.arg(setting_key), sqlc.arg(setting_value))
ON DUPLICATE KEY UPDATE setting_value = sqlc.arg(setting_value);

-- name: GetSettingForUpdate :one
-- GetSettingForUpdate returns the JSON value of a setting and locks its row until
-- the end of the transaction, so that a change can record the value it replaced.
SELECT setting_value
FROM instance_settings
WHERE setting_key = ?
FOR UPDATE;
