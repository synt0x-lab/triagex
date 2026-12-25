-- name: CreateUser :execlastid
-- CreateUser inserts a user (or a service account) and returns its ID.
INSERT INTO users (kind, owner_team_id, username, email, display_name, password_hash, password_changed_at,
                   password_must_change)
VALUES (?, ?, ?, ?, ?, ?, ?, ?);

-- name: GetUserByID :one
-- GetUserByID returns a user including credential and throttling state.
SELECT id, kind, owner_team_id, username, email, display_name, password_hash, password_changed_at,
       password_must_change, failed_logins, locked_until, last_login_at, disabled_at, disabled_reason, created_at,
       EXISTS (SELECT 1 FROM user_mfa_factors f WHERE f.user_id = users.id AND f.confirmed_at IS NOT NULL) AS mfa_enrolled
FROM users
WHERE users.id = ?;

-- name: GetUserByUsername :one
-- GetUserByUsername returns a user including credential and throttling state.
SELECT id, kind, owner_team_id, username, email, display_name, password_hash, password_changed_at,
       password_must_change, failed_logins, locked_until, last_login_at, disabled_at, disabled_reason, created_at,
       EXISTS (SELECT 1 FROM user_mfa_factors f WHERE f.user_id = users.id AND f.confirmed_at IS NOT NULL) AS mfa_enrolled
FROM users
WHERE username = ?;

-- name: ListUsers :many
-- ListUsers returns all users and service accounts ordered by username.
SELECT id, kind, owner_team_id, username, email, display_name, password_hash, password_changed_at,
       password_must_change, failed_logins, locked_until, last_login_at, disabled_at, disabled_reason, created_at,
       EXISTS (SELECT 1 FROM user_mfa_factors f WHERE f.user_id = users.id AND f.confirmed_at IS NOT NULL) AS mfa_enrolled
FROM users
ORDER BY username;

-- name: ListUsersPage :many
-- ListUsersPage returns people (not service accounts) ordered by username with
-- keyset pagination: the first page passes a NULL after_username. Disabled users
-- are included on request; only_sso_inactive keeps the people disabled for SSO
-- inactivity. The search matches username, display name and e-mail address.
SELECT id, kind, owner_team_id, username, email, display_name, password_hash, password_changed_at,
       password_must_change, failed_logins, locked_until, last_login_at, disabled_at, disabled_reason, created_at,
       EXISTS (SELECT 1 FROM user_mfa_factors f WHERE f.user_id = users.id AND f.confirmed_at IS NOT NULL) AS mfa_enrolled
FROM users
WHERE kind = 'human'
  AND (CAST(sqlc.arg(include_disabled) AS SIGNED) = 1 OR disabled_at IS NULL)
  AND (CAST(sqlc.arg(only_sso_inactive) AS SIGNED) = 0 OR disabled_reason = 'sso_inactive')
  AND (username LIKE sqlc.arg(pattern) OR display_name LIKE sqlc.arg(pattern) OR email LIKE sqlc.arg(email_pattern))
  AND (sqlc.narg(after_username) IS NULL OR username > sqlc.narg(after_username))
ORDER BY username
LIMIT ?;

-- name: GetUserByIDForUpdate :one
-- GetUserByIDForUpdate reads a user and locks the row until the end of the transaction.
SELECT id, kind, owner_team_id, username, email, display_name, password_hash, password_changed_at,
       password_must_change, failed_logins, locked_until, last_login_at, disabled_at, disabled_reason, created_at,
       EXISTS (SELECT 1 FROM user_mfa_factors f WHERE f.user_id = users.id AND f.confirmed_at IS NOT NULL) AS mfa_enrolled
FROM users
WHERE users.id = ?
FOR UPDATE;

-- name: UpdateUserProfile :execrows
-- UpdateUserProfile changes the descriptive fields of a user.
UPDATE users
SET display_name = ?, email = ?
WHERE id = ?;

-- name: SetUserDisabled :execrows
-- SetUserDisabled disables a user by hand (non-NULL time) or enables it again (NULL),
-- recording when it was enabled.
UPDATE users
SET disabled_at     = sqlc.narg(disabled_at),
    disabled_reason = sqlc.narg(disabled_reason),
    enabled_at      = COALESCE(sqlc.narg(enabled_at), enabled_at)
WHERE id = sqlc.arg(id);

-- name: SetPasswordHash :execrows
-- SetPasswordHash replaces the password, clears the login throttling state and sets
-- whether the user must change the password before doing anything else.
-- Service accounts never have a password (the CHECK constraint would reject it).
UPDATE users
SET password_hash = ?, password_changed_at = ?, password_must_change = ?, failed_logins = 0, locked_until = NULL
WHERE id = ?;

-- name: RehashPassword :execrows
-- RehashPassword replaces the hash of an unchanged password (newer cost parameters)
-- without touching the throttling state.
UPDATE users
SET password_hash = ?
WHERE id = ?;

-- name: RecordFailedLogin :execrows
-- RecordFailedLogin counts failures of a login (0 for a refused attempt that does not
-- count) and blocks logins until the given time; NULL keeps the current lockout.
UPDATE users
SET failed_logins = failed_logins + sqlc.arg(failures),
    locked_until  = COALESCE(CAST(sqlc.narg(locked_until) AS DATETIME(6)), locked_until)
WHERE id = sqlc.arg(id);

-- name: RecordSuccessfulLogin :execrows
-- RecordSuccessfulLogin stores the login time and clears the throttling state.
UPDATE users
SET last_login_at = ?, failed_logins = 0, locked_until = NULL
WHERE id = ?;

-- name: DeleteServiceAccount :execrows
-- DeleteServiceAccount deletes a service account; its tokens and role assignments
-- are removed by the foreign keys (ON DELETE CASCADE). People are never deleted.
DELETE FROM users
WHERE id = ? AND kind = 'service';
