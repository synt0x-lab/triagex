-- name: CreateSession :exec
-- CreateSession stores a new session. The ID is the SHA-256 of the session token.
-- SSO sessions keep the encrypted ID token as the hint of RP-initiated logout.
INSERT INTO sessions (id, user_id, created_at, last_seen_at, expires_at, client_ip, user_agent,
                      auth_method, id_token_key_id, id_token_ciphertext)
VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?);

-- name: GetActiveSession :one
-- GetActiveSession returns a session that has neither expired nor been idle too
-- long, together with its user. Sessions of disabled users are never returned.
-- The user's MFA enrollment, forced password change and the instance's MFA setting
-- come with it: they restrict the session without another query.
SELECT s.id, s.user_id, s.created_at, s.last_seen_at, s.expires_at, s.auth_method,
       u.username, u.display_name, u.password_must_change,
       EXISTS (SELECT 1 FROM user_mfa_factors f WHERE f.user_id = u.id AND f.confirmed_at IS NOT NULL) AS mfa_enrolled,
       CAST(COALESCE((SELECT JSON_UNQUOTE(st.setting_value) FROM instance_settings st WHERE st.setting_key = 'auth.mfa'), '') AS CHAR) AS mfa_policy
FROM sessions s
JOIN users u ON u.id = s.user_id
WHERE s.id = sqlc.arg(id)
  AND s.expires_at > sqlc.arg(now)
  AND s.last_seen_at > sqlc.arg(idle_cutoff)
  AND u.disabled_at IS NULL;

-- name: TouchSession :exec
-- TouchSession records activity on a session.
UPDATE sessions
SET last_seen_at = ?
WHERE id = ?;

-- name: DeleteSession :exec
-- DeleteSession ends a single session.
DELETE FROM sessions
WHERE id = ?;

-- name: DeleteUserSessionsExcept :execrows
-- DeleteUserSessionsExcept ends all sessions of a user except the given one
-- (pass an empty ID to end all of them).
DELETE FROM sessions
WHERE user_id = ? AND id <> ?;

-- name: GetActiveAPIToken :one
-- GetActiveAPIToken returns an unexpired API token with its service account.
-- Tokens of disabled accounts are never returned.
SELECT t.id, t.user_id, t.last_used_at, u.username, u.display_name
FROM api_tokens t
JOIN users u ON u.id = t.user_id
WHERE t.token_hash = sqlc.arg(token_hash)
  AND t.expires_at > sqlc.arg(now)
  AND u.kind = 'service'
  AND u.disabled_at IS NULL;

-- name: TouchAPIToken :exec
-- TouchAPIToken records the use of an API token.
UPDATE api_tokens
SET last_used_at = ?, last_used_ip = ?
WHERE id = ?;

-- name: DeleteExpiredSessions :execrows
-- DeleteExpiredSessions removes sessions past their absolute or idle expiry.
DELETE FROM sessions
WHERE expires_at <= sqlc.arg(now) OR last_seen_at <= sqlc.arg(idle_cutoff);

-- name: GetClientThrottle :one
-- GetClientThrottle returns the failure count of a client address.
SELECT window_start, failures
FROM login_throttle
WHERE client_key = ?;

-- name: RecordClientFailure :exec
-- RecordClientFailure counts a failure of a client address, starting a new window
-- when the current one began at or before window_cutoff. Assignments run left to
-- right, so window_start is replaced last.
INSERT INTO login_throttle (client_key, window_start, failures, throttled_audited)
VALUES (sqlc.arg(client_key), sqlc.arg(now), 1, FALSE)
ON DUPLICATE KEY UPDATE
    failures          = IF(window_start <= CAST(sqlc.arg(window_cutoff) AS DATETIME(6)), 1, failures + 1),
    throttled_audited = IF(window_start <= CAST(sqlc.arg(window_cutoff) AS DATETIME(6)), FALSE, throttled_audited),
    window_start      = IF(window_start <= CAST(sqlc.arg(window_cutoff) AS DATETIME(6)), CAST(sqlc.arg(now) AS DATETIME(6)), window_start);

-- name: MarkClientThrottleAudited :execrows
-- MarkClientThrottleAudited claims the audit event of a throttled window: it
-- changes one row only for the first caller.
UPDATE login_throttle
SET throttled_audited = TRUE
WHERE client_key = ? AND window_start = ? AND throttled_audited = FALSE;

-- name: DeleteExpiredClientThrottles :execrows
-- DeleteExpiredClientThrottles removes counters whose window has passed.
DELETE FROM login_throttle
WHERE window_start <= sqlc.arg(window_cutoff);

-- name: CountRecentLoginFailures :one
-- CountRecentLoginFailures counts the failed logins of the whole instance since a
-- time and the distinct usernames they tried: the input of the spraying detector.
SELECT COUNT(*) AS failures, COUNT(DISTINCT actor_name) AS usernames
FROM audit_events
WHERE action = 'auth.login'
  AND outcome IN ('failure', 'denied')
  AND occurred_at >= sqlc.arg(since);

-- Multi-factor authentication. Factors and recovery codes are always
-- keyed by the user they belong to; challenges by the hash of their token.

-- name: GetConfirmedFactor :one
-- GetConfirmedFactor returns the confirmed factor of a type of a user.
SELECT id, key_id, secret_ciphertext, last_used_step, confirmed_at, last_used_at
FROM user_mfa_factors
WHERE user_id = ? AND type = ? AND confirmed_at IS NOT NULL;

-- name: GetPendingFactor :one
-- GetPendingFactor returns the unexpired pending enrollment of a type of a user.
SELECT id, key_id, secret_ciphertext
FROM user_mfa_factors
WHERE user_id = sqlc.arg(user_id) AND type = sqlc.arg(type)
  AND confirmed_at IS NULL AND pending_expires_at > sqlc.arg(now);

-- name: CreatePendingFactor :exec
-- CreatePendingFactor stores a new enrollment that waits for its first code.
INSERT INTO user_mfa_factors (user_id, type, key_id, secret_ciphertext, created_at, pending_expires_at)
VALUES (?, ?, ?, ?, ?, ?);

-- name: DeletePendingFactors :exec
-- DeletePendingFactors discards the unconfirmed enrollments of a user.
DELETE FROM user_mfa_factors
WHERE user_id = ? AND confirmed_at IS NULL;

-- name: DeleteConfirmedFactors :execrows
-- DeleteConfirmedFactors removes the confirmed factors of a type of a user.
DELETE FROM user_mfa_factors
WHERE user_id = ? AND type = ? AND confirmed_at IS NOT NULL;

-- name: ConfirmFactor :execrows
-- ConfirmFactor turns a pending enrollment into the user's factor; the code that
-- confirmed it counts as used.
UPDATE user_mfa_factors
SET confirmed_at = sqlc.arg(now), pending_expires_at = NULL, last_used_step = sqlc.arg(step), last_used_at = sqlc.arg(now)
WHERE id = sqlc.arg(id) AND user_id = sqlc.arg(user_id) AND confirmed_at IS NULL;

-- name: RecordFactorUse :execrows
-- RecordFactorUse stores the step of an accepted code. It changes nothing when the
-- step is not newer than the last used one, so of two concurrent uses of one code
-- only one succeeds (replay protection).
UPDATE user_mfa_factors
SET last_used_step = sqlc.arg(step), last_used_at = sqlc.arg(now)
WHERE id = sqlc.arg(id) AND user_id = sqlc.arg(user_id)
  AND (last_used_step IS NULL OR last_used_step < sqlc.arg(step));

-- name: DeleteUserFactors :execrows
-- DeleteUserFactors removes every factor of a user, pending ones included.
DELETE FROM user_mfa_factors
WHERE user_id = ?;

-- name: DeleteExpiredPendingFactors :execrows
-- DeleteExpiredPendingFactors discards enrollments that were never confirmed.
DELETE FROM user_mfa_factors
WHERE confirmed_at IS NULL AND pending_expires_at <= sqlc.arg(now);

-- name: ListFactorSecrets :many
-- ListFactorSecrets returns a batch of stored factor secrets after an ID, for
-- re-encryption with the newest key (triagex secrets rotate).
SELECT id, user_id, key_id, secret_ciphertext
FROM user_mfa_factors
WHERE id > ?
ORDER BY id
LIMIT ?;

-- name: ReplaceFactorSecret :execrows
-- ReplaceFactorSecret stores a re-encrypted secret unless the row changed since it
-- was read.
UPDATE user_mfa_factors
SET key_id = sqlc.arg(key_id), secret_ciphertext = sqlc.arg(secret_ciphertext)
WHERE id = sqlc.arg(id) AND user_id = sqlc.arg(user_id) AND key_id = sqlc.arg(old_key_id);

-- name: CreateRecoveryCode :exec
-- CreateRecoveryCode stores the hash of a recovery code.
INSERT INTO user_recovery_codes (user_id, code_hash, created_at)
VALUES (?, ?, ?);

-- name: DeleteRecoveryCodes :execrows
-- DeleteRecoveryCodes removes all recovery codes of a user.
DELETE FROM user_recovery_codes
WHERE user_id = ?;

-- name: UseRecoveryCode :execrows
-- UseRecoveryCode marks an unused recovery code as used; it changes nothing for an
-- unknown or used code.
UPDATE user_recovery_codes
SET used_at = sqlc.arg(now)
WHERE user_id = sqlc.arg(user_id) AND code_hash = sqlc.arg(code_hash) AND used_at IS NULL;

-- name: CountUnusedRecoveryCodes :one
-- CountUnusedRecoveryCodes counts the recovery codes a user has left.
SELECT COUNT(*)
FROM user_recovery_codes
WHERE user_id = ? AND used_at IS NULL;

-- name: CreateMFAChallenge :exec
-- CreateMFAChallenge stores a login challenge; the ID is the SHA-256 of its token.
INSERT INTO mfa_challenges (id, user_id, created_at, expires_at)
VALUES (?, ?, ?, ?);

-- name: LockMFAChallenge :one
-- LockMFAChallenge reads a challenge and locks it, so that the attempts of one
-- challenge are checked one after the other.
SELECT user_id, expires_at, attempts
FROM mfa_challenges
WHERE id = ?
FOR UPDATE;

-- name: CountMFAChallengeAttempt :exec
-- CountMFAChallengeAttempt counts a wrong code.
UPDATE mfa_challenges
SET attempts = attempts + 1
WHERE id = ?;

-- name: DeleteMFAChallenge :exec
-- DeleteMFAChallenge removes a used, expired or exhausted challenge.
DELETE FROM mfa_challenges
WHERE id = ?;

-- name: DeleteUserMFAChallenges :execrows
-- DeleteUserMFAChallenges removes every challenge of a user.
DELETE FROM mfa_challenges
WHERE user_id = ?;

-- name: DeleteExpiredMFAChallenges :execrows
-- DeleteExpiredMFAChallenges removes challenges past their expiry.
DELETE FROM mfa_challenges
WHERE expires_at <= sqlc.arg(now);

-- ---------------------------------------------------------------------------
-- OIDC single sign-on

-- name: GetSessionIDToken :one
-- GetSessionIDToken returns the encrypted ID token of an SSO session (for logout).
SELECT id_token_key_id, id_token_ciphertext
FROM sessions
WHERE id = ?;

-- name: CreateOIDCLogin :exec
INSERT INTO oidc_logins (id, state, nonce, code_verifier, return_path, created_at, expires_at)
VALUES (?, ?, ?, ?, ?, ?, ?);

-- name: GetOIDCLogin :one
SELECT id, state, nonce, code_verifier, return_path, expires_at
FROM oidc_logins
WHERE id = ?;

-- name: DeleteOIDCLogin :execrows
-- DeleteOIDCLogin uses up a login in progress: only the caller that deletes the row
-- may finish it.
DELETE FROM oidc_logins
WHERE id = ?;

-- name: DeleteExpiredOIDCLogins :execrows
DELETE FROM oidc_logins
WHERE expires_at < ?
LIMIT 1000;

-- name: GetIdentity :one
SELECT ui.id, ui.user_id
FROM user_identities ui
WHERE ui.issuer = ? AND ui.subject = ?;

-- name: HasIdentity :one
SELECT EXISTS (SELECT 1 FROM user_identities WHERE user_id = ? AND issuer = ?) AS linked;

-- name: CreateIdentity :execlastid
INSERT INTO user_identities (user_id, issuer, subject, group_names, created_at, created_by)
VALUES (?, ?, ?, '[]', ?, ?);

-- name: RecordIdentityLogin :exec
UPDATE user_identities
SET group_names = sqlc.arg(group_names), last_login_at = sqlc.arg(last_login_at)
WHERE id = sqlc.arg(id);

-- name: GetUserIDByEmail :one
SELECT id, kind
FROM users
WHERE email = ?;

-- name: UpdateSSOProfile :exec
-- UpdateSSOProfile copies the e-mail address and display name of the identity
-- provider; the caller has checked that the address is not another person's.
UPDATE users
SET email = ?, display_name = ?
WHERE id = ?;

-- name: ListMappedRoles :many
-- ListMappedRoles returns the roles that the person's groups map to, in scopes that
-- are not archived.
-- authz: unscoped: login: the roles of the person logging in, from their own groups
SELECT m.group_name, m.role, m.scope_type, m.team_id, m.product_id
FROM oidc_group_mappings m
         LEFT JOIN teams t ON t.id = m.team_id
         LEFT JOIN products p ON p.id = m.product_id
         LEFT JOIN teams pt ON pt.id = p.team_id
WHERE m.group_name IN (sqlc.slice(group_names))
  AND t.archived_at IS NULL
  AND p.archived_at IS NULL
  AND pt.archived_at IS NULL
ORDER BY m.id;

-- name: ListSSOAssignments :many
-- ListSSOAssignments returns the person's role assignments from group mappings.
-- authz: unscoped: login: the person's own assignments
SELECT id, role, scope_type, team_id, product_id
FROM role_assignments
WHERE user_id = ? AND source = 'oidc'
ORDER BY id;

-- name: DeleteSSOAssignment :execrows
-- authz: unscoped: login: an assignment of the person logging in that no group maps to any more
DELETE FROM role_assignments
WHERE id = ? AND source = 'oidc';

-- name: CreateSSOAssignment :execlastid
-- CreateSSOAssignment grants a mapped role. A duplicate key means the person holds
-- it already, by hand; the caller skips it (ON DUPLICATE KEY UPDATE cannot tell
-- the cases apart with clientFoundRows).
-- authz: unscoped: login: a role that the person's groups map to
INSERT INTO role_assignments (user_id, role, scope_type, team_id, product_id, source)
VALUES (?, ?, ?, ?, ?, 'oidc');

-- name: IsInstanceAdmin :one
-- IsInstanceAdmin reports whether the person holds the instance administrator role
-- (for the local login setting).
-- authz: unscoped: login: the role of the person logging in
SELECT EXISTS (SELECT 1
               FROM role_assignments
               WHERE user_id = ? AND role = 'instance_admin' AND scope_type = 'global') AS admin;

-- name: ListInactiveSSOUsers :many
-- ListInactiveSSOUsers returns enabled people with an identity of the issuer who are
-- not instance administrators and whose last SSO login (the linking of the identity
-- before the first one), and the last time an administrator enabled them, are before
-- the cutoff.
-- authz: unscoped: job: the daily disabling of inactive SSO accounts
SELECT u.id, u.username
FROM users u
         JOIN user_identities ui ON ui.user_id = u.id AND ui.issuer = sqlc.arg(issuer)
WHERE u.kind = 'human'
  AND u.disabled_at IS NULL
  AND u.id > sqlc.arg(after_id)
  AND COALESCE(ui.last_login_at, ui.created_at) < sqlc.arg(cutoff)
  AND (u.enabled_at IS NULL OR u.enabled_at < sqlc.arg(cutoff))
  AND NOT EXISTS (SELECT 1
                  FROM role_assignments ra
                  WHERE ra.user_id = u.id AND ra.role = 'instance_admin' AND ra.scope_type = 'global')
ORDER BY u.id
LIMIT ?;

-- name: DisableInactiveUser :execrows
-- DisableInactiveUser disables an enabled person for SSO inactivity.
UPDATE users
SET disabled_at = sqlc.arg(disabled_at), disabled_reason = 'sso_inactive'
WHERE id = sqlc.arg(id)
  AND disabled_at IS NULL;

-- name: EnableInactiveUser :execrows
-- EnableInactiveUser enables a person disabled for SSO inactivity at their next SSO
-- login; accounts disabled by hand stay disabled.
UPDATE users
SET disabled_at = NULL, disabled_reason = NULL
WHERE id = sqlc.arg(id)
  AND disabled_reason = 'sso_inactive';
