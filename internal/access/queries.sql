-- Queries of access administration: role assignments.
--
-- Conventions as in internal/catalog/queries.sql: boolean flags are passed as 0/1,
-- optional filters use sqlc.narg (NULL means "no filter"), and an empty slice
-- expands to IN (NULL), which matches nothing.

-- name: ListAssignmentsOfUser :many
-- ListAssignmentsOfUser returns what authorization decisions need about the role
-- assignments of a user, including the team of each product-scoped assignment.
-- authz: by AssignmentSource.AssignmentsOf: the assignments of the authenticated caller (every authorization decision) or of a person checked as an assignee
SELECT ra.id, ra.role, ra.scope_type, ra.scope_id, COALESCE(p.team_id, 0) AS product_team_id
FROM role_assignments ra
         LEFT JOIN products p ON p.id = ra.product_id
WHERE ra.user_id = ?
ORDER BY ra.id;

-- name: ListAssignments :many
-- ListAssignments lists role assignments ordered by ID (keyset pagination on it).
-- Visibility: the caller's own assignments, everything with all_visible = 1,
-- otherwise team- and product-scoped assignments in the given teams or products.
-- Global assignments are only visible with all_visible. The team filter includes
-- product-scoped assignments of the team's products. product_team_ids must be the
-- same list as team_ids (sqlc cannot bind one slice twice).
SELECT ra.id, ra.user_id, u.username, u.display_name, u.disabled_at, u.kind AS user_kind,
       ra.role, ra.scope_type, ra.scope_id,
       t.slug AS team_slug, t.name AS team_name,
       p.slug AS product_slug, p.name AS product_name, p.team_id AS product_team_id,
       ra.created_at, ra.source
FROM role_assignments ra
         JOIN users u ON u.id = ra.user_id
         LEFT JOIN teams t ON t.id = ra.team_id
         LEFT JOIN products p ON p.id = ra.product_id
WHERE (ra.user_id = sqlc.arg(caller_id)
       OR CAST(sqlc.arg(all_visible) AS SIGNED) = 1
       OR ra.team_id IN (sqlc.slice(team_ids))
       OR p.team_id IN (sqlc.slice(product_team_ids))
       OR p.id IN (sqlc.slice(product_ids)))
  AND (sqlc.narg(user_id) IS NULL OR ra.user_id = sqlc.narg(user_id))
  AND (sqlc.narg(team_id) IS NULL OR COALESCE(ra.team_id, p.team_id) = sqlc.narg(team_id))
  AND (sqlc.narg(product_id) IS NULL OR ra.product_id = sqlc.narg(product_id))
  AND ra.id > sqlc.arg(after_id)
ORDER BY ra.id
LIMIT ?;

-- name: GetAssignment :one
-- GetAssignment returns one assignment with the same columns as ListAssignments.
-- authz: by Service.Grant: re-reads the assignment the caller was just allowed to create
SELECT ra.id, ra.user_id, u.username, u.display_name, u.disabled_at, u.kind AS user_kind,
       ra.role, ra.scope_type, ra.scope_id,
       t.slug AS team_slug, t.name AS team_name,
       p.slug AS product_slug, p.name AS product_name, p.team_id AS product_team_id,
       ra.created_at, ra.source
FROM role_assignments ra
         JOIN users u ON u.id = ra.user_id
         LEFT JOIN teams t ON t.id = ra.team_id
         LEFT JOIN products p ON p.id = ra.product_id
WHERE ra.id = ?;

-- name: GetAssignmentForUpdate :one
-- GetAssignmentForUpdate reads an assignment and locks it until the end of the transaction.
-- authz: by Service.Revoke: role.view (unless it is the caller's own) and the role's assign permission on the locked assignment
SELECT ra.id, ra.user_id, u.username, ra.role, ra.scope_type, ra.scope_id, ra.source,
       COALESCE(p.team_id, 0) AS product_team_id
FROM role_assignments ra
         JOIN users u ON u.id = ra.user_id
         LEFT JOIN products p ON p.id = ra.product_id
WHERE ra.id = ?
FOR UPDATE;

-- name: CreateAssignment :execlastid
-- authz: by Service.Grant: the role's assign permission in the scope locked and checked by lockScope
INSERT INTO role_assignments (user_id, role, scope_type, team_id, product_id, created_by)
VALUES (?, ?, ?, ?, ?, ?);

-- name: DeleteAssignment :execrows
-- authz: by GetAssignmentForUpdate
DELETE FROM role_assignments
WHERE id = ?;

-- name: LockActiveAdmins :many
-- LockActiveAdmins returns the users that hold instance_admin and are not disabled,
-- and locks their assignments and user rows until the end of the transaction.
-- Every change that could remove the last active administrator (revoking the role,
-- disabling a user) calls it first, so such changes are serialized and always lock
-- in the same order.
-- authz: unscoped: admin: locks the global instance_admin assignments so that the last active administrator cannot be removed; only user IDs reach the service
SELECT ra.user_id
FROM role_assignments ra
         JOIN users u ON u.id = ra.user_id
WHERE ra.role = 'instance_admin'
  AND u.disabled_at IS NULL
ORDER BY ra.user_id
FOR UPDATE;

-- name: GetTeamForShare :one
-- GetTeamForShare reads a team that an assignment is granted on and keeps it from
-- changing (e.g. being archived) until the end of the transaction.
-- authz: by Service.lockScope: catalog.view on the team before it is used (also Service.authorizeOwner)
SELECT id, slug, archived_at
FROM teams
WHERE id = ?
FOR SHARE;

-- name: GetProductForShare :one
-- GetProductForShare reads a product that an assignment is granted on, with the
-- archiving state of its team, and keeps both from changing until the end of the
-- transaction.
-- authz: by Service.lockScope: catalog.view on the product before it is used
SELECT p.id, p.team_id, p.slug, p.archived_at, t.archived_at AS team_archived_at
FROM products p
         JOIN teams t ON t.id = p.team_id
WHERE p.id = ?
FOR SHARE;

-- name: ListServiceAccounts :many
-- ListServiceAccounts lists service accounts ordered by username (keyset pagination
-- on it). Visibility: all with all_visible = 1, otherwise those owned by team_ids
-- (instance-level accounts only with all_visible).
SELECT u.id, u.username, u.display_name, u.disabled_at, u.created_at,
       u.owner_team_id, t.slug AS team_slug, t.name AS team_name
FROM users u
         LEFT JOIN teams t ON t.id = u.owner_team_id
WHERE u.kind = 'service'
  AND (CAST(sqlc.arg(all_visible) AS SIGNED) = 1 OR u.owner_team_id IN (sqlc.slice(team_ids)))
  AND (sqlc.narg(team_id) IS NULL OR u.owner_team_id = sqlc.narg(team_id))
  AND (CAST(sqlc.arg(include_disabled) AS SIGNED) = 1 OR u.disabled_at IS NULL)
  AND (u.username LIKE sqlc.arg(pattern) OR u.display_name LIKE sqlc.arg(pattern))
  AND u.username > sqlc.arg(after_username)
ORDER BY u.username
LIMIT ?;

-- name: GetServiceAccount :one
-- GetServiceAccount returns a service account with the same columns as ListServiceAccounts.
-- authz: by Service.canManage: service_account.manage on the owner team of the returned account
SELECT u.id, u.username, u.display_name, u.disabled_at, u.created_at,
       u.owner_team_id, t.slug AS team_slug, t.name AS team_name
FROM users u
         LEFT JOIN teams t ON t.id = u.owner_team_id
WHERE u.id = ? AND u.kind = 'service';

-- name: DeleteAssignmentsOfUser :execrows
-- authz: by Service.lockServiceAccount
DELETE FROM role_assignments
WHERE user_id = ?;

-- name: CreateAPIToken :execlastid
INSERT INTO api_tokens (user_id, name, token_hash, hint, created_at, created_by, expires_at)
VALUES (?, ?, ?, ?, ?, ?, ?);

-- name: ListAPITokens :many
-- ListAPITokens returns the tokens of a service account, newest first, with the
-- name of the user who created each (empty when unknown or created by the CLI).
SELECT t.id, t.name, t.hint, t.created_at, t.created_by, COALESCE(c.username, '') AS created_by_username,
       t.expires_at, t.last_used_at, t.last_used_ip
FROM api_tokens t
         LEFT JOIN users c ON c.id = t.created_by
WHERE t.user_id = ?
ORDER BY t.id DESC;

-- name: GetAPITokenForUpdate :one
SELECT id, user_id, name, hint, expires_at
FROM api_tokens
WHERE id = ? AND user_id = ?
FOR UPDATE;

-- name: DeleteAPIToken :execrows
DELETE FROM api_tokens
WHERE id = ?;

-- name: DeleteAPITokensOfUser :execrows
DELETE FROM api_tokens
WHERE user_id = ?;

-- name: GetTeamIDBySlug :one
-- authz: unscoped: cli: resolves the scope of triagex role grant/revoke
SELECT id
FROM teams
WHERE slug = ?;

-- name: GetProductIDBySlug :one
-- authz: unscoped: cli: resolves the scope of triagex role grant/revoke
SELECT id
FROM products
WHERE slug = ?;

-- ---------------------------------------------------------------------------
-- People with a permission (assignees of findings)
-- ---------------------------------------------------------------------------

-- name: GetPersonState :one
SELECT kind, disabled_at
FROM users
WHERE id = ?;

-- name: ListPeopleWithRoles :many
-- ListPeopleWithRoles returns active people holding one of the roles in a scope
-- that covers the product (global, its team or the product itself), filtered by a
-- LIKE pattern on username and display name.
-- authz: by finding.Service.AssignableUsers: finding.assign on the product whose people are listed
SELECT DISTINCT u.id, u.username, u.display_name
FROM users u
         JOIN role_assignments ra ON ra.user_id = u.id
WHERE u.kind = 'human'
  AND u.disabled_at IS NULL
  AND ra.role IN (sqlc.slice(roles))
  AND (ra.scope_type = 'global' OR ra.team_id = sqlc.arg(team_id) OR ra.product_id = sqlc.arg(product_id))
  AND (u.username LIKE sqlc.arg(pattern) OR u.display_name LIKE sqlc.arg(pattern))
ORDER BY u.display_name, u.id
LIMIT ?;

-- ---------------------------------------------------------------------------
-- Single sign-on

-- name: GetIdentityOfUser :one
SELECT id, issuer, subject, created_at, last_login_at
FROM user_identities
WHERE user_id = ? AND issuer = ?;

-- name: ListIdentitiesOfUsers :many
-- ListIdentitiesOfUsers returns the identities of the issuer of a page of the user
-- list (the list shows the last SSO login).
SELECT user_id, issuer, subject, created_at, last_login_at
FROM user_identities
WHERE issuer = sqlc.arg(issuer)
  AND user_id IN (sqlc.slice(user_ids));

-- name: GetIdentityBySubject :one
SELECT user_id
FROM user_identities
WHERE issuer = ? AND subject = ?;

-- name: CreateIdentity :execlastid
INSERT INTO user_identities (user_id, issuer, subject, group_names, created_at, created_by)
VALUES (?, ?, ?, '[]', ?, ?);

-- name: DeleteIdentity :execrows
DELETE FROM user_identities
WHERE user_id = ? AND issuer = ?;

-- name: ListGroupMappings :many
-- authz: by Service.ListGroupMappings: user.manage in the global scope
SELECT m.id, m.group_name, m.role, m.scope_type, m.scope_id,
       t.slug AS team_slug, t.name AS team_name,
       p.slug AS product_slug, p.name AS product_name, p.team_id AS product_team_id,
       m.created_at
FROM oidc_group_mappings m
         LEFT JOIN teams t ON t.id = m.team_id
         LEFT JOIN products p ON p.id = m.product_id
ORDER BY m.group_name, m.id;

-- name: GetGroupMappingForUpdate :one
SELECT id, group_name, role, scope_type, scope_id
FROM oidc_group_mappings
WHERE id = ?
FOR UPDATE;

-- name: CreateGroupMapping :execlastid
INSERT INTO oidc_group_mappings (group_name, role, scope_type, team_id, product_id, created_by)
VALUES (?, ?, ?, ?, ?, ?);

-- name: DeleteGroupMapping :execrows
DELETE FROM oidc_group_mappings
WHERE id = ?;

-- name: ListUnmappedSSOAssignments :many
-- ListUnmappedSSOAssignments returns the assignments from group mappings with the
-- role and scope that no group of their holder's last SSO login maps to any more,
-- or whose holder has no identity of the issuer any more.
-- authz: by Service.DeleteGroupMapping: user.manage in the global scope
SELECT ra.id, ra.user_id, u.username, ra.role, ra.scope_type, ra.scope_id
FROM role_assignments ra
         JOIN users u ON u.id = ra.user_id
         LEFT JOIN user_identities ui ON ui.user_id = ra.user_id AND ui.issuer = sqlc.arg(issuer)
WHERE ra.source = 'oidc'
  AND (sqlc.narg(user_id) IS NULL OR ra.user_id = sqlc.narg(user_id))
  AND (sqlc.narg(role) IS NULL OR (ra.role = sqlc.narg(role) AND ra.scope_type = sqlc.narg(scope_type)
                                   AND ra.scope_id = sqlc.narg(scope_id)))
  AND (ui.id IS NULL OR NOT EXISTS (SELECT 1
                                    FROM oidc_group_mappings m
                                    WHERE m.role = ra.role
                                      AND m.scope_type = ra.scope_type
                                      AND m.scope_id = ra.scope_id
                                      AND JSON_CONTAINS(ui.group_names, JSON_QUOTE(m.group_name))))
ORDER BY ra.id
FOR UPDATE;

-- name: DeleteSSOAssignment :execrows
-- authz: by Service.DeleteGroupMapping: user.manage in the global scope, for an assignment of ListUnmappedSSOAssignments
DELETE FROM role_assignments
WHERE id = ? AND source = 'oidc';
