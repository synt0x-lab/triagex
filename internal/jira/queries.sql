-- Jira integration. Connections are instance configuration
-- (integration.manage, global); mappings and issues belong to a product.

-- name: InsertConnection :execlastid
INSERT INTO jira_connections (name, base_url, kind, account_email, token_key_id, token_ciphertext,
                              include_descriptions, enabled, created_at, created_by, updated_at)
VALUES (sqlc.arg(name), sqlc.arg(base_url), sqlc.arg(kind), sqlc.arg(account_email), sqlc.arg(token_key_id),
        sqlc.arg(token_ciphertext), sqlc.arg(include_descriptions), sqlc.arg(enabled), sqlc.arg(created_at),
        sqlc.arg(created_by), sqlc.arg(created_at));

-- name: UpdateConnection :exec
UPDATE jira_connections
SET name = sqlc.arg(name), base_url = sqlc.arg(base_url), kind = sqlc.arg(kind), account_email = sqlc.arg(account_email),
    include_descriptions = sqlc.arg(include_descriptions), enabled = sqlc.arg(enabled), updated_at = sqlc.arg(updated_at)
WHERE id = sqlc.arg(id);

-- name: ReplaceConnectionToken :exec
-- A new token: the account name of the old one no longer applies.
UPDATE jira_connections
SET token_key_id = ?, token_ciphertext = ?, account_name = '', updated_at = ?
WHERE id = ?;

-- name: RotateConnectionToken :execrows
UPDATE jira_connections
SET token_key_id = sqlc.arg(token_key_id), token_ciphertext = sqlc.arg(token_ciphertext)
WHERE id = sqlc.arg(id) AND token_key_id = sqlc.arg(old_key_id);

-- name: GetConnection :one
SELECT * FROM jira_connections WHERE id = ?;

-- name: GetConnectionForUpdate :one
SELECT * FROM jira_connections WHERE id = ? FOR UPDATE;

-- name: ListConnections :many
SELECT * FROM jira_connections ORDER BY name, id;

-- name: ListConnectionTokens :many
SELECT id, token_key_id, token_ciphertext FROM jira_connections WHERE id > ? ORDER BY id LIMIT ?;

-- name: DeleteConnection :exec
DELETE FROM jira_connections WHERE id = ?;

-- name: ConnectionInUse :one
-- authz: unscoped: admin: whether any product or issue uses a connection that an instance administrator deletes
SELECT CAST(EXISTS (SELECT 1 FROM jira_product_mappings m WHERE m.connection_id = sqlc.arg(id))
    OR EXISTS (SELECT 1 FROM jira_issues i WHERE i.connection_id = sqlc.arg(id)) AS SIGNED) AS in_use;

-- name: SetConnectionAccount :exec
UPDATE jira_connections SET account_name = ?, last_error = '', last_error_at = NULL WHERE id = ?;

-- name: SetConnectionError :exec
UPDATE jira_connections SET last_error = ?, last_error_at = ? WHERE id = ?;

-- name: SetConnectionSynced :exec
UPDATE jira_connections SET last_sync_at = ?, last_error = '', last_error_at = NULL WHERE id = ?;

-- name: ListEnabledConnectionIDs :many
SELECT id FROM jira_connections WHERE enabled = 1 ORDER BY id;

-- name: ListConnectionNames :many
SELECT id, name, kind, enabled FROM jira_connections ORDER BY name, id;

-- name: GetMapping :one
-- authz: by Service.product
SELECT m.*, c.name AS connection_name, c.kind AS connection_kind, c.enabled AS connection_enabled,
       c.base_url AS connection_url
FROM jira_product_mappings m
         JOIN jira_connections c ON c.id = m.connection_id
WHERE m.product_id = ?;

-- name: UpsertMapping :exec
-- authz: by Service.product
INSERT INTO jira_product_mappings (product_id, connection_id, project_key, project_name, issue_type_id,
                                   issue_type_name, done_status, updated_at, updated_by)
VALUES (sqlc.arg(product_id), sqlc.arg(connection_id), sqlc.arg(project_key), sqlc.arg(project_name),
        sqlc.arg(issue_type_id), sqlc.arg(issue_type_name), sqlc.arg(done_status), sqlc.arg(updated_at),
        sqlc.arg(updated_by))
ON DUPLICATE KEY UPDATE connection_id   = sqlc.arg(connection_id),
                        project_key     = sqlc.arg(project_key),
                        project_name    = sqlc.arg(project_name),
                        issue_type_id   = sqlc.arg(issue_type_id),
                        issue_type_name = sqlc.arg(issue_type_name),
                        done_status     = sqlc.arg(done_status),
                        updated_at      = sqlc.arg(updated_at),
                        updated_by      = sqlc.arg(updated_by);

-- name: DeleteMapping :execrows
-- authz: by Service.product
DELETE FROM jira_product_mappings WHERE product_id = ?;

-- name: GetProduct :one
-- authz: by Service.product: the product is read to authorize the caller on it
SELECT id, team_id, name, archived_at FROM products WHERE id = ?;

-- name: GetTicketFindings :many
-- authz: by Service.authorizeFindings: every finding is authorized after it is read
SELECT f.id, f.title, f.effective_severity, f.kind, f.vulnerability_id, f.package, f.open_count,
       a.name AS asset_name, p.id AS product_id, p.team_id, p.name AS product_name, p.archived_at AS product_archived_at
FROM findings f
         JOIN assets a ON a.id = f.asset_id
         JOIN products p ON p.id = f.product_id
WHERE f.id IN (sqlc.slice(ids));

-- name: ListOpenVersions :many
-- authz: unscoped: job: the versions of findings the issue job writes about, authorized when the issue was requested
SELECT o.finding_id, v.name
FROM occurrences o
         JOIN versions v ON v.id = o.version_id
WHERE o.finding_id IN (sqlc.slice(ids)) AND o.status = 'open'
ORDER BY o.finding_id, v.name;

-- name: ListSourceDetails :many
-- authz: unscoped: job: the sources of findings the issue job writes about, authorized when the issue was requested
SELECT finding_id, details
FROM finding_sources
WHERE finding_id IN (sqlc.slice(ids))
ORDER BY finding_id, last_seen_at DESC, id DESC;

-- name: ListLinkedFindings :many
-- authz: by Service.authorizeFindings: the findings are authorized before their links are read
SELECT l.finding_id, i.id AS issue_id, i.issue_key, i.state
FROM jira_issue_findings l
         JOIN jira_issues i ON i.id = l.issue_id
WHERE l.connection_id = sqlc.arg(connection_id) AND l.finding_id IN (sqlc.slice(ids));

-- name: InsertIssue :execlastid
-- authz: by Service.authorizeFindings: the findings of the issue are authorized first
INSERT INTO jira_issues (connection_id, product_id, state, grouped, summary, project_key, issue_type_id,
                         reported_state, created_at, created_by)
VALUES (?, ?, 'pending', ?, ?, ?, ?, ?, ?, ?);

-- name: InsertIssueFinding :exec
-- authz: by Service.authorizeFindings: the findings of the issue are authorized first
INSERT INTO jira_issue_findings (issue_id, finding_id, connection_id) VALUES (?, ?, ?);

-- name: GetIssueForJob :one
-- authz: unscoped: job: the issue job creates what an authorized person requested
SELECT i.*, c.enabled AS connection_enabled, c.include_descriptions, p.name AS product_name,
       COALESCE(u.display_name, '') AS creator_display_name, COALESCE(u.username, '') AS creator_username
FROM jira_issues i
         JOIN jira_connections c ON c.id = i.connection_id
         JOIN products p ON p.id = i.product_id
         LEFT JOIN users u ON u.id = i.created_by
WHERE i.id = ?;

-- name: ListIssueFindingIDs :many
-- authz: unscoped: job: the findings of an issue that the jobs write about
SELECT finding_id FROM jira_issue_findings WHERE issue_id = ? ORDER BY finding_id LIMIT ?;

-- name: MarkIssueCreated :execrows
-- authz: unscoped: job: the issue job records the issue it created
UPDATE jira_issues
SET state = 'created', remote_id = ?, issue_key = ?, last_error = '', last_error_at = NULL
WHERE id = ? AND state = 'pending';

-- name: MarkIssueFailed :exec
-- authz: unscoped: job: the issue job records why it gave up
UPDATE jira_issues SET state = 'failed', last_error = ?, last_error_at = ? WHERE id = ? AND state = 'pending';

-- name: SetIssueError :exec
-- authz: unscoped: job: a failed comment or transition, shown on the finding
UPDATE jira_issues SET last_error = ?, last_error_at = ? WHERE id = ?;

-- name: ClearIssueError :exec
-- authz: unscoped: job: a write succeeded
UPDATE jira_issues SET last_error = '', last_error_at = NULL WHERE id = ?;

-- name: ListIssuesOfFinding :many
-- authz: by Service.authorizeFindings
SELECT i.*, c.name AS connection_name, c.base_url AS connection_url,
       COALESCE(u.display_name, '') AS creator_display_name, COALESCE(u.username, '') AS creator_username,
       (SELECT COUNT(*) FROM jira_issue_findings x WHERE x.issue_id = i.id) AS finding_count
FROM jira_issue_findings l
         JOIN jira_issues i ON i.id = l.issue_id
         JOIN jira_connections c ON c.id = i.connection_id
         LEFT JOIN users u ON u.id = i.created_by
WHERE l.finding_id = ?
ORDER BY i.id;

-- name: GetIssueByRemoteForUpdate :one
-- authz: by Service.authorizeFindings: the finding to link is authorized first; the issue is only joined when it belongs to the finding's product
SELECT id, product_id, state, issue_key FROM jira_issues WHERE connection_id = ? AND remote_id = ? FOR UPDATE;

-- name: InsertLinkedIssue :execlastid
-- authz: by Service.authorizeFindings: the finding of the issue is authorized first
-- An existing Jira issue linked by key: created at once.
INSERT INTO jira_issues (connection_id, product_id, state, grouped, summary, project_key, issue_type_id,
                         remote_id, issue_key, reported_state, created_at, created_by)
VALUES (?, ?, 'created', 0, '', ?, ?, ?, ?, ?, ?, ?);

-- name: RecoverFailedIssue :execrows
-- authz: by Service.authorizeFindings: a finding of the issue is authorized first
-- A failed issue that Jira may have created, linked to the issue found in Jira.
UPDATE jira_issues
SET state = 'created', remote_id = ?, issue_key = ?, last_error = '', last_error_at = NULL
WHERE id = ? AND state = 'failed';

-- name: MarkIssueGrouped :exec
-- authz: by Service.authorizeFindings: a finding linked to an existing issue of its product
UPDATE jira_issues SET grouped = 1 WHERE id = ?;

-- name: GetIssueLinkForUpdate :one
-- authz: by Service.authorizeFindings: the finding is authorized before its link is changed
SELECT i.id, i.connection_id, i.issue_key, i.state, i.product_id
FROM jira_issue_findings l
         JOIN jira_issues i ON i.id = l.issue_id
WHERE l.issue_id = ? AND l.finding_id = ?
FOR UPDATE;

-- name: DeleteIssueFinding :exec
-- authz: by Service.authorizeFindings
DELETE FROM jira_issue_findings WHERE issue_id = ? AND finding_id = ?;

-- name: CountIssueFindings :one
-- authz: by Service.authorizeFindings: counted to delete an issue left without findings
SELECT COUNT(*) FROM jira_issue_findings WHERE issue_id = ?;

-- name: DeleteIssue :exec
-- authz: by Service.authorizeFindings: an issue without findings is removed with its last link
DELETE FROM jira_issues WHERE id = ?;

-- name: ListCreatedIssues :many
-- authz: unscoped: job: the synchronization reads the issues of a connection
-- Missing issues are not searched: see ListMissingIssuesDue.
SELECT id, remote_id FROM jira_issues
WHERE connection_id = ? AND state = 'created' AND missing = 0 AND id > ?
ORDER BY id
LIMIT ?;

-- name: ListMissingIssuesDue :many
-- authz: unscoped: job: missing issues are read again once a day
SELECT id, remote_id FROM jira_issues
WHERE connection_id = sqlc.arg(connection_id) AND state = 'created' AND missing = 1 AND id > sqlc.arg(after_id)
  AND (synced_at IS NULL OR synced_at < sqlc.arg(before))
ORDER BY id
LIMIT ?;

-- name: SetIssueSyncError :exec
-- authz: unscoped: job: reading one issue failed; the run goes on
UPDATE jira_issues SET sync_error = ?, sync_error_at = ? WHERE id = ?;

-- name: UpdateIssueRemote :exec
-- authz: unscoped: job: the synchronization stores what Jira says about an issue
UPDATE jira_issues
SET issue_key = ?, project_key = ?, status_name = ?, status_category = ?, assignee_name = ?, resolution = ?,
    missing = 0, synced_at = ?, sync_error = '', sync_error_at = NULL
WHERE id = ?;

-- name: MarkIssueMissing :exec
-- authz: unscoped: job: Jira no longer finds the issue
UPDATE jira_issues SET missing = 1, synced_at = ?, sync_error = '', sync_error_at = NULL WHERE id = ?;

-- name: ListIssuesToReport :many
-- authz: unscoped: job: issues whose findings changed state since TriageX last told Jira
-- An issue is mitigated when none of its findings is open; one open finding makes it
-- open again. An issue without findings keeps its state. The link table is probed
-- once for an issue with an open finding (measured).
SELECT i.id, i.reported_state, i.grouped
FROM jira_issues i
WHERE i.connection_id = sqlc.arg(connection_id)
  AND i.state = 'created'
  AND i.missing = 0
  AND i.id > sqlc.arg(after_id)
  AND i.reported_state <> CASE
                              WHEN EXISTS (SELECT 1
                                           FROM jira_issue_findings l
                                                    JOIN findings f ON f.id = l.finding_id
                                           WHERE l.issue_id = i.id AND f.open_count > 0) THEN 'open'
                              WHEN EXISTS (SELECT 1 FROM jira_issue_findings l WHERE l.issue_id = i.id) THEN 'mitigated'
                              ELSE i.reported_state END
ORDER BY i.id
LIMIT ?;

-- name: SetReportedState :execrows
-- authz: unscoped: job: the state TriageX told Jira
UPDATE jira_issues SET reported_state = sqlc.arg(state) WHERE id = sqlc.arg(id) AND reported_state = sqlc.arg(previous);

-- name: IssueOpen :one
-- authz: unscoped: job: whether a finding of an issue is open
SELECT EXISTS (SELECT 1
               FROM jira_issue_findings l
                        JOIN findings f ON f.id = l.finding_id
               WHERE l.issue_id = ? AND f.open_count > 0) AS open;

-- name: LastMitigation :one
-- authz: unscoped: job: the scan named in the comment to Jira
SELECT o.mitigated_scan_id, v.name AS version_name
FROM jira_issue_findings l
         JOIN occurrences o ON o.finding_id = l.finding_id
         JOIN versions v ON v.id = o.version_id
WHERE l.issue_id = ? AND o.mitigated_scan_id IS NOT NULL
ORDER BY o.mitigated_at DESC, o.id DESC
LIMIT 1;

-- name: LastReopen :one
-- authz: unscoped: job: the scan named in the comment to Jira
SELECT o.reopened_scan_id, v.name AS version_name
FROM jira_issue_findings l
         JOIN occurrences o ON o.finding_id = l.finding_id
         JOIN versions v ON v.id = o.version_id
WHERE l.issue_id = ? AND o.status = 'open' AND o.reopened_scan_id IS NOT NULL
ORDER BY o.reopened_at DESC, o.id DESC
LIMIT 1;

-- name: GetDoneStatus :one
-- authz: unscoped: job: the transition of the product mapping, if it maps the issue's connection
SELECT done_status FROM jira_product_mappings WHERE product_id = ? AND connection_id = ?;
