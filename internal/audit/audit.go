// Package audit records security-relevant events in an append-only, tamper-evident
// log.
//
// Events are written in the transaction of the change they describe, so that a change
// and its audit record are committed (or rolled back) together. Every event is sealed
// into a hash chain (seal.go); triggers refuse changes and deletions;
// Verify detects what database root could still do; Forwarder copies the chain to the
// application log, off the database; and the finding history is digested into the
// chain once per day (digest.go).
package audit

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"strings"
	"time"

	"github.com/synt0x-lab/triagex/internal/audit/db"
	"github.com/synt0x-lab/triagex/internal/platform/database"
	"github.com/synt0x-lab/triagex/internal/platform/requestmeta"
)

// Outcome is the result of an audited action.
type Outcome string

// Outcomes of audited actions.
const (
	OutcomeSuccess Outcome = "success"
	OutcomeFailure Outcome = "failure"
	OutcomeDenied  Outcome = "denied"
)

// Actions recorded by the authentication and account features.
const (
	ActionLogin  = "auth.login"
	ActionLogout = "auth.logout"
	// ActionClientThrottled: a client address exceeded auth.client_max_failures; once
	// per client and window.
	ActionClientThrottled = "auth.client_throttled"
	// ActionSpraySuspected: many failed logins against many usernames; once per window.
	ActionSpraySuspected  = "auth.spray_suspected"
	ActionPasswordChange  = "auth.password_change"
	ActionUserCreate      = "user.create"
	ActionUserPasswordSet = "user.password_set"
)

// Actions recorded by multi-factor authentication. Details never contain
// secrets or codes.
const (
	// ActionMFAChallenge: the password of a user with a factor was right; a login
	// challenge was issued.
	ActionMFAChallenge = "auth.mfa_challenge"
	// ActionMFAFailure: a wrong or replayed code, or an expired or unknown challenge.
	ActionMFAFailure = "auth.mfa_failure"
	// ActionMFAEnroll: a factor was confirmed (replaced: true when it replaced one).
	ActionMFAEnroll = "auth.mfa_enroll"
	// ActionMFARemove: a user removed their own factor.
	ActionMFARemove = "auth.mfa_remove"
	// ActionRecoveryCodesRegenerate: a user replaced their recovery codes.
	ActionRecoveryCodesRegenerate = "auth.recovery_codes_regenerate"
	// ActionUserMFAReset: an administrator or the CLI deleted a user's factors.
	ActionUserMFAReset = "user.mfa_reset"
	// ActionSettingsAuthUpdate: the authentication settings (MFA) changed.
	ActionSettingsAuthUpdate = "settings.auth_update"
	// ActionSettingsVersionArchivingUpdate: the instance setting of automatic version
	// archiving changed.
	ActionSettingsVersionArchivingUpdate = "settings.version_archiving_update"
)

// Actions recorded by user and access administration.
const (
	ActionUserUpdate  = "user.update"
	ActionUserDisable = "user.disable"
	ActionUserEnable  = "user.enable"
	ActionRoleGrant   = "role.grant"
	ActionRoleRevoke  = "role.revoke"
)

// Actions recorded by single sign-on. Logins through the identity
// provider are ActionLogin with the method "oidc"; role changes from group mappings
// are ActionRoleGrant and ActionRoleRevoke with the source "oidc".
const (
	// ActionIdentityLink: an identity of the identity provider was linked to an
	// account, by an administrator beforehand or by e-mail at the first login.
	ActionIdentityLink = "user.identity_link"
	// ActionIdentityUnlink: an administrator removed the link.
	ActionIdentityUnlink = "user.identity_unlink"
	// ActionGroupMappingCreate and ActionGroupMappingDelete: a group → role mapping.
	ActionGroupMappingCreate = "settings.group_mapping_create"
	ActionGroupMappingDelete = "settings.group_mapping_delete"
	// ActionSSOFailure: a login through the identity provider failed (details: reason).
	ActionSSOFailure = "auth.sso_failure"
)

// Actions recorded by service account and API token administration.
const (
	ActionServiceAccountCreate  = "service_account.create"
	ActionServiceAccountUpdate  = "service_account.update"
	ActionServiceAccountDisable = "service_account.disable"
	ActionServiceAccountEnable  = "service_account.enable"
	ActionServiceAccountDelete  = "service_account.delete"
	ActionTokenCreate           = "token.create"
	ActionTokenRevoke           = "token.revoke"
)

// Actions recorded by the catalog (teams, products, assets, versions). Archiving
// and restoring are recorded separately from other changes so that they are easy
// to find.
const (
	ActionTeamCreate     = "team.create"
	ActionTeamUpdate     = "team.update"
	ActionTeamArchive    = "team.archive"
	ActionTeamRestore    = "team.restore"
	ActionTeamDelete     = "team.delete"
	ActionProductCreate  = "product.create"
	ActionProductUpdate  = "product.update"
	ActionProductArchive = "product.archive"
	ActionProductRestore = "product.restore"
	ActionProductDelete  = "product.delete"
	ActionAssetCreate    = "asset.create"
	ActionAssetUpdate    = "asset.update"
	ActionAssetArchive   = "asset.archive"
	ActionAssetRestore   = "asset.restore"
	ActionAssetDelete    = "asset.delete"
	ActionVersionCreate  = "version.create"
	ActionVersionUpdate  = "version.update"
	ActionVersionDelete  = "version.delete"
)

// Actions recorded by scan imports. Processing outcomes are part of the scan record,
// not the audit log; downloading a report is audited because reports can contain
// sensitive data. Held mitigations are audited because they are the import's
// integrity control: held by the system, confirmed or discarded by a
// person.
const (
	ActionScanUpload             = "scan.upload"
	ActionScanReportDownload     = "scan.report_download"
	ActionScanMitigationsHeld    = "scan.mitigations_held"
	ActionScanMitigationsConfirm = "scan.mitigations_confirm"
	ActionScanMitigationsDiscard = "scan.mitigations_discard"
)

// Actions recorded by the triage approval policy: changes of the instance
// default and of product policies, with the old and new document. Decisions on
// findings are recorded in the finding history, not here.
const (
	ActionTriagePolicyUpdate = "triage_policy.update"
	// ActionTriagePolicyDelete: a product returns to the instance default.
	ActionTriagePolicyDelete = "triage_policy.delete"
)

// Actions recorded by SLA policies: changes of the instance policy and of
// product policies, with the old and new document.
const (
	ActionSLAPolicyUpdate = "sla_policy.update"
	// ActionSLAPolicyDelete: a product returns to the instance policy.
	ActionSLAPolicyDelete = "sla_policy.delete"
)

// Vulnerability intelligence: a KEV or EPSS file loaded (with its kind,
// source, SHA-256, file date and entries), and the daily download switched on or off.
const (
	ActionIntelLoad           = "intel.load"
	ActionIntelDownloadUpdate = "intel.download_update"
)

// ActionLicensePolicyUpdate is a change of the instance license policy,
// recorded with the old and new document.
const ActionLicensePolicyUpdate = "license_policy.update"

// ActionRiskPolicyUpdate is a change of the instance risk policy, recorded
// with the old and new document.
const ActionRiskPolicyUpdate = "risk_policy.update"

// Actions recorded for shared saved filters; personal filters are not
// audited.
const (
	ActionSavedFilterPublish = "saved_filter.publish"
	ActionSavedFilterUpdate  = "saved_filter.update"
	ActionSavedFilterDelete  = "saved_filter.delete"
)

// Actions recorded for the tag catalog. Applying tags to a product or an
// asset is part of its create or update event.
const (
	ActionTagCreate = "tag.create"
	ActionTagUpdate = "tag.update"
	// ActionTagDelete: the tag was removed from its products and assets and deleted.
	ActionTagDelete = "tag.delete"
)

// Actions recorded for findings beyond their history (which is the finding_events
// digest): bulk copies of the findings list, with the format, the filters
// and the number of rows, recorded before the first row is sent.
const (
	ActionFindingExport = "finding.export"
)

// Actions recorded for components: exports of a version's components,
// with the format and the number of rows.
const (
	ActionComponentExport = "component.export"
)

// Actions of the Jira integration: connections are instance settings,
// mappings product configuration; issue requests, links of existing issues and
// unlinks are recorded with the product as target and the findings in their details.
const (
	ActionJiraConnectionCreate = "settings.jira_connection_create"
	ActionJiraConnectionUpdate = "settings.jira_connection_update"
	ActionJiraConnectionDelete = "settings.jira_connection_delete"
	ActionJiraMappingUpdate    = "product.jira_mapping_update"
	ActionJiraMappingDelete    = "product.jira_mapping_delete"
	ActionJiraIssueRequest     = "jira.issue_request"
	ActionJiraIssueUnlink      = "jira.issue_unlink"
	ActionJiraIssueLink        = "jira.issue_link"
)

// Actions of assignment rules: product configuration, with the product
// as target. The rules' assignments of findings are in the finding history.
const (
	ActionAssignmentRulesUpdate = "product.assignment_rules_update"
	ActionAssignmentRulesApply  = "product.assignment_rules_apply"
	ActionCodeownersDelete      = "product.codeowners_delete"
)

// Actions on attachments: uploads (pending files), downloads, removals by
// the uploader and purges by the security team; the attachment is the target, the
// finding and product are in the details. Inline previews of images are not audited:
// the finding page shows them like the comment they belong to. Binding a file is part of the finding's history (the comment, decision or
// proposal names it).
const (
	ActionAttachmentUpload   = "attachment.upload"
	ActionAttachmentDownload = "attachment.download"
	ActionAttachmentDelete   = "attachment.delete"
	ActionAttachmentPurge    = "attachment.purge"
)

// Actions of manual findings, with the finding as target and its product
// in the details: entering one directly, changing its content, retesting it.
// Publications of drafts are assessment events naming the findings they created.
const (
	ActionFindingManualCreate = "finding.manual_create"
	ActionFindingManualEdit   = "finding.manual_edit"
	ActionFindingRetest       = "finding.retest"
)

// Actions on assessments, with the assessment as target and its products
// in the details; drafts are written in the assessment and name it as target too.
const (
	ActionAssessmentCreate  = "assessment.create"
	ActionAssessmentUpdate  = "assessment.update"
	ActionAssessmentDelete  = "assessment.delete"
	ActionAssessmentPublish = "assessment.publish"
	ActionDraftCreate       = "assessment.draft_create"
	ActionDraftUpdate       = "assessment.draft_update"
	ActionDraftDelete       = "assessment.draft_delete"
)

// Target types of audit events.
const (
	// TargetTypeInstance events concern the instance as a whole (no target ID).
	TargetTypeInstance = "instance"
	TargetTypeUser     = "user"
	TargetTypeTeam     = "team"
	TargetTypeProduct  = "product"
	TargetTypeAsset    = "asset"
	TargetTypeVersion  = "version"
	// TargetTypeRoleAssignment events carry the user, role and scope in their details.
	TargetTypeRoleAssignment = "role_assignment"
	TargetTypeServiceAccount = "service_account"
	// TargetTypeToken events carry the service account in their details.
	TargetTypeToken = "token"
	// TargetTypeScan events carry the product in their details.
	TargetTypeScan = "scan"
	// TargetTypeSavedFilter events carry the scope and the team in their details.
	TargetTypeSavedFilter = "saved_filter"
	TargetTypeTag         = "tag"
	// TargetTypeAttachment events carry the finding and the product in their details,
	// or the draft or assessment of its files.
	TargetTypeAttachment = "attachment"
	// TargetTypeFinding events carry the product in their details.
	TargetTypeFinding = "finding"
	// TargetTypeAssessment events carry the products in their details.
	TargetTypeAssessment = "assessment"
)

// Categories are the prefixes of the actions (the part before the dot), used to
// filter the audit log.
var Categories = []string{
	"auth", "user", "role", "service_account", "token", "team", "product", "asset", "version", "scan", "triage_policy",
	"sla_policy", "finding_events", "saved_filter", "tag", "finding", "settings", "jira", "attachment", "assessment",
}

// Outcomes lists all outcomes.
var Outcomes = []Outcome{OutcomeSuccess, OutcomeFailure, OutcomeDenied}

// Column sizes of the audit_events table.
const (
	maxActionLength    = 64
	maxActorNameLength = 64
	maxTargetIDLength  = 64
	maxClientIPLength  = 45
	maxRequestIDLength = 64
)

// Event is a single audit log entry.
type Event struct {
	Action  string
	Outcome Outcome
	// ActorUserID is the authenticated user performing the action, or 0 when unknown
	// (e.g. a failed login or a CLI command).
	ActorUserID int64
	// ActorName is a snapshot of the actor's name. For failed logins it holds the
	// attempted username; for CLI commands "cli".
	ActorName  string
	TargetType string
	TargetID   string
	// Details holds additional, action-specific data. It must never contain secrets.
	Details map[string]any
}

// Recorder writes audit events.
type Recorder struct {
	now func() time.Time
}

// NewRecorder returns a Recorder. now is the clock; nil means time.Now.
func NewRecorder(now func() time.Time) *Recorder {
	if now == nil {
		now = time.Now
	}
	return &Recorder{now: now}
}

// Record appends e to the audit log, sealed into the chain with the installed key
// ring. conn is the transaction of the audited change, or the database for an event
// of its own. Request metadata (request ID, client address, token) is taken from ctx.
//
// Record locks the chain head until the transaction ends, so it must be the last
// statement of the transaction: every writer of the audit log waits for the head,
// and a transaction that took further row locks while holding it could deadlock
// with one that holds those rows and waits for the head.
func (r *Recorder) Record(ctx context.Context, conn db.DBTX, e Event) error {
	ring := installed.Load()
	if ring == nil {
		return ErrNoKeyRing
	}
	s, err := r.prepare(ctx, e)
	if err != nil {
		return err
	}
	switch c := conn.(type) {
	case *sql.Tx:
		err = appendSealed(ctx, c, ring, s)
	case *sql.DB:
		err = database.InTx(ctx, c, func(tx *sql.Tx) error { return appendSealed(ctx, tx, ring, s) })
	default:
		err = fmt.Errorf("need a transaction or a database, got %T", conn)
	}
	if err != nil {
		return fmt.Errorf("audit: recording %s: %w", e.Action, err)
	}
	return nil
}

// RecordFirst records e in a transaction of its own unless an event with the same
// action was recorded at or after since, and reports whether it recorded. The check
// runs under the chain head lock, so concurrent callers on any instance record once:
// alerts that must appear once per period use it.
func (r *Recorder) RecordFirst(ctx context.Context, conn *sql.DB, e Event, since time.Time) (bool, error) {
	ring := installed.Load()
	if ring == nil {
		return false, ErrNoKeyRing
	}
	s, err := r.prepare(ctx, e)
	if err != nil {
		return false, err
	}
	recorded := false
	err = database.InTx(ctx, conn, func(tx *sql.Tx) error {
		q := db.New(tx)
		if _, err := q.LockHead(ctx); err != nil {
			return fmt.Errorf("locking the chain head: %w", err)
		}
		n, err := q.CountEventsSince(ctx, db.CountEventsSinceParams{Action: s.Action, Since: storedTime(since)})
		if err != nil || n > 0 {
			return err
		}
		recorded = true
		return appendSealed(ctx, tx, ring, s)
	})
	if err != nil {
		return false, fmt.Errorf("audit: recording %s: %w", e.Action, err)
	}
	return recorded, nil
}

// prepare returns the columns of e as they are stored and sealed.
func (r *Recorder) prepare(ctx context.Context, e Event) (*sealed, error) {
	details := []byte(`{}`)
	if len(e.Details) > 0 {
		b, err := json.Marshal(e.Details)
		if err != nil {
			return nil, fmt.Errorf("audit: encoding details of %s: %w", e.Action, err)
		}
		if details, err = canonicalJSON(b); err != nil {
			return nil, fmt.Errorf("audit: encoding details of %s: %w", e.Action, err)
		}
	}
	meta := requestmeta.From(ctx)
	return &sealed{
		OccurredAt:  storedTime(r.now()),
		Action:      truncate(e.Action, maxActionLength),
		Outcome:     string(e.Outcome),
		ActorUserID: sql.NullInt64{Int64: e.ActorUserID, Valid: e.ActorUserID != 0},
		ActorName:   truncate(e.ActorName, maxActorNameLength),
		TokenID:     sql.NullInt64{Int64: meta.TokenID, Valid: meta.TokenID != 0},
		TargetType:  e.TargetType,
		TargetID:    truncate(e.TargetID, maxTargetIDLength),
		ClientIP:    truncate(meta.ClientIP, maxClientIPLength),
		RequestID:   truncate(meta.RequestID, maxRequestIDLength),
		Details:     details,
	}, nil
}

// appendSealed appends s to the chain in tx: it locks the head, seals s after it
// with the current key and moves the head to s.
func appendSealed(ctx context.Context, tx *sql.Tx, ring *KeyRing, s *sealed) error {
	q := db.New(tx)
	head, err := q.LockHead(ctx)
	if err != nil {
		return fmt.Errorf("locking the chain head: %w", err)
	}
	key := ring.Current()
	s.Seq, s.KeyID = head.Seq+1, key.ID
	hash, err := seal(key.Secret, nullBytes(head.Hash), s)
	if err != nil {
		return err
	}
	if err := q.InsertEvent(ctx, db.InsertEventParams{
		Seq:         s.Seq,
		KeyID:       s.KeyID,
		Hash:        hash,
		OccurredAt:  s.OccurredAt,
		Action:      s.Action,
		Outcome:     s.Outcome,
		ActorUserID: s.ActorUserID,
		ActorName:   s.ActorName,
		TokenID:     s.TokenID,
		TargetType:  s.TargetType,
		TargetID:    s.TargetID,
		ClientIp:    s.ClientIP,
		RequestID:   s.RequestID,
		Details:     s.Details,
	}); err != nil {
		return err
	}
	return q.SetHead(ctx, db.SetHeadParams{Seq: s.Seq, Hash: sql.NullString{String: string(hash), Valid: true}})
}

// nullBytes returns the bytes of a nullable BINARY column (nil for NULL).
func nullBytes(s sql.NullString) []byte {
	if !s.Valid {
		return nil
	}
	return []byte(s.String)
}

// Entry is a stored audit event.
type Entry struct {
	ID          int64
	OccurredAt  time.Time
	Action      string
	Outcome     Outcome
	ActorUserID int64
	ActorName   string
	// TokenID is the API token the actor used; 0 for sessions and the CLI.
	TokenID    int64
	TargetType string
	TargetID   string
	ClientIP   string
	RequestID  string
	Details    json.RawMessage
}

// Recent returns up to limit events, newest first.
func Recent(ctx context.Context, conn db.DBTX, limit int32) ([]Entry, error) {
	rows, err := db.New(conn).ListRecentEvents(ctx, limit)
	if err != nil {
		return nil, fmt.Errorf("audit: listing events: %w", err)
	}
	out := make([]Entry, 0, len(rows))
	for i := range rows {
		out = append(out, entryFromRow(eventRow(rows[i])))
	}
	return out, nil
}

// Filter selects events; zero fields do not filter.
type Filter struct {
	// Category is the action prefix (one of Categories).
	Category    string
	Action      string
	Outcome     Outcome
	ActorUserID int64
	TargetType  string
	TargetID    string
	// From and To bound the time of the events: From <= occurred_at < To.
	From, To time.Time
	// Before continues a listing after the given event (keyset pagination): only
	// events older than (BeforeAt, BeforeID) are returned.
	BeforeAt time.Time
	BeforeID int64
	Limit    int32
}

// List returns events matching f, newest first.
func List(ctx context.Context, conn db.DBTX, f Filter) ([]Entry, error) {
	var pattern string
	if f.Category != "" {
		// Categories are fixed identifiers without LIKE wildcards ('_' is escaped).
		pattern = strings.ReplaceAll(f.Category, "_", `\_`) + ".%"
	}
	rows, err := db.New(conn).ListEvents(ctx, db.ListEventsParams{
		ActionPattern: nullString(pattern),
		Action:        nullString(f.Action),
		Outcome:       nullString(string(f.Outcome)),
		ActorUserID:   sql.NullInt64{Int64: f.ActorUserID, Valid: f.ActorUserID != 0},
		TargetType:    nullString(f.TargetType),
		TargetID:      nullString(f.TargetID),
		FromAt:        nullTime(f.From),
		ToAt:          nullTime(f.To),
		BeforeAt:      nullTime(f.BeforeAt),
		BeforeID:      f.BeforeID,
		Limit:         f.Limit,
	})
	if err != nil {
		return nil, fmt.Errorf("audit: listing events: %w", err)
	}
	out := make([]Entry, 0, len(rows))
	for i := range rows {
		out = append(out, entryFromRow(eventRow(rows[i])))
	}
	return out, nil
}

// eventRow is the common shape of the event queries.
type eventRow db.ListEventsRow

func entryFromRow(r eventRow) Entry {
	return Entry{
		ID:          r.ID,
		OccurredAt:  r.OccurredAt,
		Action:      r.Action,
		Outcome:     Outcome(r.Outcome),
		ActorUserID: r.ActorUserID.Int64,
		ActorName:   r.ActorName,
		TokenID:     r.TokenID.Int64,
		TargetType:  r.TargetType,
		TargetID:    r.TargetID,
		ClientIP:    r.ClientIp,
		RequestID:   r.RequestID,
		Details:     r.Details,
	}
}

func nullString(s string) sql.NullString {
	return sql.NullString{String: s, Valid: s != ""}
}

func nullTime(t time.Time) sql.NullTime {
	return sql.NullTime{Time: t, Valid: !t.IsZero()}
}

// truncate shortens s to at most n runes so that oversized input (e.g. an attempted
// username) cannot make the audit insert fail.
func truncate(s string, n int) string {
	r := []rune(s)
	if len(r) <= n {
		return s
	}
	return string(r[:n])
}
