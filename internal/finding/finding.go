// Package finding stores the findings of imported scans: one finding per issue and
// asset, one source per tool (fingerprint) that reports it, and one occurrence per
// version it was found in.
//
// The importer applies a scan through Import, inside its own transaction: reported
// findings are created or updated, mitigated ones that come back are reopened, and
// open ones that the scan's scope no longer reports are mitigated. The read API
// (Service.List, Service.Get) lists findings with filters, sorting and keyset
// pagination over summary columns kept by the import.
//
// Triage is the second, independent axis: people decide what a finding
// is (Decide), override its severity, assign it and comment on it; every change is
// recorded in the finding's history. Imports never change triage state, and people
// never change the detection status.
package finding

import (
	"database/sql"
	"errors"
	"slices"
	"time"

	"github.com/synt0x-lab/triagex/internal/catalog"
	"github.com/synt0x-lab/triagex/internal/importer/parser"
	"github.com/synt0x-lab/triagex/internal/severity"
	"github.com/synt0x-lab/triagex/internal/sla"
)

// ErrNotFound is returned for findings that do not exist or that the caller may not see.
var ErrNotFound = errors.New("finding: not found")

// Errors of the bounds on expensive reads.
var (
	// ErrQueryTimeout: the list query ran longer than database.query_timeout.
	ErrQueryTimeout = errors.New("finding: list query timed out")
	// ErrSearchBusy: the caller already runs a full-text search, or the instance runs
	// as many as it allows.
	ErrSearchBusy = errors.New("finding: too many full-text searches")
	// ErrExportBusy: the caller already runs an export, or the instance runs as many
	// as it allows.
	ErrExportBusy = errors.New("finding: too many exports")
)

// Reason codes of ErrQueryTimeout, ErrSearchBusy, ErrExportBusy and
// ExportTooLargeError (part of the API contract).
const (
	ReasonQueryTimeout   = "query_timeout"
	ReasonSearchBusy     = "search_busy"
	ReasonExportBusy     = "export_busy"
	ReasonExportTooLarge = "export_too_large"
)

// ValidationError reports invalid input; Field names the offending parameter.
type ValidationError struct {
	Field  string
	Reason string
}

func (e *ValidationError) Error() string {
	return "finding: invalid " + e.Field + ": " + e.Reason
}

// Reasons of conflict errors (part of the API contract).
const (
	// ReasonStaleRevision: the finding's triage (or the policy being edited) changed
	// since the revision the change was based on.
	ReasonStaleRevision = "stale_revision"
	// ReasonProposalPending: the finding already has a pending proposal.
	ReasonProposalPending = "proposal_pending"
	// ReasonProposalResolved: the proposal is no longer pending.
	ReasonProposalResolved = "proposal_resolved"
	// ReasonLimitReached: the finding has MaxCommentsPerFinding comments.
	ReasonLimitReached = "limit_reached"
)

// ConflictError means a change conflicts with the current state of the finding.
type ConflictError struct {
	Reason string
	// Revision is the finding's current triage revision.
	Revision int
}

func (e *ConflictError) Error() string {
	return "finding: conflict: " + e.Reason
}

// SeveritySourceOverride marks the severity of a finding as set by a person
// (Finding.SeveritySource); the sources' severities are never overridden.
const SeveritySourceOverride severity.Source = "override"

// Status is the state of an occurrence (a finding in one version).
type Status string

// Occurrence statuses.
const (
	// StatusOpen: at least one source reported the finding in its last scan.
	StatusOpen Status = "open"
	// StatusMitigated: every source stopped reporting the finding.
	StatusMitigated Status = "mitigated"
)

// Statuses lists all statuses.
var Statuses = []Status{StatusOpen, StatusMitigated}

// Valid reports whether s is a known status.
func (s Status) Valid() bool { return slices.Contains(Statuses, s) }

// Finding is an issue of an asset, as reported by one or more tools.
type Finding struct {
	ID      int64
	Product ProductRef
	Asset   AssetRef
	Kind    parser.Kind
	// Title and RuleID are those of the source that reported the finding last.
	Title  string
	RuleID string
	// VulnerabilityID is the canonical ID (the CVE when there is one) of
	// vulnerabilities; Package the package key of correlated vulnerabilities.
	VulnerabilityID string
	Package         string
	// Severity is the effective severity: the override if there is one
	// (SeveritySource is then SeveritySourceOverride), else the severity resolved
	// from the sources (see resolveSeverity).
	Severity       severity.Level
	SeveritySource severity.Source
	// Status is open when an occurrence (in the version listed, if any) is open.
	Status Status
	// OccurrenceCount is the number of versions the finding was found in, OpenCount
	// the number of those in which it is open and ActiveCount the number in which it
	// is open and new or confirmed (all versions, also when listing one).
	OccurrenceCount int
	OpenCount       int
	ActiveCount     int
	// TriageState is the state of the all-versions decision in effect (new without
	// one) or, when listing a version, the state in that version. TriageMixed
	// reports that the state differs in some version.
	TriageState TriageState
	TriageMixed bool
	// Assignee is nil when nobody is assigned.
	Assignee *UserRef
	// TriageRevision changes with every triage change (optimistic concurrency).
	TriageRevision int
	// ProposalPending reports a pending proposal.
	ProposalPending bool
	FirstSeenAt     time.Time
	LastSeenAt      time.Time
	// SLA is the finding's deadline.
	SLA SLA
	// FixState is whether a fix is known: over the active occurrences, or
	// the occurrence's when listing a version.
	FixState parser.FixState
	// KEV reports that the finding's CVE is in the CISA KEV catalog the findings
	// reflect; EPSS is its current score, nil without one.
	KEV  bool
	EPSS *EPSS
	// Risk is the finding's risk score and priority.
	Risk *Risk
}

// EPSS is the EPSS score of a finding's CVE, as decimals with five
// places as FIRST publishes them.
type EPSS struct {
	Score      string
	Percentile string
}

// KEVEntry is the CISA KEV entry of a finding's CVE in the current catalog.
type KEVEntry struct {
	DateAdded      time.Time
	DueDate        time.Time // zero when the catalog gives none
	Ransomware     bool
	Vendor         string
	Product        string
	Name           string
	RequiredAction string
}

// SLA is the deadline of a finding.
type SLA struct {
	// Days of the SLA from first seen; 0 when the finding has no SLA.
	Days int
	// DueAt is first seen + Days, or the end of a grace period after a risk acceptance
	// if that is later; zero without an SLA.
	DueAt time.Time
	// GraceUntil is the end of the last grace period; zero without one.
	GraceUntil time.Time
	// Status when the finding was read.
	Status sla.Status
}

// newSLA builds the SLA of a finding from its columns, with the status at now.
func newSLA(days sql.NullInt32, warningDays int32, graceUntil, dueAt sql.NullTime, countedActive int32, now time.Time) SLA {
	out := SLA{Days: int(days.Int32), GraceUntil: graceUntil.Time, Status: sla.StatusNone}
	if !days.Valid || !dueAt.Valid {
		out.Days = 0
		return out
	}
	out.DueAt = dueAt.Time
	out.Status = sla.StatusAt(&out.DueAt, int(warningDays), countedActive > 0, now)
	return out
}

// UserRef identifies a person on a finding (assignee, author, actor).
type UserRef struct {
	ID          int64
	Username    string
	DisplayName string
	Disabled    bool
}

// ProductRef identifies the product of a finding.
type ProductRef struct {
	ID     int64
	TeamID int64
	Slug   string
	Name   string
}

// AssetRef identifies the asset of a finding.
type AssetRef struct {
	ID   int64
	Type catalog.AssetType
	Name string
}

// Detail is a finding with its sources, occurrences, the scans they refer to and
// its triage.
type Detail struct {
	Finding
	// SourceType is scanner, or manual for findings people entered.
	SourceType string
	// ResolvedSeverity is the severity resolved from the sources, also when it is
	// overridden.
	ResolvedSeverity       severity.Level
	ResolvedSeveritySource severity.Source
	// SeverityOverride is nil when the severity is not overridden.
	SeverityOverride *SeverityOverride
	Sources          []Source
	Occurrences      []Occurrence
	// Scans are the first and last scans of the occurrences and the last scans of
	// the sources, newest first.
	Scans []ScanRef
	// Decisions are the decisions in effect (for all versions or some), newest first.
	Decisions []Decision
	// AllowedActions are the triage actions the caller may take on the finding.
	AllowedActions []Action
	// TriageOptions say per change whether the caller may apply or propose it.
	TriageOptions TriageOptions
	// PendingProposal is the proposal waiting for approval, if any.
	PendingProposal *Proposal
	// KEVEntry is the finding's CVE in the current KEV catalog, if it is listed.
	KEVEntry *KEVEntry
	// RiskBreakdown explains the risk score with the policy in force.
	RiskBreakdown *RiskBreakdown
}

// TriageOptions are the outcomes of the approval policy for the caller and a finding,
// so that clients offer "apply" or "propose" without knowing the policy.
type TriageOptions struct {
	// Decisions has an outcome per decision state (all but new).
	Decisions map[TriageState]Outcome
	// Severity has an outcome per severity level the override can be set to;
	// RemoveOverride is forbidden when there is no override.
	Severity       map[severity.Level]Outcome
	RemoveOverride Outcome
	// MaxRiskAcceptanceDays bounds the expiry of risk acceptances; 0 means the caller
	// may exceed the policy's limit (only the 3-year bound applies).
	MaxRiskAcceptanceDays int
}

// triageOptions evaluates the policy for every change of a finding.
func triageOptions(p *Policy, caps capabilities, d *Detail) TriageOptions {
	current := d.Severity
	o := TriageOptions{
		Decisions:      make(map[TriageState]Outcome, len(TriageStates)-1),
		Severity:       make(map[severity.Level]Outcome, len(severity.Levels)),
		RemoveOverride: OutcomeForbidden,
	}
	for _, s := range TriageStates[1:] {
		o.Decisions[s] = p.evaluate(caps, decisionChange(s), current)
	}
	for _, l := range severity.Levels {
		o.Severity[l] = p.evaluate(caps, ChangeSeverity, severityChangeLevel(current, d.ResolvedSeverity, l))
	}
	if d.SeverityOverride != nil {
		o.RemoveOverride = p.evaluate(caps, ChangeSeverity, severityChangeLevel(current, d.ResolvedSeverity, ""))
	}
	if !caps.exceed {
		o.MaxRiskAcceptanceDays = int(p.RiskAcceptanceLimit(current) / (24 * time.Hour))
	}
	return o
}

// SeverityOverride is a severity set by a person.
type SeverityOverride struct {
	Severity      severity.Level
	Justification string
	By            UserRef
	// ApprovedBy is set when the override was proposed and approved.
	ApprovedBy *UserRef
	At         time.Time
}

// Action is a triage action on a finding (Detail.AllowedActions).
type Action string

// Actions.
const (
	// ActionTriage: apply or propose some decision or severity change
	// (TriageOptions has the details).
	ActionTriage Action = "triage"
	// ActionAssign: set the assignee (finding.assign).
	ActionAssign Action = "assign"
	// ActionComment: add comments (finding.comment).
	ActionComment Action = "comment"
	// ActionTicket: create and unlink Jira issues (finding.ticket).
	ActionTicket Action = "ticket"
)

// Actions lists all actions.
var Actions = []Action{ActionTriage, ActionAssign, ActionComment, ActionTicket}

// ScanRef is a scan that reported a finding.
type ScanRef struct {
	ID         int64
	Format     parser.Format
	Tool       string
	Status     string
	UploadedAt time.Time
	// Version is the version the scan was imported into (zero if not resolved).
	Version VersionRef
	// UploaderName is the uploader's username at upload time; TokenName the name of
	// the API token used, empty for browser sessions (who mitigated what).
	UploaderName string
	TokenName    string
	// Partial scans mitigate nothing.
	Partial bool
}

// Source is what one tool reports about a finding, as of its last report.
type Source struct {
	ID             int64
	Format         parser.Format
	Tool           string
	Kind           parser.Kind
	RuleID         string
	Title          string
	ToolSeverity   string
	Severity       severity.Level
	SeveritySource severity.Source
	Confidence     severity.Confidence
	// CVSS is nil when the tool reported no CVSS data.
	CVSS        *severity.CVSS
	Details     Details
	FirstSeenAt time.Time
	LastSeenAt  time.Time
	LastScanID  int64
}

// Source types of findings (findings.source_type, checked by the application;
// the column has no CHECK).
const (
	SourceTypeScanner = "scanner"
	SourceTypeManual  = "manual"
)

// Details are the descriptive fields of a source (stored as JSON).
type Details struct {
	Description      string          `json:"description,omitempty"`
	Remediation      string          `json:"remediation,omitempty"`
	References       []string        `json:"references,omitempty"`
	VulnerabilityIDs []string        `json:"vulnerability_ids,omitempty"`
	CWEs             []int           `json:"cwes,omitempty"`
	Location         parser.Location `json:"location"`
}

// Occurrence is a finding in one version of its asset.
type Occurrence struct {
	ID      int64
	Version VersionRef
	Status  Status
	// TriageState is the state of the decision in effect in the version (new without one).
	TriageState TriageState
	// DecisionID is the decision in effect in the version, 0 without one.
	DecisionID int64
	// FirstSeenAt and LastSeenAt are upload times of the scans that reported it.
	FirstSeenAt time.Time
	LastSeenAt  time.Time
	// MitigatedAt is set while the occurrence is mitigated; ReopenedAt is the last
	// time it came back after being mitigated.
	MitigatedAt time.Time
	ReopenedAt  time.Time
	ReopenCount int
	FirstScanID int64
	LastScanID  int64
	// MitigatedScanID is the scan that mitigated the occurrence last (kept when it
	// reopens), 0 if it never was; MitigationConfirmedBy the person who confirmed
	// that scan's held mitigations.
	MitigatedScanID       int64
	MitigationConfirmedBy *UserRef
	// FixState is derived from the present sources; Sources are what each
	// source last reported in the version.
	FixState parser.FixState
	Sources  []OccurrenceSource
}

// OccurrenceSource is what a source last reported in the version of an
// occurrence.
type OccurrenceSource struct {
	SourceID int64
	// Present is false once a scan of the source's scope no longer reported it.
	Present          bool
	InstalledVersion string
	// FixedVersions as reported, in a canonical order (not a version order).
	FixedVersions []string
	FixState      parser.FixState
	LastSeenAt    time.Time
}

// VersionRef identifies the version of an occurrence.
type VersionRef struct {
	ID    int64
	Name  string
	State catalog.VersionState
}
