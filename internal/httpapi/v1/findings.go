package v1

import (
	"context"
	"errors"
	"net/http"
	"strconv"
	"time"

	"github.com/danielgtaylor/huma/v2"

	"github.com/synt0x-lab/triagex/internal/authz"
	"github.com/synt0x-lab/triagex/internal/catalog"
	"github.com/synt0x-lab/triagex/internal/finding"
	"github.com/synt0x-lab/triagex/internal/importer/parser"
	"github.com/synt0x-lab/triagex/internal/intel"
	"github.com/synt0x-lab/triagex/internal/severity"
	"github.com/synt0x-lab/triagex/internal/sla"
)

// Finding is an issue of an asset, reported by one or more tools.
type Finding struct {
	ID      int64          `json:"id"`
	Product ProductSummary `json:"product"`
	Asset   AssetRef       `json:"asset"`
	Kind    string         `json:"kind" enum:"vulnerability,weakness,misconfiguration,secret,license"`
	Title   string         `json:"title" doc:"Title of the source that reported the finding last"`
	RuleID  string         `json:"rule_id,omitempty" doc:"Rule ID of the source that reported the finding last"`
	// VulnerabilityID and Package identify vulnerabilities across tools.
	VulnerabilityID string       `json:"vulnerability_id,omitempty" example:"CVE-2024-3094" doc:"Canonical vulnerability ID (the CVE when there is one)"`
	Package         string       `json:"package,omitempty" example:"pkg:deb/debian/xz-utils" doc:"Package key (purl without version) of a vulnerable dependency"`
	Severity        string       `json:"severity" enum:"critical,high,medium,low,info,unknown" doc:"Effective severity: the override, else the highest severity of the sources"`
	SeveritySource  string       `json:"severity_source" enum:"parser,cvss,override" doc:"Where the severity came from"`
	Status          string       `json:"status" enum:"open,mitigated" doc:"open when the finding is open in at least one version (in the listed version, when filtered by version_id)"`
	OccurrenceCount int          `json:"occurrence_count" doc:"Number of versions the finding was found in"`
	OpenCount       int          `json:"open_count" doc:"Number of versions in which the finding is open (all versions, also when filtered by version_id)"`
	ActiveCount     int          `json:"active_count" doc:"Number of versions in which the finding is open and new or confirmed: still needs work"`
	TriageState     string       `json:"triage_state" enum:"new,confirmed,false_positive,risk_accepted,not_applicable,duplicate" doc:"State of the all-versions decision in effect (new without one); the version's state when filtered by version_id"`
	TriageMixed     bool         `json:"triage_mixed" doc:"The triage state differs in some version"`
	Assignee        *FindingUser `json:"assignee,omitempty"`
	TriageRevision  int          `json:"triage_revision" doc:"Changes with every triage change, proposals included; send it with changes (optimistic concurrency)"`
	ProposalPending bool         `json:"proposal_pending" doc:"A triage proposal waits for approval"`
	FirstSeenAt     time.Time    `json:"first_seen_at" doc:"Upload time of the first scan that reported it"`
	LastSeenAt      time.Time    `json:"last_seen_at" doc:"Upload time of the last scan that reported it"`
	SLA             FindingSLA   `json:"sla" doc:"Deadline from the SLA policy"`
	FixState        string       `json:"fix_state" enum:"available,none,unknown" doc:"Whether a tool reports a fixed version: available if one does in a version where the finding is active, else none if a tool reports that there is no fix, else unknown (also for findings that are not vulnerabilities and those active nowhere); the version's state when filtered by version_id"`
	KEV             bool         `json:"kev" doc:"The finding's CVE is in the CISA Known Exploited Vulnerabilities catalog"`
	EPSS            *FindingEPSS `json:"epss,omitempty" doc:"The FIRST EPSS score of the finding's CVE; absent without one"`
	Risk            *FindingRisk `json:"risk,omitempty" doc:"Risk score and priority; absent only while the import that created the finding is being committed"`
}

// FindingEPSS is the EPSS score of a finding's CVE.
type FindingEPSS struct {
	Score      string `json:"score" example:"0.94358" doc:"Probability of exploitation activity in the next 30 days, 0 to 1 with five decimals"`
	Percentile string `json:"percentile" example:"0.99962" doc:"Share of scored CVEs with a lower or equal score"`
}

// FindingKEV is the CISA KEV entry of a finding's CVE.
type FindingKEV struct {
	DateAdded      string `json:"date_added" format:"date" example:"2021-12-10"`
	DueDate        string `json:"due_date,omitempty" format:"date" doc:"CISA's due date for US federal agencies; for orientation, TriageX's SLA stays as it is"`
	Ransomware     bool   `json:"ransomware" doc:"Known to be used in ransomware campaigns"`
	Vendor         string `json:"vendor"`
	Product        string `json:"product"`
	Name           string `json:"name"`
	RequiredAction string `json:"required_action"`
}

// FindingSLA is the deadline of a finding.
type FindingSLA struct {
	Status     string     `json:"status" enum:"overdue,due_soon,on_track,none" doc:"At the time of the request: overdue from the due date on, due_soon within the policy's warning period; none when the finding is not active on a counted version (active or maintained; its asset, product and team not archived) or has no SLA"`
	DueAt      *time.Time `json:"due_at,omitempty" doc:"First seen plus the SLA days, or the end of a grace period after a risk acceptance if later; absent without an SLA"`
	Days       int        `json:"days,omitempty" doc:"Days of the SLA for the effective severity and the asset's criticality (the assessment period for unknown severity); absent without an SLA"`
	GraceUntil *time.Time `json:"grace_until,omitempty" doc:"End of the grace period after the last risk acceptance ended"`
}

func findingSLAOut(s *finding.SLA) FindingSLA {
	out := FindingSLA{Status: string(s.Status), Days: s.Days}
	if !s.DueAt.IsZero() {
		out.DueAt = &s.DueAt
	}
	if !s.GraceUntil.IsZero() {
		out.GraceUntil = &s.GraceUntil
	}
	return out
}

// FindingUser is a person on a finding: assignee, author or actor.
type FindingUser struct {
	ID          int64  `json:"id"`
	Username    string `json:"username"`
	DisplayName string `json:"display_name"`
	Disabled    bool   `json:"disabled,omitempty" doc:"The account is disabled"`
}

func findingUserOut(u *finding.UserRef) *FindingUser {
	if u == nil {
		return nil
	}
	return &FindingUser{ID: u.ID, Username: u.Username, DisplayName: u.DisplayName, Disabled: u.Disabled}
}

func findingOut(f *finding.Finding) Finding {
	return Finding{
		ID:              f.ID,
		Product:         ProductSummary{ID: f.Product.ID, Slug: f.Product.Slug, Name: f.Product.Name},
		Asset:           AssetRef{ID: f.Asset.ID, Type: string(f.Asset.Type), Name: f.Asset.Name},
		Kind:            string(f.Kind),
		Title:           f.Title,
		RuleID:          f.RuleID,
		VulnerabilityID: f.VulnerabilityID,
		Package:         f.Package,
		Severity:        string(f.Severity),
		SeveritySource:  string(f.SeveritySource),
		Status:          string(f.Status),
		OccurrenceCount: f.OccurrenceCount,
		OpenCount:       f.OpenCount,
		ActiveCount:     f.ActiveCount,
		TriageState:     string(f.TriageState),
		TriageMixed:     f.TriageMixed,
		Assignee:        findingUserOut(f.Assignee),
		TriageRevision:  f.TriageRevision,
		ProposalPending: f.ProposalPending,
		FirstSeenAt:     f.FirstSeenAt,
		LastSeenAt:      f.LastSeenAt,
		SLA:             findingSLAOut(&f.SLA),
		FixState:        string(f.FixState),
		KEV:             f.KEV,
		EPSS:            findingEPSSOut(f.EPSS),
		Risk:            findingRiskOut(f.Risk),
	}
}

func findingEPSSOut(e *finding.EPSS) *FindingEPSS {
	if e == nil {
		return nil
	}
	return &FindingEPSS{Score: e.Score, Percentile: e.Percentile}
}

// FindingDetail is a finding with the reports of each tool, its state per version
// and its triage.
type FindingDetail struct {
	Finding
	SourceType             string                   `json:"source_type" enum:"scanner,manual" doc:"manual for findings people entered; get-manual-finding returns what only they have"`
	ResolvedSeverity       string                   `json:"resolved_severity" enum:"critical,high,medium,low,info,unknown" doc:"Severity resolved from the sources, also when overridden"`
	ResolvedSeveritySource string                   `json:"resolved_severity_source" enum:"parser,cvss"`
	SeverityOverride       *FindingSeverityOverride `json:"severity_override,omitempty"`
	Sources                []FindingSource          `json:"sources" nullable:"false" doc:"What each tool reports, as of its last report"`
	Occurrences            []FindingOccurrence      `json:"occurrences" nullable:"false" doc:"The finding in each version it was found in"`
	Scans                  []FindingScan            `json:"scans" nullable:"false" doc:"First, last and mitigating scans of each version and last scan of each source, newest first"`
	Decisions              []FindingDecision        `json:"decisions" nullable:"false" doc:"Triage decisions in effect, newest first"`
	AllowedActions         []string                 `json:"allowed_actions" nullable:"false" enum:"triage,assign,comment,ticket" doc:"Actions the caller may take; triage: apply or propose some change (see triage_options); ticket: create and unlink Jira issues"`
	TriageOptions          TriageOptions            `json:"triage_options" doc:"What the approval policy lets the caller do with each change"`
	PendingProposal        *Proposal                `json:"pending_proposal,omitempty" doc:"The proposal waiting for approval"`
	KEVEntry               *FindingKEV              `json:"kev_entry,omitempty" doc:"The CVE's entry in the current CISA KEV catalog"`
	RiskBreakdown          *FindingRiskBreakdown    `json:"risk_breakdown,omitempty" doc:"How the risk score comes about, with the policy in force"`
}

// TriageOptions are the outcomes of the approval policy for the caller: apply
// directly, propose for approval, or forbidden.
type TriageOptions struct {
	Decisions             DecisionOptions `json:"decisions" doc:"Outcome per decision state"`
	Severity              SeverityOptions `json:"severity" doc:"Outcome per severity the override can be set to"`
	RemoveOverride        string          `json:"remove_override" enum:"apply,propose,forbidden" doc:"Outcome of removing the override (forbidden without one)"`
	MaxRiskAcceptanceDays *int            `json:"max_risk_acceptance_days,omitempty" doc:"Days ahead a risk acceptance may expire; absent when the caller may exceed the policy's limit (3 years at most)"`
}

// DecisionOptions are the outcomes per decision state.
type DecisionOptions struct {
	Confirmed     string `json:"confirmed" enum:"apply,propose,forbidden"`
	FalsePositive string `json:"false_positive" enum:"apply,propose,forbidden"`
	RiskAccepted  string `json:"risk_accepted" enum:"apply,propose,forbidden"`
	NotApplicable string `json:"not_applicable" enum:"apply,propose,forbidden"`
	Duplicate     string `json:"duplicate" enum:"apply,propose,forbidden"`
}

// SeverityOptions are the outcomes per severity level of the override.
type SeverityOptions struct {
	Critical string `json:"critical" enum:"apply,propose,forbidden"`
	High     string `json:"high" enum:"apply,propose,forbidden"`
	Medium   string `json:"medium" enum:"apply,propose,forbidden"`
	Low      string `json:"low" enum:"apply,propose,forbidden"`
	Info     string `json:"info" enum:"apply,propose,forbidden"`
	Unknown  string `json:"unknown" enum:"apply,propose,forbidden"`
}

func triageOptionsOut(o *finding.TriageOptions) TriageOptions {
	d := func(s finding.TriageState) string { return string(o.Decisions[s]) }
	l := func(level severity.Level) string { return string(o.Severity[level]) }
	out := TriageOptions{
		Decisions: DecisionOptions{
			Confirmed: d(finding.TriageConfirmed), FalsePositive: d(finding.TriageFalsePositive),
			RiskAccepted: d(finding.TriageRiskAccepted), NotApplicable: d(finding.TriageNotApplicable),
			Duplicate: d(finding.TriageDuplicate),
		},
		Severity: SeverityOptions{
			Critical: l(severity.Critical), High: l(severity.High), Medium: l(severity.Medium), Low: l(severity.Low),
			Info: l(severity.Info), Unknown: l(severity.Unknown),
		},
		RemoveOverride: string(o.RemoveOverride),
	}
	if o.MaxRiskAcceptanceDays > 0 {
		days := o.MaxRiskAcceptanceDays
		out.MaxRiskAcceptanceDays = &days
	}
	return out
}

// FindingSeverityOverride is a severity set by a person.
type FindingSeverityOverride struct {
	Severity      string       `json:"severity" enum:"critical,high,medium,low,info,unknown"`
	Justification string       `json:"justification"`
	By            FindingUser  `json:"by" doc:"Who set it (the proposer, when approved)"`
	ApprovedBy    *FindingUser `json:"approved_by,omitempty" doc:"Who approved the proposal of the override"`
	At            time.Time    `json:"at"`
}

// FindingDecision is a triage decision in effect.
type FindingDecision struct {
	ID            int64        `json:"id"`
	State         string       `json:"state" enum:"confirmed,false_positive,risk_accepted,not_applicable,duplicate"`
	Justification string       `json:"justification,omitempty"`
	ExpiresAt     *time.Time   `json:"expires_at,omitempty" doc:"End of a risk acceptance"`
	DuplicateOf   *FindingLink `json:"duplicate_of,omitempty" doc:"The original finding of a duplicate"`
	VersionScope  string       `json:"version_scope" enum:"all,versions"`
	VersionIDs    []int64      `json:"version_ids,omitempty" doc:"Versions of a version-scoped decision"`
	DecidedBy     FindingUser  `json:"decided_by" doc:"Who decided (the proposer, when approved)"`
	ApprovedBy    *FindingUser `json:"approved_by,omitempty" doc:"Who approved the proposal of the decision"`
	ProposalID    int64        `json:"proposal_id,omitempty" doc:"The approved proposal"`
	CreatedAt     time.Time    `json:"created_at"`
}

// FindingLink identifies another finding.
type FindingLink struct {
	ID    int64  `json:"id"`
	Title string `json:"title"`
}

// FindingScan is a scan that reported a finding.
type FindingScan struct {
	ID         int64           `json:"id"`
	Format     string          `json:"format" enum:"burp-xml,cyclonedx,manual,nessus,sarif,spdx,trivy,zap-json,zap-xml"`
	Tool       string          `json:"tool,omitempty" doc:"Tool named in the report"`
	Status     string          `json:"status" enum:"queued,processing,succeeded,failed,superseded"`
	UploadedAt time.Time       `json:"uploaded_at"`
	Version    *FindingVersion `json:"version,omitempty" doc:"The version the scan was imported into"`
	// Who mitigated what.
	Uploader  string `json:"uploader" doc:"Username of the uploader at upload time"`
	TokenName string `json:"token_name,omitempty" doc:"Name of the API token used (at upload time); absent for uploads in the web UI"`
	Partial   bool   `json:"partial" doc:"A partial scan, which mitigates nothing"`
}

// FindingSource is what one tool reports about a finding.
type FindingSource struct {
	ID             int64           `json:"id"`
	Format         string          `json:"format" enum:"burp-xml,cyclonedx,manual,nessus,sarif,spdx,trivy,zap-json,zap-xml"`
	Tool           string          `json:"tool" example:"Trivy"`
	Kind           string          `json:"kind" enum:"vulnerability,weakness,misconfiguration,secret,license"`
	RuleID         string          `json:"rule_id,omitempty"`
	Title          string          `json:"title"`
	ToolSeverity   string          `json:"tool_severity,omitempty" doc:"The rating as the tool reported it"`
	Severity       string          `json:"severity" enum:"critical,high,medium,low,info,unknown"`
	SeveritySource string          `json:"severity_source" enum:"parser,cvss"`
	Confidence     string          `json:"confidence,omitempty" enum:"confirmed,high,medium,low" doc:"Absent when the tool reports none"`
	CVSS           *FindingCVSS    `json:"cvss,omitempty"`
	Description    string          `json:"description,omitempty"`
	Remediation    string          `json:"remediation,omitempty"`
	References     []string        `json:"references,omitempty"`
	VulnIDs        []string        `json:"vulnerability_ids,omitempty" doc:"All vulnerability IDs the tool reports (CVE first)"`
	CWEs           []int           `json:"cwes,omitempty"`
	Location       FindingLocation `json:"location"`
	FirstSeenAt    time.Time       `json:"first_seen_at"`
	LastSeenAt     time.Time       `json:"last_seen_at"`
	LastScanID     int64           `json:"last_scan_id"`
}

// FindingCVSS is the CVSS rating reported by a tool.
type FindingCVSS struct {
	Version string  `json:"version,omitempty" example:"3.1"`
	Vector  string  `json:"vector,omitempty"`
	Score   float64 `json:"score" example:"9.8"`
}

// FindingLocation is where a tool found the issue.
type FindingLocation struct {
	Path             string   `json:"path,omitempty" doc:"Repository- or artifact-relative path"`
	StartLine        int      `json:"start_line,omitempty"`
	EndLine          int      `json:"end_line,omitempty"`
	Snippet          string   `json:"snippet,omitempty" doc:"Affected code, or a DAST or host scanner's evidence (credential header values redacted); never set for secrets"`
	Resource         string   `json:"resource,omitempty" doc:"Configuration object, e.g. Deployment/api"`
	PackageName      string   `json:"package_name,omitempty"`
	PackageURL       string   `json:"package_url,omitempty"`
	InstalledVersion string   `json:"installed_version,omitempty" doc:"As of the source's last report in any version; per version see occurrences[].sources"`
	FixedVersions    []string `json:"fixed_versions,omitempty" doc:"As of the source's last report in any version; per version see occurrences[].sources"`
	// Web applications and hosts.
	Method    string `json:"method,omitempty" example:"POST" doc:"HTTP method of a web finding"`
	URL       string `json:"url,omitempty" example:"/search?category&q" doc:"Path of a web finding with the sorted names of its query parameters (never their values); the origin is the asset"`
	Parameter string `json:"parameter,omitempty" doc:"Affected parameter, cookie or header of a web finding"`
	Port      int    `json:"port,omitempty" doc:"Port of a host finding (absent for 0)"`
	Protocol  string `json:"protocol,omitempty" example:"tcp" doc:"Transport protocol of a host finding"`
}

// FindingOccurrence is a finding in one version of its asset.
type FindingOccurrence struct {
	ID          int64          `json:"id"`
	Version     FindingVersion `json:"version"`
	Status      string         `json:"status" enum:"open,mitigated"`
	TriageState string         `json:"triage_state" enum:"new,confirmed,false_positive,risk_accepted,not_applicable,duplicate"`
	DecisionID  int64          `json:"decision_id,omitempty" doc:"The decision in effect in this version"`
	FirstSeenAt time.Time      `json:"first_seen_at"`
	LastSeenAt  time.Time      `json:"last_seen_at"`
	MitigatedAt *time.Time     `json:"mitigated_at,omitempty" doc:"Set while mitigated"`
	ReopenedAt  *time.Time     `json:"reopened_at,omitempty" doc:"Last time the finding came back after being mitigated"`
	ReopenCount int            `json:"reopen_count"`
	FirstScanID int64          `json:"first_scan_id"`
	LastScanID  int64          `json:"last_scan_id"`
	// Who mitigated it.
	MitigatedScanID       int64        `json:"mitigated_scan_id,omitempty" doc:"The scan that mitigated it last (also after it reopened); its uploader and token are in scans"`
	MitigationConfirmedBy *FindingUser `json:"mitigation_confirmed_by,omitempty" doc:"Who confirmed the held mitigations of that scan"`
	// Fix availability.
	FixState string                    `json:"fix_state" enum:"available,none,unknown" doc:"available if a source still reporting the finding in this version reports a fixed version, else none if one reports that there is no fix, else unknown"`
	Sources  []FindingOccurrenceSource `json:"sources" nullable:"false" doc:"What each source last reported in this version"`
}

// FindingOccurrenceSource is what a source last reported in a version.
type FindingOccurrenceSource struct {
	SourceID         int64     `json:"source_id" doc:"The source in sources"`
	Present          bool      `json:"present" doc:"The source still reports the finding in this version"`
	InstalledVersion string    `json:"installed_version,omitempty" example:"4.17.15"`
	FixedVersions    []string  `json:"fixed_versions" nullable:"false" example:"[\"4.17.21\"]" doc:"As the tool reports them, in a canonical (not a version) order"`
	FixState         string    `json:"fix_state" enum:"available,none,unknown" doc:"available: the tool names a fixed version; none: the tool says there is no fix; unknown: it does not say (or the finding is not a vulnerability)"`
	LastSeenAt       time.Time `json:"last_seen_at"`
}

// FindingVersion is the version of an occurrence.
type FindingVersion struct {
	ID    int64  `json:"id"`
	Name  string `json:"name" example:"main"`
	State string `json:"state" enum:"active,maintained,end_of_life,archived"`
}

func findingDetailOut(d *finding.Detail) FindingDetail {
	out := FindingDetail{
		Finding:                findingOut(&d.Finding),
		ResolvedSeverity:       string(d.ResolvedSeverity),
		ResolvedSeveritySource: string(d.ResolvedSeveritySource),
		SourceType:             d.SourceType,
		Sources:                make([]FindingSource, 0, len(d.Sources)),
		Occurrences:            make([]FindingOccurrence, 0, len(d.Occurrences)),
		Decisions:              make([]FindingDecision, 0, len(d.Decisions)),
		AllowedActions:         make([]string, 0, len(d.AllowedActions)),
	}
	if o := d.SeverityOverride; o != nil {
		out.SeverityOverride = &FindingSeverityOverride{
			Severity: string(o.Severity), Justification: o.Justification, By: *findingUserOut(&o.By),
			ApprovedBy: findingUserOut(o.ApprovedBy), At: o.At,
		}
	}
	out.TriageOptions = triageOptionsOut(&d.TriageOptions)
	out.RiskBreakdown = findingRiskBreakdownOut(d.RiskBreakdown)
	if k := d.KEVEntry; k != nil {
		out.KEVEntry = &FindingKEV{
			DateAdded: k.DateAdded.Format(time.DateOnly), Ransomware: k.Ransomware, Vendor: k.Vendor,
			Product: k.Product, Name: k.Name, RequiredAction: k.RequiredAction,
		}
		if !k.DueDate.IsZero() {
			out.KEVEntry.DueDate = k.DueDate.Format(time.DateOnly)
		}
	}
	if d.PendingProposal != nil {
		p := proposalOut(d.PendingProposal)
		out.PendingProposal = &p
	}
	for i := range d.Decisions {
		dec := &d.Decisions[i]
		fd := FindingDecision{
			ID: dec.ID, State: string(dec.State), Justification: dec.Justification, VersionScope: string(dec.Scope),
			VersionIDs: dec.VersionIDs, DecidedBy: *findingUserOut(&dec.DecidedBy), CreatedAt: dec.CreatedAt,
			ExpiresAt: optionalTime(dec.ExpiresAt), ApprovedBy: findingUserOut(dec.ApprovedBy), ProposalID: dec.ProposalID,
		}
		if dec.DuplicateOf != nil {
			fd.DuplicateOf = &FindingLink{ID: dec.DuplicateOf.ID, Title: dec.DuplicateOf.Title}
		}
		out.Decisions = append(out.Decisions, fd)
	}
	for _, a := range d.AllowedActions {
		out.AllowedActions = append(out.AllowedActions, string(a))
	}
	for i := range d.Sources {
		out.Sources = append(out.Sources, findingSourceOut(&d.Sources[i]))
	}
	for i := range d.Occurrences {
		o := &d.Occurrences[i]
		out.Occurrences = append(out.Occurrences, FindingOccurrence{
			ID:          o.ID,
			Version:     FindingVersion{ID: o.Version.ID, Name: o.Version.Name, State: string(o.Version.State)},
			Status:      string(o.Status),
			TriageState: string(o.TriageState),
			DecisionID:  o.DecisionID,
			FirstSeenAt: o.FirstSeenAt,
			LastSeenAt:  o.LastSeenAt,
			MitigatedAt: optionalTime(o.MitigatedAt),
			ReopenedAt:  optionalTime(o.ReopenedAt),
			ReopenCount: o.ReopenCount,
			FirstScanID: o.FirstScanID,
			LastScanID:  o.LastScanID,

			MitigatedScanID:       o.MitigatedScanID,
			MitigationConfirmedBy: findingUserOut(o.MitigationConfirmedBy),
			FixState:              string(o.FixState),
			Sources:               occurrenceSourcesOut(o.Sources),
		})
	}
	out.Scans = make([]FindingScan, 0, len(d.Scans))
	for i := range d.Scans {
		s := &d.Scans[i]
		fs := FindingScan{
			ID: s.ID, Format: string(s.Format), Tool: s.Tool, Status: s.Status, UploadedAt: s.UploadedAt,
			Uploader: s.UploaderName, TokenName: s.TokenName, Partial: s.Partial,
		}
		if s.Version.ID != 0 {
			fs.Version = &FindingVersion{ID: s.Version.ID, Name: s.Version.Name, State: string(s.Version.State)}
		}
		out.Scans = append(out.Scans, fs)
	}
	return out
}

func findingSourceOut(s *finding.Source) FindingSource {
	l := s.Details.Location
	out := FindingSource{
		ID:             s.ID,
		Format:         string(s.Format),
		Tool:           s.Tool,
		Kind:           string(s.Kind),
		RuleID:         s.RuleID,
		Title:          s.Title,
		ToolSeverity:   s.ToolSeverity,
		Severity:       string(s.Severity),
		SeveritySource: string(s.SeveritySource),
		Confidence:     string(s.Confidence),
		Description:    s.Details.Description,
		Remediation:    s.Details.Remediation,
		References:     s.Details.References,
		VulnIDs:        s.Details.VulnerabilityIDs,
		CWEs:           s.Details.CWEs,
		Location: FindingLocation{
			Path: l.Path, StartLine: l.StartLine, EndLine: l.EndLine, Snippet: l.Snippet, Resource: l.Resource,
			PackageName: l.PackageName, PackageURL: l.PackageURL, InstalledVersion: l.InstalledVersion,
			FixedVersions: l.FixedVersions,
			Method:        l.Method, URL: l.URL, Parameter: l.Parameter, Port: l.Port, Protocol: l.Protocol,
		},
		FirstSeenAt: s.FirstSeenAt,
		LastSeenAt:  s.LastSeenAt,
		LastScanID:  s.LastScanID,
	}
	if s.CVSS != nil {
		out.CVSS = &FindingCVSS{Version: s.CVSS.Version, Vector: s.CVSS.Vector, Score: s.CVSS.Score}
	}
	return out
}

// FindingList is a page of findings.
type FindingList struct {
	Items      []Finding `json:"items" nullable:"false"`
	NextCursor string    `json:"next_cursor,omitempty" doc:"Cursor of the next page; absent on the last page"`
}

// FindingFilters are the filters of the finding list and its groups. Filters combine
// with AND; repeated values of one filter (e.g. severity=critical&severity=high) with OR.
type FindingFilters struct {
	TeamIDs    []int64  `query:"team_id,explode" maxItems:"100" doc:"Only findings of the products of these teams"`
	ProductIDs []int64  `query:"product_id,explode" maxItems:"100" doc:"Only findings of these products"`
	AssetID    int64    `query:"asset_id" minimum:"0" doc:"Only findings of this asset"`
	VersionID  int64    `query:"version_id" minimum:"0" doc:"Only findings found in this version; status then refers to this version"`
	Status     string   `query:"status" enum:"open,mitigated" doc:"open: open in at least one version (in the version, when filtered by version_id); mitigated: open in none"`
	Triage     []string `query:"triage,explode" maxItems:"7" enum:"active,new,confirmed,false_positive,risk_accepted,not_applicable,duplicate" doc:"Findings with a version (the filtered one, if any) in one of these triage states; active: open and new or confirmed in the same version"`
	Assignee   string   `query:"assignee" pattern:"^(me|none|[1-9][0-9]{0,18})$" doc:"A user ID, me or none (unassigned)"`
	Severities []string `query:"severity,explode" maxItems:"6" enum:"critical,high,medium,low,info,unknown"`
	Kinds      []string `query:"kind,explode" maxItems:"5" enum:"vulnerability,weakness,misconfiguration,secret,license"`
	Tools      []string `query:"tool,explode" maxItems:"100" doc:"Only findings reported by these tools (exact names, e.g. Trivy)"`
	Formats    []string `query:"format,explode" maxItems:"8" enum:"burp-xml,cyclonedx,manual,nessus,sarif,spdx,trivy,zap-json,zap-xml" doc:"Only findings reported in these formats"`
	SLA        []string `query:"sla_status,explode" maxItems:"4" enum:"overdue,due_soon,on_track,none" doc:"Only findings in these SLA statuses at the time of the request (see sla.status)"`
	Counted    bool     `query:"counted" doc:"Only findings that SLAs and dashboards count: open, new or confirmed on an active or maintained version; not if their asset, product or team is archived"`
	// Fix availability.
	Fix     []string `query:"fix,explode" maxItems:"3" enum:"available,none,unknown" doc:"Only findings in these fix states (see fix_state); with version_id, the state in that version"`
	Package string   `query:"package" maxLength:"512" example:"pkg:npm/lodash" doc:"Only findings of exactly this package key (see package)"`
	// Dashboard windows.
	FirstSeenFrom time.Time `query:"first_seen_from" doc:"Only findings first seen at or after this time"`
	MitigatedFrom time.Time `query:"mitigated_from" doc:"Only findings open in no version whose last occurrence was mitigated at or after this time"`
	Q             string    `query:"q" maxLength:"256" doc:"An exact vulnerability ID (CVE-2024-3094), a package URL prefix (pkg:npm/lodash) or words of the title"`
	Rules         []string  `query:"rule,explode" maxItems:"100" doc:"Only findings of these rules (exact rule IDs, e.g. a ZAP alert reference or a Nessus plugin ID)"`
	// Context of the asset.
	Tags         []string `query:"tag,explode" maxItems:"20" doc:"Only findings of assets with any of these effective tags (the asset's own or its product's; key or key:value); unknown tags match nothing"`
	Environments []string `query:"environment,explode" maxItems:"5" enum:"production,staging,development,test,none" doc:"Only findings of assets in these environments"`
	Exposures    []string `query:"exposure,explode" maxItems:"4" enum:"internet_facing,internal,isolated,unknown" doc:"Only findings of assets with these exposures"`
	ProductTags  []string `query:"product_tag,explode" maxItems:"20" doc:"Only findings of products with any of these tags (the dashboards' tag filter); unknown tags match nothing"`
	// Jira issues.
	Jira []string `query:"jira,explode" maxItems:"5" enum:"none,any,todo,in_progress,done" doc:"Only findings without a Jira issue (none), with one (any, also while it is being created), or with one in a status category of Jira (todo, in_progress, done)"`
	// Vulnerability intelligence.
	KEV     string `query:"kev" enum:"true,false" doc:"Only findings whose CVE is (true) or is not (false) in the CISA KEV catalog"`
	EPSSMin string `query:"epss_min" pattern:"^(0|1)(\\.[0-9]{1,2})?$" example:"0.5" doc:"Only findings with an EPSS score of at least this: 0 to 0.10 in steps of 0.01, or 0.15 to 1 in steps of 0.05 (findings are filtered by their EPSS band, so other values are refused)"`
	// Risk score.
	RiskMin    string   `query:"risk_min" pattern:"^(100|[1-9]?[0-9])$" example:"80" doc:"Only findings with a risk score of at least this (0 to 100)"`
	Priorities []string `query:"priority,explode" maxItems:"4" enum:"p1,p2,p3,p4" doc:"Only findings in these priority bands of the risk policy"`
}

// ListFindingsInput is the request of the list-findings operation.
type ListFindingsInput struct {
	FindingFilters
	Sort   string `query:"sort" enum:"risk,-risk,severity,-severity,first_seen,-first_seen,last_seen,-last_seen,id,-id,due,-due,epss,-epss" doc:"Sort key, descending with a - prefix; ties are broken by ID. due sorts by the SLA due date and lists only findings with an SLA; epss sorts by the EPSS band (0.01 steps below 0.1, 0.05 steps above) and lists only findings with an EPSS score. Default: -risk (highest risk score first)"`
	Limit  int    `query:"limit" minimum:"1" maximum:"200" default:"50" doc:"Maximum number of items"`
	Cursor string `query:"cursor" maxLength:"1024" doc:"next_cursor of the previous page (with the same sort)"`
}

// FindingListOutput returns a page of findings.
type FindingListOutput struct {
	Body FindingList
}

// FindingOutput returns a finding.
type FindingOutput struct {
	Body FindingDetail
}

// findingError maps a finding error of an operation whose inputs are query
// parameters (the list and read operations).
func findingError(err error) error {
	return findingErrorIn(err, "query")
}

// findingErrorIn maps a finding error; in is where the operation's fields are
// (query or body).
func findingErrorIn(err error, in string) error {
	var ve *finding.ValidationError
	var ce *finding.ConflictError
	switch {
	case err == nil:
		return nil
	case errors.Is(err, finding.ErrNotFound):
		return huma.Error404NotFound("Not found.")
	case errors.Is(err, authz.ErrForbidden):
		return huma.Error403Forbidden("You are not allowed to perform this action.")
	case errors.Is(err, authz.ErrUnauthenticated):
		return huma.Error401Unauthorized("Authentication required.")
	case errors.As(err, &ce):
		// The reason tells clients what happened; the current revision lets them tell
		// whether a reload is needed.
		msg := "The finding was changed meanwhile; reload it and try again."
		switch ce.Reason {
		case finding.ReasonProposalPending:
			msg = "The finding already has a pending proposal."
		case finding.ReasonProposalResolved:
			msg = "The proposal is no longer pending."
		case finding.ReasonLimitReached:
			msg = "The finding has the most comments allowed (" + strconv.Itoa(finding.MaxCommentsPerFinding) + ")."
		}
		return huma.Error409Conflict(msg, &huma.ErrorDetail{
			Message: ce.Reason,
			Value:   map[string]any{"reason": ce.Reason, "revision": ce.Revision},
		})
	case errors.Is(err, finding.ErrQueryTimeout):
		return unavailable("The query took too long. Narrow the filters or the search and try again.", finding.ReasonQueryTimeout, 0)
	case errors.Is(err, finding.ErrSearchBusy):
		return unavailable("Too many full-text searches are running; try again in a moment.", finding.ReasonSearchBusy, 2*time.Second)
	case errors.As(err, &ve):
		// "filter" stands for the list filters as a whole.
		loc := in + "." + ve.Field
		if ve.Field == "filter" {
			loc = in
		}
		return huma.Error422UnprocessableEntity("Invalid input.", &huma.ErrorDetail{
			Location: loc,
			Message:  ve.Reason,
			Value:    map[string]any{"reason": "invalid", "field": ve.Field},
		})
	default:
		return err
	}
}

// unavailable is the problem for work the server refuses for now (HTTP 503); the
// reason code is part of the API contract. A positive retryAfter is sent
// as Retry-After.
func unavailable(msg, reason string, retryAfter time.Duration) error {
	err := huma.Error503ServiceUnavailable(msg, &huma.ErrorDetail{Message: reason, Value: map[string]any{"reason": reason}})
	if retryAfter <= 0 {
		return err
	}
	return huma.ErrorWithHeaders(err, http.Header{"Retry-After": []string{retryAfterSeconds(retryAfter)}})
}

// tooManyRequests is the problem for a request beyond a quota (HTTP 429 with
// Retry-After); the reason code is part of the API contract.
func tooManyRequests(msg, reason string, retryAfter time.Duration) error {
	return huma.ErrorWithHeaders(
		huma.Error429TooManyRequests(msg, &huma.ErrorDetail{Message: reason, Value: map[string]any{"reason": reason}}),
		http.Header{"Retry-After": []string{retryAfterSeconds(retryAfter)}},
	)
}

// retryAfterSeconds formats a Retry-After value: whole seconds, rounded up, at least 1.
func retryAfterSeconds(d time.Duration) string {
	return strconv.FormatInt(max(int64((d+time.Second-1)/time.Second), 1), 10)
}

func registerFindings(api huma.API, svc *finding.Service) {
	tags := []string{"Findings"}

	huma.Register(api, huma.Operation{
		OperationID: "list-findings",
		Method:      http.MethodGet,
		Path:        "/findings",
		Summary:     "List findings",
		Description: "Returns the findings of the products in the caller's scope (finding.view), filtered and sorted, with keyset pagination. A query that runs longer than database.query_timeout answers 503 with reason query_timeout; a title search while the caller already runs one, or while the server runs four, answers 503 with reason search_busy and Retry-After.",
		Tags:        tags,
		Errors:      []int{http.StatusUnprocessableEntity, http.StatusServiceUnavailable},
	}, func(ctx context.Context, in *ListFindingsInput) (*FindingListOutput, error) {
		sort, err := finding.ParseSort(in.Sort)
		if err != nil {
			return nil, findingError(err)
		}
		opts := in.options()
		opts.Sort, opts.Limit, opts.Cursor = sort, in.Limit, in.Cursor
		page, err := svc.List(ctx, opts)
		if err != nil {
			return nil, findingError(err)
		}
		out := &FindingListOutput{Body: FindingList{Items: make([]Finding, 0, len(page.Items)), NextCursor: page.NextCursor}}
		for i := range page.Items {
			out.Body.Items = append(out.Body.Items, findingOut(&page.Items[i]))
		}
		return out, nil
	})

	huma.Register(api, huma.Operation{
		OperationID: "get-finding",
		Method:      http.MethodGet,
		Path:        "/findings/{id}",
		Summary:     "Get a finding",
		Description: "Returns the finding with what each tool reports and its state in each version (finding.view).",
		Tags:        tags,
		Errors:      readErrors,
	}, func(ctx context.Context, in *IDPath) (*FindingOutput, error) {
		d, err := svc.Get(ctx, in.ID)
		if err != nil {
			return nil, findingError(err)
		}
		return &FindingOutput{Body: findingDetailOut(&d)}, nil
	})

	registerTriage(api, svc)
	registerBulk(api, svc)
	registerProposals(api, svc)
	registerTriagePolicy(api, svc)
	registerSLAPolicy(api, svc)
	registerSavedFilters(api, svc)
	registerGate(api, svc)
	registerRemediation(api, svc)
	registerFindingGroups(api, svc)
}

// options converts the filters into list options.
func (in *FindingFilters) options() finding.ListOptions {
	opts := finding.ListOptions{
		TeamIDs: in.TeamIDs, ProductIDs: in.ProductIDs, AssetID: in.AssetID, VersionID: in.VersionID,
		Status:     finding.Status(in.Status),
		Severities: convert(in.Severities, func(s string) severity.Level { return severity.Level(s) }),
		Kinds:      convert(in.Kinds, func(s string) parser.Kind { return parser.Kind(s) }),
		Tools:      in.Tools,
		Formats:    convert(in.Formats, func(s string) parser.Format { return parser.Format(s) }),
		SLA:        convert(in.SLA, func(s string) sla.Status { return sla.Status(s) }),
		Counted:    in.Counted, FirstSeenFrom: in.FirstSeenFrom, MitigatedFrom: in.MitigatedFrom,
		FixStates:    convert(in.Fix, func(s string) parser.FixState { return parser.FixState(s) }),
		Package:      in.Package,
		Rules:        in.Rules,
		Query:        in.Q,
		Tags:         in.Tags,
		Environments: convert(in.Environments, func(s string) catalog.Environment { return catalog.Environment(s) }),
		Exposures:    convert(in.Exposures, func(s string) catalog.Exposure { return catalog.Exposure(s) }),
		ProductTags:  in.ProductTags,
		Tickets:      convert(in.Jira, func(s string) finding.TicketFilter { return finding.TicketFilter(s) }),
	}
	if in.KEV != "" {
		kev := in.KEV == "true"
		opts.KEV = &kev
	}
	in.riskOptions(&opts)
	if in.EPSSMin != "" {
		band, ok := intel.ParseBand(in.EPSSMin)
		if !ok {
			band = -1 // refused by the list's validation, naming the field
		}
		opts.EPSSMin = &band
	}
	for _, t := range in.Triage {
		if t == "active" {
			opts.Active = true
		} else {
			opts.Triage = append(opts.Triage, finding.TriageState(t))
		}
	}
	switch in.Assignee {
	case "":
	case "me":
		opts.AssignedToMe = true
	case "none":
		opts.Unassigned = true
	default:
		// Validated by the pattern.
		opts.AssigneeID, _ = strconv.ParseInt(in.Assignee, 10, 64)
	}
	return opts
}

// FindingGroupsInput is the request of the group-findings operation.
type FindingGroupsInput struct {
	FindingFilters
	By string `query:"by" required:"true" enum:"rule" doc:"rule: per tool and rule (one group per DAST rule, whose findings are one per URL)"`
}

// FindingGroup is the findings of one tool's rule.
type FindingGroup struct {
	Tool     string `json:"tool" example:"ZAP"`
	Kind     string `json:"kind" enum:"vulnerability,weakness,misconfiguration,secret,license"`
	RuleID   string `json:"rule_id" example:"10038-1" doc:"The value of the list's rule filter"`
	Title    string `json:"title" doc:"A title of the group's findings"`
	Findings int    `json:"findings"`
	Assets   int    `json:"assets" doc:"Number of assets the findings belong to"`
	Severity string `json:"severity" enum:"critical,high,medium,low,info,unknown" doc:"Worst effective severity of the findings"`
}

// FindingGroups is the finding list grouped.
type FindingGroups struct {
	Groups    []FindingGroup `json:"groups" nullable:"false" doc:"Most severe first (unknown first), then most findings"`
	Truncated bool           `json:"truncated" doc:"There were more than 500 groups; narrow the filters"`
}

// FindingGroupsOutput returns grouped findings.
type FindingGroupsOutput struct {
	Body FindingGroups
}

func registerFindingGroups(api huma.API, svc *finding.Service) {
	huma.Register(api, huma.Operation{
		OperationID: "group-findings",
		Method:      http.MethodGet,
		Path:        "/findings/groups",
		Summary:     "Group findings",
		Description: "Groups the findings that match the list's filters by tool and rule (finding.view), at most 500 groups. The filters must name one product, one asset or one version; otherwise 422. A finding reported by several tools counts in the group of each. Errors as for the list: 503 query_timeout or search_busy.",
		Tags:        []string{"Findings"},
		Errors:      []int{http.StatusUnprocessableEntity, http.StatusServiceUnavailable},
	}, func(ctx context.Context, in *FindingGroupsInput) (*FindingGroupsOutput, error) {
		res, err := svc.RuleGroups(ctx, in.options())
		if err != nil {
			return nil, findingError(err)
		}
		out := &FindingGroupsOutput{Body: FindingGroups{Groups: make([]FindingGroup, 0, len(res.Groups)), Truncated: res.Truncated}}
		for _, g := range res.Groups {
			out.Body.Groups = append(out.Body.Groups, FindingGroup{
				Tool: g.Tool, Kind: string(g.Kind), RuleID: g.RuleID, Title: g.Title,
				Findings: g.Findings, Assets: g.Assets, Severity: string(g.Severity),
			})
		}
		return out, nil
	})
}

// convert maps the values of a slice parameter.
func convert[T any](in []string, f func(string) T) []T {
	if len(in) == 0 {
		return nil
	}
	out := make([]T, len(in))
	for i, s := range in {
		out[i] = f(s)
	}
	return out
}

func occurrenceSourcesOut(in []finding.OccurrenceSource) []FindingOccurrenceSource {
	out := make([]FindingOccurrenceSource, 0, len(in))
	for i := range in {
		s := &in[i]
		out = append(out, FindingOccurrenceSource{
			SourceID: s.SourceID, Present: s.Present, InstalledVersion: s.InstalledVersion,
			FixedVersions: s.FixedVersions, FixState: string(s.FixState), LastSeenAt: s.LastSeenAt,
		})
	}
	return out
}
