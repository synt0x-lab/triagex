package finding

import (
	"bytes"
	"encoding/json"
	"fmt"
	"slices"
	"time"

	"github.com/synt0x-lab/triagex/internal/severity"
)

// PolicySchemaVersion is the version of the policy document this package writes and
// understands. Version 2 added the mitigation hold.
const PolicySchemaVersion = 2

// PolicyMode says who may make a policy-governed change (roles.md, "Triage approval
// policy").
type PolicyMode string

// Policy modes.
const (
	// ModeApprovalRequired: team roles propose; security roles (and champions within
	// their limit) apply and approve.
	ModeApprovalRequired PolicyMode = "approval_required"
	// ModeSelfService: team roles apply directly up to a severity threshold.
	ModeSelfService PolicyMode = "self_service"
	// ModeSecurityOnly: only security roles make the change; nobody else proposes it.
	ModeSecurityOnly PolicyMode = "security_only"
)

// PolicyModes lists all modes.
var PolicyModes = []PolicyMode{ModeApprovalRequired, ModeSelfService, ModeSecurityOnly}

// PolicyChange is a change the policy governs: a decision type or a severity change.
type PolicyChange string

// Policy-governed changes. Confirming is not one of them: moving a finding towards
// active never needs approval.
const (
	ChangeFalsePositive PolicyChange = PolicyChange(TriageFalsePositive)
	ChangeNotApplicable PolicyChange = PolicyChange(TriageNotApplicable)
	ChangeRiskAccepted  PolicyChange = PolicyChange(TriageRiskAccepted)
	ChangeDuplicate     PolicyChange = PolicyChange(TriageDuplicate)
	// ChangeSeverity: setting or removing a severity override.
	ChangeSeverity PolicyChange = "severity"
)

// PolicyChanges lists the policy-governed changes, in the order of the policy editor.
var PolicyChanges = []PolicyChange{ChangeFalsePositive, ChangeNotApplicable, ChangeRiskAccepted, ChangeDuplicate, ChangeSeverity}

// Threshold is the highest severity a rule allows, or ThresholdNone.
type Threshold string

// ThresholdNone allows no severity at all.
const ThresholdNone Threshold = "none"

// thresholdLevels are the levels a threshold can name; unknown is not one of them,
// since the policy treats it as critical.
var thresholdLevels = []severity.Level{severity.Critical, severity.High, severity.Medium, severity.Low, severity.Info}

// valid reports whether t names a threshold.
func (t Threshold) valid() bool {
	return t == ThresholdNone || slices.Contains(thresholdLevels, severity.Level(t))
}

// allows reports whether level is at or below the threshold.
func (t Threshold) allows(level severity.Level) bool {
	if t == ThresholdNone {
		return false
	}
	return policyRank(level) <= policyRank(severity.Level(t))
}

// policyRank orders severities for the policy, info lowest. Unknown counts as
// critical: a finding nobody rated cannot slip under a threshold.
func policyRank(level severity.Level) int {
	switch level {
	case severity.Info:
		return 1
	case severity.Low:
		return 2
	case severity.Medium:
		return 3
	case severity.High:
		return 4
	default: // critical, unknown
		return 5
	}
}

// policyLevel returns the level the policy evaluates level as.
func policyLevel(level severity.Level) severity.Level {
	if level == severity.Unknown || !level.Valid() {
		return severity.Critical
	}
	return level
}

// higher returns the more severe of two levels for the policy.
func higher(a, b severity.Level) severity.Level {
	if policyRank(b) > policyRank(a) {
		return b
	}
	return a
}

// PolicyRule is the policy for one change.
type PolicyRule struct {
	Mode PolicyMode `json:"mode"`
	// SelfServiceMax is set in self-service mode only: above it, the change needs
	// approval.
	SelfServiceMax Threshold `json:"self_service_max_severity,omitempty"`
	// ChampionMax is set unless the mode is security only: Security Champions apply
	// and approve up to it.
	ChampionMax Threshold `json:"champion_max_severity,omitempty"`
}

// Policy is a triage approval policy. A product policy replaces the
// instance default as a whole.
type Policy struct {
	SchemaVersion int                         `json:"schema_version"`
	Rules         map[PolicyChange]PolicyRule `json:"rules"`
	// MaxRiskAcceptanceDays bounds the expiry of risk acceptances per severity
	// (critical to info; unknown uses critical).
	MaxRiskAcceptanceDays map[severity.Level]int `json:"max_risk_acceptance_days"`
	// MitigationHold holds unusual mitigations of imports for confirmation.
	MitigationHold MitigationHold `json:"mitigation_hold"`
}

// MitigationHold says when a scan's mitigations are held for confirmation instead of
// applied: when, in one of its scopes, the scan would mitigate at least
// MinPercent of the open occurrences and at least MinCount of them.
type MitigationHold struct {
	Enabled    bool `json:"enabled"`
	MinPercent int  `json:"min_percent"`
	MinCount   int  `json:"min_count"`
}

// Holds reports whether mitigating n of the open occurrences of a scope is unusual.
func (h MitigationHold) Holds(n, open int) bool {
	return h.Enabled && n >= h.MinCount && n*100 >= h.MinPercent*open
}

// maxRiskAcceptanceDays bounds the limits of a policy (3 years).
const maxRiskAcceptanceDays = 3 * 365

// DefaultPolicy returns the instance default seeded by the migrations.
func DefaultPolicy() Policy {
	approval := PolicyRule{Mode: ModeApprovalRequired, ChampionMax: Threshold(severity.High)}
	return Policy{
		SchemaVersion: PolicySchemaVersion,
		Rules: map[PolicyChange]PolicyRule{
			ChangeFalsePositive: approval,
			ChangeNotApplicable: approval,
			ChangeRiskAccepted:  approval,
			ChangeDuplicate: {
				Mode: ModeSelfService, SelfServiceMax: Threshold(severity.Critical), ChampionMax: Threshold(severity.High),
			},
			ChangeSeverity: approval,
		},
		MaxRiskAcceptanceDays: map[severity.Level]int{
			severity.Critical: 30, severity.High: 90, severity.Medium: 180, severity.Low: 365, severity.Info: 365,
		},
		MitigationHold: DefaultMitigationHold(),
	}
}

// DefaultMitigationHold is the hold of the default policy.
func DefaultMitigationHold() MitigationHold {
	return MitigationHold{Enabled: true, MinPercent: 50, MinCount: 10}
}

// maxMitigationHoldCount bounds min_count; more than the findings of a scan is
// pointless (import.max_findings_per_scan is far lower).
const maxMitigationHoldCount = 1_000_000

// ParsePolicy decodes and validates a policy document. Unknown fields are errors, so
// that a misspelled rule is not silently ignored.
func ParsePolicy(raw []byte) (Policy, error) {
	var p Policy
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&p); err != nil {
		return Policy{}, &ValidationError{Field: "document", Reason: "is not a policy document: " + err.Error()}
	}
	if dec.More() {
		return Policy{}, &ValidationError{Field: "document", Reason: "has trailing data"}
	}
	if err := p.Validate(); err != nil {
		return Policy{}, err
	}
	return p, nil
}

// Validate checks a policy document; errors name the offending field below
// "document".
func (p *Policy) Validate() error {
	invalid := func(field, reason string) error {
		return &ValidationError{Field: "document." + field, Reason: reason}
	}
	if p.SchemaVersion != PolicySchemaVersion {
		return invalid("schema_version", fmt.Sprintf("must be %d", PolicySchemaVersion))
	}
	for c := range p.Rules {
		if !slices.Contains(PolicyChanges, c) {
			return invalid("rules", fmt.Sprintf("has an unknown change %q", c))
		}
	}
	for _, c := range PolicyChanges {
		r, ok := p.Rules[c]
		field := "rules." + string(c)
		switch {
		case !ok:
			return invalid(field, "is required")
		case !slices.Contains(PolicyModes, r.Mode):
			return invalid(field+".mode", "must be approval_required, self_service or security_only")
		case r.Mode == ModeSelfService && !r.SelfServiceMax.valid():
			return invalid(field+".self_service_max_severity", "is required in self_service mode: a severity or none")
		case r.Mode != ModeSelfService && r.SelfServiceMax != "":
			return invalid(field+".self_service_max_severity", "is only allowed in self_service mode")
		case r.Mode != ModeSecurityOnly && !r.ChampionMax.valid():
			return invalid(field+".champion_max_severity", "is required unless the mode is security_only: a severity or none")
		case r.Mode == ModeSecurityOnly && r.ChampionMax != "":
			return invalid(field+".champion_max_severity", "is not allowed in security_only mode")
		}
	}
	for l := range p.MaxRiskAcceptanceDays {
		if !slices.Contains(thresholdLevels, l) {
			return invalid("max_risk_acceptance_days", fmt.Sprintf("has an unknown severity %q", l))
		}
	}
	for _, l := range thresholdLevels {
		days, ok := p.MaxRiskAcceptanceDays[l]
		if !ok || days < 1 || days > maxRiskAcceptanceDays {
			return invalid("max_risk_acceptance_days."+string(l), fmt.Sprintf("must be 1 to %d days", maxRiskAcceptanceDays))
		}
	}
	// The values are checked even when the hold is off, so that turning it on cannot
	// activate a nonsensical rule.
	switch h := p.MitigationHold; {
	case h.MinPercent < 1 || h.MinPercent > 100:
		return invalid("mitigation_hold.min_percent", "must be 1 to 100")
	case h.MinCount < 1 || h.MinCount > maxMitigationHoldCount:
		return invalid("mitigation_hold.min_count", fmt.Sprintf("must be 1 to %d", maxMitigationHoldCount))
	}
	return nil
}

// RiskAcceptanceLimit returns how far ahead a risk acceptance of a finding with the
// given effective severity may expire.
func (p *Policy) RiskAcceptanceLimit(level severity.Level) time.Duration {
	return time.Duration(p.MaxRiskAcceptanceDays[policyLevel(level)]) * 24 * time.Hour
}

// Outcome is what the policy allows a caller to do with a change.
type Outcome string

// Outcomes, from the most to the least permissive.
const (
	OutcomeApply     Outcome = "apply"
	OutcomePropose   Outcome = "propose"
	OutcomeForbidden Outcome = "forbidden"
)

// capabilities are the caller's triage permissions on a finding's product.
type capabilities struct {
	triage  bool // finding.triage
	approve bool // finding.triage.approve
	propose bool // finding.triage.propose
	exceed  bool // triage_policy.manage: risk acceptances beyond the limit
}

// any reports whether the caller may apply or propose some change.
func (c capabilities) any() bool { return c.triage || c.approve || c.propose }

// evaluate returns what the caller may do with a change at the given severity
// ("Evaluation"): the most permissive outcome of the permissions they hold.
// Confirming (change "confirmed") is not governed: any triage permission applies it.
func (p *Policy) evaluate(c capabilities, change PolicyChange, level severity.Level) Outcome {
	if change == PolicyChange(TriageConfirmed) {
		if c.any() {
			return OutcomeApply
		}
		return OutcomeForbidden
	}
	if p.approves(c, change, level) {
		return OutcomeApply
	}
	if !c.propose && !c.approve {
		return OutcomeForbidden
	}
	r := p.Rules[change]
	switch {
	case r.Mode == ModeSecurityOnly:
		return OutcomeForbidden
	case c.propose && r.Mode == ModeSelfService && r.SelfServiceMax.allows(level):
		return OutcomeApply
	default:
		// Champions hold finding.triage.propose as well; a champion above their limit
		// proposes.
		if c.propose {
			return OutcomePropose
		}
		return OutcomeForbidden
	}
}

// approves reports whether the caller may apply the change as an approver, i.e.
// counting only finding.triage and finding.triage.approve. Approving and rejecting
// proposals require it.
func (p *Policy) approves(c capabilities, change PolicyChange, level severity.Level) bool {
	if c.triage {
		return true
	}
	if !c.approve {
		return false
	}
	if change == PolicyChange(TriageConfirmed) {
		return true
	}
	r := p.Rules[change]
	return r.Mode != ModeSecurityOnly && r.ChampionMax.allows(level)
}

// decisionChange returns the policy change of a decision state ("confirmed" for
// confirmed, which the policy does not govern).
func decisionChange(s TriageState) PolicyChange { return PolicyChange(s) }
