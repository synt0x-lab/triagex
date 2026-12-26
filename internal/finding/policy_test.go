package finding

import (
	"bytes"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/synt0x-lab/triagex/internal/severity"
)

func TestDefaultPolicyIsValid(t *testing.T) {
	t.Parallel()
	p := DefaultPolicy()
	if err := p.Validate(); err != nil {
		t.Fatalf("DefaultPolicy().Validate() = %v", err)
	}
	// The document round-trips through JSON (as stored).
	raw, err := json.Marshal(p)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := ParsePolicy(raw); err != nil {
		t.Fatalf("ParsePolicy(DefaultPolicy) = %v", err)
	}
}

// TestSeededDefaultMatches guards the default seeded by the migrations against drifting from
// DefaultPolicy; TestSeededTriagePolicy reads it from the database.
func TestSeededDefaultMatches(t *testing.T) {
	t.Parallel()
	seeded := `{"rules": {"duplicate": {"mode": "approval_required", "champion_max_severity": "high"},
		"severity": {"mode": "approval_required", "champion_max_severity": "high"},
		"risk_accepted": {"mode": "approval_required", "champion_max_severity": "high"},
		"false_positive": {"mode": "approval_required", "champion_max_severity": "high"},
		"not_applicable": {"mode": "approval_required", "champion_max_severity": "high"}},
		"schema_version": 2, "max_risk_acceptance_days": {"low": 365, "high": 90, "info": 365, "medium": 180, "critical": 30},
		"mitigation_hold": {"enabled": true, "min_percent": 50, "min_count": 10}}`
	p, err := ParsePolicy([]byte(seeded))
	if err != nil {
		t.Fatal(err)
	}
	a, err := json.Marshal(p)
	if err != nil {
		t.Fatal(err)
	}
	b, err := json.Marshal(DefaultPolicy())
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(a, b) {
		t.Errorf("seeded default =\n%s\nwant\n%s", a, b)
	}
}

func TestPolicyValidation(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name   string
		change func(p *Policy)
		field  string
	}{
		{"schema version", func(p *Policy) { p.SchemaVersion = 1 }, "document.schema_version"},
		{"hold percent zero", func(p *Policy) { p.MitigationHold.MinPercent = 0 }, "document.mitigation_hold.min_percent"},
		{"hold percent above 100", func(p *Policy) { p.MitigationHold.MinPercent = 101 }, "document.mitigation_hold.min_percent"},
		{"hold count zero", func(p *Policy) { p.MitigationHold.MinCount = 0 }, "document.mitigation_hold.min_count"},
		// Checked also when the hold is off.
		{"hold off, count zero", func(p *Policy) { p.MitigationHold = MitigationHold{MinPercent: 50} }, "document.mitigation_hold.min_count"},
		{"missing rule", func(p *Policy) { delete(p.Rules, ChangeSeverity) }, "document.rules.severity"},
		{"unknown rule", func(p *Policy) { p.Rules["confirmed"] = PolicyRule{Mode: ModeSecurityOnly} }, "document.rules"},
		{"unknown mode", func(p *Policy) { p.Rules[ChangeDuplicate] = PolicyRule{Mode: "open", ChampionMax: "high"} }, "document.rules.duplicate.mode"},
		{"self-service without threshold", func(p *Policy) {
			p.Rules[ChangeFalsePositive] = PolicyRule{Mode: ModeSelfService, ChampionMax: "high"}
		}, "document.rules.false_positive.self_service_max_severity"},
		{"threshold outside self-service", func(p *Policy) {
			p.Rules[ChangeFalsePositive] = PolicyRule{Mode: ModeApprovalRequired, SelfServiceMax: "low", ChampionMax: "high"}
		}, "document.rules.false_positive.self_service_max_severity"},
		{"unknown is no threshold", func(p *Policy) {
			p.Rules[ChangeFalsePositive] = PolicyRule{Mode: ModeSelfService, SelfServiceMax: "unknown", ChampionMax: "high"}
		}, "document.rules.false_positive.self_service_max_severity"},
		{"champion limit missing", func(p *Policy) {
			p.Rules[ChangeNotApplicable] = PolicyRule{Mode: ModeApprovalRequired}
		}, "document.rules.not_applicable.champion_max_severity"},
		{"champion limit in security only", func(p *Policy) {
			p.Rules[ChangeNotApplicable] = PolicyRule{Mode: ModeSecurityOnly, ChampionMax: "none"}
		}, "document.rules.not_applicable.champion_max_severity"},
		{"days missing", func(p *Policy) { delete(p.MaxRiskAcceptanceDays, severity.Low) }, "document.max_risk_acceptance_days.low"},
		{"days zero", func(p *Policy) { p.MaxRiskAcceptanceDays[severity.High] = 0 }, "document.max_risk_acceptance_days.high"},
		{"days too many", func(p *Policy) { p.MaxRiskAcceptanceDays[severity.High] = 1096 }, "document.max_risk_acceptance_days.high"},
		{"days of unknown", func(p *Policy) { p.MaxRiskAcceptanceDays[severity.Unknown] = 10 }, "document.max_risk_acceptance_days"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			p := DefaultPolicy()
			tt.change(&p)
			var ve *ValidationError
			if err := p.Validate(); !errors.As(err, &ve) || ve.Field != tt.field {
				t.Errorf("Validate() = %v, want an error on %s", err, tt.field)
			}
		})
	}

	// Security only without champion limit and self-service with "none" are valid.
	p := DefaultPolicy()
	p.Rules[ChangeRiskAccepted] = PolicyRule{Mode: ModeSecurityOnly}
	p.Rules[ChangeFalsePositive] = PolicyRule{Mode: ModeSelfService, SelfServiceMax: ThresholdNone, ChampionMax: ThresholdNone}
	if err := p.Validate(); err != nil {
		t.Errorf("Validate() = %v", err)
	}
}

// TestMitigationHold covers when a scope's mitigations are unusual.
func TestMitigationHold(t *testing.T) {
	t.Parallel()
	h := DefaultMitigationHold() // 50 %, 10
	for _, tt := range []struct {
		n, open int
		want    bool
	}{
		{10, 20, true},   // both limits exactly
		{9, 9, false},    // everything, but fewer than min_count
		{10, 21, false},  // below 50 %
		{100, 100, true}, // an empty report
		{0, 0, false},
	} {
		if got := h.Holds(tt.n, tt.open); got != tt.want {
			t.Errorf("Holds(%d, %d) = %v, want %v", tt.n, tt.open, got, tt.want)
		}
	}
	h.Enabled = false
	if h.Holds(100, 100) {
		t.Error("a disabled hold holds")
	}
}

func TestParsePolicyRejectsUnknownFields(t *testing.T) {
	t.Parallel()
	raw, err := json.Marshal(DefaultPolicy())
	if err != nil {
		t.Fatal(err)
	}
	withExtra := strings.Replace(string(raw), `"schema_version":2`, `"schema_version":2,"approvers":["lead"]`, 1)
	if _, err := ParsePolicy([]byte(withExtra)); err == nil || !strings.Contains(err.Error(), "approvers") {
		t.Errorf("ParsePolicy(unknown field) = %v", err)
	}
	if _, err := ParsePolicy(append(raw, []byte(`{}`)...)); err == nil {
		t.Error("ParsePolicy(trailing data) = nil")
	}
}

// TestEvaluate covers the evaluation table of the approval policy.
func TestEvaluate(t *testing.T) {
	t.Parallel()
	p := DefaultPolicy()
	p.Rules[ChangeFalsePositive] = PolicyRule{Mode: ModeSelfService, SelfServiceMax: Threshold(severity.Medium), ChampionMax: Threshold(severity.High)}
	p.Rules[ChangeRiskAccepted] = PolicyRule{Mode: ModeSecurityOnly}
	p.Rules[ChangeNotApplicable] = PolicyRule{Mode: ModeApprovalRequired, ChampionMax: ThresholdNone}

	security := capabilities{triage: true}
	champion := capabilities{approve: true, propose: true}
	member := capabilities{propose: true}
	viewer := capabilities{}
	tests := []struct {
		who    string
		caps   capabilities
		change PolicyChange
		level  severity.Level
		want   Outcome
	}{
		// Security roles apply in every mode.
		{"security", security, ChangeRiskAccepted, severity.Critical, OutcomeApply},
		{"security", security, ChangeNotApplicable, severity.Unknown, OutcomeApply},
		// Self-service: members apply up to the threshold, then propose.
		{"member", member, ChangeFalsePositive, severity.Medium, OutcomeApply},
		{"member", member, ChangeFalsePositive, severity.High, OutcomePropose},
		// Unknown counts as critical.
		{"member", member, ChangeFalsePositive, severity.Unknown, OutcomePropose},
		{"member", member, ChangeFalsePositive, severity.Info, OutcomeApply},
		// Champions apply up to their limit (also above the self-service threshold).
		{"champion", champion, ChangeFalsePositive, severity.High, OutcomeApply},
		{"champion", champion, ChangeFalsePositive, severity.Critical, OutcomePropose},
		{"champion", champion, ChangeFalsePositive, severity.Unknown, OutcomePropose},
		// Approval required.
		{"member", member, ChangeSeverity, severity.Low, OutcomePropose},
		{"champion", champion, ChangeSeverity, severity.High, OutcomeApply},
		{"champion", champion, ChangeSeverity, severity.Critical, OutcomePropose},
		// A champion limit of none: champions only propose.
		{"champion", champion, ChangeNotApplicable, severity.Info, OutcomePropose},
		// Security only: nobody else, not even proposing.
		{"member", member, ChangeRiskAccepted, severity.Info, OutcomeForbidden},
		{"champion", champion, ChangeRiskAccepted, severity.Info, OutcomeForbidden},
		// Default duplicates: like false positives, approval up to high for champions.
		{"member", member, ChangeDuplicate, severity.Low, OutcomePropose},
		{"champion", champion, ChangeDuplicate, severity.High, OutcomeApply},
		{"champion", champion, ChangeDuplicate, severity.Critical, OutcomePropose},
		{"champion", champion, ChangeDuplicate, severity.Unknown, OutcomePropose},
		// Confirming is not governed.
		{"member", member, PolicyChange(TriageConfirmed), severity.Critical, OutcomeApply},
		{"viewer", viewer, PolicyChange(TriageConfirmed), severity.Low, OutcomeForbidden},
		{"viewer", viewer, ChangeDuplicate, severity.Low, OutcomeForbidden},
	}
	for _, tt := range tests {
		if got := p.evaluate(tt.caps, tt.change, tt.level); got != tt.want {
			t.Errorf("%s: evaluate(%s, %s) = %s, want %s", tt.who, tt.change, tt.level, got, tt.want)
		}
	}

	// Approving counts only the approver permissions: a member in self-service mode
	// applies but does not approve.
	for _, tt := range []struct {
		who    string
		caps   capabilities
		change PolicyChange
		level  severity.Level
		want   bool
	}{
		{"member", member, ChangeFalsePositive, severity.Low, false},
		{"champion", champion, ChangeFalsePositive, severity.High, true},
		{"champion", champion, ChangeFalsePositive, severity.Critical, false},
		{"champion", champion, ChangeRiskAccepted, severity.Low, false},
		{"champion", champion, PolicyChange(TriageConfirmed), severity.Critical, true},
		{"security", security, ChangeRiskAccepted, severity.Critical, true},
	} {
		if got := p.approves(tt.caps, tt.change, tt.level); got != tt.want {
			t.Errorf("%s: approves(%s, %s) = %v, want %v", tt.who, tt.change, tt.level, got, tt.want)
		}
	}
}

func TestSeverityChangeLevel(t *testing.T) {
	t.Parallel()
	for _, tt := range []struct {
		current, resolved, to, want severity.Level
	}{
		{severity.Low, severity.Low, severity.High, severity.High},         // raising: the new level
		{severity.High, severity.High, severity.Low, severity.High},        // lowering: the current level
		{severity.Low, severity.Critical, "", severity.Critical},           // removing an override hiding a critical
		{severity.High, severity.Medium, "", severity.High},                // removing: the higher of both
		{severity.Info, severity.Info, severity.Unknown, severity.Unknown}, // unknown ranks as critical
	} {
		got := severityChangeLevel(tt.current, tt.resolved, tt.to)
		if policyRank(got) != policyRank(tt.want) {
			t.Errorf("severityChangeLevel(%s, %s, %q) = %s, want %s", tt.current, tt.resolved, tt.to, got, tt.want)
		}
	}
}

func TestRiskAcceptanceLimit(t *testing.T) {
	t.Parallel()
	p := DefaultPolicy()
	now := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	g := governance{policy: p, caps: capabilities{propose: true}}
	in := DecisionInput{State: TriageRiskAccepted, ExpiresAt: now.Add(31 * 24 * time.Hour)}
	var ve *ValidationError
	if err := g.checkRiskAcceptance(&in, severity.Critical, now); !errors.As(err, &ve) || ve.Field != "expires_at" {
		t.Errorf("31 days for a critical = %v, want an expires_at error", err)
	}
	// Unknown uses the critical limit.
	if err := g.checkRiskAcceptance(&in, severity.Unknown, now); err == nil {
		t.Error("31 days for an unknown severity accepted")
	}
	if err := g.checkRiskAcceptance(&in, severity.High, now); err != nil {
		t.Errorf("31 days for a high = %v", err)
	}
	// triage_policy.manage may exceed the limit.
	g.caps.exceed = true
	if err := g.checkRiskAcceptance(&in, severity.Critical, now); err != nil {
		t.Errorf("31 days for a critical by the policy owner = %v", err)
	}
	// Other states are not limited.
	g.caps.exceed = false
	if err := g.checkRiskAcceptance(&DecisionInput{State: TriageFalsePositive}, severity.Critical, now); err != nil {
		t.Errorf("false positive = %v", err)
	}
}
