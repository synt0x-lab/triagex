package v1

import (
	"strconv"

	"github.com/synt0x-lab/triagex/internal/finding"
	"github.com/synt0x-lab/triagex/internal/risk"
)

// FindingRisk is the risk score of a finding.
type FindingRisk struct {
	Score    int    `json:"score" minimum:"0" maximum:"100" doc:"Risk score from 0 to 100, from the severity, KEV or EPSS, the asset's context and tags, with the weights of the risk policy"`
	Priority string `json:"priority" enum:"p1,p2,p3,p4" doc:"Priority band of the score under the risk policy's thresholds"`
}

func findingRiskOut(r *finding.Risk) *FindingRisk {
	if r == nil {
		return nil
	}
	return &FindingRisk{Score: r.Score, Priority: r.Priority.String()}
}

// FindingRiskTag is a weighed tag of the finding's asset.
type FindingRiskTag struct {
	Tag      string `json:"tag"`
	Modifier int    `json:"modifier"`
}

// FindingRiskBreakdown explains the score: score = round((base + threat) ×
// criticality × exposure × environment + tags), limited to 0 to 100.
type FindingRiskBreakdown struct {
	FormulaVersion int              `json:"formula_version"`
	Score          int              `json:"score" doc:"Score with the policy and the context in force"`
	Pending        bool             `json:"pending" doc:"The stored score (risk.score) differs: a change of the policy or of the asset's context is still being applied"`
	Severity       string           `json:"severity" enum:"critical,high,medium,low,info,unknown" doc:"Effective severity"`
	Base           int              `json:"base" doc:"Points of the severity"`
	ThreatSource   string           `json:"threat_source" enum:"kev,epss,none" doc:"kev when the CVE is in the KEV catalog, else epss with an EPSS score"`
	Threat         float64          `json:"threat" doc:"Threat points, two decimals at most"`
	EPSSBand       *string          `json:"epss_band,omitempty" doc:"EPSS band the threat points come from"`
	Criticality    string           `json:"criticality" doc:"Effective criticality of the asset"`
	CriticalityX   float64          `json:"criticality_multiplier"`
	Exposure       string           `json:"exposure"`
	ExposureX      float64          `json:"exposure_multiplier"`
	Environment    string           `json:"environment"`
	EnvironmentX   float64          `json:"environment_multiplier"`
	Tags           []FindingRiskTag `json:"tags" nullable:"false" doc:"The asset's effective tags that the policy weighs"`
	TagTotal       int              `json:"tag_total" doc:"Sum of the tag modifiers, limited to -20 to +20"`
}

func findingRiskBreakdownOut(b *finding.RiskBreakdown) *FindingRiskBreakdown {
	if b == nil {
		return nil
	}
	out := &FindingRiskBreakdown{
		FormulaVersion: b.FormulaVersion, Score: b.Score, Pending: b.Pending, Severity: string(b.Inputs.Severity),
		Base: b.Base, ThreatSource: b.ThreatSource, Threat: float64(b.Threat) / 100,
		Criticality: b.Inputs.Criticality, CriticalityX: float64(b.Criticality) / 100,
		Exposure: b.Inputs.Exposure, ExposureX: float64(b.Exposure) / 100,
		Environment: b.Inputs.Environment, EnvironmentX: float64(b.Environment) / 100,
		Tags: make([]FindingRiskTag, 0, len(b.Tags)), TagTotal: b.TagTotal,
	}
	if b.Inputs.EPSSBand >= 0 {
		s := strconv.FormatFloat(float64(b.Inputs.EPSSBand)/100, 'f', -1, 64)
		out.EPSSBand = &s
	}
	for _, t := range b.Tags {
		out.Tags = append(out.Tags, FindingRiskTag{Tag: t.Tag, Modifier: t.Modifier})
	}
	return out
}

// riskOptions converts the risk filters; invalid values are refused by
// the list's validation, naming the field.
func (in *FindingFilters) riskOptions(opts *finding.ListOptions) {
	if in.RiskMin != "" {
		n, err := strconv.Atoi(in.RiskMin)
		if err != nil {
			n = -1
		}
		opts.RiskMin = &n
	}
	for _, s := range in.Priorities {
		p, ok := risk.ParsePriority(s)
		if !ok {
			p = 0
		}
		opts.Priorities = append(opts.Priorities, p)
	}
}
