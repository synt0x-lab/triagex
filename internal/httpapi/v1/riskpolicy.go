package v1

import (
	"context"
	"errors"
	"math"
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/danielgtaylor/huma/v2"

	"github.com/synt0x-lab/triagex/internal/risk"
	"github.com/synt0x-lab/triagex/internal/severity"
)

// riskPolicyBodyLimit bounds a risk policy change: up to risk.MaxTags tags of some 150
// bytes each.
const riskPolicyBodyLimit = 64 * 1024

// RiskSeverityPoints are the base points of each effective severity.
type RiskSeverityPoints struct {
	Critical int `json:"critical" minimum:"0" maximum:"100"`
	High     int `json:"high" minimum:"0" maximum:"100"`
	Medium   int `json:"medium" minimum:"0" maximum:"100"`
	Low      int `json:"low" minimum:"0" maximum:"100"`
	Info     int `json:"info" minimum:"0" maximum:"100"`
	Unknown  int `json:"unknown" minimum:"0" maximum:"100"`
}

// RiskEPSS weighs the EPSS score.
type RiskEPSS struct {
	Points int     `json:"points" minimum:"0" maximum:"100" doc:"Threat points of an EPSS score at full_at or above; proportionally fewer below"`
	FullAt float64 `json:"full_at" minimum:"0.01" maximum:"1" doc:"EPSS score (two decimals at most) from which the full points count"`
}

// RiskCriticality are the multipliers of the effective criticality.
type RiskCriticality struct {
	Critical float64 `json:"critical" minimum:"0" maximum:"2"`
	High     float64 `json:"high" minimum:"0" maximum:"2"`
	Medium   float64 `json:"medium" minimum:"0" maximum:"2"`
	Low      float64 `json:"low" minimum:"0" maximum:"2"`
}

// RiskExposure are the multipliers of the asset's exposure.
type RiskExposure struct {
	InternetFacing float64 `json:"internet_facing" minimum:"0" maximum:"2"`
	Internal       float64 `json:"internal" minimum:"0" maximum:"2"`
	Isolated       float64 `json:"isolated" minimum:"0" maximum:"2"`
	Unknown        float64 `json:"unknown" minimum:"0" maximum:"2"`
}

// RiskEnvironment are the multipliers of the asset's environment.
type RiskEnvironment struct {
	Production  float64 `json:"production" minimum:"0" maximum:"2"`
	Staging     float64 `json:"staging" minimum:"0" maximum:"2"`
	Development float64 `json:"development" minimum:"0" maximum:"2"`
	Test        float64 `json:"test" minimum:"0" maximum:"2"`
	None        float64 `json:"none" minimum:"0" maximum:"2"`
}

// RiskTagModifier is the modifier of a tag.
type RiskTagModifier struct {
	Tag      string `json:"tag" minLength:"1" maxLength:"129" doc:"An existing tag, key or key:value"`
	Modifier int    `json:"modifier" minimum:"-20" maximum:"20" doc:"Points added to the score of the findings of assets that carry the tag, or whose product does; not 0"`
}

// RiskPriorities are the lowest scores of the priority bands; lower scores are P4.
type RiskPriorities struct {
	P1 int `json:"p1" minimum:"1" maximum:"100"`
	P2 int `json:"p2" minimum:"1" maximum:"100"`
	P3 int `json:"p3" minimum:"1" maximum:"100"`
}

// RiskPolicyDocument is the instance risk policy: the weights of the
// formula score = round((base + threat) × criticality × exposure × environment + tags),
// limited to 0 to 100.
type RiskPolicyDocument struct {
	SchemaVersion int                `json:"schema_version" enum:"1"`
	Severity      RiskSeverityPoints `json:"severity" doc:"Base points of the effective severity"`
	KEV           int                `json:"kev" minimum:"0" maximum:"100" doc:"Threat points of a finding whose CVE is in the CISA KEV catalog (instead of the EPSS points)"`
	EPSS          RiskEPSS           `json:"epss"`
	Criticality   RiskCriticality    `json:"criticality" doc:"Multipliers of the effective criticality (the product's when the asset inherits it); two decimals at most"`
	Exposure      RiskExposure       `json:"exposure" doc:"Multipliers of the asset's exposure; two decimals at most"`
	Environment   RiskEnvironment    `json:"environment" doc:"Multipliers of the asset's environment; two decimals at most"`
	Tags          []RiskTagModifier  `json:"tags" maxItems:"200" nullable:"false" doc:"Tag modifiers, added after the multipliers; a finding's total is limited to -20 to +20. Each tag at most once."`
	Priorities    RiskPriorities     `json:"priorities" doc:"Lowest scores of P1, P2 and P3: 100 ≥ p1 > p2 > p3 ≥ 1"`
}

func multiplierOut(m risk.Multiplier) float64 { return float64(m) / 100 }

func riskDocumentOut(p *risk.Policy) RiskPolicyDocument {
	d := RiskPolicyDocument{
		SchemaVersion: risk.SchemaVersion,
		Severity: RiskSeverityPoints{
			Critical: p.Severity[severity.Critical], High: p.Severity[severity.High], Medium: p.Severity[severity.Medium],
			Low: p.Severity[severity.Low], Info: p.Severity[severity.Info], Unknown: p.Severity[severity.Unknown],
		},
		KEV:  p.KEV,
		EPSS: RiskEPSS{Points: p.EPSS.Points, FullAt: float64(p.EPSS.FullAt) / 100},
		Criticality: RiskCriticality{
			Critical: multiplierOut(p.Criticality["critical"]), High: multiplierOut(p.Criticality["high"]),
			Medium: multiplierOut(p.Criticality["medium"]), Low: multiplierOut(p.Criticality["low"]),
		},
		Exposure: RiskExposure{
			InternetFacing: multiplierOut(p.Exposure["internet_facing"]), Internal: multiplierOut(p.Exposure["internal"]),
			Isolated: multiplierOut(p.Exposure["isolated"]), Unknown: multiplierOut(p.Exposure["unknown"]),
		},
		Environment: RiskEnvironment{
			Production: multiplierOut(p.Environment["production"]), Staging: multiplierOut(p.Environment["staging"]),
			Development: multiplierOut(p.Environment["development"]), Test: multiplierOut(p.Environment["test"]),
			None: multiplierOut(p.Environment["none"]),
		},
		Tags:       make([]RiskTagModifier, 0, len(p.Tags)),
		Priorities: RiskPriorities{P1: p.Priorities.P1, P2: p.Priorities.P2, P3: p.Priorities.P3},
	}
	for t, m := range p.Tags {
		d.Tags = append(d.Tags, RiskTagModifier{Tag: t, Modifier: m})
	}
	slices.SortFunc(d.Tags, func(a, b RiskTagModifier) int { return strings.Compare(a.Tag, b.Tag) })
	return d
}

// toHundredths converts a number with at most two decimals.
func toHundredths(field string, v float64) (int, error) {
	h := math.Round(v * 100)
	if math.Abs(v*100-h) > 1e-6 {
		return 0, &risk.ValidationError{Field: field, Reason: "two decimals at most"}
	}
	return int(h), nil
}

func (d *RiskPolicyDocument) toPolicy() (risk.Policy, error) {
	p := risk.Policy{
		Severity: map[severity.Level]int{
			severity.Critical: d.Severity.Critical, severity.High: d.Severity.High, severity.Medium: d.Severity.Medium,
			severity.Low: d.Severity.Low, severity.Info: d.Severity.Info, severity.Unknown: d.Severity.Unknown,
		},
		KEV:         d.KEV,
		EPSS:        risk.EPSS{Points: d.EPSS.Points},
		Criticality: map[string]risk.Multiplier{},
		Exposure:    map[string]risk.Multiplier{},
		Environment: map[string]risk.Multiplier{},
		Tags:        make(map[string]int, len(d.Tags)),
		Priorities:  risk.Priorities{P1: d.Priorities.P1, P2: d.Priorities.P2, P3: d.Priorities.P3},
	}
	full, err := toHundredths("epss.full_at", d.EPSS.FullAt)
	if err != nil {
		return risk.Policy{}, err
	}
	p.EPSS.FullAt = risk.Hundredths(full)
	for _, m := range []struct {
		field  string
		into   map[string]risk.Multiplier
		values map[string]float64
	}{
		{"criticality", p.Criticality, map[string]float64{
			"critical": d.Criticality.Critical, "high": d.Criticality.High, "medium": d.Criticality.Medium, "low": d.Criticality.Low,
		}},
		{"exposure", p.Exposure, map[string]float64{
			"internet_facing": d.Exposure.InternetFacing, "internal": d.Exposure.Internal,
			"isolated": d.Exposure.Isolated, "unknown": d.Exposure.Unknown,
		}},
		{"environment", p.Environment, map[string]float64{
			"production": d.Environment.Production, "staging": d.Environment.Staging,
			"development": d.Environment.Development, "test": d.Environment.Test, "none": d.Environment.None,
		}},
	} {
		for k, v := range m.values {
			h, err := toHundredths(m.field+"."+k, v)
			if err != nil {
				return risk.Policy{}, err
			}
			m.into[k] = risk.Multiplier(h)
		}
	}
	for _, t := range d.Tags {
		if _, dup := p.Tags[t.Tag]; dup {
			return risk.Policy{}, &risk.ValidationError{Field: "tags." + t.Tag, Reason: "listed more than once"}
		}
		p.Tags[t.Tag] = t.Modifier
	}
	return p, nil
}

// RiskPolicy is the stored instance risk policy.
type RiskPolicy struct {
	Revision       int          `json:"revision" doc:"Send it with changes (optimistic concurrency); 0 for the policy installed with TriageX"`
	FormulaVersion int          `json:"formula_version" doc:"Version of the formula the weights apply to"`
	UpdatedBy      *FindingUser `json:"updated_by,omitempty" doc:"Absent for the policy installed with TriageX"`
	UpdatedAt      *time.Time   `json:"updated_at,omitempty"`
	// The job runs every minute; a large instance takes minutes.
	PendingProducts int                `json:"pending_products" doc:"Products whose findings are being scored again after a change of the policy or of their context; until then their scores follow the previous weights"`
	Document        RiskPolicyDocument `json:"document"`
}

func riskPolicyOut(st *risk.Stored) RiskPolicy {
	out := RiskPolicy{
		Revision: st.Revision, FormulaVersion: risk.FormulaVersion, UpdatedAt: st.UpdatedAt,
		PendingProducts: st.Pending, Document: riskDocumentOut(&st.Policy),
	}
	if u := st.UpdatedBy; u != nil {
		out.UpdatedBy = &FindingUser{ID: u.ID, Username: u.Username, DisplayName: u.DisplayName, Disabled: u.Disabled}
	}
	return out
}

// RiskPolicyOutput returns the risk policy.
type RiskPolicyOutput struct {
	Body RiskPolicy
}

// SetRiskPolicyInput is the request of the set-risk-policy operation.
type SetRiskPolicyInput struct {
	Body struct {
		Document RiskPolicyDocument `json:"document"`
		Revision int                `json:"revision" minimum:"0" doc:"Revision of the policy the change is based on"`
	}
}

func riskError(err error) error {
	var ve *risk.ValidationError
	switch {
	case errors.Is(err, risk.ErrStaleRevision):
		return conflict(map[string]string{
			"stale_revision": "The risk policy was changed meanwhile; reload it and try again.",
		}, "stale_revision", "body.revision")
	case errors.As(err, &ve):
		return invalid("body.document."+ve.Field, ve.Reason)
	default:
		return catalogError(err)
	}
}

func registerRiskPolicy(api huma.API, svc *risk.Service) {
	tags := []string{"Risk policy"}

	huma.Register(api, huma.Operation{
		OperationID: "get-risk-policy",
		Method:      http.MethodGet,
		Path:        "/risk-policy",
		Summary:     "Get the risk policy",
		Description: "The weights of the risk score of findings. Readable with finding.view anywhere, so that teams know how their scores come about.",
		Tags:        tags,
		Errors:      []int{http.StatusForbidden},
	}, func(ctx context.Context, _ *struct{}) (*RiskPolicyOutput, error) {
		st, err := svc.Policy(ctx)
		if err != nil {
			return nil, riskError(err)
		}
		return &RiskPolicyOutput{Body: riskPolicyOut(&st)}, nil
	})

	huma.Register(api, huma.Operation{
		OperationID:  "set-risk-policy",
		Method:       http.MethodPut,
		Path:         "/risk-policy",
		Summary:      "Replace the risk policy",
		Description:  "Imports, severity changes and intelligence loads score with it at once; the scores of stored findings follow in the background (pending_products). Tags must exist. Requires risk_policy.manage. Audited.",
		Tags:         tags,
		MaxBodyBytes: riskPolicyBodyLimit,
		Errors:       []int{http.StatusForbidden, http.StatusConflict, http.StatusUnprocessableEntity},
	}, func(ctx context.Context, in *SetRiskPolicyInput) (*RiskPolicyOutput, error) {
		p, err := in.Body.Document.toPolicy()
		if err != nil {
			return nil, riskError(err)
		}
		st, err := svc.SetPolicy(ctx, p, in.Body.Revision)
		if err != nil {
			return nil, riskError(err)
		}
		return &RiskPolicyOutput{Body: riskPolicyOut(&st)}, nil
	})
}
