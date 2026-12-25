package v1

import (
	"context"
	"net/http"
	"time"

	"github.com/danielgtaylor/huma/v2"

	"github.com/synt0x-lab/triagex/internal/finding"
	"github.com/synt0x-lab/triagex/internal/severity"
)

// TriagePolicyDocument is a triage approval policy. A product policy
// replaces the instance default as a whole.
type TriagePolicyDocument struct {
	SchemaVersion         int                `json:"schema_version" enum:"2"`
	Rules                 TriagePolicyRules  `json:"rules"`
	MaxRiskAcceptanceDays RiskAcceptanceDays `json:"max_risk_acceptance_days" doc:"How many days ahead a risk acceptance may expire, per effective severity (unknown counts as critical)"`
	MitigationHold        MitigationHold     `json:"mitigation_hold" doc:"When imports hold their mitigations for confirmation instead of applying them"`
}

// MitigationHold holds unusual mitigations of imports for confirmation:
// when a scan would mitigate at least min_percent of a scope's open findings and at
// least min_count of them.
type MitigationHold struct {
	Enabled    bool `json:"enabled"`
	MinPercent int  `json:"min_percent" minimum:"1" maximum:"100" doc:"Share of the open findings of one tool in one version"`
	MinCount   int  `json:"min_count" minimum:"1" maximum:"1000000"`
}

// TriagePolicyRules are the rules per policy-governed change. Confirming is not
// governed: any triage permission applies it.
type TriagePolicyRules struct {
	FalsePositive TriagePolicyRule `json:"false_positive"`
	NotApplicable TriagePolicyRule `json:"not_applicable"`
	RiskAccepted  TriagePolicyRule `json:"risk_accepted"`
	Duplicate     TriagePolicyRule `json:"duplicate"`
	Severity      TriagePolicyRule `json:"severity" doc:"Setting or removing a severity override, evaluated at the higher of the current and the new severity"`
}

// TriagePolicyRule says who may make one change.
type TriagePolicyRule struct {
	Mode           string `json:"mode" enum:"approval_required,self_service,security_only" doc:"approval_required: team roles propose; self_service: team roles apply up to self_service_max_severity; security_only: only security roles"`
	SelfServiceMax string `json:"self_service_max_severity,omitempty" enum:"critical,high,medium,low,info,none" doc:"Required in self_service mode only: above it, the change needs approval"`
	ChampionMax    string `json:"champion_max_severity,omitempty" enum:"critical,high,medium,low,info,none" doc:"Required unless security_only: Security Champions apply and approve up to it"`
}

// RiskAcceptanceDays are the risk-acceptance limits per severity.
type RiskAcceptanceDays struct {
	Critical int `json:"critical" minimum:"1" maximum:"1095"`
	High     int `json:"high" minimum:"1" maximum:"1095"`
	Medium   int `json:"medium" minimum:"1" maximum:"1095"`
	Low      int `json:"low" minimum:"1" maximum:"1095"`
	Info     int `json:"info" minimum:"1" maximum:"1095"`
}

func policyRuleOut(r finding.PolicyRule) TriagePolicyRule {
	return TriagePolicyRule{Mode: string(r.Mode), SelfServiceMax: string(r.SelfServiceMax), ChampionMax: string(r.ChampionMax)}
}

func (r TriagePolicyRule) toPolicy() finding.PolicyRule {
	return finding.PolicyRule{
		Mode: finding.PolicyMode(r.Mode), SelfServiceMax: finding.Threshold(r.SelfServiceMax),
		ChampionMax: finding.Threshold(r.ChampionMax),
	}
}

func policyDocumentOut(p *finding.Policy) TriagePolicyDocument {
	d := p.MaxRiskAcceptanceDays
	return TriagePolicyDocument{
		SchemaVersion: p.SchemaVersion,
		Rules: TriagePolicyRules{
			FalsePositive: policyRuleOut(p.Rules[finding.ChangeFalsePositive]),
			NotApplicable: policyRuleOut(p.Rules[finding.ChangeNotApplicable]),
			RiskAccepted:  policyRuleOut(p.Rules[finding.ChangeRiskAccepted]),
			Duplicate:     policyRuleOut(p.Rules[finding.ChangeDuplicate]),
			Severity:      policyRuleOut(p.Rules[finding.ChangeSeverity]),
		},
		MaxRiskAcceptanceDays: RiskAcceptanceDays{
			Critical: d[severity.Critical], High: d[severity.High], Medium: d[severity.Medium], Low: d[severity.Low],
			Info: d[severity.Info],
		},
		MitigationHold: MitigationHold{
			Enabled: p.MitigationHold.Enabled, MinPercent: p.MitigationHold.MinPercent, MinCount: p.MitigationHold.MinCount,
		},
	}
}

func (d *TriagePolicyDocument) toPolicy() finding.Policy {
	days := d.MaxRiskAcceptanceDays
	return finding.Policy{
		SchemaVersion: d.SchemaVersion,
		Rules: map[finding.PolicyChange]finding.PolicyRule{
			finding.ChangeFalsePositive: d.Rules.FalsePositive.toPolicy(),
			finding.ChangeNotApplicable: d.Rules.NotApplicable.toPolicy(),
			finding.ChangeRiskAccepted:  d.Rules.RiskAccepted.toPolicy(),
			finding.ChangeDuplicate:     d.Rules.Duplicate.toPolicy(),
			finding.ChangeSeverity:      d.Rules.Severity.toPolicy(),
		},
		MaxRiskAcceptanceDays: map[severity.Level]int{
			severity.Critical: days.Critical, severity.High: days.High, severity.Medium: days.Medium,
			severity.Low: days.Low, severity.Info: days.Info,
		},
		MitigationHold: finding.MitigationHold{
			Enabled: d.MitigationHold.Enabled, MinPercent: d.MitigationHold.MinPercent, MinCount: d.MitigationHold.MinCount,
		},
	}
}

// TriagePolicy is a stored approval policy.
type TriagePolicy struct {
	ProductID int64                `json:"product_id,omitempty" doc:"The product; absent for the instance default"`
	Inherited bool                 `json:"inherited" doc:"The product has no policy of its own: this is the instance default"`
	Revision  int                  `json:"revision" doc:"Send it with changes (optimistic concurrency); an inherited policy's revision is the default's"`
	UpdatedBy *FindingUser         `json:"updated_by,omitempty" doc:"Absent for the default installed with TriageX"`
	UpdatedAt time.Time            `json:"updated_at"`
	Document  TriagePolicyDocument `json:"document"`
}

func triagePolicyOut(p *finding.StoredPolicy) TriagePolicy {
	return TriagePolicy{
		ProductID: p.ProductID, Inherited: p.Inherited, Revision: p.Revision, UpdatedBy: findingUserOut(p.UpdatedBy),
		UpdatedAt: p.UpdatedAt, Document: policyDocumentOut(&p.Policy),
	}
}

// TriagePolicyOutput returns an approval policy.
type TriagePolicyOutput struct {
	Body TriagePolicy
}

// TriagePolicyBody is a policy change.
type TriagePolicyBody struct {
	Document TriagePolicyDocument `json:"document"`
	Revision int                  `json:"revision" minimum:"0" doc:"Revision of the policy the change is based on; 0 creates a product's own policy"`
}

// SetInstancePolicyInput is the request of the set-instance-triage-policy operation.
type SetInstancePolicyInput struct {
	Body TriagePolicyBody
}

// SetProductPolicyInput is the request of the set-product-triage-policy operation.
type SetProductPolicyInput struct {
	IDPath
	Body TriagePolicyBody
}

// policyBodyLimit bounds policy documents.
const policyBodyLimit = 16 * 1024

func registerTriagePolicy(api huma.API, svc *finding.Service) {
	tags := []string{"Triage policy"}
	writeErrors := []int{http.StatusForbidden, http.StatusNotFound, http.StatusConflict, http.StatusUnprocessableEntity}

	huma.Register(api, huma.Operation{
		OperationID: "get-instance-triage-policy",
		Method:      http.MethodGet,
		Path:        "/triage-policy",
		Summary:     "Get the instance default triage policy",
		Description: "The approval policy of products without their own (triage_policy.manage).",
		Tags:        tags,
		Errors:      []int{http.StatusForbidden},
	}, func(ctx context.Context, _ *struct{}) (*TriagePolicyOutput, error) {
		p, err := svc.InstancePolicy(ctx)
		if err != nil {
			return nil, findingError(err)
		}
		return &TriagePolicyOutput{Body: triagePolicyOut(&p)}, nil
	})

	huma.Register(api, huma.Operation{
		OperationID:  "set-instance-triage-policy",
		Method:       http.MethodPut,
		Path:         "/triage-policy",
		Summary:      "Replace the instance default triage policy",
		Description:  "Takes effect immediately for every product without its own policy, also for pending proposals (triage_policy.manage). Audited.",
		Tags:         tags,
		MaxBodyBytes: policyBodyLimit,
		Errors:       writeErrors,
	}, func(ctx context.Context, in *SetInstancePolicyInput) (*TriagePolicyOutput, error) {
		p, err := svc.SetInstancePolicy(ctx, in.Body.Document.toPolicy(), in.Body.Revision)
		if err != nil {
			return nil, findingErrorIn(err, "body")
		}
		return &TriagePolicyOutput{Body: triagePolicyOut(&p)}, nil
	})

	huma.Register(api, huma.Operation{
		OperationID: "get-product-triage-policy",
		Method:      http.MethodGet,
		Path:        "/products/{id}/triage-policy",
		Summary:     "Get the triage policy of a product",
		Description: "The product's own policy or the inherited instance default (finding.view on the product).",
		Tags:        tags,
		Errors:      []int{http.StatusNotFound},
	}, func(ctx context.Context, in *IDPath) (*TriagePolicyOutput, error) {
		p, err := svc.ProductPolicy(ctx, in.ID)
		if err != nil {
			return nil, findingError(err)
		}
		return &TriagePolicyOutput{Body: triagePolicyOut(&p)}, nil
	})

	huma.Register(api, huma.Operation{
		OperationID:  "set-product-triage-policy",
		Method:       http.MethodPut,
		Path:         "/products/{id}/triage-policy",
		Summary:      "Set the triage policy of a product",
		Description:  "Replaces the instance default for this product as a whole (triage_policy.manage). Audited.",
		Tags:         tags,
		MaxBodyBytes: policyBodyLimit,
		Errors:       writeErrors,
	}, func(ctx context.Context, in *SetProductPolicyInput) (*TriagePolicyOutput, error) {
		p, err := svc.SetProductPolicy(ctx, in.ID, in.Body.Document.toPolicy(), in.Body.Revision)
		if err != nil {
			return nil, findingErrorIn(err, "body")
		}
		return &TriagePolicyOutput{Body: triagePolicyOut(&p)}, nil
	})

	huma.Register(api, huma.Operation{
		OperationID: "delete-product-triage-policy",
		Method:      http.MethodDelete,
		Path:        "/products/{id}/triage-policy",
		Summary:     "Return a product to the instance default",
		Description: "Removes the product's own policy (triage_policy.manage). Audited. Returns the policy now in force.",
		Tags:        tags,
		Errors:      []int{http.StatusForbidden, http.StatusNotFound},
	}, func(ctx context.Context, in *IDPath) (*TriagePolicyOutput, error) {
		p, err := svc.DeleteProductPolicy(ctx, in.ID)
		if err != nil {
			return nil, findingError(err)
		}
		return &TriagePolicyOutput{Body: triagePolicyOut(&p)}, nil
	})
}
