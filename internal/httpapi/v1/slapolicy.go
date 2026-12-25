package v1

import (
	"context"
	"net/http"
	"time"

	"github.com/danielgtaylor/huma/v2"

	"github.com/synt0x-lab/triagex/internal/finding"
	"github.com/synt0x-lab/triagex/internal/severity"
	"github.com/synt0x-lab/triagex/internal/sla"
)

// SLAPolicyDocument is an SLA policy. A product policy replaces the
// instance policy as a whole.
type SLAPolicyDocument struct {
	SchemaVersion  int     `json:"schema_version" enum:"1"`
	Days           SLADays `json:"days" doc:"Days from first seen until a finding is due, per effective severity (rows) and the asset's criticality (columns; the product's when the asset inherits it)"`
	AssessmentDays int     `json:"assessment_days" minimum:"1" maximum:"365" doc:"Days until a finding of unknown severity is due (assessment period); once rated, the regular SLA applies, from first seen"`
	GraceDays      int     `json:"grace_days" minimum:"0" maximum:"365" doc:"Days after a risk acceptance ended (expired or replaced) before the finding is due, if its regular due date has passed"`
	WarningDays    int     `json:"warning_days" minimum:"0" maximum:"90" doc:"Days before the due date in which a finding is due_soon"`
}

// SLADays are the days of a policy per effective severity.
type SLADays struct {
	Critical SLARow `json:"critical"`
	High     SLARow `json:"high"`
	Medium   SLARow `json:"medium"`
	Low      SLARow `json:"low"`
	Info     SLARow `json:"info"`
}

// SLARow are the days of one severity per criticality; null: no SLA.
type SLARow struct {
	Critical *int `json:"critical" minimum:"1" maximum:"3650" nullable:"true"`
	High     *int `json:"high" minimum:"1" maximum:"3650" nullable:"true"`
	Medium   *int `json:"medium" minimum:"1" maximum:"3650" nullable:"true"`
	Low      *int `json:"low" minimum:"1" maximum:"3650" nullable:"true"`
}

func slaRowOut(row map[sla.Criticality]*int) SLARow {
	return SLARow{
		Critical: row[sla.CriticalityCritical], High: row[sla.CriticalityHigh], Medium: row[sla.CriticalityMedium],
		Low: row[sla.CriticalityLow],
	}
}

func (r SLARow) toPolicy() map[sla.Criticality]*int {
	return map[sla.Criticality]*int{
		sla.CriticalityCritical: r.Critical, sla.CriticalityHigh: r.High, sla.CriticalityMedium: r.Medium,
		sla.CriticalityLow: r.Low,
	}
}

func slaDocumentOut(p *sla.Policy) SLAPolicyDocument {
	return SLAPolicyDocument{
		SchemaVersion: p.SchemaVersion,
		Days: SLADays{
			Critical: slaRowOut(p.Days[severity.Critical]), High: slaRowOut(p.Days[severity.High]),
			Medium: slaRowOut(p.Days[severity.Medium]), Low: slaRowOut(p.Days[severity.Low]),
			Info: slaRowOut(p.Days[severity.Info]),
		},
		AssessmentDays: p.AssessmentDays, GraceDays: p.GraceDays, WarningDays: p.WarningDays,
	}
}

func (d *SLAPolicyDocument) toPolicy() sla.Policy {
	return sla.Policy{
		SchemaVersion: d.SchemaVersion,
		Days: map[severity.Level]map[sla.Criticality]*int{
			severity.Critical: d.Days.Critical.toPolicy(), severity.High: d.Days.High.toPolicy(),
			severity.Medium: d.Days.Medium.toPolicy(), severity.Low: d.Days.Low.toPolicy(),
			severity.Info: d.Days.Info.toPolicy(),
		},
		AssessmentDays: d.AssessmentDays, GraceDays: d.GraceDays, WarningDays: d.WarningDays,
	}
}

// SLAPolicy is a stored SLA policy.
type SLAPolicy struct {
	ProductID        int64             `json:"product_id,omitempty" doc:"The product; absent for the instance policy"`
	Inherited        bool              `json:"inherited" doc:"The product has no policy of its own: this is the instance policy"`
	Revision         int               `json:"revision" doc:"Send it with changes (optimistic concurrency); an inherited policy's revision is the instance policy's"`
	UpdatedBy        *FindingUser      `json:"updated_by,omitempty" doc:"Absent for the policy installed with TriageX"`
	UpdatedAt        time.Time         `json:"updated_at"`
	RecomputePending bool              `json:"recompute_pending" doc:"Due dates are being recomputed after a change (of the product, or of any product for the instance policy); until then findings show the previous due dates"`
	Document         SLAPolicyDocument `json:"document"`
}

func slaPolicyOut(p *finding.StoredSLAPolicy) SLAPolicy {
	return SLAPolicy{
		ProductID: p.ProductID, Inherited: p.Inherited, Revision: p.Revision, UpdatedBy: findingUserOut(p.UpdatedBy),
		UpdatedAt: p.UpdatedAt, RecomputePending: p.RecomputePending, Document: slaDocumentOut(&p.Policy),
	}
}

// SLAPolicyOutput returns an SLA policy.
type SLAPolicyOutput struct {
	Body SLAPolicy
}

// SLAPolicyBody is a policy change.
type SLAPolicyBody struct {
	Document SLAPolicyDocument `json:"document"`
	Revision int               `json:"revision" minimum:"0" doc:"Revision of the policy the change is based on; 0 creates a product's own policy"`
}

// SetInstanceSLAPolicyInput is the request of the set-instance-sla-policy operation.
type SetInstanceSLAPolicyInput struct {
	Body SLAPolicyBody
}

// SetProductSLAPolicyInput is the request of the set-product-sla-policy operation.
type SetProductSLAPolicyInput struct {
	IDPath
	Body SLAPolicyBody
}

func registerSLAPolicy(api huma.API, svc *finding.Service) {
	tags := []string{"SLA policy"}
	writeErrors := []int{http.StatusForbidden, http.StatusNotFound, http.StatusConflict, http.StatusUnprocessableEntity}

	huma.Register(api, huma.Operation{
		OperationID: "get-instance-sla-policy",
		Method:      http.MethodGet,
		Path:        "/sla-policy",
		Summary:     "Get the instance SLA policy",
		Description: "The SLA policy of products without their own (sla_policy.manage).",
		Tags:        tags,
		Errors:      []int{http.StatusForbidden},
	}, func(ctx context.Context, _ *struct{}) (*SLAPolicyOutput, error) {
		p, err := svc.InstanceSLAPolicy(ctx)
		if err != nil {
			return nil, findingError(err)
		}
		return &SLAPolicyOutput{Body: slaPolicyOut(&p)}, nil
	})

	huma.Register(api, huma.Operation{
		OperationID:  "set-instance-sla-policy",
		Method:       http.MethodPut,
		Path:         "/sla-policy",
		Summary:      "Replace the instance SLA policy",
		Description:  "Applies to every product without its own policy; the due dates of their findings are recomputed in the background (recompute_pending). Requires sla_policy.manage. Audited.",
		Tags:         tags,
		MaxBodyBytes: policyBodyLimit,
		Errors:       writeErrors,
	}, func(ctx context.Context, in *SetInstanceSLAPolicyInput) (*SLAPolicyOutput, error) {
		p, err := svc.SetInstanceSLAPolicy(ctx, in.Body.Document.toPolicy(), in.Body.Revision)
		if err != nil {
			return nil, findingErrorIn(err, "body")
		}
		return &SLAPolicyOutput{Body: slaPolicyOut(&p)}, nil
	})

	huma.Register(api, huma.Operation{
		OperationID: "get-product-sla-policy",
		Method:      http.MethodGet,
		Path:        "/products/{id}/sla-policy",
		Summary:     "Get the SLA policy of a product",
		Description: "The product's own policy or the inherited instance policy (finding.view on the product).",
		Tags:        tags,
		Errors:      []int{http.StatusNotFound},
	}, func(ctx context.Context, in *IDPath) (*SLAPolicyOutput, error) {
		p, err := svc.ProductSLAPolicy(ctx, in.ID)
		if err != nil {
			return nil, findingError(err)
		}
		return &SLAPolicyOutput{Body: slaPolicyOut(&p)}, nil
	})

	huma.Register(api, huma.Operation{
		OperationID:  "set-product-sla-policy",
		Method:       http.MethodPut,
		Path:         "/products/{id}/sla-policy",
		Summary:      "Set the SLA policy of a product",
		Description:  "Replaces the instance policy for this product as a whole; due dates are recomputed in the background. Requires sla_policy.manage. Audited.",
		Tags:         tags,
		MaxBodyBytes: policyBodyLimit,
		Errors:       writeErrors,
	}, func(ctx context.Context, in *SetProductSLAPolicyInput) (*SLAPolicyOutput, error) {
		p, err := svc.SetProductSLAPolicy(ctx, in.ID, in.Body.Document.toPolicy(), in.Body.Revision)
		if err != nil {
			return nil, findingErrorIn(err, "body")
		}
		return &SLAPolicyOutput{Body: slaPolicyOut(&p)}, nil
	})

	huma.Register(api, huma.Operation{
		OperationID: "delete-product-sla-policy",
		Method:      http.MethodDelete,
		Path:        "/products/{id}/sla-policy",
		Summary:     "Return a product to the instance SLA policy",
		Description: "Removes the product's own policy; due dates are recomputed in the background. Requires sla_policy.manage. Audited. Returns the policy now in force.",
		Tags:        tags,
		Errors:      []int{http.StatusForbidden, http.StatusNotFound},
	}, func(ctx context.Context, in *IDPath) (*SLAPolicyOutput, error) {
		p, err := svc.DeleteProductSLAPolicy(ctx, in.ID)
		if err != nil {
			return nil, findingError(err)
		}
		return &SLAPolicyOutput{Body: slaPolicyOut(&p)}, nil
	})
}
