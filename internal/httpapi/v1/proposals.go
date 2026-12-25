package v1

import (
	"context"
	"net/http"
	"time"

	"github.com/danielgtaylor/huma/v2"

	"github.com/synt0x-lab/triagex/internal/finding"
	"github.com/synt0x-lab/triagex/internal/severity"
)

// Proposal is a triage change waiting for (or resolved by) a second person.
type Proposal struct {
	ID      int64           `json:"id"`
	Finding ProposalFinding `json:"finding"`
	Kind    string          `json:"kind" enum:"decision,severity"`
	// The content of a decision proposal.
	State         string       `json:"state,omitempty" enum:"confirmed,false_positive,risk_accepted,not_applicable,duplicate" doc:"Decision proposals: the proposed state"`
	Justification string       `json:"justification,omitempty"`
	ExpiresAt     *time.Time   `json:"expires_at,omitempty" doc:"Proposed end of a risk acceptance"`
	DuplicateOf   *FindingLink `json:"duplicate_of,omitempty"`
	VersionScope  string       `json:"version_scope,omitempty" enum:"all,versions"`
	VersionIDs    []int64      `json:"version_ids,omitempty"`
	// The content of a severity proposal.
	Severity       string `json:"severity,omitempty" enum:"critical,high,medium,low,info,unknown" doc:"Severity proposals: the proposed override"`
	RemoveOverride bool   `json:"remove_override,omitempty" doc:"Severity proposals: remove the override"`

	ProposedBy  FindingUser  `json:"proposed_by"`
	CreatedAt   time.Time    `json:"created_at"`
	Status      string       `json:"status" enum:"pending,approved,rejected,withdrawn,superseded"`
	ResolvedBy  *FindingUser `json:"resolved_by,omitempty" doc:"Who approved, rejected or withdrew it"`
	ResolvedAt  *time.Time   `json:"resolved_at,omitempty"`
	Reason      string       `json:"reason,omitempty" doc:"The reason of a rejection"`
	DecisionID  int64        `json:"decision_id,omitempty" doc:"The decision an approved decision proposal created"`
	CanApprove  bool         `json:"can_approve" doc:"The caller may approve it"`
	CanReject   bool         `json:"can_reject" doc:"The caller may reject it"`
	CanWithdraw bool         `json:"can_withdraw" doc:"The caller may withdraw it (their own)"`
}

// ProposalFinding is the finding of a proposal.
type ProposalFinding struct {
	ID       int64          `json:"id"`
	Title    string         `json:"title"`
	Product  ProductSummary `json:"product"`
	Severity string         `json:"severity" enum:"critical,high,medium,low,info,unknown" doc:"Current effective severity"`
}

func proposalOut(p *finding.Proposal) Proposal {
	out := Proposal{
		ID: p.ID,
		Finding: ProposalFinding{
			ID: p.Finding.ID, Title: p.Finding.Title, Severity: string(p.Finding.Severity),
			Product: ProductSummary{ID: p.Finding.Product.ID, Slug: p.Finding.Product.Slug, Name: p.Finding.Product.Name},
		},
		Kind: string(p.Kind), State: string(p.State), Justification: p.Justification, ExpiresAt: optionalTime(p.ExpiresAt),
		VersionScope: string(p.Scope), VersionIDs: p.VersionIDs, Severity: string(p.Severity),
		RemoveOverride: p.Kind == finding.ProposalSeverity && p.Severity == "",
		ProposedBy:     *findingUserOut(&p.ProposedBy), CreatedAt: p.CreatedAt, Status: string(p.Status),
		ResolvedBy: findingUserOut(p.ResolvedBy), ResolvedAt: optionalTime(p.ResolvedAt), Reason: p.Reason,
		DecisionID: p.DecisionID, CanApprove: p.CanApprove, CanReject: p.CanReject, CanWithdraw: p.CanWithdraw,
	}
	if p.DuplicateOf != nil {
		out.DuplicateOf = &FindingLink{ID: p.DuplicateOf.ID, Title: p.DuplicateOf.Title}
	}
	return out
}

// ProposeInput is the request of the propose-triage-change operation.
type ProposeInput struct {
	IDPath
	Body struct {
		Kind          string     `json:"kind" enum:"decision,severity"`
		State         string     `json:"state,omitempty" enum:"confirmed,false_positive,risk_accepted,not_applicable,duplicate" doc:"Decision proposals: as for decide-finding"`
		Justification string     `json:"justification,omitempty" maxLength:"4000" doc:"Required except for confirmed and duplicate decisions and for removing the override"`
		ExpiresAt     *time.Time `json:"expires_at,omitempty" doc:"Decision proposals of risk_accepted: within the policy's limit for the finding's severity"`
		DuplicateOf   int64      `json:"duplicate_of,omitempty" minimum:"1"`
		VersionScope  string     `json:"version_scope,omitempty" enum:"all,versions"`
		VersionIDs    []int64    `json:"version_ids,omitempty" maxItems:"100"`
		Severity      string     `json:"severity,omitempty" enum:"critical,high,medium,low,info,unknown" doc:"Severity proposals: the override to set; absent proposes removing the override"`
		Revision      int        `json:"revision" minimum:"0" doc:"triage_revision of the finding the proposal is based on"`
		AttachmentIDs []int64    `json:"attachment_ids,omitempty" maxItems:"10" nullable:"false" doc:"Pending attachments of the caller on this finding (upload-finding-attachment) that the proposal (and the decision approving it) keeps as evidence; 422 on attachment_ids otherwise"`
	}
}

// RejectProposalInput is the request of the reject-proposal operation.
type RejectProposalInput struct {
	IDPath
	Body struct {
		Reason string `json:"reason" minLength:"1" maxLength:"4000"`
	}
}

// ListProposalsInput is the request of the list-proposals operation.
type ListProposalsInput struct {
	View       string  `query:"view" required:"true" enum:"review,mine" doc:"review: proposals of others that the caller approves (pending unless status is given); mine: the caller's own proposals"`
	Status     string  `query:"status" enum:"pending,approved,rejected,withdrawn,superseded"`
	ProductIDs []int64 `query:"product_id,explode" maxItems:"100" doc:"Only proposals on findings of these products"`
	Limit      int     `query:"limit" minimum:"1" maximum:"200" default:"50" doc:"Maximum number of items"`
	Cursor     string  `query:"cursor" maxLength:"1024" doc:"next_cursor of the previous page"`
}

// ProposalList is a page of proposals.
type ProposalList struct {
	Items      []Proposal `json:"items" nullable:"false"`
	NextCursor string     `json:"next_cursor,omitempty" doc:"Cursor of the next page; absent on the last page"`
}

// ProposalListOutput returns a page of proposals.
type ProposalListOutput struct {
	Body ProposalList
}

// proposalErrors are the errors of the operations on a proposal.
var proposalErrors = []int{http.StatusForbidden, http.StatusNotFound, http.StatusConflict, http.StatusUnprocessableEntity}

func registerProposals(api huma.API, svc *finding.Service) {
	tags := []string{"Proposals"}

	huma.Register(api, huma.Operation{
		OperationID: "propose-triage-change",
		Method:      http.MethodPost,
		Path:        "/findings/{id}/proposals",
		Summary:     "Propose a triage change",
		Description: "Records a decision or severity change for approval by a second person. " +
			"The approval policy must allow the caller to apply or propose it (see triage_options); a finding has at most one pending proposal (409 proposal_pending). Returns the updated finding.",
		Tags:          tags,
		MaxBodyBytes:  triageBodyLimit,
		DefaultStatus: http.StatusCreated,
		Errors:        triageErrors,
	}, func(ctx context.Context, in *ProposeInput) (*FindingOutput, error) {
		b := in.Body
		p := finding.ProposalInput{
			Kind: finding.ProposalKind(b.Kind), Severity: severity.Level(b.Severity), Revision: b.Revision,
			AttachmentIDs: b.AttachmentIDs,
			Decision: finding.DecisionInput{
				State: finding.TriageState(b.State), DuplicateOf: b.DuplicateOf,
				Scope: finding.VersionScope(b.VersionScope), VersionIDs: b.VersionIDs,
			},
		}
		if p.Kind == finding.ProposalDecision {
			p.Decision.Justification = b.Justification
		} else {
			p.Justification = b.Justification
		}
		if b.ExpiresAt != nil {
			p.Decision.ExpiresAt = *b.ExpiresAt
		}
		d, err := svc.Propose(ctx, in.ID, p)
		if err != nil {
			return nil, findingErrorIn(err, "body")
		}
		return &FindingOutput{Body: findingDetailOut(&d)}, nil
	})

	huma.Register(api, huma.Operation{
		OperationID: "approve-proposal",
		Method:      http.MethodPost,
		Path:        "/proposals/{id}/approve",
		Summary:     "Approve a proposal",
		Description: "Applies a pending proposal. Nobody approves their own proposal; the approver must be allowed to apply the change under the policy in force (finding.triage, or finding.triage.approve within the champion limit). " +
			"The content is validated again: errors point at proposal.<field>. Returns the updated finding.",
		Tags:   tags,
		Errors: proposalErrors,
	}, func(ctx context.Context, in *IDPath) (*FindingOutput, error) {
		d, err := svc.Approve(ctx, in.ID)
		if err != nil {
			return nil, findingErrorIn(err, "proposal")
		}
		return &FindingOutput{Body: findingDetailOut(&d)}, nil
	})

	huma.Register(api, huma.Operation{
		OperationID:  "reject-proposal",
		Method:       http.MethodPost,
		Path:         "/proposals/{id}/reject",
		Summary:      "Reject a proposal",
		Description:  "Rejects a pending proposal with a reason; the finding stays unchanged. Requires the same rights as approving it. Returns the updated finding.",
		Tags:         tags,
		MaxBodyBytes: triageBodyLimit,
		Errors:       proposalErrors,
	}, func(ctx context.Context, in *RejectProposalInput) (*FindingOutput, error) {
		d, err := svc.Reject(ctx, in.ID, in.Body.Reason)
		if err != nil {
			return nil, findingErrorIn(err, "body")
		}
		return &FindingOutput{Body: findingDetailOut(&d)}, nil
	})

	huma.Register(api, huma.Operation{
		OperationID: "withdraw-proposal",
		Method:      http.MethodPost,
		Path:        "/proposals/{id}/withdraw",
		Summary:     "Withdraw a proposal",
		Description: "Withdraws one of the caller's pending proposals. Returns the updated finding.",
		Tags:        tags,
		Errors:      []int{http.StatusForbidden, http.StatusNotFound, http.StatusConflict},
	}, func(ctx context.Context, in *IDPath) (*FindingOutput, error) {
		d, err := svc.Withdraw(ctx, in.ID)
		if err != nil {
			return nil, findingError(err)
		}
		return &FindingOutput{Body: findingDetailOut(&d)}, nil
	})

	huma.Register(api, huma.Operation{
		OperationID: "list-proposals",
		Method:      http.MethodGet,
		Path:        "/proposals",
		Summary:     "List proposals",
		Description: "The proposal inbox, newest first: proposals to review or the caller's own. Each says whether the caller may approve, reject or withdraw it.",
		Tags:        tags,
		Errors:      listErrors,
	}, func(ctx context.Context, in *ListProposalsInput) (*ProposalListOutput, error) {
		page, err := svc.ListProposals(ctx, finding.ProposalListOptions{
			View: finding.ProposalView(in.View), Status: finding.ProposalStatus(in.Status), ProductIDs: in.ProductIDs,
			Limit: in.Limit, Cursor: in.Cursor,
		})
		if err != nil {
			return nil, findingError(err)
		}
		out := &ProposalListOutput{Body: ProposalList{Items: make([]Proposal, 0, len(page.Items)), NextCursor: page.NextCursor}}
		for i := range page.Items {
			out.Body.Items = append(out.Body.Items, proposalOut(&page.Items[i]))
		}
		return out, nil
	})
}
