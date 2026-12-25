package v1

import (
	"context"
	"net/http"
	"time"

	"github.com/danielgtaylor/huma/v2"

	"github.com/synt0x-lab/triagex/internal/finding"
)

// bulkBodyLimit bounds the request bodies of bulk actions: 500 items and a comment of
// 10,000 characters (four bytes each, plus JSON escaping).
const bulkBodyLimit = 192 * 1024

// BulkItem is a finding of a bulk action.
type BulkItem struct {
	ID       int64 `json:"id" minimum:"1"`
	Revision int   `json:"revision" minimum:"0" doc:"triage_revision of the finding the change is based on"`
}

// BulkDecideInput is the request of the bulk-decide-findings operation.
type BulkDecideInput struct {
	Body struct {
		Items         []BulkItem `json:"items" minItems:"1" maxItems:"500" nullable:"false"`
		State         string     `json:"state" enum:"confirmed,false_positive,risk_accepted,not_applicable" doc:"Duplicates are decided one at a time"`
		Justification string     `json:"justification,omitempty" maxLength:"4000" doc:"Required except for confirmed"`
		ExpiresAt     *time.Time `json:"expires_at,omitempty" doc:"Required for risk_accepted; must be within the policy's limit for each finding's severity (else that finding is invalid)"`
		Mode          string     `json:"mode" enum:"apply,propose,auto" doc:"apply: apply where the policy allows it, else forbidden; propose: propose for every finding; auto: apply where allowed, propose elsewhere"`
	}
}

// BulkAssignInput is the request of the bulk-assign-findings operation.
type BulkAssignInput struct {
	Body struct {
		Items  []BulkItem `json:"items" minItems:"1" maxItems:"500" nullable:"false"`
		UserID *int64     `json:"user_id" minimum:"1" required:"true" nullable:"true" doc:"The person to assign; null clears the assignee"`
	}
}

// BulkCommentInput is the request of the bulk-comment-findings operation.
type BulkCommentInput struct {
	Body struct {
		FindingIDs []int64 `json:"finding_ids" minItems:"1" maxItems:"500" nullable:"false"`
		Body       string  `json:"body" minLength:"1" maxLength:"10000" doc:"Plain text, added to every finding"`
	}
}

// BulkResult is the outcome of a bulk action for one finding.
type BulkResult struct {
	ID       int64  `json:"id"`
	Outcome  string `json:"outcome" enum:"applied,proposed,unchanged,forbidden,conflict,invalid,not_found"`
	Reason   string `json:"reason,omitempty" doc:"conflict: stale_revision, proposal_pending or limit_reached (the finding has the most comments allowed); invalid: why the change is invalid for this finding"`
	Field    string `json:"field,omitempty" doc:"invalid: the offending field"`
	Revision *int   `json:"revision,omitempty" doc:"conflict: the finding's current triage_revision"`
}

// BulkOutcomeCounts counts the outcomes of a bulk action.
type BulkOutcomeCounts struct {
	Applied   int `json:"applied"`
	Proposed  int `json:"proposed"`
	Unchanged int `json:"unchanged"`
	Forbidden int `json:"forbidden"`
	Conflict  int `json:"conflict"`
	Invalid   int `json:"invalid"`
	NotFound  int `json:"not_found"`
}

// BulkOutput returns the outcomes of a bulk action.
type BulkOutput struct {
	Body struct {
		Results []BulkResult      `json:"results" nullable:"false" doc:"One per finding, in request order"`
		Counts  BulkOutcomeCounts `json:"counts"`
	}
}

func bulkOut(results []finding.BulkResult) *BulkOutput {
	out := &BulkOutput{}
	out.Body.Results = make([]BulkResult, 0, len(results))
	c := &out.Body.Counts
	counters := map[finding.BulkOutcome]*int{
		finding.BulkApplied: &c.Applied, finding.BulkProposed: &c.Proposed, finding.BulkUnchanged: &c.Unchanged,
		finding.BulkForbidden: &c.Forbidden, finding.BulkConflict: &c.Conflict, finding.BulkInvalid: &c.Invalid,
		finding.BulkNotFound: &c.NotFound,
	}
	for _, r := range results {
		br := BulkResult{ID: r.ID, Outcome: string(r.Outcome), Reason: r.Reason, Field: r.Field}
		if r.Outcome == finding.BulkConflict {
			rev := r.Revision
			br.Revision = &rev
		}
		*counters[r.Outcome]++
		out.Body.Results = append(out.Body.Results, br)
	}
	return out
}

func bulkItems(in []BulkItem) []finding.BulkItem {
	out := make([]finding.BulkItem, len(in))
	for i, it := range in {
		out[i] = finding.BulkItem{ID: it.ID, Revision: it.Revision}
	}
	return out
}

func registerBulk(api huma.API, svc *finding.Service) {
	tags := []string{"Findings"}
	errs := []int{http.StatusUnprocessableEntity}
	const outcomes = " The request succeeds whatever the outcomes are; each finding is changed in its own transaction, exactly as by the single-finding operation."

	huma.Register(api, huma.Operation{
		OperationID:  "bulk-decide-findings",
		Method:       http.MethodPost,
		Path:         "/findings/bulk/decisions",
		Summary:      "Decide many findings",
		Description:  "Applies or proposes a decision for all versions of up to 500 findings, evaluated per finding (visibility, approval policy, revision, risk-acceptance limit)." + outcomes,
		Tags:         tags,
		MaxBodyBytes: bulkBodyLimit,
		Errors:       errs,
	}, func(ctx context.Context, in *BulkDecideInput) (*BulkOutput, error) {
		b := in.Body
		d := finding.BulkDecision{
			State: finding.TriageState(b.State), Justification: b.Justification, Mode: finding.BulkMode(b.Mode),
		}
		if b.ExpiresAt != nil {
			d.ExpiresAt = *b.ExpiresAt
		}
		results, err := svc.BulkDecide(ctx, bulkItems(b.Items), d)
		if err != nil {
			return nil, findingErrorIn(err, "body")
		}
		return bulkOut(results), nil
	})

	huma.Register(api, huma.Operation{
		OperationID:  "bulk-assign-findings",
		Method:       http.MethodPost,
		Path:         "/findings/bulk/assignee",
		Summary:      "Assign many findings",
		Description:  "Sets or clears the assignee of up to 500 findings (finding.assign on each; the person must be able to see each finding)." + outcomes,
		Tags:         tags,
		MaxBodyBytes: bulkBodyLimit,
		Errors:       errs,
	}, func(ctx context.Context, in *BulkAssignInput) (*BulkOutput, error) {
		var userID int64
		if in.Body.UserID != nil {
			userID = *in.Body.UserID
		}
		results, err := svc.BulkAssign(ctx, bulkItems(in.Body.Items), userID)
		if err != nil {
			return nil, findingErrorIn(err, "body")
		}
		return bulkOut(results), nil
	})

	huma.Register(api, huma.Operation{
		OperationID:  "bulk-comment-findings",
		Method:       http.MethodPost,
		Path:         "/findings/bulk/comments",
		Summary:      "Comment on many findings",
		Description:  "Adds the same plain-text comment to up to 500 findings (finding.comment on each)." + outcomes,
		Tags:         tags,
		MaxBodyBytes: bulkBodyLimit,
		Errors:       errs,
	}, func(ctx context.Context, in *BulkCommentInput) (*BulkOutput, error) {
		results, err := svc.BulkComment(ctx, in.Body.FindingIDs, in.Body.Body)
		if err != nil {
			return nil, findingErrorIn(err, "body")
		}
		return bulkOut(results), nil
	})
}
