package v1

import (
	"context"
	"errors"
	"net/http"
	"time"

	"github.com/danielgtaylor/huma/v2"

	"github.com/synt0x-lab/triagex/internal/assign"
	"github.com/synt0x-lab/triagex/internal/authz"
)

// assignmentBodyLimit bounds the request bodies of the assignment operations: 500
// rules with patterns of 512 characters.
const assignmentBodyLimit = 512 * 1024

// AssignmentRule is a rule of a product.
type AssignmentRule struct {
	ID         int64       `json:"id"`
	Position   int         `json:"position" doc:"1-based; the first matching rule whose assignee may be assigned wins"`
	Pattern    string      `json:"pattern"`
	Asset      *AssetRef   `json:"asset,omitempty" doc:"The asset the rule is limited to; absent for every asset of the product"`
	Assignee   FindingUser `json:"assignee"`
	Assignable bool        `json:"assignable" doc:"false when the assignee is disabled or cannot see the product's findings: the rule is skipped"`
}

// AssetCodeowners is the current CODEOWNERS file of an asset.
type AssetCodeowners struct {
	Asset        AssetRef  `json:"asset"`
	ScanID       int64     `json:"scan_id,omitempty" doc:"The scan that brought it; absent once the scan is deleted"`
	UploadedAt   time.Time `json:"uploaded_at"`
	Lines        int       `json:"lines" doc:"Valid rules of the file"`
	InvalidLines int       `json:"invalid_lines" doc:"Lines skipped as invalid"`
}

// AssignmentRun is the last application of a product's rules.
type AssignmentRun struct {
	State       string         `json:"state" enum:"queued,running,done,failed"`
	RequestedBy *FindingUser   `json:"requested_by,omitempty"`
	RequestedAt time.Time      `json:"requested_at"`
	FinishedAt  *time.Time     `json:"finished_at,omitempty"`
	Examined    int            `json:"examined" doc:"Open findings without an assignee that were examined"`
	Assigned    int            `json:"assigned"`
	Skipped     map[string]int `json:"skipped_owners" nullable:"false" doc:"Skipped owners and rule assignees by reason (team, unknown, not_assignable)"`
	Unresolved  []string       `json:"unresolved_owners" nullable:"false" doc:"Up to 20 skipped CODEOWNERS owners as written"`
}

// AssignmentRules are the rules of a product, the CODEOWNERS files of its assets and
// the last application of the rules.
type AssignmentRules struct {
	Rules      []AssignmentRule  `json:"rules" nullable:"false"`
	Codeowners []AssetCodeowners `json:"codeowners" nullable:"false"`
	LastRun    *AssignmentRun    `json:"last_run,omitempty"`
}

// AssignmentRulesOutput returns the rules of a product.
type AssignmentRulesOutput struct {
	Body AssignmentRules
}

func skippedOut(m map[assign.SkipReason]int) map[string]int {
	out := make(map[string]int, len(m))
	for k, v := range m {
		out[string(k)] = v
	}
	return out
}

func assignmentRulesOut(pr assign.ProductRules) *AssignmentRulesOutput {
	out := &AssignmentRulesOutput{Body: AssignmentRules{
		Rules: make([]AssignmentRule, 0, len(pr.Rules)), Codeowners: make([]AssetCodeowners, 0, len(pr.Codeowners)),
	}}
	for i := range pr.Rules {
		r := &pr.Rules[i]
		rule := AssignmentRule{
			ID: r.ID, Position: r.Position, Pattern: r.Pattern, Assignee: *findingUserOut(&r.Assignee), Assignable: r.Assignable,
		}
		if r.Asset != nil {
			rule.Asset = &AssetRef{ID: r.Asset.ID, Type: r.Asset.Type, Name: r.Asset.Name}
		}
		out.Body.Rules = append(out.Body.Rules, rule)
	}
	for _, c := range pr.Codeowners {
		out.Body.Codeowners = append(out.Body.Codeowners, AssetCodeowners{
			Asset:  AssetRef{ID: c.Asset.ID, Type: c.Asset.Type, Name: c.Asset.Name},
			ScanID: c.ScanID, UploadedAt: c.UploadedAt, Lines: c.Lines, InvalidLines: c.InvalidLines,
		})
	}
	if r := pr.LastRun; r != nil {
		out.Body.LastRun = &AssignmentRun{
			State: r.State, RequestedBy: findingUserOut(r.RequestedBy), RequestedAt: r.RequestedAt, FinishedAt: r.FinishedAt,
			Examined: r.Examined, Assigned: r.Assigned, Skipped: skippedOut(r.Summary.SkippedOwners),
			Unresolved: append([]string{}, r.Summary.Unresolved...),
		}
	}
	return out
}

// PutAssignmentRulesInput is the request of put-assignment-rules.
type PutAssignmentRulesInput struct {
	IDPath
	Body struct {
		Rules []AssignmentRuleBody `json:"rules" maxItems:"500" nullable:"false" doc:"The rules in order; replaces the product's rules"`
	}
}

// AssignmentRuleBody is a rule to store.
type AssignmentRuleBody struct {
	Pattern    string `json:"pattern" minLength:"1" maxLength:"512" doc:"A CODEOWNERS path pattern (e.g. /services/payments/, *.tf, docs/**) or package:<glob> (e.g. package:pkg:npm/lodash, package:openssl*)"`
	AssetID    int64  `json:"asset_id,omitempty" minimum:"0" doc:"Limits the rule to an asset of the product; 0 or absent for every asset"`
	AssigneeID int64  `json:"assignee_id" minimum:"1" doc:"An active person who can see the product's findings"`
}

// TestAssignmentRulesInput is the request of test-assignment-rules.
type TestAssignmentRulesInput struct {
	IDPath
	Body struct {
		AssetID     int64  `json:"asset_id,omitempty" minimum:"0" doc:"The asset whose rules and CODEOWNERS file apply; absent for the product's rules for every asset"`
		Path        string `json:"path,omitempty" maxLength:"1024"`
		PackageName string `json:"package_name,omitempty" maxLength:"1024"`
		PackageURL  string `json:"package_url,omitempty" maxLength:"1024"`
	}
}

// AssignmentTried is an owner or rule assignee that the decision skipped.
type AssignmentTried struct {
	Source   string       `json:"source" enum:"product,codeowners"`
	Position int          `json:"position" doc:"The rule's position or the CODEOWNERS line"`
	Owner    string       `json:"owner,omitempty" doc:"The CODEOWNERS owner as written"`
	User     *FindingUser `json:"user,omitempty" doc:"The person, when one was found"`
	Reason   string       `json:"reason" enum:"team,unknown,not_assignable"`
}

// AssignmentTestOutput is the decision for a test location.
type AssignmentTestOutput struct {
	Body struct {
		Source   string            `json:"source" enum:"product,codeowners,none"`
		Position int               `json:"position,omitempty" doc:"The deciding rule's position or CODEOWNERS line"`
		Pattern  string            `json:"pattern,omitempty"`
		Assignee *FindingUser      `json:"assignee,omitempty"`
		Skipped  []AssignmentTried `json:"skipped" nullable:"false"`
	}
}

// AssetCodeownersPath names an asset of a product.
type AssetCodeownersPath struct {
	ID      int64 `path:"id" minimum:"1"`
	AssetID int64 `path:"assetId" minimum:"1"`
}

var assignmentConflictMessages = map[string]string{
	assign.ReasonArchived:     "The product or its team is archived.",
	assign.ReasonApplyRunning: "The rules of the product are being applied already.",
}

func assignmentError(err error) error {
	var (
		ve *assign.ValidationError
		ce *assign.ConflictError
	)
	switch {
	case err == nil:
		return nil
	case errors.Is(err, assign.ErrNotFound):
		return huma.Error404NotFound("Not found.")
	case errors.Is(err, authz.ErrForbidden):
		return huma.Error403Forbidden("You are not allowed to perform this action.")
	case errors.Is(err, authz.ErrUnauthenticated):
		return huma.Error401Unauthorized("Authentication required.")
	case errors.As(err, &ve):
		return invalid(ve.Field, ve.Reason)
	case errors.As(err, &ce):
		return huma.Error409Conflict(assignmentConflictMessages[ce.Reason],
			&huma.ErrorDetail{Message: ce.Reason, Value: map[string]any{"reason": ce.Reason}})
	default:
		return err
	}
}

func registerAssignment(api huma.API, svc *assign.Service) {
	tags := []string{"Products"}

	huma.Register(api, huma.Operation{
		OperationID: "get-assignment-rules",
		Method:      http.MethodGet,
		Path:        "/products/{id}/assignment-rules",
		Summary:     "Get the assignment rules of a product",
		Description: "The ordered rules, the CODEOWNERS files of the product's assets and the last application of the rules (catalog.view).",
		Tags:        tags,
		Errors:      []int{http.StatusNotFound},
	}, func(ctx context.Context, in *IDPath) (*AssignmentRulesOutput, error) {
		pr, err := svc.Rules(ctx, in.ID)
		if err != nil {
			return nil, assignmentError(err)
		}
		return assignmentRulesOut(pr), nil
	})

	huma.Register(api, huma.Operation{
		OperationID:  "put-assignment-rules",
		Method:       http.MethodPut,
		Path:         "/products/{id}/assignment-rules",
		Summary:      "Replace the assignment rules of a product",
		Description:  "Rules assign new findings without an assignee when scans are imported: the first matching rule whose person may be assigned, then the asset's CODEOWNERS file. They never replace an assignee. Requires catalog.manage on the product; audited. 409 archived.",
		Tags:         tags,
		MaxBodyBytes: assignmentBodyLimit,
		Errors:       []int{http.StatusForbidden, http.StatusNotFound, http.StatusConflict, http.StatusUnprocessableEntity},
	}, func(ctx context.Context, in *PutAssignmentRulesInput) (*AssignmentRulesOutput, error) {
		rules := make([]assign.RuleInput, 0, len(in.Body.Rules))
		for _, r := range in.Body.Rules {
			rules = append(rules, assign.RuleInput{Pattern: r.Pattern, AssetID: r.AssetID, AssigneeID: r.AssigneeID})
		}
		pr, err := svc.PutRules(ctx, in.ID, rules)
		if err != nil {
			return nil, assignmentError(err)
		}
		return assignmentRulesOut(pr), nil
	})

	huma.Register(api, huma.Operation{
		OperationID:  "test-assignment-rules",
		Method:       http.MethodPost,
		Path:         "/products/{id}/assignment-rules/test",
		Summary:      "Test the assignment rules of a product",
		Description:  "Which rule or CODEOWNERS line would assign a finding at the path or of the package, and to whom, decided exactly like an import; also the owners it skipped. Requires catalog.manage on the product.",
		Tags:         tags,
		MaxBodyBytes: 8 * 1024,
		Errors:       []int{http.StatusForbidden, http.StatusNotFound, http.StatusUnprocessableEntity},
	}, func(ctx context.Context, in *TestAssignmentRulesInput) (*AssignmentTestOutput, error) {
		b := in.Body
		res, err := svc.Test(ctx, in.ID, assign.TestInput{AssetID: b.AssetID, Path: b.Path, PackageName: b.PackageName, PackageURL: b.PackageURL})
		if err != nil {
			return nil, assignmentError(err)
		}
		out := &AssignmentTestOutput{}
		out.Body.Source = "none"
		if res.Decision.UserID != 0 {
			out.Body.Source, out.Body.Position, out.Body.Pattern = res.Decision.Source, res.Decision.Position, res.Decision.Pattern
			out.Body.Assignee = findingUserOut(res.Assignee)
		}
		out.Body.Skipped = make([]AssignmentTried, 0, len(res.Skipped))
		for _, t := range res.Skipped {
			tried := AssignmentTried{Source: t.Source, Position: t.Position, Owner: t.Owner, Reason: string(t.Reason)}
			if u, ok := res.Users[t.UserID]; ok {
				tried.User = findingUserOut(&u)
			}
			out.Body.Skipped = append(out.Body.Skipped, tried)
		}
		return out, nil
	})

	huma.Register(api, huma.Operation{
		OperationID:   "apply-assignment-rules",
		Method:        http.MethodPost,
		Path:          "/products/{id}/assignment-rules/apply",
		Summary:       "Apply the assignment rules to unassigned findings",
		Description:   "Queues a job that assigns the product's open findings without an assignee by the rules; findings with an assignee are never changed. The result is the rules with the queued run. Requires catalog.manage on the product; audited. 409 apply_running or archived.",
		Tags:          tags,
		DefaultStatus: http.StatusAccepted,
		Errors:        []int{http.StatusForbidden, http.StatusNotFound, http.StatusConflict},
	}, func(ctx context.Context, in *IDPath) (*AssignmentRulesOutput, error) {
		pr, err := svc.Apply(ctx, in.ID)
		if err != nil {
			return nil, assignmentError(err)
		}
		return assignmentRulesOut(pr), nil
	})

	huma.Register(api, huma.Operation{
		OperationID: "list-rule-assignable-users",
		Method:      http.MethodGet,
		Path:        "/products/{id}/assignment-rules/assignable-users",
		Summary:     "List people that rules of the product may assign",
		Description: "Active people who can see the product's findings, up to 20 (catalog.manage).",
		Tags:        tags,
		Errors:      []int{http.StatusForbidden, http.StatusNotFound},
	}, func(ctx context.Context, in *AssignableUsersInput) (*AssignableUsersOutput, error) {
		users, err := svc.AssignableUsers(ctx, in.ID, in.Q, 20)
		if err != nil {
			return nil, assignmentError(err)
		}
		out := &AssignableUsersOutput{}
		out.Body.Items = make([]FindingUser, 0, len(users))
		for i := range users {
			out.Body.Items = append(out.Body.Items, *findingUserOut(&users[i]))
		}
		return out, nil
	})

	huma.Register(api, huma.Operation{
		OperationID:   "delete-asset-codeowners",
		Method:        http.MethodDelete,
		Path:          "/products/{id}/codeowners/{assetId}",
		Summary:       "Forget the CODEOWNERS file of an asset",
		Description:   "The next scan of the asset with a CODEOWNERS file brings one again. Requires catalog.manage on the product; audited.",
		Tags:          tags,
		DefaultStatus: http.StatusNoContent,
		Errors:        []int{http.StatusForbidden, http.StatusNotFound},
	}, func(ctx context.Context, in *AssetCodeownersPath) (*struct{}, error) {
		return nil, assignmentError(svc.DeleteCodeowners(ctx, in.ID, in.AssetID))
	})
}
