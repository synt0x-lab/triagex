package v1

import (
	"context"
	"errors"
	"net/http"
	"time"

	"github.com/danielgtaylor/huma/v2"

	"github.com/synt0x-lab/triagex/internal/authz"
	"github.com/synt0x-lab/triagex/internal/jira"
)

// jiraBodyLimit bounds the request bodies of the Jira operations: a connection with
// a token of 1,024 characters, or 100 finding IDs and a summary.
const jiraBodyLimit = 16 * 1024

// JiraConnection is a Jira site. The token is never returned.
type JiraConnection struct {
	ID                  int64      `json:"id"`
	Name                string     `json:"name"`
	BaseURL             string     `json:"base_url" example:"https://example.atlassian.net"`
	Kind                string     `json:"kind" enum:"cloud,data_center"`
	AccountEmail        string     `json:"account_email" doc:"Jira Cloud: the account's e-mail address; empty for Data Center"`
	IncludeDescriptions bool       `json:"include_descriptions" doc:"Issues include the scanners' descriptions and remediation texts"`
	Enabled             bool       `json:"enabled"`
	AccountName         string     `json:"account_name" doc:"The account's display name at the last successful connection test; empty before one"`
	LastSyncAt          *time.Time `json:"last_sync_at,omitempty" doc:"When the last synchronization finished without a connection error"`
	LastError           string     `json:"last_error" doc:"The last failure of a test or synchronization, without Jira's response; empty after a success"`
	LastErrorAt         *time.Time `json:"last_error_at,omitempty"`
	CreatedAt           time.Time  `json:"created_at"`
	UpdatedAt           time.Time  `json:"updated_at"`
}

func jiraConnectionOut(c jira.Connection) JiraConnection {
	return JiraConnection{
		ID: c.ID, Name: c.Name, BaseURL: c.BaseURL, Kind: string(c.Kind), AccountEmail: c.AccountEmail,
		IncludeDescriptions: c.IncludeDescriptions, Enabled: c.Enabled, AccountName: c.AccountName,
		LastSyncAt: timePtr(c.LastSyncAt), LastError: c.LastError, LastErrorAt: timePtr(c.LastErrorAt),
		CreatedAt: c.CreatedAt, UpdatedAt: c.UpdatedAt,
	}
}

func timePtr(t time.Time) *time.Time {
	if t.IsZero() {
		return nil
	}
	return &t
}

// JiraConnectionBody creates or changes a connection.
type JiraConnectionBody struct {
	Name         string `json:"name" minLength:"1" maxLength:"100"`
	BaseURL      string `json:"base_url" minLength:"1" maxLength:"500" doc:"https URL of the site, e.g. https://example.atlassian.net or https://jira.example.com/jira. Internal addresses need integrations.allowed_networks in the server's configuration"`
	Kind         string `json:"kind" enum:"cloud,data_center"`
	AccountEmail string `json:"account_email,omitempty" maxLength:"254" doc:"Required for Jira Cloud"`
	Token        string `json:"token,omitempty" maxLength:"1024" doc:"API token (Cloud) or personal access token (Data Center); write-only. Required on create, and on update when base_url, kind or account_email changes; omitted on update, the stored token is kept"`
	// Defaults are documented rather than declared (see the huma default gotcha).
	IncludeDescriptions bool `json:"include_descriptions,omitempty" doc:"Include the scanners' descriptions and remediation texts in issues. Default false: a Jira site may be a third party"`
	Enabled             bool `json:"enabled" doc:"Disabled connections create no issues and are not synchronized"`
}

func (b *JiraConnectionBody) input() jira.ConnectionInput {
	return jira.ConnectionInput{
		Name: b.Name, BaseURL: b.BaseURL, Kind: jira.Kind(b.Kind), AccountEmail: b.AccountEmail, Token: b.Token,
		IncludeDescriptions: b.IncludeDescriptions, Enabled: b.Enabled,
	}
}

// JiraConnectionInput is the request of create-jira-connection.
type JiraConnectionInput struct {
	Body JiraConnectionBody
}

// UpdateJiraConnectionInput is the request of update-jira-connection.
type UpdateJiraConnectionInput struct {
	IDPath
	Body JiraConnectionBody
}

// JiraConnectionOutput returns a connection.
type JiraConnectionOutput struct {
	Body JiraConnection
}

// JiraConnectionListOutput returns the connections.
type JiraConnectionListOutput struct {
	Body struct {
		Items []JiraConnection `json:"items" nullable:"false"`
	}
}

// JiraMapping is the Jira project of a product.
type JiraMapping struct {
	ConnectionID      int64     `json:"connection_id"`
	ConnectionName    string    `json:"connection_name"`
	ConnectionKind    string    `json:"connection_kind" enum:"cloud,data_center"`
	ConnectionEnabled bool      `json:"connection_enabled"`
	ProjectKey        string    `json:"project_key" example:"SEC"`
	ProjectName       string    `json:"project_name"`
	IssueTypeID       string    `json:"issue_type_id"`
	IssueTypeName     string    `json:"issue_type_name"`
	DoneStatus        string    `json:"done_status" doc:"Status issues are moved to when all their findings are mitigated; empty: a comment only"`
	UpdatedAt         time.Time `json:"updated_at"`
}

// JiraConnectionRef is a connection as product managers see it.
type JiraConnectionRef struct {
	ID   int64  `json:"id"`
	Name string `json:"name"`
	Kind string `json:"kind" enum:"cloud,data_center"`
}

// ProductJiraOutput returns the Jira configuration of a product.
type ProductJiraOutput struct {
	Body struct {
		Mapping     *JiraMapping        `json:"mapping,omitempty" doc:"Absent while the product is not mapped"`
		Connections []JiraConnectionRef `json:"connections" nullable:"false" doc:"Enabled connections to map the product to; empty unless the caller manages the product"`
	}
}

func productJiraOut(pj jira.ProductJira) *ProductJiraOutput {
	out := &ProductJiraOutput{}
	if m := pj.Mapping; m != nil {
		out.Body.Mapping = &JiraMapping{
			ConnectionID: m.ConnectionID, ConnectionName: m.ConnectionName, ConnectionKind: string(m.ConnectionKind),
			ConnectionEnabled: m.ConnectionEnabled, ProjectKey: m.ProjectKey, ProjectName: m.ProjectName,
			IssueTypeID: m.IssueTypeID, IssueTypeName: m.IssueTypeName, DoneStatus: m.DoneStatus, UpdatedAt: m.UpdatedAt,
		}
	}
	out.Body.Connections = make([]JiraConnectionRef, 0, len(pj.Connections))
	for _, c := range pj.Connections {
		out.Body.Connections = append(out.Body.Connections, JiraConnectionRef{ID: c.ID, Name: c.Name, Kind: string(c.Kind)})
	}
	return out
}

// PutProductJiraInput is the request of put-product-jira.
type PutProductJiraInput struct {
	IDPath
	Body struct {
		ConnectionID int64  `json:"connection_id" minimum:"1"`
		ProjectKey   string `json:"project_key" minLength:"1" maxLength:"64"`
		IssueTypeID  string `json:"issue_type_id" minLength:"1" maxLength:"32"`
		DoneStatus   string `json:"done_status,omitempty" maxLength:"255" doc:"A status of the issue type's workflow, or empty for a comment only"`
	}
}

// JiraProjectsInput is the request of list-product-jira-projects.
type JiraProjectsInput struct {
	IDPath
	ConnectionID int64 `query:"connection_id" minimum:"1" required:"true"`
}

// JiraProjectsOutput returns Jira projects.
type JiraProjectsOutput struct {
	Body struct {
		Items []JiraProject `json:"items" nullable:"false"`
	}
}

// JiraProject is a Jira project.
type JiraProject struct {
	Key  string `json:"key"`
	Name string `json:"name"`
}

// JiraIssueTypesInput is the request of list-product-jira-issue-types.
type JiraIssueTypesInput struct {
	IDPath
	Project      string `path:"project" maxLength:"64"`
	ConnectionID int64  `query:"connection_id" minimum:"1" required:"true"`
}

// JiraIssueType is an issue type with the statuses of its workflow.
type JiraIssueType struct {
	ID       string   `json:"id"`
	Name     string   `json:"name"`
	Statuses []string `json:"statuses" nullable:"false"`
}

// JiraIssueTypesOutput returns issue types.
type JiraIssueTypesOutput struct {
	Body struct {
		Items []JiraIssueType `json:"items" nullable:"false"`
	}
}

// CreateJiraIssuesInput is the request of create-jira-issues.
type CreateJiraIssuesInput struct {
	Body struct {
		FindingIDs []int64 `json:"finding_ids" minItems:"1" maxItems:"100" nullable:"false"`
		Grouped    bool    `json:"grouped,omitempty" doc:"One issue for all findings (of one product) instead of one per finding"`
		Summary    string  `json:"summary,omitempty" maxLength:"255" doc:"The summary of the one issue; required with grouped, not allowed without"`
	}
}

// JiraIssueResult is what happened to one finding of create-jira-issues.
type JiraIssueResult struct {
	FindingID int64  `json:"finding_id"`
	Outcome   string `json:"outcome" enum:"queued,exists,forbidden,not_found,conflict,not_mapped,connection_disabled"`
	Reason    string `json:"reason,omitempty" doc:"conflict: archived"`
	IssueID   int64  `json:"issue_id,omitempty" doc:"queued: the requested issue; exists: the finding's issue"`
	IssueKey  string `json:"issue_key,omitempty" doc:"exists: the key of the existing issue, once created"`
}

// CreateJiraIssuesOutput returns the outcomes of create-jira-issues.
type CreateJiraIssuesOutput struct {
	Body struct {
		Results []JiraIssueResult `json:"results" nullable:"false" doc:"One per finding, in request order"`
	}
}

// JiraIssue is a Jira issue linked to a finding.
type JiraIssue struct {
	ID             int64      `json:"id"`
	ConnectionID   int64      `json:"connection_id"`
	ConnectionName string     `json:"connection_name"`
	State          string     `json:"state" enum:"pending,created,failed" doc:"pending: a job creates it; failed: the job gave up (see last_error); link the issue that Jira may have created, or unlink to request it again"`
	Grouped        bool       `json:"grouped" doc:"One issue for several findings"`
	FindingCount   int        `json:"finding_count"`
	Summary        string     `json:"summary" doc:"The summary of a grouped issue"`
	Key            string     `json:"key" doc:"Empty until created"`
	URL            string     `json:"url" doc:"Opens the issue in Jira; empty until created"`
	Status         string     `json:"status" doc:"Jira's status, as of synced_at; shown, never applied to the finding"`
	StatusCategory string     `json:"status_category" enum:"todo,in_progress,done,"`
	Assignee       string     `json:"assignee"`
	Resolution     string     `json:"resolution"`
	Missing        bool       `json:"missing" doc:"Jira no longer finds the issue"`
	ReportedState  string     `json:"reported_state" enum:"open,mitigated" doc:"What TriageX last told Jira"`
	SyncedAt       *time.Time `json:"synced_at,omitempty"`
	LastError      string     `json:"last_error" doc:"The last failed write to Jira, without Jira's response"`
	LastErrorAt    *time.Time `json:"last_error_at,omitempty"`
	SyncError      string     `json:"sync_error" doc:"Why the last synchronization could not read the issue; cleared by the next successful read"`
	SyncErrorAt    *time.Time `json:"sync_error_at,omitempty"`
	CreatedAt      time.Time  `json:"created_at"`
	CreatedBy      string     `json:"created_by" doc:"Display name of the person who requested the issue"`
}

// JiraIssuesOutput returns the issues of a finding.
type JiraIssuesOutput struct {
	Body struct {
		Items []JiraIssue `json:"items" nullable:"false"`
	}
}

// LinkJiraIssueInput is the request of link-finding-jira-issue: an existing Jira
// issue linked to a finding by its key.
type LinkJiraIssueInput struct {
	IDPath
	Body struct {
		Key string `json:"key" minLength:"3" maxLength:"64" example:"SEC-123" doc:"The key of an issue in the Jira project of the finding's product"`
	}
}

// UnlinkJiraIssueInput is the request of unlink-finding-jira-issue.
type UnlinkJiraIssueInput struct {
	IDPath
	IssueID int64 `path:"issueId" minimum:"1"`
}

// jiraConflictMessages explain the conflict reasons of the Jira operations.
var jiraConflictMessages = map[string]string{
	jira.ReasonNameTaken:          "Another connection has this name.",
	jira.ReasonConnectionInUse:    "Products or issues use this connection; disable it instead.",
	jira.ReasonConnectionDisabled: "The Jira connection is disabled.",
	jira.ReasonNotMapped:          "The product is not mapped to a Jira project.",
	jira.ReasonArchived:           "The product is archived.",
	jira.ReasonAlreadyLinked:      "A finding is linked to an issue of this connection already.",
	jira.ReasonTokenRequired:      "Changing the URL, kind or account needs the token again.",
}

// jiraError maps the errors of the Jira service.
func jiraError(err error) error {
	var (
		ve *jira.ValidationError
		ce *jira.ConflictError
		re *jira.RemoteError
		ge *jira.GroupError
	)
	switch {
	case err == nil:
		return nil
	case errors.Is(err, jira.ErrNotFound):
		return huma.Error404NotFound("Not found.")
	case errors.Is(err, authz.ErrForbidden):
		return huma.Error403Forbidden("You are not allowed to perform this action.")
	case errors.Is(err, authz.ErrUnauthenticated):
		return huma.Error401Unauthorized("Authentication required.")
	case errors.As(err, &ve):
		return invalid(ve.Field, ve.Reason)
	case errors.As(err, &ce):
		msg := jiraConflictMessages[ce.Reason]
		value := map[string]any{"reason": ce.Reason}
		if ce.IssueKey != "" {
			value["issue_key"] = ce.IssueKey
		}
		return huma.Error409Conflict(msg, &huma.ErrorDetail{Message: ce.Reason, Value: value})
	case errors.As(err, &ge):
		return groupError(ge.Result)
	case errors.As(err, &re):
		value := map[string]any{"reason": "jira_unavailable", "remote": re.Reason}
		if len(re.Fields) > 0 {
			value["fields"] = re.Fields
		}
		return huma.NewError(http.StatusBadGateway, "The request to Jira failed.",
			&huma.ErrorDetail{Message: re.Reason, Value: value})
	default:
		return err
	}
}

// groupError is the problem of a grouped request that one finding fails.
func groupError(r jira.TicketResult) error {
	detail := &huma.ErrorDetail{Location: "body.finding_ids", Message: string(r.Outcome), Value: map[string]any{
		"reason": string(r.Outcome), "finding_id": r.FindingID,
	}}
	switch r.Outcome {
	case jira.OutcomeNotFound:
		return huma.Error404NotFound("A finding was not found.", detail)
	case jira.OutcomeForbidden:
		return huma.Error403Forbidden("You are not allowed to create issues for a finding.", detail)
	case jira.OutcomeConflict:
		detail.Value = map[string]any{"reason": r.Reason, "finding_id": r.FindingID}
		return huma.Error409Conflict(jiraConflictMessages[r.Reason], detail)
	default:
		return huma.Error409Conflict("A finding cannot be linked to a Jira issue.", detail)
	}
}

func registerJira(api huma.API, svc *jira.Service) {
	settings := []string{"Settings"}

	huma.Register(api, huma.Operation{
		OperationID: "list-jira-connections",
		Method:      http.MethodGet,
		Path:        "/settings/jira-connections",
		Summary:     "List Jira connections",
		Description: "Requires integration.manage in the global scope (instance administrators). Tokens are never returned.",
		Tags:        settings,
		Errors:      []int{http.StatusForbidden},
	}, func(ctx context.Context, _ *struct{}) (*JiraConnectionListOutput, error) {
		cs, err := svc.ListConnections(ctx)
		if err != nil {
			return nil, jiraError(err)
		}
		out := &JiraConnectionListOutput{}
		out.Body.Items = make([]JiraConnection, 0, len(cs))
		for i := range cs {
			out.Body.Items = append(out.Body.Items, jiraConnectionOut(cs[i]))
		}
		return out, nil
	})

	huma.Register(api, huma.Operation{
		OperationID:   "create-jira-connection",
		Method:        http.MethodPost,
		Path:          "/settings/jira-connections",
		Summary:       "Create a Jira connection",
		Description:   "A Jira Cloud site (e-mail address and API token) or Data Center (personal access token) with one technical account. The token is encrypted with the secrets key ring and never returned. Requires integration.manage in the global scope; audited. 409 name_taken.",
		Tags:          settings,
		MaxBodyBytes:  jiraBodyLimit,
		DefaultStatus: http.StatusCreated,
		Errors:        []int{http.StatusForbidden, http.StatusConflict, http.StatusUnprocessableEntity},
	}, func(ctx context.Context, in *JiraConnectionInput) (*JiraConnectionOutput, error) {
		c, err := svc.CreateConnection(ctx, in.Body.input())
		if err != nil {
			return nil, jiraError(err)
		}
		return &JiraConnectionOutput{Body: jiraConnectionOut(c)}, nil
	})

	huma.Register(api, huma.Operation{
		OperationID: "get-jira-connection",
		Method:      http.MethodGet,
		Path:        "/settings/jira-connections/{id}",
		Summary:     "Get a Jira connection",
		Description: "Requires integration.manage in the global scope.",
		Tags:        settings,
		Errors:      []int{http.StatusForbidden, http.StatusNotFound},
	}, func(ctx context.Context, in *IDPath) (*JiraConnectionOutput, error) {
		c, err := svc.Connection(ctx, in.ID)
		if err != nil {
			return nil, jiraError(err)
		}
		return &JiraConnectionOutput{Body: jiraConnectionOut(c)}, nil
	})

	huma.Register(api, huma.Operation{
		OperationID:  "update-jira-connection",
		Method:       http.MethodPut,
		Path:         "/settings/jira-connections/{id}",
		Summary:      "Change a Jira connection",
		Description:  "Replaces the connection's settings. The stored token is kept when token is omitted, unless base_url, kind or account_email changes (409 token_required): a token is only ever sent where it was entered for. Requires integration.manage in the global scope; audited. 409 name_taken.",
		Tags:         settings,
		MaxBodyBytes: jiraBodyLimit,
		Errors:       []int{http.StatusForbidden, http.StatusNotFound, http.StatusConflict, http.StatusUnprocessableEntity},
	}, func(ctx context.Context, in *UpdateJiraConnectionInput) (*JiraConnectionOutput, error) {
		c, err := svc.UpdateConnection(ctx, in.ID, in.Body.input())
		if err != nil {
			return nil, jiraError(err)
		}
		return &JiraConnectionOutput{Body: jiraConnectionOut(c)}, nil
	})

	huma.Register(api, huma.Operation{
		OperationID:   "delete-jira-connection",
		Method:        http.MethodDelete,
		Path:          "/settings/jira-connections/{id}",
		Summary:       "Delete a Jira connection",
		Description:   "Only a connection that no product mapping and no issue uses (else 409 connection_in_use: disable it instead). Requires integration.manage in the global scope; audited.",
		Tags:          settings,
		DefaultStatus: http.StatusNoContent,
		Errors:        []int{http.StatusForbidden, http.StatusNotFound, http.StatusConflict},
	}, func(ctx context.Context, in *IDPath) (*struct{}, error) {
		return nil, jiraError(svc.DeleteConnection(ctx, in.ID))
	})

	huma.Register(api, huma.Operation{
		OperationID: "test-jira-connection",
		Method:      http.MethodPost,
		Path:        "/settings/jira-connections/{id}/test",
		Summary:     "Test a Jira connection",
		Description: "Asks Jira who the token belongs to and stores the account's display name, or the failure. A failure is 502 with reason jira_unavailable and a classification in remote (refused_by_policy, dns, connect, tls, timeout, redirect, unauthorized, forbidden, not_found, rate_limited, rejected, server_error, invalid_response, token_unreadable); Jira's response is never passed on. Requires integration.manage in the global scope.",
		Tags:        settings,
		Errors:      []int{http.StatusForbidden, http.StatusNotFound, http.StatusBadGateway},
	}, func(ctx context.Context, in *IDPath) (*JiraConnectionOutput, error) {
		c, err := svc.TestConnection(ctx, in.ID)
		if err != nil {
			return nil, jiraError(err)
		}
		return &JiraConnectionOutput{Body: jiraConnectionOut(c)}, nil
	})

	products := []string{"Products"}

	huma.Register(api, huma.Operation{
		OperationID: "get-product-jira",
		Method:      http.MethodGet,
		Path:        "/products/{id}/jira",
		Summary:     "Get the Jira project of a product",
		Description: "The product's mapping to a Jira project and issue type (catalog.view), and for those who manage the product (catalog.manage) the enabled connections to choose from.",
		Tags:        products,
		Errors:      []int{http.StatusNotFound},
	}, func(ctx context.Context, in *IDPath) (*ProductJiraOutput, error) {
		pj, err := svc.ProductJira(ctx, in.ID)
		if err != nil {
			return nil, jiraError(err)
		}
		return productJiraOut(pj), nil
	})

	huma.Register(api, huma.Operation{
		OperationID:  "put-product-jira",
		Method:       http.MethodPut,
		Path:         "/products/{id}/jira",
		Summary:      "Map a product to a Jira project",
		Description:  "Issues of the product's findings are created in the project with the issue type; with done_status, issues move there when all their findings are mitigated. The project, issue type and status are checked with Jira (502 when it cannot be asked). Requires catalog.manage on the product; audited. 409 archived or connection_disabled.",
		Tags:         products,
		MaxBodyBytes: jiraBodyLimit,
		Errors:       []int{http.StatusForbidden, http.StatusNotFound, http.StatusConflict, http.StatusUnprocessableEntity, http.StatusBadGateway},
	}, func(ctx context.Context, in *PutProductJiraInput) (*ProductJiraOutput, error) {
		b := in.Body
		pj, err := svc.PutMapping(ctx, in.ID, jira.MappingInput{
			ConnectionID: b.ConnectionID, ProjectKey: b.ProjectKey, IssueTypeID: b.IssueTypeID, DoneStatus: b.DoneStatus,
		})
		if err != nil {
			return nil, jiraError(err)
		}
		return productJiraOut(pj), nil
	})

	huma.Register(api, huma.Operation{
		OperationID:   "delete-product-jira",
		Method:        http.MethodDelete,
		Path:          "/products/{id}/jira",
		Summary:       "Remove the Jira project of a product",
		Description:   "New issues can no longer be created; existing ones stay linked and synchronized. Requires catalog.manage on the product; audited.",
		Tags:          products,
		DefaultStatus: http.StatusNoContent,
		Errors:        []int{http.StatusForbidden, http.StatusNotFound, http.StatusConflict},
	}, func(ctx context.Context, in *IDPath) (*struct{}, error) {
		return nil, jiraError(svc.DeleteMapping(ctx, in.ID))
	})

	huma.Register(api, huma.Operation{
		OperationID: "list-product-jira-projects",
		Method:      http.MethodGet,
		Path:        "/products/{id}/jira/projects",
		Summary:     "List the Jira projects of a connection",
		Description: "The projects (at most 1,000) that the connection's account can see, asked from Jira while the caller waits, for mapping the product. Requires catalog.manage on the product. 409 connection_disabled, 502 when Jira cannot be asked.",
		Tags:        products,
		Errors:      []int{http.StatusForbidden, http.StatusNotFound, http.StatusConflict, http.StatusUnprocessableEntity, http.StatusBadGateway},
	}, func(ctx context.Context, in *JiraProjectsInput) (*JiraProjectsOutput, error) {
		ps, err := svc.Projects(ctx, in.ID, in.ConnectionID)
		if err != nil {
			return nil, jiraError(err)
		}
		out := &JiraProjectsOutput{}
		out.Body.Items = make([]JiraProject, 0, len(ps))
		for _, p := range ps {
			out.Body.Items = append(out.Body.Items, JiraProject{Key: p.Key, Name: p.Name})
		}
		return out, nil
	})

	huma.Register(api, huma.Operation{
		OperationID: "list-product-jira-issue-types",
		Method:      http.MethodGet,
		Path:        "/products/{id}/jira/projects/{project}/issue-types",
		Summary:     "List the issue types of a Jira project",
		Description: "The issue types (without sub-tasks) of the project with the statuses of their workflows, asked from Jira while the caller waits. Requires catalog.manage on the product.",
		Tags:        products,
		Errors:      []int{http.StatusForbidden, http.StatusNotFound, http.StatusConflict, http.StatusUnprocessableEntity, http.StatusBadGateway},
	}, func(ctx context.Context, in *JiraIssueTypesInput) (*JiraIssueTypesOutput, error) {
		types, err := svc.IssueTypes(ctx, in.ID, in.ConnectionID, in.Project)
		if err != nil {
			return nil, jiraError(err)
		}
		out := &JiraIssueTypesOutput{}
		out.Body.Items = make([]JiraIssueType, 0, len(types))
		for _, t := range types {
			statuses := t.Statuses
			if statuses == nil {
				statuses = []string{}
			}
			out.Body.Items = append(out.Body.Items, JiraIssueType{ID: t.ID, Name: t.Name, Statuses: statuses})
		}
		return out, nil
	})

	findings := []string{"Findings"}

	huma.Register(api, huma.Operation{
		OperationID:  "create-jira-issues",
		Method:       http.MethodPost,
		Path:         "/jira-issues",
		Summary:      "Create Jira issues from findings",
		Description:  "Requests one issue per finding, or one issue for all of them (grouped, findings of one product), in the Jira project of each finding's product. Jobs create the issues; the findings show them at once as pending. A finding has at most one issue per connection (outcome exists with its key). Requires finding.ticket on each finding; audited. A grouped request fails as a whole when a finding cannot be linked (404, 403, or 409 with the finding's reason: not_mapped, connection_disabled, archived, already_linked).",
		Tags:         findings,
		MaxBodyBytes: jiraBodyLimit,
		Errors:       []int{http.StatusForbidden, http.StatusNotFound, http.StatusConflict, http.StatusUnprocessableEntity},
	}, func(ctx context.Context, in *CreateJiraIssuesInput) (*CreateJiraIssuesOutput, error) {
		results, err := svc.CreateIssues(ctx, jira.TicketRequest{
			FindingIDs: in.Body.FindingIDs, Grouped: in.Body.Grouped, Summary: in.Body.Summary,
		})
		if err != nil {
			return nil, jiraError(err)
		}
		out := &CreateJiraIssuesOutput{}
		out.Body.Results = make([]JiraIssueResult, 0, len(results))
		for _, r := range results {
			out.Body.Results = append(out.Body.Results, JiraIssueResult{
				FindingID: r.FindingID, Outcome: string(r.Outcome), Reason: r.Reason, IssueID: r.IssueID, IssueKey: r.IssueKey,
			})
		}
		return out, nil
	})

	huma.Register(api, huma.Operation{
		OperationID: "list-finding-jira-issues",
		Method:      http.MethodGet,
		Path:        "/findings/{id}/jira-issues",
		Summary:     "List the Jira issues of a finding",
		Description: "With Jira's status as of the last synchronization (every 5 minutes); the status is shown, never applied to the finding. Requires finding.view.",
		Tags:        findings,
		Errors:      []int{http.StatusNotFound},
	}, func(ctx context.Context, in *IDPath) (*JiraIssuesOutput, error) {
		return listIssues(ctx, svc, in.ID)
	})

	huma.Register(api, huma.Operation{
		OperationID:  "link-finding-jira-issue",
		Method:       http.MethodPost,
		Path:         "/findings/{id}/jira-issues",
		Summary:      "Link an existing Jira issue to a finding",
		Description:  "Links the issue with the key, which Jira must find with the connection's account in the project of the product's mapping (asked while the caller waits). When the finding's issue failed (for example \"may have been created\"), that issue becomes the one found in Jira; an issue linked to other findings of the same product already is shared. Returns the finding's issues. Requires finding.ticket; audited. 409 reasons: not_mapped, connection_disabled, archived, already_linked (with the issue_key).",
		Tags:         findings,
		MaxBodyBytes: jiraBodyLimit,
		Errors:       []int{http.StatusForbidden, http.StatusNotFound, http.StatusConflict, http.StatusUnprocessableEntity, http.StatusBadGateway},
	}, func(ctx context.Context, in *LinkJiraIssueInput) (*JiraIssuesOutput, error) {
		if err := svc.Link(ctx, in.ID, in.Body.Key); err != nil {
			return nil, jiraError(err)
		}
		return listIssues(ctx, svc, in.ID)
	})

	huma.Register(api, huma.Operation{
		OperationID:   "unlink-finding-jira-issue",
		Method:        http.MethodDelete,
		Path:          "/findings/{id}/jira-issues/{issueId}",
		Summary:       "Unlink a Jira issue from a finding",
		Description:   "The issue stays in Jira. An issue left without findings is forgotten; a pending one is then not created. Requires finding.ticket; audited.",
		Tags:          findings,
		DefaultStatus: http.StatusNoContent,
		Errors:        []int{http.StatusForbidden, http.StatusNotFound},
	}, func(ctx context.Context, in *UnlinkJiraIssueInput) (*struct{}, error) {
		return nil, jiraError(svc.Unlink(ctx, in.ID, in.IssueID))
	})
}

// listIssues is the finding's issues as returned by the list and link operations.
func listIssues(ctx context.Context, svc *jira.Service, findingID int64) (*JiraIssuesOutput, error) {
	issues, err := svc.Issues(ctx, findingID)
	if err != nil {
		return nil, jiraError(err)
	}
	out := &JiraIssuesOutput{}
	out.Body.Items = make([]JiraIssue, 0, len(issues))
	for i := range issues {
		is := &issues[i]
		out.Body.Items = append(out.Body.Items, JiraIssue{
			ID: is.ID, ConnectionID: is.ConnectionID, ConnectionName: is.ConnectionName, State: string(is.State),
			Grouped: is.Grouped, FindingCount: is.FindingCount, Summary: is.Summary, Key: is.Key, URL: is.URL,
			Status: is.Status, StatusCategory: string(is.StatusCategory), Assignee: is.Assignee,
			Resolution: is.Resolution, Missing: is.Missing, ReportedState: is.ReportedState,
			SyncedAt: timePtr(is.SyncedAt), LastError: is.LastError, LastErrorAt: timePtr(is.LastErrorAt),
			SyncError: is.SyncError, SyncErrorAt: timePtr(is.SyncErrorAt),
			CreatedAt: is.CreatedAt, CreatedBy: is.CreatedBy,
		})
	}
	return out, nil
}
