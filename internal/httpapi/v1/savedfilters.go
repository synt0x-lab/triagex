package v1

import (
	"context"
	"errors"
	"net/http"
	"time"

	"github.com/danielgtaylor/huma/v2"

	"github.com/synt0x-lab/triagex/internal/finding"
)

// SavedFilter is a named query of the finding list: personal, or shared with a team
// or the instance.
type SavedFilter struct {
	ID        int64        `json:"id"`
	Scope     string       `json:"scope" enum:"personal,team,instance"`
	TeamID    int64        `json:"team_id,omitempty" doc:"The team of a team filter"`
	TeamName  string       `json:"team_name,omitempty"`
	Name      string       `json:"name" example:"Critical, unassigned"`
	Query     string       `json:"query" example:"assignee=none&severity=critical&triage=active" doc:"Query string of list-findings (filter and sort parameters), in canonical form"`
	CreatedAt time.Time    `json:"created_at"`
	UpdatedAt time.Time    `json:"updated_at"`
	CreatedBy *FindingUser `json:"created_by,omitempty" doc:"The author of a shared filter"`
	UpdatedBy *FindingUser `json:"updated_by,omitempty" doc:"The last editor of a shared filter, when it was changed"`
	Editable  bool         `json:"editable" doc:"The caller may change and delete the filter"`
}

func savedFilterOut(f *finding.SavedFilter) SavedFilter {
	out := SavedFilter{
		ID: f.ID, Scope: string(f.Scope), TeamID: f.TeamID, TeamName: f.TeamName, Name: f.Name, Query: f.Query,
		CreatedAt: f.CreatedAt, UpdatedAt: f.UpdatedAt, UpdatedBy: findingUserOut(f.UpdatedBy), Editable: f.Editable,
	}
	if f.Scope != finding.FilterPersonal {
		out.CreatedBy = findingUserOut(&f.CreatedBy)
	}
	return out
}

// SavedFilterBody is the content of a saved filter.
type SavedFilterBody struct {
	Name  string `json:"name" minLength:"1" maxLength:"100"`
	Query string `json:"query" maxLength:"2000" doc:"Query string of list-findings: team_id, product_id, asset_id, version_id, status, triage, assignee, severity, kind, tool, format, q and sort; validated like the list operation. Empty: no filter"`
}

// NewSavedFilterBody is a new saved filter with its scope.
type NewSavedFilterBody struct {
	SavedFilterBody
	Scope  string `json:"scope,omitempty" enum:"personal,team,instance" default:"personal" doc:"team and instance need saved_filter.publish on the team or in the global scope"`
	TeamID int64  `json:"team_id,omitempty" minimum:"1" doc:"The team of a team filter"`
}

// ListSavedFiltersInput is the request of the list-saved-filters operation.
type ListSavedFiltersInput struct {
	TeamID int64 `query:"team_id" minimum:"1" doc:"Also list this team's filters (for callers whose roles are global); needs finding.view on the team"`
}

// CreateSavedFilterInput is the request of the create-saved-filter operation.
type CreateSavedFilterInput struct {
	Body NewSavedFilterBody
}

// UpdateSavedFilterInput is the request of the update-saved-filter operation.
type UpdateSavedFilterInput struct {
	IDPath
	Body SavedFilterBody
}

// SavedFilterOutput returns a saved filter.
type SavedFilterOutput struct {
	Body SavedFilter
}

// SavedFilterListOutput returns the saved filters the caller can use.
type SavedFilterListOutput struct {
	Body struct {
		Items []SavedFilter `json:"items" nullable:"false"`
	}
}

var savedFilterConflictMessages = map[string]string{
	finding.ReasonNameTaken:      "A saved filter with this name already exists here.",
	finding.ReasonTooManyFilters: "The maximum number of saved filters is reached here; delete one first.",
}

func savedFilterError(err error) error {
	var ce *finding.SavedFilterConflictError
	if errors.As(err, &ce) {
		field := ""
		if ce.Reason == finding.ReasonNameTaken {
			field = "name"
		}
		return conflict(savedFilterConflictMessages, ce.Reason, field)
	}
	return findingErrorIn(err, "body")
}

func registerSavedFilters(api huma.API, svc *finding.Service) {
	tags := []string{"Saved filters"}

	huma.Register(api, huma.Operation{
		OperationID: "list-saved-filters",
		Method:      http.MethodGet,
		Path:        "/saved-filters",
		Summary:     "List saved filters",
		Description: "Returns the caller's personal filters, the filters of the teams the caller has a team or product role on (and of team_id), and the instance filters, grouped by scope and ordered by name.",
		Tags:        tags,
		Security:    sessionOnlySecurity,
		Metadata:    sessionOnlyMetadata,
		Errors:      []int{http.StatusNotFound},
	}, func(ctx context.Context, in *ListSavedFiltersInput) (*SavedFilterListOutput, error) {
		items, err := svc.SavedFilters(ctx, finding.SavedFiltersOptions{TeamID: in.TeamID})
		if err != nil {
			return nil, savedFilterError(err)
		}
		out := &SavedFilterListOutput{}
		out.Body.Items = make([]SavedFilter, 0, len(items))
		for i := range items {
			out.Body.Items = append(out.Body.Items, savedFilterOut(&items[i]))
		}
		return out, nil
	})

	huma.Register(api, huma.Operation{
		OperationID:   "create-saved-filter",
		Method:        http.MethodPost,
		Path:          "/saved-filters",
		Summary:       "Save a filter",
		Description:   "Saves a finding filter: a personal one (at most 50), or a filter of a team (at most 50, saved_filter.publish on the team) or of the instance (at most 100, saved_filter.publish in the global scope). Names are unique per person, team and instance (409 name_taken). Shared filters are audited.",
		Tags:          tags,
		MaxBodyBytes:  catalogBodyLimit,
		Security:      sessionOnlySecurity,
		Metadata:      sessionOnlyMetadata,
		DefaultStatus: http.StatusCreated,
		Errors:        []int{http.StatusForbidden, http.StatusNotFound, http.StatusConflict, http.StatusUnprocessableEntity},
	}, func(ctx context.Context, in *CreateSavedFilterInput) (*SavedFilterOutput, error) {
		f, err := svc.CreateSavedFilter(ctx, finding.SavedFilterInput{
			Name: in.Body.Name, Query: in.Body.Query, Scope: finding.FilterScope(in.Body.Scope), TeamID: in.Body.TeamID,
		})
		if err != nil {
			return nil, savedFilterError(err)
		}
		return &SavedFilterOutput{Body: savedFilterOut(&f)}, nil
	})

	huma.Register(api, huma.Operation{
		OperationID:  "update-saved-filter",
		Method:       http.MethodPut,
		Path:         "/saved-filters/{id}",
		Summary:      "Change a saved filter",
		Description:  "Replaces the name and query of the caller's personal filter, or of a shared filter (saved_filter.publish on its team or in the global scope). The scope stays.",
		Tags:         tags,
		MaxBodyBytes: catalogBodyLimit,
		Security:     sessionOnlySecurity,
		Metadata:     sessionOnlyMetadata,
		Errors:       []int{http.StatusForbidden, http.StatusNotFound, http.StatusConflict, http.StatusUnprocessableEntity},
	}, func(ctx context.Context, in *UpdateSavedFilterInput) (*SavedFilterOutput, error) {
		f, err := svc.UpdateSavedFilter(ctx, in.ID, finding.SavedFilterInput{Name: in.Body.Name, Query: in.Body.Query})
		if err != nil {
			return nil, savedFilterError(err)
		}
		return &SavedFilterOutput{Body: savedFilterOut(&f)}, nil
	})

	huma.Register(api, huma.Operation{
		OperationID:   "delete-saved-filter",
		Method:        http.MethodDelete,
		Path:          "/saved-filters/{id}",
		Summary:       "Delete a saved filter",
		Description:   "Deletes the caller's personal filter, or a shared filter (saved_filter.publish on its team or in the global scope).",
		Tags:          tags,
		Security:      sessionOnlySecurity,
		Metadata:      sessionOnlyMetadata,
		DefaultStatus: http.StatusNoContent,
		Errors:        readErrors,
	}, func(ctx context.Context, in *IDPath) (*struct{}, error) {
		return nil, savedFilterError(svc.DeleteSavedFilter(ctx, in.ID))
	})
}
