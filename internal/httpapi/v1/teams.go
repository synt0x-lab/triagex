package v1

import (
	"context"
	"net/http"
	"time"

	"github.com/danielgtaylor/huma/v2"

	"github.com/synt0x-lab/triagex/internal/catalog"
)

// Team is a development team; it owns products.
type Team struct {
	ID          int64      `json:"id"`
	Slug        string     `json:"slug" example:"payments" doc:"Unique key used in URLs and the CLI"`
	Name        string     `json:"name" example:"Payments"`
	Description string     `json:"description"`
	Archived    bool       `json:"archived"`
	ArchivedAt  *time.Time `json:"archived_at,omitempty"`
	CreatedAt   time.Time  `json:"created_at"`
	UpdatedAt   time.Time  `json:"updated_at"`
}

func teamOut(t catalog.Team) Team {
	return Team{
		ID: t.ID, Slug: t.Slug, Name: t.Name, Description: t.Description,
		Archived: t.Archived(), ArchivedAt: archivedAt(t.ArchivedAt), CreatedAt: t.CreatedAt, UpdatedAt: t.UpdatedAt,
	}
}

// TeamList is a page of teams.
type TeamList struct {
	Items      []Team `json:"items" nullable:"false"`
	NextCursor string `json:"next_cursor,omitempty" doc:"Cursor of the next page; absent on the last page"`
}

// ListTeamsInput is the request of the list-teams operation.
type ListTeamsInput struct {
	ListParams
}

// TeamOutput returns a team.
type TeamOutput struct {
	Body Team
}

// TeamListOutput returns a page of teams.
type TeamListOutput struct {
	Body TeamList
}

// CreateTeamInput is the request of the create-team operation.
type CreateTeamInput struct {
	Body struct {
		Slug        string `json:"slug" minLength:"1" maxLength:"64" example:"payments"`
		Name        string `json:"name" minLength:"1" maxLength:"128" example:"Payments"`
		Description string `json:"description,omitempty" maxLength:"2000"`
	}
}

// UpdateTeamInput is the request of the update-team operation.
type UpdateTeamInput struct {
	IDPath
	Body struct {
		Slug        *string `json:"slug,omitempty" minLength:"1" maxLength:"64"`
		Name        *string `json:"name,omitempty" minLength:"1" maxLength:"128"`
		Description *string `json:"description,omitempty" maxLength:"2000"`
		Archived    *bool   `json:"archived,omitempty" doc:"Archive (true) or restore (false) the team. The findings of an archived team stop counting in SLAs, dashboards and new trend days within a few minutes; if any counted, the Security Leads are notified. Restoring brings them back with their old due dates"`
	}
}

func registerTeams(api huma.API, svc *catalog.Service) {
	tags := []string{"Teams"}

	huma.Register(api, huma.Operation{
		OperationID: "list-teams",
		Method:      http.MethodGet,
		Path:        "/teams",
		Summary:     "List teams",
		Description: "Returns the visible teams ordered by name. Archived teams are only included on request.",
		Tags:        tags,
		Errors:      listErrors,
	}, func(ctx context.Context, in *ListTeamsInput) (*TeamListOutput, error) {
		page, err := svc.ListTeams(ctx, catalog.TeamListOptions{
			Query: in.Q, IncludeArchived: in.IncludeArchived, Limit: in.Limit, Cursor: in.Cursor,
		})
		if err != nil {
			return nil, catalogError(err)
		}
		out := &TeamListOutput{Body: TeamList{Items: make([]Team, 0, len(page.Items)), NextCursor: page.NextCursor}}
		for i := range page.Items {
			out.Body.Items = append(out.Body.Items, teamOut(page.Items[i]))
		}
		return out, nil
	})

	huma.Register(api, huma.Operation{
		OperationID:   "create-team",
		Method:        http.MethodPost,
		Path:          "/teams",
		Summary:       "Create a team",
		Tags:          tags,
		MaxBodyBytes:  catalogBodyLimit,
		DefaultStatus: http.StatusCreated,
		Errors:        createErrors,
	}, func(ctx context.Context, in *CreateTeamInput) (*TeamOutput, error) {
		t, err := svc.CreateTeam(ctx, catalog.TeamInput{Slug: in.Body.Slug, Name: in.Body.Name, Description: in.Body.Description})
		if err != nil {
			return nil, catalogError(err)
		}
		return &TeamOutput{Body: teamOut(t)}, nil
	})

	huma.Register(api, huma.Operation{
		OperationID: "get-team",
		Method:      http.MethodGet,
		Path:        "/teams/{id}",
		Summary:     "Get a team",
		Tags:        tags,
		Errors:      readErrors,
	}, func(ctx context.Context, in *IDPath) (*TeamOutput, error) {
		t, err := svc.GetTeam(ctx, in.ID)
		if err != nil {
			return nil, catalogError(err)
		}
		return &TeamOutput{Body: teamOut(t)}, nil
	})

	huma.Register(api, huma.Operation{
		OperationID:  "update-team",
		Method:       http.MethodPatch,
		Path:         "/teams/{id}",
		Summary:      "Change, archive or restore a team",
		Description:  "Only the given fields change. An archived team is read-only: it only accepts being restored, optionally together with other changes.",
		Tags:         tags,
		MaxBodyBytes: catalogBodyLimit,
		Errors:       updateErrors,
	}, func(ctx context.Context, in *UpdateTeamInput) (*TeamOutput, error) {
		b := in.Body
		t, err := svc.UpdateTeam(ctx, in.ID, catalog.TeamPatch{Slug: b.Slug, Name: b.Name, Description: b.Description, Archived: b.Archived})
		if err != nil {
			return nil, catalogError(err)
		}
		return &TeamOutput{Body: teamOut(t)}, nil
	})

	huma.Register(api, huma.Operation{
		OperationID:   "delete-team",
		Method:        http.MethodDelete,
		Path:          "/teams/{id}",
		Summary:       "Delete a team",
		Description:   "Only possible when the team has no products, archived ones included (409 not_empty otherwise).",
		Tags:          tags,
		DefaultStatus: http.StatusNoContent,
		Errors:        deleteErrors,
	}, func(ctx context.Context, in *IDPath) (*struct{}, error) {
		return nil, catalogError(svc.DeleteTeam(ctx, in.ID))
	})
}
