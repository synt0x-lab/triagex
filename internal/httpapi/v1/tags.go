package v1

import (
	"context"
	"net/http"
	"time"

	"github.com/danielgtaylor/huma/v2"

	"github.com/synt0x-lab/triagex/internal/catalog"
)

// Tag is an entry of the instance's tag catalog.
type Tag struct {
	ID          int64     `json:"id"`
	Name        string    `json:"name" example:"data:pii" doc:"key or key:value; what filters and saved filters refer to. It never changes"`
	Key         string    `json:"key" example:"data"`
	Value       string    `json:"value,omitempty" example:"pii" doc:"Absent for a tag without a value"`
	Description string    `json:"description"`
	CreatedBy   string    `json:"created_by,omitempty" doc:"Username; absent for the CLI"`
	UpdatedBy   string    `json:"updated_by,omitempty" doc:"Username of the last change; absent for the CLI"`
	CreatedAt   time.Time `json:"created_at"`
	UpdatedAt   time.Time `json:"updated_at"`
	Usage       *TagUsage `json:"usage,omitempty" doc:"Products and assets with the tag over every team; only for holders of tag.manage"`
}

// TagUsage counts the subjects of a tag.
type TagUsage struct {
	Products int `json:"products"`
	Assets   int `json:"assets"`
}

func tagOut(t *catalog.Tag) Tag {
	out := Tag{
		ID: t.ID, Name: t.Name, Key: t.Key, Value: t.Value, Description: t.Description,
		CreatedBy: t.CreatedBy, UpdatedBy: t.UpdatedBy, CreatedAt: t.CreatedAt, UpdatedAt: t.UpdatedAt,
	}
	if t.Usage != nil {
		out.Usage = &TagUsage{Products: t.Usage.Products, Assets: t.Usage.Assets}
	}
	return out
}

// TagList is the tag catalog.
type TagList struct {
	Items []Tag `json:"items" nullable:"false"`
}

// TagListOutput returns the tag catalog.
type TagListOutput struct {
	Body TagList
}

// TagOutput returns a tag.
type TagOutput struct {
	Body Tag
}

// CreateTagInput is the request of the create-tag operation.
type CreateTagInput struct {
	Body struct {
		Name        string `json:"name" minLength:"1" maxLength:"129" example:"data:pii" doc:"key or key:value: 1-64 lowercase letters, digits, '-', '_' or '.' each (upper case is lowered)"`
		Description string `json:"description,omitempty" maxLength:"500"`
	}
}

// UpdateTagInput is the request of the update-tag operation.
type UpdateTagInput struct {
	IDPath
	Body struct {
		Description string `json:"description" maxLength:"500"`
	}
}

func nonNilStrings(s []string) []string {
	if s == nil {
		return []string{}
	}
	return s
}

func registerTags(api huma.API, svc *catalog.Service) {
	tags := []string{"Tags"}

	huma.Register(api, huma.Operation{
		OperationID: "list-tags",
		Method:      http.MethodGet,
		Path:        "/tags",
		Summary:     "List the tag catalog",
		Description: "The instance's tags ordered by name, for everyone who may view part of the catalog (empty otherwise); with their usage for holders of tag.manage. At most 500.",
		Tags:        tags,
	}, func(ctx context.Context, _ *struct{}) (*TagListOutput, error) {
		list, err := svc.ListTags(ctx)
		if err != nil {
			return nil, catalogError(err)
		}
		out := &TagListOutput{Body: TagList{Items: make([]Tag, 0, len(list))}}
		for i := range list {
			out.Body.Items = append(out.Body.Items, tagOut(&list[i]))
		}
		return out, nil
	})

	huma.Register(api, huma.Operation{
		OperationID:   "create-tag",
		Method:        http.MethodPost,
		Path:          "/tags",
		Summary:       "Create a tag",
		Description:   "Adds a tag to the catalog (tag.manage, held by the Security Lead). Names are unique (409 name_taken); the instance has at most 500 tags (409 too_many_tags).",
		Tags:          tags,
		MaxBodyBytes:  catalogBodyLimit,
		DefaultStatus: http.StatusCreated,
		Errors:        createErrors,
	}, func(ctx context.Context, in *CreateTagInput) (*TagOutput, error) {
		t, err := svc.CreateTag(ctx, catalog.TagInput{Name: in.Body.Name, Description: in.Body.Description})
		if err != nil {
			return nil, catalogError(err)
		}
		return &TagOutput{Body: tagOut(&t)}, nil
	})

	huma.Register(api, huma.Operation{
		OperationID:  "update-tag",
		Method:       http.MethodPatch,
		Path:         "/tags/{id}",
		Summary:      "Describe a tag",
		Description:  "Changes the description of a tag (tag.manage). The name does not change: filters and saved filters refer to it; create a new tag and delete the old one instead.",
		Tags:         tags,
		MaxBodyBytes: catalogBodyLimit,
		Errors:       updateErrors,
	}, func(ctx context.Context, in *UpdateTagInput) (*TagOutput, error) {
		t, err := svc.UpdateTag(ctx, in.ID, in.Body.Description)
		if err != nil {
			return nil, catalogError(err)
		}
		return &TagOutput{Body: tagOut(&t)}, nil
	})

	huma.Register(api, huma.Operation{
		OperationID:   "delete-tag",
		Method:        http.MethodDelete,
		Path:          "/tags/{id}",
		Summary:       "Delete a tag",
		Description:   "Removes the tag from every product and asset and deletes it (tag.manage); the audit event counts them. Saved filters that name the tag match nothing from then on. A tag the risk policy weighs is not deleted (409 tag_in_risk_policy).",
		Tags:          tags,
		DefaultStatus: http.StatusNoContent,
		Errors:        []int{http.StatusForbidden, http.StatusNotFound, http.StatusConflict},
	}, func(ctx context.Context, in *IDPath) (*struct{}, error) {
		return nil, catalogError(svc.DeleteTag(ctx, in.ID))
	})
}
