package v1

import (
	"context"
	"net/http"
	"time"

	"github.com/danielgtaylor/huma/v2"

	"github.com/synt0x-lab/triagex/internal/catalog"
)

// AssetVersion is a branch, tag or release of an asset.
type AssetVersion struct {
	ID        int64  `json:"id"`
	AssetID   int64  `json:"asset_id"`
	Name      string `json:"name" example:"main"`
	Kind      string `json:"kind" enum:"branch,release"`
	State     string `json:"state" enum:"active,maintained,end_of_life,archived" doc:"Only active and maintained versions count in dashboards and SLAs"`
	IsDefault bool   `json:"is_default"`
	// Automatic version archiving.
	LastScanAt            *time.Time `json:"last_scan_at,omitempty" doc:"Upload time of the version's newest scan; absent if it was never scanned"`
	ArchivedAutomatically bool       `json:"archived_automatically" doc:"Archived by automatic version archiving because it had no scan for the threshold; cleared by any later change of the state, including the reactivation by a new scan"`
	CreatedAt             time.Time  `json:"created_at"`
	UpdatedAt             time.Time  `json:"updated_at"`
}

func versionOut(v *catalog.Version) AssetVersion {
	return AssetVersion{
		ID: v.ID, AssetID: v.AssetID, Name: v.Name, Kind: string(v.Kind), State: string(v.State),
		IsDefault: v.IsDefault, LastScanAt: optionalTimePtr(v.LastScanAt), ArchivedAutomatically: v.ArchivedAutomatically,
		CreatedAt: v.CreatedAt, UpdatedAt: v.UpdatedAt,
	}
}

// AssetVersionList is a page of versions.
type AssetVersionList struct {
	Items      []AssetVersion `json:"items" nullable:"false"`
	NextCursor string         `json:"next_cursor,omitempty" doc:"Cursor of the next page; absent on the last page"`
}

// ListVersionsInput is the request of the list-versions operation.
type ListVersionsInput struct {
	IDPath
	ListParams
}

// AssetVersionOutput returns a version.
type AssetVersionOutput struct {
	Body AssetVersion
}

// AssetVersionListOutput returns a page of versions.
type AssetVersionListOutput struct {
	Body AssetVersionList
}

// CreateVersionInput is the request of the create-version operation.
type CreateVersionInput struct {
	IDPath
	Body NewVersion
}

// UpdateVersionInput is the request of the update-version operation.
type UpdateVersionInput struct {
	IDPath
	Body struct {
		Kind  *string `json:"kind,omitempty" enum:"branch,release"`
		State *string `json:"state,omitempty" enum:"active,maintained,end_of_life,archived"`
	}
}

func registerVersions(api huma.API, svc *catalog.Service) {
	tags := []string{"Versions"}

	huma.Register(api, huma.Operation{
		OperationID: "list-asset-versions",
		Method:      http.MethodGet,
		Path:        "/assets/{id}/versions",
		Summary:     "List the versions of an asset",
		Description: "Returns the versions ordered by name. Archived versions are only included on request.",
		Tags:        tags,
		Errors:      []int{http.StatusNotFound, http.StatusUnprocessableEntity},
	}, func(ctx context.Context, in *ListVersionsInput) (*AssetVersionListOutput, error) {
		page, err := svc.ListVersions(ctx, in.ID, catalog.VersionListOptions{
			Query: in.Q, IncludeArchived: in.IncludeArchived, Limit: in.Limit, Cursor: in.Cursor,
		})
		if err != nil {
			return nil, catalogError(err)
		}
		out := &AssetVersionListOutput{Body: AssetVersionList{Items: make([]AssetVersion, 0, len(page.Items)), NextCursor: page.NextCursor}}
		for i := range page.Items {
			out.Body.Items = append(out.Body.Items, versionOut(&page.Items[i]))
		}
		return out, nil
	})

	huma.Register(api, huma.Operation{
		OperationID:   "create-asset-version",
		Method:        http.MethodPost,
		Path:          "/assets/{id}/versions",
		Summary:       "Add a version to an asset",
		Description:   "Only for versioned asset types (409 not_versioned otherwise). Imports will also create versions automatically. An asset holds at most catalog.max_active_versions_per_asset versions that are not archived (409 limit_reached).",
		Tags:          tags,
		MaxBodyBytes:  catalogBodyLimit,
		DefaultStatus: http.StatusCreated,
		Errors:        updateErrors,
	}, func(ctx context.Context, in *CreateVersionInput) (*AssetVersionOutput, error) {
		v, err := svc.CreateVersion(ctx, in.ID, catalog.VersionInput{
			Name: in.Body.Name, Kind: catalog.VersionKind(in.Body.Kind), State: catalog.VersionState(in.Body.State),
		})
		if err != nil {
			return nil, catalogError(err)
		}
		return &AssetVersionOutput{Body: versionOut(&v)}, nil
	})

	huma.Register(api, huma.Operation{
		OperationID: "get-asset-version",
		Method:      http.MethodGet,
		Path:        "/versions/{id}",
		Summary:     "Get a version",
		Tags:        tags,
		Errors:      readErrors,
	}, func(ctx context.Context, in *IDPath) (*AssetVersionOutput, error) {
		v, err := svc.GetVersion(ctx, in.ID)
		if err != nil {
			return nil, catalogError(err)
		}
		return &AssetVersionOutput{Body: versionOut(&v)}, nil
	})

	huma.Register(api, huma.Operation{
		OperationID:  "update-asset-version",
		Method:       http.MethodPatch,
		Path:         "/versions/{id}",
		Summary:      "Change the kind or lifecycle state of a version",
		Description:  "Versions cannot be renamed. The default version must stay active or maintained. Restoring an archived version counts against catalog.max_active_versions_per_asset (409 limit_reached).",
		Tags:         tags,
		MaxBodyBytes: catalogBodyLimit,
		Errors:       updateErrors,
	}, func(ctx context.Context, in *UpdateVersionInput) (*AssetVersionOutput, error) {
		v, err := svc.UpdateVersion(ctx, in.ID, catalog.VersionPatch{
			Kind:  enumPtr[catalog.VersionKind](in.Body.Kind),
			State: enumPtr[catalog.VersionState](in.Body.State),
		})
		if err != nil {
			return nil, catalogError(err)
		}
		return &AssetVersionOutput{Body: versionOut(&v)}, nil
	})

	huma.Register(api, huma.Operation{
		OperationID:   "delete-asset-version",
		Method:        http.MethodDelete,
		Path:          "/versions/{id}",
		Summary:       "Delete a version",
		Description:   "The default version of an asset cannot be deleted (409 default_version).",
		Tags:          tags,
		DefaultStatus: http.StatusNoContent,
		Errors:        deleteErrors,
	}, func(ctx context.Context, in *IDPath) (*struct{}, error) {
		return nil, catalogError(svc.DeleteVersion(ctx, in.ID))
	})
}
