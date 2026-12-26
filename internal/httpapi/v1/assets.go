package v1

import (
	"context"
	"net/http"
	"slices"
	"time"

	"github.com/danielgtaylor/huma/v2"

	"github.com/synt0x-lab/triagex/internal/catalog"
)

// Asset is a concrete, typed scan target of a product.
type Asset struct {
	ID          int64      `json:"id"`
	Team        TeamRef    `json:"team"`
	Product     ProductRef `json:"product"`
	Type        string     `json:"type" enum:"repository,container_image,web_application,host,cloud_account,kubernetes_cluster,package,other"`
	Versioned   bool       `json:"versioned" doc:"Whether the asset can have several versions; other types have a single implicit version"`
	Name        string     `json:"name" example:"Checkout service"`
	IdentityKey string     `json:"identity_key" example:"github.com/acme/checkout" doc:"Normalized identifier; imports are matched to the asset by it"`
	Environment string     `json:"environment" enum:"production,staging,development,test,none"`
	Exposure    string     `json:"exposure" enum:"internet_facing,internal,isolated,unknown"`
	Criticality string     `json:"criticality" enum:"inherit,critical,high,medium,low"`
	// EffectiveCriticality resolves "inherit" to the product's criticality.
	EffectiveCriticality string     `json:"effective_criticality" enum:"critical,high,medium,low"`
	DefaultVersion       VersionRef `json:"default_version" doc:"Version used by dashboards"`
	Tags                 []string   `json:"tags" nullable:"false" doc:"The asset's own tags, ordered by name"`
	ProductTags          []string   `json:"product_tags" nullable:"false" doc:"Tags inherited from the product; the effective tags are both together. They are changed on the product"`
	Archived             bool       `json:"archived"`
	ArchivedAt           *time.Time `json:"archived_at,omitempty"`
	CreatedAt            time.Time  `json:"created_at"`
	UpdatedAt            time.Time  `json:"updated_at"`
}

func assetOut(a catalog.Asset) Asset {
	return Asset{
		ID:   a.ID,
		Team: teamRef(a.Team),
		Product: ProductRef{
			ID: a.Product.ID, Slug: a.Product.Slug, Name: a.Product.Name,
			Criticality: string(a.Product.Criticality), Archived: a.Product.Archived,
		},
		Type:                 string(a.Type),
		Versioned:            a.Type.Versioned(),
		Name:                 a.Name,
		IdentityKey:          a.IdentityKey,
		Environment:          string(a.Environment),
		Exposure:             string(a.Exposure),
		Criticality:          string(a.Criticality),
		EffectiveCriticality: string(a.EffectiveCriticality()),
		DefaultVersion:       VersionRef{ID: a.DefaultVersion.ID, Name: a.DefaultVersion.Name},
		Tags:                 nonNilStrings(a.Tags),
		ProductTags:          nonNilStrings(a.ProductTags),
		Archived:             a.Archived(),
		ArchivedAt:           archivedAt(a.ArchivedAt),
		CreatedAt:            a.CreatedAt,
		UpdatedAt:            a.UpdatedAt,
	}
}

// AssetList is a page of assets.
type AssetList struct {
	Items      []Asset `json:"items" nullable:"false"`
	NextCursor string  `json:"next_cursor,omitempty" doc:"Cursor of the next page; absent on the last page"`
}

// ListAssetsInput is the request of the list-assets operation.
type ListAssetsInput struct {
	ListParams
	ProductID int64    `query:"product_id" minimum:"0" doc:"Only assets of this product"`
	Type      string   `query:"type" enum:"repository,container_image,web_application,host,cloud_account,kubernetes_cluster,package,other" doc:"Only assets of this type"`
	Tag       []string `query:"tag" maxItems:"20" doc:"Only assets with any of these effective tags (own or the product's); unknown tags match nothing"`
}

// AssetOutput returns an asset.
type AssetOutput struct {
	Body Asset
}

// AssetListOutput returns a page of assets.
type AssetListOutput struct {
	Body AssetList
}

// NewVersion is the data of a new version.
type NewVersion struct {
	Name  string `json:"name" minLength:"1" maxLength:"255" example:"main"`
	Kind  string `json:"kind,omitempty" enum:"branch,release" doc:"Defaults to branch for repositories and release otherwise"`
	State string `json:"state,omitempty" enum:"active,maintained,end_of_life,archived" doc:"Defaults to active"`
}

// CreateAssetInput is the request of the create-asset operation.
type CreateAssetInput struct {
	Body struct {
		ProductID      int64       `json:"product_id" minimum:"1"`
		Type           string      `json:"type" enum:"repository,container_image,web_application,host,cloud_account,kubernetes_cluster,package,other"`
		Identifier     string      `json:"identifier" minLength:"1" maxLength:"2048" example:"https://github.com/acme/checkout.git" doc:"Repository URL, image reference, origin, host name or IP, provider:account, cluster URL or name, package URL, or a free-form name; normalized to the identity key"`
		Name           string      `json:"name,omitempty" maxLength:"255" doc:"Display name; defaults to the identity key"`
		Environment    string      `json:"environment,omitempty" enum:"production,staging,development,test,none" doc:"Defaults to none"`
		Exposure       string      `json:"exposure,omitempty" enum:"internet_facing,internal,isolated,unknown" doc:"Defaults to unknown"`
		Criticality    string      `json:"criticality,omitempty" enum:"inherit,critical,high,medium,low" doc:"Defaults to inherit (from the product)"`
		DefaultVersion *NewVersion `json:"default_version,omitempty" doc:"First version, which becomes the default. Defaults to main (repositories), latest (container images) or current."`
		Tags           []string    `json:"tags,omitempty" maxItems:"20" doc:"The asset's own tags from the tag catalog; the product's tags apply too. Unknown tags answer 422"`
	}
}

// UpdateAssetInput is the request of the update-asset operation.
type UpdateAssetInput struct {
	IDPath
	Body struct {
		Name             *string `json:"name,omitempty" minLength:"1" maxLength:"255"`
		Identifier       *string `json:"identifier,omitempty" minLength:"1" maxLength:"2048" doc:"New identifier, e.g. after a repository was renamed"`
		Environment      *string `json:"environment,omitempty" enum:"production,staging,development,test,none"`
		Exposure         *string `json:"exposure,omitempty" enum:"internet_facing,internal,isolated,unknown"`
		Criticality      *string `json:"criticality,omitempty" enum:"inherit,critical,high,medium,low"`
		DefaultVersionID *int64  `json:"default_version_id,omitempty" minimum:"1" doc:"Make another active or maintained version the default"`
		// A pointer to tell "absent" from "no tags".
		Tags     *[]string `json:"tags,omitempty" maxItems:"20" doc:"Replaces the asset's own tags; [] removes them all. Inherited tags are changed on the product"`
		Archived *bool     `json:"archived,omitempty" doc:"Archive (true) or restore (false) the asset. The findings of an archived asset stop counting in SLAs, dashboards and new trend days within a few minutes; if any counted, the Security Leads are notified. Restoring brings them back with their old due dates"`
	}
}

func registerAssets(api huma.API, svc *catalog.Service) {
	tags := []string{"Assets"}

	huma.Register(api, huma.Operation{
		OperationID: "list-assets",
		Method:      http.MethodGet,
		Path:        "/assets",
		Summary:     "List assets",
		Description: "Returns the visible assets ordered by name. The search matches the name and the identity key. Archived assets and assets of archived products or teams are only included on request.",
		Tags:        tags,
		Errors:      listErrors,
	}, func(ctx context.Context, in *ListAssetsInput) (*AssetListOutput, error) {
		page, err := svc.ListAssets(ctx, catalog.AssetListOptions{
			ProductID: in.ProductID, Type: catalog.AssetType(in.Type), Tags: in.Tag, Query: in.Q,
			IncludeArchived: in.IncludeArchived, Limit: in.Limit, Cursor: in.Cursor,
		})
		if err != nil {
			return nil, catalogError(err)
		}
		out := &AssetListOutput{Body: AssetList{Items: make([]Asset, 0, len(page.Items)), NextCursor: page.NextCursor}}
		for i := range page.Items {
			out.Body.Items = append(out.Body.Items, assetOut(page.Items[i]))
		}
		return out, nil
	})

	huma.Register(api, huma.Operation{
		OperationID:   "create-asset",
		Method:        http.MethodPost,
		Path:          "/assets",
		Summary:       "Create an asset",
		Description:   "Creates the asset together with its default version. The identifier is normalized, so different spellings of the same target (e.g. HTTPS and SSH repository URLs) are recognized as the same asset (409 identity_taken). A product holds at most catalog.max_assets_per_product assets, archived ones included (409 limit_reached); while other assets of the product are being created the request may answer 503 busy with Retry-After.",
		Tags:          tags,
		MaxBodyBytes:  catalogBodyLimit,
		DefaultStatus: http.StatusCreated,
		Errors:        append(slices.Clone(createErrors), http.StatusServiceUnavailable),
	}, func(ctx context.Context, in *CreateAssetInput) (*AssetOutput, error) {
		b := in.Body
		input := catalog.AssetInput{
			ProductID: b.ProductID, Type: catalog.AssetType(b.Type), Identifier: b.Identifier, Name: b.Name,
			Environment: catalog.Environment(b.Environment), Exposure: catalog.Exposure(b.Exposure),
			Criticality: catalog.Criticality(b.Criticality), Tags: b.Tags,
		}
		if v := b.DefaultVersion; v != nil {
			input.DefaultVersion = catalog.VersionInput{Name: v.Name, Kind: catalog.VersionKind(v.Kind), State: catalog.VersionState(v.State)}
		}
		a, err := svc.CreateAsset(ctx, input)
		if err != nil {
			return nil, catalogError(err)
		}
		return &AssetOutput{Body: assetOut(a)}, nil
	})

	huma.Register(api, huma.Operation{
		OperationID: "get-asset",
		Method:      http.MethodGet,
		Path:        "/assets/{id}",
		Summary:     "Get an asset",
		Tags:        tags,
		Errors:      readErrors,
	}, func(ctx context.Context, in *IDPath) (*AssetOutput, error) {
		a, err := svc.GetAsset(ctx, in.ID)
		if err != nil {
			return nil, catalogError(err)
		}
		return &AssetOutput{Body: assetOut(a)}, nil
	})

	huma.Register(api, huma.Operation{
		OperationID:  "update-asset",
		Method:       http.MethodPatch,
		Path:         "/assets/{id}",
		Summary:      "Change, archive or restore an asset",
		Description:  "Only the given fields change. The type cannot be changed. Assets of an archived product or team are read-only; an archived asset only accepts being restored. Lowering the effective criticality (inherit counts as the product's) needs catalog.manage in the global scope (403 criticality_lowered).",
		Tags:         tags,
		MaxBodyBytes: catalogBodyLimit,
		Errors:       updateErrors,
	}, func(ctx context.Context, in *UpdateAssetInput) (*AssetOutput, error) {
		b := in.Body
		a, err := svc.UpdateAsset(ctx, in.ID, catalog.AssetPatch{
			Name: b.Name, Identifier: b.Identifier,
			Environment:      enumPtr[catalog.Environment](b.Environment),
			Exposure:         enumPtr[catalog.Exposure](b.Exposure),
			Criticality:      enumPtr[catalog.Criticality](b.Criticality),
			DefaultVersionID: b.DefaultVersionID,
			Tags:             b.Tags,
			Archived:         b.Archived,
		})
		if err != nil {
			return nil, catalogError(err)
		}
		return &AssetOutput{Body: assetOut(a)}, nil
	})

	huma.Register(api, huma.Operation{
		OperationID:   "delete-asset",
		Method:        http.MethodDelete,
		Path:          "/assets/{id}",
		Summary:       "Delete an asset",
		Description:   "Deletes the asset and all its versions.",
		Tags:          tags,
		DefaultStatus: http.StatusNoContent,
		Errors:        deleteErrors,
	}, func(ctx context.Context, in *IDPath) (*struct{}, error) {
		return nil, catalogError(svc.DeleteAsset(ctx, in.ID))
	})
}
