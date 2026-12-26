package v1

import (
	"context"
	"net/http"
	"time"

	"github.com/danielgtaylor/huma/v2"

	"github.com/synt0x-lab/triagex/internal/catalog"
)

// Product is a business application or service, owned by a team.
type Product struct {
	ID               int64   `json:"id"`
	Team             TeamRef `json:"team"`
	Slug             string  `json:"slug" example:"checkout" doc:"Globally unique key, used by CI pipelines to address the product"`
	Name             string  `json:"name" example:"Checkout"`
	Description      string  `json:"description"`
	Criticality      string  `json:"criticality" enum:"critical,high,medium,low" doc:"Business criticality, inherited by assets"`
	AutoCreateAssets bool    `json:"auto_create_assets" doc:"Scan imports may create assets that do not exist yet; otherwise uploads to unknown assets are rejected (409 asset_not_found)"`
	ReportQuota      *int64  `json:"report_quota,omitempty" doc:"The product's own storage quota (reports and attachments) in bytes; absent: the instance default (import.product_quota)"`
	// Automatic version archiving.
	VersionArchiving ProductArchivingBody `json:"version_archiving" doc:"The product's own thresholds of automatic version archiving; absent fields use the instance setting (get-version-archiving)"`
	// Computed by get-product and update-product only.
	ReportStorage *ProductReportStorage `json:"report_storage,omitempty" doc:"Stored reports and attachments against the storage quota; only in the responses of get-product and update-product"`
	Tags          []string              `json:"tags" nullable:"false" doc:"Tags from the tag catalog, ordered by name; the product's assets inherit them"`
	Archived      bool                  `json:"archived"`
	ArchivedAt    *time.Time            `json:"archived_at,omitempty"`
	CreatedAt     time.Time             `json:"created_at"`
	UpdatedAt     time.Time             `json:"updated_at"`
}

// ProductReportStorage is the use of a product's storage quota.
type ProductReportStorage struct {
	Used        int64 `json:"used" doc:"Bytes in storage: reports and attachments"`
	Reports     int64 `json:"reports" doc:"Bytes of the stored reports (as uploaded) that retention has not deleted yet"`
	Attachments int64 `json:"attachments" doc:"Bytes of the files attached to findings, until they are removed"`
	Quota       int64 `json:"quota" doc:"Effective quota in bytes: the product's own or the instance default; 0 means unlimited. Uploads beyond it answer 409 quota_exceeded"`
}

func productOut(p catalog.Product) Product {
	out := Product{
		ID: p.ID, Team: teamRef(p.Team), Slug: p.Slug, Name: p.Name, Description: p.Description,
		Criticality: string(p.Criticality), AutoCreateAssets: p.AutoCreateAssets,
		Tags:             nonNilStrings(p.Tags),
		VersionArchiving: ProductArchivingBody{BranchDays: p.Archiving.BranchDays, ReleaseDays: p.Archiving.ReleaseDays},
		Archived:         p.Archived(), ArchivedAt: archivedAt(p.ArchivedAt),
		CreatedAt: p.CreatedAt, UpdatedAt: p.UpdatedAt,
	}
	if p.ReportQuota > 0 {
		out.ReportQuota = &p.ReportQuota
	}
	if st := p.Storage; st != nil {
		out.ReportStorage = &ProductReportStorage{Used: st.Used, Reports: st.Reports, Attachments: st.Attachments, Quota: st.Quota}
	}
	return out
}

// ProductList is a page of products.
type ProductList struct {
	Items      []Product `json:"items" nullable:"false"`
	NextCursor string    `json:"next_cursor,omitempty" doc:"Cursor of the next page; absent on the last page"`
}

// ListProductsInput is the request of the list-products operation.
type ListProductsInput struct {
	ListParams
	TeamID int64    `query:"team_id" minimum:"0" doc:"Only products of this team"`
	Tag    []string `query:"tag" maxItems:"20" doc:"Only products with any of these tags (key or key:value); unknown tags match nothing"`
}

// ProductOutput returns a product.
type ProductOutput struct {
	Body Product
}

// ProductListOutput returns a page of products.
type ProductListOutput struct {
	Body ProductList
}

// CreateProductInput is the request of the create-product operation.
type CreateProductInput struct {
	Body struct {
		TeamID      int64  `json:"team_id" minimum:"1"`
		Slug        string `json:"slug" minLength:"1" maxLength:"64" example:"checkout"`
		Name        string `json:"name" minLength:"1" maxLength:"128" example:"Checkout"`
		Description string `json:"description,omitempty" maxLength:"2000"`
		Criticality string `json:"criticality,omitempty" enum:"critical,high,medium,low" doc:"Defaults to medium"`
		// A pointer: absent means the default (true).
		AutoCreateAssets *bool    `json:"auto_create_assets,omitempty" doc:"Defaults to true: scan imports may create assets"`
		Tags             []string `json:"tags,omitempty" maxItems:"20" doc:"Tags from the tag catalog (key or key:value); unknown tags answer 422"`
	}
}

// UpdateProductInput is the request of the update-product operation.
type UpdateProductInput struct {
	IDPath
	Body struct {
		TeamID           *int64  `json:"team_id,omitempty" minimum:"1" doc:"Move the product to another team"`
		Slug             *string `json:"slug,omitempty" minLength:"1" maxLength:"64" doc:"Changing the slug breaks CI pipelines that use the old one"`
		Name             *string `json:"name,omitempty" minLength:"1" maxLength:"128"`
		Description      *string `json:"description,omitempty" maxLength:"2000"`
		Criticality      *string `json:"criticality,omitempty" enum:"critical,high,medium,low"`
		AutoCreateAssets *bool   `json:"auto_create_assets,omitempty" doc:"Whether scan imports may create assets"`
		ReportQuota      *int64  `json:"report_quota,omitempty" minimum:"0" maximum:"1125899906842624" doc:"The product's own quota of stored reports in bytes (1 MiB to 1 PiB); 0 goes back to the instance default. Needs catalog.manage in the global scope (403 otherwise)"`
		// A pointer to tell "absent" from "no tags".
		Tags     *[]string `json:"tags,omitempty" maxItems:"20" doc:"Replaces the product's tags; [] removes them all"`
		Archived *bool     `json:"archived,omitempty" doc:"Archive (true) or restore (false) the product. The findings of an archived product stop counting in SLAs, dashboards and new trend days within a few minutes; if any counted, the Security Leads are notified. Restoring brings them back with their old due dates"`
	}
}

func registerProducts(api huma.API, svc *catalog.Service) {
	tags := []string{"Products"}

	huma.Register(api, huma.Operation{
		OperationID: "list-products",
		Method:      http.MethodGet,
		Path:        "/products",
		Summary:     "List products",
		Description: "Returns the visible products ordered by name. Archived products and products of archived teams are only included on request.",
		Tags:        tags,
		Errors:      listErrors,
	}, func(ctx context.Context, in *ListProductsInput) (*ProductListOutput, error) {
		page, err := svc.ListProducts(ctx, catalog.ProductListOptions{
			TeamID: in.TeamID, Tags: in.Tag, Query: in.Q, IncludeArchived: in.IncludeArchived, Limit: in.Limit,
			Cursor: in.Cursor,
		})
		if err != nil {
			return nil, catalogError(err)
		}
		out := &ProductListOutput{Body: ProductList{Items: make([]Product, 0, len(page.Items)), NextCursor: page.NextCursor}}
		for i := range page.Items {
			out.Body.Items = append(out.Body.Items, productOut(page.Items[i]))
		}
		return out, nil
	})

	huma.Register(api, huma.Operation{
		OperationID:   "create-product",
		Method:        http.MethodPost,
		Path:          "/products",
		Summary:       "Create a product",
		Tags:          tags,
		MaxBodyBytes:  catalogBodyLimit,
		DefaultStatus: http.StatusCreated,
		Errors:        createErrors,
	}, func(ctx context.Context, in *CreateProductInput) (*ProductOutput, error) {
		b := in.Body
		p, err := svc.CreateProduct(ctx, catalog.ProductInput{
			TeamID: b.TeamID, Slug: b.Slug, Name: b.Name, Description: b.Description,
			Criticality: catalog.Criticality(b.Criticality), AutoCreateAssets: b.AutoCreateAssets, Tags: b.Tags,
		})
		if err != nil {
			return nil, catalogError(err)
		}
		return &ProductOutput{Body: productOut(p)}, nil
	})

	huma.Register(api, huma.Operation{
		OperationID: "get-product",
		Method:      http.MethodGet,
		Path:        "/products/{id}",
		Summary:     "Get a product",
		Tags:        tags,
		Errors:      readErrors,
	}, func(ctx context.Context, in *IDPath) (*ProductOutput, error) {
		p, err := svc.GetProduct(ctx, in.ID)
		if err != nil {
			return nil, catalogError(err)
		}
		return &ProductOutput{Body: productOut(p)}, nil
	})

	huma.Register(api, huma.Operation{
		OperationID:  "update-product",
		Method:       http.MethodPatch,
		Path:         "/products/{id}",
		Summary:      "Change, move, archive or restore a product",
		Description:  "Only the given fields change. Moving a product requires permission in both teams. Products of an archived team are read-only; an archived product only accepts being restored. Changing report_quota needs catalog.manage in the global scope, so that a team cannot raise its own quota. Lowering the criticality needs it too (403 criticality_lowered): it lengthens the deadlines of the open findings.",
		Tags:         tags,
		MaxBodyBytes: catalogBodyLimit,
		Errors:       updateErrors,
	}, func(ctx context.Context, in *UpdateProductInput) (*ProductOutput, error) {
		b := in.Body
		p, err := svc.UpdateProduct(ctx, in.ID, catalog.ProductPatch{
			TeamID: b.TeamID, Slug: b.Slug, Name: b.Name, Description: b.Description,
			Criticality: enumPtr[catalog.Criticality](b.Criticality), AutoCreateAssets: b.AutoCreateAssets,
			ReportQuota: b.ReportQuota, Tags: b.Tags, Archived: b.Archived,
		})
		if err != nil {
			return nil, catalogError(err)
		}
		return &ProductOutput{Body: productOut(p)}, nil
	})

	huma.Register(api, huma.Operation{
		OperationID:   "delete-product",
		Method:        http.MethodDelete,
		Path:          "/products/{id}",
		Summary:       "Delete a product",
		Description:   "Only possible when the product has no assets, archived ones included (409 not_empty otherwise).",
		Tags:          tags,
		DefaultStatus: http.StatusNoContent,
		Errors:        deleteErrors,
	}, func(ctx context.Context, in *IDPath) (*struct{}, error) {
		return nil, catalogError(svc.DeleteProduct(ctx, in.ID))
	})
}

// enumPtr converts an optional string field to an optional domain enum.
func enumPtr[T ~string](s *string) *T {
	if s == nil {
		return nil
	}
	v := T(*s)
	return &v
}
