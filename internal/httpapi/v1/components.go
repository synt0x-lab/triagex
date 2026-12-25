package v1

import (
	"bufio"
	"context"
	"encoding/csv"
	"errors"
	"io"
	"log/slog"
	"mime"
	"net/http"
	"strconv"

	"github.com/danielgtaylor/huma/v2"

	"github.com/synt0x-lab/triagex/internal/component"
	"github.com/synt0x-lab/triagex/internal/finding"
)

// ComponentSummary is a component found by a search.
type ComponentSummary struct {
	ID                int64  `json:"id"`
	PackageKey        string `json:"package_key" example:"pkg:maven/org.apache.logging.log4j/log4j-core" doc:"The package URL without version and qualifiers, else name:<name>; the same key as a finding's package"`
	Ecosystem         string `json:"ecosystem" example:"maven" doc:"The package URL type; empty without a package URL"`
	Name              string `json:"name" example:"org.apache.logging.log4j/log4j-core"`
	ComponentVersions int    `json:"component_versions" doc:"Distinct versions of the component in the caller's products"`
	Products          int    `json:"products" doc:"The caller's products that contain the component"`
	Versions          int    `json:"versions" doc:"The versions of the caller's products that contain the component"`
}

// ComponentList is a page of a component search.
type ComponentList struct {
	Items      []ComponentSummary `json:"items" nullable:"false"`
	NextCursor string             `json:"next_cursor,omitempty" doc:"Cursor of the next page; absent on the last page"`
}

// ComponentListOutput returns a page of a component search.
type ComponentListOutput struct {
	Body ComponentList
}

// SearchComponentsInput are the parameters of a component search.
type SearchComponentsInput struct {
	Q               string `query:"q" required:"true" minLength:"2" maxLength:"512" example:"log4j-core" doc:"Start of a package URL (pkg:maven/org.apache.logging.log4j/log4j-core), of a name, or of the last segment of a name"`
	IncludeArchived bool   `query:"include_archived" doc:"Also count archived versions"`
	Limit           int    `query:"limit" minimum:"1" maximum:"200" default:"50" doc:"Maximum number of items"`
	Cursor          string `query:"cursor" maxLength:"1024" doc:"next_cursor of the previous page"`
}

// ComponentVersionCount is a component version and how many versions contain it.
type ComponentVersionCount struct {
	Version  string `json:"version" doc:"As the SBOMs wrote it; empty when they named none"`
	Versions int    `json:"versions"`
}

// Component is a component with its versions in the caller's products.
type Component struct {
	ID         int64                   `json:"id"`
	PackageKey string                  `json:"package_key"`
	Ecosystem  string                  `json:"ecosystem"`
	Name       string                  `json:"name"`
	Versions   []ComponentVersionCount `json:"versions" nullable:"false" doc:"Component versions in text order, at most 1,000"`
}

// ComponentOutput returns a component.
type ComponentOutput struct {
	Body Component
}

// GetComponentInput are the parameters of get-component.
type GetComponentInput struct {
	IDPath
	IncludeArchived bool `query:"include_archived" doc:"Also count archived versions"`
}

// ComponentContainer is a version that contains a component.
type ComponentContainer struct {
	ComponentVersion string            `json:"component_version"`
	PackageURL       string            `json:"package_url"`
	Dependency       string            `json:"dependency" enum:"direct,transitive,unknown"`
	Licenses         string            `json:"licenses" doc:"As the SBOM wrote them"`
	Format           string            `json:"format" enum:"cyclonedx,spdx" doc:"The scope that lists the component: format and tool"`
	Tool             string            `json:"tool"`
	Version          VersionRef        `json:"version"`
	VersionState     string            `json:"version_state" enum:"active,maintained,end_of_life,archived"`
	Asset            ComponentAssetRef `json:"asset"`
	Product          ComponentProduct  `json:"product"`
	LastScanID       int64             `json:"last_scan_id" doc:"The scan that listed it last"`
}

// ComponentAssetRef is the asset of a container.
type ComponentAssetRef struct {
	ID   int64  `json:"id"`
	Type string `json:"type"`
	Name string `json:"name"`
}

// ComponentProduct is the product of a container.
type ComponentProduct struct {
	ID   int64  `json:"id"`
	Slug string `json:"slug"`
	Name string `json:"name"`
}

// ComponentContainerList is a page of the versions that contain a component.
type ComponentContainerList struct {
	Items      []ComponentContainer `json:"items" nullable:"false"`
	NextCursor string               `json:"next_cursor,omitempty" doc:"Cursor of the next page; absent on the last page"`
}

// ComponentContainerListOutput returns a page of containers.
type ComponentContainerListOutput struct {
	Body ComponentContainerList
}

// ListComponentContainersInput are the parameters of list-component-versions.
type ListComponentContainersInput struct {
	IDPath
	Version         string `query:"version" maxLength:"255" doc:"Only this component version (exact text)"`
	IncludeArchived bool   `query:"include_archived" doc:"Also list archived versions"`
	Limit           int    `query:"limit" minimum:"1" maximum:"200" default:"50" doc:"Maximum number of items"`
	Cursor          string `query:"cursor" maxLength:"1024" doc:"next_cursor of the previous page"`
}

// VersionComponent is a component of a version.
type VersionComponent struct {
	ComponentID      int64  `json:"component_id"`
	PackageKey       string `json:"package_key"`
	Ecosystem        string `json:"ecosystem"`
	Name             string `json:"name"`
	ComponentVersion string `json:"component_version"`
	PackageURL       string `json:"package_url"`
	Dependency       string `json:"dependency" enum:"direct,transitive,unknown"`
	Licenses         string `json:"licenses"`
	Format           string `json:"format" enum:"cyclonedx,spdx"`
	Tool             string `json:"tool"`
	FirstScanID      int64  `json:"first_scan_id" doc:"The scan that listed it first in this scope"`
	LastScanID       int64  `json:"last_scan_id"`
}

// VersionComponentList is a page of a version's components.
type VersionComponentList struct {
	Items      []VersionComponent `json:"items" nullable:"false"`
	NextCursor string             `json:"next_cursor,omitempty" doc:"Cursor of the next page; absent on the last page"`
}

// VersionComponentListOutput returns a page of a version's components.
type VersionComponentListOutput struct {
	Body VersionComponentList
}

// ListVersionComponentsInput are the parameters of list-version-components.
type ListVersionComponentsInput struct {
	IDPath
	Limit  int    `query:"limit" minimum:"1" maximum:"200" default:"50" doc:"Maximum number of items"`
	Cursor string `query:"cursor" maxLength:"1024" doc:"next_cursor of the previous page"`
}

// versionComponentColumns are the columns of the CSV export of a version's components.
var versionComponentColumns = []string{
	"name", "version", "ecosystem", "package_url", "package_key", "dependency", "licenses", "format", "tool",
	"first_scan_id", "last_scan_id",
}

func componentError(err error) error {
	var ve *component.ValidationError
	switch {
	case errors.Is(err, component.ErrNotFound):
		return huma.Error404NotFound("Not found.")
	case errors.Is(err, component.ErrQueryTimeout):
		return unavailable("The query took too long. Narrow the search and try again.", finding.ReasonQueryTimeout, 0)
	case errors.As(err, &ve):
		return invalid(ve.Field, ve.Reason)
	default:
		return catalogError(err)
	}
}

func registerComponents(api huma.API, svc *component.Service) {
	tags := []string{"Components"}

	huma.Register(api, huma.Operation{
		OperationID: "search-components",
		Method:      http.MethodGet,
		Path:        "/components",
		Summary:     "Search components",
		Description: "Components that SBOMs list for versions of the caller's products (finding.view), whose package URL, name or last name segment starts with q, ordered by name. Counts cover the caller's products only; archived versions only on request. A component no visible version contains is not listed. Bounded by database.query_timeout (503 query_timeout).",
		Tags:        tags,
		Errors:      []int{http.StatusUnprocessableEntity, http.StatusServiceUnavailable},
	}, func(ctx context.Context, in *SearchComponentsInput) (*ComponentListOutput, error) {
		page, err := svc.Search(ctx, component.SearchOptions{
			Q: in.Q, IncludeArchived: in.IncludeArchived, Limit: in.Limit, Cursor: in.Cursor,
		})
		if err != nil {
			return nil, componentError(err)
		}
		out := &ComponentListOutput{Body: ComponentList{Items: make([]ComponentSummary, 0, len(page.Items)), NextCursor: page.NextCursor}}
		for _, c := range page.Items {
			out.Body.Items = append(out.Body.Items, ComponentSummary{
				ID: c.ID, PackageKey: c.PackageKey, Ecosystem: c.Ecosystem, Name: c.Name,
				ComponentVersions: c.ComponentVersions, Products: c.Products, Versions: c.Versions,
			})
		}
		return out, nil
	})

	huma.Register(api, huma.Operation{
		OperationID: "get-component",
		Method:      http.MethodGet,
		Path:        "/components/{id}",
		Summary:     "Get a component",
		Description: "The component with its versions in the caller's products. 404 when no version the caller may see contains it.",
		Tags:        tags,
		Errors:      []int{http.StatusNotFound, http.StatusServiceUnavailable},
	}, func(ctx context.Context, in *GetComponentInput) (*ComponentOutput, error) {
		c, err := svc.Get(ctx, in.ID, in.IncludeArchived)
		if err != nil {
			return nil, componentError(err)
		}
		out := &ComponentOutput{Body: Component{
			ID: c.ID, PackageKey: c.PackageKey, Ecosystem: c.Ecosystem, Name: c.Name,
			Versions: make([]ComponentVersionCount, 0, len(c.Versions)),
		}}
		for _, v := range c.Versions {
			out.Body.Versions = append(out.Body.Versions, ComponentVersionCount{Version: v.Version, Versions: v.Versions})
		}
		return out, nil
	})

	huma.Register(api, huma.Operation{
		OperationID: "list-component-versions",
		Method:      http.MethodGet,
		Path:        "/components/{id}/versions",
		Summary:     "List the versions that contain a component",
		Description: "The versions of the caller's products whose SBOMs list the component, one item per scope (format and tool) and component version. Containing a package says nothing about a vulnerability: only findings do.",
		Tags:        tags,
		Errors:      []int{http.StatusUnprocessableEntity, http.StatusServiceUnavailable},
	}, func(ctx context.Context, in *ListComponentContainersInput) (*ComponentContainerListOutput, error) {
		page, err := svc.Containers(ctx, in.ID, component.ContainerOptions{
			ComponentVersion: in.Version, IncludeArchived: in.IncludeArchived, Limit: in.Limit, Cursor: in.Cursor,
		})
		if err != nil {
			return nil, componentError(err)
		}
		out := &ComponentContainerListOutput{Body: ComponentContainerList{Items: make([]ComponentContainer, 0, len(page.Items)), NextCursor: page.NextCursor}}
		for i := range page.Items {
			c := &page.Items[i]
			out.Body.Items = append(out.Body.Items, ComponentContainer{
				ComponentVersion: c.ComponentVersion, PackageURL: c.PackageURL, Dependency: c.Dependency, Licenses: c.Licenses,
				Format: c.Format, Tool: c.Tool, Version: VersionRef{ID: c.Version.ID, Name: c.Version.Name},
				VersionState: string(c.VersionState),
				Asset:        ComponentAssetRef{ID: c.AssetID, Type: string(c.AssetType), Name: c.AssetName},
				Product:      ComponentProduct{ID: c.ProductID, Slug: c.ProductSlug, Name: c.ProductName},
				LastScanID:   c.LastScanID,
			})
		}
		return out, nil
	})

	huma.Register(api, huma.Operation{
		OperationID: "list-version-components",
		Method:      http.MethodGet,
		Path:        "/versions/{id}/components",
		Summary:     "List the components of a version",
		Description: "The components that the version's SBOMs list (finding.view on its product), ordered by name; one item per scope (format and tool) and component version.",
		Tags:        tags,
		Errors:      []int{http.StatusNotFound, http.StatusUnprocessableEntity, http.StatusServiceUnavailable},
	}, func(ctx context.Context, in *ListVersionComponentsInput) (*VersionComponentListOutput, error) {
		page, err := svc.ListVersionComponents(ctx, in.ID, in.Limit, in.Cursor)
		if err != nil {
			return nil, componentError(err)
		}
		out := &VersionComponentListOutput{Body: VersionComponentList{Items: make([]VersionComponent, 0, len(page.Items)), NextCursor: page.NextCursor}}
		for i := range page.Items {
			out.Body.Items = append(out.Body.Items, versionComponentOut(&page.Items[i]))
		}
		return out, nil
	})

	huma.Register(api, huma.Operation{
		OperationID: "export-version-components",
		Method:      http.MethodGet,
		Path:        "/versions/{id}/components/export",
		Summary:     "Export the components of a version",
		Description: "The version's components as CSV, in the list's order (finding.export on its product, 403 without it). Every export is audited (component.export) before the first row is sent. CSV cells that a spreadsheet would read as a formula start with an apostrophe. An error while sending aborts the response.",
		Tags:        tags,
		Errors:      []int{http.StatusForbidden, http.StatusNotFound, http.StatusServiceUnavailable},
		Responses: map[string]*huma.Response{
			"200": {
				Description: "The CSV file (Content-Disposition: attachment)",
				Content:     map[string]*huma.MediaType{"text/csv": {Schema: &huma.Schema{Type: huma.TypeString, Format: "binary"}}},
			},
		},
	}, func(ctx context.Context, in *IDPath) (*huma.StreamResponse, error) {
		// Authorized and audited before the status is sent, so that a refusal is an
		// error response.
		exp, err := svc.ExportVersionComponents(ctx, in.ID, "csv")
		if err != nil {
			return nil, componentError(err)
		}
		return &huma.StreamResponse{Body: func(hctx huma.Context) {
			name := "triagex-components-" + strconv.FormatInt(in.ID, 10) + ".csv"
			hctx.SetHeader("Content-Type", "text/csv; charset=utf-8")
			hctx.SetHeader("Content-Disposition", mime.FormatMediaType("attachment", map[string]string{"filename": name}))
			hctx.SetStatus(http.StatusOK)
			if err := writeVersionComponents(ctx, hctx.BodyWriter(), exp); err != nil {
				// The status is sent: abort, so that the client sees a failed download
				// rather than a file that ends early.
				slog.ErrorContext(ctx, "component export failed", "version_id", in.ID, "error", err)
				panic(http.ErrAbortHandler)
			}
		}}, nil
	})
}

// writeVersionComponents writes the CSV of an export.
func writeVersionComponents(ctx context.Context, out io.Writer, exp *component.VersionExport) error {
	buf := bufio.NewWriterSize(out, 64<<10)
	if _, err := buf.WriteString(utf8BOM); err != nil {
		return err
	}
	w := csv.NewWriter(buf)
	if err := w.Write(versionComponentColumns); err != nil {
		return err
	}
	for {
		batch, err := exp.Next(ctx)
		if err != nil {
			return err
		}
		if len(batch) == 0 {
			break
		}
		for i := range batch {
			vc := &batch[i]
			if err := w.Write([]string{
				csvCell(vc.Name), csvCell(vc.ComponentVersion), csvCell(vc.Ecosystem), csvCell(vc.PackageURL),
				csvCell(vc.PackageKey), vc.Dependency, csvCell(vc.Licenses), vc.Format, csvCell(vc.Tool),
				strconv.FormatInt(vc.FirstScanID, 10), strconv.FormatInt(vc.LastScanID, 10),
			}); err != nil {
				return err
			}
		}
	}
	w.Flush()
	if err := w.Error(); err != nil {
		return err
	}
	return buf.Flush()
}

func versionComponentOut(vc *component.VersionComponent) VersionComponent {
	return VersionComponent{
		ComponentID: vc.ComponentID, PackageKey: vc.PackageKey, Ecosystem: vc.Ecosystem, Name: vc.Name,
		ComponentVersion: vc.ComponentVersion, PackageURL: vc.PackageURL, Dependency: vc.Dependency, Licenses: vc.Licenses,
		Format: vc.Format, Tool: vc.Tool, FirstScanID: vc.FirstScanID, LastScanID: vc.LastScanID,
	}
}
