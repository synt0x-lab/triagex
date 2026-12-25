package v1

import (
	"context"
	"net/http"
	"time"

	"github.com/danielgtaylor/huma/v2"

	"github.com/synt0x-lab/triagex/internal/catalog"
)

// VersionArchivingSettings is the instance setting of automatic version
// archiving.
type VersionArchivingSettings struct {
	Mode        string `json:"mode" enum:"disabled,dry_run,enabled" doc:"disabled: the job does nothing; dry_run (the default until an Instance Admin decides): the job only counts what it would archive; enabled: it archives stale versions"`
	BranchDays  int    `json:"branch_days" minimum:"0" maximum:"3650" doc:"Days without a scan after which an active branch version is archived; 0 never. Default 30"`
	ReleaseDays int    `json:"release_days" minimum:"0" maximum:"3650" doc:"Days without a scan after which an active release version is archived; 0 never (the default)"`
}

func versionArchivingOut(v catalog.VersionArchiving) VersionArchivingSettings {
	return VersionArchivingSettings{Mode: string(v.Mode), BranchDays: v.BranchDays, ReleaseDays: v.ReleaseDays}
}

// VersionArchivingOutput returns the archiving setting.
type VersionArchivingOutput struct {
	Body VersionArchivingSettings
}

// UpdateVersionArchivingInput is the request of update-version-archiving.
type UpdateVersionArchivingInput struct {
	Body VersionArchivingSettings
}

// ArchivingRun is the result of a run of the archiving job.
type ArchivingRun struct {
	At        time.Time `json:"at"`
	Mode      string    `json:"mode" enum:"dry_run,enabled"`
	Stale     int       `json:"stale" doc:"Stale versions found"`
	Archived  int       `json:"archived" doc:"Versions archived; 0 in a dry run"`
	Remaining int       `json:"remaining" doc:"Stale versions left for the next runs (at most 5,000 are archived per run)"`
}

// StaleVersion is a version that the archiving job would archive now.
type StaleVersion struct {
	ID            int64      `json:"id"`
	Name          string     `json:"name"`
	Kind          string     `json:"kind" enum:"branch,release"`
	LastScanAt    *time.Time `json:"last_scan_at,omitempty" doc:"Upload time of the newest scan; absent if never scanned (the creation counts)"`
	CreatedAt     time.Time  `json:"created_at"`
	Asset         NamedRef   `json:"asset"`
	Product       NamedRef   `json:"product"`
	ThresholdDays int        `json:"threshold_days" doc:"The threshold that applies: the product's own or the instance's"`
}

// NamedRef names a catalog object.
type NamedRef struct {
	ID   int64  `json:"id"`
	Name string `json:"name"`
}

// VersionArchivingPreview is what the archiving job would archive now.
type VersionArchivingPreview struct {
	Setting  VersionArchivingSettings `json:"setting"`
	LastRun  *ArchivingRun            `json:"last_run,omitempty" doc:"The last run of the hourly job; absent before the first"`
	Total    int                      `json:"total" doc:"Stale versions now"`
	Versions []StaleVersion           `json:"versions" nullable:"false" doc:"The first 100 stale versions, by ID"`
}

// VersionArchivingPreviewOutput returns the preview.
type VersionArchivingPreviewOutput struct {
	Body VersionArchivingPreview
}

// ProductArchivingBody overrides the archiving thresholds of a product.
type ProductArchivingBody struct {
	BranchDays  *int `json:"branch_days,omitempty" minimum:"0" maximum:"3650" doc:"Days without a scan after which the product's active branch versions are archived; 0 never; absent: the instance setting"`
	ReleaseDays *int `json:"release_days,omitempty" minimum:"0" maximum:"3650" doc:"The same for release versions"`
}

// SetProductArchivingInput is the request of set-product-archiving.
type SetProductArchivingInput struct {
	IDPath
	Body ProductArchivingBody
}

func registerVersionArchiving(api huma.API, svc *catalog.Service) {
	tags := []string{"Versions"}

	huma.Register(api, huma.Operation{
		OperationID: "get-version-archiving",
		Method:      http.MethodGet,
		Path:        "/settings/version-archiving",
		Summary:     "Get the instance setting of automatic version archiving",
		Description: "The mode and the thresholds of the hourly job that archives stale versions. Every authenticated caller may read them.",
		Tags:        tags,
	}, func(ctx context.Context, _ *struct{}) (*VersionArchivingOutput, error) {
		v, err := svc.VersionArchiving(ctx)
		if err != nil {
			return nil, catalogError(err)
		}
		return &VersionArchivingOutput{Body: versionArchivingOut(v)}, nil
	})

	huma.Register(api, huma.Operation{
		OperationID:  "update-version-archiving",
		Method:       http.MethodPut,
		Path:         "/settings/version-archiving",
		Summary:      "Change the instance setting of automatic version archiving",
		Description:  "Needs settings.manage in the global scope (Instance Admin). A change is audited as settings.version_archiving_update. Archived versions stop counting in dashboards and SLAs; a new scan reactivates them. The default version of an asset, maintained and end-of-life versions are never archived.",
		Tags:         tags,
		MaxBodyBytes: catalogBodyLimit,
		Errors:       []int{http.StatusForbidden, http.StatusUnprocessableEntity},
	}, func(ctx context.Context, in *UpdateVersionArchivingInput) (*VersionArchivingOutput, error) {
		v, err := svc.SetVersionArchiving(ctx, catalog.VersionArchiving{
			Mode: catalog.ArchivingMode(in.Body.Mode), BranchDays: in.Body.BranchDays, ReleaseDays: in.Body.ReleaseDays,
		})
		if err != nil {
			return nil, catalogError(err)
		}
		return &VersionArchivingOutput{Body: versionArchivingOut(v)}, nil
	})

	huma.Register(api, huma.Operation{
		OperationID: "preview-version-archiving",
		Method:      http.MethodGet,
		Path:        "/settings/version-archiving/preview",
		Summary:     "Show what automatic version archiving would archive now",
		Description: "The stale versions under the current setting (their number and the first 100) and the result of the job's last run. Needs settings.manage in the global scope. Empty when the mode is disabled.",
		Tags:        tags,
		Errors:      []int{http.StatusForbidden},
	}, func(ctx context.Context, _ *struct{}) (*VersionArchivingPreviewOutput, error) {
		p, err := svc.VersionArchivingPreview(ctx)
		if err != nil {
			return nil, catalogError(err)
		}
		out := VersionArchivingPreview{
			Setting: versionArchivingOut(p.Setting), Total: p.Total, Versions: make([]StaleVersion, len(p.Versions)),
		}
		if r := p.LastRun; r != nil {
			out.LastRun = &ArchivingRun{At: r.At, Mode: string(r.Mode), Stale: r.Stale, Archived: r.Archived, Remaining: r.Remaining}
		}
		for i := range p.Versions {
			v := &p.Versions[i]
			out.Versions[i] = StaleVersion{
				ID: v.ID, Name: v.Name, Kind: string(v.Kind), LastScanAt: optionalTimePtr(v.LastScanAt), CreatedAt: v.CreatedAt,
				Asset: NamedRef{ID: v.Asset.ID, Name: v.Asset.Name}, Product: NamedRef{ID: v.Product.ID, Name: v.Product.Name},
				ThresholdDays: v.ThresholdDays,
			}
		}
		return &VersionArchivingPreviewOutput{Body: out}, nil
	})

	huma.Register(api, huma.Operation{
		OperationID:  "set-product-archiving",
		Method:       http.MethodPut,
		Path:         "/products/{id}/version-archiving",
		Summary:      "Override the archiving thresholds of a product",
		Description:  "Replaces the product's thresholds of automatic version archiving: absent fields use the instance setting, 0 never archives. Needs catalog.manage on the product; audited as product.update. The instance's mode applies: nothing is archived in a dry run.",
		Tags:         []string{"Products"},
		MaxBodyBytes: catalogBodyLimit,
		Errors:       updateErrors,
	}, func(ctx context.Context, in *SetProductArchivingInput) (*ProductOutput, error) {
		p, err := svc.SetProductArchiving(ctx, in.ID, catalog.ProductArchiving{
			BranchDays: in.Body.BranchDays, ReleaseDays: in.Body.ReleaseDays,
		})
		if err != nil {
			return nil, catalogError(err)
		}
		return &ProductOutput{Body: productOut(p)}, nil
	})
}
