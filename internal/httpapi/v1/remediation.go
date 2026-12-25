package v1

import (
	"context"
	"net/http"

	"github.com/danielgtaylor/huma/v2"

	"github.com/synt0x-lab/triagex/internal/finding"
	"github.com/synt0x-lab/triagex/internal/importer/parser"
	"github.com/synt0x-lab/triagex/internal/severity"
)

// Remediation is the remediation view of a version or of a product.
type Remediation struct {
	Groups    []RemediationGroup `json:"groups" nullable:"false" doc:"Ordered by the severity counts (most critical first), then by the number of findings and the package"`
	Truncated bool               `json:"truncated" doc:"There were more groups than the 500 returned"`
	Totals    FixStateCounts     `json:"totals" doc:"Active vulnerabilities per fix state, also those in no group"`
}

// RemediationGroup is a package at an installed version for which the tools report
// the same fixed versions.
type RemediationGroup struct {
	Package          string         `json:"package" example:"pkg:npm/lodash" doc:"Package key; the findings list filters by it with package"`
	InstalledVersion string         `json:"installed_version" example:"4.17.15"`
	FixedVersions    []string       `json:"fixed_versions" nullable:"false" example:"[\"4.17.21\"]" doc:"As the tools report them, in a canonical (not a version) order; no version comparison is made"`
	Findings         int            `json:"findings" doc:"Active vulnerabilities fixed by the upgrade, as the tools report"`
	Assets           int            `json:"assets" doc:"Assets of those findings (1 for a version)"`
	BySeverity       SeverityCounts `json:"by_severity" doc:"The findings per effective severity"`
}

// FixStateCounts are counts per fix state.
type FixStateCounts struct {
	Available int `json:"available"`
	None      int `json:"none"`
	Unknown   int `json:"unknown"`
}

// RemediationOutput returns a remediation view.
type RemediationOutput struct {
	Body Remediation
}

func remediationOut(r *finding.Remediation) Remediation {
	out := Remediation{
		Groups: make([]RemediationGroup, 0, len(r.Groups)), Truncated: r.Truncated,
		Totals: FixStateCounts{
			Available: r.Totals[parser.FixAvailable], None: r.Totals[parser.FixNone], Unknown: r.Totals[parser.FixUnknown],
		},
	}
	for i := range r.Groups {
		g := &r.Groups[i]
		out.Groups = append(out.Groups, RemediationGroup{
			Package: g.Package, InstalledVersion: g.InstalledVersion, FixedVersions: g.FixedVersions,
			Findings: g.Findings, Assets: g.Assets,
			BySeverity: SeverityCounts{
				Critical: g.BySeverity[severity.Critical], High: g.BySeverity[severity.High],
				Medium: g.BySeverity[severity.Medium], Low: g.BySeverity[severity.Low],
				Info: g.BySeverity[severity.Info], Unknown: g.BySeverity[severity.Unknown],
			},
		})
	}
	return out
}

func registerRemediation(api huma.API, svc *finding.Service) {
	tags := []string{"Findings"}
	const common = " Groups the active vulnerabilities (open, new or confirmed) whose tools report a fixed version by package, installed version and fixed versions; versions are not compared. Requires finding.view on the product. A read that runs longer than database.query_timeout answers 503 with reason query_timeout."

	huma.Register(api, huma.Operation{
		OperationID: "get-version-remediation",
		Method:      http.MethodGet,
		Path:        "/versions/{id}/remediation",
		Summary:     "Get the remediation view of a version",
		Description: "What upgrading which package fixes in this version." + common,
		Tags:        tags,
		Errors:      []int{http.StatusNotFound, http.StatusServiceUnavailable},
	}, func(ctx context.Context, in *IDPath) (*RemediationOutput, error) {
		r, err := svc.VersionRemediation(ctx, in.ID)
		if err != nil {
			return nil, findingError(err)
		}
		return &RemediationOutput{Body: remediationOut(&r)}, nil
	})

	huma.Register(api, huma.Operation{
		OperationID: "get-product-remediation",
		Method:      http.MethodGet,
		Path:        "/products/{id}/remediation",
		Summary:     "Get the remediation view of a product",
		Description: "What upgrading which package fixes in the default versions of the product's assets that are not archived." + common,
		Tags:        tags,
		Errors:      []int{http.StatusNotFound, http.StatusServiceUnavailable},
	}, func(ctx context.Context, in *IDPath) (*RemediationOutput, error) {
		r, err := svc.ProductRemediation(ctx, in.ID)
		if err != nil {
			return nil, findingError(err)
		}
		return &RemediationOutput{Body: remediationOut(&r)}, nil
	})
}
