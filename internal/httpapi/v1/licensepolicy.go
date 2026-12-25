package v1

import (
	"context"
	"errors"
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/danielgtaylor/huma/v2"

	"github.com/synt0x-lab/triagex/internal/license"
)

// licensePolicyBodyLimit bounds a license policy change: up to license.MaxEntries
// licenses of some 60 bytes each.
const licensePolicyBodyLimit = 256 * 1024

// LicensePolicyDocument is the instance license policy.
type LicensePolicyDocument struct {
	SchemaVersion     int                  `json:"schema_version" enum:"1"`
	Default           string               `json:"default" enum:"allowed,review,denied" doc:"Category of SPDX licenses the list does not rate"`
	Unrecognized      string               `json:"unrecognized" enum:"allowed,review,denied" doc:"Category of licenses that are reported but are no SPDX license (a name without alias, a LicenseRef- the list does not rate)"`
	NotReported       string               `json:"not_reported" enum:"allowed,review,denied" doc:"Category of components without license data (none, NOASSERTION, NONE)"`
	IncludeOSPackages bool                 `json:"include_os_packages" doc:"Evaluate the packages of operating system distributions (apk, deb, rpm, alpm, opkg) too"`
	Licenses          []LicensePolicyEntry `json:"licenses" maxItems:"2000" nullable:"false" doc:"Categories of SPDX license IDs (current, as the SPDX list spells them) and LicenseRef-s; each at most once"`
}

// LicensePolicyEntry rates one license.
type LicensePolicyEntry struct {
	ID       string `json:"id" minLength:"1" maxLength:"112"`
	Category string `json:"category" enum:"allowed,review,denied"`
}

func licenseDocumentOut(p *license.Policy) LicensePolicyDocument {
	d := LicensePolicyDocument{
		SchemaVersion: license.SchemaVersion, Default: string(p.Default), Unrecognized: string(p.Unrecognized),
		NotReported: string(p.NotReported), IncludeOSPackages: p.IncludeOSPackages,
		Licenses: make([]LicensePolicyEntry, 0, len(p.Licenses)),
	}
	for id, c := range p.Licenses {
		d.Licenses = append(d.Licenses, LicensePolicyEntry{ID: id, Category: string(c)})
	}
	slices.SortFunc(d.Licenses, func(a, b LicensePolicyEntry) int { return strings.Compare(a.ID, b.ID) })
	return d
}

func (d *LicensePolicyDocument) toPolicy() (license.Policy, error) {
	p := license.Policy{
		Default: license.Category(d.Default), Unrecognized: license.Category(d.Unrecognized),
		NotReported: license.Category(d.NotReported), IncludeOSPackages: d.IncludeOSPackages,
		Licenses: make(map[string]license.Category, len(d.Licenses)),
	}
	for _, e := range d.Licenses {
		if _, dup := p.Licenses[e.ID]; dup {
			return license.Policy{}, &license.ValidationError{Field: "licenses." + e.ID, Reason: "listed more than once"}
		}
		p.Licenses[e.ID] = license.Category(e.Category)
	}
	return p, nil
}

// LicensePolicy is the stored instance license policy.
type LicensePolicy struct {
	Revision  int          `json:"revision" doc:"Send it with changes (optimistic concurrency); 0 for the policy installed with TriageX"`
	UpdatedBy *FindingUser `json:"updated_by,omitempty" doc:"Absent for the policy installed with TriageX"`
	UpdatedAt *time.Time   `json:"updated_at,omitempty"`
	// The job runs every minute; a large instance takes minutes.
	EvaluationPending bool                  `json:"evaluation_pending" doc:"License findings are being re-evaluated after a change; until then the findings of stored components follow the previous policy (new imports follow this one)"`
	EvaluatedAt       *time.Time            `json:"evaluated_at,omitempty" doc:"When the stored components were last evaluated"`
	Document          LicensePolicyDocument `json:"document"`
}

func licensePolicyOut(st *license.Stored) LicensePolicy {
	out := LicensePolicy{
		Revision: st.Revision, UpdatedAt: st.UpdatedAt, EvaluationPending: st.Pending(),
		Document: licenseDocumentOut(&st.Policy),
	}
	if u := st.UpdatedBy; u != nil {
		out.UpdatedBy = &FindingUser{ID: u.ID, Username: u.Username, DisplayName: u.DisplayName, Disabled: u.Disabled}
	}
	if e := st.Evaluated; e != nil {
		at := e.At
		out.EvaluatedAt = &at
	}
	return out
}

// LicensePolicyOutput returns the license policy.
type LicensePolicyOutput struct {
	Body LicensePolicy
}

// SetLicensePolicyInput is the request of the set-license-policy operation.
type SetLicensePolicyInput struct {
	Body struct {
		Document LicensePolicyDocument `json:"document"`
		Revision int                   `json:"revision" minimum:"0" doc:"Revision of the policy the change is based on"`
	}
}

// SPDXLicense is a license of the SPDX license list.
type SPDXLicense struct {
	ID   string `json:"id"`
	Name string `json:"name"`
}

// SPDXLicensesOutput returns the SPDX license list.
type SPDXLicensesOutput struct {
	Body struct {
		ListVersion string        `json:"list_version" doc:"Version of the SPDX license list built into TriageX"`
		Licenses    []SPDXLicense `json:"licenses" nullable:"false" doc:"Current licenses (not deprecated), by ID"`
	}
}

func licenseError(err error) error {
	var ve *license.ValidationError
	switch {
	case errors.Is(err, license.ErrStaleRevision):
		return conflict(map[string]string{
			"stale_revision": "The license policy was changed meanwhile; reload it and try again.",
		}, "stale_revision", "body.revision")
	case errors.As(err, &ve):
		return invalid("body.document."+ve.Field, ve.Reason)
	default:
		return catalogError(err)
	}
}

func registerLicensePolicy(api huma.API, svc *license.Service) {
	tags := []string{"License policy"}

	huma.Register(api, huma.Operation{
		OperationID: "get-license-policy",
		Method:      http.MethodGet,
		Path:        "/license-policy",
		Summary:     "Get the license policy",
		Description: "The instance license policy, which decides the license findings of components. Readable with finding.view anywhere, so that teams know why a license finding exists.",
		Tags:        tags,
		Errors:      []int{http.StatusForbidden},
	}, func(ctx context.Context, _ *struct{}) (*LicensePolicyOutput, error) {
		st, err := svc.Policy(ctx)
		if err != nil {
			return nil, licenseError(err)
		}
		return &LicensePolicyOutput{Body: licensePolicyOut(&st)}, nil
	})

	huma.Register(api, huma.Operation{
		OperationID:  "set-license-policy",
		Method:       http.MethodPut,
		Path:         "/license-policy",
		Summary:      "Replace the license policy",
		Description:  "New imports evaluate with it at once; the license findings of stored components are re-evaluated in the background (evaluation_pending). Exceptions for single packages are triage decisions on their findings. Requires risk_policy.manage. Audited.",
		Tags:         tags,
		MaxBodyBytes: licensePolicyBodyLimit,
		Errors:       []int{http.StatusForbidden, http.StatusConflict, http.StatusUnprocessableEntity},
	}, func(ctx context.Context, in *SetLicensePolicyInput) (*LicensePolicyOutput, error) {
		p, err := in.Body.Document.toPolicy()
		if err != nil {
			return nil, licenseError(err)
		}
		st, err := svc.SetPolicy(ctx, p, in.Body.Revision)
		if err != nil {
			return nil, licenseError(err)
		}
		return &LicensePolicyOutput{Body: licensePolicyOut(&st)}, nil
	})

	huma.Register(api, huma.Operation{
		OperationID: "list-spdx-licenses",
		Method:      http.MethodGet,
		Path:        "/license-policy/spdx-licenses",
		Summary:     "List the SPDX licenses",
		Description: "The SPDX license list TriageX recognizes, for editing the license policy. Readable like the policy.",
		Tags:        tags,
		Errors:      []int{http.StatusForbidden},
	}, func(ctx context.Context, _ *struct{}) (*SPDXLicensesOutput, error) {
		all, err := svc.Catalog(ctx)
		if err != nil {
			return nil, licenseError(err)
		}
		out := &SPDXLicensesOutput{}
		out.Body.ListVersion = license.ListVersion
		out.Body.Licenses = make([]SPDXLicense, 0, len(all))
		for _, l := range all {
			if !l.Deprecated {
				out.Body.Licenses = append(out.Body.Licenses, SPDXLicense{ID: l.ID, Name: l.Name})
			}
		}
		return out, nil
	})
}
