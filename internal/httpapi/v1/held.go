package v1

import (
	"context"
	"errors"
	"net/http"
	"time"

	"github.com/danielgtaylor/huma/v2"

	"github.com/synt0x-lab/triagex/internal/authz"
	"github.com/synt0x-lab/triagex/internal/finding"
	"github.com/synt0x-lab/triagex/internal/importer"
)

// ScanMitigation is a finding a scan mitigated or held, in the scanned version.
type ScanMitigation struct {
	OccurrenceID    int64        `json:"occurrence_id"`
	FindingID       int64        `json:"finding_id"`
	Title           string       `json:"title"`
	Kind            string       `json:"kind" enum:"vulnerability,weakness,misconfiguration,secret,license"`
	Severity        string       `json:"severity" enum:"critical,high,medium,low,info,unknown" doc:"Effective severity"`
	VulnerabilityID string       `json:"vulnerability_id,omitempty"`
	Package         string       `json:"package,omitempty"`
	Status          string       `json:"status" enum:"open,mitigated" doc:"Current status in the version: a mitigated finding may have reopened since, a held one is open until confirmed"`
	MitigatedAt     *time.Time   `json:"mitigated_at,omitempty"`
	ConfirmedBy     *FindingUser `json:"confirmed_by,omitempty" doc:"Who confirmed the held mitigation"`
}

// ScanMitigationList is a page of a scan's mitigations.
type ScanMitigationList struct {
	Items      []ScanMitigation `json:"items" nullable:"false"`
	NextCursor string           `json:"next_cursor,omitempty" doc:"Cursor of the next page; absent on the last page"`
}

// ListScanMitigationsInput is the request of the list-scan-mitigations operation.
type ListScanMitigationsInput struct {
	IDPath
	View   string `query:"view" enum:"mitigated,held" default:"mitigated" doc:"mitigated: the findings the scan mitigated (also by a confirmation); held: the findings it would have mitigated, when its mitigations were held"`
	Limit  int    `query:"limit" minimum:"1" maximum:"200" default:"50" doc:"Maximum number of items"`
	Cursor string `query:"cursor" maxLength:"1024" doc:"next_cursor of the previous page"`
}

// ScanMitigationListOutput returns a page of a scan's mitigations.
type ScanMitigationListOutput struct {
	Body ScanMitigationList
}

func registerHeld(api huma.API, scans *importer.Service, findings *finding.Service) {
	tags := []string{"Scans"}
	resolveErrors := []int{http.StatusForbidden, http.StatusNotFound, http.StatusConflict}

	huma.Register(api, huma.Operation{
		OperationID: "confirm-held-mitigations",
		Method:      http.MethodPost,
		Path:        "/scans/{id}/held-mitigations/confirm",
		Summary:     "Confirm held mitigations",
		Description: "Mitigates the findings the scan would have mitigated when its mitigations were held as unusual (finding.triage or finding.triage.approve on the product; never the uploader: 403 own_upload). 409 not_held when nothing is waiting for confirmation, import_running while a scan of the same asset is imported. Audited.",
		Tags:        tags,
		Errors:      resolveErrors,
	}, func(ctx context.Context, in *IDPath) (*ScanOutput, error) {
		scan, err := scans.ConfirmHeld(ctx, in.ID)
		if err != nil {
			return nil, scanError(err)
		}
		return &ScanOutput{Body: scanOut(&scan)}, nil
	})

	huma.Register(api, huma.Operation{
		OperationID: "discard-held-mitigations",
		Method:      http.MethodPost,
		Path:        "/scans/{id}/held-mitigations/discard",
		Summary:     "Discard held mitigations",
		Description: "Drops the held mitigations: the findings stay open, and the scan's quality gate keeps failing. Same permissions and conflicts as confirming. Audited.",
		Tags:        tags,
		Errors:      resolveErrors,
	}, func(ctx context.Context, in *IDPath) (*ScanOutput, error) {
		scan, err := scans.DiscardHeld(ctx, in.ID)
		if err != nil {
			return nil, scanError(err)
		}
		return &ScanOutput{Body: scanOut(&scan)}, nil
	})

	huma.Register(api, huma.Operation{
		OperationID: "list-scan-mitigations",
		Method:      http.MethodGet,
		Path:        "/scans/{id}/mitigations",
		Summary:     "List the findings a scan mitigated or held",
		Description: "The findings the scan mitigated, or would have mitigated when its mitigations were held, with their current status (scan.view and finding.view on the product).",
		Tags:        tags,
		Errors:      []int{http.StatusForbidden, http.StatusNotFound, http.StatusUnprocessableEntity},
	}, func(ctx context.Context, in *ListScanMitigationsInput) (*ScanMitigationListOutput, error) {
		page, err := findings.ScanMitigations(ctx, in.ID, finding.ScanMitigationOptions{
			View: finding.MitigationsView(in.View), Limit: in.Limit, Cursor: in.Cursor,
		})
		if err != nil {
			if errors.Is(err, authz.ErrForbidden) {
				return nil, huma.Error403Forbidden("Listing the findings of a scan needs read access to findings (finding.view).")
			}
			return nil, findingError(err)
		}
		out := &ScanMitigationListOutput{Body: ScanMitigationList{
			Items: make([]ScanMitigation, 0, len(page.Items)), NextCursor: page.NextCursor,
		}}
		for i := range page.Items {
			m := &page.Items[i]
			out.Body.Items = append(out.Body.Items, ScanMitigation{
				OccurrenceID: m.OccurrenceID, FindingID: m.Finding.ID, Title: m.Finding.Title, Kind: string(m.Kind),
				Severity: string(m.Finding.Severity), VulnerabilityID: m.Finding.VulnerabilityID, Package: m.Finding.Package,
				Status: string(m.Status), MitigatedAt: optionalTime(m.MitigatedAt), ConfirmedBy: findingUserOut(m.ConfirmedBy),
			})
		}
		return out, nil
	})
}
