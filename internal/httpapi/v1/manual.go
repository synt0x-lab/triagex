package v1

import (
	"context"
	"errors"
	"net/http"
	"time"

	"github.com/danielgtaylor/huma/v2"

	"github.com/synt0x-lab/triagex/internal/authz"
	"github.com/synt0x-lab/triagex/internal/finding"
	"github.com/synt0x-lab/triagex/internal/importer/parser"
	"github.com/synt0x-lab/triagex/internal/manual"
	"github.com/synt0x-lab/triagex/internal/severity"
)

// dateLayout is the layout of dates (days) in the API.
const dateLayout = "2006-01-02"

// ManualContent is what a person writes about a manual finding or a draft.
type ManualContent struct {
	Kind        string   `json:"kind" enum:"vulnerability,weakness,misconfiguration,secret"`
	Title       string   `json:"title" minLength:"1" maxLength:"512"`
	Description string   `json:"description,omitempty" maxLength:"65536" doc:"Markdown (CommonMark with GitHub tables, task lists and strikethrough; raw HTML is shown as text); at most 64 KiB"`
	Remediation string   `json:"remediation,omitempty" maxLength:"65536" doc:"Markdown, as description"`
	References  []string `json:"references,omitempty" maxItems:"20" doc:"http or https URLs"`
	CWEs        []int    `json:"cwes,omitempty" maxItems:"20"`
	CVSSVector  string   `json:"cvss_vector,omitempty" maxLength:"256" doc:"A CVSS 3.0 or 3.1 base vector, or a CVSS 4.0 vector with base, threat and supplemental metrics; scored by the server, and the severity follows the score"`
	Severity    string   `json:"severity,omitempty" enum:"critical,high,medium,low,info" doc:"Required without cvss_vector; with one it must be empty or the score's"`
}

func (c *ManualContent) toDomain() finding.ManualContent {
	return finding.ManualContent{
		Kind: parser.Kind(c.Kind), Title: c.Title, Description: c.Description, Remediation: c.Remediation,
		References: c.References, CWEs: c.CWEs, CVSSVector: c.CVSSVector, Severity: severity.Level(c.Severity),
	}
}

// RatedContent is the content of a manual finding or draft with its rating.
type RatedContent struct {
	Kind           string       `json:"kind" enum:"vulnerability,weakness,misconfiguration,secret"`
	Title          string       `json:"title"`
	Description    string       `json:"description" doc:"Markdown"`
	Remediation    string       `json:"remediation" doc:"Markdown"`
	References     []string     `json:"references" nullable:"false"`
	CWEs           []int        `json:"cwes" nullable:"false"`
	CVSS           *FindingCVSS `json:"cvss,omitempty"`
	Severity       string       `json:"severity" enum:"critical,high,medium,low,info"`
	SeveritySource string       `json:"severity_source" enum:"parser,cvss" doc:"cvss when the severity follows the CVSS score; parser when the writer chose it"`
}

func ratedOut(r *finding.Rated) RatedContent {
	out := RatedContent{
		Kind: string(r.Kind), Title: r.Title, Description: r.Description, Remediation: r.Remediation,
		References: nonNilSlice(r.References), CWEs: nonNilSlice(r.CWEs), Severity: string(r.Severity),
		SeveritySource: string(r.SeveritySource),
	}
	if r.CVSS != nil {
		out.CVSS = &FindingCVSS{Version: r.CVSS.Version, Vector: r.CVSS.Vector, Score: r.CVSS.Score}
	}
	return out
}

func nonNilSlice[T any](s []T) []T {
	if s == nil {
		return []T{}
	}
	return s
}

// parseDay parses an optional day (YYYY-MM-DD) of field.
func parseDay(field, s string) (time.Time, error) {
	if s == "" {
		return time.Time{}, nil
	}
	t, err := time.Parse(dateLayout, s)
	if err != nil {
		return time.Time{}, invalid(field, "must be a date (YYYY-MM-DD)")
	}
	return t, nil
}

func formatDay(t time.Time) string {
	if t.IsZero() {
		return ""
	}
	return t.Format(dateLayout)
}

// manualError maps errors of the manual and finding packages.
func manualError(err error) error {
	var ve *finding.ValidationError
	var ce *manual.ConflictError
	var he huma.StatusError
	switch {
	case err == nil:
		return nil
	case errors.As(err, &he):
		return err
	case errors.Is(err, manual.ErrNotFound), errors.Is(err, finding.ErrNotFound):
		return huma.Error404NotFound("Not found.")
	case errors.Is(err, authz.ErrForbidden):
		return huma.Error403Forbidden("You are not allowed to perform this action.")
	case errors.Is(err, authz.ErrUnauthenticated):
		return huma.Error401Unauthorized("Authentication required.")
	case errors.Is(err, manual.ErrBusy):
		return tooManyRequests("A scan of the asset is being imported; try again in a moment.", "busy", 10*time.Second)
	case errors.As(err, &ce):
		return huma.Error409Conflict("The finding was changed meanwhile; reload it and try again.", &huma.ErrorDetail{
			Message: ce.Reason, Value: map[string]any{"reason": ce.Reason, "revision": ce.Revision},
		})
	case errors.As(err, &ve):
		return invalid(ve.Field, ve.Reason)
	default:
		return attachmentError(err)
	}
}

// CVSSScoreInput is the request of score-cvss.
type CVSSScoreInput struct {
	Body struct {
		Vector string `json:"vector" minLength:"1" maxLength:"256"`
	}
}

// CVSSScoreOutput is a scored vector.
type CVSSScoreOutput struct {
	Body struct {
		FindingCVSS
		Severity string `json:"severity" enum:"critical,high,medium,low,info" doc:"The qualitative band of the score"`
	}
}

// CreateManualFindingInput is the request of create-manual-finding.
type CreateManualFindingInput struct {
	Body struct {
		ManualContent
		AssetID      int64   `json:"asset_id" minimum:"1"`
		VersionIDs   []int64 `json:"version_ids,omitempty" maxItems:"20" doc:"Versions of the asset to report it in; default: the asset's default version"`
		DiscoveredOn string  `json:"discovered_on,omitempty" format:"date" doc:"When it was found; the SLA starts when it is entered"`
	}
}

// CreatedOutput returns the ID of a created object.
type CreatedOutput struct {
	Body struct {
		ID int64 `json:"id"`
	}
}

// ManualFinding is what only a manual finding has, with its content.
type ManualFinding struct {
	FindingID      int64        `json:"finding_id"`
	ProductID      int64        `json:"product_id"`
	AssessmentID   int64        `json:"assessment_id,omitempty" doc:"The assessment it was published from"`
	AssessmentName string       `json:"assessment_name,omitempty"`
	Content        RatedContent `json:"content"`
	DiscoveredOn   string       `json:"discovered_on,omitempty" format:"date"`
	CreatedBy      FindingUser  `json:"created_by"`
	Revision       int          `json:"revision" doc:"Pass it to update-manual-finding"`
	CreatedAt      time.Time    `json:"created_at"`
	UpdatedAt      time.Time    `json:"updated_at"`
	Retests        []Retest     `json:"retests" nullable:"false" doc:"Latest first, at most 200"`
	CanEdit        bool         `json:"can_edit" doc:"The caller may change it with update-manual-finding (finding.create on its product)"`
}

// Retest is a retest of a manual finding.
type Retest struct {
	ID          int64       `json:"id"`
	VersionID   int64       `json:"version_id"`
	VersionName string      `json:"version_name"`
	Result      string      `json:"result" enum:"fixed,present"`
	Note        string      `json:"note,omitempty"`
	ScanID      int64       `json:"scan_id" doc:"The manual scan that applied it"`
	By          FindingUser `json:"by"`
	At          time.Time   `json:"at"`
}

// ManualFindingOutput returns a manual finding.
type ManualFindingOutput struct {
	Body ManualFinding
}

// UpdateManualFindingInput is the request of update-manual-finding.
type UpdateManualFindingInput struct {
	IDPath
	Body struct {
		ManualContent
		DiscoveredOn  string  `json:"discovered_on,omitempty" format:"date"`
		Revision      int     `json:"revision" minimum:"0" doc:"revision of get-manual-finding"`
		AttachmentIDs []int64 `json:"attachment_ids,omitempty" maxItems:"10" doc:"Pending files of the caller on the finding to add as evidence"`
	}
}

// RetestInput is the request of retest-finding.
type RetestInput struct {
	IDPath
	Body struct {
		VersionID int64  `json:"version_id" minimum:"1"`
		Result    string `json:"result" enum:"fixed,present"`
		Note      string `json:"note,omitempty" maxLength:"4000"`
	}
}

// RetestOutput is what a retest changed.
type RetestOutput struct {
	Body struct {
		ID      int64 `json:"id"`
		ScanID  int64 `json:"scan_id"`
		Changed bool  `json:"changed" doc:"The occurrence was mitigated (fixed), or reopened or created (present)"`
	}
}

func registerManual(api huma.API, svc *manual.Service) {
	tags := []string{"Manual findings"}

	huma.Register(api, huma.Operation{
		OperationID:  "score-cvss",
		Method:       http.MethodPost,
		Path:         "/cvss/score",
		Summary:      "Score a CVSS vector",
		Description:  "Scores a CVSS 3.0 or 3.1 base vector, or a CVSS 4.0 vector (base, threat and supplemental metrics), as the server does for manual findings, and returns the canonical vector. Temporal and environmental metrics are refused (422 on vector). Any signed-in person.",
		Tags:         tags,
		MaxBodyBytes: accessBodyLimit,
		Errors:       []int{http.StatusUnprocessableEntity},
	}, func(_ context.Context, in *CVSSScoreInput) (*CVSSScoreOutput, error) {
		c, err := severity.ScoreVector(in.Body.Vector)
		var ve *severity.VectorError
		if errors.As(err, &ve) {
			return nil, invalid("vector", ve.Reason)
		}
		if err != nil {
			return nil, err
		}
		level, _ := severity.FromCVSS(c.Score)
		out := &CVSSScoreOutput{}
		out.Body.FindingCVSS = FindingCVSS{Version: c.Version, Vector: c.Vector, Score: c.Score}
		out.Body.Severity = string(level)
		return out, nil
	})

	huma.Register(api, huma.Operation{
		OperationID:   "create-manual-finding",
		Method:        http.MethodPost,
		Path:          "/findings",
		Summary:       "Enter a manual finding",
		Description:   "Enters a finding that no scanner reported (finding.create on the asset's product), in the given versions of the asset or its default version, through a manual scan. It is a finding like any other: triage, SLA, dashboards and gates count it. Upload evidence to it afterwards and add it with update-manual-finding. 429 busy while a scan of the asset is imported. Audited.",
		Tags:          tags,
		DefaultStatus: http.StatusCreated,
		MaxBodyBytes:  256 * 1024,
		Errors:        []int{http.StatusForbidden, http.StatusNotFound, http.StatusUnprocessableEntity, http.StatusTooManyRequests},
	}, func(ctx context.Context, in *CreateManualFindingInput) (*CreatedOutput, error) {
		day, err := parseDay("discovered_on", in.Body.DiscoveredOn)
		if err != nil {
			return nil, err
		}
		id, err := svc.Create(ctx, manual.CreateInput{
			AssetID: in.Body.AssetID, VersionIDs: in.Body.VersionIDs, Content: in.Body.toDomain(), DiscoveredOn: day,
		})
		if err != nil {
			return nil, manualError(err)
		}
		out := &CreatedOutput{}
		out.Body.ID = id
		return out, nil
	})

	huma.Register(api, huma.Operation{
		OperationID: "get-manual-finding",
		Method:      http.MethodGet,
		Path:        "/findings/{id}/manual",
		Summary:     "Get what only a manual finding has",
		Description: "Returns the content of a manual finding as its writers change it, its assessment, discovery day, writer and retests (finding.view). 404 for findings of scanners.",
		Tags:        tags,
		Errors:      readErrors,
	}, func(ctx context.Context, in *IDPath) (*ManualFindingOutput, error) {
		m, err := svc.Get(ctx, in.ID)
		if err != nil {
			return nil, manualError(err)
		}
		out := &ManualFindingOutput{Body: ManualFinding{
			FindingID: m.FindingID, ProductID: m.ProductID, AssessmentID: m.AssessmentID, AssessmentName: m.AssessmentName,
			Content: ratedOut(&m.Content), DiscoveredOn: formatDay(m.DiscoveredOn), CreatedBy: *findingUserOut(&m.CreatedBy),
			Revision: m.Revision, CreatedAt: m.CreatedAt, UpdatedAt: m.UpdatedAt, Retests: make([]Retest, 0, len(m.Retests)),
			CanEdit: m.CanEdit,
		}}
		for i := range m.Retests {
			r := &m.Retests[i]
			out.Body.Retests = append(out.Body.Retests, Retest{
				ID: r.ID, VersionID: r.VersionID, VersionName: r.VersionName, Result: r.Result, Note: r.Note,
				ScanID: r.ScanID, By: *findingUserOut(&r.By), At: r.At,
			})
		}
		return out, nil
	})

	huma.Register(api, huma.Operation{
		OperationID:   "update-manual-finding",
		Method:        http.MethodPatch,
		Path:          "/findings/{id}/manual",
		Summary:       "Change a manual finding",
		Description:   "Changes the content of a manual finding (finding.create on its product): title, description, remediation, references, CWEs, rating and discovery day; the kind does not change. attachment_ids adds pending files of the caller as evidence, which stays (only a purge removes it). 409 stale_revision with the current revision when it changed meanwhile. Recorded in the finding's history (manual_edited) and audited.",
		Tags:          tags,
		DefaultStatus: http.StatusNoContent,
		MaxBodyBytes:  256 * 1024,
		Errors:        updateErrors,
	}, func(ctx context.Context, in *UpdateManualFindingInput) (*struct{}, error) {
		day, err := parseDay("discovered_on", in.Body.DiscoveredOn)
		if err != nil {
			return nil, err
		}
		return nil, manualError(svc.Edit(ctx, in.ID, manual.EditInput{
			Content: in.Body.toDomain(), DiscoveredOn: day, Revision: in.Body.Revision, AttachmentIDs: in.Body.AttachmentIDs,
		}))
	})

	huma.Register(api, huma.Operation{
		OperationID:   "retest-finding",
		Method:        http.MethodPost,
		Path:          "/findings/{id}/retests",
		Summary:       "Record a retest of a manual finding",
		Description:   "Records the result of a retest in a version (finding.triage on the finding's product) through a manual scan: fixed mitigates the occurrence (the version must be one the finding occurs in), present keeps it open, reopens it, or reports it in a version it was not known in. Recorded in the finding's history (retested and the occurrence's change) and audited. 404 for findings of scanners; 429 busy while a scan of the asset is imported.",
		Tags:          tags,
		DefaultStatus: http.StatusCreated,
		MaxBodyBytes:  32 * 1024,
		Errors:        []int{http.StatusForbidden, http.StatusNotFound, http.StatusUnprocessableEntity, http.StatusTooManyRequests},
	}, func(ctx context.Context, in *RetestInput) (*RetestOutput, error) {
		res, err := svc.Retest(ctx, in.ID, manual.RetestInput{VersionID: in.Body.VersionID, Result: in.Body.Result, Note: in.Body.Note})
		if err != nil {
			return nil, manualError(err)
		}
		out := &RetestOutput{}
		out.Body.ID, out.Body.ScanID, out.Body.Changed = res.ID, res.ScanID, res.Changed
		return out, nil
	})
}
