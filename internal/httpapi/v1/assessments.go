package v1

import (
	"context"
	"errors"
	"net/http"
	"time"

	"github.com/danielgtaylor/huma/v2"

	"github.com/synt0x-lab/triagex/internal/assessment"
)

// AssessmentProduct is a product of an assessment.
type AssessmentProduct struct {
	ID     int64  `json:"id"`
	TeamID int64  `json:"team_id"`
	Slug   string `json:"slug"`
	Name   string `json:"name"`
}

// AssessmentAsset is an asset in the scope of an assessment.
type AssessmentAsset struct {
	ID        int64  `json:"id"`
	ProductID int64  `json:"product_id"`
	Name      string `json:"name"`
	Type      string `json:"type"`
}

// AssessmentTester is a TriageX user (user set) or an external person (name set).
type AssessmentTester struct {
	User *FindingUser `json:"user,omitempty"`
	Name string       `json:"name,omitempty"`
}

// AssessmentAccess is what the caller may do with an assessment.
type AssessmentAccess struct {
	Manage   bool    `json:"manage" doc:"Change and delete it (assessment.manage on every product)"`
	Tester   bool    `json:"tester" doc:"The caller is a listed tester"`
	ManageIn []int64 `json:"manage_in" nullable:"false" doc:"Products where the caller publishes drafts"`
	WriteIn  []int64 `json:"write_in" nullable:"false" doc:"Products where the caller reads and writes drafts"`
}

// Assessment is an assessment.
type Assessment struct {
	ID        int64               `json:"id"`
	Name      string              `json:"name"`
	Type      string              `json:"type" enum:"pentest,red_team,code_review,audit,bug_bounty,other"`
	Status    string              `json:"status" enum:"planned,in_progress,reporting,completed"`
	StartsOn  string              `json:"starts_on,omitempty" format:"date"`
	EndsOn    string              `json:"ends_on,omitempty" format:"date"`
	Scope     string              `json:"scope" doc:"Markdown"`
	Rules     string              `json:"rules" doc:"Rules of engagement, Markdown"`
	Revision  int                 `json:"revision" doc:"Pass it to update-assessment"`
	Products  []AssessmentProduct `json:"products" nullable:"false"`
	Assets    []AssessmentAsset   `json:"assets" nullable:"false" doc:"Assets the scope is narrowed to; a product without listed assets is in scope as a whole"`
	Testers   []AssessmentTester  `json:"testers" nullable:"false"`
	Published int                 `json:"published" doc:"Findings published from it"`
	CreatedBy FindingUser         `json:"created_by"`
	CreatedAt time.Time           `json:"created_at"`
	UpdatedAt time.Time           `json:"updated_at"`
	Access    AssessmentAccess    `json:"access"`
}

func assessmentOut(a *assessment.Assessment) Assessment {
	out := Assessment{
		ID: a.ID, Name: a.Name, Type: string(a.Type), Status: string(a.Status),
		StartsOn: formatDay(a.StartsOn), EndsOn: formatDay(a.EndsOn), Scope: a.Scope, Rules: a.Rules,
		Revision: a.Revision, Published: a.Published, CreatedBy: *findingUserOut(&a.CreatedBy),
		CreatedAt: a.CreatedAt, UpdatedAt: a.UpdatedAt,
		Products: make([]AssessmentProduct, 0, len(a.Products)),
		Assets:   make([]AssessmentAsset, 0, len(a.Assets)),
		Testers:  make([]AssessmentTester, 0, len(a.Testers)),
		Access: AssessmentAccess{
			Manage: a.Access.Manage, Tester: a.Access.Tester,
			ManageIn: nonNilSlice(a.Access.ManageIn), WriteIn: nonNilSlice(a.Access.WriteIn),
		},
	}
	for _, p := range a.Products {
		out.Products = append(out.Products, AssessmentProduct{ID: p.ID, TeamID: p.TeamID, Slug: p.Slug, Name: p.Name})
	}
	for _, r := range a.Assets {
		out.Assets = append(out.Assets, AssessmentAsset{ID: r.ID, ProductID: r.ProductID, Name: r.Name, Type: r.Type})
	}
	for _, t := range a.Testers {
		out.Testers = append(out.Testers, AssessmentTester{User: findingUserOut(t.User), Name: t.Name})
	}
	return out
}

// AssessmentOutput returns an assessment.
type AssessmentOutput struct {
	Body Assessment
}

// AssessmentTesterInput names a tester.
type AssessmentTesterInput struct {
	UserID int64  `json:"user_id,omitempty" minimum:"1" doc:"A TriageX user, who writes drafts where they may enter findings (finding.create)"`
	Name   string `json:"name,omitempty" maxLength:"128" doc:"An external person, shown only"`
}

// AssessmentBody is the content of an assessment.
type AssessmentBody struct {
	Name       string                  `json:"name" minLength:"1" maxLength:"200"`
	Type       string                  `json:"type" enum:"pentest,red_team,code_review,audit,bug_bounty,other"`
	Status     string                  `json:"status" enum:"planned,in_progress,reporting,completed"`
	StartsOn   string                  `json:"starts_on,omitempty" format:"date"`
	EndsOn     string                  `json:"ends_on,omitempty" format:"date"`
	Scope      string                  `json:"scope,omitempty" maxLength:"65536" doc:"Markdown"`
	Rules      string                  `json:"rules,omitempty" maxLength:"65536" doc:"Markdown"`
	ProductIDs []int64                 `json:"product_ids" minItems:"1" maxItems:"20"`
	AssetIDs   []int64                 `json:"asset_ids,omitempty" maxItems:"200"`
	Testers    []AssessmentTesterInput `json:"testers,omitempty" maxItems:"50"`
}

func (b *AssessmentBody) toDomain(revision int) (assessment.Input, error) {
	starts, err := parseDay("starts_on", b.StartsOn)
	if err != nil {
		return assessment.Input{}, err
	}
	ends, err := parseDay("ends_on", b.EndsOn)
	if err != nil {
		return assessment.Input{}, err
	}
	in := assessment.Input{
		Name: b.Name, Type: assessment.Type(b.Type), Status: assessment.Status(b.Status), StartsOn: starts, EndsOn: ends,
		Scope: b.Scope, Rules: b.Rules, ProductIDs: b.ProductIDs, AssetIDs: b.AssetIDs, Revision: revision,
	}
	for _, t := range b.Testers {
		in.Testers = append(in.Testers, assessment.TesterInput{UserID: t.UserID, Name: t.Name})
	}
	return in, nil
}

// CreateAssessmentInput is the request of create-assessment.
type CreateAssessmentInput struct {
	Body AssessmentBody
}

// UpdateAssessmentInput is the request of update-assessment.
type UpdateAssessmentInput struct {
	IDPath
	Body struct {
		AssessmentBody
		Revision int `json:"revision" minimum:"0"`
	}
}

// ListAssessmentsInput filters and pages the assessments.
type ListAssessmentsInput struct {
	Status    string `query:"status" enum:"planned,in_progress,reporting,completed"`
	ProductID int64  `query:"product_id" minimum:"0"`
	BeforeID  int64  `query:"before_id" minimum:"0" doc:"The next_before_id of the previous page"`
	Limit     int    `query:"limit" minimum:"1" maximum:"200" default:"50"`
}

// AssessmentSummary is an assessment in a list.
type AssessmentSummary struct {
	ID        int64     `json:"id"`
	Name      string    `json:"name"`
	Type      string    `json:"type" enum:"pentest,red_team,code_review,audit,bug_bounty,other"`
	Status    string    `json:"status" enum:"planned,in_progress,reporting,completed"`
	StartsOn  string    `json:"starts_on,omitempty" format:"date"`
	EndsOn    string    `json:"ends_on,omitempty" format:"date"`
	Drafts    int       `json:"drafts" doc:"Drafts not published"`
	Published int       `json:"published"`
	CreatedAt time.Time `json:"created_at"`
	UpdatedAt time.Time `json:"updated_at"`
}

// AssessmentListOutput is a page of assessments.
type AssessmentListOutput struct {
	Body struct {
		Items        []AssessmentSummary `json:"items" nullable:"false"`
		NextBeforeID int64               `json:"next_before_id,omitempty" doc:"Set when there may be more"`
	}
}

// AssessmentFinding is a finding published from an assessment.
type AssessmentFinding struct {
	ID                int64     `json:"id"`
	ProductID         int64     `json:"product_id"`
	Title             string    `json:"title"`
	Kind              string    `json:"kind" enum:"vulnerability,weakness,misconfiguration,secret"`
	Severity          string    `json:"severity" enum:"critical,high,medium,low,info,unknown" doc:"The severity of its sources"`
	EffectiveSeverity string    `json:"effective_severity" enum:"critical,high,medium,low,info,unknown" doc:"The override, else severity"`
	OpenCount         int       `json:"open_count"`
	ActiveCount       int       `json:"active_count"`
	DiscoveredOn      string    `json:"discovered_on,omitempty" format:"date"`
	PublishedAt       time.Time `json:"published_at"`
}

// AssessmentFindingsOutput lists findings of an assessment.
type AssessmentFindingsOutput struct {
	Body struct {
		Items []AssessmentFinding `json:"items" nullable:"false"`
	}
}

// Draft is a finding being written in an assessment.
type Draft struct {
	ID           int64        `json:"id"`
	AssessmentID int64        `json:"assessment_id"`
	ProductID    int64        `json:"product_id"`
	AssetID      int64        `json:"asset_id"`
	AssetName    string       `json:"asset_name"`
	VersionIDs   []int64      `json:"version_ids" nullable:"false" doc:"Empty: the asset's default version at publication"`
	Content      RatedContent `json:"content"`
	DiscoveredOn string       `json:"discovered_on,omitempty" format:"date"`
	Revision     int          `json:"revision"`
	CreatedBy    FindingUser  `json:"created_by"`
	UpdatedBy    FindingUser  `json:"updated_by"`
	CreatedAt    time.Time    `json:"created_at"`
	UpdatedAt    time.Time    `json:"updated_at"`
	FindingID    int64        `json:"finding_id,omitempty" doc:"Set once published; the draft is read-only then"`
	PublishedAt  *time.Time   `json:"published_at,omitempty"`
}

// DraftOutput returns a draft.
type DraftOutput struct {
	Body Draft
}

// DraftSummary is a draft in a list.
type DraftSummary struct {
	ID           int64       `json:"id"`
	ProductID    int64       `json:"product_id"`
	AssetID      int64       `json:"asset_id"`
	AssetName    string      `json:"asset_name"`
	Kind         string      `json:"kind" enum:"vulnerability,weakness,misconfiguration,secret"`
	Title        string      `json:"title"`
	Severity     string      `json:"severity" enum:"critical,high,medium,low,info"`
	CVSSScore    *float64    `json:"cvss_score,omitempty"`
	DiscoveredOn string      `json:"discovered_on,omitempty" format:"date"`
	Revision     int         `json:"revision"`
	CreatedBy    FindingUser `json:"created_by"`
	UpdatedAt    time.Time   `json:"updated_at"`
	FindingID    int64       `json:"finding_id,omitempty"`
	PublishedAt  *time.Time  `json:"published_at,omitempty"`
	Files        int         `json:"files"`
}

// DraftListOutput lists the drafts of an assessment.
type DraftListOutput struct {
	Body struct {
		Items []DraftSummary `json:"items" nullable:"false"`
	}
}

// DraftBody is the content of a draft.
type DraftBody struct {
	ManualContent
	AssetID      int64   `json:"asset_id" minimum:"1"`
	VersionIDs   []int64 `json:"version_ids,omitempty" maxItems:"20"`
	DiscoveredOn string  `json:"discovered_on,omitempty" format:"date"`
}

func (b *DraftBody) toDomain(revision int) (assessment.DraftInput, error) {
	day, err := parseDay("discovered_on", b.DiscoveredOn)
	if err != nil {
		return assessment.DraftInput{}, err
	}
	return assessment.DraftInput{
		AssetID: b.AssetID, VersionIDs: b.VersionIDs, Content: b.ManualContent.toDomain(), DiscoveredOn: day, Revision: revision,
	}, nil
}

// CreateDraftInput is the request of create-draft.
type CreateDraftInput struct {
	IDPath
	Body DraftBody
}

// UpdateDraftInput is the request of update-draft.
type UpdateDraftInput struct {
	IDPath
	Body struct {
		DraftBody
		Revision int `json:"revision" minimum:"0"`
	}
}

// PublishDraftsInput is the request of publish-drafts.
type PublishDraftsInput struct {
	IDPath
	Body struct {
		DraftIDs []int64 `json:"draft_ids" minItems:"1" maxItems:"200"`
	}
}

// PublishDraftsOutput is the result of a publication.
type PublishDraftsOutput struct {
	Body struct {
		Published []PublishedDraft `json:"published" nullable:"false"`
		ScanIDs   []int64          `json:"scan_ids" nullable:"false" doc:"The manual scans, one per product"`
		Files     int64            `json:"files" doc:"Files that became evidence"`
	}
}

// PublishedDraft maps a draft to its finding.
type PublishedDraft struct {
	DraftID   int64 `json:"draft_id"`
	FindingID int64 `json:"finding_id"`
}

// assessmentError maps errors of the assessment package.
func assessmentError(err error) error {
	var ce *assessment.ConflictError
	switch {
	case err == nil:
		return nil
	case errors.Is(err, assessment.ErrNotFound):
		return huma.Error404NotFound("Not found.")
	case errors.As(err, &ce):
		msg := "The assessment or draft was changed meanwhile; reload it and try again."
		switch ce.Reason {
		case assessment.ReasonHasPublished:
			msg = "Findings were published from the assessment; complete it instead of deleting it."
		case assessment.ReasonProductHasDrafts:
			msg = "A product with drafts stays in the assessment."
		case assessment.ReasonCompleted:
			msg = "The assessment is completed; its drafts are read-only."
		case assessment.ReasonPublished:
			msg = "The draft was published and is read-only."
		case assessment.ReasonLimitReached:
			msg = "The assessment has the most drafts allowed."
		}
		return huma.Error409Conflict(msg, &huma.ErrorDetail{
			Message: ce.Reason, Value: map[string]any{"reason": ce.Reason, "revision": ce.Revision},
		})
	default:
		return manualError(err)
	}
}

func draftOut(d *assessment.Draft) Draft {
	out := Draft{
		ID: d.ID, AssessmentID: d.AssessmentID, ProductID: d.ProductID, AssetID: d.AssetID, AssetName: d.AssetName,
		VersionIDs: nonNilSlice(d.VersionIDs), Content: ratedOut(&d.Content), DiscoveredOn: formatDay(d.DiscoveredOn),
		Revision: d.Revision, CreatedBy: *findingUserOut(&d.CreatedBy), UpdatedBy: *findingUserOut(&d.UpdatedBy),
		CreatedAt: d.CreatedAt, UpdatedAt: d.UpdatedAt, FindingID: d.FindingID, PublishedAt: optionalTime(d.PublishedAt),
	}
	return out
}

func registerAssessments(api huma.API, svc *assessment.Service) {
	tags := []string{"Assessments"}
	get := func(ctx context.Context, id int64) (*AssessmentOutput, error) {
		a, err := svc.Get(ctx, id)
		if err != nil {
			return nil, assessmentError(err)
		}
		return &AssessmentOutput{Body: assessmentOut(&a)}, nil
	}
	getDraft := func(ctx context.Context, id int64) (*DraftOutput, error) {
		d, err := svc.GetDraft(ctx, id)
		if err != nil {
			return nil, assessmentError(err)
		}
		return &DraftOutput{Body: draftOut(&d)}, nil
	}

	huma.Register(api, huma.Operation{
		OperationID: "list-assessments",
		Method:      http.MethodGet,
		Path:        "/assessments",
		Summary:     "List assessments",
		Description: "Returns the assessments the caller sees (of a product where they see findings, or where they are a tester), newest first.",
		Tags:        tags,
		Errors:      listErrors,
	}, func(ctx context.Context, in *ListAssessmentsInput) (*AssessmentListOutput, error) {
		limit := in.Limit
		items, err := svc.List(ctx, assessment.ListParams{
			Status: assessment.Status(in.Status), ProductID: in.ProductID, BeforeID: in.BeforeID, Limit: limit,
		})
		if err != nil {
			return nil, assessmentError(err)
		}
		out := &AssessmentListOutput{}
		out.Body.Items = make([]AssessmentSummary, 0, len(items))
		for i := range items {
			a := &items[i]
			out.Body.Items = append(out.Body.Items, AssessmentSummary{
				ID: a.ID, Name: a.Name, Type: string(a.Type), Status: string(a.Status),
				StartsOn: formatDay(a.StartsOn), EndsOn: formatDay(a.EndsOn), Drafts: a.Drafts, Published: a.Published,
				CreatedAt: a.CreatedAt, UpdatedAt: a.UpdatedAt,
			})
		}
		if len(items) == limit && limit > 0 {
			out.Body.NextBeforeID = items[len(items)-1].ID
		}
		return out, nil
	})

	huma.Register(api, huma.Operation{
		OperationID:   "create-assessment",
		Method:        http.MethodPost,
		Path:          "/assessments",
		Summary:       "Create an assessment",
		Description:   "Creates an assessment of one or more products (assessment.manage on each), with its scope, rules of engagement and testers. Audited.",
		Tags:          tags,
		DefaultStatus: http.StatusCreated,
		MaxBodyBytes:  256 * 1024,
		Errors:        createErrors,
	}, func(ctx context.Context, in *CreateAssessmentInput) (*AssessmentOutput, error) {
		input, err := in.Body.toDomain(0)
		if err != nil {
			return nil, err
		}
		id, err := svc.Create(ctx, input)
		if err != nil {
			return nil, assessmentError(err)
		}
		return get(ctx, id)
	})

	huma.Register(api, huma.Operation{
		OperationID: "get-assessment",
		Method:      http.MethodGet,
		Path:        "/assessments/{id}",
		Summary:     "Get an assessment",
		Description: "Returns an assessment with its scope, testers and the caller's access (whoever sees findings of one of its products, and its testers).",
		Tags:        tags,
		Errors:      readErrors,
	}, func(ctx context.Context, in *IDPath) (*AssessmentOutput, error) {
		return get(ctx, in.ID)
	})

	huma.Register(api, huma.Operation{
		OperationID:  "update-assessment",
		Method:       http.MethodPut,
		Path:         "/assessments/{id}",
		Summary:      "Change an assessment",
		Description:  "Changes an assessment (assessment.manage on every product, before and after). A product with drafts stays (409 product_has_drafts); 409 stale_revision with the current revision when it changed meanwhile. Audited.",
		Tags:         tags,
		MaxBodyBytes: 256 * 1024,
		Errors:       updateErrors,
	}, func(ctx context.Context, in *UpdateAssessmentInput) (*AssessmentOutput, error) {
		input, err := in.Body.toDomain(in.Body.Revision)
		if err != nil {
			return nil, err
		}
		if err := svc.Update(ctx, in.ID, input); err != nil {
			return nil, assessmentError(err)
		}
		return get(ctx, in.ID)
	})

	huma.Register(api, huma.Operation{
		OperationID:   "delete-assessment",
		Method:        http.MethodDelete,
		Path:          "/assessments/{id}",
		Summary:       "Delete an assessment",
		Description:   "Deletes an assessment without published findings (assessment.manage on every product; 409 has_published otherwise), with its drafts and files. Audited.",
		Tags:          tags,
		DefaultStatus: http.StatusNoContent,
		Errors:        deleteErrors,
	}, func(ctx context.Context, in *IDPath) (*struct{}, error) {
		return nil, assessmentError(svc.Delete(ctx, in.ID))
	})

	huma.Register(api, huma.Operation{
		OperationID: "list-assessment-findings",
		Method:      http.MethodGet,
		Path:        "/assessments/{id}/findings",
		Summary:     "List the findings of an assessment",
		Description: "Returns the findings published from an assessment in the products where the caller sees findings.",
		Tags:        tags,
		Errors:      readErrors,
	}, func(ctx context.Context, in *IDPath) (*AssessmentFindingsOutput, error) {
		items, err := svc.ListFindings(ctx, in.ID)
		if err != nil {
			return nil, assessmentError(err)
		}
		out := &AssessmentFindingsOutput{}
		out.Body.Items = make([]AssessmentFinding, 0, len(items))
		for i := range items {
			f := &items[i]
			out.Body.Items = append(out.Body.Items, AssessmentFinding{
				ID: f.ID, ProductID: f.ProductID, Title: f.Title, Kind: f.Kind, Severity: f.Severity,
				EffectiveSeverity: f.EffectiveSeverity, OpenCount: f.OpenCount, ActiveCount: f.ActiveCount,
				DiscoveredOn: formatDay(f.DiscoveredOn), PublishedAt: f.PublishedAt,
			})
		}
		return out, nil
	})

	huma.Register(api, huma.Operation{
		OperationID: "list-drafts",
		Method:      http.MethodGet,
		Path:        "/assessments/{id}/drafts",
		Summary:     "List the drafts of an assessment",
		Description: "Returns the drafts of an assessment in the products where the caller writes drafts (assessment.manage there, or a tester with finding.create there), published ones included.",
		Tags:        tags,
		Errors:      readErrors,
	}, func(ctx context.Context, in *IDPath) (*DraftListOutput, error) {
		items, err := svc.ListDrafts(ctx, in.ID)
		if err != nil {
			return nil, assessmentError(err)
		}
		out := &DraftListOutput{}
		out.Body.Items = make([]DraftSummary, 0, len(items))
		for i := range items {
			d := &items[i]
			s := DraftSummary{
				ID: d.ID, ProductID: d.ProductID, AssetID: d.AssetID, AssetName: d.AssetName, Kind: string(d.Content.Kind),
				Title: d.Content.Title, Severity: string(d.Content.Severity), DiscoveredOn: formatDay(d.DiscoveredOn),
				Revision: d.Revision, CreatedBy: *findingUserOut(&d.CreatedBy), UpdatedAt: d.UpdatedAt,
				FindingID: d.FindingID, PublishedAt: optionalTime(d.PublishedAt), Files: d.Files,
			}
			if d.Content.CVSS != nil {
				score := d.Content.CVSS.Score
				s.CVSSScore = &score
			}
			out.Body.Items = append(out.Body.Items, s)
		}
		return out, nil
	})

	huma.Register(api, huma.Operation{
		OperationID:   "create-draft",
		Method:        http.MethodPost,
		Path:          "/assessments/{id}/drafts",
		Summary:       "Write a draft",
		Description:   "Writes a draft of a finding in an assessment that is not completed (409 assessment_completed), for an asset in its scope in a product where the caller writes drafts. Drafts are seen by their writers only until they are published. Audited.",
		Tags:          tags,
		DefaultStatus: http.StatusCreated,
		MaxBodyBytes:  256 * 1024,
		Errors:        updateErrors,
	}, func(ctx context.Context, in *CreateDraftInput) (*DraftOutput, error) {
		input, err := in.Body.toDomain(0)
		if err != nil {
			return nil, err
		}
		id, err := svc.CreateDraft(ctx, in.ID, input)
		if err != nil {
			return nil, assessmentError(err)
		}
		return getDraft(ctx, id)
	})

	huma.Register(api, huma.Operation{
		OperationID: "get-draft",
		Method:      http.MethodGet,
		Path:        "/drafts/{id}",
		Summary:     "Get a draft",
		Description: "Returns a draft to its writers.",
		Tags:        tags,
		Errors:      readErrors,
	}, func(ctx context.Context, in *IDPath) (*DraftOutput, error) {
		return getDraft(ctx, in.ID)
	})

	huma.Register(api, huma.Operation{
		OperationID:  "update-draft",
		Method:       http.MethodPut,
		Path:         "/drafts/{id}",
		Summary:      "Change a draft",
		Description:  "Changes a draft that is not published (409 draft_published) of an assessment that is not completed; the asset stays in the draft's product. 409 stale_revision with the current revision when it changed meanwhile. Audited.",
		Tags:         tags,
		MaxBodyBytes: 256 * 1024,
		Errors:       updateErrors,
	}, func(ctx context.Context, in *UpdateDraftInput) (*DraftOutput, error) {
		input, err := in.Body.toDomain(in.Body.Revision)
		if err != nil {
			return nil, err
		}
		if err := svc.UpdateDraft(ctx, in.ID, input); err != nil {
			return nil, assessmentError(err)
		}
		return getDraft(ctx, in.ID)
	})

	huma.Register(api, huma.Operation{
		OperationID:   "delete-draft",
		Method:        http.MethodDelete,
		Path:          "/drafts/{id}",
		Summary:       "Delete a draft",
		Description:   "Deletes a draft that is not published, with its files (its writers). Audited.",
		Tags:          tags,
		DefaultStatus: http.StatusNoContent,
		Errors:        deleteErrors,
	}, func(ctx context.Context, in *IDPath) (*struct{}, error) {
		return nil, assessmentError(svc.DeleteDraft(ctx, in.ID))
	})

	huma.Register(api, huma.Operation{
		OperationID:  "publish-drafts",
		Method:       http.MethodPost,
		Path:         "/assessments/{id}/publish",
		Summary:      "Publish drafts as findings",
		Description:  "Publishes drafts of an assessment as manual findings (assessment.manage on the product of every draft): one manual scan per product, the drafts' files become evidence of the findings, and the drafts become read-only. All are published or none; a draft whose asset or versions were archived meanwhile is refused (422 on draft_ids). 429 busy while a scan of one of the assets is imported. Audited.",
		Tags:         tags,
		MaxBodyBytes: 16 * 1024,
		Errors:       []int{http.StatusForbidden, http.StatusNotFound, http.StatusConflict, http.StatusUnprocessableEntity, http.StatusTooManyRequests},
	}, func(ctx context.Context, in *PublishDraftsInput) (*PublishDraftsOutput, error) {
		pub, err := svc.Publish(ctx, in.ID, in.Body.DraftIDs)
		if err != nil {
			return nil, assessmentError(err)
		}
		out := &PublishDraftsOutput{}
		out.Body.ScanIDs, out.Body.Files = nonNilSlice(pub.ScanIDs), pub.Files
		out.Body.Published = make([]PublishedDraft, 0, len(pub.Findings))
		for _, id := range in.Body.DraftIDs {
			out.Body.Published = append(out.Body.Published, PublishedDraft{DraftID: id, FindingID: pub.Findings[id]})
		}
		return out, nil
	})
}
