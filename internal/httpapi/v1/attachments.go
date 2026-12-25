package v1

import (
	"context"
	"encoding/hex"
	"errors"
	"io"
	"log/slog"
	"mime"
	"mime/multipart"
	"net/http"
	"strconv"
	"time"

	"github.com/danielgtaylor/huma/v2"

	"github.com/synt0x-lab/triagex/internal/attachment"
	"github.com/synt0x-lab/triagex/internal/authz"
	"github.com/synt0x-lab/triagex/internal/httpapi/middleware"
	"github.com/synt0x-lab/triagex/internal/importer"
)

// AttachmentConfig configures the attachment operations.
type AttachmentConfig struct {
	// Timeout is how long one upload or download may take (import.upload_timeout).
	Timeout time.Duration
}

// previewCSP is the policy of inline image previews: nothing may load or run, and
// the response is sandboxed should a browser ever render it as a document.
const previewCSP = "default-src 'none'; sandbox"

// previewMaxAge is how long browsers may reuse a preview. Short, so that a purged
// image does not stay visible for long in an open page.
const previewMaxAge = "private, max-age=300"

// attachmentFormLimit bounds the multipart overhead beyond the file.
const attachmentFormLimit = 16 * 1024

// AttachmentParent is what a bound file belongs to.
type AttachmentParent struct {
	Type string `json:"type" enum:"comment,decision,proposal,evidence,draft,assessment" doc:"evidence: of a manual finding (the ID is the finding's); draft and assessment: files of a draft or an assessment"`
	ID   int64  `json:"id"`
}

// Attachment is a file on a finding, a draft or an assessment, or the placeholder of
// a removed one.
type Attachment struct {
	ID           int64             `json:"id"`
	FindingID    int64             `json:"finding_id,omitempty" doc:"Absent for files of drafts and assessments"`
	DraftID      int64             `json:"draft_id,omitempty" doc:"The draft of a draft's file, and the draft that evidence was published from"`
	AssessmentID int64             `json:"assessment_id,omitempty" doc:"The assessment of an assessment's file"`
	Parent       *AttachmentParent `json:"parent,omitempty" doc:"Absent while the file is pending: only its uploader sees it, until a comment, decision, proposal or a change of a manual finding binds it (within 24 hours)"`
	FileName     string            `json:"file_name" doc:"As uploaded (base name only); shown and offered as the download name, never used as a path"`
	Kind         string            `json:"kind" enum:"image,pdf,text,archive" doc:"Detected from the content"`
	MediaType    string            `json:"media_type" doc:"Of the detected type; downloads are always sent as application/octet-stream"`
	Size         int64             `json:"size" doc:"Bytes"`
	SHA256       string            `json:"sha256" doc:"Hex SHA-256 of the content, for comparing evidence with its source"`
	Width        int               `json:"width,omitempty" doc:"Images: pixels"`
	Height       int               `json:"height,omitempty" doc:"Images: pixels"`
	// Previewable images are shown inline through preview-attachment.
	Previewable   bool         `json:"previewable,omitempty" doc:"An image that preview-attachment shows inline"`
	UploadedBy    FindingUser  `json:"uploaded_by"`
	CreatedAt     time.Time    `json:"created_at"`
	BoundAt       *time.Time   `json:"bound_at,omitempty"`
	Removal       string       `json:"removal,omitempty" enum:"deleted,purged,expired" doc:"Set for removed files: the row stays as a placeholder, the file is gone"`
	RemovedAt     *time.Time   `json:"removed_at,omitempty"`
	RemovedBy     *FindingUser `json:"removed_by,omitempty"`
	RemovalReason string       `json:"removal_reason,omitempty" doc:"The reason of a purge"`
}

func attachmentUser(u *attachment.UserRef) *FindingUser {
	if u == nil {
		return nil
	}
	return &FindingUser{ID: u.ID, Username: u.Username, DisplayName: u.DisplayName, Disabled: u.Disabled}
}

func attachmentOut(a *attachment.Attachment) Attachment {
	out := Attachment{
		ID: a.ID, FindingID: a.FindingID, DraftID: a.DraftID, AssessmentID: a.AssessmentID, FileName: a.FileName, Kind: string(a.Kind), MediaType: a.MediaType,
		Size: a.Size, SHA256: hex.EncodeToString(a.SHA256), Width: a.Width, Height: a.Height,
		Previewable: a.Previewable(), UploadedBy: *attachmentUser(&a.UploadedBy), CreatedAt: a.CreatedAt,
		BoundAt: optionalTime(a.BoundAt), Removal: string(a.Removal), RemovedAt: optionalTime(a.RemovedAt),
		RemovedBy: attachmentUser(a.RemovedBy), RemovalReason: a.RemovalReason,
	}
	if a.Parent != nil {
		out.Parent = &AttachmentParent{Type: string(a.Parent.Type), ID: a.Parent.ID}
	}
	return out
}

// AttachmentOutput returns an attachment.
type AttachmentOutput struct {
	Body Attachment
}

// AttachmentListOutput returns the attachments of a finding.
type AttachmentListOutput struct {
	Body struct {
		Items []Attachment `json:"items" nullable:"false"`
	}
}

// UploadAttachmentInput is the request of the upload-finding-attachment operation;
// the handler streams the multipart body itself (see UploadScanInput).
type UploadAttachmentInput struct {
	IDPath
	hctx huma.Context
}

// Resolve captures the request context, from which the handler streams the body.
func (in *UploadAttachmentInput) Resolve(ctx huma.Context) []error {
	in.hctx = ctx
	return nil
}

// PurgeAttachmentInput is the request of the purge-attachment operation.
type PurgeAttachmentInput struct {
	IDPath
	Body struct {
		Reason string `json:"reason" minLength:"1" maxLength:"1000" doc:"Why the file must not be kept; shown in the finding's history and audited"`
	}
}

// attachmentError maps the attachment package's errors.
func attachmentError(err error) error {
	var (
		ve *attachment.ValidationError
		ce *attachment.ConflictError
		qe *attachment.QuotaError
	)
	switch {
	case err == nil:
		return nil
	case errors.Is(err, attachment.ErrNotFound):
		return huma.Error404NotFound("Not found.")
	case errors.Is(err, attachment.ErrRemoved):
		return huma.NewError(http.StatusGone, "The file was removed; only its placeholder is left.")
	case errors.Is(err, authz.ErrForbidden):
		return huma.Error403Forbidden("You are not allowed to perform this action.")
	case errors.Is(err, authz.ErrUnauthenticated):
		return huma.Error401Unauthorized("Authentication required.")
	case errors.Is(err, attachment.ErrTooLarge), errors.Is(err, errRequestTooLarge):
		return huma.Error413RequestEntityTooLarge("The file is larger than the server accepts (attachments.max_size).")
	case errors.Is(err, attachment.ErrBusy):
		return tooManyRequests("Other uploads to the product are being recorded; try again in a moment.", importer.ReasonBusy, 5*time.Second)
	case errors.As(err, &qe):
		return huma.Error409Conflict(
			"The product's stored reports and attachments reached its storage quota. Reports are deleted by retention; a Security Lead can raise the product's quota.",
			&huma.ErrorDetail{Message: importer.ReasonQuotaExceeded, Value: map[string]any{
				"reason": importer.ReasonQuotaExceeded, "used": qe.Used, "quota": qe.Quota,
			}},
		)
	case errors.As(err, &ce):
		msg := "The file cannot be changed."
		switch ce.Reason {
		case attachment.ReasonLimitReached:
			msg = "Too many files: a finding has at most " + strconv.Itoa(attachment.MaxPerFinding) +
				", and a person at most " + strconv.Itoa(attachment.MaxPendingPerPerson) + " not yet attached to a comment or decision."
		case attachment.ReasonKept:
			msg = "Files of decisions and proposals, and the evidence of manual findings, stay; the security team can purge one with a reason."
		case attachment.ReasonPublished:
			msg = "The draft was published; its files are evidence of the finding."
		case attachment.ReasonNotPurgeable:
			msg = "Files of drafts and assessments are deleted, not purged."
		case "assessment_completed":
			msg = "The assessment is completed; its drafts are read-only."
		}
		return huma.Error409Conflict(msg, &huma.ErrorDetail{Message: ce.Reason, Value: map[string]any{"reason": ce.Reason}})
	case errors.As(err, &ve):
		return invalid(ve.Field, ve.Reason)
	default:
		return err
	}
}

// attachmentRequestBody documents the multipart form, which the handler reads itself.
func attachmentRequestBody() *huma.RequestBody {
	return &huma.RequestBody{
		Required: true,
		Content: map[string]*huma.MediaType{
			"multipart/form-data": {Schema: &huma.Schema{
				Type:     huma.TypeObject,
				Required: []string{"file"},
				Properties: map[string]*huma.Schema{
					"file": {
						Type: huma.TypeString, Format: "binary",
						Description: "The file, with its name: PNG, JPEG, GIF or WebP images, PDF, UTF-8 text (.txt, .log, .md, .json, .xml, .csv, .har, .yaml, .yml, .http) or ZIP, gzip and 7z archives. The type is decided by the content; the extension must agree with it",
					},
				},
			}},
		},
	}
}

func registerAttachments(api huma.API, svc *attachment.Service, cfg AttachmentConfig) {
	tags := []string{"Attachments"}

	huma.Register(api, huma.Operation{
		OperationID:   "upload-finding-attachment",
		Method:        http.MethodPost,
		Path:          "/findings/{id}/attachments",
		Summary:       "Upload a file for a finding",
		Description:   "Stores a file as a pending attachment of the caller, who must be allowed to comment on or triage the finding. Pass its ID in attachment_ids of a comment, decision or proposal on the same finding within 24 hours; files nobody attaches are removed. Accepted: images, PDF, UTF-8 text and archives, decided by the content (422 on file otherwise); at most attachments.max_size (413). Limits: 200 files per finding, 50 pending files per person (409 limit_reached). The file counts against the product's storage quota with its reports (409 quota_exceeded with used and quota). Audited.",
		Tags:          tags,
		DefaultStatus: http.StatusCreated,
		Errors: []int{
			http.StatusBadRequest, http.StatusForbidden, http.StatusNotFound, http.StatusConflict,
			http.StatusRequestEntityTooLarge, http.StatusUnsupportedMediaType, http.StatusUnprocessableEntity,
			http.StatusTooManyRequests,
		},
	}, func(ctx context.Context, in *UploadAttachmentInput) (*AttachmentOutput, error) {
		a, err := uploadAttachment(ctx, in.hctx, func(ctx context.Context) (*attachment.Upload, error) {
			return svc.Prepare(ctx, in.ID)
		}, svc, cfg)
		if err != nil {
			return nil, attachmentError(err)
		}
		return &AttachmentOutput{Body: attachmentOut(&a)}, nil
	})
	if path := api.OpenAPI().Paths["/findings/{id}/attachments"]; path != nil && path.Post != nil {
		path.Post.RequestBody = attachmentRequestBody()
	}

	// Files of drafts and assessments: bound at once.
	owners := []struct {
		op, path, what, desc string
		prepare              func(context.Context, int64) (*attachment.Upload, error)
		list                 func(context.Context, int64) ([]attachment.Attachment, error)
	}{
		{
			op: "draft", path: "/drafts/{id}/attachments", what: "a draft",
			desc:    "Stores a file of a draft that is not published (its writers: assessment.manage on the draft's product, or a tester of the assessment with finding.create there). Publishing the draft makes its files evidence of the finding. At most 50 files per draft (409 limit_reached); the file counts against the product's storage quota (409 quota_exceeded). 409 draft_published, assessment_completed. Audited.",
			prepare: svc.PrepareDraft, list: svc.ListDraft,
		},
		{
			op: "assessment", path: "/assessments/{id}/attachments", what: "an assessment",
			desc:    "Stores a file of an assessment, such as its scope document, rules of engagement or report (assessment.manage on every product of the assessment). Files of assessments belong to no product and count against no quota; at most 50 per assessment (409 limit_reached). Audited.",
			prepare: svc.PrepareAssessment, list: svc.ListAssessment,
		},
	}
	for _, o := range owners {
		huma.Register(api, huma.Operation{
			OperationID:   "upload-" + o.op + "-attachment",
			Method:        http.MethodPost,
			Path:          o.path,
			Summary:       "Upload a file for " + o.what,
			Description:   o.desc + " Accepted types and size as for upload-finding-attachment.",
			Tags:          tags,
			DefaultStatus: http.StatusCreated,
			Errors: []int{
				http.StatusBadRequest, http.StatusForbidden, http.StatusNotFound, http.StatusConflict,
				http.StatusRequestEntityTooLarge, http.StatusUnsupportedMediaType, http.StatusUnprocessableEntity,
				http.StatusTooManyRequests,
			},
		}, func(ctx context.Context, in *UploadAttachmentInput) (*AttachmentOutput, error) {
			a, err := uploadAttachment(ctx, in.hctx, func(ctx context.Context) (*attachment.Upload, error) {
				return o.prepare(ctx, in.ID)
			}, svc, cfg)
			if err != nil {
				return nil, attachmentError(err)
			}
			return &AttachmentOutput{Body: attachmentOut(&a)}, nil
		})
		if path := api.OpenAPI().Paths[o.path]; path != nil && path.Post != nil {
			path.Post.RequestBody = attachmentRequestBody()
		}
		huma.Register(api, huma.Operation{
			OperationID: "list-" + o.op + "-attachments",
			Method:      http.MethodGet,
			Path:        o.path,
			Summary:     "List the files of " + o.what,
			Description: "Returns the files of " + o.what + ", removed ones as placeholders, oldest first, to whoever sees it (drafts: their writers; assessments: whoever sees the assessment). The files of a published draft are evidence of its finding and listed there.",
			Tags:        tags,
			Errors:      readErrors,
		}, func(ctx context.Context, in *IDPath) (*AttachmentListOutput, error) {
			items, err := o.list(ctx, in.ID)
			if err != nil {
				return nil, attachmentError(err)
			}
			out := &AttachmentListOutput{}
			out.Body.Items = make([]Attachment, 0, len(items))
			for i := range items {
				out.Body.Items = append(out.Body.Items, attachmentOut(&items[i]))
			}
			return out, nil
		})
	}

	huma.Register(api, huma.Operation{
		OperationID: "list-finding-attachments",
		Method:      http.MethodGet,
		Path:        "/findings/{id}/attachments",
		Summary:     "List the files of a finding",
		Description: "Returns the files of the finding's comments, decisions and proposals, removed ones as placeholders, and the caller's pending files of it, oldest first (finding.view).",
		Tags:        tags,
		Errors:      readErrors,
	}, func(ctx context.Context, in *IDPath) (*AttachmentListOutput, error) {
		items, err := svc.List(ctx, in.ID)
		if err != nil {
			return nil, attachmentError(err)
		}
		out := &AttachmentListOutput{}
		out.Body.Items = make([]Attachment, 0, len(items))
		for i := range items {
			out.Body.Items = append(out.Body.Items, attachmentOut(&items[i]))
		}
		return out, nil
	})

	huma.Register(api, huma.Operation{
		OperationID: "download-attachment",
		Method:      http.MethodGet,
		Path:        "/attachments/{id}/download",
		Summary:     "Download a file",
		Description: "Returns the file as uploaded (finding.view, or whoever sees the draft or assessment; pending files only to their uploader), always as application/octet-stream with Content-Disposition: attachment. Audited. 410 for removed files.",
		Tags:        tags,
		Errors:      []int{http.StatusForbidden, http.StatusNotFound, http.StatusGone},
		Responses: map[string]*huma.Response{
			"200": {
				Description: "The file",
				Content: map[string]*huma.MediaType{
					"application/octet-stream": {Schema: &huma.Schema{Type: huma.TypeString, Format: "binary"}},
				},
			},
		},
	}, func(ctx context.Context, in *IDPath) (*huma.StreamResponse, error) {
		a, f, err := svc.Open(ctx, in.ID)
		if err != nil {
			return nil, attachmentError(err)
		}
		return &huma.StreamResponse{Body: func(hctx huma.Context) {
			defer func() { _ = f.Close() }()
			if err := middleware.ExtendDeadlines(ctx, cfg.Timeout); err != nil {
				slog.WarnContext(ctx, "extending download deadline failed", "error", err)
			}
			hctx.SetHeader("Content-Type", "application/octet-stream")
			hctx.SetHeader("Content-Length", strconv.FormatInt(a.Size, 10))
			hctx.SetHeader("Content-Disposition", mime.FormatMediaType("attachment", map[string]string{"filename": a.FileName}))
			hctx.SetHeader("Cache-Control", "private, no-store")
			hctx.SetStatus(http.StatusOK)
			if _, err := io.Copy(hctx.BodyWriter(), f); err != nil {
				slog.WarnContext(ctx, "sending an attachment failed", "attachment_id", a.ID, "error", err)
			}
		}}, nil
	})

	huma.Register(api, huma.Operation{
		OperationID: "preview-attachment",
		Method:      http.MethodGet,
		Path:        "/attachments/{id}/preview",
		Summary:     "Show an image inline",
		Description: "Returns an image file (kind image) with its detected media type for display in the page (whoever may download it), with a sandboxing Content-Security-Policy. Not audited: the finding page shows previews like the comments they belong to; downloads are audited. 404 for other kinds, 410 for removed files.",
		Tags:        tags,
		Errors:      []int{http.StatusForbidden, http.StatusNotFound, http.StatusGone},
		Responses: map[string]*huma.Response{
			"200": {
				Description: "The image",
				Content: map[string]*huma.MediaType{
					"image/png":  {Schema: &huma.Schema{Type: huma.TypeString, Format: "binary"}},
					"image/jpeg": {Schema: &huma.Schema{Type: huma.TypeString, Format: "binary"}},
					"image/gif":  {Schema: &huma.Schema{Type: huma.TypeString, Format: "binary"}},
					"image/webp": {Schema: &huma.Schema{Type: huma.TypeString, Format: "binary"}},
				},
			},
		},
	}, func(ctx context.Context, in *IDPath) (*huma.StreamResponse, error) {
		a, f, err := svc.OpenPreview(ctx, in.ID)
		if err != nil {
			return nil, attachmentError(err)
		}
		return &huma.StreamResponse{Body: func(hctx huma.Context) {
			defer func() { _ = f.Close() }()
			// The media type was detected from the content when the file was uploaded;
			// it is never the client's.
			hctx.SetHeader("Content-Type", a.MediaType)
			hctx.SetHeader("Content-Length", strconv.FormatInt(a.Size, 10))
			hctx.SetHeader("Content-Disposition", mime.FormatMediaType("inline", map[string]string{"filename": a.FileName}))
			hctx.SetHeader("Content-Security-Policy", previewCSP)
			hctx.SetHeader("Cross-Origin-Resource-Policy", "same-origin")
			hctx.SetHeader("Cache-Control", previewMaxAge)
			hctx.SetStatus(http.StatusOK)
			if _, err := io.Copy(hctx.BodyWriter(), f); err != nil {
				slog.WarnContext(ctx, "sending a preview failed", "attachment_id", a.ID, "error", err)
			}
		}}, nil
	})

	huma.Register(api, huma.Operation{
		OperationID:   "delete-attachment",
		Method:        http.MethodDelete,
		Path:          "/attachments/{id}",
		Summary:       "Delete one of your files",
		Description:   "Removes one of the caller's files: a pending file, or a file of their comment (finding.comment). Files of decisions and proposals, and the evidence of manual findings, stay (409 attachment_kept); see purge-attachment. Files of drafts and assessments are deleted by whoever may change the draft or assessment, whoever uploaded them (409 draft_published, assessment_completed). A placeholder remains; the file is deleted from storage. Audited.",
		Tags:          tags,
		DefaultStatus: http.StatusNoContent,
		Errors:        []int{http.StatusForbidden, http.StatusNotFound, http.StatusConflict, http.StatusGone},
	}, func(ctx context.Context, in *IDPath) (*struct{}, error) {
		return nil, attachmentError(svc.Delete(ctx, in.ID))
	})

	huma.Register(api, huma.Operation{
		OperationID:   "purge-attachment",
		Method:        http.MethodPost,
		Path:          "/attachments/{id}/purge",
		Summary:       "Purge a file",
		Description:   "Removes any file of a finding for a reason, for example a screenshot that shows a password (finding.triage in the global scope). A placeholder with the reason remains in the finding's history; the file is deleted from storage. Files of drafts and assessments are deleted instead (409 not_purgeable). Audited.",
		Tags:          tags,
		MaxBodyBytes:  8 * 1024,
		DefaultStatus: http.StatusNoContent,
		Errors:        []int{http.StatusForbidden, http.StatusNotFound, http.StatusGone, http.StatusUnprocessableEntity},
	}, func(ctx context.Context, in *PurgeAttachmentInput) (*struct{}, error) {
		return nil, attachmentError(svc.Purge(ctx, in.ID, in.Body.Reason))
	})
}

// uploadAttachment reads the multipart form as a stream: the single file part goes
// straight to storage once the caller is authorized.
func uploadAttachment(ctx context.Context, hctx huma.Context, prepare func(context.Context) (*attachment.Upload, error), svc *attachment.Service, cfg AttachmentConfig) (attachment.Attachment, error) {
	mediaType, params, err := mime.ParseMediaType(hctx.Header("Content-Type"))
	if err != nil || mediaType != "multipart/form-data" || params["boundary"] == "" {
		return attachment.Attachment{}, huma.Error415UnsupportedMediaType("The request must be multipart/form-data.")
	}
	body := &boundedReader{r: hctx.BodyReader(), remaining: svc.MaxSize() + attachmentFormLimit}
	mr := multipart.NewReader(body, params["boundary"])
	part, err := mr.NextPart()
	if errors.Is(err, io.EOF) {
		return attachment.Attachment{}, invalid("file", "is required")
	}
	if err != nil {
		return attachment.Attachment{}, malformed(err)
	}
	if part.FormName() != "file" {
		return attachment.Attachment{}, invalid(part.FormName(), "unknown field")
	}
	upload, err := prepare(ctx)
	if err != nil {
		return attachment.Attachment{}, err
	}
	// Authorized: the upload may now take longer than the server-wide timeouts.
	if err := middleware.ExtendDeadlines(ctx, cfg.Timeout); err != nil {
		slog.WarnContext(ctx, "extending upload deadline failed", "error", err)
	}
	return upload.Store(ctx, part.FileName(), &lastPart{part: part, mr: mr})
}
