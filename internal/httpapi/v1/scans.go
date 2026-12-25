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
	"strings"
	"time"

	"github.com/synt0x-lab/triagex/internal/assign"

	"github.com/danielgtaylor/huma/v2"

	"github.com/synt0x-lab/triagex/internal/authz"
	"github.com/synt0x-lab/triagex/internal/catalog"
	"github.com/synt0x-lab/triagex/internal/finding"
	"github.com/synt0x-lab/triagex/internal/httpapi/middleware"
	"github.com/synt0x-lab/triagex/internal/importer"
	"github.com/synt0x-lab/triagex/internal/importer/parser"
	"github.com/synt0x-lab/triagex/internal/severity"
)

// The enum tags of formats, statuses and error codes repeat the importer's lists;
// TestScanEnumTags keeps them in sync.

// UploadConfig configures the upload operation.
type UploadConfig struct {
	// Timeout is how long one upload may take (import.upload_timeout); it replaces
	// the server's read and write timeouts once the upload is authorized.
	Timeout time.Duration
	// MaxSize is import.max_upload_size; the request may exceed it by the size of the
	// metadata fields.
	MaxSize int64
}

// Scan is an uploaded report and its processing.
type Scan struct {
	ID           int64          `json:"id"`
	Product      ProductSummary `json:"product"`
	Asset        *AssetRef      `json:"asset,omitempty" doc:"The asset the scan was imported into, once processed; absent for scans with several targets"`
	Version      *VersionRef    `json:"version,omitempty" doc:"The version the scan was imported into, once processed; absent for scans with several targets"`
	TargetCount  int            `json:"target_count" doc:"Number of versions the processed scan was applied to (a Nessus report covers many hosts, a ZAP or Burp report several web applications)"`
	Targets      []ScanApplied  `json:"targets,omitempty" doc:"The versions the scan was applied to; only when a single scan is read"`
	Format       string         `json:"format" enum:"burp-xml,cyclonedx,manual,nessus,sarif,spdx,trivy,zap-json,zap-xml" doc:"manual: a manual scan, which entered, published or retested manual findings; it has no report (size 0, deleted_at its upload time, no deleted_reason)"`
	Requested    ScanTarget     `json:"requested" doc:"Asset and version named on upload; empty fields are inferred from the report"`
	CloseMissing bool           `json:"close_missing" doc:"false for partial scans, which never mitigate findings"`
	Status       string         `json:"status" enum:"queued,processing,succeeded,failed,superseded"`
	Tool         *ScanTool      `json:"tool,omitempty" doc:"The (first) tool of the report, once processed"`
	Report       ScanReport     `json:"report"`
	Uploader     ScanUploader   `json:"uploader"`
	UploadedAt   time.Time      `json:"uploaded_at"`
	StartedAt    *time.Time     `json:"started_at,omitempty"`
	FinishedAt   *time.Time     `json:"finished_at,omitempty"`
	Error        *ScanError     `json:"error,omitempty" doc:"Why processing failed"`
	Stats        *ScanStats     `json:"stats,omitempty" doc:"Counts of the processed report"`
	Held         *ScanHeld      `json:"held,omitempty" doc:"Set when the scan's mitigations were held for confirmation because they were unusual (triage policy, mitigation_hold)"`
}

// ScanApplied is a version a scan was applied to, or superseded in.
type ScanApplied struct {
	Asset    AssetRef     `json:"asset"`
	Version  VersionRef   `json:"version"`
	Status   string       `json:"status" enum:"applied,superseded" doc:"superseded: a later scan of the same tool and version was applied first; this target was left unchanged"`
	Findings int          `json:"findings" doc:"Findings of the report for this target"`
	Changes  *ScanChanges `json:"changes,omitempty" doc:"What applying the target changed; absent when superseded"`
	Partial  bool         `json:"partial" doc:"Findings missing from the report were not mitigated for this target: the scan was uploaded as partial, or the target's credentialed checks failed (warning credentialed_checks_failed)"`
}

// ScanWarning is a problem of the scan of one target that the report reveals.
type ScanWarning struct {
	Code      string `json:"code" enum:"credentialed_checks_failed,unknown_target" doc:"credentialed_checks_failed: the scanner could not log in to the host, so local checks did not run; the target was imported as partial (nothing mitigated). unknown_target: a target with findings of a report with several targets is not an active asset of the product, and the import does not create assets for such reports (DAST reports); its findings were skipped (other_target). Name the asset on upload or add it to the product."`
	AssetType string `json:"asset_type,omitempty" enum:"repository,container_image,web_application,host,cloud_account,kubernetes_cluster,package,other"`
	Asset     string `json:"asset,omitempty" doc:"Normalized identifier of the target"`
}

// ScanHeld describes the held mitigations of a scan.
type ScanHeld struct {
	Status     string       `json:"status" enum:"held,confirmed,discarded,void" doc:"held: waiting for confirmation, the findings stay open; confirmed or discarded by a person; void: a newer scan of the same tool and version decided instead"`
	Count      int          `json:"count" doc:"Open findings the scan would have mitigated"`
	ResolvedBy *FindingUser `json:"resolved_by,omitempty" doc:"Who confirmed or discarded them"`
	ResolvedAt *time.Time   `json:"resolved_at,omitempty"`
}

// ScanTarget is an asset and version, as named on upload or found in a report.
type ScanTarget struct {
	AssetType   string `json:"asset_type,omitempty" enum:"repository,container_image,web_application,host,cloud_account,kubernetes_cluster,package,other"`
	Asset       string `json:"asset,omitempty" doc:"Normalized asset identifier"`
	Version     string `json:"version,omitempty"`
	VersionKind string `json:"version_kind,omitempty" enum:"branch,release"`
}

// ScanTool is a tool that produced a report.
type ScanTool struct {
	Name    string `json:"name" example:"Trivy"`
	Version string `json:"version,omitempty" example:"0.76.2"`
}

// ScanReport describes the stored report file.
type ScanReport struct {
	Size       int64  `json:"size" doc:"Stored size in bytes (compressed, if the upload was)"`
	SHA256     string `json:"sha256" doc:"SHA-256 of the stored file, hex-encoded"`
	Compressed bool   `json:"compressed" doc:"The file was uploaded gzip-compressed"`
	// Reports with secrets.
	ContainsSecrets *bool      `json:"contains_secrets,omitempty" doc:"The report is sensitive: it contains results that are secrets (skipped ones included) or HTTP requests and responses (DAST reports); absent while unknown: not processed yet, or processing failed before the whole report was read. Downloading a sensitive report, or one of unknown content, needs scan.report.read_sensitive"`
	DeletedAt       *time.Time `json:"deleted_at,omitempty" doc:"When retention deleted the file"`
	DeletedReason   string     `json:"deleted_reason,omitempty" enum:"retention,secret_retention" doc:"Which retention deleted the file: import.report_retention, or import.secret_report_retention for reports with secrets"`
}

// ScanUploader is who uploaded a scan.
type ScanUploader struct {
	ID      int64  `json:"id,omitempty"`
	Name    string `json:"name" doc:"Username at upload time"`
	TokenID int64  `json:"token_id,omitempty" doc:"The API token used, if any"`
	// TokenName survives the token's deletion.
	TokenName string `json:"token_name,omitempty" doc:"Name of the API token at upload time"`
}

// ScanError explains a failed scan. The message never contains report content.
type ScanError struct {
	Code    string `json:"code" enum:"invalid_json,invalid_xml,invalid_report,unsupported_report,element_too_large,parser_failure,invalid_gzip,report_too_large,too_many_findings,report_missing,unsupported_format,processing_failed,no_asset,invalid_target,asset_not_found,asset_archived,product_archived,not_versioned,limit_reached,too_many_targets,target_not_in_report,too_many_components"`
	Message string `json:"message"`
}

// ScanStats are the counts of a processed report.
type ScanStats struct {
	Findings       int            `json:"findings"`
	BySeverity     SeverityCounts `json:"by_severity"`
	ByKind         KindCounts     `json:"by_kind"`
	Skipped        map[string]int `json:"skipped" nullable:"false" doc:"Results that are not findings, by reason (not_failing, suppressed, license, informational, other_target, not_a_package)"`
	Tools          []ScanTool     `json:"tools" nullable:"false"`
	Targets        []ScanTarget   `json:"targets" nullable:"false" doc:"Scan targets found in the report"`
	Warnings       []ScanWarning  `json:"warnings" nullable:"false" doc:"Problems of the scan that the report reveals, per target; at most 20 unknown_target warnings"`
	UnknownTargets int            `json:"unknown_targets" doc:"Targets with findings that were skipped because their assets do not exist or are archived (all of them; warnings name at most 20)"`
	// What processing created in the catalog.
	AssetCreated       bool            `json:"asset_created" doc:"Processing created the asset (or one of them)"`
	VersionCreated     bool            `json:"version_created" doc:"Processing created the version (or one of them)"`
	VersionReactivated bool            `json:"version_reactivated" doc:"Processing made the archived version (or one of them) active again"`
	Changes            *ScanChanges    `json:"changes,omitempty" doc:"What applying the scan changed; absent for superseded scans"`
	Assignment         *ScanAssignment `json:"assignment,omitempty" doc:"What the assignment rules skipped; absent when nothing was skipped and no CODEOWNERS file was uploaded"`
	Components         *ScanComponents `json:"components,omitempty" doc:"The components of an SBOM (cyclonedx, spdx) and what they changed in the version; absent for other formats and superseded scans"`
}

// ScanComponents counts the components of an SBOM.
type ScanComponents struct {
	Reported int `json:"reported" doc:"Distinct components (package and version) of the SBOM for the scanned versions"`
	Added    int `json:"added" doc:"Components the versions did not list before in the scope of the SBOM's tool"`
	Removed  int `json:"removed" doc:"Components of the scope that the SBOM no longer lists (full scans only)"`
}

// ScanAssignment says what the assignment rules skipped while applying a
// scan.
type ScanAssignment struct {
	SkippedOwners          map[string]int `json:"skipped_owners" nullable:"false" doc:"Owners and rule assignees that were skipped, each counted once, by reason: team (a team handle), unknown (no person with that username or e-mail address), not_assignable (disabled or cannot see the product's findings)"`
	UnresolvedOwners       []string       `json:"unresolved_owners" nullable:"false" doc:"Up to 20 skipped CODEOWNERS owners as written"`
	CodeownersReceived     bool           `json:"codeowners_received" doc:"A CODEOWNERS file was uploaded with the scan"`
	CodeownersInvalidLines int            `json:"codeowners_invalid_lines" doc:"Lines of the uploaded CODEOWNERS file that were skipped as invalid"`
}

// ScanChanges counts what applying a scan changed, per occurrence (a finding in the
// scanned version).
type ScanChanges struct {
	New        int `json:"new" doc:"Findings not open in the version before"`
	Unchanged  int `json:"unchanged" doc:"Open findings reported again"`
	Reopened   int `json:"reopened" doc:"Mitigated findings reported again"`
	Mitigated  int `json:"mitigated" doc:"Open findings that the scan's tools no longer report (never for partial scans)"`
	Held       int `json:"held" doc:"Open findings the scan would have mitigated, held for confirmation (they stay open)"`
	Duplicates int `json:"duplicates" doc:"Results repeated in the report (same fingerprint), applied once"`
	Assigned   int `json:"assigned" doc:"New findings that assignment rules assigned"`
}

// SeverityCounts counts findings per normalized severity.
type SeverityCounts struct {
	Critical int `json:"critical"`
	High     int `json:"high"`
	Medium   int `json:"medium"`
	Low      int `json:"low"`
	Info     int `json:"info"`
	Unknown  int `json:"unknown"`
}

// KindCounts counts findings per kind.
type KindCounts struct {
	Vulnerability    int `json:"vulnerability"`
	Weakness         int `json:"weakness"`
	Misconfiguration int `json:"misconfiguration"`
	Secret           int `json:"secret"`
	License          int `json:"license" doc:"License findings of the components"`
}

func scanOut(s *importer.Scan) Scan {
	out := Scan{
		ID:           s.ID,
		Product:      ProductSummary{ID: s.Product.ID, Slug: s.Product.Slug, Name: s.Product.Name},
		Format:       string(s.Format),
		Requested:    scanTarget(s.Requested),
		CloseMissing: s.CloseMissing,
		Status:       string(s.Status),
		Report: ScanReport{
			Size: s.Report.Size, SHA256: hex.EncodeToString(s.Report.SHA256), Compressed: s.Report.Compressed,
			ContainsSecrets: s.Report.ContainsSecrets,
			DeletedAt:       optionalTime(s.Report.DeletedAt), DeletedReason: string(s.Report.DeletedReason),
		},
		TargetCount: s.TargetCount,
		Uploader:    ScanUploader{ID: s.UploadedBy, Name: s.UploaderName, TokenID: s.TokenID, TokenName: s.TokenName},
		UploadedAt:  s.UploadedAt,
		StartedAt:   optionalTime(s.StartedAt),
		FinishedAt:  optionalTime(s.FinishedAt),
	}
	if s.Asset.ID != 0 {
		out.Asset = &AssetRef{ID: s.Asset.ID, Type: string(s.Asset.Type), Name: s.Asset.Name}
	}
	if s.Version.ID != 0 {
		out.Version = &VersionRef{ID: s.Version.ID, Name: s.Version.Name}
	}
	if s.Tool.Name != "" {
		out.Tool = &ScanTool{Name: s.Tool.Name, Version: s.Tool.Version}
	}
	for _, t := range s.Targets {
		out.Targets = append(out.Targets, ScanApplied{
			Asset:    AssetRef{ID: t.Asset.ID, Type: string(t.Asset.Type), Name: t.Asset.Name},
			Version:  VersionRef{ID: t.Version.ID, Name: t.Version.Name},
			Status:   string(t.Status),
			Findings: t.Findings,
			Changes:  scanChanges(t.Changes),
			Partial:  t.Partial,
		})
	}
	if s.ErrorCode != "" {
		out.Error = &ScanError{Code: s.ErrorCode, Message: s.ErrorMessage}
	}
	if s.Status == importer.StatusSucceeded || s.Status == importer.StatusSuperseded {
		out.Stats = scanStats(&s.Stats)
	}
	if h := s.Held; h != nil {
		out.Held = &ScanHeld{
			Status: string(h.Status), Count: h.Count, ResolvedBy: findingUserOut(h.ResolvedBy), ResolvedAt: optionalTime(h.ResolvedAt),
		}
	}
	return out
}

func scanStats(st *importer.Stats) *ScanStats {
	out := &ScanStats{
		Findings: st.Findings,
		BySeverity: SeverityCounts{
			Critical: st.BySeverity[severity.Critical], High: st.BySeverity[severity.High],
			Medium: st.BySeverity[severity.Medium], Low: st.BySeverity[severity.Low],
			Info: st.BySeverity[severity.Info], Unknown: st.BySeverity[severity.Unknown],
		},
		ByKind: KindCounts{
			Vulnerability: st.ByKind[parser.KindVulnerability], Weakness: st.ByKind[parser.KindWeakness],
			Misconfiguration: st.ByKind[parser.KindMisconfiguration], Secret: st.ByKind[parser.KindSecret],
			License: st.ByKind[parser.KindLicense],
		},
		Skipped:            make(map[string]int, len(st.Skipped)),
		Tools:              make([]ScanTool, 0, len(st.Tools)),
		Targets:            make([]ScanTarget, 0, len(st.Targets)),
		Warnings:           make([]ScanWarning, 0, len(st.Warnings)),
		AssetCreated:       st.AssetCreated,
		VersionCreated:     st.VersionCreated,
		VersionReactivated: st.VersionReactivated,
		UnknownTargets:     st.UnknownTargets,
	}
	out.Changes = scanChanges(st.Changes)
	if c := st.Components; c != nil {
		out.Components = &ScanComponents{Reported: c.Reported, Added: c.Added, Removed: c.Removed}
	}
	if a := st.Assignment; a != nil {
		out.Assignment = &ScanAssignment{
			SkippedOwners: make(map[string]int, len(a.SkippedOwners)), UnresolvedOwners: append([]string{}, a.Unresolved...),
			CodeownersReceived: a.CodeownersReceived, CodeownersInvalidLines: a.InvalidLines,
		}
		for reason, n := range a.SkippedOwners {
			out.Assignment.SkippedOwners[string(reason)] = n
		}
	}
	for _, w := range st.Warnings {
		out.Warnings = append(out.Warnings, ScanWarning{Code: string(w.Code), AssetType: string(w.AssetType), Asset: w.Asset})
	}
	for reason, n := range st.Skipped {
		out.Skipped[string(reason)] = n
	}
	for _, t := range st.Tools {
		out.Tools = append(out.Tools, ScanTool{Name: t.Name, Version: t.Version})
	}
	for _, t := range st.Targets {
		out.Targets = append(out.Targets, scanTarget(t))
	}
	return out
}

func scanChanges(c *finding.Counts) *ScanChanges {
	if c == nil {
		return nil
	}
	return &ScanChanges{
		New: c.New, Unchanged: c.Unchanged, Reopened: c.Reopened, Mitigated: c.Mitigated, Held: c.Held,
		Duplicates: c.Duplicates, Assigned: c.Assigned,
	}
}

func scanTarget(t importer.Target) ScanTarget {
	return ScanTarget{AssetType: string(t.AssetType), Asset: t.Asset, Version: t.Version, VersionKind: string(t.VersionKind)}
}

// ScanList is a page of scans.
type ScanList struct {
	Items      []Scan `json:"items" nullable:"false"`
	NextCursor string `json:"next_cursor,omitempty" doc:"Cursor of the next (older) page; absent on the last page"`
}

// ListScansInput is the request of the list-scans operation.
type ListScansInput struct {
	ProductID  int64  `query:"product_id" minimum:"0" doc:"Only scans of this product"`
	AssetID    int64  `query:"asset_id" minimum:"0" doc:"Only scans imported into this asset"`
	VersionID  int64  `query:"version_id" minimum:"0" doc:"Only scans imported into this version"`
	Status     string `query:"status" enum:"queued,processing,succeeded,failed,superseded"`
	UploadedBy int64  `query:"uploaded_by" minimum:"0" doc:"Only scans uploaded by this user or service account"`
	Held       string `query:"held" enum:"held,confirmed,discarded,void" doc:"Only scans whose held mitigations are in this state; held lists those waiting for confirmation"`
	Limit      int    `query:"limit" minimum:"1" maximum:"200" default:"50" doc:"Maximum number of items"`
	Cursor     string `query:"cursor" maxLength:"1024" doc:"next_cursor of the previous page"`
}

// ScanOutput returns a scan.
type ScanOutput struct {
	Body Scan
}

// UploadScanOutput returns the accepted scan.
type UploadScanOutput struct {
	Location string `header:"Location" doc:"URL of the scan, to poll for its status"`
	Body     Scan
}

// ScanListOutput returns a page of scans.
type ScanListOutput struct {
	Body ScanList
}

// UploadScanInput is the request of the upload-scan operation. The multipart body
// is read as a stream by the handler (see Resolve), never buffered by the framework.
type UploadScanInput struct {
	hctx huma.Context
}

// Resolve captures the request context, from which the handler streams the body.
func (in *UploadScanInput) Resolve(ctx huma.Context) []error {
	in.hctx = ctx
	return nil
}

// Upload form fields other than the file, and the size limit of each.
var uploadFields = map[string]bool{
	"product": true, "format": true, "asset_type": true, "asset": true,
	"version": true, "version_kind": true, "close_missing": true,
}

const (
	maxUploadFieldSize = 2048
	// uploadMetadataLimit bounds the request beyond the file, including a CODEOWNERS
	// file.
	uploadMetadataLimit = 64*1024 + assign.MaxCodeownersSize
)

var (
	errPartAfterFile   = errors.New("form field after the file")
	errRequestTooLarge = errors.New("request too large")
)

func scanError(err error) error {
	var (
		ve *importer.ValidationError
		ce *importer.ConflictError
		qe *importer.QuotaError
		le *importer.LimitError
	)
	switch {
	case err == nil:
		return nil
	case errors.As(err, &qe):
		return huma.Error409Conflict(
			"The product's stored reports reached its quota. Reports are deleted by retention; a Security Lead can raise the product's quota.",
			&huma.ErrorDetail{Message: importer.ReasonQuotaExceeded, Value: map[string]any{
				"reason": importer.ReasonQuotaExceeded, "used": qe.Used, "quota": qe.Quota,
			}},
		)
	case errors.As(err, &le):
		return tooManyRequests(uploadLimitMessages[le.Reason], le.Reason, le.RetryAfter)
	case errors.Is(err, importer.ErrNotFound):
		return huma.Error404NotFound("Not found.")
	case errors.Is(err, importer.ErrReportSensitive):
		return huma.Error403Forbidden(
			"The report contains secrets, or its content is not known yet; downloading it needs scan.report.read_sensitive.",
			&huma.ErrorDetail{Message: importer.ReasonContainsSecrets, Value: map[string]any{"reason": importer.ReasonContainsSecrets}},
		)
	case errors.Is(err, importer.ErrFullScanForbidden):
		return huma.Error403Forbidden(
			"Full scans mitigate the findings they no longer report; uploading one with a session needs finding.triage. Upload a partial scan, or use a pipeline's API token.",
			&huma.ErrorDetail{Message: importer.ReasonFullScan, Value: map[string]any{"reason": importer.ReasonFullScan}},
		)
	case errors.Is(err, importer.ErrOwnUpload):
		return huma.Error403Forbidden(
			"The held mitigations of a scan need a second person: its uploader cannot confirm or discard them.",
			&huma.ErrorDetail{Message: importer.ReasonOwnUpload, Value: map[string]any{"reason": importer.ReasonOwnUpload}},
		)
	case errors.Is(err, authz.ErrForbidden):
		return huma.Error403Forbidden("You are not allowed to perform this action.")
	case errors.Is(err, authz.ErrUnauthenticated):
		return huma.Error401Unauthorized("Authentication required.")
	case errors.Is(err, importer.ErrTooLarge), errors.Is(err, errRequestTooLarge):
		return huma.Error413RequestEntityTooLarge("The report is larger than the server accepts.")
	case errors.Is(err, importer.ErrNoReport):
		return huma.Error404NotFound("A manual scan has no report.", &huma.ErrorDetail{Message: "no_report", Value: map[string]any{"reason": "no_report"}})
	case errors.Is(err, importer.ErrReportDeleted):
		return huma.NewError(http.StatusGone, "The report of this scan was deleted by the retention policy.")
	case errors.Is(err, errPartAfterFile):
		return invalid("file", "must be the last field of the form")
	case errors.As(err, &ve):
		return invalid(ve.Field, ve.Reason)
	case errors.As(err, &ce):
		return conflict(scanConflictMessages, ce.Reason, ce.Field)
	default:
		return err
	}
}

// uploadLimitMessages explain the reasons of refused uploads (429).
var uploadLimitMessages = map[string]string{
	importer.ReasonQueueFull:      "The product has too many scans waiting to be processed; try again later.",
	importer.ReasonTooManyUploads: "You are sending too many uploads at the same time; try again when one has finished.",
	importer.ReasonBusy:           "Other uploads to the product are being recorded; try again in a moment.",
}

// scanConflictMessages explain the conflict reasons of scans: the catalog's, and
// those of held mitigations.
var scanConflictMessages = func() map[string]string {
	m := map[string]string{
		importer.ReasonNotHeld:       "The scan has no mitigations waiting for confirmation: none were held, or they were confirmed, discarded or voided by a newer scan.",
		importer.ReasonImportRunning: "A scan of the same asset is being imported; try again in a moment.",
	}
	for k, v := range conflictMessages {
		m[k] = v
	}
	return m
}()

// uploadRequestBody documents the multipart form, which the handler reads itself.
func uploadRequestBody(formats []parser.Format) *huma.RequestBody {
	formatEnum := make([]any, 0, len(formats))
	for _, f := range formats {
		formatEnum = append(formatEnum, string(f))
	}
	str := func(doc string, maxLength int) *huma.Schema {
		return &huma.Schema{Type: huma.TypeString, Description: doc, MaxLength: &maxLength}
	}
	assetTypes := make([]any, 0, len(catalog.AssetTypes))
	for _, t := range catalog.AssetTypes {
		assetTypes = append(assetTypes, string(t))
	}
	schema := &huma.Schema{
		Type:     huma.TypeObject,
		Required: []string{"product", "format", "file"},
		Properties: map[string]*huma.Schema{
			"product":    str("Product slug or ID", 64),
			"format":     {Type: huma.TypeString, Enum: formatEnum, Description: "Report format"},
			"asset_type": {Type: huma.TypeString, Enum: assetTypes, Description: "Type of the scanned asset (with asset); inferred from the report if omitted"},
			"asset":      str("Identifier of the scanned asset, e.g. a repository URL or image reference (with asset_type)", 512),
			"version":    str("Version (branch, tag, release) of the asset, e.g. the CI branch; inferred if omitted", 255),
			"version_kind": {
				Type: huma.TypeString, Enum: []any{"branch", "release"}, Description: "Kind of a new version (with version)",
			},
			"close_missing": {
				Type: huma.TypeString, Enum: []any{"true", "false"},
				Description: "false for partial scans: findings are added and updated, nothing is mitigated. Defaults to true for API tokens (pipelines) and to false in browser sessions, where true needs finding.triage on the product (403 full_scan otherwise)",
			},
			"codeowners": {
				Type: huma.TypeString, Format: "binary",
				Description: "Optional CODEOWNERS file of the scanned repository (at most 64 KiB of UTF-8 text). When the scan is processed it becomes the file of the scan's assets, unless a later scan brought one, and assigns the new findings after the product's assignment rules",
			},
			"file": {
				Type: huma.TypeString, Format: "binary",
				Description: "The report, optionally gzip-compressed. Must be the last field, so that the request is authorized before the file is read",
			},
		},
	}
	return &huma.RequestBody{
		Required: true,
		Content: map[string]*huma.MediaType{
			"multipart/form-data": {Schema: schema},
		},
	}
}

func registerScans(api huma.API, svc *importer.Service, cfg UploadConfig) {
	tags := []string{"Scans"}
	formats := importer.Parsers().Formats()

	huma.Register(api, huma.Operation{
		OperationID:   "upload-scan",
		Method:        http.MethodPost,
		Path:          "/scans",
		Summary:       "Upload a scan report",
		Description:   "Stores the report and queues it for processing (requires scan.import on the product). Answers 202 with the queued scan; poll it for the result. Archived products and archived assets reject uploads (409); so does an unknown asset when the product does not allow imports to create assets (409 asset_not_found). Quotas: when the product's stored reports and attachments reach its quota, or the report would exceed it, 409 quota_exceeded (with used and quota in bytes), and nothing is kept; with import.max_queued_scans scans of the product waiting, 429 queue_full; with import.max_concurrent_uploads uploads of the same account running, 429 too_many_uploads; both with Retry-After.",
		Tags:          tags,
		DefaultStatus: http.StatusAccepted,
		Errors: []int{
			http.StatusBadRequest, http.StatusForbidden, http.StatusNotFound, http.StatusConflict,
			http.StatusRequestEntityTooLarge, http.StatusUnsupportedMediaType, http.StatusUnprocessableEntity,
			http.StatusTooManyRequests,
		},
	}, func(ctx context.Context, in *UploadScanInput) (*UploadScanOutput, error) {
		scan, err := uploadScan(ctx, in.hctx, svc, cfg)
		if err != nil {
			return nil, scanError(err)
		}
		return &UploadScanOutput{Location: "/api/v1/scans/" + strconv.FormatInt(scan.ID, 10), Body: scanOut(&scan)}, nil
	})
	// The form is documented only after registration: for an operation with a request
	// body schema, huma reads and buffers the whole body itself (and echoes it in
	// validation errors), while the handler must stream it.
	if path := api.OpenAPI().Paths["/scans"]; path != nil && path.Post != nil {
		path.Post.RequestBody = uploadRequestBody(formats)
	}

	huma.Register(api, huma.Operation{
		OperationID: "list-scans",
		Method:      http.MethodGet,
		Path:        "/scans",
		Summary:     "List scans",
		Description: "Returns the scans of the products in the caller's scope (scan.view), newest first.",
		Tags:        tags,
		Errors:      listErrors,
	}, func(ctx context.Context, in *ListScansInput) (*ScanListOutput, error) {
		page, err := svc.List(ctx, importer.ListOptions{
			ProductID: in.ProductID, AssetID: in.AssetID, VersionID: in.VersionID,
			Status: importer.Status(in.Status), UploadedBy: in.UploadedBy, Held: finding.HeldStatus(in.Held),
			Limit: in.Limit, Cursor: in.Cursor,
		})
		if err != nil {
			return nil, scanError(err)
		}
		out := &ScanListOutput{Body: ScanList{Items: make([]Scan, 0, len(page.Items)), NextCursor: page.NextCursor}}
		for i := range page.Items {
			out.Body.Items = append(out.Body.Items, scanOut(&page.Items[i]))
		}
		return out, nil
	})

	huma.Register(api, huma.Operation{
		OperationID: "get-scan",
		Method:      http.MethodGet,
		Path:        "/scans/{id}",
		Summary:     "Get a scan",
		Description: "Returns the scan with its status, counts and processing error (scan.view).",
		Tags:        tags,
		Errors:      readErrors,
	}, func(ctx context.Context, in *IDPath) (*ScanOutput, error) {
		scan, err := svc.Get(ctx, in.ID)
		if err != nil {
			return nil, scanError(err)
		}
		return &ScanOutput{Body: scanOut(&scan)}, nil
	})

	huma.Register(api, huma.Operation{
		OperationID: "download-scan-report",
		Method:      http.MethodGet,
		Path:        "/scans/{id}/report",
		Summary:     "Download the original report",
		Description: "Returns the report as uploaded, gzip-compressed if the upload was (requires scan.report.read; audited). Reports with secrets, and reports whose content is not known yet (`report.contains_secrets` absent), also need scan.report.read_sensitive: 403 with reason `contains_secrets` otherwise. 410 when retention deleted it; 404 no_report for manual scans.",
		Tags:        tags,
		Errors:      []int{http.StatusForbidden, http.StatusNotFound, http.StatusGone},
		Responses: map[string]*huma.Response{
			"200": {
				Description: "The report file",
				Content: map[string]*huma.MediaType{
					"application/json": {Schema: &huma.Schema{Type: huma.TypeString, Format: "binary"}},
					"application/gzip": {Schema: &huma.Schema{Type: huma.TypeString, Format: "binary"}},
				},
			},
		},
	}, func(ctx context.Context, in *IDPath) (*huma.StreamResponse, error) {
		scan, report, err := svc.OpenReport(ctx, in.ID)
		if err != nil {
			return nil, scanError(err)
		}
		return &huma.StreamResponse{Body: func(hctx huma.Context) {
			defer report.Close()
			if err := middleware.ExtendDeadlines(ctx, cfg.Timeout); err != nil {
				slog.WarnContext(ctx, "extending download deadline failed", "error", err)
			}
			name := "scan-" + strconv.FormatInt(scan.ID, 10) + reportExtension(scan.Format)
			contentType := "application/json"
			if scan.Report.Compressed {
				name += ".gz"
				contentType = "application/gzip"
			}
			hctx.SetHeader("Content-Type", contentType)
			hctx.SetHeader("Content-Length", strconv.FormatInt(scan.Report.Size, 10))
			hctx.SetHeader("Content-Disposition", mime.FormatMediaType("attachment", map[string]string{"filename": name}))
			hctx.SetStatus(http.StatusOK)
			if _, err := io.Copy(hctx.BodyWriter(), report); err != nil {
				slog.WarnContext(ctx, "sending report failed", "scan_id", scan.ID, "error", err)
			}
		}}, nil
	})
}

func reportExtension(f parser.Format) string {
	if f == parser.FormatSARIF {
		return ".sarif"
	}
	return ".json"
}

// uploadScan reads the multipart form as a stream: the metadata fields first, which
// are validated and authorized, then the file, which goes straight to storage.
func uploadScan(ctx context.Context, hctx huma.Context, svc *importer.Service, cfg UploadConfig) (importer.Scan, error) {
	mediaType, params, err := mime.ParseMediaType(hctx.Header("Content-Type"))
	if err != nil || mediaType != "multipart/form-data" || params["boundary"] == "" {
		return importer.Scan{}, huma.Error415UnsupportedMediaType("The request must be multipart/form-data.")
	}
	body := &boundedReader{r: hctx.BodyReader(), remaining: cfg.MaxSize + uploadMetadataLimit}
	mr := multipart.NewReader(body, params["boundary"])

	fields := map[string]string{}
	var file *multipart.Part
	var codeowners []byte
	for file == nil {
		part, err := mr.NextPart()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return importer.Scan{}, malformed(err)
		}
		name := part.FormName()
		switch {
		case name == "file":
			file = part
		case name == "codeowners":
			if codeowners != nil {
				return importer.Scan{}, invalid(name, "given more than once")
			}
			value, err := io.ReadAll(io.LimitReader(part, assign.MaxCodeownersSize+1))
			if err != nil {
				return importer.Scan{}, malformed(err)
			}
			codeowners = value
		case !uploadFields[name]:
			return importer.Scan{}, invalid(name, "unknown field")
		case fields[name] != "":
			return importer.Scan{}, invalid(name, "given more than once")
		default:
			value, err := io.ReadAll(io.LimitReader(part, maxUploadFieldSize+1))
			if err != nil {
				return importer.Scan{}, malformed(err)
			}
			if len(value) > maxUploadFieldSize {
				return importer.Scan{}, invalid(name, "is too long")
			}
			fields[name] = string(value)
		}
	}
	if file == nil {
		return importer.Scan{}, invalid("file", "is required")
	}
	var closeMissing *bool // the importer's default
	if v := strings.TrimSpace(fields["close_missing"]); v != "" {
		b, err := strconv.ParseBool(v)
		if err != nil {
			return importer.Scan{}, invalid("close_missing", "must be true or false")
		}
		closeMissing = &b
	}

	upload, err := svc.PrepareUpload(ctx, importer.UploadRequest{
		Product: fields["product"],
		Format:  parser.Format(strings.TrimSpace(fields["format"])),
		Target: importer.Target{
			AssetType:   catalog.AssetType(strings.TrimSpace(fields["asset_type"])),
			Asset:       fields["asset"],
			Version:     fields["version"],
			VersionKind: catalog.VersionKind(strings.TrimSpace(fields["version_kind"])),
		},
		CloseMissing: closeMissing,
		Codeowners:   codeowners,
	})
	if err != nil {
		return importer.Scan{}, err
	}
	// Authorized: the upload may now take longer than the server-wide timeouts.
	if err := middleware.ExtendDeadlines(ctx, cfg.Timeout); err != nil {
		slog.WarnContext(ctx, "extending upload deadline failed", "error", err)
	}
	return upload.Store(ctx, &lastPart{part: file, mr: mr})
}

func malformed(err error) error {
	if errors.Is(err, errRequestTooLarge) {
		return err
	}
	return huma.Error400BadRequest("The multipart form is malformed.")
}

// lastPart reads the file part and checks at its end that no other part follows:
// fields after the file would be read only after the file is stored.
type lastPart struct {
	part *multipart.Part
	mr   *multipart.Reader
}

func (l *lastPart) Read(p []byte) (int, error) {
	n, err := l.part.Read(p)
	if !errors.Is(err, io.EOF) {
		return n, err
	}
	switch _, next := l.mr.NextPart(); {
	case errors.Is(next, io.EOF):
		return n, io.EOF
	case next == nil:
		return n, errPartAfterFile
	default:
		return n, next
	}
}

// boundedReader limits the whole request body.
type boundedReader struct {
	r         io.Reader
	remaining int64
}

func (b *boundedReader) Read(p []byte) (int, error) {
	if b.remaining <= 0 {
		return 0, errRequestTooLarge
	}
	if int64(len(p)) > b.remaining {
		p = p[:b.remaining]
	}
	n, err := b.r.Read(p)
	b.remaining -= int64(n)
	return n, err
}
