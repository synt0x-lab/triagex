package importer

import (
	"errors"
	"fmt"
	"time"

	"github.com/synt0x-lab/triagex/internal/assign"

	"github.com/synt0x-lab/triagex/internal/authz"
	"github.com/synt0x-lab/triagex/internal/catalog"
	"github.com/synt0x-lab/triagex/internal/component"
	"github.com/synt0x-lab/triagex/internal/finding"
	"github.com/synt0x-lab/triagex/internal/importer/parser"
	"github.com/synt0x-lab/triagex/internal/severity"
)

// Errors of the scan service. Objects the caller may not see are reported as
// ErrNotFound; actions on visible objects the caller may not perform fail with
// authz.ErrForbidden.
var (
	ErrNotFound = errors.New("importer: not found")
	// ErrTooLarge: the upload exceeds import.max_upload_size.
	ErrTooLarge = errors.New("importer: report too large")
	// ErrReportDeleted: the report of the scan was removed by retention.
	ErrReportDeleted = errors.New("importer: report deleted")
	// ErrNoReport: a manual scan has no report.
	ErrNoReport = errors.New("importer: the scan has no report")
	// ErrReportSensitive: the report contains secrets, or its content is not known
	// yet, and the caller lacks scan.report.read_sensitive. It wraps
	// authz.ErrForbidden.
	ErrReportSensitive = fmt.Errorf("importer: report contains secrets: %w", authz.ErrForbidden)
	// ErrFullScanForbidden: a person uploads a full scan (close_missing) without
	// finding.triage on the product. It wraps authz.ErrForbidden.
	ErrFullScanForbidden = fmt.Errorf("importer: full scans need finding.triage: %w", authz.ErrForbidden)
	// ErrOwnUpload: the uploader of a scan confirms or discards its held mitigations,
	// which needs a second person. It wraps authz.ErrForbidden.
	ErrOwnUpload = fmt.Errorf("importer: held mitigations of an own upload: %w", authz.ErrForbidden)
)

// Reason codes of the errors above, part of the API contract.
const (
	ReasonContainsSecrets = "contains_secrets"
	ReasonFullScan        = "full_scan"
	ReasonOwnUpload       = "own_upload"
)

// Quota reasons, part of the API contract.
const (
	// ReasonQuotaExceeded: the product's stored reports reached its quota
	// (QuotaError).
	ReasonQuotaExceeded = "quota_exceeded"
	// ReasonQueueFull: the product has import.max_queued_scans queued or processing
	// scans (LimitError).
	ReasonQueueFull = "queue_full"
	// ReasonTooManyUploads: the account sends import.max_concurrent_uploads uploads
	// already (LimitError).
	ReasonTooManyUploads = "too_many_uploads"
	// ReasonBusy: other uploads of the product held its storage lock for too long
	// (LimitError).
	ReasonBusy = "busy"
)

// QuotaError reports that the upload would exceed the product's quota of stored
// reports. Nothing of the upload is kept.
type QuotaError struct {
	// Used is the size of the product's stored reports, Quota its quota (bytes).
	Used, Quota int64
}

func (e *QuotaError) Error() string {
	return fmt.Sprintf("importer: report quota of the product exceeded (%d of %d bytes used)", e.Used, e.Quota)
}

// LimitError reports that the upload is refused for now; it may be repeated after
// RetryAfter.
type LimitError struct {
	Reason     string
	RetryAfter time.Duration
}

func (e *LimitError) Error() string {
	return "importer: upload limit: " + e.Reason
}

// Conflict reasons of held mitigations, part of the API contract.
const (
	// ReasonNotHeld: the scan has no held mitigations waiting for a decision (none,
	// or they were confirmed, discarded or voided).
	ReasonNotHeld = "not_held"
	// ReasonImportRunning: an import of the scan's asset is running; try again.
	ReasonImportRunning = "import_running"
)

// Conflict reasons, part of the API contract (shared with the catalog's reasons).
const (
	// ReasonArchived: the product is archived and accepts no uploads.
	ReasonArchived = catalog.ReasonArchived
	// ReasonParentArchived: the product's team is archived.
	ReasonParentArchived = catalog.ReasonParentArchived
	// ReasonAssetNotFound: the upload names an asset that does not exist, and the
	// product does not allow imports to create assets.
	ReasonAssetNotFound = catalog.ReasonAssetNotFound
)

// ValidationError reports invalid upload or list parameters.
type ValidationError struct {
	Field  string
	Reason string
}

func (e *ValidationError) Error() string {
	return "importer: invalid " + e.Field + ": " + e.Reason
}

// ConflictError reports an upload that is not possible in the current state.
type ConflictError struct {
	Reason string
	Field  string
}

func (e *ConflictError) Error() string {
	return "importer: conflict: " + e.Reason
}

// Status is the processing state of a scan.
type Status string

// Scan statuses.
const (
	StatusQueued     Status = "queued"
	StatusProcessing Status = "processing"
	StatusSucceeded  Status = "succeeded"
	StatusFailed     Status = "failed"
	// StatusSuperseded: a scan of the same scope uploaded later was applied first. Its
	// counts are recorded, its findings are not applied: they would reopen what the later
	// scan mitigated.
	StatusSuperseded Status = "superseded"
)

// Statuses lists all statuses.
var Statuses = []Status{StatusQueued, StatusProcessing, StatusSucceeded, StatusFailed, StatusSuperseded}

// Error codes of failed scans: the parser's codes (parser.ErrorCode) and these. The
// codes are stable and translated by the UI.
const (
	CodeInvalidGzip       = "invalid_gzip"
	CodeReportTooLarge    = "report_too_large"
	CodeTooManyFindings   = "too_many_findings"
	CodeReportMissing     = "report_missing"
	CodeUnsupportedFormat = "unsupported_format"
	// CodeProcessingFailed: processing failed for a reason other than the report
	// (for example the database was unavailable for all attempts).
	CodeProcessingFailed = "processing_failed"
	// CodeNoAsset: neither the upload nor the report names the scanned asset.
	CodeNoAsset = "no_asset"
	// CodeInvalidTarget: the version found in the report is not a valid version name.
	CodeInvalidTarget = "invalid_target"
	// CodeAssetNotFound: the asset does not exist and the product does not allow
	// imports to create assets.
	CodeAssetNotFound = "asset_not_found"
	// CodeAssetArchived: the asset is archived.
	CodeAssetArchived = "asset_archived"
	// CodeProductArchived: the product or its team was archived after the upload.
	CodeProductArchived = "product_archived"
	// CodeNotVersioned: a version was requested for an asset type without versions.
	CodeNotVersioned = "not_versioned"
	// CodeLimitReached: creating the asset or version would exceed a catalog limit
	// (catalog.max_assets_per_product, catalog.max_active_versions_per_asset).
	CodeLimitReached = "limit_reached"
	// CodeTooManyTargets: the report has more scan targets than
	// import.max_targets_per_scan.
	CodeTooManyTargets = "too_many_targets"
	// CodeTargetNotInReport: the upload names an asset, and the report has several
	// scan targets, none of which is that asset.
	CodeTargetNotInReport = "target_not_in_report"
)

// ErrorCodes lists all error codes of failed scans.
var ErrorCodes = []string{
	string(parser.CodeInvalidJSON), string(parser.CodeInvalidXML), string(parser.CodeInvalidReport),
	string(parser.CodeUnsupportedReport), string(parser.CodeElementTooLarge), string(parser.CodeParserFailure), CodeInvalidGzip, CodeReportTooLarge, CodeTooManyFindings,
	CodeReportMissing, CodeUnsupportedFormat, CodeProcessingFailed, CodeNoAsset, CodeInvalidTarget,
	CodeAssetNotFound, CodeAssetArchived, CodeProductArchived, CodeNotVersioned, CodeLimitReached,
	CodeTooManyTargets, CodeTargetNotInReport, string(parser.CodeTooManyComponents),
}

// Scan is an uploaded report and its processing.
type Scan struct {
	ID      int64
	Product ProductRef
	// Asset and Version are resolved when the scan is processed; zero until then, and
	// for scans with several targets (TargetCount > 1).
	Asset   AssetRef
	Version VersionRef
	// TargetCount is the number of versions the processed scan was applied to (or
	// superseded in); Targets lists them, filled by Get only.
	TargetCount int
	Targets     []ScanTarget
	Format      parser.Format
	// Requested is the target given on upload (empty fields: inferred from the report).
	Requested    Target
	CloseMissing bool
	Status       Status
	// Tool is the first tool of the report, known once it is processed.
	Tool   parser.Tool
	Report ReportFile
	// UploadedBy is the uploading account (0 if unknown); UploaderName a snapshot of
	// its username. TokenID is the API token used, 0 for browser sessions; TokenName a
	// snapshot of its name.
	UploadedBy   int64
	UploaderName string
	TokenID      int64
	TokenName    string
	UploadedAt   time.Time
	StartedAt    time.Time
	FinishedAt   time.Time
	// ErrorCode and ErrorMessage explain a failed scan; the message never contains
	// report content.
	ErrorCode    string
	ErrorMessage string
	Stats        Stats
	// Held is set when the scan's mitigations were held for confirmation.
	Held *Held
}

// Held describes the held mitigations of a scan.
type Held struct {
	Status finding.HeldStatus
	// Count is the number of open occurrences the scan would have mitigated.
	Count int
	// ResolvedBy is the person who confirmed or discarded them; ResolvedAt is also
	// set when a newer scan voided them.
	ResolvedBy *finding.UserRef
	ResolvedAt time.Time
}

// ScanTarget is a version a scan was applied to, or superseded in.
type ScanTarget struct {
	Asset   AssetRef
	Version VersionRef
	Status  TargetStatus
	// Findings is the number of the report's findings for the target; Changes what
	// applying them changed (nil when superseded).
	Findings int
	Changes  *finding.Counts
	// Partial: findings missing from the report were not mitigated for this target,
	// because the scan was partial or the target's credentialed checks
	// failed.
	Partial bool
}

// ProductRef identifies the product of a scan.
type ProductRef struct {
	ID     int64
	TeamID int64
	Slug   string
	Name   string
}

// AssetRef identifies the asset of a scan.
type AssetRef struct {
	ID   int64
	Type catalog.AssetType
	Name string
}

// VersionRef identifies the version of a scan.
type VersionRef struct {
	ID   int64
	Name string
}

// Target is an asset and version, as named on upload or found in a report.
type Target struct {
	AssetType   catalog.AssetType   `json:"asset_type,omitempty"`
	Asset       string              `json:"asset,omitempty"`
	Version     string              `json:"version,omitempty"`
	VersionKind catalog.VersionKind `json:"version_kind,omitempty"`
}

// ReportFile describes the stored report.
type ReportFile struct {
	// Size is the stored size in bytes (compressed, if the upload was).
	Size       int64
	SHA256     []byte
	Compressed bool
	// ContainsSecrets says whether the report contains results that are secrets,
	// skipped ones included; nil while unknown (not processed yet, or processing
	// failed before the whole report was read).
	ContainsSecrets *bool
	// DeletedAt is set when retention removed the file, DeletedReason says which.
	DeletedAt     time.Time
	DeletedReason DeletionReason
}

// Sensitive reports whether downloading the report needs
// scan.report.read_sensitive: it contains secrets, or nobody knows yet.
func (r *ReportFile) Sensitive() bool {
	return r.ContainsSecrets == nil || *r.ContainsSecrets
}

// DeletionReason says which retention deleted a report.
type DeletionReason string

// Deletion reasons, part of the API contract.
const (
	// DeletedByRetention: import.report_retention.
	DeletedByRetention DeletionReason = "retention"
	// DeletedBySecretRetention: import.secret_report_retention, for reports with
	// secrets.
	DeletedBySecretRetention DeletionReason = "secret_retention"
)

// DeletionReasons lists all deletion reasons.
var DeletionReasons = []DeletionReason{DeletedByRetention, DeletedBySecretRetention}

// Stats are the counts of a processed report.
type Stats struct {
	// Findings is the number of findings in the report.
	Findings   int                    `json:"findings"`
	BySeverity map[severity.Level]int `json:"by_severity"`
	ByKind     map[parser.Kind]int    `json:"by_kind"`
	// Skipped counts results that are not findings, by reason.
	Skipped map[parser.SkipReason]int `json:"skipped"`
	// Tools are the tools that produced the report (SARIF files can have several).
	Tools []parser.Tool `json:"tools"`
	// Targets are the scan targets found in the report, with normalized identities.
	Targets []Target `json:"targets"`
	// Warnings are problems of the scan that the report reveals, such as failed
	// credentialed checks of a host.
	Warnings []Warning `json:"warnings"`
	// UnknownTargets counts the targets of the report that were not imported because
	// their assets do not exist and the import could not create them;
	// Warnings names at most 20 of them.
	UnknownTargets int `json:"unknown_targets,omitempty"`
	// AssetCreated and VersionCreated report objects that processing created;
	// VersionReactivated an archived version that the scan made active again.
	AssetCreated       bool `json:"asset_created,omitempty"`
	VersionCreated     bool `json:"version_created,omitempty"`
	VersionReactivated bool `json:"version_reactivated,omitempty"`
	// Changes are what applying the scan changed; nil for superseded scans.
	Changes *finding.Counts `json:"changes,omitempty"`
	// Assignment says what the assignment rules skipped; Changes.Assigned
	// counts what they assigned.
	Assignment *assign.Summary `json:"assignment,omitempty"`
	// Components are the reported components of an SBOM, and what it changed;
	// nil for other reports and superseded scans.
	Components *component.Counts `json:"components,omitempty"`
}

// NewStats returns empty stats with every severity present: the stats of a manual
// scan start from them.
func NewStats() Stats { return newStats() }

// newStats returns empty stats with every severity present, so that clients can
// rely on all keys.
func newStats() Stats {
	s := Stats{
		BySeverity: make(map[severity.Level]int, len(severity.Levels)),
		ByKind:     map[parser.Kind]int{},
		Skipped:    map[parser.SkipReason]int{},
		Tools:      []parser.Tool{},
		Targets:    []Target{},
		Warnings:   []Warning{},
	}
	for _, l := range severity.Levels {
		s.BySeverity[l] = 0
	}
	return s
}

func (s *Stats) add(f *parser.Finding) {
	s.Findings++
	s.BySeverity[f.Severity]++
	s.ByKind[f.Kind]++
}

// finish copies what the report says about itself. Target identities are normalized
// like asset identities, which also drops credentials from repository URLs; targets
// that cannot be normalized keep only their type and version.
func (s *Stats) finish(rep *parser.Report) {
	for reason, n := range rep.Skipped {
		s.Skipped[reason] = n
	}
	s.Tools = append(s.Tools, rep.Tools...)
	for _, t := range rep.Targets {
		target := Target{AssetType: t.AssetType, Version: t.Version, VersionKind: t.VersionKind}
		if t.AssetType != "" && t.Identifier != "" {
			if key, err := catalog.NormalizeIdentity(t.AssetType, t.Identifier); err == nil {
				target.Asset = key
			}
		}
		s.Targets = append(s.Targets, target)
	}
	for _, w := range rep.Warnings {
		if w.Target < 0 || w.Target >= len(s.Targets) {
			continue
		}
		t := s.Targets[w.Target]
		s.Warnings = append(s.Warnings, Warning{Code: w.Code, AssetType: t.AssetType, Asset: t.Asset})
	}
}

// Warning is a problem of the scan of one target: its code and the target's
// normalized identity (empty when it could not be normalized).
type Warning struct {
	Code      parser.WarningCode `json:"code"`
	AssetType catalog.AssetType  `json:"asset_type,omitempty"`
	Asset     string             `json:"asset,omitempty"`
}
