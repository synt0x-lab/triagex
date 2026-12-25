package parser

import (
	"errors"
	"fmt"
	"slices"
	"strings"
	"unicode/utf8"

	"github.com/synt0x-lab/triagex/internal/catalog"
	"github.com/synt0x-lab/triagex/internal/severity"
)

// Kind is the class of a finding.
type Kind string

// Finding kinds.
const (
	// KindVulnerability is a known vulnerability in a dependency or OS package.
	KindVulnerability Kind = "vulnerability"
	// KindWeakness is an issue in the code itself (SAST).
	KindWeakness Kind = "weakness"
	// KindMisconfiguration is an insecure configuration (IaC, Dockerfile, ...).
	KindMisconfiguration Kind = "misconfiguration"
	// KindSecret is a credential committed to code or baked into an image.
	KindSecret Kind = "secret"
	// KindLicense is a component whose license the instance license policy does not
	// allow. Parsers do not emit it: the import derives it from components.
	KindLicense Kind = "license"
)

// Kinds lists all finding kinds.
var Kinds = []Kind{KindVulnerability, KindWeakness, KindMisconfiguration, KindSecret, KindLicense}

// Valid reports whether k is a known kind.
func (k Kind) Valid() bool { return slices.Contains(Kinds, k) }

// Finding is one result of a report in the normalized form all parsers produce.
type Finding struct {
	// Target is the index of the scan target in Report.Targets.
	Target int `json:"target"`
	// Tool is the tool that produced the result: "Trivy", or a SARIF driver name
	// such as "CodeQL". It is part of the deduplication scope.
	Tool string `json:"tool"`
	Kind Kind   `json:"kind"`
	// RuleID is the tool's rule, check or vulnerability ID; may be empty when the
	// tool reports none.
	RuleID      string   `json:"rule_id,omitempty"`
	Title       string   `json:"title"`
	Description string   `json:"description,omitempty"`
	Remediation string   `json:"remediation,omitempty"`
	References  []string `json:"references,omitempty"`
	// VulnerabilityIDs are CVE, GHSA and similar IDs, the CVE first when present
	// (see VulnerabilityIDs).
	VulnerabilityIDs []string `json:"vulnerability_ids,omitempty"`
	CWEs             []int    `json:"cwes,omitempty"`
	Location         Location `json:"location"`
	// ToolSeverity is the raw rating as reported, for traceability.
	ToolSeverity   string              `json:"tool_severity,omitempty"`
	CVSS           *severity.CVSS      `json:"cvss,omitempty"`
	Severity       severity.Level      `json:"severity"`
	SeveritySource severity.Source     `json:"severity_source"`
	Confidence     severity.Confidence `json:"confidence,omitempty"`
	Identity       Identity            `json:"identity"`
}

// Location is where a finding is: a place in the code, a package, or both.
type Location struct {
	// Path is repository- or artifact-relative, with forward slashes (CleanPath).
	Path      string `json:"path,omitempty"`
	StartLine int    `json:"start_line,omitempty"`
	EndLine   int    `json:"end_line,omitempty"`
	// Snippet is the affected code. Never set for secrets.
	Snippet string `json:"snippet,omitempty"`
	// Resource is a named configuration object, e.g. "Deployment/api" or an IaC resource.
	Resource string `json:"resource,omitempty"`
	// Package fields describe vulnerable dependencies.
	PackageName      string   `json:"package_name,omitempty"`
	PackageURL       string   `json:"package_url,omitempty"`
	InstalledVersion string   `json:"installed_version,omitempty"`
	FixedVersions    []string `json:"fixed_versions,omitempty"`
	// FixState says whether the tool knows a fix; only vulnerabilities
	// have one. Normalization makes it consistent with FixedVersions.
	FixState FixState `json:"fix_state,omitempty"`
	// Web fields describe findings of running web applications: the HTTP
	// method, the URL path with the sorted names of its query parameters (never their
	// values; the origin is the asset, see WebURL) and the affected parameter.
	Method    string `json:"method,omitempty"`
	URL       string `json:"url,omitempty"`
	Parameter string `json:"parameter,omitempty"`
	// Network fields describe findings of hosts: the port (0 for none) and
	// the transport protocol ("tcp", "udp").
	Port     int    `json:"port,omitempty"`
	Protocol string `json:"protocol,omitempty"`
}

// FixState is whether a tool knows a fixed version of a vulnerable package.
type FixState string

// Fix states.
const (
	// FixAvailable: the tool names at least one fixed version.
	FixAvailable FixState = "available"
	// FixNone: the tool says that there is no fix (yet, or ever).
	FixNone FixState = "none"
	// FixUnknown: the tool does not say.
	FixUnknown FixState = "unknown"
)

// FixStates lists all fix states.
var FixStates = []FixState{FixAvailable, FixNone, FixUnknown}

// Valid reports whether s is a known fix state.
func (s FixState) Valid() bool { return slices.Contains(FixStates, s) }

// Identity holds what the parser considers stable about a finding; the finding
// package hashes it into a fingerprint together with tool, kind and rule ID.
type Identity struct {
	// ToolFingerprint is a stable fingerprint computed by the tool, as "name:value"
	// (e.g. SARIF partialFingerprints). When set it replaces Components. Never set
	// for secrets.
	ToolFingerprint string `json:"tool_fingerprint,omitempty"`
	// Components are the location parts, in order, chosen per kind.
	Components []string `json:"components"`
}

// Report describes a whole report file.
type Report struct {
	// Tools that produced the report: one per SARIF run, one for Trivy.
	Tools []Tool `json:"tools"`
	// Targets are the scan targets found in the report. There is always at least
	// one; a target without an identifier means the report does not name what was
	// scanned, so the upload has to.
	Targets []Target `json:"targets"`
	// Warnings are problems of the scan that the report reveals, such as failed
	// credentialed checks.
	Warnings []Warning `json:"warnings,omitempty"`
	// Skipped counts results that were deliberately not turned into findings.
	Skipped map[SkipReason]int `json:"skipped,omitempty"`
	// SkippedSecrets counts the skipped results that are secrets. They are not
	// findings, but the report still contains them.
	SkippedSecrets int `json:"skipped_secrets,omitempty"`
	// HTTPMessages counts the HTTP requests and responses that the parser dropped
	// unread. A report with them is sensitive like one with secrets.
	HTTPMessages int `json:"http_messages,omitempty"`
}

// WarningCode names a warning; the codes are stable and translated by the UI.
type WarningCode string

// Warning codes.
const (
	// WarnCredentialedChecksFailed: a host scanner could not log in to the host, so
	// local checks did not run and the host may look cleaner than it is.
	WarnCredentialedChecksFailed WarningCode = "credentialed_checks_failed" //nolint:gosec // G101: a warning code, not a credential
	// WarnUnknownTarget: a target with findings of a report with several targets is
	// not an active asset of the product, and the import did not create it.
	// Set by the importer, not by parsers.
	WarnUnknownTarget WarningCode = "unknown_target"
)

// WarningCodes lists the warning codes (part of the API contract).
var WarningCodes = []WarningCode{WarnCredentialedChecksFailed, WarnUnknownTarget}

// Warning is a problem of the scan of one target.
type Warning struct {
	Code WarningCode `json:"code"`
	// Target is the index of the scan target in Report.Targets.
	Target int `json:"target"`
}

// Warn records a warning once.
func (r *Report) Warn(code WarningCode, target int) {
	w := Warning{Code: code, Target: target}
	if !slices.Contains(r.Warnings, w) {
		r.Warnings = append(r.Warnings, w)
	}
}

// Tool is a scanner as named in the report.
type Tool struct {
	Name    string `json:"name"`
	Version string `json:"version,omitempty"`
}

// Target is a scan target as found in a report, not yet normalized or resolved to
// an asset.
type Target struct {
	AssetType   catalog.AssetType   `json:"asset_type,omitempty"`
	Identifier  string              `json:"identifier,omitempty"`
	Version     string              `json:"version,omitempty"`
	VersionKind catalog.VersionKind `json:"version_kind,omitempty"`
}

// SkipReason says why results were not imported.
type SkipReason string

// Skip reasons.
const (
	// SkipNotFailing: the tool reports a passed or not applicable check.
	SkipNotFailing SkipReason = "not_failing"
	// SkipSuppressed: the tool or a developer suppressed the result in the source.
	SkipSuppressed SkipReason = "suppressed"
	// SkipLicense: license findings are not imported yet.
	SkipLicense SkipReason = "license"
	// SkipInformational: inventory and scan information, not vulnerabilities (Nessus
	// severity 0).
	SkipInformational SkipReason = "informational"
	// SkipNotAPackage: components of an inventory that group packages, such as the
	// file the packages were found in.
	SkipNotAPackage SkipReason = "not_a_package"
	// SkipOtherTarget: results of a report's other scan targets when the upload names
	// one asset. Counted by the importer, never by parsers.
	SkipOtherTarget SkipReason = "other_target"
)

// Skip counts a skipped result.
func (r *Report) Skip(reason SkipReason) {
	if r.Skipped == nil {
		r.Skipped = make(map[SkipReason]int)
	}
	r.Skipped[reason]++
}

// Maximum lengths in bytes of the text fields. Longer values are truncated at a
// character boundary; they bound the size of stored findings.
const (
	MaxToolLength         = 128
	MaxRuleIDLength       = 255
	MaxTitleLength        = 512
	MaxDescriptionLength  = 32 * 1024
	MaxRemediationLength  = 16 * 1024
	MaxReferenceLength    = 2048
	MaxReferences         = 32
	MaxVulnerabilityIDs   = 32
	MaxCWEs               = 16
	MaxPathLength         = 2048
	MaxSnippetLength      = 2048
	MaxResourceLength     = 512
	MaxPackageLength      = 512
	MaxVersionLength      = 255
	MaxFixedVersions      = 16
	MaxToolSeverityLength = 64
	MaxComponentLength    = 2048
	MaxComponents         = 8
	MaxMethodLength       = 32
	MaxURLLength          = 2048
	MaxParameterLength    = 255
	MaxProtocolLength     = 16
	MaxPort               = 65535
)

// normalize truncates and cleans all text fields, so that parsers do not have to.
func (f *Finding) normalize() {
	f.Tool = clean(f.Tool, MaxToolLength, true)
	f.RuleID = clean(f.RuleID, MaxRuleIDLength, true)
	f.Title = clean(f.Title, MaxTitleLength, true)
	f.Description = clean(f.Description, MaxDescriptionLength, false)
	f.Remediation = clean(f.Remediation, MaxRemediationLength, false)
	f.References = cleanList(f.References, MaxReferences, MaxReferenceLength)
	f.VulnerabilityIDs = cleanList(f.VulnerabilityIDs, MaxVulnerabilityIDs, MaxRuleIDLength)
	f.ToolSeverity = clean(f.ToolSeverity, MaxToolSeverityLength, true)

	cwes := f.CWEs[:0:0]
	for _, c := range f.CWEs {
		if c > 0 && !slices.Contains(cwes, c) && len(cwes) < MaxCWEs {
			cwes = append(cwes, c)
		}
	}
	f.CWEs = nilIfEmpty(cwes)

	l := &f.Location
	l.Path = clean(l.Path, MaxPathLength, true)
	l.Snippet = clean(l.Snippet, MaxSnippetLength, false)
	if f.Kind == KindSecret {
		// Nothing derived from a secret is kept: the snippet is the secret itself, and
		// tool fingerprints may hash it (GitHub's primaryLocationLineHash hashes the
		// line) or hold commit metadata (gitleaks). Secrets are identified by place.
		l.Snippet = ""
		f.Identity.ToolFingerprint = ""
	}
	l.Resource = clean(l.Resource, MaxResourceLength, true)
	l.PackageName = clean(l.PackageName, MaxPackageLength, true)
	l.PackageURL = clean(l.PackageURL, MaxPackageLength, true)
	l.InstalledVersion = clean(l.InstalledVersion, MaxVersionLength, true)
	l.FixedVersions = cleanList(l.FixedVersions, MaxFixedVersions, MaxVersionLength)
	switch {
	case f.Kind != KindVulnerability:
		l.FixState = ""
	case len(l.FixedVersions) > 0:
		l.FixState = FixAvailable
	case l.FixState != FixNone:
		// Missing, unknown, or "available" without a version.
		l.FixState = FixUnknown
	}
	l.Method = strings.ToUpper(clean(l.Method, MaxMethodLength, true))
	l.URL = clean(l.URL, MaxURLLength, true)
	l.Parameter = clean(l.Parameter, MaxParameterLength, true)
	l.Protocol = strings.ToLower(clean(l.Protocol, MaxProtocolLength, true))
	if l.Port < 0 || l.Port > MaxPort {
		l.Port = 0
	}
	l.StartLine = max(l.StartLine, 0)
	if l.EndLine < l.StartLine {
		l.EndLine = l.StartLine
	}
	if l.StartLine == 0 {
		l.EndLine = 0
	}

	f.Identity.ToolFingerprint = clean(f.Identity.ToolFingerprint, MaxComponentLength, true)
	comps := make([]string, 0, len(f.Identity.Components))
	for _, c := range f.Identity.Components {
		if len(comps) == MaxComponents {
			break
		}
		comps = append(comps, clean(c, MaxComponentLength, true))
	}
	f.Identity.Components = comps
}

// Clean normalizes and validates a finding that TriageX derives itself instead of a
// parser, such as a license finding, exactly as Run does for parsers.
func (f *Finding) Clean() error {
	f.normalize()
	return f.validate()
}

// errInvalidFinding marks findings that violate the model: a parser bug.
var errInvalidFinding = errors.New("parser: invalid finding")

// validate checks the invariants every finding must satisfy after normalize.
func (f *Finding) validate() error {
	switch {
	case f.Target < 0:
		return fmt.Errorf("%w: negative target", errInvalidFinding)
	case f.Tool == "":
		return fmt.Errorf("%w: no tool", errInvalidFinding)
	case !f.Kind.Valid():
		return fmt.Errorf("%w: kind %q", errInvalidFinding, f.Kind)
	case f.Title == "":
		return fmt.Errorf("%w: no title", errInvalidFinding)
	case !f.Severity.Valid():
		return fmt.Errorf("%w: severity %q", errInvalidFinding, f.Severity)
	case !f.SeveritySource.Valid():
		return fmt.Errorf("%w: severity source %q", errInvalidFinding, f.SeveritySource)
	case !f.Confidence.Valid():
		return fmt.Errorf("%w: confidence %q", errInvalidFinding, f.Confidence)
	case f.Identity.ToolFingerprint == "" && len(f.Identity.Components) == 0:
		return fmt.Errorf("%w: no identity", errInvalidFinding)
	}
	return nil
}

// normalize cleans the report-level fields.
func (r *Report) normalize() {
	for i := range r.Tools {
		r.Tools[i].Name = clean(r.Tools[i].Name, MaxToolLength, true)
		r.Tools[i].Version = clean(r.Tools[i].Version, MaxVersionLength, true)
	}
	for i := range r.Targets {
		t := &r.Targets[i]
		t.Identifier = clean(t.Identifier, MaxPathLength, true)
		t.Version = clean(t.Version, MaxVersionLength, true)
		if t.Version == "" {
			t.VersionKind = ""
		}
	}
	if len(r.Targets) == 0 {
		r.Targets = []Target{{}}
	}
	warnings := r.Warnings[:0]
	for _, w := range r.Warnings {
		if w.Target >= 0 && w.Target < len(r.Targets) {
			warnings = append(warnings, w)
		}
	}
	r.Warnings = nilIfEmpty(warnings)
}

// clean makes s valid UTF-8 without NUL bytes, trims it, collapses it to one line
// if requested and truncates it to max bytes at a character boundary.
func clean(s string, maxLen int, oneLine bool) string {
	if !utf8.ValidString(s) {
		s = strings.ToValidUTF8(s, "�")
	}
	if strings.IndexByte(s, 0) >= 0 {
		s = strings.ReplaceAll(s, "\x00", "")
	}
	if oneLine && strings.ContainsAny(s, "\r\n\t") {
		s = strings.Join(strings.Fields(s), " ")
	}
	s = strings.TrimSpace(s)
	if len(s) <= maxLen {
		return s
	}
	cut := maxLen
	for cut > 0 && !utf8.RuneStart(s[cut]) {
		cut--
	}
	return strings.TrimSpace(s[:cut])
}

// cleanList cleans every entry, drops empty ones and duplicates and keeps at most
// maxItems.
func cleanList(list []string, maxItems, maxLen int) []string {
	var out []string
	for _, s := range list {
		s = clean(s, maxLen, true)
		if s == "" || slices.Contains(out, s) {
			continue
		}
		if len(out) == maxItems {
			break
		}
		out = append(out, s)
	}
	return out
}

func nilIfEmpty[T any](s []T) []T {
	if len(s) == 0 {
		return nil
	}
	return s
}
