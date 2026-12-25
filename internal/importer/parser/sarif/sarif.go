// Package sarif parses SARIF 2.1.0 reports (OASIS Static Analysis Results
// Interchange Format), as written by CodeQL, Semgrep, gosec, OSV-Scanner,
// govulncheck, Trivy and many other tools.
//
// # Mapping
//
// Every SARIF run is a tool; its results become findings unless they are skipped:
//
//   - kind "pass" and "notApplicable" → skipped (not_failing)
//   - results with an accepted suppression (status absent or "accepted") → skipped
//     (suppressed); suppressions under review or rejected do not count
//   - baselineState is ignored: TriageX determines new and existing findings itself
//
// Severity: a "security-severity" property (on the result, else on the
// rule; a CVSS-like score as used by GitHub code scanning) is banded with the CVSS
// bands and gives severity_source "cvss". Otherwise the level gives the severity
// (severity_source "parser"):
//
//	error → high · warning → medium · note → low · none → info · anything else → unknown
//
// The level is resolved as SARIF defines it: result.level, else the rule's
// defaultConfiguration.level, else "warning" for kind "fail" and "none" for other
// kinds (informational, review, open). The raw level is kept as tool severity.
//
// Kind, in this order:
//
//   - "secret": every result of a known secret scanner (gitleaks, TruffleHog,
//     detect-secrets, GitHub secret scanning, ggshield, Nosey Parker, Kingfisher; by
//     driver name, ignoring case, spaces and punctuation), a "secret" tag (Trivy), or
//     the CWE-798 or CWE-259 (hard-coded credentials and passwords);
//   - "misconfiguration": a "misconfiguration" tag (Trivy);
//   - "vulnerability": a "vulnerability" tag or a rule ID that is a vulnerability ID
//     (CVE, GHSA, GO, ...), as written by OSV-Scanner, govulncheck and Trivy;
//   - "weakness": everything else.
//
// CWEs come from tags such as "external/cwe/cwe-079" (CodeQL) or "CWE-79: ..."
// (Semgrep). Skipped results that are secrets are counted in Report.SkippedSecrets.
//
// Identity: the tool's fingerprints ("fingerprints", else "partialFingerprints",
// preferring GitHub's "primaryLocationLineHash") when present; the components are
// the path plus a snippet hash or the start line, or only the path for
// vulnerabilities. Secrets are always identified by path and start line: tool
// fingerprints and snippet hashes may be derived from the secret, and gitleaks puts
// commit metadata (author, e-mail, message) into its partial fingerprints.
//
// Paths: relative URIs are kept as they are (relative to the source root);
// absolute file URIs are made relative when they lie below an absolute
// originalUriBaseIds entry declared before the results, and kept otherwise.
//
// Target: the repository and branch of versionControlProvenance. All runs of a
// report must refer to the same repository.
package sarif

import (
	"context"
	"encoding/json"
	"io"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/synt0x-lab/triagex/internal/catalog"
	"github.com/synt0x-lab/triagex/internal/importer/parser"
	"github.com/synt0x-lab/triagex/internal/importer/parser/internal/jsonstream"
	"github.com/synt0x-lab/triagex/internal/severity"
)

// Parser reads SARIF 2.1.0.
type Parser struct{}

// Format implements parser.Parser.
func (Parser) Format() parser.Format { return parser.FormatSARIF }

// Parse implements parser.Parser.
func (Parser) Parse(ctx context.Context, r io.Reader, emit func(parser.Finding) error) (parser.Report, error) {
	p := &parse{ctx: ctx, dec: jsonstream.New(r), emit: emit}
	if err := p.document(); err != nil {
		return parser.Report{}, err
	}
	return p.report, nil
}

type parse struct {
	ctx    context.Context
	dec    *jsonstream.Decoder
	emit   func(parser.Finding) error
	report parser.Report
	// target is the single scan target of the report (filled from provenance).
	target parser.Target
	// targetKey is the normalized repository of target, to compare runs.
	targetKey string
}

func (p *parse) document() error {
	var version string
	sawVersion, sawRuns := false, false
	err := p.dec.Object(func(key string) error {
		switch key {
		case "version":
			sawVersion = true
			if err := p.dec.Decode(&version); err != nil {
				return err
			}
			if version != "2.1.0" {
				return parser.Errorf(parser.CodeUnsupportedReport, p.dec.Offset(), "SARIF version is not 2.1.0")
			}
			return nil
		case "runs":
			sawRuns = true
			return p.dec.Array(p.run)
		default:
			return p.dec.Skip()
		}
	})
	if err != nil {
		return err
	}
	if err := p.dec.End(); err != nil {
		return err
	}
	if !sawVersion || !sawRuns {
		return parser.Errorf(parser.CodeInvalidReport, -1, `not a SARIF log: "version" or "runs" missing`)
	}
	p.report.Targets = []parser.Target{p.target}
	return nil
}

// run holds the state of one SARIF run while its results are streamed.
type run struct {
	tool      *tool
	ruleIndex map[string]*rule
	bases     map[string]string // uriBaseId → absolute path (file URIs only)
	artifacts []string          // artifact index → URI
	buffered  []json.RawMessage // results seen before the tool
}

func (p *parse) run() error {
	rn := &run{}
	err := p.dec.Object(func(key string) error {
		switch key {
		case "tool":
			var t tool
			if err := p.dec.Decode(&t); err != nil {
				return err
			}
			rn.setTool(&t)
			return p.addTool(&t)
		case "originalUriBaseIds":
			var bases map[string]artifactLocation
			if err := p.dec.Decode(&bases); err != nil {
				return err
			}
			rn.bases = absoluteBases(bases)
			return nil
		case "artifacts":
			return p.dec.Array(func() error {
				var a struct {
					Location artifactLocation `json:"location"`
				}
				if err := p.dec.Decode(&a); err != nil {
					return err
				}
				rn.artifacts = append(rn.artifacts, a.Location.URI)
				return nil
			})
		case "versionControlProvenance":
			var vcs []versionControl
			if err := p.dec.Decode(&vcs); err != nil {
				return err
			}
			return p.provenance(vcs)
		case "results":
			return p.dec.Array(func() error {
				if rn.tool == nil {
					// Results before the tool (legal, rare): keep them until the
					// rules are known. Bounded by the report size limit.
					var raw json.RawMessage
					if err := p.dec.Decode(&raw); err != nil {
						return err
					}
					rn.buffered = append(rn.buffered, raw)
					return nil
				}
				var res result
				if err := p.dec.Decode(&res); err != nil {
					return err
				}
				return p.result(rn, &res)
			})
		default:
			return p.dec.Skip()
		}
	})
	if err != nil {
		return err
	}
	if rn.tool == nil {
		return parser.Errorf(parser.CodeInvalidReport, p.dec.Offset(), "run without tool")
	}
	for _, raw := range rn.buffered {
		var res result
		if err := json.Unmarshal(raw, &res); err != nil {
			return parser.Errorf(parser.CodeInvalidReport, p.dec.Offset(), "malformed result in run")
		}
		if err := p.result(rn, &res); err != nil {
			return err
		}
	}
	return nil
}

func (rn *run) setTool(t *tool) {
	rn.tool = t
	rn.ruleIndex = make(map[string]*rule)
	// Driver rules win over extension rules with the same ID.
	for i := len(t.Extensions) - 1; i >= -1; i-- {
		rules := t.Driver.Rules
		if i >= 0 {
			rules = t.Extensions[i].Rules
		}
		for j := range rules {
			if id := rules[j].ID; id != "" {
				rn.ruleIndex[id] = &rules[j]
			}
		}
	}
}

// repositoryKey returns the normalized identity of a repository URL, used to check
// that all runs scanned the same repository.
func repositoryKey(uri string) (string, bool) {
	key, err := catalog.NormalizeIdentity(catalog.AssetRepository, uri)
	return key, err == nil
}

func (p *parse) provenance(vcs []versionControl) error {
	if len(vcs) == 0 || strings.TrimSpace(vcs[0].RepositoryURI) == "" {
		return nil
	}
	v := vcs[0]
	key, ok := repositoryKey(v.RepositoryURI)
	if !ok {
		// Not a usable repository URL (e.g. a local path); the upload must name the asset.
		return nil
	}
	switch {
	case p.targetKey == "":
		p.targetKey = key
		p.target = parser.Target{AssetType: catalog.AssetRepository, Identifier: v.RepositoryURI}
	case p.targetKey != key:
		return parser.Errorf(parser.CodeUnsupportedReport, p.dec.Offset(), "runs refer to different repositories")
	}
	if p.target.Version == "" {
		switch {
		case v.Branch != "":
			p.target.Version, p.target.VersionKind = strings.TrimPrefix(v.Branch, "refs/heads/"), catalog.VersionBranch
		case v.RevisionTag != "":
			p.target.Version, p.target.VersionKind = v.RevisionTag, catalog.VersionRelease
		}
	}
	return nil
}

func (p *parse) result(rn *run, res *result) error {
	if err := p.ctx.Err(); err != nil {
		return err
	}
	kind := res.Kind
	if kind == "" {
		kind = "fail"
	}
	rl := rn.rule(res)
	tags := append(slices.Clone(rl.Properties.Tags), res.Properties.Tags...)
	ruleID := res.ruleID(rl)
	var cwes []int
	for _, t := range tags {
		if n, ok := parser.ParseCWE(t); ok {
			cwes = append(cwes, n)
		}
	}
	findingKind := classify(rn.tool.Driver.Name, tags, cwes, ruleID)

	skip := parser.SkipReason("")
	switch {
	case kind == "pass" || kind == "notApplicable":
		skip = parser.SkipNotFailing
	case res.suppressed():
		skip = parser.SkipSuppressed
	}
	if skip != "" {
		p.report.Skip(skip)
		if findingKind == parser.KindSecret {
			p.report.SkippedSecrets++
		}
		return nil
	}

	f := parser.Finding{
		Tool:   rn.tool.Driver.Name,
		Kind:   findingKind,
		RuleID: ruleID,
		CWEs:   cwes,
	}

	// Texts.
	msg := res.Message.render(rl)
	f.Title = firstNonEmpty(rl.ShortDescription.Text, rl.Name, parser.FirstLine(msg), ruleID, "Untitled result")
	f.Description = msg
	f.Remediation = firstNonEmpty(rl.Help.Text, rl.Help.Markdown)
	if rl.HelpURI != "" {
		f.References = []string{rl.HelpURI}
	}
	if f.Kind == parser.KindVulnerability {
		ids := append([]string{ruleID, rl.ID, rl.Name}, rl.DeprecatedIDs...)
		f.VulnerabilityIDs = parser.VulnerabilityIDs(ids...)
	}

	// Location: the first physical location.
	var snippet string
	if loc := res.primaryLocation(); loc != nil {
		if loc.ArtifactLocation != nil {
			f.Location.Path = rn.path(loc.ArtifactLocation)
		}
		if loc.Region != nil {
			f.Location.StartLine = loc.Region.StartLine
			f.Location.EndLine = loc.Region.EndLine
			if loc.Region.Snippet != nil {
				snippet = loc.Region.Snippet.Text
			}
		}
	}
	f.Location.Snippet = snippet // Dropped for secrets by parser.Run.

	// Severity.
	level := res.Level
	if level == "" {
		if kind == "fail" {
			level = firstNonEmpty(rl.DefaultConfiguration.Level, "warning")
		} else {
			level = "none"
		}
	}
	f.ToolSeverity = level
	if score, ok := firstScore(res.Properties.SecuritySeverity, rl.Properties.SecuritySeverity); ok {
		f.Severity, _ = severity.FromCVSS(score)
		f.SeveritySource = severity.SourceCVSS
		f.CVSS = &severity.CVSS{Score: score}
	} else {
		f.Severity, f.SeveritySource = levelSeverity(level), severity.SourceParser
	}

	// Identity.
	switch f.Kind {
	case parser.KindVulnerability:
		f.Identity.ToolFingerprint = toolFingerprint(res.Fingerprints, res.PartialFingerprints)
		f.Identity.Components = []string{f.Location.Path}
	case parser.KindSecret:
		// No tool fingerprint and no snippet hash: both may be derived from the secret.
		f.Identity.Components = parser.CodeComponents(f.Location.Path, "", f.Location.StartLine)
	default:
		f.Identity.ToolFingerprint = toolFingerprint(res.Fingerprints, res.PartialFingerprints)
		f.Identity.Components = parser.CodeComponents(f.Location.Path, snippet, f.Location.StartLine)
	}
	return p.emit(f)
}

// addTool records the tool of a run; runs of the same tool are listed once.
func (p *parse) addTool(t *tool) error {
	if strings.TrimSpace(t.Driver.Name) == "" {
		return parser.Errorf(parser.CodeInvalidReport, p.dec.Offset(), "tool without name")
	}
	pt := parser.Tool{Name: t.Driver.Name, Version: t.Driver.version()}
	if !slices.Contains(p.report.Tools, pt) {
		p.report.Tools = append(p.report.Tools, pt)
	}
	return nil
}

// secretScanners are the tools whose every result is a secret, keyed by toolKey of
// the SARIF driver name. Most of them do not tag their results.
var secretScanners = map[string]bool{
	"gitleaks":             true,
	"trufflehog":           true,
	"detectsecrets":        true,
	"githubsecretscanning": true,
	"ggshield":             true,
	"noseyparker":          true,
	"kingfisher":           true,
}

// credentialCWEs are the weaknesses whose findings point at a credential in the code:
// CWE-798 (hard-coded credentials) and CWE-259 (hard-coded password).
var credentialCWEs = []int{798, 259}

// toolKey normalizes a tool name for secretScanners: lower case, letters and digits.
func toolKey(name string) string {
	return strings.Map(func(r rune) rune {
		switch {
		case r >= 'a' && r <= 'z', r >= '0' && r <= '9':
			return r
		case r >= 'A' && r <= 'Z':
			return r + ('a' - 'A')
		default:
			return -1
		}
	}, name)
}

// classify derives the finding kind from the tool, tags, CWEs and the rule ID.
// Secrets win over every other kind, because only secrets lose their snippet.
func classify(tool string, tags []string, cwes []int, ruleID string) parser.Kind {
	has := func(want string) bool {
		return slices.ContainsFunc(tags, func(t string) bool { return strings.EqualFold(strings.TrimSpace(t), want) })
	}
	switch {
	case secretScanners[toolKey(tool)] || has("secret") ||
		slices.ContainsFunc(cwes, func(c int) bool { return slices.Contains(credentialCWEs, c) }):
		return parser.KindSecret
	case has("misconfiguration"):
		return parser.KindMisconfiguration
	case has("vulnerability") || parser.IsVulnerabilityID(ruleID):
		return parser.KindVulnerability
	default:
		return parser.KindWeakness
	}
}

func levelSeverity(level string) severity.Level {
	switch level {
	case "error":
		return severity.High
	case "warning":
		return severity.Medium
	case "note":
		return severity.Low
	case "none":
		return severity.Info
	default:
		return severity.Unknown
	}
}

// firstScore returns the first valid security-severity score. The property is a
// string in GitHub's convention, but some tools write a number.
func firstScore(raws ...json.RawMessage) (float64, bool) {
	for _, raw := range raws {
		s := strings.Trim(strings.TrimSpace(string(raw)), `"`)
		if s == "" || s == "null" {
			continue
		}
		score, err := strconv.ParseFloat(strings.TrimSpace(s), 64)
		if err != nil {
			continue
		}
		if _, ok := severity.FromCVSS(score); ok {
			return score, true
		}
	}
	return 0, false
}

// toolFingerprint picks one stable tool fingerprint as "name:value": full
// fingerprints over partial ones, GitHub's primaryLocationLineHash over others,
// otherwise the alphabetically first name (deterministic).
func toolFingerprint(full, partial map[string]string) string {
	for _, m := range []map[string]string{full, partial} {
		if v := strings.TrimSpace(m["primaryLocationLineHash"]); v != "" {
			return "primaryLocationLineHash:" + v
		}
		keys := make([]string, 0, len(m))
		for k, v := range m {
			if strings.TrimSpace(v) != "" {
				keys = append(keys, k)
			}
		}
		if len(keys) > 0 {
			slices.Sort(keys)
			return keys[0] + ":" + strings.TrimSpace(m[keys[0]])
		}
	}
	return ""
}

// windowsDrive matches the path of a Windows file URI ("/C:/src").
var windowsDrive = regexp.MustCompile(`^/[A-Za-z]:/`)

// filePath returns the path of a file URI.
func filePath(u *url.URL) string {
	p := u.Path
	if windowsDrive.MatchString(p) {
		p = p[1:]
	}
	if u.Host != "" && u.Host != "localhost" {
		p = "//" + u.Host + p // UNC path
	}
	return p
}

// absoluteBases keeps the originalUriBaseIds that are absolute file URIs.
func absoluteBases(bases map[string]artifactLocation) map[string]string {
	out := make(map[string]string)
	for id, b := range bases {
		u, err := url.Parse(b.URI)
		if err != nil || u.Scheme != "file" {
			continue
		}
		if p := strings.TrimSuffix(filePath(u), "/"); p != "" {
			out[id] = p
		}
	}
	return out
}

// path resolves an artifact location to a path (see the package documentation).
func (rn *run) path(al *artifactLocation) string {
	uri := al.URI
	if uri == "" && al.Index != nil && *al.Index >= 0 && *al.Index < len(rn.artifacts) {
		uri = rn.artifacts[*al.Index]
	}
	if uri == "" {
		return ""
	}
	u, err := url.Parse(uri)
	switch {
	case err != nil:
		return parser.CleanPath(uri)
	case u.Scheme == "":
		return parser.CleanPath(u.Path)
	case u.Scheme == "file":
		abs := filePath(u)
		// The longest matching base wins; iteration order must not matter.
		best := ""
		for _, base := range rn.bases {
			if strings.HasPrefix(abs, base+"/") && len(base) > len(best) {
				best = base
			}
		}
		if best != "" {
			return parser.CleanPath(abs[len(best)+1:])
		}
		return parser.CleanPath(abs)
	default:
		return uri
	}
}

// rule finds the rule of a result: by index (in the driver or the referenced
// extension), else by ID. Results without a known rule get an empty rule.
func (rn *run) rule(res *result) *rule {
	index, component := res.RuleIndex, -1
	id := res.RuleID
	if res.Rule != nil {
		if res.Rule.Index != nil {
			index = res.Rule.Index
		}
		if id == "" {
			id = res.Rule.ID
		}
		if res.Rule.ToolComponent != nil && res.Rule.ToolComponent.Index != nil {
			component = *res.Rule.ToolComponent.Index
		}
	}
	rules := rn.tool.Driver.Rules
	if component >= 0 && component < len(rn.tool.Extensions) {
		rules = rn.tool.Extensions[component].Rules
	}
	if index != nil && *index >= 0 && *index < len(rules) {
		return &rules[*index]
	}
	if r, ok := rn.ruleIndex[id]; ok {
		return r
	}
	// Hierarchical rule IDs ("a/b") may refer to rule "a".
	if base, _, found := strings.Cut(id, "/"); found {
		if r, ok := rn.ruleIndex[base]; ok {
			return r
		}
	}
	return &rule{}
}

func firstNonEmpty(values ...string) string {
	for _, v := range values {
		if v = strings.TrimSpace(v); v != "" {
			return v
		}
	}
	return ""
}

// --- SARIF object model (only the fields TriageX reads) ---

type tool struct {
	Driver     toolComponent   `json:"driver"`
	Extensions []toolComponent `json:"extensions"`
}

type toolComponent struct {
	Name            string `json:"name"`
	Version         string `json:"version"`
	SemanticVersion string `json:"semanticVersion"`
	Rules           []rule `json:"rules"`
}

func (c *toolComponent) version() string { return firstNonEmpty(c.SemanticVersion, c.Version) }

type rule struct {
	ID                   string             `json:"id"`
	Name                 string             `json:"name"`
	DeprecatedIDs        []string           `json:"deprecatedIds"`
	ShortDescription     message            `json:"shortDescription"`
	Help                 message            `json:"help"`
	HelpURI              string             `json:"helpUri"`
	MessageStrings       map[string]message `json:"messageStrings"`
	DefaultConfiguration struct {
		Level string `json:"level"`
	} `json:"defaultConfiguration"`
	Properties properties `json:"properties"`
}

type properties struct {
	SecuritySeverity json.RawMessage `json:"security-severity"`
	Tags             []string        `json:"tags"`
}

type message struct {
	Text      string   `json:"text"`
	Markdown  string   `json:"markdown"`
	ID        string   `json:"id"`
	Arguments []string `json:"arguments"`
}

// placeholder matches SARIF message placeholders ("{0}").
var placeholder = regexp.MustCompile(`\{(\d+)\}`)

// render returns the message text: its own text or the rule's message string,
// with placeholders replaced by the arguments.
func (m *message) render(r *rule) string {
	text := firstNonEmpty(m.Text, m.Markdown)
	if text == "" && m.ID != "" {
		ms := r.MessageStrings[m.ID]
		text = firstNonEmpty(ms.Text, ms.Markdown)
	}
	if len(m.Arguments) == 0 || !strings.Contains(text, "{") {
		return text
	}
	return placeholder.ReplaceAllStringFunc(text, func(s string) string {
		n, err := strconv.Atoi(s[1 : len(s)-1])
		if err != nil || n >= len(m.Arguments) {
			return s
		}
		return m.Arguments[n]
	})
}

type result struct {
	RuleID    string `json:"ruleId"`
	RuleIndex *int   `json:"ruleIndex"`
	Rule      *struct {
		ID            string `json:"id"`
		Index         *int   `json:"index"`
		ToolComponent *struct {
			Index *int `json:"index"`
		} `json:"toolComponent"`
	} `json:"rule"`
	Kind                string            `json:"kind"`
	Level               string            `json:"level"`
	Message             message           `json:"message"`
	Locations           []location        `json:"locations"`
	Fingerprints        map[string]string `json:"fingerprints"`
	PartialFingerprints map[string]string `json:"partialFingerprints"`
	Suppressions        []suppression     `json:"suppressions"`
	Properties          properties        `json:"properties"`
}

type suppression struct {
	Status string `json:"status"`
}

func (r *result) ruleID(rl *rule) string {
	switch {
	case r.RuleID != "":
		return r.RuleID
	case r.Rule != nil && r.Rule.ID != "":
		return r.Rule.ID
	default:
		return rl.ID
	}
}

// suppressed reports whether the result has an accepted suppression.
func (r *result) suppressed() bool {
	return slices.ContainsFunc(r.Suppressions, func(s suppression) bool {
		return s.Status == "" || s.Status == "accepted"
	})
}

func (r *result) primaryLocation() *physicalLocation {
	for _, l := range r.Locations {
		if l.PhysicalLocation != nil {
			return l.PhysicalLocation
		}
	}
	return nil
}

type location struct {
	PhysicalLocation *physicalLocation `json:"physicalLocation"`
}

type physicalLocation struct {
	ArtifactLocation *artifactLocation `json:"artifactLocation"`
	Region           *struct {
		StartLine int      `json:"startLine"`
		EndLine   int      `json:"endLine"`
		Snippet   *message `json:"snippet"`
	} `json:"region"`
}

type artifactLocation struct {
	URI   string `json:"uri"`
	Index *int   `json:"index"`
}

type versionControl struct {
	RepositoryURI string `json:"repositoryUri"`
	Branch        string `json:"branch"`
	RevisionTag   string `json:"revisionTag"`
}
