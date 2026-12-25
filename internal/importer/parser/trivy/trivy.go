// Package trivy parses Trivy JSON reports (schema version 2), as written by
// "trivy image|fs|repo|rootfs|vm --format json".
//
// # Mapping
//
// Result classes:
//
//   - vulnerabilities (os-pkgs, lang-pkgs) → kind "vulnerability"
//   - misconfigurations (config) → kind "misconfiguration"; status PASS is skipped
//     (not_failing), EXCEPTION is skipped (suppressed), FAIL is imported
//   - secrets → kind "secret"; Trivy masks the secret in its output and the snippet
//     is not stored
//   - license scanner results ("Licenses") → skipped (license): the packages carry
//     the same licenses
//
// Packages ("Packages", listed by default since Trivy 0.50) are the components of the
// scanned target: package URL, version and licenses (joined with AND).
// The package's "Relationship" gives the dependency: direct, indirect (transitive);
// OS packages are direct, language packages without a relationship unknown. Packages
// of relationship root or workspace are the scanned project itself, not a dependency:
// skipped (not_a_package).
//
// Severity: Trivy's "Severity" already is the rating of the most relevant
// vendor (see SeveritySource) and is taken as is, severity_source "parser":
//
//	CRITICAL → critical · HIGH → high · MEDIUM → medium · LOW → low · UNKNOWN or missing → unknown
//
// CVSS data is stored for display, never banded: banding the NVD score would override
// a distribution's deliberate rating. The stored rating is the SeveritySource
// vendor's, else NVD's, else the alphabetically first vendor's; CVSS 4.0 is preferred
// over 3.x over 2.0.
//
// Vulnerability IDs are the VulnerabilityID plus the VendorIDs that are
// vulnerability IDs (GHSA, GO, distribution advisories), CVE first. Entries without
// an ID (vulnerability, check or secret rule) make the report invalid.
//
// Identity: vulnerabilities by package (package URL without version, else
// ecosystem/name) and package path, so that an upgrade that is still vulnerable stays
// the same finding; misconfigurations by file and resource (else snippet or line);
// secrets by file and a hash of the masked match.
//
// Target: container images by repository (version: tag, else digest); repositories by
// URL (version: branch or tag). File system and VM scans have no usable identity
// unless Trivy found a Git remote; the upload must then name the asset. Kubernetes
// reports are not supported.
package trivy

import (
	"context"
	"encoding/json"
	"io"
	"slices"
	"strings"

	"github.com/synt0x-lab/triagex/internal/catalog"
	"github.com/synt0x-lab/triagex/internal/importer/parser"
	"github.com/synt0x-lab/triagex/internal/importer/parser/internal/jsonstream"
	"github.com/synt0x-lab/triagex/internal/severity"
)

// toolName is the tool of every finding.
const toolName = "Trivy"

// Parser reads Trivy JSON.
type Parser struct{}

// Format implements parser.Parser.
func (Parser) Format() parser.Format { return parser.FormatTrivy }

// Parse implements parser.Parser.
func (Parser) Parse(ctx context.Context, r io.Reader, emit func(parser.Finding) error) (parser.Report, error) {
	return Parser{}.ParseInventory(ctx, r, emit, func(parser.Component) error { return nil })
}

// ParseInventory implements parser.InventoryParser: the packages are components.
func (Parser) ParseInventory(ctx context.Context, r io.Reader, emit func(parser.Finding) error, component func(parser.Component) error) (parser.Report, error) {
	p := &parse{ctx: ctx, dec: jsonstream.New(r), emit: emit, component: component}
	if err := p.document(); err != nil {
		return parser.Report{}, err
	}
	return p.report, nil
}

type parse struct {
	ctx        context.Context
	dec        *jsonstream.Decoder
	emit       func(parser.Finding) error
	component  func(parser.Component) error
	components int
	report     parser.Report
}

func (p *parse) document() error {
	var (
		schemaVersion          int
		sawSchema              bool
		artifactName, artifact string
		meta                   metadata
		version                struct {
			Version string `json:"Version"`
		}
	)
	err := p.dec.Object(func(key string) error {
		switch key {
		case "SchemaVersion":
			sawSchema = true
			if err := p.dec.Decode(&schemaVersion); err != nil {
				return err
			}
			if schemaVersion != 2 {
				return parser.Errorf(parser.CodeUnsupportedReport, p.dec.Offset(), "Trivy schema version %d is not supported", schemaVersion)
			}
			return nil
		case "ArtifactName":
			return p.dec.Decode(&artifactName)
		case "ArtifactType":
			return p.dec.Decode(&artifact)
		case "Metadata":
			return p.dec.Decode(&meta)
		case "Trivy":
			return p.dec.Decode(&version)
		case "Results":
			return p.dec.Array(p.result)
		case "ClusterName", "Resources":
			return parser.Errorf(parser.CodeUnsupportedReport, p.dec.Offset(), "Trivy Kubernetes reports are not supported")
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
	if !sawSchema {
		return parser.Errorf(parser.CodeInvalidReport, -1, `not a Trivy JSON report: "SchemaVersion" missing`)
	}
	p.report.Tools = []parser.Tool{{Name: toolName, Version: version.Version}}
	p.report.Targets = []parser.Target{target(artifactName, artifact, &meta)}
	return nil
}

// result streams one entry of "Results" (one scanned file, OS or language package set).
func (p *parse) result() error {
	var (
		hdr resultHeader
		// Findings listed before "Target" (never written by Trivy, but legal JSON)
		// wait until the header is known.
		pending []pendingItem
		// Packages listed before "Class" (likewise) wait for it.
		packages []pkg
	)
	handle := func(kind string, raw json.RawMessage) error {
		return p.item(&hdr, kind, raw)
	}
	err := p.dec.Object(func(key string) error {
		switch key {
		case "Target":
			if err := p.dec.Decode(&hdr.Target); err != nil {
				return err
			}
			hdr.seen = true
			return nil
		case "Class":
			return p.dec.Decode(&hdr.Class)
		case "Type":
			return p.dec.Decode(&hdr.Type)
		case "Vulnerabilities", "Misconfigurations", "Secrets":
			return p.dec.Array(func() error {
				var raw json.RawMessage
				if err := p.dec.Decode(&raw); err != nil {
					return err
				}
				if !hdr.seen {
					pending = append(pending, pendingItem{key, raw})
					return nil
				}
				return handle(key, raw)
			})
		case "Licenses":
			return p.dec.Array(func() error {
				p.report.Skip(parser.SkipLicense)
				return p.dec.Skip()
			})
		case "Packages":
			return p.dec.Array(func() error {
				var pkg pkg
				if err := p.dec.Decode(&pkg); err != nil {
					return err
				}
				if !hdr.seen || hdr.Class == "" {
					// The class decides the dependency of packages without a
					// relationship; wait for it.
					packages = append(packages, pkg)
					return nil
				}
				return p.pkg(&hdr, &pkg)
			})
		default:
			return p.dec.Skip()
		}
	})
	if err != nil {
		return err
	}
	for _, it := range pending {
		if err := handle(it.kind, it.raw); err != nil {
			return err
		}
	}
	for i := range packages {
		if err := p.pkg(&hdr, &packages[i]); err != nil {
			return err
		}
	}
	return nil
}

// pkg is a package of a result.
type pkg struct {
	Name       string `json:"Name"`
	Version    string `json:"Version"`
	Identifier struct {
		PURL string `json:"PURL"`
	} `json:"Identifier"`
	Licenses     []string `json:"Licenses"`
	Relationship string   `json:"Relationship"`
}

// pkg emits a package as a component of the report's target.
func (p *parse) pkg(hdr *resultHeader, k *pkg) error {
	if err := p.ctx.Err(); err != nil {
		return err
	}
	dep := parser.DependencyUnknown
	switch strings.ToLower(k.Relationship) {
	case "root", "workspace":
		p.report.Skip(parser.SkipNotAPackage)
		return nil
	case "direct":
		dep = parser.DependencyDirect
	case "indirect":
		dep = parser.DependencyTransitive
	case "":
		if hdr.Class == "os-pkgs" {
			dep = parser.DependencyDirect
		}
	}
	name := k.Name
	if name == "" {
		name = parser.PURLName(k.Identifier.PURL)
	}
	if name == "" {
		return parser.Errorf(parser.CodeInvalidReport, p.dec.Offset(), "package without name")
	}
	p.components++
	if p.components > parser.MaxInventoryItems {
		return parser.Errorf(parser.CodeTooManyComponents, p.dec.Offset(), "more than %d packages", parser.MaxInventoryItems)
	}
	licenses := make([]string, 0, len(k.Licenses))
	for _, l := range k.Licenses {
		if l = strings.TrimSpace(l); l != "" {
			licenses = append(licenses, l)
		}
	}
	return p.component(parser.Component{
		Target: 0, Name: name, Version: k.Version, PackageURL: k.Identifier.PURL,
		Ecosystem: parser.PURLType(k.Identifier.PURL), Dependency: dep, Licenses: strings.Join(licenses, " AND "),
	})
}

type pendingItem struct {
	kind string
	raw  json.RawMessage
}

// item decodes and emits one vulnerability, misconfiguration or secret. Items are
// decoded from their raw bytes one at a time, so a result with thousands of
// vulnerabilities never sits in memory as a whole.
func (p *parse) item(hdr *resultHeader, kind string, raw json.RawMessage) error {
	if err := p.ctx.Err(); err != nil {
		return err
	}
	var (
		f   parser.Finding
		ok  bool
		err error
		// id is the field every entry must have: what it is about.
		id string
	)
	switch kind {
	case "Vulnerabilities":
		var v vulnerability
		if err = json.Unmarshal(raw, &v); err == nil {
			id = v.VulnerabilityID
			f, ok = vulnerabilityFinding(hdr, &v), true
		}
	case "Misconfigurations":
		var m misconfiguration
		if err = json.Unmarshal(raw, &m); err == nil {
			id = firstNonEmpty(m.ID, m.AVDID)
			f, ok = p.misconfigurationFinding(hdr, &m)
		}
	default:
		var s secret
		if err = json.Unmarshal(raw, &s); err == nil {
			id = s.RuleID
			f, ok = secretFinding(hdr, &s), true
		}
	}
	if err != nil {
		return parser.Errorf(parser.CodeInvalidReport, p.dec.Offset(), "malformed entry in %s", kind)
	}
	if strings.TrimSpace(id) == "" {
		return parser.Errorf(parser.CodeInvalidReport, p.dec.Offset(), "entry in %s without ID", kind)
	}
	if !ok {
		return nil
	}
	f.Tool = toolName
	return p.emit(f)
}

func vulnerabilityFinding(hdr *resultHeader, v *vulnerability) parser.Finding {
	f := parser.Finding{
		Kind:             parser.KindVulnerability,
		RuleID:           v.VulnerabilityID,
		Title:            firstNonEmpty(v.Title, v.VulnerabilityID, v.PkgName),
		Description:      v.Description,
		References:       append([]string{v.PrimaryURL}, v.References...),
		VulnerabilityIDs: parser.VulnerabilityIDs(append([]string{v.VulnerabilityID}, v.VendorIDs...)...),
		ToolSeverity:     v.Severity,
		Severity:         levelSeverity(v.Severity),
		SeveritySource:   severity.SourceParser,
		CVSS:             pickCVSS(v.CVSS, v.SeveritySource),
	}
	for _, c := range v.CweIDs {
		if n, ok := parser.ParseCWE(c); ok {
			f.CWEs = append(f.CWEs, n)
		}
	}
	path := v.PkgPath
	if path == "" && hdr.Class == "lang-pkgs" {
		// Lock files and manifests: the target is the file.
		path = hdr.Target
	}
	f.Location = parser.Location{
		Path:             parser.CleanPath(path),
		PackageName:      v.PkgName,
		PackageURL:       v.PkgIdentifier.PURL,
		InstalledVersion: v.InstalledVersion,
		FixedVersions:    parser.SplitVersions(v.FixedVersion),
		FixState:         fixState(v),
	}
	f.Identity.Components = []string{parser.PackageKey(v.PkgIdentifier.PURL, hdr.Type, v.PkgName), f.Location.Path}
	return f
}

// fixState maps Trivy's fix status. A fixed version always means a fix;
// the parser package enforces that.
func fixState(v *vulnerability) parser.FixState {
	switch strings.ToLower(strings.TrimSpace(v.Status)) {
	case "affected", "will_not_fix", "fix_deferred", "end_of_life":
		return parser.FixNone
	case "":
		// Reports of Trivy versions without the field: no fixed version means none,
		// as Trivy's own table output shows it.
		if strings.TrimSpace(v.FixedVersion) == "" {
			return parser.FixNone
		}
		return parser.FixAvailable
	case "fixed":
		return parser.FixAvailable
	}
	// under_investigation, unknown and anything newer.
	return parser.FixUnknown
}

func (p *parse) misconfigurationFinding(hdr *resultHeader, m *misconfiguration) (parser.Finding, bool) {
	switch strings.ToUpper(m.Status) {
	case "PASS":
		p.report.Skip(parser.SkipNotFailing)
		return parser.Finding{}, false
	case "EXCEPTION":
		p.report.Skip(parser.SkipSuppressed)
		return parser.Finding{}, false
	}
	cm := &m.CauseMetadata
	f := parser.Finding{
		Kind:           parser.KindMisconfiguration,
		RuleID:         firstNonEmpty(m.ID, m.AVDID),
		Title:          firstNonEmpty(m.Title, m.ID, m.AVDID),
		Description:    joinDistinct(m.Message, m.Description),
		Remediation:    m.Resolution,
		References:     append([]string{m.PrimaryURL}, m.References...),
		ToolSeverity:   m.Severity,
		Severity:       levelSeverity(m.Severity),
		SeveritySource: severity.SourceParser,
		Location: parser.Location{
			Path:      parser.CleanPath(hdr.Target),
			StartLine: cm.StartLine,
			EndLine:   cm.EndLine,
			Snippet:   cm.Code.snippet(),
			Resource:  cm.Resource,
		},
	}
	if cm.Resource != "" {
		f.Identity.Components = []string{f.Location.Path, "resource:" + cm.Resource}
	} else {
		f.Identity.Components = parser.CodeComponents(f.Location.Path, f.Location.Snippet, cm.StartLine)
	}
	return f, true
}

func secretFinding(hdr *resultHeader, s *secret) parser.Finding {
	path := parser.CleanPath(hdr.Target)
	f := parser.Finding{
		Kind:           parser.KindSecret,
		RuleID:         s.RuleID,
		Title:          firstNonEmpty(s.Title, s.RuleID, s.Category),
		ToolSeverity:   s.Severity,
		Severity:       levelSeverity(s.Severity),
		SeveritySource: severity.SourceParser,
		Location:       parser.Location{Path: path, StartLine: s.StartLine, EndLine: s.EndLine},
	}
	if strings.TrimSpace(s.Match) != "" {
		// Trivy masks the secret in Match, so the hash is of the surrounding text.
		f.Identity.Components = []string{path, "match:" + parser.HashText(s.Match)}
	} else {
		f.Identity.Components = parser.CodeComponents(path, "", s.StartLine)
	}
	return f
}

func levelSeverity(s string) severity.Level {
	switch strings.ToUpper(strings.TrimSpace(s)) {
	case "CRITICAL":
		return severity.Critical
	case "HIGH":
		return severity.High
	case "MEDIUM":
		return severity.Medium
	case "LOW":
		return severity.Low
	default:
		return severity.Unknown
	}
}

// pickCVSS chooses the stored CVSS rating (see the package documentation).
func pickCVSS(ratings map[string]cvss, source string) *severity.CVSS {
	vendors := make([]string, 0, len(ratings))
	for v := range ratings {
		vendors = append(vendors, v)
	}
	slices.Sort(vendors)
	order := append([]string{source, "nvd"}, vendors...)
	for _, vendor := range order {
		r, ok := ratings[vendor]
		if !ok {
			continue
		}
		for _, c := range []struct {
			vector string
			score  float64
		}{{r.V40Vector, r.V40Score}, {r.V3Vector, r.V3Score}, {r.V2Vector, r.V2Score}} {
			if c.vector == "" && c.score == 0 {
				continue
			}
			if rating, err := severity.NewCVSS(c.vector, c.score); err == nil {
				return &rating
			}
		}
	}
	return nil
}

// target derives the scan target from the artifact (see the package documentation).
func target(name, artifactType string, meta *metadata) parser.Target {
	switch artifactType {
	case "container_image":
		for _, ref := range append([]string{name}, append(meta.RepoTags, meta.RepoDigests...)...) {
			if looksLikeFile(ref) {
				continue // trivy image --input image.tar
			}
			if _, err := catalog.NormalizeIdentity(catalog.AssetContainerImage, ref); err != nil {
				continue
			}
			t := parser.Target{AssetType: catalog.AssetContainerImage, Identifier: ref}
			if v := imageVersion(ref); v != "" {
				t.Version, t.VersionKind = v, catalog.VersionRelease
			}
			return t
		}
	case "repository", "filesystem":
		for _, ref := range []string{name, meta.RepoURL} {
			if _, err := catalog.NormalizeIdentity(catalog.AssetRepository, ref); err != nil || looksLikeFile(ref) {
				continue
			}
			t := parser.Target{AssetType: catalog.AssetRepository, Identifier: ref}
			switch {
			case meta.Branch != "":
				t.Version, t.VersionKind = meta.Branch, catalog.VersionBranch
			case meta.Tag != "":
				t.Version, t.VersionKind = meta.Tag, catalog.VersionRelease
			}
			return t
		}
	}
	return parser.Target{}
}

// looksLikeFile reports whether a reference is a local path rather than a remote.
func looksLikeFile(ref string) bool {
	ref = strings.TrimSpace(ref)
	return ref == "" || ref == "." || strings.HasPrefix(ref, "/") || strings.HasPrefix(ref, "./") ||
		strings.HasPrefix(ref, "../") || strings.Contains(ref, `\`) || strings.HasSuffix(ref, ".tar") ||
		strings.HasSuffix(ref, ".tar.gz") || (len(ref) > 1 && ref[1] == ':' && !strings.Contains(ref, "/"))
}

// imageVersion returns the tag of an image reference, else its digest.
func imageVersion(ref string) string {
	name, digest, _ := strings.Cut(ref, "@")
	if i := strings.LastIndexByte(name, ':'); i > strings.LastIndexByte(name, '/') {
		return name[i+1:]
	}
	return digest
}

func firstNonEmpty(values ...string) string {
	for _, v := range values {
		if v = strings.TrimSpace(v); v != "" {
			return v
		}
	}
	return ""
}

// joinDistinct joins the non-empty, distinct texts with a blank line.
func joinDistinct(texts ...string) string {
	var out []string
	for _, t := range texts {
		if t = strings.TrimSpace(t); t != "" && !slices.Contains(out, t) {
			out = append(out, t)
		}
	}
	return strings.Join(out, "\n\n")
}

// --- Trivy object model (only the fields TriageX reads) ---

type metadata struct {
	RepoTags    []string `json:"RepoTags"`
	RepoDigests []string `json:"RepoDigests"`
	RepoURL     string   `json:"RepoURL"`
	Branch      string   `json:"Branch"`
	Tag         string   `json:"Tag"`
}

type resultHeader struct {
	Target string
	Class  string
	Type   string
	seen   bool
}

type vulnerability struct {
	VulnerabilityID string   `json:"VulnerabilityID"`
	VendorIDs       []string `json:"VendorIDs"`
	PkgName         string   `json:"PkgName"`
	PkgPath         string   `json:"PkgPath"`
	PkgIdentifier   struct {
		PURL string `json:"PURL"`
	} `json:"PkgIdentifier"`
	InstalledVersion string          `json:"InstalledVersion"`
	FixedVersion     string          `json:"FixedVersion"`
	Status           string          `json:"Status"`
	SeveritySource   string          `json:"SeveritySource"`
	PrimaryURL       string          `json:"PrimaryURL"`
	Title            string          `json:"Title"`
	Description      string          `json:"Description"`
	Severity         string          `json:"Severity"`
	CweIDs           []string        `json:"CweIDs"`
	CVSS             map[string]cvss `json:"CVSS"`
	References       []string        `json:"References"`
}

type cvss struct {
	V2Vector  string  `json:"V2Vector"`
	V3Vector  string  `json:"V3Vector"`
	V40Vector string  `json:"V40Vector"`
	V2Score   float64 `json:"V2Score"`
	V3Score   float64 `json:"V3Score"`
	V40Score  float64 `json:"V40Score"`
}

type misconfiguration struct {
	ID            string   `json:"ID"`
	AVDID         string   `json:"AVDID"`
	Title         string   `json:"Title"`
	Description   string   `json:"Description"`
	Message       string   `json:"Message"`
	Resolution    string   `json:"Resolution"`
	Severity      string   `json:"Severity"`
	PrimaryURL    string   `json:"PrimaryURL"`
	References    []string `json:"References"`
	Status        string   `json:"Status"`
	CauseMetadata struct {
		Resource  string `json:"Resource"`
		StartLine int    `json:"StartLine"`
		EndLine   int    `json:"EndLine"`
		Code      code   `json:"Code"`
	} `json:"CauseMetadata"`
}

type secret struct {
	RuleID    string `json:"RuleID"`
	Category  string `json:"Category"`
	Severity  string `json:"Severity"`
	Title     string `json:"Title"`
	StartLine int    `json:"StartLine"`
	EndLine   int    `json:"EndLine"`
	Match     string `json:"Match"`
}

type code struct {
	Lines []struct {
		Content string `json:"Content"`
		IsCause bool   `json:"IsCause"`
	} `json:"Lines"`
}

// snippet returns the lines Trivy marks as the cause (all lines if none is marked).
func (c *code) snippet() string {
	var cause, all []string
	for _, l := range c.Lines {
		all = append(all, l.Content)
		if l.IsCause {
			cause = append(cause, l.Content)
		}
	}
	if len(cause) > 0 {
		return strings.Join(cause, "\n")
	}
	return strings.Join(all, "\n")
}
