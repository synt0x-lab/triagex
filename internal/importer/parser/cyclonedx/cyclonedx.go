// Package cyclonedx parses CycloneDX SBOMs in JSON (specification versions 1.4 to
// 1.7), as written by Trivy (--format cyclonedx), Syft, cdxgen, Grype and
// Dependency-Track.
//
// # Mapping
//
// Components (nested ones included) become the version's components:
//
//   - a component with a package URL is a package: its key is the package URL
//     without version (parser.PackageKey), so that the findings of the package can
//     be shown next to it;
//   - a component without a package URL is a package when its type is library,
//     framework, operating-system or platform (key "name:<group/name>");
//   - other components without a package URL (application, file, container,
//     data, ...) are groupings of packages, such as the binary that Trivy lists the
//     Go modules under: skipped (not_a_package);
//   - the document's own component (metadata.component) is what was scanned, not
//     a component of it.
//
// Dependency: with a dependency graph, a component the root depends on, or that a
// container directly under the root holds (a grouping, or the operating system that
// Trivy lists the installed packages under), is direct, and so is what a package
// without a version directly in a grouping depends on (the main module of a Go binary
// in Trivy's documents is the program itself); one another package depends
// on is transitive; without a graph (or not in it) it is unknown. Direct wins.
//
// Licenses: the expression, else the license IDs and names joined with " AND ", as
// written (normalized in part 2 of Milestone 8).
//
// Vulnerabilities (the vulnerabilities array, as Trivy, Grype and Dependency-Track
// write it) become findings of kind vulnerability, one per affected component, with
// the usual identity (package without version), so that they correlate with the
// same vulnerability from other formats. Severity: the rating of the
// vulnerability's own source, else NVD's, else the first rating with a severity
// (severity_source parser); without any severity, the highest CVSS score is banded
// (severity_source cvss). The analysis of a vulnerability (VEX) is not applied: it
// is appended to the description, so that the finding page shows it.
//
// Target: a container image (metadata.component of type container whose name is an
// image reference; version: tag, else digest), else a repository named by the root
// component's vcs reference (no version). Otherwise the upload names the asset.
//
// The tool is the first of metadata.tools; documents without one get the tool
// "CycloneDX", which is the scope of their components.
package cyclonedx

import (
	"cmp"
	"context"
	"io"
	"slices"
	"strconv"
	"strings"

	"github.com/synt0x-lab/triagex/internal/importer/parser"
	"github.com/synt0x-lab/triagex/internal/importer/parser/internal/jsonstream"
	"github.com/synt0x-lab/triagex/internal/severity"
)

// defaultTool is the tool of documents that name none.
const defaultTool = "CycloneDX"

// Parser reads CycloneDX JSON.
type Parser struct{}

// Format implements parser.Parser.
func (Parser) Format() parser.Format { return parser.FormatCycloneDX }

// Parse implements parser.Parser: the findings only.
func (p Parser) Parse(ctx context.Context, r io.Reader, emit func(parser.Finding) error) (parser.Report, error) {
	return p.ParseInventory(ctx, r, emit, func(parser.Component) error { return nil })
}

// ParseInventory implements parser.InventoryParser.
func (Parser) ParseInventory(ctx context.Context, r io.Reader, emit func(parser.Finding) error, component func(parser.Component) error) (parser.Report, error) {
	p := &parse{ctx: ctx, dec: jsonstream.New(r), refs: map[string]int{}}
	if err := p.document(); err != nil {
		return parser.Report{}, err
	}
	p.resolveDependencies()
	for i := range p.components {
		c := &p.components[i]
		if c.grouping || c.root {
			continue
		}
		if err := component(c.Component); err != nil {
			return parser.Report{}, err
		}
	}
	for i := range p.vulns {
		if err := p.emitVulnerability(&p.vulns[i], emit); err != nil {
			return parser.Report{}, err
		}
	}
	return p.report, nil
}

// item is a component as read, before the dependency graph is known.
type item struct {
	parser.Component
	ref      string
	typ      string
	grouping bool
	root     bool
}

type parse struct {
	ctx    context.Context
	dec    *jsonstream.Decoder
	report parser.Report

	components []item
	// refs maps bom-refs to indexes in components.
	refs    map[string]int
	rootRef string
	deps    map[string][]string
	vulns   []vulnerability
	tool    parser.Tool
}

func (p *parse) document() error {
	var (
		bomFormat, spec string
		meta            metadata
		sawMeta         bool
	)
	err := p.dec.Object(func(key string) error {
		switch key {
		case "bomFormat":
			return p.dec.Decode(&bomFormat)
		case "specVersion":
			return p.dec.Decode(&spec)
		case "metadata":
			sawMeta = true
			return p.metadata(&meta)
		case "components":
			return p.dec.Array(func() error { return p.component(0) })
		case "dependencies":
			p.deps = map[string][]string{}
			return p.dec.Array(func() error {
				var d dependency
				if err := p.dec.Decode(&d); err != nil {
					return err
				}
				p.deps[d.Ref] = append(p.deps[d.Ref], d.DependsOn...)
				return nil
			})
		case "vulnerabilities":
			return p.dec.Array(func() error {
				if err := p.ctx.Err(); err != nil {
					return err
				}
				if len(p.vulns) >= parser.MaxInventoryItems {
					return parser.Errorf(parser.CodeTooManyComponents, p.dec.Offset(), "more than %d vulnerabilities", parser.MaxInventoryItems)
				}
				var v vulnerability
				if err := p.dec.Decode(&v); err != nil {
					return err
				}
				if strings.TrimSpace(v.ID) == "" {
					return parser.Errorf(parser.CodeInvalidReport, p.dec.Offset(), "vulnerability without id")
				}
				p.vulns = append(p.vulns, v)
				return nil
			})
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
	if bomFormat != "CycloneDX" {
		return parser.Errorf(parser.CodeInvalidReport, -1, `not a CycloneDX document: "bomFormat" is not "CycloneDX"`)
	}
	if !supported(spec) {
		return parser.Errorf(parser.CodeUnsupportedReport, -1, "CycloneDX specification version %q is not supported (1.4 to 1.7)", spec)
	}
	if !sawMeta {
		meta = metadata{}
	}
	if p.tool.Name == "" {
		p.tool = parser.Tool{Name: defaultTool}
	}
	p.report.Tools = []parser.Tool{p.tool}
	p.report.Targets = []parser.Target{target(&meta.Component)}
	return nil
}

// supported reports whether a specification version is read: 1.4 to 1.7.
func supported(spec string) bool {
	major, minor, ok := strings.Cut(strings.TrimSpace(spec), ".")
	if !ok || major != "1" {
		return false
	}
	n, err := strconv.Atoi(minor)
	return err == nil && n >= 4 && n <= 7
}

// metadata reads the document's metadata: the tool (an array of tools up to 1.4, an
// object with components and services since 1.5) and the root component.
func (p *parse) metadata(meta *metadata) error {
	return p.dec.Object(func(key string) error {
		switch key {
		case "tools":
			var raw toolsField
			if err := p.dec.Decode(&raw); err != nil {
				return err
			}
			if t, ok := raw.first(); ok {
				p.tool = t
			}
			return nil
		case "component":
			if err := p.dec.Decode(&meta.Component); err != nil {
				return err
			}
			p.rootRef = meta.Component.BOMRef
			return nil
		default:
			return p.dec.Skip()
		}
	})
}

// maxDepth bounds the nesting of components.
const maxDepth = 32

// component reads one component and its nested components, field by field, so that
// a component that nests thousands is never decoded as a whole.
func (p *parse) component(depth int) error {
	if err := p.ctx.Err(); err != nil {
		return err
	}
	if depth > maxDepth {
		return parser.Errorf(parser.CodeInvalidReport, p.dec.Offset(), "components nested deeper than %d", maxDepth)
	}
	if len(p.components) >= parser.MaxInventoryItems {
		return parser.Errorf(parser.CodeTooManyComponents, p.dec.Offset(), "more than %d components", parser.MaxInventoryItems)
	}
	var c componentFields
	err := p.dec.Object(func(key string) error {
		switch key {
		case "components":
			return p.dec.Array(func() error { return p.component(depth + 1) })
		case "type":
			return p.dec.Decode(&c.Type)
		case "bom-ref":
			return p.dec.Decode(&c.BOMRef)
		case "group":
			return p.dec.Decode(&c.Group)
		case "name":
			return p.dec.Decode(&c.Name)
		case "version":
			return p.dec.Decode(&c.Version)
		case "purl":
			return p.dec.Decode(&c.PURL)
		case "licenses":
			return p.dec.Decode(&c.Licenses)
		default:
			return p.dec.Skip()
		}
	})
	if err != nil {
		return err
	}
	if strings.TrimSpace(c.Name) == "" && strings.TrimSpace(c.PURL) == "" {
		return parser.Errorf(parser.CodeInvalidReport, p.dec.Offset(), "component without name")
	}
	it := item{ref: c.BOMRef, typ: c.Type}
	it.Name = displayName(c.Group, c.Name, c.PURL)
	it.Version = c.Version
	it.PackageURL = strings.TrimSpace(c.PURL)
	it.Ecosystem = parser.PURLType(it.PackageURL)
	it.Licenses = c.Licenses.String()
	if it.PackageURL == "" && !packageType(c.Type) {
		it.grouping = true
		p.report.Skip(parser.SkipNotAPackage)
	}
	if c.BOMRef != "" {
		if _, dup := p.refs[c.BOMRef]; !dup {
			p.refs[c.BOMRef] = len(p.components)
		}
	}
	p.components = append(p.components, it)
	return nil
}

// packageType reports whether a component type without a package URL still names a
// package.
func packageType(t string) bool {
	switch t {
	case "library", "framework", "operating-system", "platform":
		return true
	}
	return false
}

// displayName is "group/name" (Maven, npm scopes), else the package URL's name.
func displayName(group, name, purl string) string {
	group, name = strings.TrimSpace(group), strings.TrimSpace(name)
	switch {
	case name == "":
		return parser.PURLName(purl)
	case group != "" && !strings.HasPrefix(name, group+"/"):
		return group + "/" + name
	}
	return name
}

// resolveDependencies marks every component as direct, transitive or unknown and
// the root component, which a document may also list among its components.
func (p *parse) resolveDependencies() {
	for i := range p.components {
		c := &p.components[i]
		c.Dependency = parser.DependencyUnknown
		c.root = p.rootRef != "" && c.ref == p.rootRef
	}
	if len(p.deps) == 0 || p.rootRef == "" {
		return
	}
	// A container holds packages in the graph without depending on them: a grouping,
	// or the operating system that Trivy lists the installed packages under.
	container := func(ref string) bool {
		i, ok := p.refs[ref]
		return ok && (p.components[i].grouping || p.components[i].typ == "operating-system")
	}
	// Direct: below the root, or below a container that is directly below the root.
	direct := map[string]bool{}
	for _, ref := range p.deps[p.rootRef] {
		direct[ref] = true
		if !container(ref) {
			continue
		}
		grouping := p.components[p.refs[ref]].grouping
		for _, sub := range p.deps[ref] {
			direct[sub] = true
			// A package without a version directly in a grouping is the program the
			// grouping holds (Trivy's main module of a Go binary): what it depends on
			// is what the program depends on.
			if i, ok := p.refs[sub]; ok && grouping && !p.components[i].grouping && p.components[i].Version == "" {
				for _, dep := range p.deps[sub] {
					direct[dep] = true
				}
			}
		}
	}
	// Transitive: below any package.
	transitive := map[string]bool{}
	for ref, on := range p.deps {
		if ref == p.rootRef || container(ref) {
			continue
		}
		if _, ok := p.refs[ref]; !ok {
			continue
		}
		for _, sub := range on {
			transitive[sub] = true
		}
	}
	for i := range p.components {
		c := &p.components[i]
		switch {
		case c.ref == "":
		case direct[c.ref]:
			c.Dependency = parser.DependencyDirect
		case transitive[c.ref]:
			c.Dependency = parser.DependencyTransitive
		}
	}
}

// emitVulnerability emits one finding per affected component.
func (p *parse) emitVulnerability(v *vulnerability, emit func(parser.Finding) error) error {
	if err := p.ctx.Err(); err != nil {
		return err
	}
	affected := []int{}
	for _, a := range v.Affects {
		if i, ok := p.refs[a.Ref]; ok && !slices.Contains(affected, i) {
			affected = append(affected, i)
		}
	}
	if len(affected) == 0 {
		// Without a component the finding has no package: it is about the document's
		// subject as a whole.
		return emit(p.vulnerabilityFinding(v, nil))
	}
	for _, i := range affected {
		if err := emit(p.vulnerabilityFinding(v, &p.components[i])); err != nil {
			return err
		}
	}
	return nil
}

func (p *parse) vulnerabilityFinding(v *vulnerability, c *item) parser.Finding {
	ids := []string{v.ID}
	for _, r := range v.References {
		ids = append(ids, r.ID)
	}
	f := parser.Finding{
		Tool:             p.tool.Name,
		Kind:             parser.KindVulnerability,
		RuleID:           strings.TrimSpace(v.ID),
		Description:      description(v),
		Remediation:      v.Recommendation,
		VulnerabilityIDs: parser.VulnerabilityIDs(ids...),
	}
	f.Title = f.RuleID
	if v.Source.URL != "" {
		f.References = append(f.References, v.Source.URL)
	}
	for _, a := range v.Advisories {
		f.References = append(f.References, a.URL)
	}
	f.CWEs = append(f.CWEs, v.CWEs...)
	p.rate(&f, v)
	if c != nil {
		f.Title = f.RuleID + " in " + c.Name
		f.Location = parser.Location{
			PackageName:      c.Name,
			PackageURL:       c.PackageURL,
			InstalledVersion: c.Version,
			FixState:         parser.FixUnknown,
		}
		f.Identity.Components = []string{c.Key()}
	} else {
		f.Location.FixState = parser.FixUnknown
		f.Identity.Components = []string{""}
	}
	return f
}

// rate sets the severity and the CVSS rating (see the package documentation).
func (p *parse) rate(f *parser.Finding, v *vulnerability) {
	f.Severity, f.SeveritySource = severity.Unknown, severity.SourceParser
	ratings := slices.Clone(v.Ratings)
	pref := func(r rating) int {
		switch {
		case v.Source.Name != "" && strings.EqualFold(r.Source.Name, v.Source.Name):
			return 0
		case strings.EqualFold(r.Source.Name, "nvd"):
			return 1
		}
		return 2
	}
	slices.SortStableFunc(ratings, func(a, b rating) int { return cmp.Compare(pref(a), pref(b)) })
	for _, r := range ratings {
		if level, ok := levelOf(r.Severity); ok {
			f.Severity, f.ToolSeverity = level, r.Severity
			break
		}
	}
	// The stored CVSS rating: the preferred source's newest method, CVSS 4.0 first.
	// Without any severity, the highest score is banded.
	best, highest := -1, -1.0
	for _, r := range ratings {
		rank := methodRank(r.Method)
		if rank < 0 || r.Score == nil {
			continue
		}
		c, err := severity.NewCVSS(r.Vector, *r.Score)
		if err != nil {
			continue
		}
		if rank > best {
			f.CVSS, best = &c, rank
		}
		highest = max(highest, c.Score)
	}
	if f.ToolSeverity == "" && highest >= 0 {
		if level, ok := severity.FromCVSS(highest); ok {
			f.Severity, f.SeveritySource = level, severity.SourceCVSS
		}
	}
}

// methodRank orders the CVSS methods; -1 for other methods (OWASP risk, SSVC, ...).
func methodRank(m string) int {
	switch m {
	case "CVSSv4":
		return 3
	case "CVSSv31", "CVSSv3":
		return 2
	case "CVSSv2":
		return 1
	}
	return -1
}

// levelOf maps a CycloneDX severity; "none" is info, "unknown" is not a rating.
func levelOf(s string) (severity.Level, bool) {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "critical":
		return severity.Critical, true
	case "high":
		return severity.High, true
	case "medium":
		return severity.Medium, true
	case "low":
		return severity.Low, true
	case "info", "none":
		return severity.Info, true
	}
	return "", false
}

// description joins the description and the detail and appends the analysis (VEX),
// which is shown but never applied.
func description(v *vulnerability) string {
	parts := []string{}
	for _, s := range []string{v.Description, v.Detail} {
		if s = strings.TrimSpace(s); s != "" {
			parts = append(parts, s)
		}
	}
	if a := v.Analysis; a.State != "" {
		line := "Analysis in the SBOM (not applied): " + a.State
		if a.Justification != "" {
			line += ", " + a.Justification
		}
		if d := strings.TrimSpace(a.Detail); d != "" {
			line += ": " + d
		}
		parts = append(parts, line)
	}
	return strings.Join(parts, "\n\n")
}

// target derives the scan target from the root component (see the package
// documentation).
func target(root *rootComponent) parser.Target {
	if root.Type == "container" {
		for _, ref := range []string{root.Name, parser.OCIImage(root.PURL)} {
			if t, ok := parser.ImageTarget(ref); ok {
				return t
			}
		}
	}
	for _, e := range root.ExternalReferences {
		if e.Type != "vcs" {
			continue
		}
		if t, ok := parser.RepositoryTarget(e.URL); ok {
			return t
		}
	}
	return parser.Target{}
}
