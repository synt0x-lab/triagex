// Package spdx parses SPDX SBOMs in JSON (versions 2.2 and 2.3), as written by
// Syft (-o spdx-json), Trivy (--format spdx-json), Microsoft's sbom-tool and GitHub's
// dependency graph export. SPDX documents carry no vulnerabilities: the
// parser only lists components.
//
// # Mapping
//
// Packages become the version's components, except the packages the document
// describes (documentDescribes, or DESCRIBES relationships of the document), which
// are what was scanned:
//
//   - the package URL is the external reference of type purl (category
//     PACKAGE-MANAGER, or PACKAGE_MANAGER as some tools write it);
//   - a package without a package URL whose primaryPackagePurpose is not LIBRARY,
//     FRAMEWORK or OPERATING-SYSTEM (an application, a file, a container, an
//     archive, ...) is a grouping of packages: skipped (not_a_package). Packages of
//     SPDX 2.2, which has no purpose, are packages;
//   - versionInfo NOASSERTION (and Syft's UNKNOWN) is no version.
//
// Dependency: DEPENDS_ON (and its reverse DEPENDENCY_OF, with the DEV_, OPTIONAL_,
// TEST_, BUILD_, RUNTIME_ and PROVIDED_ variants) are dependencies; CONTAINS (and
// CONTAINED_BY) is holding. The holders are the described packages and the containers
// they hold or depend on (a grouping or an operating system). Direct:
//
//   - a dependency of a holder, or a package a container holds (Trivy lists the
//     direct dependencies of a lock file as held by its grouping, the Debian packages
//     as held by the operating system);
//   - a package a described package holds that no other package depends on (Syft
//     lists every package of an image as held by the image);
//   - a dependency of a package without version that a holder holds or depends on: the
//     main module of a Go binary, which Trivy and Syft list without version and with
//     the binary's modules as its dependencies.
//
// A dependency of any other package is transitive; packages none of this places are
// unknown. Direct wins.
//
// Licenses: licenseConcluded, else licenseDeclared; NOASSERTION and NONE are none.
//
// Target: a described package of purpose CONTAINER whose name (with its version as
// tag) is an image reference, or else with an OCI package URL, is a container image,
// the name first as for CycloneDX, so that Syft and Trivy name an image alike; one
// whose downloadLocation is a repository URL is a repository. Otherwise the upload
// names the asset.
//
// The tool is the first "Tool:" creator ("Tool: syft-1.18.1" is syft 1.18.1);
// documents without one get the tool "SPDX", which is the scope of their components.
package spdx

import (
	"context"
	"io"
	"strings"
	"unicode"

	"github.com/synt0x-lab/triagex/internal/importer/parser"
	"github.com/synt0x-lab/triagex/internal/importer/parser/internal/jsonstream"
)

// defaultTool is the tool of documents that name none.
const defaultTool = "SPDX"

// documentID is the SPDX ID of the document itself.
const documentID = "SPDXRef-DOCUMENT"

// Parser reads SPDX JSON.
type Parser struct{}

// Format implements parser.Parser.
func (Parser) Format() parser.Format { return parser.FormatSPDX }

// Parse implements parser.Parser. SPDX documents have no findings.
func (p Parser) Parse(ctx context.Context, r io.Reader, emit func(parser.Finding) error) (parser.Report, error) {
	return p.ParseInventory(ctx, r, emit, func(parser.Component) error { return nil })
}

// ParseInventory implements parser.InventoryParser.
func (Parser) ParseInventory(ctx context.Context, r io.Reader, _ func(parser.Finding) error, component func(parser.Component) error) (parser.Report, error) {
	p := &parse{ctx: ctx, dec: jsonstream.New(r), ids: map[string]int{}}
	if err := p.document(); err != nil {
		return parser.Report{}, err
	}
	p.resolve()
	for i := range p.packages {
		pk := &p.packages[i]
		if pk.grouping || pk.described {
			continue
		}
		if err := component(pk.Component); err != nil {
			return parser.Report{}, err
		}
	}
	return p.report, nil
}

// item is a package as read.
type item struct {
	parser.Component
	id        string
	purpose   string
	download  string
	grouping  bool
	described bool
}

type parse struct {
	ctx    context.Context
	dec    *jsonstream.Decoder
	report parser.Report

	packages  []item
	ids       map[string]int
	describes []string
	// deps maps a package to the packages it depends on; contains to the packages it
	// contains.
	deps, contains map[string][]string
	tool           parser.Tool
}

func (p *parse) document() error {
	var version string
	err := p.dec.Object(func(key string) error {
		switch key {
		case "spdxVersion":
			return p.dec.Decode(&version)
		case "creationInfo":
			var ci struct {
				Creators []string `json:"creators"`
			}
			if err := p.dec.Decode(&ci); err != nil {
				return err
			}
			p.tool = toolOf(ci.Creators)
			return nil
		case "documentDescribes":
			var ids []string
			if err := p.dec.Decode(&ids); err != nil {
				return err
			}
			p.describes = append(p.describes, ids...)
			return nil
		case "packages":
			return p.dec.Array(p.pkg)
		case "relationships":
			p.deps, p.contains = map[string][]string{}, map[string][]string{}
			return p.dec.Array(p.relationship)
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
	switch strings.TrimSpace(version) {
	case "SPDX-2.2", "SPDX-2.3":
	case "":
		return parser.Errorf(parser.CodeInvalidReport, -1, `not an SPDX document: "spdxVersion" missing`)
	default:
		return parser.Errorf(parser.CodeUnsupportedReport, -1, "SPDX version %q is not supported (SPDX-2.2 and SPDX-2.3)", version)
	}
	if p.tool.Name == "" {
		p.tool = parser.Tool{Name: defaultTool}
	}
	p.report.Tools = []parser.Tool{p.tool}
	p.report.Targets = []parser.Target{p.target()}
	return nil
}

// toolOf returns the first "Tool:" creator, split into name and version at the last
// hyphen that is followed by a digit.
func toolOf(creators []string) parser.Tool {
	for _, c := range creators {
		rest, ok := strings.CutPrefix(strings.TrimSpace(c), "Tool:")
		if !ok {
			continue
		}
		rest = strings.TrimSpace(rest)
		if rest == "" {
			continue
		}
		if i := strings.LastIndexByte(rest, '-'); i > 0 && i+1 < len(rest) && unicode.IsDigit(rune(rest[i+1])) {
			return parser.Tool{Name: rest[:i], Version: rest[i+1:]}
		}
		return parser.Tool{Name: rest}
	}
	return parser.Tool{}
}

func (p *parse) pkg() error {
	if err := p.ctx.Err(); err != nil {
		return err
	}
	if len(p.packages) >= parser.MaxInventoryItems {
		return parser.Errorf(parser.CodeTooManyComponents, p.dec.Offset(), "more than %d packages", parser.MaxInventoryItems)
	}
	var raw spdxPackage
	if err := p.dec.Decode(&raw); err != nil {
		return err
	}
	if strings.TrimSpace(raw.SPDXID) == "" {
		return parser.Errorf(parser.CodeInvalidReport, p.dec.Offset(), "package without SPDXID")
	}
	purl := raw.purl()
	name := strings.TrimSpace(raw.Name)
	if name == "" {
		name = parser.PURLName(purl)
	}
	if name == "" {
		return parser.Errorf(parser.CodeInvalidReport, p.dec.Offset(), "package without name")
	}
	it := item{id: raw.SPDXID, purpose: strings.ToUpper(strings.TrimSpace(raw.PrimaryPackagePurpose)), download: raw.DownloadLocation}
	it.Name = name
	it.Version = assertion(raw.VersionInfo)
	if it.Version == "UNKNOWN" {
		// Syft's version of a Go main module built without version control data.
		it.Version = ""
	}
	it.PackageURL = purl
	it.Ecosystem = parser.PURLType(purl)
	it.Licenses = assertion(raw.LicenseConcluded)
	if it.Licenses == "" {
		it.Licenses = assertion(raw.LicenseDeclared)
	}
	if purl == "" && it.purpose != "" && !packagePurpose(it.purpose) {
		it.grouping = true
	}
	if _, dup := p.ids[raw.SPDXID]; !dup {
		p.ids[raw.SPDXID] = len(p.packages)
	}
	p.packages = append(p.packages, it)
	return nil
}

// assertion returns s, or "" for NOASSERTION and NONE.
func assertion(s string) string {
	s = strings.TrimSpace(s)
	if s == "NOASSERTION" || s == "NONE" {
		return ""
	}
	return s
}

// packagePurpose reports whether a purpose names a package.
func packagePurpose(p string) bool {
	switch p {
	case "LIBRARY", "FRAMEWORK", "OPERATING-SYSTEM":
		return true
	}
	return false
}

func (p *parse) relationship() error {
	if err := p.ctx.Err(); err != nil {
		return err
	}
	var r struct {
		From string `json:"spdxElementId"`
		Type string `json:"relationshipType"`
		To   string `json:"relatedSpdxElement"`
	}
	if err := p.dec.Decode(&r); err != nil {
		return err
	}
	switch t := strings.ToUpper(strings.TrimSpace(r.Type)); {
	case t == "DESCRIBES" && r.From == documentID:
		p.describes = append(p.describes, r.To)
	case t == "DESCRIBED_BY" && r.To == documentID:
		p.describes = append(p.describes, r.From)
	case t == "CONTAINS":
		p.contains[r.From] = append(p.contains[r.From], r.To)
	case t == "CONTAINED_BY":
		p.contains[r.To] = append(p.contains[r.To], r.From)
	case t == "DEPENDS_ON":
		p.deps[r.From] = append(p.deps[r.From], r.To)
	case strings.HasSuffix(t, "DEPENDENCY_OF"):
		// A is a (dev, optional, test, ...) dependency of B: B depends on A.
		p.deps[r.To] = append(p.deps[r.To], r.From)
	}
	return nil
}

// resolve marks the described packages and the dependency of every package.
func (p *parse) resolve() {
	described := map[string]bool{}
	for _, id := range p.describes {
		described[id] = true
	}
	for i := range p.packages {
		pk := &p.packages[i]
		pk.described = described[pk.id]
		pk.Dependency = parser.DependencyUnknown
		if pk.grouping {
			p.report.Skip(parser.SkipNotAPackage)
		}
	}
	// A container holds packages without depending on them: a grouping, or an
	// operating system.
	container := func(id string) bool {
		i, ok := p.ids[id]
		return ok && (p.packages[i].grouping || p.packages[i].purpose == "OPERATING-SYSTEM")
	}
	holders := map[string]bool{}
	for id := range described {
		holders[id] = true
		for _, held := range append(append([]string{}, p.contains[id]...), p.deps[id]...) {
			if container(held) {
				holders[held] = true
			}
		}
	}
	// mainModule is a package without version: the main module of a Go binary.
	mainModule := func(id string) bool {
		i, ok := p.ids[id]
		return ok && !p.packages[i].grouping && !container(id) && !described[id] && p.packages[i].Version == ""
	}
	direct, held, transitive := map[string]bool{}, map[string]bool{}, map[string]bool{}
	for id := range holders {
		for _, dep := range p.deps[id] {
			direct[dep] = true
		}
		for _, h := range p.contains[id] {
			if described[id] {
				held[h] = true
			} else {
				direct[h] = true
			}
		}
	}
	for _, top := range []map[string]bool{direct, held} {
		for id := range top {
			if !mainModule(id) {
				continue
			}
			for _, dep := range p.deps[id] {
				direct[dep] = true
			}
		}
	}
	for id, on := range p.deps {
		if holders[id] {
			continue
		}
		for _, dep := range on {
			transitive[dep] = true
		}
	}
	for id := range held {
		if !transitive[id] {
			direct[id] = true
		}
	}
	for i := range p.packages {
		pk := &p.packages[i]
		switch {
		case direct[pk.id]:
			pk.Dependency = parser.DependencyDirect
		case transitive[pk.id]:
			pk.Dependency = parser.DependencyTransitive
		}
	}
}

// target derives the scan target from the first described package that names one.
func (p *parse) target() parser.Target {
	for _, id := range p.describes {
		i, ok := p.ids[id]
		if !ok {
			continue
		}
		pk := &p.packages[i]
		// A digest as version (Syft without tag) leaves the package URL, which may
		// carry the repository and a tag.
		if pk.purpose == "CONTAINER" && !strings.Contains(pk.Version, ":") {
			ref := pk.Name
			if pk.Version != "" && !strings.ContainsAny(ref, ":@") {
				ref += ":" + pk.Version
			}
			if t, ok := parser.ImageTarget(ref); ok {
				return t
			}
		}
		if ref := parser.OCIImage(pk.PackageURL); ref != "" {
			if t, ok := parser.ImageTarget(ref); ok {
				return t
			}
		}
		if t, ok := parser.RepositoryTarget(pk.download); ok {
			return t
		}
	}
	return parser.Target{}
}

type spdxPackage struct {
	SPDXID                string `json:"SPDXID"`
	Name                  string `json:"name"`
	VersionInfo           string `json:"versionInfo"`
	DownloadLocation      string `json:"downloadLocation"`
	LicenseConcluded      string `json:"licenseConcluded"`
	LicenseDeclared       string `json:"licenseDeclared"`
	PrimaryPackagePurpose string `json:"primaryPackagePurpose"`
	ExternalRefs          []struct {
		Category string `json:"referenceCategory"`
		Type     string `json:"referenceType"`
		Locator  string `json:"referenceLocator"`
	} `json:"externalRefs"`
}

// purl returns the package URL among the external references.
func (s *spdxPackage) purl() string {
	for _, r := range s.ExternalRefs {
		cat := strings.ReplaceAll(strings.ToUpper(r.Category), "_", "-")
		if cat == "PACKAGE-MANAGER" && strings.EqualFold(r.Type, "purl") {
			if loc := strings.TrimSpace(r.Locator); parser.PURLType(loc) != "" {
				return loc
			}
		}
	}
	return ""
}
