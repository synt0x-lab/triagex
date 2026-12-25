package parser

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/url"
	"slices"
	"strings"

	"github.com/synt0x-lab/triagex/internal/catalog"
)

// Formats of inventories (SBOMs).
const (
	FormatCycloneDX Format = "cyclonedx"
	FormatSPDX      Format = "spdx"
)

// Inventory reports whether reports of the format list the components of what was
// scanned: SBOMs and Trivy reports, whose packages carry their licenses.
// Their component sets replace the version's per scope.
func (f Format) Inventory() bool { return f == FormatCycloneDX || f == FormatSPDX || f == FormatTrivy }

// Dependency says how a component is used by what was scanned.
type Dependency string

// Dependency kinds.
const (
	// DependencyDirect: the scanned software depends on the component itself.
	DependencyDirect Dependency = "direct"
	// DependencyTransitive: the component is a dependency of another component.
	DependencyTransitive Dependency = "transitive"
	// DependencyUnknown: the document does not say.
	DependencyUnknown Dependency = "unknown"
)

// Dependencies lists the dependency kinds.
var Dependencies = []Dependency{DependencyDirect, DependencyTransitive, DependencyUnknown}

// Component is a package that an inventory lists.
type Component struct {
	// Target is the index of the scan target in Report.Targets.
	Target int `json:"target"`
	// Name is the display name: the package URL's namespace and name, else the
	// document's group and name.
	Name string `json:"name"`
	// Version as written; empty when the document names none.
	Version string `json:"version,omitempty"`
	// PackageURL with version and qualifiers, as written.
	PackageURL string `json:"package_url,omitempty"`
	// Ecosystem is the package URL type (npm, maven, deb, ...); empty without one.
	Ecosystem  string     `json:"ecosystem,omitempty"`
	Dependency Dependency `json:"dependency"`
	// Licenses is the license expression or the list of licenses as written, joined
	// with " AND "; part 2 of Milestone 8 normalizes it.
	Licenses string `json:"licenses,omitempty"`
}

// MaxInventoryItems bounds the components, and the vulnerabilities, of one
// inventory: parsers keep them in memory to resolve the dependency graph.
const MaxInventoryItems = 100_000

// Maximum lengths of component fields.
const (
	MaxComponentNameLength     = 512
	MaxComponentLicensesLength = 1024
	MaxEcosystemLength         = 64
)

// Key identifies the component independently of its version, like the package of
// a vulnerability (see PackageKey): the package URL without version, else
// "name:<name>".
func (c *Component) Key() string {
	if c.PackageURL != "" {
		if key := PackageKey(c.PackageURL, "", ""); key != "" && key != "pkg:/" {
			return key
		}
	}
	return "name:" + c.Name
}

// normalize cleans and bounds the fields.
func (c *Component) normalize() {
	c.Name = clean(c.Name, MaxComponentNameLength, true)
	c.Version = clean(c.Version, MaxVersionLength, true)
	c.PackageURL = clean(c.PackageURL, MaxPackageLength, true)
	c.Ecosystem = strings.ToLower(clean(c.Ecosystem, MaxEcosystemLength, true))
	c.Licenses = clean(c.Licenses, MaxComponentLicensesLength, true)
	if !slices.Contains(Dependencies, c.Dependency) {
		c.Dependency = DependencyUnknown
	}
	if c.PackageURL != "" && c.Ecosystem == "" {
		c.Ecosystem = PURLType(c.PackageURL)
	}
}

var errInvalidComponent = errors.New("parser: invalid component")

func (c *Component) validate() error {
	switch {
	case c.Target < 0:
		return fmt.Errorf("%w: negative target", errInvalidComponent)
	case c.Name == "":
		return fmt.Errorf("%w: no name", errInvalidComponent)
	}
	return nil
}

// PURLType returns the lower-cased type of a package URL ("pkg:NPM/x" → "npm"), or
// "" when s is not one.
func PURLType(s string) string {
	if len(s) <= len("pkg:") || !strings.EqualFold(s[:len("pkg:")], "pkg:") {
		return ""
	}
	typ, _, ok := strings.Cut(s[len("pkg:"):], "/")
	if !ok {
		return ""
	}
	return strings.ToLower(typ)
}

// PURLName returns the namespace and name of a package URL, unescaped
// ("pkg:npm/%40acme/utils@1.0" → "@acme/utils"), or "" when s is not one.
func PURLName(s string) string {
	key := PackageKey(s, "", "")
	_, rest, ok := strings.Cut(strings.TrimPrefix(key, "pkg:"), "/")
	if !ok || rest == "" {
		return ""
	}
	if u, err := url.PathUnescape(rest); err == nil {
		return u
	}
	return rest
}

// InventoryParser is a parser of inventories: besides findings (the vulnerabilities
// some SBOMs carry) it lists components.
type InventoryParser interface {
	Parser
	// ParseInventory is Parse with a second callback, component, called for every
	// component.
	ParseInventory(ctx context.Context, r io.Reader, emit func(Finding) error, component func(Component) error) (Report, error)
}

// RunInventory is Run for inventories: it also cleans and validates every component
// before passing it to component. For a parser that is not an InventoryParser it is
// Run.
func RunInventory(ctx context.Context, p Parser, r io.Reader, emit func(Finding) error, component func(Component) error) (Report, error) {
	ip, ok := p.(InventoryParser)
	if !ok || component == nil {
		return Run(ctx, p, r, emit)
	}
	maxTarget := -1
	wrapped := parserFunc{format: p.Format(), parse: func(ctx context.Context, r io.Reader, emit func(Finding) error) (Report, error) {
		return ip.ParseInventory(ctx, r, emit, func(c Component) error {
			if err := ctx.Err(); err != nil {
				return err
			}
			c.normalize()
			if err := c.validate(); err != nil {
				return &Error{Code: CodeParserFailure, Offset: -1, Detail: err.Error()}
			}
			maxTarget = max(maxTarget, c.Target)
			return component(c)
		})
	}}
	// Run recovers panics of the parser, the component callback included.
	rep, err := Run(ctx, wrapped, r, emit)
	if err != nil {
		return Report{}, err
	}
	if maxTarget >= len(rep.Targets) {
		return Report{}, &Error{Code: CodeParserFailure, Offset: -1, Detail: "component refers to an unknown target"}
	}
	return rep, nil
}

// parserFunc adapts a function to Parser.
type parserFunc struct {
	format Format
	parse  func(ctx context.Context, r io.Reader, emit func(Finding) error) (Report, error)
}

func (p parserFunc) Format() Format { return p.format }

func (p parserFunc) Parse(ctx context.Context, r io.Reader, emit func(Finding) error) (Report, error) {
	return p.parse(ctx, r, emit)
}

// OCIImage returns the image reference of an OCI package URL: the repository_url
// qualifier with the tag qualifier, else with the digest
// ("pkg:oci/app@sha256%3Aab?repository_url=ghcr.io%2Facme%2Fapp&tag=1.2" →
// "ghcr.io/acme/app:1.2"), or "".
func OCIImage(purl string) string {
	if PURLType(purl) != "oci" {
		return ""
	}
	base, query, _ := strings.Cut(purl, "?")
	base, _, _ = strings.Cut(base, "#")
	var repo, tag string
	for kv := range strings.SplitSeq(query, "&") {
		k, v, _ := strings.Cut(kv, "=")
		v, err := url.QueryUnescape(v)
		if err != nil {
			continue
		}
		switch k {
		case "repository_url":
			repo = v
		case "tag":
			tag = v
		}
	}
	if repo == "" {
		return ""
	}
	if tag != "" {
		return repo + ":" + tag
	}
	if at := strings.LastIndexByte(base, '@'); at >= 0 {
		if digest, err := url.PathUnescape(base[at+1:]); err == nil && digest != "" {
			return repo + "@" + digest
		}
	}
	return repo
}

// ImageTarget returns the scan target of a container image reference (version: the
// tag, else the digest), or false when ref is not an image reference (a file, a
// directory, an archive).
func ImageTarget(ref string) (Target, bool) {
	ref = strings.TrimSpace(ref)
	if ref == "" || strings.HasPrefix(ref, "/") || strings.HasPrefix(ref, ".") || strings.HasSuffix(ref, ".tar") ||
		strings.HasSuffix(ref, ".tar.gz") || strings.Contains(ref, `\`) {
		return Target{}, false
	}
	if _, err := catalog.NormalizeIdentity(catalog.AssetContainerImage, ref); err != nil {
		return Target{}, false
	}
	t := Target{AssetType: catalog.AssetContainerImage, Identifier: ref}
	name, digest, _ := strings.Cut(ref, "@")
	version := digest
	if i := strings.LastIndexByte(name, ':'); i > strings.LastIndexByte(name, '/') {
		version = name[i+1:]
	}
	if version != "" {
		t.Version, t.VersionKind = version, catalog.VersionRelease
	}
	return t, true
}

// RepositoryTarget returns the scan target of a repository URL (no version), or
// false when url is not one. A "git+" prefix and a "@ref" suffix of SPDX download
// locations are removed.
func RepositoryTarget(raw string) (Target, bool) {
	raw = strings.TrimPrefix(strings.TrimSpace(raw), "git+")
	if i := strings.LastIndexByte(raw, '@'); i > strings.LastIndexByte(raw, '/') {
		raw = raw[:i]
	}
	if raw == "" || raw == "NOASSERTION" || raw == "NONE" {
		return Target{}, false
	}
	if _, err := catalog.NormalizeIdentity(catalog.AssetRepository, raw); err != nil {
		return Target{}, false
	}
	return Target{AssetType: catalog.AssetRepository, Identifier: raw}, true
}
