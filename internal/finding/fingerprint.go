package finding

import (
	"crypto/sha256"
	"encoding/binary"
	"hash"

	"github.com/synt0x-lab/triagex/internal/importer/parser"
)

// Hash domains. A new version of the derivation gets a new domain, so that old and
// new keys can never be confused.
const (
	fingerprintDomain = "triagex/fingerprint/v1"
	correlationDomain = "triagex/correlation/v1"
	licenseDomain     = "triagex/license/v1"
)

// Fingerprint identifies what one tool reports within an asset: the SHA-256 of the report
// format, the tool, the kind, the rule ID and the parser's identity of the finding — the
// tool's own fingerprint when it provides one, the location components otherwise. The
// installed version of a package is never part of it (see parser.PackageKey), so an
// upgrade that is still vulnerable stays the same finding.
//
// The format is included so that every source belongs to exactly one scan scope
// (version, format, tool). Most tools reporting through two formats produce different
// identities anyway; ZAP's JSON and XML reports do not, so uploading both keeps each
// finding twice (notes on part 1).
func Fingerprint(format parser.Format, f *parser.Finding) []byte {
	h := sha256.New()
	field(h, fingerprintDomain)
	field(h, string(format))
	field(h, f.Tool)
	field(h, string(f.Kind))
	field(h, f.RuleID)
	if f.Identity.ToolFingerprint != "" {
		field(h, "tool")
		field(h, f.Identity.ToolFingerprint)
	} else {
		field(h, "components")
		for _, c := range f.Identity.Components {
			field(h, c)
		}
	}
	return h.Sum(nil)
}

// Correlation describes how a finding is correlated across tools: dependency
// vulnerabilities are one finding per vulnerability and package, whichever tool reports
// them; license findings one per license and package, whichever SBOM or scan lists the
// package.
type Correlation struct {
	// VulnerabilityID is the canonical ID: the CVE if any alias is one.
	VulnerabilityID string
	// License is the license key of a license finding (license.Decision.Key).
	License string
	// Package identifies the package without its version (see PackageKey).
	Package string
}

// Correlate returns the correlation of a finding, or false when it is not
// correlated across tools: findings of other kinds (no reliable common key) and
// vulnerabilities without a vulnerability ID or without a package. SARIF producers
// such as OSV-Scanner name the package only in the message, so their findings are
// deduplicated per tool only.
func Correlate(f *parser.Finding) (Correlation, bool) {
	if c := f.Identity.Components; f.Kind == parser.KindLicense && len(c) == 3 && c[0] == "license" && c[1] != "" && c[2] != "" {
		return Correlation{License: c[1], Package: c[2]}, true
	}
	if f.Kind != parser.KindVulnerability || len(f.VulnerabilityIDs) == 0 {
		return Correlation{}, false
	}
	pkg := PackageKey(&f.Location)
	if pkg == "" {
		return Correlation{}, false
	}
	return Correlation{VulnerabilityID: f.VulnerabilityIDs[0], Package: pkg}, true
}

// PackageKey identifies the package of a location across tools: the package URL
// without version, qualifiers and subpath when there is one, "name:" and the package
// name otherwise, or "" without either. Tools that report the same package once with
// and once without a package URL are not correlated.
func PackageKey(l *parser.Location) string {
	if l.PackageURL != "" {
		if key := parser.PackageKey(l.PackageURL, "", ""); key != "" && key != "pkg:/" {
			return key
		}
	}
	if l.PackageName != "" {
		return "name:" + l.PackageName
	}
	return ""
}

// key returns the deduplication key of the correlation.
func (c Correlation) key() []byte {
	h := sha256.New()
	if c.License != "" {
		field(h, licenseDomain)
		field(h, c.License)
	} else {
		field(h, correlationDomain)
		field(h, c.VulnerabilityID)
	}
	field(h, c.Package)
	return h.Sum(nil)
}

// field writes a length-prefixed string, so that the concatenation is unambiguous.
func field(h hash.Hash, s string) {
	var n [binary.MaxVarintLen64]byte
	h.Write(n[:binary.PutUvarint(n[:], uint64(len(s)))])
	h.Write([]byte(s))
}
