package parser

import (
	"crypto/sha256"
	"encoding/hex"
	"path"
	"regexp"
	"slices"
	"strconv"
	"strings"
)

// FirstLine returns the first non-empty line of s, trimmed. Parsers use it to derive
// titles from messages.
func FirstLine(s string) string {
	for line := range strings.Lines(s) {
		if line = strings.TrimSpace(line); line != "" {
			return line
		}
	}
	return ""
}

// CleanPath normalizes a file path from a report: forward slashes, no "./" prefix,
// no duplicate separators, no trailing slash. It does not resolve the path against
// anything; ".." at the start is kept.
func CleanPath(p string) string {
	p = strings.TrimSpace(strings.ReplaceAll(p, `\`, "/"))
	if p == "" {
		return ""
	}
	return path.Clean(p)
}

// vulnerabilityID matches the identifier schemes of common vulnerability databases:
// CVE, GitHub (GHSA), Go (GO), OSV ecosystems (PYSEC, RUSTSEC, ...) and distributions.
var vulnerabilityID = regexp.MustCompile(`^(?:` +
	`CVE-\d{4}-\d{4,}` +
	`|GHSA(?:-[23456789cfghjmpqrvwx]{4}){3}` +
	`|GO-\d{4}-\d{4,}` +
	`|(?:PYSEC|RUSTSEC|GSD|OSV|MAL|BIT|DLA|DSA|USN|RHSA|ALSA|ALAS|ELSA|SUSE-SU|openSUSE-SU)-[A-Za-z0-9:._-]+` +
	`)$`)

// IsVulnerabilityID reports whether s looks like a vulnerability database ID.
func IsVulnerabilityID(s string) bool {
	s = strings.TrimSpace(s)
	return len(s) <= MaxRuleIDLength && vulnerabilityID.MatchString(canonicalVulnerabilityID(s))
}

// canonicalVulnerabilityID upper-cases the scheme of CVE IDs ("cve-2024-1" →
// "CVE-2024-1"); GHSA IDs are lower case after the prefix by definition.
func canonicalVulnerabilityID(s string) string {
	upper := strings.ToUpper(s)
	switch {
	case strings.HasPrefix(upper, "CVE-"), strings.HasPrefix(upper, "GO-"):
		return upper
	case strings.HasPrefix(upper, "GHSA-"):
		return "GHSA-" + strings.ToLower(s[len("GHSA-"):])
	default:
		return s
	}
}

// VulnerabilityIDs returns the vulnerability IDs among ids in canonical form,
// without duplicates, CVE IDs first (they are the cross-tool correlation key),
// otherwise in the given order.
func VulnerabilityIDs(ids ...string) []string {
	var cves, others []string
	for _, id := range ids {
		id = strings.TrimSpace(id)
		if !IsVulnerabilityID(id) {
			continue
		}
		id = canonicalVulnerabilityID(id)
		if slices.Contains(cves, id) || slices.Contains(others, id) {
			continue
		}
		if strings.HasPrefix(id, "CVE-") {
			cves = append(cves, id)
		} else {
			others = append(others, id)
		}
	}
	return nilIfEmpty(append(cves, others...))
}

// cwePattern finds CWE references in tags and IDs: "CWE-79", "cwe-079",
// "external/cwe/cwe-79", "CWE-79: Improper Neutralization ...".
var cwePattern = regexp.MustCompile(`(?i)(?:^|[^a-z])cwe[-_ ]?0*(\d{1,6})(?:\D|$)`)

// ParseCWE extracts the CWE number from a tag or ID.
func ParseCWE(s string) (int, bool) {
	m := cwePattern.FindStringSubmatch(s)
	if m == nil {
		return 0, false
	}
	n, err := strconv.Atoi(m[1])
	if err != nil || n <= 0 {
		return 0, false
	}
	return n, true
}

// HashText returns a short hex SHA-256 (128 bits) of s with all whitespace runs
// collapsed, so that re-indentation does not change it. Used for identity
// components derived from code.
func HashText(s string) string {
	sum := sha256.Sum256([]byte(strings.Join(strings.Fields(s), " ")))
	return hex.EncodeToString(sum[:16])
}

// CodeComponents returns the identity components of a place in a file: the path and
// a hash of the snippet when there is one, the start line otherwise. Snippets survive
// lines being inserted above the finding; line numbers do not.
func CodeComponents(filePath, snippet string, startLine int) []string {
	switch {
	case strings.TrimSpace(snippet) != "":
		return []string{filePath, "snippet:" + HashText(snippet)}
	case startLine > 0:
		return []string{filePath, "line:" + strconv.Itoa(startLine)}
	default:
		return []string{filePath}
	}
}

// PackageKey identifies a package independently of its version: the package URL
// without version, qualifiers and subpath ("pkg:npm/%40acme/utils@1.2?x=y" →
// "pkg:npm/%40acme/utils", type lower-cased), or "ecosystem/name" when there is no
// package URL. The installed version is deliberately not part of a finding's
// identity: an upgrade that is still vulnerable is the same finding.
func PackageKey(purl, ecosystem, name string) string {
	purl = strings.TrimSpace(purl)
	if len(purl) > len("pkg:") && strings.EqualFold(purl[:len("pkg:")], "pkg:") {
		p := purl[len("pkg:"):]
		p, _, _ = strings.Cut(p, "#")
		p, _, _ = strings.Cut(p, "?")
		// The version separator is the last "@" after the last "/" (the namespace may
		// contain an encoded "@", the name never a raw one).
		if i := strings.LastIndexByte(p, '@'); i > strings.LastIndexByte(p, '/') {
			p = p[:i]
		}
		typ, rest, _ := strings.Cut(p, "/")
		return "pkg:" + strings.ToLower(typ) + "/" + rest
	}
	name = strings.TrimSpace(name)
	if ecosystem = strings.ToLower(strings.TrimSpace(ecosystem)); ecosystem != "" {
		return ecosystem + "/" + name
	}
	return name
}

// SplitVersions splits a list of versions as tools write it ("1.2.3, 2.0.1" or
// "1.2.3 || 2.0.1").
func SplitVersions(s string) []string {
	var out []string
	for v := range strings.FieldsFuncSeq(s, func(r rune) bool { return r == ',' || r == '|' || r == ' ' }) {
		out = append(out, v)
	}
	return out
}
