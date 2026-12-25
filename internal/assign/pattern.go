// Package assign assigns findings to people by rules: the ordered path
// and package rules of a product, then the CODEOWNERS file of the finding's asset.
//
// This file and codeowners.go are pure: patterns, the CODEOWNERS format and the
// decision which owner a finding gets. The service (service.go) stores the rules,
// resolves owners to people and applies the decisions.
package assign

import (
	"errors"
	"fmt"
	"strings"
	"unicode/utf8"
)

// MaxPatternLength bounds a pattern (the column is 512 characters).
const MaxPatternLength = 512

// PackagePrefix starts a pattern that matches packages instead of paths.
const PackagePrefix = "package:"

// Subject is what a pattern is matched against: the finding's path (repository- or
// artifact-relative, forward slashes) and its package.
type Subject struct {
	Path string
	// Package is the package key (a package URL without version, or name:<name>);
	// PackageName the bare name of the package.
	Package     string
	PackageName string

	// Computed on first use.
	segs                    []string
	lowerPackage, lowerName string
}

// Pattern is a compiled path or package pattern. Matching walks the path segments
// without regular expressions: an import matches every new finding against up to
// MaxRules rules.
type Pattern struct {
	text string
	// pkg is true for package:<glob> patterns; glob is the compiled lower-case glob,
	// whose * matches any characters, slashes included.
	pkg  bool
	glob segment
	// segs are the path segments to match, segAny for any number of them; an
	// unanchored pattern starts with segAny. dirOnly: the matched segments must be
	// followed by at least one more (the pattern names a directory).
	segs    []segment
	dirOnly bool
}

// segment is a compiled path segment of a pattern. The common forms (a name, *,
// name*, *.ext) are compared without the general glob: an import compares every
// segment of every new finding's path with up to MaxRules patterns.
type segment struct {
	kind segKind
	// text is the name (segLiteral), the prefix (segPrefix), the suffix
	// (segSuffix) or the glob (segGlob).
	text string
}

type segKind uint8

const (
	segAny     segKind = iota // ** : any number of segments
	segStar                   // * : any one segment
	segLiteral                // a name without wildcards
	segPrefix                 // name* : a segment starting with text
	segSuffix                 // *.ext : a segment ending with text
	segGlob                   // anything else with * or ?
)

func compileSegment(s string) segment {
	switch {
	case s == "**":
		return segment{kind: segAny}
	case strings.Trim(s, "*") == "":
		return segment{kind: segStar} // *, ***: path segments are never empty
	case !strings.ContainsAny(s, "*?"):
		return segment{kind: segLiteral, text: s}
	}
	inner := strings.Trim(s, "*")
	if !strings.ContainsAny(inner, "*?") {
		switch {
		case strings.HasSuffix(s, "*") && !strings.HasPrefix(s, "*"):
			return segment{kind: segPrefix, text: inner}
		case strings.HasPrefix(s, "*") && !strings.HasSuffix(s, "*"):
			return segment{kind: segSuffix, text: inner}
		}
	}
	return segment{kind: segGlob, text: s}
}

// match reports whether one path segment matches.
func (g *segment) match(name string) bool {
	switch g.kind {
	case segStar:
		return true
	case segLiteral:
		return name == g.text
	case segPrefix:
		return strings.HasPrefix(name, g.text)
	case segSuffix:
		return strings.HasSuffix(name, g.text)
	default:
		return glob(g.text, name)
	}
}

// String returns the pattern as written.
func (p *Pattern) String() string { return p.text }

// Package reports whether the pattern matches packages.
func (p *Pattern) Package() bool { return p.pkg }

// ErrPattern is wrapped by every error of Compile.
var ErrPattern = errors.New("invalid pattern")

func invalidPattern(format string, args ...any) error {
	return fmt.Errorf("%w: %s", ErrPattern, fmt.Sprintf(format, args...))
}

// Compile compiles a pattern. Path patterns follow CODEOWNERS (gitignore without
// negation, character ranges and escapes):
//
//   - a pattern with a slash at the start or in the middle is relative to the root,
//     one without matches at any depth;
//   - a trailing slash matches only directories, i.e. everything below them; without
//     it, a pattern matches a file or everything below a directory of that name;
//   - * matches within a path segment, ? one character of it, ** any number of
//     segments (as **/ at the start, /** at the end or /**/ in the middle).
//
// package:<glob> matches the package key (pkg:npm/lodash, or the bare name) or the
// package's name, ignoring case; * matches any characters there, ? one.
func Compile(text string) (*Pattern, error) {
	text = strings.TrimSpace(text)
	switch {
	case text == "":
		return nil, invalidPattern("is empty")
	case utf8.RuneCountInString(text) > MaxPatternLength:
		return nil, invalidPattern("has more than %d characters", MaxPatternLength)
	case !utf8.ValidString(text) || strings.ContainsFunc(text, func(r rune) bool { return r < 0x20 || r == 0x7f }):
		return nil, invalidPattern("contains control characters")
	case strings.ContainsAny(text, " \t"):
		return nil, invalidPattern("contains spaces")
	}
	if rest, ok := strings.CutPrefix(text, PackagePrefix); ok {
		if rest == "" {
			return nil, invalidPattern("names no package")
		}
		g := compileSegment(strings.ToLower(rest))
		if g.kind == segAny {
			g.kind = segStar
		}
		return &Pattern{text: text, pkg: true, glob: g}, nil
	}
	switch {
	case strings.HasPrefix(text, "!"):
		return nil, invalidPattern("negation (!) is not supported")
	case strings.ContainsAny(text, "[]\\"):
		return nil, invalidPattern("character ranges and escapes are not supported")
	}
	p := &Pattern{text: text}
	body := text
	if strings.HasSuffix(body, "/") {
		p.dirOnly = true
		body = strings.TrimSuffix(body, "/")
	}
	// A slash at the start or in the middle anchors the pattern to the root.
	anchored := strings.HasPrefix(body, "/") || strings.Contains(body, "/")
	body = strings.TrimPrefix(body, "/")
	if body == "" {
		if text != "/" && text != "//" {
			return nil, invalidPattern("is empty")
		}
		// "/": everything.
		p.segs, p.dirOnly = []segment{{kind: segAny}}, false
		return p, nil
	}
	segs := strings.Split(body, "/")
	stars := 0
	for _, seg := range segs {
		switch {
		case seg == "":
			return nil, invalidPattern("has an empty path segment")
		case seg == "**":
			stars++
		case strings.Contains(seg, "**"):
			return nil, invalidPattern("** must be a whole path segment")
		}
	}
	if stars > maxDoubleStars {
		return nil, invalidPattern("has more than %d ** segments", maxDoubleStars)
	}
	if !anchored {
		segs = append([]string{"**"}, segs...)
	}
	// a/** matches everything inside a: the directory a with something below it.
	if len(segs) > 1 && segs[len(segs)-1] == "**" {
		segs = segs[:len(segs)-1]
		p.dirOnly = true
	}
	p.segs = make([]segment, len(segs))
	for i, s := range segs {
		p.segs[i] = compileSegment(s)
	}
	return p, nil
}

// maxDoubleStars bounds the ** segments of a pattern, which bound the work of a
// match (each may try every position of the path).
const maxDoubleStars = 3

// Match reports whether the pattern matches the subject. Path patterns need a path,
// package patterns a package.
func (p *Pattern) Match(s *Subject) bool {
	if p.pkg {
		if s.Package == "" && s.PackageName == "" {
			return false
		}
		if s.lowerPackage == "" && s.lowerName == "" {
			s.lowerPackage = strings.ToLower(strings.TrimPrefix(s.Package, "name:"))
			s.lowerName = strings.ToLower(s.PackageName)
		}
		return (s.lowerPackage != "" && p.glob.match(s.lowerPackage)) ||
			(s.lowerName != "" && p.glob.match(s.lowerName))
	}
	segs := s.segments()
	if len(segs) == 0 {
		return false
	}
	return matchSegments(p.segs, segs, p.dirOnly)
}

// segments splits the subject's path once.
func (s *Subject) segments() []string {
	if s.segs == nil {
		path := strings.Trim(s.Path, "/")
		if path == "" || path == "." {
			s.segs = []string{}
		} else {
			s.segs = strings.Split(path, "/")
		}
	}
	return s.segs
}

// matchSegments reports whether pat matches a prefix of path: the whole path (a
// file, unless dirOnly) or a directory with everything below it. segAny matches any
// number of segments, also none.
func matchSegments(pat []segment, path []string, dirOnly bool) bool {
	for len(pat) > 0 {
		if pat[0].kind == segAny {
			rest := pat[1:]
			if len(rest) == 0 {
				return len(path) > 0
			}
			for i := range path {
				if matchSegments(rest, path[i:], dirOnly) {
					return true
				}
			}
			return false
		}
		if len(path) == 0 || !pat[0].match(path[0]) {
			return false
		}
		pat, path = pat[1:], path[1:]
	}
	if dirOnly {
		return len(path) > 0
	}
	return true
}

// glob matches name against pattern, where * matches any characters and ? one.
// Path segments contain no slash, so * stays within a segment there. It backtracks
// only to the last star, so it is linear in practice.
func glob(pattern, name string) bool {
	p, n := 0, 0
	star, mark := -1, 0
	for n < len(name) {
		switch {
		case p < len(pattern) && pattern[p] == '*':
			star, mark = p, n
			p++
		case p < len(pattern) && pattern[p] == '?':
			// One character, not one byte.
			_, size := utf8.DecodeRuneInString(name[n:])
			n += size
			p++
		case p < len(pattern) && pattern[p] == name[n]:
			p++
			n++
		case star >= 0:
			_, size := utf8.DecodeRuneInString(name[mark:])
			mark += size
			p, n = star+1, mark
		default:
			return false
		}
	}
	for p < len(pattern) && pattern[p] == '*' {
		p++
	}
	return p == len(pattern)
}
