// Package severity defines the normalized severity and confidence levels of findings,
// their sort order and the mapping of CVSS scores to levels.
//
// Each parser documents how it maps its tool's ratings to these levels; this package only
// provides the scale.
package severity

import (
	"errors"
	"fmt"
	"math"
	"strings"
)

// Level is a normalized severity.
type Level string

// Levels, from the most to the least severe.
const (
	Critical Level = "critical"
	High     Level = "high"
	Medium   Level = "medium"
	Low      Level = "low"
	Info     Level = "info"
	// Unknown means that no source rated the issue: it needs a manual assessment and
	// is never silently mapped to another level.
	Unknown Level = "unknown"
)

// Levels lists all levels in sort order: critical first, unknown last, so that unrated
// findings do not clutter lists; their filter, their dashboard count and the assessment
// SLA keep them visible.
var Levels = []Level{Critical, High, Medium, Low, Info, Unknown}

// Valid reports whether l is a known level.
func (l Level) Valid() bool {
	return l.Rank() >= 0
}

// Rank is the position of l in the sort order (0 for critical), or -1 for an
// unknown value.
func (l Level) Rank() int {
	for i, v := range Levels {
		if v == l {
			return i
		}
	}
	return -1
}

// Max returns the more severe of a and b. Unknown only wins over invalid values:
// a real rating always beats "not rated".
func Max(a, b Level) Level {
	ra, rb := a.Rank(), b.Rank()
	switch {
	case rb < 0:
		return a
	case ra < 0:
		return b
	case rb < ra:
		return b
	default:
		return a
	}
}

// FromCVSS maps a CVSS base score to a level with the standard qualitative bands:
// 9.0–10.0 critical, 7.0–8.9 high, 4.0–6.9 medium, 0.1–3.9 low, 0.0 info. Scores
// outside 0–10 (or NaN) are rejected.
func FromCVSS(score float64) (Level, bool) {
	switch {
	case math.IsNaN(score) || score < 0 || score > 10:
		return "", false
	case score >= 9:
		return Critical, true
	case score >= 7:
		return High, true
	case score >= 4:
		return Medium, true
	case score > 0:
		return Low, true
	default:
		return Info, true
	}
}

// Source says where a finding's normalized severity came from.
type Source string

// Severity sources of resolved severities. A person's override is not resolved:
// the finding package reports it as source "override".
const (
	// SourceParser is the tool's own rating, mapped by the parser.
	SourceParser Source = "parser"
	// SourceCVSS is a score reported by the tool, mapped with FromCVSS.
	SourceCVSS Source = "cvss"
)

// Sources are the sources of resolved severities.
var Sources = []Source{SourceParser, SourceCVSS}

// Valid reports whether s is a known source.
func (s Source) Valid() bool {
	return s == SourceParser || s == SourceCVSS
}

// Confidence is how sure the tool is that a finding is real. It is a separate
// dimension and never changes the severity.
type Confidence string

// Confidence levels. The empty value means the tool does not report a confidence.
const (
	ConfidenceConfirmed Confidence = "confirmed"
	ConfidenceHigh      Confidence = "high"
	ConfidenceMedium    Confidence = "medium"
	ConfidenceLow       Confidence = "low"
)

// Valid reports whether c is a known confidence or empty.
func (c Confidence) Valid() bool {
	switch c {
	case "", ConfidenceConfirmed, ConfidenceHigh, ConfidenceMedium, ConfidenceLow:
		return true
	default:
		return false
	}
}

// CVSS is a CVSS rating as reported by a tool. Vector and version may be empty when
// a tool only reports a score (e.g. SARIF "security-severity").
type CVSS struct {
	// Version is "2.0", "3.0", "3.1" or "4.0"; empty when unknown.
	Version string  `json:"version,omitempty"`
	Vector  string  `json:"vector,omitempty"`
	Score   float64 `json:"score"`
}

// Errors of NewCVSS.
var (
	errMalformedVector    = errors.New("severity: malformed CVSS vector")
	errUnsupportedVersion = errors.New("severity: unsupported CVSS version")
)

// maxVectorLength bounds stored vectors; real CVSS 4.0 vectors with all optional
// metrics stay well below it.
const maxVectorLength = 256

// NewCVSS builds a CVSS rating from a vector (optional) and a score, deriving the
// version from the vector prefix ("CVSS:3.1/..."; vectors without a prefix are 2.0).
// It fails for scores outside 0–10 and malformed or overlong vectors.
func NewCVSS(vector string, score float64) (CVSS, error) {
	if _, ok := FromCVSS(score); !ok {
		return CVSS{}, fmt.Errorf("severity: CVSS score %v out of range", score)
	}
	vector = strings.TrimSpace(vector)
	c := CVSS{Vector: vector, Score: score}
	if vector == "" {
		return c, nil
	}
	if len(vector) > maxVectorLength || strings.ContainsFunc(vector, func(r rune) bool {
		return r <= ' ' || r > '~'
	}) {
		return CVSS{}, errMalformedVector
	}
	if rest, ok := strings.CutPrefix(vector, "CVSS:"); ok {
		version, _, found := strings.Cut(rest, "/")
		switch {
		case !found:
			return CVSS{}, errMalformedVector
		case version == "3.0" || version == "3.1" || version == "4.0":
			c.Version = version
		default:
			return CVSS{}, errUnsupportedVersion
		}
		return c, nil
	}
	// CVSS 2.0 vectors have no prefix and start with the access vector.
	if strings.HasPrefix(vector, "AV:") || strings.HasPrefix(vector, "(AV:") {
		c.Version = "2.0"
		return c, nil
	}
	return CVSS{}, errMalformedVector
}
