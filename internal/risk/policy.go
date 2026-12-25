// Package risk computes the risk score of findings: a number from 0 to
// 100 from the severity, the vulnerability intelligence (KEV, EPSS), the asset's
// context (criticality, exposure, environment) and tag modifiers, with weights that
// the Security Lead tunes in the instance risk policy. Scores are stored per finding
// in finding_risk and recomputed when an input changes.
package risk

import (
	"bytes"
	"encoding/json"
	"fmt"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/synt0x-lab/triagex/internal/severity"
)

// SchemaVersion is the version of the stored policy document.
const SchemaVersion = 1

// FormulaVersion is the version of the formula; it changes only with a new formula,
// not with weights.
const FormulaVersion = 1

// Limits of the policy.
const (
	// MaxPoints bounds the points of a severity, KEV and EPSS.
	MaxPoints = 100
	// MaxMultiplier bounds a context multiplier, in hundredths (2.00).
	MaxMultiplier = 200
	// MaxTagModifier bounds a tag's modifier and the total of a finding's tags.
	MaxTagModifier = 20
	// MaxTags bounds the tags the policy lists.
	MaxTags = 200
)

// The values of the asset context the multipliers are keyed by.
var (
	Criticalities = []string{"critical", "high", "medium", "low"}
	Exposures     = []string{"internet_facing", "internal", "isolated", "unknown"}
	Environments  = []string{"production", "staging", "development", "test", "none"}
)

// Multiplier is a factor with two decimals, in hundredths (125 is 1.25). In JSON it
// is a number: 1.25.
type Multiplier int

// MarshalJSON writes the multiplier as a number with two decimals at most.
func (m Multiplier) MarshalJSON() ([]byte, error) {
	return []byte(hundredths(int(m))), nil
}

// UnmarshalJSON reads a number with at most two decimals.
func (m *Multiplier) UnmarshalJSON(b []byte) error {
	v, err := parseHundredths(b)
	if err != nil {
		return err
	}
	*m = Multiplier(v)
	return nil
}

// Hundredths is a fraction from 0 to 1 with two decimals, in hundredths (50 is 0.5).
// In JSON it is a number: 0.5.
type Hundredths int

// MarshalJSON writes the value as a number.
func (h Hundredths) MarshalJSON() ([]byte, error) { return []byte(hundredths(int(h))), nil }

// UnmarshalJSON reads a number with at most two decimals.
func (h *Hundredths) UnmarshalJSON(b []byte) error {
	v, err := parseHundredths(b)
	if err != nil {
		return err
	}
	*h = Hundredths(v)
	return nil
}

// decimalPattern is a non-negative number with at most two decimals, as JSON writes it.
var decimalPattern = regexp.MustCompile(`^\d{1,3}(\.\d{1,2})?$`)

func parseHundredths(b []byte) (int, error) {
	s := string(bytes.TrimSpace(b))
	if !decimalPattern.MatchString(s) {
		return 0, fmt.Errorf("%s is not a number with at most two decimals", s)
	}
	whole, frac, _ := bytes.Cut([]byte(s), []byte("."))
	w, err := strconv.Atoi(string(whole))
	if err != nil {
		return 0, err
	}
	f := 0
	if len(frac) > 0 {
		f, _ = strconv.Atoi(string(frac))
		if len(frac) == 1 {
			f *= 10
		}
	}
	return w*100 + f, nil
}

// hundredths writes v/100 with as few decimals as needed: 125 → 1.25, 50 → 0.5, 100 → 1.
func hundredths(v int) string {
	s := strconv.Itoa(v / 100)
	switch f := v % 100; {
	case f == 0:
	case f%10 == 0:
		s += "." + strconv.Itoa(f/10)
	default:
		s += fmt.Sprintf(".%02d", f)
	}
	return s
}

// EPSS weighs the EPSS score: Points at FullAt or above, proportionally below.
type EPSS struct {
	Points int        `json:"points"`
	FullAt Hundredths `json:"full_at"`
}

// Priorities are the lowest scores of the priority bands P1, P2 and P3; lower scores
// are P4.
type Priorities struct {
	P1 int `json:"p1"`
	P2 int `json:"p2"`
	P3 int `json:"p3"`
}

// Policy is the instance risk policy: the weights of the formula.
type Policy struct {
	// Severity are the base points of each effective severity.
	Severity map[severity.Level]int `json:"severity"`
	// KEV are the threat points of a finding whose CVE is in the KEV catalog.
	KEV int `json:"kev"`
	// EPSS are the threat points of the EPSS score otherwise.
	EPSS EPSS `json:"epss"`
	// Criticality, Exposure and Environment multiply base and threat points.
	Criticality map[string]Multiplier `json:"criticality"`
	Exposure    map[string]Multiplier `json:"exposure"`
	Environment map[string]Multiplier `json:"environment"`
	// Tags are modifiers (-20 to +20) of tags by name, added for the asset's
	// effective tags (its own and its product's); the total is limited to ±20.
	Tags map[string]int `json:"tags"`
	// Priorities are the bands.
	Priorities Priorities `json:"priorities"`
}

// DefaultPolicy is the policy of a new instance.
func DefaultPolicy() Policy {
	return Policy{
		Severity: map[severity.Level]int{
			severity.Critical: 70, severity.High: 50, severity.Medium: 30, severity.Low: 10, severity.Info: 0, severity.Unknown: 50,
		},
		KEV:         30,
		EPSS:        EPSS{Points: 25, FullAt: 50},
		Criticality: map[string]Multiplier{"critical": 125, "high": 110, "medium": 100, "low": 80},
		Exposure:    map[string]Multiplier{"internet_facing": 125, "internal": 100, "isolated": 70, "unknown": 100},
		Environment: map[string]Multiplier{"production": 100, "staging": 90, "development": 70, "test": 70, "none": 100},
		Tags:        map[string]int{},
		Priorities:  Priorities{P1: 80, P2: 60, P3: 35},
	}
}

// ValidationError is an invalid policy.
type ValidationError struct {
	Field  string
	Reason string
}

func (e *ValidationError) Error() string { return "risk policy: " + e.Field + ": " + e.Reason }

// tagPattern is a tag name (catalog.ParseTag): key or key:value.
var tagPattern = regexp.MustCompile(`^[a-z0-9._-]{1,64}(:[a-z0-9._-]{1,64})?$`)

// Validate checks the policy: every severity and context value weighted, points from
// 0 to 100, multipliers from 0 to 2, EPSS full at 0.01 to 1, tag modifiers from -20 to
// +20 on valid tag names, and descending priority thresholds from 1 to 100.
func (p *Policy) Validate() error {
	points := func(field string, v int) error {
		if v < 0 || v > MaxPoints {
			return &ValidationError{Field: field, Reason: fmt.Sprintf("must be 0 to %d", MaxPoints)}
		}
		return nil
	}
	if len(p.Severity) != len(severity.Levels) {
		return &ValidationError{Field: "severity", Reason: "needs exactly critical, high, medium, low, info and unknown"}
	}
	for _, l := range severity.Levels {
		v, ok := p.Severity[l]
		if !ok {
			return &ValidationError{Field: "severity", Reason: "needs exactly critical, high, medium, low, info and unknown"}
		}
		if err := points("severity."+string(l), v); err != nil {
			return err
		}
	}
	if err := points("kev", p.KEV); err != nil {
		return err
	}
	if err := points("epss.points", p.EPSS.Points); err != nil {
		return err
	}
	if p.EPSS.FullAt < 1 || p.EPSS.FullAt > 100 {
		return &ValidationError{Field: "epss.full_at", Reason: "must be 0.01 to 1"}
	}
	for _, m := range []struct {
		field  string
		values map[string]Multiplier
		keys   []string
	}{
		{"criticality", p.Criticality, Criticalities},
		{"exposure", p.Exposure, Exposures},
		{"environment", p.Environment, Environments},
	} {
		if len(m.values) != len(m.keys) {
			return &ValidationError{Field: m.field, Reason: "needs exactly " + list(m.keys)}
		}
		for _, k := range m.keys {
			v, ok := m.values[k]
			if !ok {
				return &ValidationError{Field: m.field, Reason: "needs exactly " + list(m.keys)}
			}
			if v < 0 || v > MaxMultiplier {
				return &ValidationError{Field: m.field + "." + k, Reason: "must be 0 to 2"}
			}
		}
	}
	if len(p.Tags) > MaxTags {
		return &ValidationError{Field: "tags", Reason: fmt.Sprintf("more than %d tags", MaxTags)}
	}
	for _, name := range slices.Sorted(keys(p.Tags)) {
		if !tagPattern.MatchString(name) {
			return &ValidationError{Field: "tags." + name, Reason: "not a tag name"}
		}
		if v := p.Tags[name]; v < -MaxTagModifier || v > MaxTagModifier || v == 0 {
			return &ValidationError{Field: "tags." + name, Reason: fmt.Sprintf("must be -%d to %d and not 0", MaxTagModifier, MaxTagModifier)}
		}
	}
	pr := p.Priorities
	if pr.P3 < 1 || pr.P2 <= pr.P3 || pr.P1 <= pr.P2 || pr.P1 > 100 {
		return &ValidationError{Field: "priorities", Reason: "must be 100 ≥ p1 > p2 > p3 ≥ 1"}
	}
	return nil
}

func list(s []string) string {
	var out strings.Builder
	for i, v := range s {
		switch {
		case i == 0:
		case i == len(s)-1:
			out.WriteString(" and ")
		default:
			out.WriteString(", ")
		}
		out.WriteString(v)
	}
	return out.String()
}

func keys[V any](m map[string]V) func(func(string) bool) {
	return func(yield func(string) bool) {
		for k := range m {
			if !yield(k) {
				return
			}
		}
	}
}

// Priority is a priority band: 1 (P1, the most urgent) to 4.
type Priority int

// String returns "p1" to "p4".
func (p Priority) String() string { return "p" + strconv.Itoa(int(p)) }

// ParsePriority parses "p1" to "p4".
func ParsePriority(s string) (Priority, bool) {
	if len(s) == 2 && s[0] == 'p' && s[1] >= '1' && s[1] <= '4' {
		return Priority(s[1] - '0'), true
	}
	return 0, false
}

// PriorityOf returns the band of a score.
func (pr Priorities) PriorityOf(score int) Priority {
	switch {
	case score >= pr.P1:
		return 1
	case score >= pr.P2:
		return 2
	case score >= pr.P3:
		return 3
	}
	return 4
}

// Range returns the scores of a band: from min to max, both included.
func (pr Priorities) Range(p Priority) (lowest, highest int) {
	switch p {
	case 1:
		return pr.P1, 100
	case 2:
		return pr.P2, pr.P1 - 1
	case 3:
		return pr.P3, pr.P2 - 1
	}
	return 0, pr.P3 - 1
}

// MinScore returns the lowest score of a band and the bands above it: a gate rule
// "p2" counts P1 and P2.
func (pr Priorities) MinScore(p Priority) int {
	lowest, _ := pr.Range(p)
	return lowest
}

// Decode reads a stored policy document; an empty one is the default policy.
func Decode(doc []byte) (Policy, error) {
	if len(bytes.TrimSpace(doc)) == 0 {
		return DefaultPolicy(), nil
	}
	var p Policy
	dec := json.NewDecoder(bytes.NewReader(doc))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&p); err != nil {
		return Policy{}, fmt.Errorf("risk: decoding the policy: %w", err)
	}
	if p.Tags == nil {
		p.Tags = map[string]int{}
	}
	return p, nil
}
