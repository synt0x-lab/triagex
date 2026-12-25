package severity

import (
	"fmt"
	"math"
	"strings"
)

// VectorError reports why a CVSS vector cannot be scored.
type VectorError struct {
	Reason string
}

func (e *VectorError) Error() string { return "severity: " + e.Reason }

func vectorErrorf(format string, args ...any) error {
	return &VectorError{Reason: fmt.Sprintf(format, args...)}
}

// ScoreVector parses a CVSS 3.0, 3.1 or 4.0 vector and computes its score:
// the base score for 3.x, CVSS-BT (base and threat) for 4.0, whose
// supplemental metrics are kept but do not change the score. Temporal and
// environmental metrics of 3.x and environmental metrics of 4.0 are refused. The
// returned vector lists the metrics in the specification's order.
func ScoreVector(vector string) (CVSS, error) {
	vector = strings.TrimSpace(vector)
	if len(vector) > maxVectorLength {
		return CVSS{}, vectorErrorf("the vector is longer than %d characters", maxVectorLength)
	}
	prefix, rest, ok := strings.Cut(vector, "/")
	if !ok {
		return CVSS{}, vectorErrorf("the vector must start with CVSS:3.0/, CVSS:3.1/ or CVSS:4.0/")
	}
	switch prefix {
	case "CVSS:3.0", "CVSS:3.1":
		return score3(prefix[len("CVSS:"):], rest)
	case "CVSS:4.0":
		return score4(rest)
	default:
		return CVSS{}, vectorErrorf("the vector must start with CVSS:3.0/, CVSS:3.1/ or CVSS:4.0/")
	}
}

// metricDef is a metric of a vector with its allowed values.
type metricDef struct {
	name   string
	values []string
}

// parseMetrics splits "AV:N/AC:L/..." into a map, refusing empty parts, unknown
// metrics, duplicates and values that are not allowed. ordered requires the
// metrics in the order of defs (CVSS 4.0).
func parseMetrics(rest string, defs []metricDef, ordered bool) (map[string]string, error) {
	index := make(map[string]int, len(defs))
	for i, d := range defs {
		index[d.name] = i
	}
	got := map[string]string{}
	last := -1
	for part := range strings.SplitSeq(rest, "/") {
		name, value, ok := strings.Cut(part, ":")
		if !ok || name == "" || value == "" {
			return nil, vectorErrorf("malformed metric %q", part)
		}
		i, known := index[name]
		if !known {
			return nil, vectorErrorf("unknown metric %s", name)
		}
		if _, dup := got[name]; dup {
			return nil, vectorErrorf("metric %s is given twice", name)
		}
		if ordered && i < last {
			return nil, vectorErrorf("metric %s is out of order", name)
		}
		last = i
		if !contains(defs[i].values, value) {
			return nil, vectorErrorf("metric %s does not take the value %s", name, value)
		}
		got[name] = value
	}
	return got, nil
}

func contains(values []string, v string) bool {
	for _, x := range values {
		if x == v {
			return true
		}
	}
	return false
}

// render lists the given metrics in the order of defs, skipping absent ones and,
// when skipX is set, those set to X (not defined).
func render(prefix string, defs []metricDef, got map[string]string, skipX bool) string {
	var b strings.Builder
	b.WriteString(prefix)
	for _, d := range defs {
		v, ok := got[d.name]
		if !ok || (skipX && v == "X") {
			continue
		}
		b.WriteString("/" + d.name + ":" + v)
	}
	return b.String()
}

// The base metrics of CVSS 3.x; every one is required.
var base3 = []metricDef{
	{"AV", []string{"N", "A", "L", "P"}},
	{"AC", []string{"L", "H"}},
	{"PR", []string{"N", "L", "H"}},
	{"UI", []string{"N", "R"}},
	{"S", []string{"U", "C"}},
	{"C", []string{"H", "L", "N"}},
	{"I", []string{"H", "L", "N"}},
	{"A", []string{"H", "L", "N"}},
}

// other3 are the temporal and environmental metrics of CVSS 3.x, recognized only to
// refuse them with a clear reason.
var other3 = map[string]bool{
	"E": true, "RL": true, "RC": true, "CR": true, "IR": true, "AR": true, "MAV": true, "MAC": true,
	"MPR": true, "MUI": true, "MS": true, "MC": true, "MI": true, "MA": true,
}

// score3 computes the base score of a CVSS 3.0 or 3.1 vector with the formulas of
// the specification (FIRST, CVSS v3.1 §7.1; 3.0 differs only in rounding).
func score3(version, rest string) (CVSS, error) {
	for part := range strings.SplitSeq(rest, "/") {
		if name, _, _ := strings.Cut(part, ":"); other3[name] {
			return CVSS{}, vectorErrorf("only base metrics are supported; remove %s", name)
		}
	}
	m, err := parseMetrics(rest, base3, false)
	if err != nil {
		return CVSS{}, err
	}
	for _, d := range base3 {
		if _, ok := m[d.name]; !ok {
			return CVSS{}, vectorErrorf("metric %s is missing", d.name)
		}
	}
	changed := m["S"] == "C"
	cia := map[string]float64{"H": 0.56, "L": 0.22, "N": 0}
	iss := 1 - (1-cia[m["C"]])*(1-cia[m["I"]])*(1-cia[m["A"]])
	var impact float64
	if changed {
		impact = 7.52*(iss-0.029) - 3.25*math.Pow(iss-0.02, 15)
	} else {
		impact = 6.42 * iss
	}
	av := map[string]float64{"N": 0.85, "A": 0.62, "L": 0.55, "P": 0.2}[m["AV"]]
	ac := map[string]float64{"L": 0.77, "H": 0.44}[m["AC"]]
	ui := map[string]float64{"N": 0.85, "R": 0.62}[m["UI"]]
	pr := map[string]float64{"N": 0.85, "L": 0.62, "H": 0.27}[m["PR"]]
	if changed {
		pr = map[string]float64{"N": 0.85, "L": 0.68, "H": 0.5}[m["PR"]]
	}
	exploitability := 8.22 * av * ac * pr * ui

	roundUp := roundUp31
	if version == "3.0" {
		roundUp = roundUp30
	}
	var score float64
	switch {
	case impact <= 0:
		score = 0
	case changed:
		score = roundUp(math.Min(1.08*(impact+exploitability), 10))
	default:
		score = roundUp(math.Min(impact+exploitability, 10))
	}
	return CVSS{Version: version, Vector: render("CVSS:"+version, base3, m, false), Score: score}, nil
}

// roundUp31 is the Roundup function of CVSS 3.1 (Appendix A), which avoids the
// floating point errors of a plain ceiling.
func roundUp31(x float64) float64 {
	n := int64(math.Round(x * 100_000))
	if n%10_000 == 0 {
		return float64(n) / 100_000
	}
	return float64(n/10_000+1) / 10
}

// roundUp30 is the round up of CVSS 3.0: the smallest number with one decimal that
// is not below x.
func roundUp30(x float64) float64 {
	return math.Ceil(x*10) / 10
}
