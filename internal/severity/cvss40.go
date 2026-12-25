package severity

import (
	"math"
	"strings"
)

// The metrics of CVSS 4.0 in the order of the specification (§7): base, threat,
// environmental, supplemental. Values are listed as in FIRST's calculator.
var metrics4 = []metricDef{
	{"AV", []string{"N", "A", "L", "P"}},
	{"AC", []string{"L", "H"}},
	{"AT", []string{"N", "P"}},
	{"PR", []string{"N", "L", "H"}},
	{"UI", []string{"N", "P", "A"}},
	{"VC", []string{"H", "L", "N"}},
	{"VI", []string{"H", "L", "N"}},
	{"VA", []string{"H", "L", "N"}},
	{"SC", []string{"H", "L", "N"}},
	{"SI", []string{"H", "L", "N"}},
	{"SA", []string{"H", "L", "N"}},
	{"E", []string{"X", "A", "P", "U"}},
	{"CR", []string{"X", "H", "M", "L"}},
	{"IR", []string{"X", "H", "M", "L"}},
	{"AR", []string{"X", "H", "M", "L"}},
	{"MAV", []string{"X", "N", "A", "L", "P"}},
	{"MAC", []string{"X", "L", "H"}},
	{"MAT", []string{"X", "N", "P"}},
	{"MPR", []string{"X", "N", "L", "H"}},
	{"MUI", []string{"X", "N", "P", "A"}},
	{"MVC", []string{"X", "H", "L", "N"}},
	{"MVI", []string{"X", "H", "L", "N"}},
	{"MVA", []string{"X", "H", "L", "N"}},
	{"MSC", []string{"X", "H", "L", "N"}},
	{"MSI", []string{"X", "S", "H", "L", "N"}},
	{"MSA", []string{"X", "S", "H", "L", "N"}},
	{"S", []string{"X", "N", "P"}},
	{"AU", []string{"X", "N", "Y"}},
	{"R", []string{"X", "A", "U", "I"}},
	{"V", []string{"X", "D", "C"}},
	{"RE", []string{"X", "L", "M", "H"}},
	{"U", []string{"X", "Clear", "Green", "Amber", "Red"}},
}

// base4 are the metrics every CVSS 4.0 vector must have.
var base4 = metrics4[:11]

// environmental4 are refused: TriageX scores CVSS-B and CVSS-BT.
var environmental4 = map[string]bool{
	"CR": true, "IR": true, "AR": true, "MAV": true, "MAC": true, "MAT": true, "MPR": true, "MUI": true,
	"MVC": true, "MVI": true, "MVA": true, "MSC": true, "MSI": true, "MSA": true,
}

// score4 computes the score of a CVSS 4.0 vector: a port of the reference
// calculator of FIRST (cvss_score.js, see cvss40_lookup.go), checked against it for
// every base vector and 22,000 random full vectors (testdata/cvss-*).
func score4(rest string) (CVSS, error) {
	got, err := parseMetrics(rest, metrics4, true)
	if err != nil {
		return CVSS{}, err
	}
	for _, d := range base4 {
		if _, ok := got[d.name]; !ok {
			return CVSS{}, vectorErrorf("metric %s is missing", d.name)
		}
	}
	for name, v := range got {
		if environmental4[name] && v != "X" {
			return CVSS{}, vectorErrorf("environmental metrics are not supported; remove %s", name)
		}
	}
	selected := map[string]string{}
	for _, d := range metrics4 {
		selected[d.name] = "X"
	}
	for k, v := range got {
		selected[k] = v
	}
	return CVSS{Version: "4.0", Vector: render("CVSS:4.0", metrics4, got, true), Score: cvss40Score(selected)}, nil
}

// m returns the effective value of a metric: modified metrics replace base ones,
// and X (not defined) of E, CR, IR and AR means the worst case (cvss_score.js m).
func m(selected map[string]string, metric string) string {
	v := selected[metric]
	switch {
	case metric == "E" && v == "X":
		return "A"
	case (metric == "CR" || metric == "IR" || metric == "AR") && v == "X":
		return "H"
	}
	if mod, ok := selected["M"+metric]; ok && mod != "X" {
		return mod
	}
	return v
}

// macroVector returns the six equivalence classes EQ1–EQ6 of a vector.
func macroVector(s map[string]string) string {
	av, pr, ui := m(s, "AV"), m(s, "PR"), m(s, "UI")
	var eq1, eq2, eq3, eq4, eq5, eq6 byte
	switch {
	case av == "N" && pr == "N" && ui == "N":
		eq1 = '0'
	case (av == "N" || pr == "N" || ui == "N") && av != "P":
		eq1 = '1'
	default:
		eq1 = '2'
	}
	if m(s, "AC") == "L" && m(s, "AT") == "N" {
		eq2 = '0'
	} else {
		eq2 = '1'
	}
	vc, vi, va := m(s, "VC"), m(s, "VI"), m(s, "VA")
	switch {
	case vc == "H" && vi == "H":
		eq3 = '0'
	case vc == "H" || vi == "H" || va == "H":
		eq3 = '1'
	default:
		eq3 = '2'
	}
	switch {
	case m(s, "MSI") == "S" || m(s, "MSA") == "S":
		eq4 = '0'
	case m(s, "SC") == "H" || m(s, "SI") == "H" || m(s, "SA") == "H":
		eq4 = '1'
	default:
		eq4 = '2'
	}
	switch m(s, "E") {
	case "A":
		eq5 = '0'
	case "P":
		eq5 = '1'
	default:
		eq5 = '2'
	}
	if (m(s, "CR") == "H" && vc == "H") || (m(s, "IR") == "H" && vi == "H") || (m(s, "AR") == "H" && va == "H") {
		eq6 = '0'
	} else {
		eq6 = '1'
	}
	return string([]byte{eq1, eq2, eq3, eq4, eq5, eq6})
}

// levels are the severity steps of the metrics within their equivalence classes.
var levels = map[string]map[string]float64{
	"AV": {"N": 0.0, "A": 0.1, "L": 0.2, "P": 0.3},
	"PR": {"N": 0.0, "L": 0.1, "H": 0.2},
	"UI": {"N": 0.0, "P": 0.1, "A": 0.2},
	"AC": {"L": 0.0, "H": 0.1},
	"AT": {"N": 0.0, "P": 0.1},
	"VC": {"H": 0.0, "L": 0.1, "N": 0.2},
	"VI": {"H": 0.0, "L": 0.1, "N": 0.2},
	"VA": {"H": 0.0, "L": 0.1, "N": 0.2},
	"SC": {"H": 0.1, "L": 0.2, "N": 0.3},
	"SI": {"S": 0.0, "H": 0.1, "L": 0.2, "N": 0.3},
	"SA": {"S": 0.0, "H": 0.1, "L": 0.2, "N": 0.3},
	"CR": {"H": 0.0, "M": 0.1, "L": 0.2},
	"IR": {"H": 0.0, "M": 0.1, "L": 0.2},
	"AR": {"H": 0.0, "M": 0.1, "L": 0.2},
}

// lookup returns the score of a macro vector, NaN when it does not exist (the
// reference's undefined).
func lookup(macro string) float64 {
	if v, ok := cvss40Lookup[macro]; ok {
		return v
	}
	return math.NaN()
}

// macroWith returns macro with the class at i raised by d.
func macroWith(macro string, d [6]int) string {
	b := []byte(macro)
	for i, x := range d {
		b[i] += byte(x) //nolint:gosec // G115: d holds -1, 0 or 1; the class digits stay digits
	}
	return string(b)
}

// cvss40Score is cvss_score of the reference calculator, statement by statement, so
// that the floating point results are the same.
func cvss40Score(s map[string]string) float64 {
	impactless := true
	for _, k := range []string{"VC", "VI", "VA", "SC", "SI", "SA"} {
		if m(s, k) != "N" {
			impactless = false
		}
	}
	if impactless {
		return 0
	}
	macro := macroVector(s)
	value := lookup(macro)
	eq1, eq2, eq3 := int(macro[0]-'0'), int(macro[1]-'0'), int(macro[2]-'0')
	eq4, eq6 := int(macro[3]-'0'), int(macro[5]-'0')

	scoreEq1Lower := lookup(macroWith(macro, [6]int{1, 0, 0, 0, 0, 0}))
	scoreEq2Lower := lookup(macroWith(macro, [6]int{0, 1, 0, 0, 0, 0}))
	var scoreEq3Eq6Lower float64
	switch {
	case eq3 == 1 && eq6 == 1, eq3 == 0 && eq6 == 1:
		scoreEq3Eq6Lower = lookup(macroWith(macro, [6]int{0, 0, 1, 0, 0, 0}))
	case eq3 == 1 && eq6 == 0:
		scoreEq3Eq6Lower = lookup(macroWith(macro, [6]int{0, 0, 0, 0, 0, 1}))
	case eq3 == 0 && eq6 == 0:
		left := lookup(macroWith(macro, [6]int{0, 0, 0, 0, 0, 1}))
		right := lookup(macroWith(macro, [6]int{0, 0, 1, 0, 0, 0}))
		if left > right {
			scoreEq3Eq6Lower = left
		} else {
			scoreEq3Eq6Lower = right
		}
	default:
		scoreEq3Eq6Lower = lookup(macroWith(macro, [6]int{0, 0, 1, 0, 0, 1}))
	}
	scoreEq4Lower := lookup(macroWith(macro, [6]int{0, 0, 0, 1, 0, 0}))
	scoreEq5Lower := lookup(macroWith(macro, [6]int{0, 0, 0, 0, 1, 0}))

	// The highest severity vectors of the macro vector, composed in the reference's
	// order; the first one that the vector does not exceed is used.
	var maxVectors []string
	for _, a := range maxComposedEq1[eq1] {
		for _, b := range maxComposedEq2[eq2] {
			for _, c := range maxComposedEq3Eq6[eq3][eq6] {
				for _, d := range maxComposedEq4[eq4] {
					for _, e := range maxComposedEq5[int(macro[4]-'0')] {
						maxVectors = append(maxVectors, a+b+c+d+e)
					}
				}
			}
		}
	}
	dist := map[string]float64{}
	names := []string{"AV", "PR", "UI", "AC", "AT", "VC", "VI", "VA", "SC", "SI", "SA", "CR", "IR", "AR"}
	for _, mv := range maxVectors {
		maxValues := map[string]string{}
		for part := range strings.SplitSeq(strings.TrimSuffix(mv, "/"), "/") {
			k, v, _ := strings.Cut(part, ":")
			maxValues[k] = v
		}
		negative := false
		for _, k := range names {
			dist[k] = levels[k][m(s, k)] - levels[k][maxValues[k]]
			if dist[k] < 0 {
				negative = true
			}
		}
		if !negative {
			break
		}
	}

	currentEq1 := dist["AV"] + dist["PR"] + dist["UI"]
	currentEq2 := dist["AC"] + dist["AT"]
	currentEq3Eq6 := dist["VC"] + dist["VI"] + dist["VA"] + dist["CR"] + dist["IR"] + dist["AR"]
	currentEq4 := dist["SC"] + dist["SI"] + dist["SA"]

	const step = 0.1
	availableEq1 := value - scoreEq1Lower
	availableEq2 := value - scoreEq2Lower
	availableEq3Eq6 := value - scoreEq3Eq6Lower
	availableEq4 := value - scoreEq4Lower
	availableEq5 := value - scoreEq5Lower

	maxSeverityEq1 := maxSeverityEq1[eq1] * step
	maxSeverityEq2 := maxSeverityEq2[eq2] * step
	maxSeverityEq3Eq6 := maxSeverityEq3Eq6[eq3][eq6] * step
	maxSeverityEq4 := maxSeverityEq4[eq4] * step

	n := 0
	var normalized1, normalized2, normalized3, normalized4, normalized5 float64
	if !math.IsNaN(availableEq1) {
		n++
		normalized1 = availableEq1 * (currentEq1 / maxSeverityEq1)
	}
	if !math.IsNaN(availableEq2) {
		n++
		normalized2 = availableEq2 * (currentEq2 / maxSeverityEq2)
	}
	if !math.IsNaN(availableEq3Eq6) {
		n++
		normalized3 = availableEq3Eq6 * (currentEq3Eq6 / maxSeverityEq3Eq6)
	}
	if !math.IsNaN(availableEq4) {
		n++
		normalized4 = availableEq4 * (currentEq4 / maxSeverityEq4)
	}
	if !math.IsNaN(availableEq5) {
		n++
		normalized5 = availableEq5 * 0
	}
	mean := 0.0
	if n > 0 {
		mean = (normalized1 + normalized2 + normalized3 + normalized4 + normalized5) / float64(n)
	}
	value -= mean
	value = math.Max(0, math.Min(10, value))
	return math.Round(value*10) / 10
}
