package severity

import (
	"bufio"
	"compress/gzip"
	"errors"
	"io"
	"os"
	"strconv"
	"strings"
	"testing"
)

func TestScoreVector31(t *testing.T) {
	tests := []struct {
		vector string
		score  float64
		want   string
	}{
		{"CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", 9.8, ""},
		{"CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H", 10.0, ""},
		{"CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N", 6.1, ""},
		{"CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H", 7.8, ""},
		{"CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:N/A:N", 5.9, ""},
		{"CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H", 7.5, ""},
		{"CVSS:3.1/AV:P/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N", 4.6, ""},
		{"CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:C/C:L/I:L/A:N", 6.4, ""},
		{"CVSS:3.1/AV:N/AC:L/PR:H/UI:N/S:U/C:L/I:N/A:N", 2.7, ""},
		{"CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:N", 0, ""},
		// Any order is accepted; the result is in the specification's order.
		{"CVSS:3.1/C:H/I:H/A:H/AV:N/AC:L/PR:N/UI:N/S:U", 9.8, "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"},
		{"CVSS:3.0/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", 9.8, ""},
	}
	for _, tt := range tests {
		got, err := ScoreVector(tt.vector)
		if err != nil {
			t.Fatalf("%s: %v", tt.vector, err)
		}
		want := tt.want
		if want == "" {
			want = tt.vector
		}
		if got.Score != tt.score || got.Vector != want {
			t.Errorf("%s = %v %s, want %v %s", tt.vector, got.Score, got.Vector, tt.score, want)
		}
	}
}

func TestRoundUp31(t *testing.T) {
	// The examples of CVSS 3.1 Appendix A (4.02, 4.00), a value just above a
	// boundary, and a floating point error that a plain ceiling would round up.
	for in, want := range map[float64]float64{4.02: 4.1, 4.0: 4.0, 4.0001: 4.1, 4.000000000000001: 4.0} {
		if got := roundUp31(in); got != want {
			t.Errorf("roundUp31(%v) = %v, want %v", in, got, want)
		}
	}
}

func TestScoreVector40(t *testing.T) {
	tests := []struct {
		vector string
		score  float64
	}{
		{"CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:H/SI:H/SA:H", 10.0},
		{"CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N", 9.3},
		{"CVSS:4.0/AV:N/AC:L/AT:N/PR:L/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N", 8.7},
		{"CVSS:4.0/AV:L/AC:L/AT:N/PR:L/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N", 8.5},
		{"CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:N/VI:N/VA:N/SC:N/SI:N/SA:N", 0},
		// E:X is the worst case, like E:A; supplemental metrics change nothing.
		{"CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N/E:X", 9.3},
		{"CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N/E:A/S:P/AU:Y/U:Red", 9.3},
	}
	for _, tt := range tests {
		got, err := ScoreVector(tt.vector)
		if err != nil {
			t.Fatalf("%s: %v", tt.vector, err)
		}
		if got.Score != tt.score || got.Version != "4.0" {
			t.Errorf("%s = %v (%s), want %v", tt.vector, got.Score, got.Version, tt.score)
		}
	}
	got, err := ScoreVector("CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N/E:X/U:Red")
	if err != nil || got.Vector != "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N/U:Red" {
		t.Errorf("X metrics are dropped from the stored vector: %q, %v", got.Vector, err)
	}
	// A lower threat lowers the score.
	unproven, err := ScoreVector("CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N/E:U")
	if err != nil || unproven.Score >= 9.3 {
		t.Errorf("E:U = %v, %v; want below 9.3", unproven.Score, err)
	}
}

func TestScoreVectorRefuses(t *testing.T) {
	for _, v := range []string{
		"",
		"AV:N/AC:L/Au:N/C:P/I:P/A:P", // CVSS 2.0
		"CVSS:2.0/AV:N",
		"CVSS:3.1",
		"CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H",                        // A missing
		"CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H/A:H",                // twice
		"CVSS:3.1/AV:X/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",                    // value
		"CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H/E:P",                // temporal
		"CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H/CR:H",               // environmental
		"CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H/",                   // empty part
		"CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H/XX:Y",               // unknown
		"CVSS:4.0/AC:L/AV:N/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N", // order
		"CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N",      // SA missing
		"CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N/CR:H",
		"CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:S/SA:N", // S only for MSI
		"CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N/U:red",
		"CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N " + string(make([]byte, 300)),
	} {
		_, err := ScoreVector(v)
		var ve *VectorError
		if !errors.As(err, &ve) {
			t.Errorf("ScoreVector(%q) = %v, want a VectorError", v, err)
		}
	}
	// CR:X is "not defined" and accepted.
	if _, err := ScoreVector("CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N/CR:X"); err != nil {
		t.Errorf("CR:X: %v", err)
	}
}

// TestFIRSTReference compares the ports with the official FIRST calculators
// (scripts/cvssref/generate.mjs scored the vectors): every CVSS 3.1 base vector,
// and random CVSS 4.0 vectors with threat, environmental and supplemental metrics.
func TestFIRSTReference(t *testing.T) {
	t.Parallel()
	f, err := os.Open("testdata/cvss-reference.txt")
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	v31, v40 := checkReference(t, f)
	// 3.1 vectors with temporal or environmental metrics are refused and skipped.
	if v31 != 2592 || v40 != 2000 {
		t.Errorf("checked %d CVSS 3.1 and %d CVSS 4.0 vectors, want 2592 and 2000", v31, v40)
	}
}

// TestFIRSTReferenceAll40 compares the CVSS 4.0 port with FIRST's calculator for
// every base vector (104,976) and 20,000 more random full vectors.
func TestFIRSTReferenceAll40(t *testing.T) {
	t.Parallel()
	f, err := os.Open("testdata/cvss-all40.txt.gz")
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	zr, err := gzip.NewReader(f)
	if err != nil {
		t.Fatal(err)
	}
	if _, v40 := checkReference(t, zr); v40 != 124976 {
		t.Errorf("checked %d CVSS 4.0 vectors, want 124976", v40)
	}
}

// checkReference scores the vectors of a reference file ("<vector> <score> ...";
// for CVSS 3.1 the first score is the base score) and returns how many of each
// version it checked. Vectors that ScoreVector accepts go through it; CVSS 4.0
// vectors with environmental metrics, which it refuses, are scored by the port
// directly, so that every part of it is compared.
func checkReference(t *testing.T, r io.Reader) (v31, v40 int) {
	t.Helper()
	sc := bufio.NewScanner(r)
	mismatches := 0
	for sc.Scan() {
		line := sc.Text()
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) < 2 {
			t.Fatalf("malformed reference line %q", line)
		}
		vector, want := fields[0], fields[1]
		var got float64
		switch {
		case strings.HasPrefix(vector, "CVSS:3.1/"):
			c, err := ScoreVector(vector)
			if err != nil {
				continue // temporal or environmental metrics
			}
			got = c.Score
			v31++
		case strings.HasPrefix(vector, "CVSS:4.0/"):
			c, err := ScoreVector(vector)
			if err == nil {
				got = c.Score
			} else {
				got = cvss40Score(selected4(t, vector))
			}
			v40++
		default:
			t.Fatalf("unexpected reference vector %q", vector)
		}
		if strconv.FormatFloat(got, 'f', 1, 64) != want {
			mismatches++
			if mismatches <= 10 {
				t.Errorf("%s = %.1f, FIRST %s", vector, got, want)
			}
		}
	}
	if err := sc.Err(); err != nil {
		t.Fatal(err)
	}
	if mismatches > 0 {
		t.Errorf("%d vectors differ from FIRST's calculator", mismatches)
	}
	return v31, v40
}

// selected4 parses a CVSS 4.0 vector into the port's input, every metric that the
// vector leaves out not defined (X).
func selected4(t *testing.T, vector string) map[string]string {
	t.Helper()
	sel := map[string]string{}
	for _, d := range metrics4 {
		sel[d.name] = "X"
	}
	for _, part := range strings.Split(strings.TrimPrefix(vector, "CVSS:4.0/"), "/") {
		name, value, ok := strings.Cut(part, ":")
		if _, known := sel[name]; !ok || !known {
			t.Fatalf("unexpected metric %q in %s", part, vector)
		}
		sel[name] = value
	}
	return sel
}
