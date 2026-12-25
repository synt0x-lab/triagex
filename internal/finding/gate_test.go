package finding

import (
	"errors"
	"strings"
	"testing"

	"github.com/synt0x-lab/triagex/internal/severity"
)

func TestParseGateRule(t *testing.T) {
	t.Parallel()
	for _, tt := range []struct {
		in   string
		want GateRule
	}{
		{"new:high", GateRule{Kind: GateNew, Severity: severity.High}},
		{" active:critical", GateRule{Kind: GateActive, Severity: severity.Critical}}, // trimmed
		{"overdue:info", GateRule{Kind: GateOverdue, Severity: severity.Info}},
		{"introduced:medium", GateRule{Kind: GateIntroduced, Severity: severity.Medium}},
		{" warnings ", GateRule{Kind: GateWarnings}},
	} {
		got, err := ParseGateRule(tt.in)
		if err != nil || got != tt.want {
			t.Errorf("ParseGateRule(%q) = %+v, %v; want %+v", tt.in, got, err, tt.want)
		}
	}
	var ve *ValidationError
	for _, in := range []string{"", "new", "overdue:", "late:high", "overdue:unknown", "introduced", "introduced:unknown", "active:urgent", "new:HIGH", "warnings:high", "warnings:", "WARNINGS"} {
		if _, err := ParseGateRule(in); !errors.As(err, &ve) {
			t.Errorf("ParseGateRule(%q) error = %v, want a validation error", in, err)
		}
	}
}

func TestParseGateRuleIntel(t *testing.T) {
	t.Parallel()
	for in, want := range map[string]string{
		"new:kev":            "new:kev",
		"active:epss>=0.5":   "active:epss>=0.50",
		"introduced:epss>=0": "introduced:epss>=0.00",
		"overdue:epss>=0.07": "overdue:epss>=0.07",
		"new:epss>=1":        "new:epss>=1.00",
		"active:risk>=80":    "active:risk>=80",
		"new:risk>=0":        "new:risk>=0",
		"overdue:risk>=100":  "overdue:risk>=100",
		"introduced:p1":      "introduced:p1",
		"active:p3":          "active:p3",
		"\tactive:kev\n":     "active:kev", // surrounding space is trimmed
	} {
		r, err := ParseGateRule(in)
		if err != nil || r.String() != want || r.Severity != "" {
			t.Errorf("ParseGateRule(%q) = %+v (%q), %v; want %q", in, r, r.String(), err, want)
		}
	}
	var ve *ValidationError
	for _, in := range []string{
		"new:KEV", "warnings:kev", "kev", "new:epss", "new:epss>=", "new:epss>0.5", "new:epss>=0.12", "new:epss>=0.505",
		"new:epss>=1.5", "new:epss>=-0",
		"new:risk>=101", "new:risk>=-1", "new:risk>=080", "new:risk>80", "new:risk>=", "new:p4", "new:p0", "new:P1", "warnings:p1", "new:epss>=5e-1", "new:epss>=0x1p-1", "new:epss>=NaN", "new:epss>=.5",
	} {
		if _, err := ParseGateRule(in); !errors.As(err, &ve) {
			t.Errorf("ParseGateRule(%q) error = %v, want a validation error", in, err)
		}
	}
}

func TestGateRuleString(t *testing.T) {
	t.Parallel()
	for _, in := range []string{"new:high", "warnings"} {
		r, err := ParseGateRule(in)
		if err != nil || r.String() != in {
			t.Errorf("ParseGateRule(%q).String() = %q, %v", in, r.String(), err)
		}
	}
}

func TestScanWarnings(t *testing.T) {
	t.Parallel()
	for _, tt := range []struct {
		stats string
		want  int
	}{
		{``, 0},
		{`{}`, 0},
		{`{"warnings":[]}`, 0},
		{`{"warnings":[{"code":"credentialed_checks_failed"}]}`, 1},
		// 20 named of 25 unknown targets, and a failed login.
		{`{"warnings":[{"code":"credentialed_checks_failed"}` + strings.Repeat(`,{"code":"unknown_target"}`, 20) + `],"unknown_targets":25}`, 26},
		{`{"warnings":[{"code":"unknown_target"}],"unknown_targets":1}`, 1},
	} {
		if got := scanWarnings([]byte(tt.stats)); got != tt.want {
			t.Errorf("scanWarnings(%s) = %d, want %d", tt.stats, got, tt.want)
		}
	}
}
