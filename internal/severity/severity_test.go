package severity

import (
	"math"
	"testing"
)

func TestFromCVSS(t *testing.T) {
	t.Parallel()
	tests := []struct {
		score float64
		want  Level
	}{
		{10, Critical},
		{9.0, Critical},
		{8.9, High},
		{7.0, High},
		{6.9, Medium},
		{4.0, Medium},
		{3.9, Low},
		{0.1, Low},
		{0, Info},
	}
	for _, tt := range tests {
		if got, ok := FromCVSS(tt.score); !ok || got != tt.want {
			t.Errorf("FromCVSS(%v) = %q, %v; want %q", tt.score, got, ok, tt.want)
		}
	}
	for _, bad := range []float64{-0.1, 10.1, math.NaN(), math.Inf(1)} {
		if got, ok := FromCVSS(bad); ok {
			t.Errorf("FromCVSS(%v) = %q, true; want rejection", bad, got)
		}
	}
}

func TestLevelOrder(t *testing.T) {
	t.Parallel()
	if Critical.Rank() != 0 || Unknown.Rank() != len(Levels)-1 {
		t.Fatalf("sort order: critical must be first and unknown last, got %v", Levels)
	}
	if Level("severe").Valid() || Level("").Valid() {
		t.Error("invalid levels reported as valid")
	}
	tests := []struct{ a, b, want Level }{
		{Low, High, High},
		{High, Low, High},
		{Unknown, Info, Info},
		{Info, Unknown, Info},
		{Unknown, Unknown, Unknown},
		{"bogus", Medium, Medium},
		{Critical, "bogus", Critical},
	}
	for _, tt := range tests {
		if got := Max(tt.a, tt.b); got != tt.want {
			t.Errorf("Max(%q, %q) = %q; want %q", tt.a, tt.b, got, tt.want)
		}
	}
}

func TestNewCVSS(t *testing.T) {
	t.Parallel()
	tests := []struct {
		vector      string
		score       float64
		wantVersion string
	}{
		{"CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", 9.8, "3.1"},
		{"CVSS:3.0/AV:L/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N", 5.5, "3.0"},
		{"CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N", 9.3, "4.0"},
		{"AV:N/AC:L/Au:N/C:P/I:P/A:P", 7.5, "2.0"},
		{"", 6.9, ""},
	}
	for _, tt := range tests {
		c, err := NewCVSS(tt.vector, tt.score)
		if err != nil || c.Version != tt.wantVersion || c.Vector != tt.vector || c.Score != tt.score {
			t.Errorf("NewCVSS(%q, %v) = %+v, %v; want version %q", tt.vector, tt.score, c, err, tt.wantVersion)
		}
	}
	bad := []struct {
		vector string
		score  float64
	}{
		{"CVSS:3.1/AV:N", 11},
		{"CVSS:9.9/AV:N", 5},
		{"CVSS:3.1", 5},
		{"garbage", 5},
		{"CVSS:3.1/AV:N <script>", 5},
		{"CVSS:3.1/" + string(make([]byte, 300)), 5},
	}
	for _, tt := range bad {
		if c, err := NewCVSS(tt.vector, tt.score); err == nil {
			t.Errorf("NewCVSS(%q, %v) = %+v; want an error", tt.vector, tt.score, c)
		}
	}
}

func TestValid(t *testing.T) {
	t.Parallel()
	if !SourceParser.Valid() || !SourceCVSS.Valid() || Source("manual").Valid() {
		t.Error("Source.Valid")
	}
	if !Confidence("").Valid() || !ConfidenceLow.Valid() || Confidence("certain").Valid() {
		t.Error("Confidence.Valid")
	}
}
