package risk

import (
	"encoding/json"
	"errors"
	"strings"
	"testing"

	"github.com/synt0x-lab/triagex/internal/severity"
)

func TestDefaultPolicyIsValid(t *testing.T) {
	t.Parallel()
	p := DefaultPolicy()
	if err := p.Validate(); err != nil {
		t.Fatal(err)
	}
}

func TestValidate(t *testing.T) {
	t.Parallel()
	for name, change := range map[string]func(*Policy){
		"severity missing":     func(p *Policy) { delete(p.Severity, severity.Info) },
		"severity extra":       func(p *Policy) { p.Severity["urgent"] = 10 },
		"severity above 100":   func(p *Policy) { p.Severity[severity.Critical] = 101 },
		"kev negative":         func(p *Policy) { p.KEV = -1 },
		"epss points":          func(p *Policy) { p.EPSS.Points = 101 },
		"epss full_at 0":       func(p *Policy) { p.EPSS.FullAt = 0 },
		"epss full_at above 1": func(p *Policy) { p.EPSS.FullAt = 101 },
		"criticality missing":  func(p *Policy) { delete(p.Criticality, "low") },
		"criticality inherit":  func(p *Policy) { p.Criticality["inherit"] = 100 },
		"exposure above 2":     func(p *Policy) { p.Exposure["internal"] = 201 },
		"environment negative": func(p *Policy) { p.Environment["test"] = -1 },
		"tag name":             func(p *Policy) { p.Tags["PCI"] = 5 },
		"tag zero":             func(p *Policy) { p.Tags["pci"] = 0 },
		"tag above 20":         func(p *Policy) { p.Tags["pci"] = 21 },
		"tag below -20":        func(p *Policy) { p.Tags["env:legacy"] = -21 },
		"priorities equal":     func(p *Policy) { p.Priorities.P2 = p.Priorities.P1 },
		"priorities reversed":  func(p *Policy) { p.Priorities = Priorities{P1: 30, P2: 60, P3: 80} },
		"p3 zero":              func(p *Policy) { p.Priorities.P3 = 0 },
		"p1 above 100":         func(p *Policy) { p.Priorities.P1 = 101 },
	} {
		p := DefaultPolicy()
		change(&p)
		var ve *ValidationError
		if err := p.Validate(); !errors.As(err, &ve) {
			t.Errorf("%s: Validate() = %v, want a ValidationError", name, err)
		}
	}
	p := DefaultPolicy()
	p.Tags = map[string]int{"pci": 20, "env:legacy": -20}
	p.Criticality["critical"], p.Exposure["isolated"] = MaxMultiplier, 0
	p.Priorities = Priorities{P1: 100, P2: 2, P3: 1}
	if err := p.Validate(); err != nil {
		t.Errorf("limits: %v", err)
	}
}

func TestMultiplierJSON(t *testing.T) {
	t.Parallel()
	for in, want := range map[string]int{"1.25": 125, "1.5": 150, "1": 100, "0": 0, "2.00": 200, "0.05": 5} {
		var m Multiplier
		if err := json.Unmarshal([]byte(in), &m); err != nil || int(m) != want {
			t.Errorf("%s: got %d, %v; want %d", in, m, err, want)
		}
	}
	for _, in := range []string{"1.255", "-1", "1e2", `"1.25"`, ".5", "1."} {
		var m Multiplier
		if err := json.Unmarshal([]byte(in), &m); err == nil {
			t.Errorf("%s: accepted as %d", in, m)
		}
	}
	for v, want := range map[Multiplier]string{125: "1.25", 150: "1.5", 100: "1", 5: "0.05", 0: "0"} {
		if b, err := json.Marshal(v); err != nil || string(b) != want {
			t.Errorf("%d: marshaled %s, want %s", v, b, want)
		}
	}
}

func TestDecode(t *testing.T) {
	t.Parallel()
	p, err := Decode(nil)
	if err != nil || p.KEV != DefaultPolicy().KEV {
		t.Fatalf("empty: %+v, %v", p, err)
	}
	def := DefaultPolicy()
	def.Tags["pci"] = 10
	b, err := json.Marshal(def)
	if err != nil {
		t.Fatal(err)
	}
	got, err := Decode(b)
	if err != nil || got.Tags["pci"] != 10 || got.Criticality["critical"] != 125 || got.EPSS.FullAt != 50 {
		t.Fatalf("round trip: %+v, %v", got, err)
	}
	if _, err := Decode([]byte(`{"kev": 30, "surprise": 1}`)); err == nil {
		t.Error("unknown field accepted")
	}
}

func TestCompute(t *testing.T) {
	t.Parallel()
	p := DefaultPolicy()
	p.Tags = map[string]int{"pci": 10, "crown-jewel": 15, "env:legacy": -5}
	for name, tc := range map[string]struct {
		in    Inputs
		score int
	}{
		// (70 + 30) × 1.25 × 1.25 × 1 = 156.25, limited to 100.
		"kev on the internet": {Inputs{Severity: severity.Critical, KEV: true, EPSSBand: 90, Criticality: "critical", Exposure: "internet_facing", Environment: "production"}, 100},
		"plain high":          {Inputs{Severity: severity.High, EPSSBand: -1, Criticality: "medium", Exposure: "internal", Environment: "production"}, 50},
		// (30 + 25 × 0.25 / 0.5) × 0.7 = 29.75.
		"epss below full": {Inputs{Severity: severity.Medium, EPSSBand: 25, Criticality: "medium", Exposure: "internal", Environment: "development"}, 30},
		// (10 + 25) × 0.8 × 0.7 × 0.7 = 13.72.
		"epss above full": {Inputs{Severity: severity.Low, EPSSBand: 90, Criticality: "low", Exposure: "isolated", Environment: "test"}, 14},
		// 0 + 25 × 0.01 / 0.5 = 0.5: rounded half up.
		"half rounds up": {Inputs{Severity: severity.Info, EPSSBand: 1, Criticality: "medium", Exposure: "internal", Environment: "production"}, 1},
		// 50 + 10 + 15 (duplicates once) = 75 → tags limited to +20: 70.
		"tags limited": {Inputs{Severity: severity.High, EPSSBand: -1, Criticality: "medium", Exposure: "internal", Environment: "production", Tags: []string{"pci", "crown-jewel", "pci", "other"}}, 70},
		// 0 − 5 below 0.
		"not below zero": {Inputs{Severity: severity.Info, EPSSBand: -1, Criticality: "medium", Exposure: "internal", Environment: "production", Tags: []string{"env:legacy"}}, 0},
		// Unknown context values multiply by 1; unknown severity counts as unknown (50).
		"unknown values": {Inputs{Severity: "bogus", EPSSBand: -1, Criticality: "inherit", Exposure: "x", Environment: "y"}, 50},
	} {
		if got := p.Compute(&tc.in); got.Score != tc.score {
			t.Errorf("%s: score %d, want %d (%+v)", name, got.Score, tc.score, got)
		}
	}
	b := p.Compute(&Inputs{Severity: severity.High, EPSSBand: 25, Criticality: "high", Exposure: "internal", Environment: "production", Tags: []string{"pci", "env:legacy"}})
	if b.ThreatSource != ThreatEPSS || b.Threat != 1250 || b.Criticality != 110 || b.TagTotal != 5 || len(b.Tags) != 2 || b.Tags[0].Tag != "env:legacy" {
		t.Errorf("breakdown: %+v", b)
	}
}

func TestPriorities(t *testing.T) {
	t.Parallel()
	pr := DefaultPolicy().Priorities
	for score, want := range map[int]Priority{100: 1, 80: 1, 79: 2, 60: 2, 59: 3, 35: 3, 34: 4, 0: 4} {
		if got := pr.PriorityOf(score); got != want {
			t.Errorf("PriorityOf(%d) = %v, want %v", score, got, want)
		}
	}
	for p, want := range map[Priority][2]int{1: {80, 100}, 2: {60, 79}, 3: {35, 59}, 4: {0, 34}} {
		if lo, hi := pr.Range(p); lo != want[0] || hi != want[1] {
			t.Errorf("Range(%v) = %d..%d, want %v", p, lo, hi, want)
		}
	}
	for s, want := range map[string]Priority{"p1": 1, "p4": 4} {
		if got, ok := ParsePriority(s); !ok || got != want {
			t.Errorf("ParsePriority(%q) = %v, %v", s, got, ok)
		}
	}
	for _, s := range []string{"p0", "p5", "P1", "1", ""} {
		if _, ok := ParsePriority(s); ok {
			t.Errorf("ParsePriority(%q) accepted", s)
		}
	}
}

func TestScoreSQLTags(t *testing.T) {
	t.Parallel()
	p := DefaultPolicy()
	q := p.scoreSQL(map[int64]int{7: 10, 3: -5})
	for _, want := range []string{"t.id IN (3, 7)", "WHEN 3 THEN -5 WHEN 7 THEN 10", "LEAST(20, GREATEST(-20,"} {
		if !strings.Contains(q, want) {
			t.Errorf("score SQL lacks %q:\n%s", want, q)
		}
	}
}
