package parser

import (
	"bytes"
	"context"
	"errors"
	"io"
	"slices"
	"strings"
	"testing"
	"unicode/utf16"
	"unicode/utf8"

	"github.com/synt0x-lab/triagex/internal/severity"
)

// fakeParser emits the findings it is given after reading all input, so tests can
// check what Run does around a parser.
type fakeParser struct {
	findings []Finding
	report   Report
	panicMsg any
	// input receives what the parser read.
	input *[]byte
}

func (fakeParser) Format() Format { return "fake" }

func (p fakeParser) Parse(_ context.Context, r io.Reader, emit func(Finding) error) (Report, error) {
	data, err := io.ReadAll(r)
	if err != nil {
		return Report{}, err
	}
	if p.input != nil {
		*p.input = data
	}
	if p.panicMsg != nil {
		panic(p.panicMsg)
	}
	for i := range p.findings {
		if err := emit(p.findings[i]); err != nil {
			return Report{}, err
		}
	}
	return p.report, nil
}

func valid() Finding {
	return Finding{
		Tool: "T", Kind: KindWeakness, Title: "t", Severity: severity.Low,
		SeveritySource: severity.SourceParser, Identity: Identity{Components: []string{"a.go"}},
	}
}

func run(t *testing.T, p Parser, in []byte) ([]Finding, Report, error) {
	t.Helper()
	var got []Finding
	rep, err := Run(context.Background(), p, bytes.NewReader(in), func(f Finding) error {
		got = append(got, f)
		return nil
	})
	return got, rep, err
}

func TestRunDecodesText(t *testing.T) {
	t.Parallel()
	text := `{"ä":"✓"}`
	utf16le := []byte{0xFF, 0xFE}
	for _, u := range utf16.Encode([]rune(text)) {
		utf16le = append(utf16le, byte(u), byte(u>>8))
	}
	utf16be := []byte{0xFE, 0xFF}
	for _, u := range utf16.Encode([]rune(text)) {
		utf16be = append(utf16be, byte(u>>8), byte(u))
	}
	tests := map[string][]byte{
		"utf-8":                                 []byte(text),
		"utf-8 with BOM":                        append([]byte{0xEF, 0xBB, 0xBF}, text...),
		"utf-16le (PowerShell 5.1 redirection)": utf16le,
		"utf-16be":                              utf16be,
	}
	for name, in := range tests {
		var got []byte
		if _, _, err := run(t, fakeParser{input: &got}, in); err != nil || string(got) != text {
			t.Errorf("%s: parser read %q, %v; want %q", name, got, err, text)
		}
	}
}

func TestRunNormalizesFindings(t *testing.T) {
	t.Parallel()
	f := valid()
	f.Kind = KindSecret
	f.Title = "  multi\nline\ttitle  "
	f.Description = strings.Repeat("ü", MaxDescriptionLength) // 2 bytes per rune
	f.RuleID = "bad\xffutf8\x00"
	f.References = []string{"https://a", "", "https://a", "https://b"}
	f.CWEs = []int{79, 0, -1, 79, 89}
	f.Location = Location{Path: "a.go", StartLine: 5, EndLine: 2, Snippet: "password=hunter2"}
	f.Identity = Identity{ToolFingerprint: "lineHash:of-the-secret", Components: []string{"a.go", "line:5"}}
	got, rep, err := run(t, fakeParser{findings: []Finding{f}}, nil)
	if err != nil {
		t.Fatal(err)
	}
	g := got[0]
	switch {
	case g.Title != "multi line title":
		t.Errorf("title = %q", g.Title)
	case len(g.Description) > MaxDescriptionLength || !utf8.ValidString(g.Description):
		t.Errorf("description not truncated at a rune boundary: %d bytes", len(g.Description))
	case g.RuleID != "bad�utf8":
		t.Errorf("rule ID = %q", g.RuleID)
	case !slices.Equal(g.References, []string{"https://a", "https://b"}):
		t.Errorf("references = %v", g.References)
	case !slices.Equal(g.CWEs, []int{79, 89}):
		t.Errorf("CWEs = %v", g.CWEs)
	case g.Location.EndLine != 5:
		t.Errorf("end line = %d", g.Location.EndLine)
	case g.Location.Snippet != "":
		t.Error("secret snippet was kept")
	case g.Identity.ToolFingerprint != "":
		t.Error("tool fingerprint of a secret was kept")
	}
	if len(rep.Targets) != 1 {
		t.Errorf("a report always has a target: %+v", rep.Targets)
	}
}

// TestRunNormalizesFixState: the fix state follows the fixed versions, and only
// vulnerabilities have one.
func TestRunNormalizesFixState(t *testing.T) {
	t.Parallel()
	for _, tt := range []struct {
		kind  Kind
		state FixState
		fixed []string
		want  FixState
	}{
		{KindVulnerability, FixNone, []string{"1.2.3"}, FixAvailable},
		{KindVulnerability, "", []string{"1.2.3"}, FixAvailable},
		{KindVulnerability, FixAvailable, nil, FixUnknown},
		{KindVulnerability, FixAvailable, []string{" ", ""}, FixUnknown},
		{KindVulnerability, FixNone, nil, FixNone},
		{KindVulnerability, "", nil, FixUnknown},
		{KindVulnerability, "bogus", nil, FixUnknown},
		{KindWeakness, FixAvailable, []string{"1.2.3"}, ""},
		{KindSecret, FixNone, nil, ""},
	} {
		f := valid()
		f.Kind = tt.kind
		if tt.kind == KindVulnerability {
			f.VulnerabilityIDs = []string{"CVE-2026-1"}
		}
		f.Location.FixState, f.Location.FixedVersions = tt.state, tt.fixed
		got, _, err := run(t, fakeParser{findings: []Finding{f}}, nil)
		if err != nil {
			t.Fatal(err)
		}
		if g := got[0].Location.FixState; g != tt.want {
			t.Errorf("%s %q %v: fix state %q, want %q", tt.kind, tt.state, tt.fixed, g, tt.want)
		}
	}
}

func TestRunRejectsParserBugs(t *testing.T) {
	t.Parallel()
	mutate := map[string]func(*Finding){
		"no title":       func(f *Finding) { f.Title = " " },
		"bad kind":       func(f *Finding) { f.Kind = "bug" },
		"bad severity":   func(f *Finding) { f.Severity = "severe" },
		"no source":      func(f *Finding) { f.SeveritySource = "" },
		"no tool":        func(f *Finding) { f.Tool = "" },
		"no identity":    func(f *Finding) { f.Identity = Identity{} },
		"bad confidence": func(f *Finding) { f.Confidence = "certain" },
		"unknown target": func(f *Finding) { f.Target = 1 },
	}
	for name, m := range mutate {
		f := valid()
		m(&f)
		_, _, err := run(t, fakeParser{findings: []Finding{f}}, nil)
		var pe *Error
		if !errors.As(err, &pe) || pe.Code != CodeParserFailure || IsReportError(err) {
			t.Errorf("%s: error = %v, want a parser failure", name, err)
		}
	}
}

func TestRunRecoversPanics(t *testing.T) {
	t.Parallel()
	var nilMap map[string]int
	tests := map[string]struct {
		value any
		want  string
	}{
		"runtime error": {func() (v any) {
			defer func() { v = recover() }()
			nilMap["x"]++ // assignment to entry in nil map
			return nil
		}(), "assignment to entry in nil map"},
		"arbitrary value": {"secret content", "parser panicked"},
	}
	for name, tt := range tests {
		_, _, err := run(t, fakeParser{panicMsg: tt.value}, nil)
		var pe *Error
		if !errors.As(err, &pe) || pe.Code != CodeParserFailure || !strings.Contains(pe.Detail, tt.want) {
			t.Errorf("%s: error = %v", name, err)
		}
		if strings.Contains(err.Error(), "secret content") {
			t.Errorf("%s: panic value leaked into the error", name)
		}
	}
}

func TestRunStopsOnEmitErrorAndCancel(t *testing.T) {
	t.Parallel()
	p := fakeParser{findings: []Finding{valid(), valid()}}
	stop := errors.New("limit reached")
	n := 0
	_, err := Run(context.Background(), p, strings.NewReader(""), func(Finding) error {
		n++
		return stop
	})
	if !errors.Is(err, stop) || n != 1 {
		t.Errorf("emit error: %v after %d findings", err, n)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := Run(ctx, p, strings.NewReader(""), func(Finding) error { return nil }); !errors.Is(err, context.Canceled) {
		t.Errorf("canceled context: %v", err)
	}
}

func TestRegistry(t *testing.T) {
	t.Parallel()
	r := NewRegistry(fakeParser{})
	if p, ok := r.Lookup("fake"); !ok || p.Format() != "fake" {
		t.Error("lookup failed")
	}
	if _, ok := r.Lookup("sarif"); ok {
		t.Error("unregistered format found")
	}
	if !slices.Equal(r.Formats(), []Format{"fake"}) {
		t.Errorf("formats = %v", r.Formats())
	}
	defer func() {
		if recover() == nil {
			t.Error("duplicate format did not panic")
		}
	}()
	NewRegistry(fakeParser{}, fakeParser{})
}

func TestVulnerabilityIDs(t *testing.T) {
	t.Parallel()
	got := VulnerabilityIDs("GHSA-G3HV-75WG-M249", "cve-2026-118764", "CVE-2026-118764", "not-an-id", "GO-2026-5932", "", "RUSTSEC-2024-0001")
	want := []string{"CVE-2026-118764", "GHSA-g3hv-75wg-m249", "GO-2026-5932", "RUSTSEC-2024-0001"}
	if !slices.Equal(got, want) {
		t.Errorf("VulnerabilityIDs = %v, want %v", got, want)
	}
	for _, s := range []string{"CVE-24-1", "GHSA-xxxx", "gosec", "DS002", "CVE-2024-1"} {
		if IsVulnerabilityID(s) {
			t.Errorf("IsVulnerabilityID(%q) = true", s)
		}
	}
}

func TestParseCWE(t *testing.T) {
	t.Parallel()
	tests := map[string]int{
		"CWE-79":                        79,
		"cwe-079":                       79,
		"external/cwe/cwe-089":          89,
		"CWE-22: Improper Limitation":   22,
		"CWE_798":                       798,
		"OWASP-A03:2021 - Injection":    0,
		"security":                      0,
		"CWE-":                          0,
		"notcwe-79":                     0,
		"CWE-0":                         0,
		"See CWE-352 for details, too.": 352,
	}
	for in, want := range tests {
		got, ok := ParseCWE(in)
		if got != want || ok != (want > 0) {
			t.Errorf("ParseCWE(%q) = %d, %v; want %d", in, got, ok, want)
		}
	}
}

func TestPackageKey(t *testing.T) {
	t.Parallel()
	tests := []struct{ purl, eco, name, want string }{
		{"pkg:npm/%40acme/utils@1.2.3?arch=x#sub", "", "", "pkg:npm/%40acme/utils"},
		{"pkg:apk/alpine/musl@1.1.22-r3?arch=x86_64&distro=3.10.9", "alpine", "musl", "pkg:apk/alpine/musl"},
		{"PKG:Golang/github.com/acme/lib@v1.0.0", "", "", "pkg:golang/github.com/acme/lib"},
		{"pkg:golang/github.com/acme/lib", "", "", "pkg:golang/github.com/acme/lib"},
		{"", "Debian", "libssl1.1", "debian/libssl1.1"},
		{"", "", "left-pad", "left-pad"},
	}
	for _, tt := range tests {
		if got := PackageKey(tt.purl, tt.eco, tt.name); got != tt.want {
			t.Errorf("PackageKey(%q, %q, %q) = %q, want %q", tt.purl, tt.eco, tt.name, got, tt.want)
		}
	}
}

func TestHelpers(t *testing.T) {
	t.Parallel()
	if HashText("a  b\n\tc") != HashText("a b c") || HashText("a") == HashText("b") || len(HashText("x")) != 32 {
		t.Error("HashText must ignore whitespace differences only")
	}
	if got := CodeComponents("a.go", "", 0); !slices.Equal(got, []string{"a.go"}) {
		t.Errorf("CodeComponents without line = %v", got)
	}
	for in, want := range map[string]string{`src\app\x.go`: "src/app/x.go", "./a//b/": "a/b", "../x": "../x", " ": ""} {
		if got := CleanPath(in); got != want {
			t.Errorf("CleanPath(%q) = %q, want %q", in, got, want)
		}
	}
	if got := SplitVersions("1.2.3, 2.0.1 || 3.0"); !slices.Equal(got, []string{"1.2.3", "2.0.1", "3.0"}) {
		t.Errorf("SplitVersions = %v", got)
	}
	if FirstLine("\n  \n  first \nsecond") != "first" {
		t.Error("FirstLine")
	}
}
