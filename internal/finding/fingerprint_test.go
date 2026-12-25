package finding

import (
	"bytes"
	"context"
	"database/sql"
	"strings"
	"testing"

	"github.com/synt0x-lab/triagex/internal/importer/parser"
	"github.com/synt0x-lab/triagex/internal/severity"
)

func sampleFinding() *parser.Finding {
	return &parser.Finding{
		Tool:     "Trivy",
		Kind:     parser.KindVulnerability,
		RuleID:   "CVE-2024-3094",
		Identity: parser.Identity{Components: []string{"usr/lib/liblzma.so", "pkg:deb/debian/xz-utils"}},
	}
}

func TestFingerprintIsStableAndDistinguishesEveryField(t *testing.T) {
	t.Parallel()
	base := Fingerprint(parser.FormatTrivy, sampleFinding())
	if len(base) != 32 {
		t.Fatalf("fingerprint length = %d, want 32", len(base))
	}
	if again := Fingerprint(parser.FormatTrivy, sampleFinding()); !bytes.Equal(base, again) {
		t.Fatal("fingerprint is not deterministic")
	}

	tests := map[string]struct {
		format parser.Format
		change func(*parser.Finding)
	}{
		"format": {format: parser.FormatSARIF},
		"tool":   {change: func(f *parser.Finding) { f.Tool = "Grype" }},
		"kind":   {change: func(f *parser.Finding) { f.Kind = parser.KindWeakness }},
		"rule":   {change: func(f *parser.Finding) { f.RuleID = "CVE-2024-0001" }},
		"component": {change: func(f *parser.Finding) {
			f.Identity.Components[1] = "pkg:deb/debian/xz"
		}},
		// Length prefixes keep ["ab", "c"] and ["a", "bc"] apart.
		"component boundary": {change: func(f *parser.Finding) {
			f.Identity.Components = []string{"usr/lib/liblzma.sopkg:deb/debian/xz-utils"}
		}},
		"tool fingerprint": {change: func(f *parser.Finding) { f.Identity.ToolFingerprint = "primaryLocationLineHash:abc" }},
		// A tool fingerprint that equals a component is not a component.
		"tool fingerprint vs component": {change: func(f *parser.Finding) {
			f.Identity = parser.Identity{ToolFingerprint: "usr/lib/liblzma.so"}
		}},
	}
	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			f := sampleFinding()
			if tt.change != nil {
				tt.change(f)
			}
			format := tt.format
			if format == "" {
				format = parser.FormatTrivy
			}
			if bytes.Equal(Fingerprint(format, f), base) {
				t.Errorf("changing the %s does not change the fingerprint", name)
			}
		})
	}
}

func TestFingerprintIgnoresDescriptiveFields(t *testing.T) {
	t.Parallel()
	base := Fingerprint(parser.FormatTrivy, sampleFinding())
	f := sampleFinding()
	f.Title = "another title"
	f.Severity = severity.Critical
	f.Location.InstalledVersion = "5.6.1"
	f.Description = "changed"
	if !bytes.Equal(Fingerprint(parser.FormatTrivy, f), base) {
		t.Error("descriptive fields change the fingerprint")
	}
}

func TestToolFingerprintReplacesComponents(t *testing.T) {
	t.Parallel()
	a, b := sampleFinding(), sampleFinding()
	a.Identity.ToolFingerprint = "primaryLocationLineHash:abc"
	b.Identity = parser.Identity{ToolFingerprint: "primaryLocationLineHash:abc", Components: []string{"moved.go"}}
	if !bytes.Equal(Fingerprint(parser.FormatSARIF, a), Fingerprint(parser.FormatSARIF, b)) {
		t.Error("components change the fingerprint although the tool provides one")
	}
}

func TestCorrelate(t *testing.T) {
	t.Parallel()
	vuln := func(ids []string, loc parser.Location) *parser.Finding {
		return &parser.Finding{Kind: parser.KindVulnerability, VulnerabilityIDs: ids, Location: loc}
	}
	tests := []struct {
		name string
		f    *parser.Finding
		want Correlation
		ok   bool
	}{
		{
			name: "purl without version",
			f:    vuln([]string{"CVE-2024-3094", "GHSA-x"}, parser.Location{PackageURL: "pkg:deb/debian/xz-utils@5.6.0?arch=amd64", PackageName: "xz-utils"}),
			want: Correlation{VulnerabilityID: "CVE-2024-3094", Package: "pkg:deb/debian/xz-utils"},
			ok:   true,
		},
		{
			name: "package name only",
			f:    vuln([]string{"GHSA-x"}, parser.Location{PackageName: "lodash"}),
			want: Correlation{VulnerabilityID: "GHSA-x", Package: "name:lodash"},
			ok:   true,
		},
		{name: "no package", f: vuln([]string{"CVE-2024-3094"}, parser.Location{Path: "go.sum"})},
		{
			name: "license",
			f:    &parser.Finding{Kind: parser.KindLicense, Identity: parser.Identity{Components: []string{"license", "GPL-3.0-only", "pkg:npm/foo"}}},
			want: Correlation{License: "GPL-3.0-only", Package: "pkg:npm/foo"},
			ok:   true,
		},
		{
			name: "license without package",
			f:    &parser.Finding{Kind: parser.KindLicense, Identity: parser.Identity{Components: []string{"license", "GPL-3.0-only", ""}}},
		},
		{name: "no vulnerability id", f: vuln(nil, parser.Location{PackageName: "lodash"})},
		{
			name: "other kind",
			f: &parser.Finding{
				Kind: parser.KindMisconfiguration, VulnerabilityIDs: []string{"CVE-2024-3094"},
				Location: parser.Location{PackageName: "lodash"},
			},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			got, ok := Correlate(tt.f)
			if ok != tt.ok || got != tt.want {
				t.Errorf("Correlate() = %+v, %v; want %+v, %v", got, ok, tt.want, tt.ok)
			}
		})
	}
}

func TestCorrelationKeyIsIndependentOfTheTool(t *testing.T) {
	t.Parallel()
	trivy := &parser.Finding{
		Tool: "Trivy", Kind: parser.KindVulnerability, RuleID: "CVE-2024-3094",
		VulnerabilityIDs: []string{"CVE-2024-3094"},
		Location:         parser.Location{PackageURL: "pkg:deb/debian/xz-utils@5.6.0"},
	}
	grype := &parser.Finding{
		Tool: "Grype", Kind: parser.KindVulnerability, RuleID: "GHSA-rxwq-x6h5-x525",
		VulnerabilityIDs: []string{"CVE-2024-3094", "GHSA-rxwq-x6h5-x525"},
		Location:         parser.Location{PackageURL: "pkg:deb/debian/xz-utils@5.6.1"},
	}
	a, _ := Correlate(trivy)
	b, _ := Correlate(grype)
	if !bytes.Equal(a.key(), b.key()) {
		t.Errorf("correlation keys differ: %+v vs %+v", a, b)
	}
	if bytes.Equal(a.key(), Fingerprint(parser.FormatTrivy, trivy)) {
		t.Error("correlation key equals a fingerprint")
	}
	other := Correlation{VulnerabilityID: a.VulnerabilityID, Package: "pkg:deb/debian/xz"}
	if bytes.Equal(a.key(), other.key()) {
		t.Error("different packages share a correlation key")
	}
}

func TestResolveSeverity(t *testing.T) {
	t.Parallel()
	parserRating := func(l severity.Level) rating { return rating{level: l, source: severity.SourceParser} }
	cvssRating := func(l severity.Level) rating { return rating{level: l, source: severity.SourceCVSS} }
	tests := []struct {
		name       string
		ratings    []rating
		wantLevel  severity.Level
		wantSource severity.Source
	}{
		{"none", nil, severity.Unknown, severity.SourceParser},
		{"single", []rating{parserRating(severity.High)}, severity.High, severity.SourceParser},
		{"highest wins", []rating{parserRating(severity.Low), parserRating(severity.High)}, severity.High, severity.SourceParser},
		{"rating beats unknown", []rating{parserRating(severity.Unknown), parserRating(severity.Low)}, severity.Low, severity.SourceParser},
		{"single cvss wins", []rating{parserRating(severity.Critical), cvssRating(severity.Medium)}, severity.Medium, severity.SourceCVSS},
		{
			"several cvss: highest",
			[]rating{cvssRating(severity.Medium), cvssRating(severity.High), parserRating(severity.Low)},
			severity.High, severity.SourceCVSS,
		},
		{
			"several cvss beaten by parser",
			[]rating{cvssRating(severity.Medium), cvssRating(severity.Low), parserRating(severity.Critical)},
			severity.Critical, severity.SourceParser,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			level, source := resolveSeverity(tt.ratings)
			if level != tt.wantLevel || source != tt.wantSource {
				t.Errorf("resolveSeverity() = %s, %s; want %s, %s", level, source, tt.wantLevel, tt.wantSource)
			}
		})
	}
}

// recorder captures the statement of insertRows.
type recorder struct {
	query string
	args  []any
}

func (r *recorder) ExecContext(_ context.Context, query string, args ...any) (sql.Result, error) {
	r.query, r.args = query, args
	return nil, nil
}

func TestInsertRows(t *testing.T) {
	t.Parallel()
	var r recorder
	err := insertRows(t.Context(), &r, "t", []string{"a", "b"}, []any{1, 2, 3, 4}, "AS new ON DUPLICATE KEY UPDATE "+updateIfNewer("t", "b"))
	if err != nil {
		t.Fatal(err)
	}
	want := "INSERT INTO t (a, b) VALUES (?,?),(?,?) AS new ON DUPLICATE KEY UPDATE " +
		"b = IF(new.last_seen_at >= t.last_seen_at, new.b, t.b)"
	if r.query != want || len(r.args) != 4 {
		t.Errorf("query = %q (%d args)\nwant    %q", r.query, len(r.args), want)
	}

	r = recorder{}
	if err := insertRows(t.Context(), &r, "t", []string{"a"}, nil, ""); err != nil || r.query != "" {
		t.Errorf("no rows: err = %v, query = %q", err, r.query)
	}
	if err := insertRows(t.Context(), &r, "t", []string{"a", "b"}, []any{1, 2, 3}, ""); err == nil ||
		!strings.Contains(err.Error(), "3 values for 2 columns") {
		t.Errorf("uneven values: err = %v", err)
	}
}

func TestPlaceholders(t *testing.T) {
	t.Parallel()
	if got := pairs(3); got != "(?,?),(?,?),(?,?)" {
		t.Errorf("pairs(3) = %q", got)
	}
	if got := list(3); got != "?,?,?" {
		t.Errorf("list(3) = %q", got)
	}
}

// TestLicenseCorrelationKey: license findings of one package and license are one
// finding whichever tool lists the package, and never collide with vulnerabilities.
func TestLicenseCorrelationKey(t *testing.T) {
	t.Parallel()
	a := Correlation{License: "GPL-3.0-only", Package: "pkg:npm/foo"}
	if bytes.Equal(a.key(), (Correlation{License: "MIT", Package: "pkg:npm/foo"}).key()) ||
		bytes.Equal(a.key(), (Correlation{License: "GPL-3.0-only", Package: "pkg:npm/bar"}).key()) ||
		bytes.Equal(a.key(), (Correlation{VulnerabilityID: "GPL-3.0-only", Package: "pkg:npm/foo"}).key()) {
		t.Error("license correlation keys collide")
	}
}
