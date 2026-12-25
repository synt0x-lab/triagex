package cyclonedx_test

import (
	"errors"
	"fmt"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/synt0x-lab/triagex/internal/catalog"
	"github.com/synt0x-lab/triagex/internal/importer/parser"
	"github.com/synt0x-lab/triagex/internal/importer/parser/cyclonedx"
	"github.com/synt0x-lab/triagex/internal/importer/parser/parsertest"
	"github.com/synt0x-lab/triagex/internal/severity"
)

func TestGolden(t *testing.T) {
	parsertest.Golden(t, cyclonedx.Parser{})
}

func FuzzParse(f *testing.F) {
	parsertest.Fuzz(f, cyclonedx.Parser{})
}

func parse(t *testing.T, doc string) parsertest.Output {
	t.Helper()
	return parsertest.MustParse(t, cyclonedx.Parser{}, []byte(doc))
}

func parseErr(t *testing.T, doc string) *parser.Error {
	t.Helper()
	_, err := parsertest.Parse(t, cyclonedx.Parser{}, []byte(doc))
	var pe *parser.Error
	if !errors.As(err, &pe) {
		t.Fatalf("err = %v, want *parser.Error", err)
	}
	return pe
}

// trivyImage is shaped like "trivy image --format cyclonedx --scanners vuln" of an
// Alpine image with one vulnerable package (CycloneDX 1.6, tools as an object).
const trivyImage = `{
  "$schema": "http://cyclonedx.org/schema/bom-1.6.schema.json",
  "bomFormat": "CycloneDX", "specVersion": "1.6", "version": 1,
  "metadata": {
    "tools": {"components": [{"type": "application", "group": "aquasecurity", "name": "trivy", "version": "0.76.2"}]},
    "component": {"bom-ref": "root", "type": "container", "name": "ghcr.io/acme/shop:1.4.2",
      "purl": "pkg:oci/shop@sha256%3Aabc?repository_url=ghcr.io%2Facme%2Fshop"}
  },
  "components": [
    {"bom-ref": "os", "type": "operating-system", "name": "alpine", "version": "3.10.9"},
    {"bom-ref": "pkg:apk/alpine/apk-tools@2.10.6-r0?arch=x86_64&distro=3.10.9", "type": "library",
     "name": "apk-tools", "version": "2.10.6-r0", "purl": "pkg:apk/alpine/apk-tools@2.10.6-r0?arch=x86_64&distro=3.10.9",
     "licenses": [{"license": {"id": "GPL-2.0-only"}}]},
    {"bom-ref": "pkg:apk/alpine/musl@1.1.22-r4?arch=x86_64&distro=3.10.9", "type": "library",
     "name": "musl", "version": "1.1.22-r4", "purl": "pkg:apk/alpine/musl@1.1.22-r4?arch=x86_64&distro=3.10.9",
     "licenses": [{"expression": "MIT"}]},
    {"bom-ref": "app", "type": "application", "name": "app/package-lock.json", "components": [
      {"bom-ref": "pkg:npm/%40acme/utils@1.2.0", "type": "library", "group": "@acme", "name": "utils", "version": "1.2.0",
       "purl": "pkg:npm/%40acme/utils@1.2.0"},
      {"bom-ref": "pkg:npm/lodash@4.17.15", "type": "library", "name": "lodash", "version": "4.17.15", "purl": "pkg:npm/lodash@4.17.15"},
      {"bom-ref": "loose", "type": "library", "name": "vendored-thing"}
    ]}
  ],
  "dependencies": [
    {"ref": "root", "dependsOn": ["os", "app"]},
    {"ref": "os", "dependsOn": ["pkg:apk/alpine/apk-tools@2.10.6-r0?arch=x86_64&distro=3.10.9", "pkg:apk/alpine/musl@1.1.22-r4?arch=x86_64&distro=3.10.9"]},
    {"ref": "pkg:apk/alpine/apk-tools@2.10.6-r0?arch=x86_64&distro=3.10.9", "dependsOn": ["pkg:apk/alpine/musl@1.1.22-r4?arch=x86_64&distro=3.10.9"]},
    {"ref": "app", "dependsOn": ["pkg:npm/%40acme/utils@1.2.0"]},
    {"ref": "pkg:npm/%40acme/utils@1.2.0", "dependsOn": ["pkg:npm/lodash@4.17.15"]}
  ],
  "vulnerabilities": [
    {"id": "CVE-2021-36159", "source": {"name": "alpine", "url": "https://secdb.alpinelinux.org/"},
     "references": [{"id": "GHSA-xxxx-xxxx-xxxx", "source": {"name": "ghsa"}}],
     "ratings": [
       {"source": {"name": "nvd"}, "score": 9.1, "severity": "critical", "method": "CVSSv31", "vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:H"},
       {"source": {"name": "alpine"}, "severity": "high"}
     ],
     "cwes": [125], "description": "libfetch before 2021-07-26 ...", "recommendation": "Upgrade apk-tools to version 2.10.7-r0",
     "advisories": [{"url": "https://avd.aquasec.com/nvd/cve-2021-36159"}],
     "affects": [{"ref": "pkg:apk/alpine/apk-tools@2.10.6-r0?arch=x86_64&distro=3.10.9", "versions": [{"version": "2.10.6-r0", "status": "affected"}]}]},
    {"id": "GHSA-p6mc-m468-83gw", "ratings": [{"source": {"name": "ghsa"}, "score": 7.4, "method": "CVSSv31", "vector": "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:N"}],
     "analysis": {"state": "not_affected", "justification": "code_not_reachable", "detail": "zipObjectDeep is never called"},
     "affects": [{"ref": "pkg:npm/lodash@4.17.15"}, {"ref": "pkg:npm/lodash@4.17.15"}]}
  ]
}`

func TestTrivyImage(t *testing.T) {
	t.Parallel()
	out := parse(t, trivyImage)
	if want := []parser.Tool{{Name: "trivy", Version: "0.76.2"}}; !reflect.DeepEqual(out.Report.Tools, want) {
		t.Errorf("tools = %v", out.Report.Tools)
	}
	want := parser.Target{AssetType: catalog.AssetContainerImage, Identifier: "ghcr.io/acme/shop:1.4.2", Version: "1.4.2", VersionKind: catalog.VersionRelease}
	if out.Report.Targets[0] != want {
		t.Errorf("target = %+v", out.Report.Targets[0])
	}
	if out.Report.Skipped[parser.SkipNotAPackage] != 1 {
		t.Errorf("skipped = %v, want the application file as not_a_package", out.Report.Skipped)
	}
	got := map[string]parser.Component{}
	for _, c := range out.Components {
		got[c.Name] = c
	}
	for name, dep := range map[string]parser.Dependency{
		"alpine": parser.DependencyDirect, "apk-tools": parser.DependencyDirect, "musl": parser.DependencyDirect,
		"@acme/utils": parser.DependencyDirect, "lodash": parser.DependencyTransitive, "vendored-thing": parser.DependencyUnknown,
	} {
		if c, ok := got[name]; !ok || c.Dependency != dep {
			t.Errorf("component %s = %+v, want dependency %s", name, c, dep)
		}
	}
	if len(out.Components) != 6 {
		t.Errorf("got %d components, want 6 (no application, no root)", len(out.Components))
	}
	if c := got["@acme/utils"]; c.Ecosystem != "npm" || c.Key() != "pkg:npm/%40acme/utils" || c.Version != "1.2.0" {
		t.Errorf("scoped npm package = %+v, key %s", c, c.Key())
	}
	if got["apk-tools"].Licenses != "GPL-2.0-only" || got["musl"].Licenses != "MIT" {
		t.Errorf("licenses = %q, %q", got["apk-tools"].Licenses, got["musl"].Licenses)
	}
	if c := got["alpine"]; c.Key() != "name:alpine" || c.Version != "3.10.9" {
		t.Errorf("operating system = %+v", c)
	}

	if len(out.Findings) != 2 {
		t.Fatalf("got %d findings, want 2 (a duplicate affects entry counts once)", len(out.Findings))
	}
	f := out.Findings[0]
	if f.Tool != "trivy" || f.Kind != parser.KindVulnerability || f.RuleID != "CVE-2021-36159" || f.Title != "CVE-2021-36159 in apk-tools" {
		t.Errorf("finding = %+v", f)
	}
	if f.Severity != severity.High || f.SeveritySource != severity.SourceParser || f.ToolSeverity != "high" {
		t.Errorf("severity = %s/%s/%s, want the vulnerability source's (alpine) high", f.Severity, f.SeveritySource, f.ToolSeverity)
	}
	if f.CVSS == nil || f.CVSS.Score != 9.1 || f.CVSS.Version != "3.1" {
		t.Errorf("cvss = %+v", f.CVSS)
	}
	if !slices.Equal(f.VulnerabilityIDs, []string{"CVE-2021-36159", "GHSA-xxxx-xxxx-xxxx"}) {
		t.Errorf("ids = %v", f.VulnerabilityIDs)
	}
	if f.Location.PackageURL == "" || f.Location.InstalledVersion != "2.10.6-r0" || f.Location.FixState != parser.FixUnknown {
		t.Errorf("location = %+v", f.Location)
	}
	if !slices.Equal(f.CWEs, []int{125}) || f.Remediation == "" || len(f.References) != 2 {
		t.Errorf("cwes %v, remediation %q, references %v", f.CWEs, f.Remediation, f.References)
	}
	if !slices.Equal(f.Identity.Components, []string{"pkg:apk/alpine/apk-tools"}) {
		t.Errorf("identity = %v, want the package without version", f.Identity.Components)
	}
	g := out.Findings[1]
	if g.Severity != severity.High || g.SeveritySource != severity.SourceCVSS {
		t.Errorf("severity without a rating = %s/%s, want high from the CVSS score", g.Severity, g.SeveritySource)
	}
	if !strings.Contains(g.Description, "Analysis in the SBOM (not applied): not_affected, code_not_reachable: zipObjectDeep is never called") {
		t.Errorf("description = %q, want the VEX analysis shown", g.Description)
	}
}

func TestToolsArrayAndRepository(t *testing.T) {
	t.Parallel()
	out := parse(t, `{"bomFormat": "CycloneDX", "specVersion": "1.4",
		"metadata": {"tools": [{"vendor": "CycloneDX", "name": "cyclonedx-gomod", "version": "1.9.0"}],
			"component": {"bom-ref": "r", "type": "application", "name": "shop",
				"externalReferences": [{"type": "website", "url": "https://acme.example"}, {"type": "vcs", "url": "https://github.com/acme/shop"}]}},
		"components": [{"type": "library", "name": "golang.org/x/text", "version": "v0.3.5", "purl": "pkg:golang/golang.org/x/text@v0.3.5"}]}`)
	if out.Report.Tools[0].Name != "cyclonedx-gomod" {
		t.Errorf("tool = %+v", out.Report.Tools)
	}
	if tg := out.Report.Targets[0]; tg.AssetType != catalog.AssetRepository || tg.Identifier != "https://github.com/acme/shop" || tg.Version != "" {
		t.Errorf("target = %+v", tg)
	}
	if len(out.Components) != 1 || out.Components[0].Dependency != parser.DependencyUnknown {
		t.Errorf("components = %+v, want one of unknown dependency (no graph)", out.Components)
	}
}

func TestNoToolNoTarget(t *testing.T) {
	t.Parallel()
	out := parse(t, `{"bomFormat": "CycloneDX", "specVersion": "1.7", "components": []}`)
	if out.Report.Tools[0].Name != "CycloneDX" || out.Report.Targets[0] != (parser.Target{}) {
		t.Errorf("report = %+v", out.Report)
	}
}

func TestRootListedAsComponent(t *testing.T) {
	t.Parallel()
	out := parse(t, `{"bomFormat": "CycloneDX", "specVersion": "1.5",
		"metadata": {"component": {"bom-ref": "pkg:npm/shop@1.0.0", "type": "application", "name": "shop"}},
		"components": [{"bom-ref": "pkg:npm/shop@1.0.0", "type": "library", "name": "shop", "purl": "pkg:npm/shop@1.0.0"},
			{"bom-ref": "pkg:npm/a@1", "type": "library", "name": "a", "purl": "pkg:npm/a@1"}],
		"dependencies": [{"ref": "pkg:npm/shop@1.0.0", "dependsOn": ["pkg:npm/a@1"]}]}`)
	if len(out.Components) != 1 || out.Components[0].Name != "a" || out.Components[0].Dependency != parser.DependencyDirect {
		t.Errorf("components = %+v, want only a (direct)", out.Components)
	}
}

func TestInvalidDocuments(t *testing.T) {
	t.Parallel()
	for name, tc := range map[string]struct {
		doc  string
		code parser.ErrorCode
	}{
		"not cyclonedx":       {`{"SchemaVersion": 2}`, parser.CodeInvalidReport},
		"old version":         {`{"bomFormat": "CycloneDX", "specVersion": "1.3"}`, parser.CodeUnsupportedReport},
		"future version":      {`{"bomFormat": "CycloneDX", "specVersion": "2.0"}`, parser.CodeUnsupportedReport},
		"nameless component":  {`{"bomFormat": "CycloneDX", "specVersion": "1.6", "components": [{"type": "library"}]}`, parser.CodeInvalidReport},
		"vulnerability no id": {`{"bomFormat": "CycloneDX", "specVersion": "1.6", "vulnerabilities": [{"ratings": []}]}`, parser.CodeInvalidReport},
		"not json":            {`<bom/>`, parser.CodeInvalidJSON},
		"too deep": {`{"bomFormat": "CycloneDX", "specVersion": "1.6", "components": [` +
			strings.Repeat(`{"name": "x", "type": "library", "components": [`, 40) + strings.Repeat(`]}`, 40) + `]}`, parser.CodeInvalidReport},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			if pe := parseErr(t, tc.doc); pe.Code != tc.code {
				t.Errorf("code = %s (%v), want %s", pe.Code, pe, tc.code)
			}
		})
	}
}

func TestTooManyComponents(t *testing.T) {
	t.Parallel()
	var b strings.Builder
	b.WriteString(`{"bomFormat": "CycloneDX", "specVersion": "1.6", "components": [`)
	for i := range parser.MaxInventoryItems + 1 {
		if i > 0 {
			b.WriteByte(',')
		}
		fmt.Fprintf(&b, `{"type":"library","name":"p%d"}`, i)
	}
	b.WriteString(`]}`)
	if pe := parseErr(t, b.String()); pe.Code != parser.CodeTooManyComponents {
		t.Errorf("code = %s, want too_many_components", pe.Code)
	}
}

func TestParseWithoutComponents(t *testing.T) {
	t.Parallel()
	// Parse (not ParseInventory) returns the findings only.
	n := 0
	if _, err := parser.Run(t.Context(), cyclonedx.Parser{}, strings.NewReader(trivyImage), func(parser.Finding) error { n++; return nil }); err != nil || n != 2 {
		t.Errorf("Run: %d findings, %v", n, err)
	}
}
