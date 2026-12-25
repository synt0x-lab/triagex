package spdx_test

import (
	"errors"
	"os"
	"testing"

	"github.com/synt0x-lab/triagex/internal/catalog"
	"github.com/synt0x-lab/triagex/internal/importer/parser"
	"github.com/synt0x-lab/triagex/internal/importer/parser/parsertest"
	"github.com/synt0x-lab/triagex/internal/importer/parser/spdx"
)

func TestGolden(t *testing.T) {
	parsertest.Golden(t, spdx.Parser{})
}

func FuzzParse(f *testing.F) {
	parsertest.Fuzz(f, spdx.Parser{})
}

func parse(t *testing.T, doc string) parsertest.Output {
	t.Helper()
	return parsertest.MustParse(t, spdx.Parser{}, []byte(doc))
}

func components(out parsertest.Output) map[string]parser.Component {
	m := map[string]parser.Component{}
	for _, c := range out.Components {
		m[c.Name] = c
	}
	return m
}

func parseFile(t *testing.T, name string) parsertest.Output {
	t.Helper()
	b, err := os.ReadFile("testdata/reports/" + name)
	if err != nil {
		t.Fatal(err)
	}
	return parse(t, string(b))
}

// TestRealImagesAgree: Syft and Trivy describe the same image (TriageX's own) in
// different graphs. Both must name the same asset and place its packages alike: the
// Debian packages and the Go modules of the binary are direct, the main module has no
// version.
func TestRealImagesAgree(t *testing.T) {
	t.Parallel()
	want := parser.Target{AssetType: catalog.AssetContainerImage, Identifier: "triagex:dev", Version: "dev", VersionKind: catalog.VersionRelease}
	for _, name := range []string{"syft-1.57.2-image-triagex.spdx.json", "trivy-0.76.2-image-triagex.spdx.json"} {
		out := parseFile(t, name)
		if got := out.Report.Targets[0]; got != want {
			t.Errorf("%s: target = %+v, want %+v", name, got, want)
		}
		got := components(out)
		for _, pkg := range []string{"base-files", "ca-certificates", "github.com/spf13/cobra", "github.com/go-sql-driver/mysql", "github.com/synt0x-lab/triagex"} {
			if c, ok := got[pkg]; !ok || c.Dependency != parser.DependencyDirect {
				t.Errorf("%s: %s = %+v, want direct", name, pkg, c)
			}
		}
		if c := got["github.com/synt0x-lab/triagex"]; c.Version != "" {
			t.Errorf("%s: main module version %q, want none", name, c.Version)
		}
	}
	// Syft draws one dependency between Debian packages; Trivy none.
	if c := components(parseFile(t, "syft-1.57.2-image-triagex.spdx.json"))["tzdata"]; c.Dependency != parser.DependencyTransitive {
		t.Errorf("syft: tzdata = %+v, want transitive (a dependency of tzdata-legacy)", c)
	}
}

// TestTrivyFilesystem: a lock file's grouping holds the direct dependencies, even one
// that another package also depends on; the dependencies of those are transitive. The
// main module of go.mod depends on every module, indirect ones included, so all Go
// modules are direct: the document does not tell them apart.
func TestTrivyFilesystem(t *testing.T) {
	t.Parallel()
	out := parseFile(t, "trivy-0.76.2-fs-triagex.spdx.json")
	if out.Report.Targets[0] != (parser.Target{}) || out.Report.Skipped[parser.SkipNotAPackage] != 3 {
		t.Errorf("target %+v, skipped %v; want none (a local path), the directory and two lock files skipped", out.Report.Targets[0], out.Report.Skipped)
	}
	got := components(out)
	for name, want := range map[string]parser.Dependency{
		"@types/react": parser.DependencyDirect, "react": parser.DependencyDirect, "csstype": parser.DependencyTransitive,
		"scheduler": parser.DependencyTransitive, "github.com/spf13/pflag": parser.DependencyDirect,
	} {
		if c := got[name]; c.Dependency != want {
			t.Errorf("%s = %+v, want %s", name, c, want)
		}
	}
}

// syftImage is shaped like "syft alpine:3.10 -o spdx-json": the image contains its
// packages, which depend on each other through DEPENDENCY_OF.
const syftImage = `{
  "spdxVersion": "SPDX-2.3", "SPDXID": "SPDXRef-DOCUMENT", "name": "alpine",
  "creationInfo": {"creators": ["Organization: Anchore, Inc", "Tool: syft-1.18.1"], "created": "2026-12-08T09:00:00Z"},
  "packages": [
    {"SPDXID": "SPDXRef-DocumentRoot-Image-alpine", "name": "alpine", "versionInfo": "sha256:abc",
     "primaryPackagePurpose": "CONTAINER", "downloadLocation": "NOASSERTION",
     "externalRefs": [{"referenceCategory": "PACKAGE-MANAGER", "referenceType": "purl",
       "referenceLocator": "pkg:oci/alpine@sha256%3Aabc?arch=amd64&repository_url=index.docker.io%2Flibrary%2Falpine&tag=3.10"}]},
    {"SPDXID": "SPDXRef-Package-apk-musl", "name": "musl", "versionInfo": "1.1.22-r4", "licenseConcluded": "NOASSERTION",
     "licenseDeclared": "MIT", "primaryPackagePurpose": "LIBRARY",
     "externalRefs": [{"referenceCategory": "SECURITY", "referenceType": "cpe23Type", "referenceLocator": "cpe:2.3:a:musl:musl:1.1.22-r4:*:*:*:*:*:*:*"},
       {"referenceCategory": "PACKAGE_MANAGER", "referenceType": "purl", "referenceLocator": "pkg:apk/alpine/musl@1.1.22-r4?arch=x86_64&distro=alpine-3.10.9"}]},
    {"SPDXID": "SPDXRef-Package-apk-apk-tools", "name": "apk-tools", "versionInfo": "2.10.6-r0", "licenseConcluded": "GPL-2.0-only",
     "primaryPackagePurpose": "LIBRARY",
     "externalRefs": [{"referenceCategory": "PACKAGE-MANAGER", "referenceType": "purl", "referenceLocator": "pkg:apk/alpine/apk-tools@2.10.6-r0?arch=x86_64"}]},
    {"SPDXID": "SPDXRef-File-lib", "name": "/lib/apk/db/installed", "primaryPackagePurpose": "FILE"}
  ],
  "relationships": [
    {"spdxElementId": "SPDXRef-DOCUMENT", "relationshipType": "DESCRIBES", "relatedSpdxElement": "SPDXRef-DocumentRoot-Image-alpine"},
    {"spdxElementId": "SPDXRef-DocumentRoot-Image-alpine", "relationshipType": "CONTAINS", "relatedSpdxElement": "SPDXRef-Package-apk-musl"},
    {"spdxElementId": "SPDXRef-DocumentRoot-Image-alpine", "relationshipType": "CONTAINS", "relatedSpdxElement": "SPDXRef-Package-apk-apk-tools"},
    {"spdxElementId": "SPDXRef-Package-apk-musl", "relationshipType": "DEPENDENCY_OF", "relatedSpdxElement": "SPDXRef-Package-apk-apk-tools"}
  ]
}`

func TestSyftImage(t *testing.T) {
	t.Parallel()
	out := parse(t, syftImage)
	if tl := out.Report.Tools[0]; tl.Name != "syft" || tl.Version != "1.18.1" {
		t.Errorf("tool = %+v", tl)
	}
	want := parser.Target{AssetType: catalog.AssetContainerImage, Identifier: "index.docker.io/library/alpine:3.10", Version: "3.10", VersionKind: catalog.VersionRelease}
	if out.Report.Targets[0] != want {
		t.Errorf("target = %+v", out.Report.Targets[0])
	}
	if len(out.Findings) != 0 {
		t.Errorf("findings = %v", out.Findings)
	}
	got := components(out)
	if len(got) != 2 || out.Report.Skipped[parser.SkipNotAPackage] != 1 {
		t.Fatalf("components = %+v, skipped %v; want musl and apk-tools, the file skipped", out.Components, out.Report.Skipped)
	}
	if c := got["musl"]; c.Dependency != parser.DependencyTransitive || c.Licenses != "MIT" || c.Ecosystem != "apk" || c.Key() != "pkg:apk/alpine/musl" {
		t.Errorf("musl = %+v", c)
	}
	if c := got["apk-tools"]; c.Dependency != parser.DependencyDirect || c.Licenses != "GPL-2.0-only" {
		t.Errorf("apk-tools = %+v, want direct: held by the image, no package depends on it", c)
	}
}

// trivyRepo is shaped like "trivy repo --format spdx-json": the repository depends on
// an application (the lock file), which depends on the packages (SPDX 2.2, no
// purposes; documentDescribes).
const trivyRepo = `{
  "spdxVersion": "SPDX-2.2", "SPDXID": "SPDXRef-DOCUMENT",
  "creationInfo": {"creators": ["Tool: trivy-0.76.2", "Organization: aquasecurity"]},
  "documentDescribes": ["SPDXRef-Repository-1"],
  "packages": [
    {"SPDXID": "SPDXRef-Repository-1", "name": "https://github.com/acme/shop", "downloadLocation": "git+https://github.com/acme/shop"},
    {"SPDXID": "SPDXRef-Application-2", "name": "package-lock.json", "primaryPackagePurpose": "APPLICATION"},
    {"SPDXID": "SPDXRef-Package-3", "name": "express", "versionInfo": "4.17.1",
     "externalRefs": [{"referenceCategory": "PACKAGE-MANAGER", "referenceType": "purl", "referenceLocator": "pkg:npm/express@4.17.1"}]},
    {"SPDXID": "SPDXRef-Package-4", "name": "qs", "versionInfo": "6.7.0",
     "externalRefs": [{"referenceCategory": "PACKAGE-MANAGER", "referenceType": "purl", "referenceLocator": "pkg:npm/qs@6.7.0"}]},
    {"SPDXID": "SPDXRef-Package-5", "name": "left-alone", "versionInfo": "NOASSERTION", "licenseConcluded": "NONE"}
  ],
  "relationships": [
    {"spdxElementId": "SPDXRef-Repository-1", "relationshipType": "CONTAINS", "relatedSpdxElement": "SPDXRef-Application-2"},
    {"spdxElementId": "SPDXRef-Application-2", "relationshipType": "DEPENDS_ON", "relatedSpdxElement": "SPDXRef-Package-3"},
    {"spdxElementId": "SPDXRef-Package-3", "relationshipType": "DEPENDS_ON", "relatedSpdxElement": "SPDXRef-Package-4"}
  ]
}`

func TestTrivyRepository(t *testing.T) {
	t.Parallel()
	out := parse(t, trivyRepo)
	if tl := out.Report.Tools[0]; tl.Name != "trivy" || tl.Version != "0.76.2" {
		t.Errorf("tool = %+v", tl)
	}
	if tg := out.Report.Targets[0]; tg.AssetType != catalog.AssetRepository || tg.Identifier != "https://github.com/acme/shop" {
		t.Errorf("target = %+v", tg)
	}
	got := components(out)
	if len(got) != 3 {
		t.Fatalf("components = %+v, want express, qs and left-alone", out.Components)
	}
	if got["express"].Dependency != parser.DependencyDirect || got["qs"].Dependency != parser.DependencyTransitive {
		t.Errorf("express %s, qs %s; want direct, transitive", got["express"].Dependency, got["qs"].Dependency)
	}
	if c := got["left-alone"]; c.Version != "" || c.Licenses != "" || c.Key() != "name:left-alone" || c.Dependency != parser.DependencyUnknown {
		t.Errorf("left-alone = %+v", c)
	}
}

func TestToolWithoutVersion(t *testing.T) {
	t.Parallel()
	out := parse(t, `{"spdxVersion": "SPDX-2.3", "creationInfo": {"creators": ["Tool: GitHub.com-Dependency-Graph"]}, "packages": []}`)
	if tl := out.Report.Tools[0]; tl.Name != "GitHub.com-Dependency-Graph" || tl.Version != "" {
		t.Errorf("tool = %+v", tl)
	}
	out = parse(t, `{"spdxVersion": "SPDX-2.3"}`)
	if tl := out.Report.Tools[0]; tl.Name != "SPDX" || out.Report.Targets[0] != (parser.Target{}) {
		t.Errorf("report = %+v", out.Report)
	}
}

func TestInvalidDocuments(t *testing.T) {
	t.Parallel()
	for name, tc := range map[string]struct {
		doc  string
		code parser.ErrorCode
	}{
		"not spdx":      {`{"bomFormat": "CycloneDX"}`, parser.CodeInvalidReport},
		"spdx 2.1":      {`{"spdxVersion": "SPDX-2.1"}`, parser.CodeUnsupportedReport},
		"spdx 3":        {`{"spdxVersion": "SPDX-3.0"}`, parser.CodeUnsupportedReport},
		"no SPDXID":     {`{"spdxVersion": "SPDX-2.3", "packages": [{"name": "x"}]}`, parser.CodeInvalidReport},
		"no name":       {`{"spdxVersion": "SPDX-2.3", "packages": [{"SPDXID": "SPDXRef-1"}]}`, parser.CodeInvalidReport},
		"tag-value":     {`SPDXVersion: SPDX-2.3`, parser.CodeInvalidJSON},
		"packages null": {`{"spdxVersion": "SPDX-2.3", "packages": {"x": 1}}`, parser.CodeInvalidReport},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			_, err := parsertest.Parse(t, spdx.Parser{}, []byte(tc.doc))
			var pe *parser.Error
			if !errors.As(err, &pe) || pe.Code != tc.code {
				t.Errorf("err = %v, want %s", err, tc.code)
			}
		})
	}
}

// TestReversedRelationships: DESCRIBED_BY and CONTAINED_BY are DESCRIBES and CONTAINS
// written from the other side.
func TestReversedRelationships(t *testing.T) {
	t.Parallel()
	out := parse(t, `{
  "spdxVersion": "SPDX-2.3", "SPDXID": "SPDXRef-DOCUMENT",
  "creationInfo": {"creators": ["Tool: example-1.0"]},
  "packages": [
    {"SPDXID": "SPDXRef-root", "name": "shop", "primaryPackagePurpose": "APPLICATION", "downloadLocation": "https://github.com/acme/shop"},
    {"SPDXID": "SPDXRef-lock", "name": "package-lock.json", "primaryPackagePurpose": "APPLICATION"},
    {"SPDXID": "SPDXRef-a", "name": "a", "versionInfo": "1.0.0", "primaryPackagePurpose": "LIBRARY"},
    {"SPDXID": "SPDXRef-b", "name": "b", "versionInfo": "2.0.0", "primaryPackagePurpose": "LIBRARY"}
  ],
  "relationships": [
    {"spdxElementId": "SPDXRef-root", "relationshipType": "DESCRIBED_BY", "relatedSpdxElement": "SPDXRef-DOCUMENT"},
    {"spdxElementId": "SPDXRef-lock", "relationshipType": "CONTAINED_BY", "relatedSpdxElement": "SPDXRef-root"},
    {"spdxElementId": "SPDXRef-a", "relationshipType": "CONTAINED_BY", "relatedSpdxElement": "SPDXRef-lock"},
    {"spdxElementId": "SPDXRef-a", "relationshipType": "DEPENDS_ON", "relatedSpdxElement": "SPDXRef-b"}
  ]
}`)
	want := parser.Target{AssetType: catalog.AssetRepository, Identifier: "https://github.com/acme/shop"}
	if out.Report.Targets[0] != want {
		t.Errorf("target = %+v, want %+v (the package described by the document)", out.Report.Targets[0], want)
	}
	got := components(out)
	if len(got) != 2 || got["a"].Dependency != parser.DependencyDirect || got["b"].Dependency != parser.DependencyTransitive {
		t.Errorf("components = %+v, want a direct (held by the lock file the root holds), b transitive", got)
	}
}
