//go:build integration

package importer_test

import (
	"bytes"
	"fmt"
	"strings"
	"testing"

	"github.com/synt0x-lab/triagex/internal/authz"
	"github.com/synt0x-lab/triagex/internal/catalog"
	"github.com/synt0x-lab/triagex/internal/component"
	"github.com/synt0x-lab/triagex/internal/importer"
	"github.com/synt0x-lab/triagex/internal/importer/parser"
)

// The components of SBOMs.

// cdx returns a CycloneDX SBOM of tool listing npm packages "name@version"; the
// first is a direct dependency of the root, the others transitive, and with vuln a
// vulnerability of the first.
func cdx(tool string, vuln bool, packages ...string) []byte {
	var comps, deps []string
	for i, p := range packages {
		name, version, _ := strings.Cut(p, "@")
		comps = append(comps, fmt.Sprintf(`{"bom-ref":"c%d","type":"library","name":%q,"version":%q,"purl":"pkg:npm/%s@%s"}`, i, name, version, name, version))
		if i > 0 {
			deps = append(deps, fmt.Sprintf(`"c%d"`, i))
		}
	}
	doc := `{"bomFormat":"CycloneDX","specVersion":"1.6","metadata":{"tools":{"components":[{"name":"` + tool + `","version":"1.0"}]},` +
		`"component":{"bom-ref":"root","type":"application","name":"shop"}},"components":[` + strings.Join(comps, ",") + `],` +
		`"dependencies":[{"ref":"root","dependsOn":["c0"]},{"ref":"c0","dependsOn":[` + strings.Join(deps, ",") + `]}]`
	if vuln {
		doc += `,"vulnerabilities":[{"id":"CVE-2026-0001","ratings":[{"severity":"high"}],"affects":[{"ref":"c0"}]}]`
	}
	return []byte(doc + `}`)
}

func spdxDoc(packages ...string) []byte {
	var pkgs []string
	for i, p := range packages {
		name, version, _ := strings.Cut(p, "@")
		pkgs = append(pkgs, fmt.Sprintf(`{"SPDXID":"SPDXRef-%d","name":%q,"versionInfo":%q,"externalRefs":[{"referenceCategory":"PACKAGE-MANAGER","referenceType":"purl","referenceLocator":"pkg:npm/%s@%s"}]}`,
			i, name, version, name, version))
	}
	return []byte(`{"spdxVersion":"SPDX-2.3","creationInfo":{"creators":["Tool: syft-1.18.1"]},"packages":[` + strings.Join(pkgs, ",") + `]}`)
}

// versionComponents returns the version's components as "tool name@version dependency".
func versionComponents(t *testing.T, e *env, versionID int64) []string {
	t.Helper()
	rows, err := e.db.QueryContext(t.Context(), `SELECT vc.tool, c.name, vc.component_version, vc.dependency
		FROM version_components vc JOIN components c ON c.id = vc.component_id WHERE vc.version_id = ? ORDER BY 1, 2, 3`, versionID)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	var out []string
	for rows.Next() {
		var tool, name, version, dep string
		if err := rows.Scan(&tool, &name, &version, &dep); err != nil {
			t.Fatal(err)
		}
		out = append(out, fmt.Sprintf("%s %s@%s %s", tool, name, version, dep))
	}
	if err := rows.Err(); err != nil {
		t.Fatal(err)
	}
	return out
}

func (e *env) uploadPartial(t *testing.T, target importer.Target, format parser.Format, data []byte) importer.Scan {
	t.Helper()
	up, err := e.svc.PrepareUpload(t.Context(), importer.UploadRequest{Product: "app", Format: format, Target: target, CloseMissing: new(false)})
	if err != nil {
		t.Fatal(err)
	}
	scan, err := up.Store(t.Context(), bytes.NewReader(data))
	if err != nil {
		t.Fatal(err)
	}
	return scan
}

func TestImportComponentsReplacePerScope(t *testing.T) {
	t.Parallel()
	e := setup(t, importer.Limits{})
	repo := importer.Target{AssetType: catalog.AssetRepository, Asset: "https://github.com/acme/shop", Version: "main"}

	step := func(name string, s importer.Scan, want component.Counts, components ...string) importer.Scan {
		t.Helper()
		s = e.wait(t, s.ID)
		if s.Status != importer.StatusSucceeded {
			t.Fatalf("%s: %s %s %s", name, s.Status, s.ErrorCode, s.ErrorMessage)
		}
		if s.Stats.Components == nil || *s.Stats.Components != want {
			t.Errorf("%s: components = %+v, want %+v", name, s.Stats.Components, want)
		}
		if got := versionComponents(t, e, s.Version.ID); strings.Join(got, "; ") != strings.Join(components, "; ") {
			t.Errorf("%s: version components\n got %q\nwant %q", name, got, components)
		}
		return s
	}

	first := step("first", e.uploadTo(t, repo, parser.FormatCycloneDX, cdx("syft", true, "express@4.17.1", "qs@6.7.0")),
		component.Counts{Reported: 2, Added: 2},
		"syft express@4.17.1 direct", "syft qs@6.7.0 transitive")
	if first.Stats.Findings != 1 || first.Stats.Changes == nil || first.Stats.Changes.New != 1 {
		t.Errorf("first: the vulnerability of the SBOM is not a finding: %+v", first.Stats)
	}
	// The next SBOM of the tool replaces the scope's components; the finding it no
	// longer reports is mitigated as usual.
	second := step("second", e.uploadTo(t, repo, parser.FormatCycloneDX, cdx("syft", false, "express@4.18.0", "qs@6.7.0", "qs@6.7.0", "body-parser@1.20.0")),
		component.Counts{Reported: 3, Added: 2, Removed: 1},
		"syft body-parser@1.20.0 transitive", "syft express@4.18.0 direct", "syft qs@6.7.0 transitive")
	if second.Stats.Changes == nil || second.Stats.Changes.Mitigated != 1 {
		t.Errorf("second: changes = %+v", second.Stats.Changes)
	}
	// Another format is another scope: both are kept.
	step("spdx", e.uploadTo(t, repo, parser.FormatSPDX, spdxDoc("lodash@4.17.21")),
		component.Counts{Reported: 1, Added: 1},
		"syft body-parser@1.20.0 transitive", "syft express@4.18.0 direct", "syft lodash@4.17.21 unknown", "syft qs@6.7.0 transitive")
	// Another tool of the same format too.
	step("cdxgen", e.uploadTo(t, repo, parser.FormatCycloneDX, cdx("cdxgen", false, "express@4.18.0")),
		component.Counts{Reported: 1, Added: 1},
		"cdxgen express@4.18.0 direct", "syft body-parser@1.20.0 transitive", "syft express@4.18.0 direct", "syft lodash@4.17.21 unknown", "syft qs@6.7.0 transitive")
	// A partial scan adds and updates, and removes nothing.
	step("partial", e.uploadPartial(t, repo, parser.FormatCycloneDX, cdx("cdxgen", false, "helmet@7.0.0")),
		component.Counts{Reported: 1, Added: 1},
		"cdxgen express@4.18.0 direct", "cdxgen helmet@7.0.0 direct", "syft body-parser@1.20.0 transitive", "syft express@4.18.0 direct", "syft lodash@4.17.21 unknown", "syft qs@6.7.0 transitive")

	// The component view: express is in one version, in two scopes.
	svc := component.NewService(component.Options{DB: e.db, Authorizer: authz.System{}, Catalog: e.catalog})
	page, err := svc.Search(t.Context(), component.SearchOptions{Q: "pkg:NPM/expr"})
	if err != nil {
		t.Fatal(err)
	}
	if len(page.Items) != 1 || page.Items[0].Name != "express" || page.Items[0].Versions != 1 || page.Items[0].Products != 1 || page.Items[0].ComponentVersions != 1 {
		t.Fatalf("search = %+v", page.Items)
	}
	c, err := svc.Get(t.Context(), page.Items[0].ID, false)
	if err != nil || len(c.Versions) != 1 || c.Versions[0] != (component.VersionCount{Version: "4.18.0", Versions: 1}) {
		t.Errorf("component = %+v, %v", c, err)
	}
	containers, err := svc.Containers(t.Context(), c.ID, component.ContainerOptions{ComponentVersion: "4.18.0"})
	if err != nil || len(containers.Items) != 2 || containers.Items[0].Version.Name != "main" || containers.Items[0].ProductSlug != "app" {
		t.Errorf("containers = %+v, %v", containers.Items, err)
	}
	if page, err := svc.Search(t.Context(), component.SearchOptions{Q: "x"}); err == nil {
		t.Errorf("a one-character search = %+v, want a validation error", page)
	}
}

// TestImportComponentsSuperseded: an older SBOM processed after a newer one of the
// same scope changes nothing.
func TestImportComponentsSuperseded(t *testing.T) {
	t.Parallel()
	e := setupStopped(t, importer.Limits{})
	repo := importer.Target{AssetType: catalog.AssetRepository, Asset: "https://github.com/acme/shop", Version: "main"}
	older := e.uploadTo(t, repo, parser.FormatCycloneDX, cdx("syft", false, "old@1.0.0"))
	newer := e.uploadTo(t, repo, parser.FormatCycloneDX, cdx("syft", false, "new@1.0.0"))
	if _, err := e.db.ExecContext(t.Context(), `UPDATE jobs o JOIN jobs n ON JSON_EXTRACT(n.payload, '$.scan_id') = ?
		SET o.run_at = n.run_at + INTERVAL 1 SECOND WHERE JSON_EXTRACT(o.payload, '$.scan_id') = ?`, newer.ID, older.ID); err != nil {
		t.Fatal(err)
	}
	e.runner.Start(t.Context())
	if s := e.wait(t, newer.ID); s.Status != importer.StatusSucceeded {
		t.Fatalf("newer = %+v", s)
	}
	s := e.wait(t, older.ID)
	if s.Status != importer.StatusSuperseded || s.Stats.Components != nil {
		t.Fatalf("older = %s %+v", s.Status, s.Stats.Components)
	}
	if got := versionComponents(t, e, e.wait(t, newer.ID).Version.ID); len(got) != 1 || got[0] != "syft new@1.0.0 direct" {
		t.Errorf("components = %q", got)
	}
}

// TestImportTooManyComponents: an SBOM over the limit fails with a clear reason.
func TestImportTooManyComponents(t *testing.T) {
	t.Parallel()
	e := setup(t, importer.Limits{})
	var b strings.Builder
	b.WriteString(`{"bomFormat":"CycloneDX","specVersion":"1.6","components":[`)
	for i := range parser.MaxInventoryItems + 1 {
		if i > 0 {
			b.WriteByte(',')
		}
		fmt.Fprintf(&b, `{"type":"library","name":"p%d","version":"1"}`, i)
	}
	b.WriteString(`]}`)
	repo := importer.Target{AssetType: catalog.AssetRepository, Asset: "https://github.com/acme/shop", Version: "main"}
	s := e.wait(t, e.uploadTo(t, repo, parser.FormatCycloneDX, []byte(b.String())).ID)
	if s.Status != importer.StatusFailed || s.ErrorCode != string(parser.CodeTooManyComponents) {
		t.Errorf("scan = %s %s %s", s.Status, s.ErrorCode, s.ErrorMessage)
	}
}
