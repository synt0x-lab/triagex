package component

import (
	"testing"

	"github.com/synt0x-lab/triagex/internal/importer/parser"
)

func TestAddMergesDuplicates(t *testing.T) {
	t.Parallel()
	imp, err := BeginImport(nil, ImportParams{ScanID: 1, ProductID: 1, AssetID: 1, VersionID: 1, Format: parser.FormatCycloneDX, Tool: "syft"})
	if err != nil {
		t.Fatal(err)
	}
	// The same package and version at two paths of an image: transitive at one,
	// direct at the other; licenses only at the second.
	imp.Add(&parser.Component{Name: "qs", Version: "6.7.0", PackageURL: "pkg:npm/qs@6.7.0?file=a", Dependency: parser.DependencyTransitive})
	imp.Add(&parser.Component{Name: "qs", Version: "6.7.0", PackageURL: "pkg:npm/qs@6.7.0?file=b", Dependency: parser.DependencyDirect, Licenses: "MIT"})
	imp.Add(&parser.Component{Name: "qs", Version: "6.7.0", PackageURL: "pkg:npm/qs@6.7.0", Dependency: parser.DependencyUnknown})
	// Without a package URL it is another package (name:qs).
	imp.Add(&parser.Component{Name: "qs", Version: "6.7.0", Dependency: parser.DependencyDirect})
	// Another version is another component.
	imp.Add(&parser.Component{Name: "qs", Version: "6.8.0", PackageURL: "pkg:npm/qs@6.8.0", Dependency: parser.DependencyUnknown})
	if len(imp.items) != 3 {
		t.Fatalf("items = %d, want 3", len(imp.items))
	}
	got := imp.items[itemKey{key: "pkg:npm/qs", version: "6.7.0"}]
	if got == nil || got.Dependency != parser.DependencyDirect || got.Licenses != "MIT" || got.PackageURL != "pkg:npm/qs@6.7.0?file=a" {
		t.Errorf("merged = %+v", got)
	}
}

func TestBeginImportNeedsEverything(t *testing.T) {
	t.Parallel()
	if _, err := BeginImport(nil, ImportParams{ScanID: 1, ProductID: 1, AssetID: 1, VersionID: 1, Format: parser.FormatSPDX}); err == nil {
		t.Error("an import without tool was started")
	}
}

func TestNames(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct{ purl, name, catalog, short string }{
		{"pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1", "log4j-core", "org.apache.logging.log4j/log4j-core", "log4j-core"},
		{"pkg:npm/%40acme/utils@1.0", "utils", "@acme/utils", "utils"},
		{"", "openssl", "openssl", "openssl"},
	} {
		c := parser.Component{Name: tc.name, PackageURL: tc.purl}
		if got := catalogName(&c); got != tc.catalog {
			t.Errorf("catalogName(%q) = %q, want %q", tc.purl, got, tc.catalog)
		}
		if got := shortName(catalogName(&c)); got != tc.short {
			t.Errorf("shortName = %q, want %q", got, tc.short)
		}
	}
}

func TestLikePrefix(t *testing.T) {
	t.Parallel()
	if got := likePrefix(`a_b%c\d`); got != `a\_b\%c\\d%` {
		t.Errorf("likePrefix = %q", got)
	}
}
