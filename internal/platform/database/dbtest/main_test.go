package dbtest

import (
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"os"
	"path"
	"slices"
	"strconv"
	"strings"
	"testing"
	"testing/fstest"
)

const importPath = "github.com/synt0x-lab/triagex/internal/platform/database/dbtest"

// packagesWithoutMain returns the directories of root with a test file that imports
// dbtest and no TestMain that calls dbtest.Main, and the number of packages using dbtest.
func packagesWithoutMain(t *testing.T, root fs.FS) (missing []string, users int) {
	t.Helper()
	hasMain := map[string]bool{} // by directory, for those that import dbtest
	err := fs.WalkDir(root, ".", func(name string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			if base := d.Name(); base == "node_modules" || base == "testdata" || (name != "." && strings.HasPrefix(base, ".")) {
				return fs.SkipDir
			}
			return nil
		}
		if !strings.HasSuffix(name, "_test.go") {
			return nil
		}
		src, err := fs.ReadFile(root, name)
		if err != nil {
			return err
		}
		file, err := parser.ParseFile(token.NewFileSet(), name, src, parser.SkipObjectResolution)
		if err != nil {
			return err
		}
		imports := slices.ContainsFunc(file.Imports, func(i *ast.ImportSpec) bool {
			p, err := strconv.Unquote(i.Path.Value)
			return err == nil && p == importPath
		})
		if imports {
			dir := path.Dir(name)
			hasMain[dir] = hasMain[dir] || slices.ContainsFunc(file.Decls, callsMain)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	for dir, ok := range hasMain {
		if !ok {
			missing = append(missing, dir)
		}
	}
	slices.Sort(missing)
	return missing, len(hasMain)
}

// callsMain reports whether decl is a TestMain whose body calls dbtest.Main.
func callsMain(decl ast.Decl) bool {
	fn, ok := decl.(*ast.FuncDecl)
	if !ok || fn.Recv != nil || fn.Name.Name != "TestMain" || fn.Body == nil {
		return false
	}
	return slices.ContainsFunc(fn.Body.List, func(s ast.Stmt) bool {
		expr, ok := s.(*ast.ExprStmt)
		if !ok {
			return false
		}
		call, ok := expr.X.(*ast.CallExpr)
		if !ok {
			return false
		}
		sel, ok := call.Fun.(*ast.SelectorExpr)
		if !ok {
			return false
		}
		pkg, ok := sel.X.(*ast.Ident)
		return ok && pkg.Name == "dbtest" && sel.Sel.Name == "Main"
	})
}

// TestEveryPackageStopsItsServer: a package that uses dbtest without calling dbtest.Main
// would keep its MySQL server in memory until the whole test run ends.
func TestEveryPackageStopsItsServer(t *testing.T) {
	t.Parallel()
	missing, users := packagesWithoutMain(t, os.DirFS("../../../.."))
	if users == 0 {
		t.Fatal("no package uses dbtest: the check looks in the wrong place")
	}
	for _, dir := range missing {
		t.Errorf("%s uses dbtest but has no `func TestMain(m *testing.M) { dbtest.Main(m) }`", dir)
	}

	// Planted violations.
	uses := "package a\nimport \"" + importPath + "\"\n"
	missing, _ = packagesWithoutMain(t, fstest.MapFS{
		"good/a_test.go":    {Data: []byte(uses + "var _ = dbtest.Open")},
		"good/main_test.go": {Data: []byte(uses + "func TestMain(m *testing.M) { dbtest.Main(m) }")},
		"none/a_test.go":    {Data: []byte(uses + "var _ = dbtest.Open")},
		"other/a_test.go":   {Data: []byte(uses + "func TestMain(m *testing.M) { m.Run() }")},
		"unused/a_test.go":  {Data: []byte("package a")},
	})
	if want := []string{"none", "other"}; !slices.Equal(missing, want) {
		t.Errorf("planted violations: missing %v, want %v", missing, want)
	}
}
