package assign

import (
	"errors"
	"fmt"
	"strings"
	"testing"
)

func TestPatternMatch(t *testing.T) {
	cases := []struct {
		pattern string
		match   []string
		noMatch []string
	}{
		// No slash: any depth, a file or a directory with everything below it.
		{"*.js", []string{"a.js", "src/a.js", "src/lib/a.js", "x.js/inner.txt"}, []string{"a.jsx", "src/a.ts"}},
		{"docs", []string{"docs", "docs/a.md", "src/docs/a.md", "a/b/docs"}, []string{"docsx/a.md", "mydocs/a"}},
		{"Makefile", []string{"Makefile", "tools/Makefile"}, []string{"makefile", "Makefile.in"}},
		// Trailing slash: directories only.
		{"build/", []string{"build/a", "src/build/x/y"}, []string{"build", "builder/a"}},
		// Anchored by a leading slash or a slash in the middle.
		{"/build/", []string{"build/a"}, []string{"src/build/a", "build"}},
		{"/README.md", []string{"README.md"}, []string{"docs/README.md"}},
		{"apps/api", []string{"apps/api", "apps/api/main.go"}, []string{"x/apps/api/main.go", "apps/apiv2/main.go"}},
		{"apps/*/main.go", []string{"apps/api/main.go"}, []string{"apps/main.go", "apps/a/b/main.go"}},
		{"docs/*", []string{"docs/a.md", "docs/sub/a.md"}, []string{"docs", "x/docs/a.md"}},
		// ** segments.
		{"**/logs", []string{"logs", "a/logs", "a/b/logs/x"}, []string{"logsx"}},
		{"apps/**/test", []string{"apps/test", "apps/a/test", "apps/a/b/test/x.go"}, []string{"apps/a/tests", "x/apps/test"}},
		{"/apps/**", []string{"apps/a", "apps/a/b"}, []string{"apps", "x/apps/a"}},
		{"*", []string{"a", "a/b/c"}, nil},
		{"/", []string{"a", "a/b"}, nil},
		{"?.go", []string{"a.go", "x/é.go"}, []string{"ab.go", ".go"}},
		{"*_test.go", []string{"a_test.go", "pkg/x/a_test.go"}, []string{"a_test.go.orig", "a.go"}},
	}
	for _, c := range cases {
		p, err := Compile(c.pattern)
		if err != nil {
			t.Fatalf("Compile(%q): %v", c.pattern, err)
		}
		for _, path := range c.match {
			if !p.Match(&Subject{Path: path}) {
				t.Errorf("%q should match %q", c.pattern, path)
			}
		}
		for _, path := range c.noMatch {
			if p.Match(&Subject{Path: path}) {
				t.Errorf("%q should not match %q", c.pattern, path)
			}
		}
	}
}

func TestPatternNeedsPath(t *testing.T) {
	p, _ := Compile("*")
	for _, path := range []string{"", ".", "/"} {
		if p.Match(&Subject{Path: path, Package: "pkg:npm/lodash"}) {
			t.Errorf("a path pattern matched the path %q", path)
		}
	}
}

func TestPackagePattern(t *testing.T) {
	cases := []struct {
		pattern string
		subject Subject
		want    bool
	}{
		{"package:pkg:npm/lodash", Subject{Package: "pkg:npm/lodash", PackageName: "lodash"}, true},
		{"package:lodash", Subject{Package: "pkg:npm/lodash", PackageName: "lodash"}, true},
		{"package:pkg:npm/*", Subject{Package: "pkg:npm/%40babel/core", PackageName: "@babel/core"}, true},
		{"package:openssl*", Subject{Package: "pkg:deb/debian/openssl", PackageName: "OpenSSL-libs"}, true},
		{"package:OPENSSL", Subject{Package: "name:openssl", PackageName: "openssl"}, true},
		{"package:openssl", Subject{Package: "name:libssl", PackageName: "libssl"}, false},
		{"package:*", Subject{Path: "a.go"}, false},
		{"package:lib?", Subject{PackageName: "libz"}, true},
	}
	for _, c := range cases {
		p, err := Compile(c.pattern)
		if err != nil {
			t.Fatalf("Compile(%q): %v", c.pattern, err)
		}
		if !p.Package() {
			t.Fatalf("%q is not a package pattern", c.pattern)
		}
		s := c.subject
		if got := p.Match(&s); got != c.want {
			t.Errorf("%q against %+v = %v, want %v", c.pattern, c.subject, got, c.want)
		}
	}
	// A path pattern never matches by package.
	p, _ := Compile("lodash")
	if p.Match(&Subject{Package: "pkg:npm/lodash", PackageName: "lodash"}) {
		t.Error("a path pattern matched a package")
	}
}

func TestCompileRejects(t *testing.T) {
	for _, text := range []string{
		"", "  ", "!docs", "src/[ab].go", `a\ b`, "a b", "a//b", "a/**b", "a***", "package:",
		"\x00", "a\tb", strings.Repeat("a", MaxPatternLength+1), "**/a/**/b/**/c/**/d",
	} {
		if _, err := Compile(text); !errors.Is(err, ErrPattern) {
			t.Errorf("Compile(%q) = %v, want ErrPattern", text, err)
		}
	}
}

func TestGlob(t *testing.T) {
	cases := []struct {
		pattern, name string
		want          bool
	}{
		{"*", "", true},
		{"a*b*c", "aXbYc", true},
		{"a*b*c", "aXbY", false},
		{"*a*a*a*a*b", strings.Repeat("a", 60), false},
		{"?", "é", true},
		{"??", "é", false},
	}
	for _, c := range cases {
		if got := glob(c.pattern, c.name); got != c.want {
			t.Errorf("glob(%q, %q) = %v, want %v", c.pattern, c.name, got, c.want)
		}
	}
}

func TestParseCodeowners(t *testing.T) {
	co := ParseCodeowners([]byte(`# Owners
*                @Alice   # everyone
/docs/           docs@example.com @acme/writers
/apps/api/       @bob @carol
/vendor/
[Section]
bad pattern[     @dave
/x/              not-an-owner
package:lodash   @erin
` + "\xff\xfe\n"))
	if len(co.Lines) != 4 {
		t.Fatalf("lines = %d, want 4: %+v", len(co.Lines), co.Lines)
	}
	if co.Invalid != 5 {
		t.Errorf("invalid = %d, want 5", co.Invalid)
	}
	want := []Owner{{OwnerEmail, "docs@example.com"}, {OwnerTeam, "acme/writers"}}
	if fmt.Sprint(co.Lines[1].Owners) != fmt.Sprint(want) {
		t.Errorf("owners of line 3 = %v, want %v", co.Lines[1].Owners, want)
	}
	if co.Lines[0].Owners[0] != (Owner{OwnerUser, "alice"}) || co.Lines[0].Number != 2 {
		t.Errorf("line 2 = %+v", co.Lines[0])
	}
	// The last matching line decides; a line without owners removes ownership.
	if l := co.Match(&Subject{Path: "apps/api/main.go"}); l == nil || l.Number != 4 {
		t.Errorf("apps/api/main.go matched %+v, want line 4", l)
	}
	if l := co.Match(&Subject{Path: "vendor/x.go"}); l == nil || len(l.Owners) != 0 {
		t.Errorf("vendor/x.go matched %+v, want the line without owners", l)
	}
	if l := co.Match(&Subject{Path: "main.go"}); l == nil || l.Number != 2 {
		t.Errorf("main.go matched %+v, want line 2", l)
	}
	if l := co.Match(&Subject{Package: "pkg:npm/lodash"}); l != nil {
		t.Errorf("a package matched %+v", l)
	}
	if got := (Owner{OwnerUser, "bob"}).String(); got != "@bob" {
		t.Errorf("String = %q", got)
	}
}

func TestValidateCodeowners(t *testing.T) {
	for _, c := range []struct {
		content []byte
		ok      bool
	}{
		{[]byte("* @a\n"), true},
		{nil, false},
		{[]byte("\xff"), false},
		{[]byte("* @a\x00"), false},
		{make([]byte, MaxCodeownersSize+1), false},
	} {
		if err := ValidateCodeowners(c.content); (err == nil) != c.ok {
			t.Errorf("ValidateCodeowners(%d bytes) = %v", len(c.content), err)
		}
	}
}

// BenchmarkRules matches distinct paths against 500 rules none of which match: the
// worst case of an import (budget: 50,000 findings within 5% of the import).
func BenchmarkRules(b *testing.B) {
	patterns := make([]*Pattern, 0, MaxRules)
	for i := range MaxRules {
		var text string
		switch i % 5 {
		case 0:
			text = fmt.Sprintf("/services/svc%d/", i)
		case 1:
			text = fmt.Sprintf("*.ext%d", i)
		case 2:
			text = fmt.Sprintf("apps/**/module%d", i)
		case 3:
			text = fmt.Sprintf("package:pkg:npm/lib%d*", i)
		default:
			text = fmt.Sprintf("dir%d", i)
		}
		p, err := Compile(text)
		if err != nil {
			b.Fatal(err)
		}
		patterns = append(patterns, p)
	}
	subjects := make([]Subject, 1000)
	for i := range subjects {
		subjects[i] = Subject{
			Path:    fmt.Sprintf("src/components/area%d/sub/file%d.go", i%37, i),
			Package: fmt.Sprintf("pkg:golang/example.com/mod%d", i), PackageName: fmt.Sprintf("mod%d", i),
		}
	}
	b.ResetTimer()
	for n := range b.N {
		s := subjects[n%len(subjects)]
		s.segs = nil
		for _, p := range patterns {
			if p.Match(&s) {
				b.Fatal("unexpected match")
			}
		}
	}
}

func TestCompileSegment(t *testing.T) {
	cases := []struct {
		seg  string
		kind segKind
		in   []string
		out  []string
	}{
		{"**", segAny, nil, nil},
		{"*", segStar, []string{"a", "x.go"}, nil},
		{"main.go", segLiteral, []string{"main.go"}, []string{"main.goo", "Main.go"}},
		{"test*", segPrefix, []string{"test", "tests"}, []string{"atest"}},
		{"*.tf", segSuffix, []string{".tf", "main.tf"}, []string{"main.tfvars"}},
		{"*a*", segGlob, []string{"a", "bab"}, []string{"b"}},
		{"a?c", segGlob, []string{"abc"}, []string{"ac"}},
		{"*?", segGlob, []string{"a"}, nil},
	}
	for _, c := range cases {
		g := compileSegment(c.seg)
		if g.kind != c.kind {
			t.Errorf("compileSegment(%q).kind = %d, want %d", c.seg, g.kind, c.kind)
		}
		for _, name := range c.in {
			if !g.match(name) {
				t.Errorf("%q should match %q", c.seg, name)
			}
		}
		for _, name := range c.out {
			if g.match(name) {
				t.Errorf("%q should not match %q", c.seg, name)
			}
		}
	}
}
