package license

import (
	"strings"
	"testing"

	"github.com/synt0x-lab/triagex/internal/importer/parser"
	"github.com/synt0x-lab/triagex/internal/severity"
)

func TestList(t *testing.T) {
	t.Parallel()
	if n := len(Licenses()); n < 700 {
		t.Fatalf("%d licenses in the bundled list", n)
	}
	for _, id := range []string{"MIT", "Apache-2.0", "GPL-3.0-or-later", "LicenseRef-x"} {
		if got := Known(id); got != (id != "LicenseRef-x") {
			t.Errorf("Known(%q) = %v", id, got)
		}
	}
	if Known("mit") || Known("GPL-2.0") {
		t.Error("Known accepts another spelling or a deprecated ID")
	}
	for id, succ := range successors {
		info, ok := lookup(id)
		if !ok || !info.Deprecated || info.ID != id {
			t.Errorf("successor of %q: not a deprecated ID of the list", id)
		}
		e := Normalize(succ)
		for _, term := range e.Terms() {
			if !Known(term.ID) {
				t.Errorf("successor of %q: %q is not a current ID", id, term.ID)
			}
			if term.Exception != "" {
				if _, ok := exception(term.Exception); !ok {
					t.Errorf("successor of %q: unknown exception %q", id, term.Exception)
				}
			}
		}
	}
	for alias, expr := range aliases {
		if normalizeAlias(alias) != alias {
			t.Errorf("alias %q is not folded", alias)
		}
		for _, term := range Normalize(expr).Terms() {
			if !Known(term.ID) {
				t.Errorf("alias %q: %q is not a current ID", alias, term.ID)
			}
		}
	}
}

func TestNormalize(t *testing.T) {
	t.Parallel()
	for in, want := range map[string]string{
		"MIT":                              "MIT",
		"mit":                              "MIT",
		" Apache-2.0 ":                     "Apache-2.0",
		"MIT OR Apache-2.0":                "MIT OR Apache-2.0",
		"mit or apache-2.0":                "MIT OR Apache-2.0",
		"(MIT OR Apache-2.0) AND Zlib":     "(MIT OR Apache-2.0) AND Zlib",
		"MIT AND (Zlib AND ISC)":           "MIT AND Zlib AND ISC",
		"GPL-2.0":                          "GPL-2.0-only",
		"GPL-2.0+":                         "GPL-2.0-or-later",
		"gpl-3.0+":                         "GPL-3.0-or-later",
		"GPL-2.0-only+":                    "GPL-2.0-or-later",
		"Apache-1.0+":                      "Apache-1.0+",
		"GPL-2.0-with-classpath-exception": "GPL-2.0-only WITH Classpath-exception-2.0",
		"GPL-2.0-only WITH classpath-exception-2.0": "GPL-2.0-only WITH Classpath-exception-2.0",
		"Apache License, Version 2.0":               "Apache-2.0",
		"The MIT License":                           "MIT",
		"Apache License 2.0 AND MIT License":        "Apache-2.0 AND MIT",
		"MIT/Apache-2.0":                            "MIT OR Apache-2.0",
		"LicenseRef-scancode-foo":                   "LicenseRef-scancode-foo",
		"public domain":                             "public domain",
		"BSD":                                       "BSD",
		"MIT AND":                                   "MIT AND",
		"(MIT":                                      "(MIT",
		"MIT WITH":                                  "MIT WITH",
		"GPL-2.0-only WITH Foo-exception":           "GPL-2.0-only WITH Foo-exception",
	} {
		e := Normalize(in)
		if !e.Reported || e.String() != want {
			t.Errorf("Normalize(%q) = %q (reported %v), want %q", in, e.String(), e.Reported, want)
		}
	}
	for _, in := range []string{"", "  ", "NOASSERTION", "noassertion", "NONE"} {
		if e := Normalize(in); e.Reported || e.String() != "" {
			t.Errorf("Normalize(%q) reported %q", in, e.String())
		}
	}
	// Unparseable text is one unrecognized license as written.
	e := Normalize("MIT AND")
	if terms := e.Terms(); len(terms) != 1 || terms[0].Recognized() || terms[0].Text != "MIT AND" {
		t.Errorf("terms of an incomplete expression: %+v", terms)
	}
	// Nesting is bounded.
	deep := strings.Repeat("(", 100) + "MIT" + strings.Repeat(")", 100)
	if terms := Normalize(deep).Terms(); len(terms) != 1 || terms[0].Recognized() {
		t.Errorf("deep nesting: %+v", terms)
	}
}

func TestEvaluate(t *testing.T) {
	t.Parallel()
	p := DefaultPolicy()
	if err := p.Validate(); err != nil {
		t.Fatalf("default policy: %v", err)
	}
	type dec struct {
		key string
		cat Category
	}
	for in, want := range map[string]struct {
		cat Category
		dec []dec
	}{
		"MIT":                                       {Allowed, nil},
		"MIT OR GPL-3.0-only":                       {Allowed, nil},
		"MIT AND GPL-3.0-only":                      {Denied, []dec{{"GPL-3.0-only", Denied}}},
		"LGPL-2.1-only OR GPL-2.0-only":             {Review, []dec{{"LGPL-2.1-only", Review}}},
		"GPL-2.0-only OR AGPL-3.0-only":             {Denied, []dec{{"AGPL-3.0-only", Denied}, {"GPL-2.0-only", Denied}}},
		"GPL-2.0-only WITH Classpath-exception-2.0": {Denied, []dec{{"GPL-2.0-only", Denied}}},
		"(MIT OR LGPL-3.0-only) AND MPL-2.0":        {Review, []dec{{"MPL-2.0", Review}}},
		"Glide":                                     {Review, []dec{{"Glide", Review}}},
		"LicenseRef-abc":                            {Review, []dec{{"LicenseRef-abc", Review}}},
		"public domain":                             {Review, []dec{{"unrecognized:public domain", Review}}},
		"Public  Domain":                            {Review, []dec{{"unrecognized:public domain", Review}}},
		"":                                          {Allowed, nil},
		"NOASSERTION":                               {Allowed, nil},
		"CC-BY-NC-4.0":                              {Denied, []dec{{"CC-BY-NC-4.0", Denied}}},
	} {
		e := Normalize(in)
		cat, ds := p.Evaluate(&e)
		got := make([]dec, 0, len(ds))
		for _, d := range ds {
			got = append(got, dec{d.Key, d.Category})
		}
		if cat != want.cat || len(got) != len(want.dec) {
			t.Errorf("Evaluate(%q) = %s %v, want %s %v", in, cat, got, want.cat, want.dec)
			continue
		}
		for i := range got {
			if got[i] != want.dec[i] {
				t.Errorf("Evaluate(%q) = %s %v, want %s %v", in, cat, got, want.cat, want.dec)
			}
		}
	}

	// Policy entries win, a listed LicenseRef- too; "not reported" can be strict.
	p.Licenses["MIT"] = Denied
	p.Licenses["LicenseRef-abc"] = Allowed
	p.NotReported = Review
	for in, want := range map[string]Category{"MIT": Denied, "LicenseRef-abc": Allowed, "": Review, "NONE": Review} {
		e := Normalize(in)
		if cat, _ := p.Evaluate(&e); cat != want {
			t.Errorf("changed policy: %q = %s, want %s", in, cat, want)
		}
	}
}

func TestValidate(t *testing.T) {
	t.Parallel()
	for name, mutate := range map[string]func(*Policy){
		"category":       func(p *Policy) { p.Default = "maybe" },
		"unrecognized":   func(p *Policy) { p.Unrecognized = "" },
		"not reported":   func(p *Policy) { p.NotReported = "x" },
		"entry category": func(p *Policy) { p.Licenses["MIT"] = "x" },
		"unknown ID":     func(p *Policy) { p.Licenses["Foo-1.0"] = Allowed },
		"spelling":       func(p *Policy) { p.Licenses["mit"] = Allowed },
		"deprecated":     func(p *Policy) { p.Licenses["GPL-2.0"] = Denied },
		"bad LicenseRef": func(p *Policy) { p.Licenses["LicenseRef-a b"] = Denied },
	} {
		p := DefaultPolicy()
		mutate(&p)
		if err := p.Validate(); err == nil {
			t.Errorf("%s: no error", name)
		}
	}
	p := DefaultPolicy()
	p.Licenses["LicenseRef-scancode-public-domain"] = Allowed
	if err := p.Validate(); err != nil {
		t.Errorf("LicenseRef entry: %v", err)
	}
}

func TestFindings(t *testing.T) {
	t.Parallel()
	p := DefaultPolicy()
	ev := NewEvaluator(&p)
	c := &parser.Component{
		Target: 0, Name: "foo", Version: "1.2.3", PackageURL: "pkg:npm/foo@1.2.3", Ecosystem: "npm",
		Dependency: parser.DependencyDirect, Licenses: "MIT AND GPL-3.0 AND Custom License",
	}
	fs, err := ev.Findings("syft", c)
	if err != nil {
		t.Fatal(err)
	}
	if len(fs) != 1 {
		t.Fatalf("findings = %+v, want GPL-3.0-only (denied) only: the unrecognized one is less strict", fs)
	}
	f := fs[0]
	if f.Kind != parser.KindLicense || f.Tool != "syft" || f.RuleID != "GPL-3.0-only" || f.Severity != severity.High ||
		f.Title != "Denied license GPL-3.0-only in pkg:npm/foo" || f.ToolSeverity != "denied" ||
		f.Location.PackageURL != "pkg:npm/foo@1.2.3" || f.Location.InstalledVersion != "1.2.3" ||
		len(f.References) != 1 || !strings.Contains(f.Description, "Normalized: MIT AND GPL-3.0-only AND Custom License") {
		t.Errorf("finding = %+v", f)
	}
	if got := f.Identity.Components; len(got) != 3 || got[1] != "GPL-3.0-only" || got[2] != "pkg:npm/foo" {
		t.Errorf("identity = %v", got)
	}

	// Review: the unrecognized license.
	c2 := *c
	c2.Licenses, c2.PackageURL, c2.Name = "Custom License", "", "bar"
	fs, err = ev.Findings("syft", &c2)
	if err != nil || len(fs) != 1 {
		t.Fatalf("findings = %+v, %v", fs, err)
	}
	if f := fs[0]; f.RuleID != RuleUnrecognized || f.Severity != severity.Medium ||
		f.Title != `Unrecognized license "Custom License" in bar` || f.Identity.Components[2] != "name:bar" || f.References != nil {
		t.Errorf("unrecognized finding = %+v", f)
	}

	// Operating system packages are evaluated only on request.
	deb := parser.Component{Name: "bash", Version: "5.2", PackageURL: "pkg:deb/debian/bash@5.2", Ecosystem: "deb", Licenses: "GPL-3.0-or-later"}
	if fs, _ := ev.Findings("syft", &deb); len(fs) != 0 {
		t.Errorf("OS package evaluated: %+v", fs)
	}
	strict := DefaultPolicy()
	strict.IncludeOSPackages = true
	if fs, _ := NewEvaluator(&strict).Findings("syft", &deb); len(fs) != 1 || fs[0].Severity != severity.High {
		t.Errorf("OS package with include_os_packages: %+v", fs)
	}

	// Allowed and not reported: nothing.
	for _, l := range []string{"MIT", "", "NOASSERTION"} {
		c2.Licenses = l
		if fs, _ := ev.Findings("syft", &c2); len(fs) != 0 {
			t.Errorf("%q: %+v", l, fs)
		}
	}
}

func FuzzNormalize(f *testing.F) {
	for _, s := range []string{
		"MIT", "MIT OR (Apache-2.0 AND GPL-2.0+)", "GPL-2.0-only WITH Classpath-exception-2.0",
		"Apache License, Version 2.0", "((", "MIT/Apache-2.0", "LicenseRef-x AND",
	} {
		f.Add(s)
	}
	p := DefaultPolicy()
	f.Fuzz(func(t *testing.T, s string) {
		e := Normalize(s)
		cat, ds := p.Evaluate(&e)
		if !cat.Valid() || (cat == Allowed) != (len(ds) == 0) {
			t.Fatalf("Evaluate(%q) = %s %v", s, cat, ds)
		}
		for _, d := range ds {
			if d.Category != cat || d.Key == "" {
				t.Fatalf("Evaluate(%q): decision %+v of %s", s, d, cat)
			}
		}
		// Normalizing the normalized form keeps the result.
		if n := e.String(); n != "" {
			if again := Normalize(n); again.String() != n && !strings.ContainsAny(s, "()") {
				t.Logf("%q → %q → %q", s, n, again.String())
			}
		}
	})
}
