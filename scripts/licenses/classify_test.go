package main

import (
	"os"
	"slices"
	"strings"
	"testing"
)

const (
	mitText = `MIT License

Copyright (c) 2026 Example

Permission is hereby granted, free of charge, to any person obtaining a copy
of this software and associated documentation files (the "Software"), to deal
in the Software without restriction, including without limitation the rights
to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
copies of the Software, and to permit persons to whom the Software is
furnished to do so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in all
copies or substantial portions of the Software.`

	bsd3Text = `Copyright (c) 2009 The Go Authors. All rights reserved.

Redistribution and use in source and binary forms, with or without
modification, are permitted provided that the following conditions are
met:

   * Redistributions of source code must retain the above copyright
notice, this list of conditions and the following disclaimer.
   * Neither the name of Google LLC nor the names of its
contributors may be used to endorse or promote products derived from
this software without specific prior written permission.`

	bsd2Text = `Copyright (c) 2026 Example

Redistribution and use in source and binary forms, with or without
modification, are permitted provided that the following conditions are met:

1. Redistributions of source code must retain the above copyright notice.
2. Redistributions in binary form must reproduce the above copyright notice.`

	iscText = `ISC License

Permission to use, copy, modify, and/or distribute this software for any
purpose with or without fee is hereby granted, provided that the above
copyright notice and this permission notice appear in all copies.`

	zeroBSDText = `Permission to use, copy, modify, and/or distribute this software for any
purpose with or without fee is hereby granted.

THE SOFTWARE IS PROVIDED "AS IS" AND THE AUTHOR DISCLAIMS ALL WARRANTIES.`

	gplText = `                    GNU GENERAL PUBLIC LICENSE
                       Version 3, 29 June 2007

 Everyone is permitted to copy and distribute verbatim copies
 of this license document, but changing it is not allowed.`

	lgplText = `                   GNU LESSER GENERAL PUBLIC LICENSE
                       Version 3, 29 June 2007`

	mplText = `Mozilla Public License Version 2.0
==================================

1.12. "Secondary License"
    means either the GNU General Public License, Version 2.0, the GNU Lesser
    General Public License, Version 2.1, the GNU Affero General Public
    License, Version 3.0, or any later versions of those licenses.`

	// A README-style mention is not a license text.
	mentionText = `This project is licensed under the terms of the MIT license, see the website.`
)

func TestClassify(t *testing.T) {
	t.Parallel()

	repoLicense := func(path string) string {
		t.Helper()
		b, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		return string(b)
	}

	tests := []struct {
		name string
		text string
		want []string
	}{
		{"MIT", mitText, []string{"MIT"}},
		{"MIT with CRLF and Markdown", "# " + strings.ReplaceAll(mitText, "\n", "\r\n"), []string{"MIT"}},
		{"MIT-0", strings.SplitN(mitText, "The above copyright", 2)[0], []string{"MIT-0"}},
		{"BSD-3-Clause", bsd3Text, []string{"BSD-3-Clause"}},
		{"BSD-2-Clause", bsd2Text, []string{"BSD-2-Clause"}},
		{"BSD-4-Clause", bsd3Text + "\nAll advertising materials mentioning features or use of this software must display", []string{"BSD-4-Clause"}},
		{"ISC", iscText, []string{"ISC"}},
		{"0BSD", zeroBSDText, []string{"0BSD"}},
		{"GPL", gplText, []string{"GPL"}},
		{"LGPL", lgplText, []string{"LGPL"}},
		{"MPL-2.0 naming GNU licenses as secondary", mplText, []string{"MPL-2.0"}},
		{"dual MIT and GPL in one file", mitText + "\n\n" + gplText, []string{"GPL", "MIT"}},
		{"mention only", mentionText, nil},
		{"empty", "", nil},
		// The repository's own license files are the real, unabridged texts.
		{"AGPL-3.0 (repository LICENSE)", repoLicense("../../LICENSE"), []string{"AGPL-3.0"}},
		{"Apache-2.0 (triagexctl LICENSE)", repoLicense("../../cmd/triagexctl/LICENSE"), []string{"Apache-2.0"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			if got := classify(tt.text); !slices.Equal(got, tt.want) {
				t.Errorf("classify() = %v, want %v", got, tt.want)
			}
		})
	}
}

// TestCheck plants the violations the build must refuse: copyleft dependencies, an
// unrecognized license file, a package without one, and an override that names a
// license that is not allowed.
func TestCheck(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name    string
		comp    component
		problem string // substring of the only problem; empty: none
	}{
		{"allowed", component{Name: "ok", Files: []file{{Name: "LICENSE", Text: mitText}}}, ""},
		{"dual Apache-2.0 and MIT files", component{Name: "dual", Files: []file{{Name: "LICENSE-APACHE", Text: "Apache License\nVersion 2.0, January 2004\nTERMS AND CONDITIONS FOR USE, REPRODUCTION, AND DISTRIBUTION"}, {Name: "LICENSE-MIT", Text: mitText}}}, ""},
		{"notice files are not classified", component{Name: "n", Files: []file{{Name: "LICENSE", Text: bsd3Text}, {Name: "NOTICE", Text: "Example includes software by others."}}}, ""},
		{"GPL", component{Name: "gpl", Files: []file{{Name: "COPYING", Text: gplText}}}, "GPL is not allowed"},
		{"AGPL", component{Name: "agpl", Files: []file{{Name: "LICENSE", Text: "GNU Affero General Public License"}}}, "AGPL-3.0 is not allowed"},
		{"LGPL", component{Name: "lgpl", Files: []file{{Name: "LICENSE", Text: lgplText}}}, "LGPL is not allowed"},
		{"unrecognized", component{Name: "odd", Files: []file{{Name: "LICENSE", Text: mentionText}}}, "LICENSE not recognized"},
		{"no license file", component{Name: "bare", Declared: "MIT"}, `no license file (declared: "MIT")`},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			c := tt.comp
			got := check(&c)
			switch {
			case tt.problem == "" && len(got) != 0:
				t.Errorf("check() = %v, want no problem", got)
			case tt.problem != "" && (len(got) != 1 || !strings.Contains(got[0], tt.problem)):
				t.Errorf("check() = %v, want one problem containing %q", got, tt.problem)
			}
		})
	}
}

func TestCheckOverride(t *testing.T) {
	// Not parallel: it changes the package-level overrides.
	saved := overrides
	t.Cleanup(func() { overrides = saved })

	overrides = map[string]override{
		"chosen":  {license: "MIT", reason: "dual MIT / GPL, MIT chosen"},
		"refused": {license: "GPL", reason: "test"},
	}

	c := component{Name: "chosen", Files: []file{{Name: "LICENSE", Text: mitText + gplText}}}
	if got := check(&c); len(got) != 0 || !slices.Equal(c.Licenses, []string{"MIT"}) {
		t.Errorf("override to MIT: problems %v, licenses %v", got, c.Licenses)
	}
	c = component{Name: "refused", Files: []file{{Name: "LICENSE", Text: gplText}}}
	if got := check(&c); len(got) != 1 || !strings.Contains(got[0], "override names GPL") {
		t.Errorf("override to GPL: problems %v", got)
	}
}
