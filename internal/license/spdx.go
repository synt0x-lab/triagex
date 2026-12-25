// Package license normalizes the licenses that SBOMs and scanners report to SPDX
// license expressions and rates them with the instance license policy.
//
// The SPDX license list (license and exception IDs) is bundled from the official
// license-list-data release named by ListVersion (data/README.md). Matching is
// case-insensitive, as SPDX specifies; deprecated IDs are replaced by their
// successors (GPL-2.0 is GPL-2.0-only, GPL-2.0+ GPL-2.0-or-later); common names and
// spellings ("Apache 2.0", "The MIT License") are mapped through an alias table.
package license

import (
	"bufio"
	"embed"
	"strings"
	"sync"
)

// ListVersion is the version of the bundled SPDX license list.
const ListVersion = "3.29.0"

// NormalizerVersion changes whenever normalization can give another result for the
// same text: a new license list, aliases or rules. Stored evaluations made with
// another version are redone in full.
const NormalizerVersion = 1

//go:embed data/licenses.tsv data/exceptions.tsv
var data embed.FS

// Info describes a license of the SPDX list.
type Info struct {
	ID         string `json:"id"`
	Name       string `json:"name"`
	Deprecated bool   `json:"deprecated"`
}

type list struct {
	licenses   []Info
	byLower    map[string]int // lower-case ID → index in licenses
	exceptions map[string]string
}

var spdx = sync.OnceValue(func() *list {
	l := &list{byLower: map[string]int{}, exceptions: map[string]string{}}
	read("data/licenses.tsv", func(f []string) {
		l.byLower[strings.ToLower(f[0])] = len(l.licenses)
		l.licenses = append(l.licenses, Info{ID: f[0], Deprecated: f[1] == "deprecated", Name: f[2]})
	})
	read("data/exceptions.tsv", func(f []string) {
		l.exceptions[strings.ToLower(f[0])] = f[0]
	})
	return l
})

// read calls row with the tab-separated fields of each line of an embedded file. The
// files are part of the binary and tested, so a malformed line is a build error.
func read(name string, row func([]string)) {
	f, err := data.Open(name)
	if err != nil {
		panic(err)
	}
	defer func() { _ = f.Close() }()
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		fields := strings.Split(sc.Text(), "\t")
		if len(fields) < 2 {
			panic("license: malformed line in " + name + ": " + sc.Text())
		}
		row(fields)
	}
	if err := sc.Err(); err != nil {
		panic(err)
	}
}

// Licenses returns the SPDX license list, in ID order.
func Licenses() []Info { return spdx().licenses }

// lookup returns the canonical spelling of an SPDX license ID.
func lookup(id string) (Info, bool) {
	l := spdx()
	i, ok := l.byLower[strings.ToLower(id)]
	if !ok {
		return Info{}, false
	}
	return l.licenses[i], true
}

// Known reports whether id is a current (not deprecated) SPDX license ID, spelled
// as the list spells it.
func Known(id string) bool {
	info, ok := lookup(id)
	return ok && info.ID == id && !info.Deprecated
}

// exception returns the canonical spelling of an SPDX license exception ID.
func exception(id string) (string, bool) {
	e, ok := spdx().exceptions[strings.ToLower(id)]
	return e, ok
}

// successors replaces deprecated license IDs by the expression that the SPDX list
// names as their replacement.
var successors = map[string]string{
	"AGPL-1.0":                         "AGPL-1.0-only",
	"AGPL-3.0":                         "AGPL-3.0-only",
	"BSD-2-Clause-FreeBSD":             "BSD-2-Clause-Views",
	"BSD-2-Clause-NetBSD":              "BSD-2-Clause",
	"GFDL-1.1":                         "GFDL-1.1-only",
	"GFDL-1.2":                         "GFDL-1.2-only",
	"GFDL-1.3":                         "GFDL-1.3-only",
	"GPL-1.0":                          "GPL-1.0-only",
	"GPL-1.0+":                         "GPL-1.0-or-later",
	"GPL-2.0":                          "GPL-2.0-only",
	"GPL-2.0+":                         "GPL-2.0-or-later",
	"GPL-2.0-with-GCC-exception":       "GPL-2.0-or-later WITH GCC-exception-2.0",
	"GPL-2.0-with-autoconf-exception":  "GPL-2.0-or-later WITH Autoconf-exception-2.0",
	"GPL-2.0-with-bison-exception":     "GPL-2.0-or-later WITH Bison-exception-2.2",
	"GPL-2.0-with-classpath-exception": "GPL-2.0-only WITH Classpath-exception-2.0",
	"GPL-2.0-with-font-exception":      "GPL-2.0-or-later WITH Font-exception-2.0",
	"GPL-3.0":                          "GPL-3.0-only",
	"GPL-3.0+":                         "GPL-3.0-or-later",
	"GPL-3.0-with-GCC-exception":       "GPL-3.0-or-later WITH GCC-exception-3.1",
	"GPL-3.0-with-autoconf-exception":  "GPL-3.0-or-later WITH Autoconf-exception-3.0",
	"LGPL-2.0":                         "LGPL-2.0-only",
	"LGPL-2.0+":                        "LGPL-2.0-or-later",
	"LGPL-2.1":                         "LGPL-2.1-only",
	"LGPL-2.1+":                        "LGPL-2.1-or-later",
	"LGPL-3.0":                         "LGPL-3.0-only",
	"LGPL-3.0+":                        "LGPL-3.0-or-later",
	"StandardML-NJ":                    "SMLNJ",
	"bzip2-1.0.5":                      "bzip2-1.0.6",
	"eCos-2.0":                         "GPL-2.0-or-later WITH eCos-exception-2.0",
	"wxWindows":                        "LGPL-2.0-or-later WITH WxWindows-exception-3.1",
}
