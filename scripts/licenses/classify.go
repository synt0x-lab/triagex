package main

import (
	"slices"
	"strings"
	"unicode"
)

// allowed lists the licenses that third-party code in a release artifact may carry.
// All are compatible with the AGPL-3.0 of the server; for the Apache-2.0
// client they are permissive or, for MPL-2.0, file-level copyleft that an unmodified
// dependency satisfies. Anything else needs a review and an entry here with a reason.
var allowed = map[string]bool{
	"0BSD":         true,
	"Apache-2.0":   true,
	"BSD-2-Clause": true,
	"BSD-3-Clause": true,
	"ISC":          true,
	"MIT":          true,
	"MIT-0":        true,
	"MPL-2.0":      true,
}

const mpl = "mozilla public license"

// rule recognizes one license by phrases of its text after normalization. A text
// matches when it contains every phrase of all and none of none.
type rule struct {
	id   string
	all  []string
	none []string
}

// rules are checked in order and every match is reported, so that a file holding two
// licenses (dual licensing) yields both. The phrases are taken from the license texts
// themselves (operative sentences, not titles alone, where a title would also match a
// mere reference). Copyleft licenses come first and are never allowed.
var rules = []rule{
	// The MPL-2.0 names the GNU licenses as "Secondary Licenses"; that reference must not
	// make an MPL text a GPL one.
	{id: "AGPL-3.0", all: []string{"gnu affero general public license"}, none: []string{mpl}},
	{id: "LGPL", all: []string{"gnu lesser general public license"}, none: []string{mpl}},
	{id: "LGPL", all: []string{"gnu library general public license"}, none: []string{mpl}},
	{id: "GPL", all: []string{"gnu general public license"}, none: []string{mpl, "gnu lesser general public license", "gnu library general public license", "gnu affero general public license"}},
	{id: "SSPL", all: []string{"server side public license"}},
	{id: "MPL-2.0", all: []string{mpl, "version 2 0"}},
	{id: "Apache-2.0", all: []string{"apache license", "version 2 0", "terms and conditions for use reproduction and distribution"}},
	{id: "MIT", all: []string{
		"permission is hereby granted free of charge to any person obtaining a copy",
		"the above copyright notice and this permission notice shall be included in all copies",
	}},
	{id: "MIT-0", all: []string{"permission is hereby granted free of charge to any person obtaining a copy"}, none: []string{
		"the above copyright notice and this permission notice shall be included in all copies",
	}},
	{id: "ISC", all: []string{
		"permission to use copy modify and or distribute this software for any purpose with or without fee is hereby granted",
		"provided that the above copyright notice and this permission notice appear in all copies",
	}},
	{id: "0BSD", all: []string{"permission to use copy modify and or distribute this software for any purpose with or without fee is hereby granted"}, none: []string{
		"provided that the above copyright notice and this permission notice appear in all copies",
	}},
	{id: "BSD-4-Clause", all: []string{"redistribution and use in source and binary forms", "all advertising materials mentioning features or use of this software"}},
	{id: "BSD-3-Clause", all: []string{"redistribution and use in source and binary forms", "may be used to endorse or promote products derived from this software"}, none: []string{
		"all advertising materials mentioning features or use of this software",
	}},
	{id: "BSD-2-Clause", all: []string{"redistribution and use in source and binary forms"}, none: []string{
		"may be used to endorse or promote products derived from this software",
		"all advertising materials mentioning features or use of this software",
	}},
}

// classify returns the licenses recognized in a license file, sorted. An empty result
// means the text is not recognized.
func classify(text string) []string {
	norm := normalize(text)
	var ids []string
	for _, r := range rules {
		if matches(norm, r) && !slices.Contains(ids, r.id) {
			ids = append(ids, r.id)
		}
	}
	slices.Sort(ids)
	return ids
}

func matches(norm string, r rule) bool {
	for _, p := range r.all {
		if !strings.Contains(norm, p) {
			return false
		}
	}
	for _, p := range r.none {
		if strings.Contains(norm, p) {
			return false
		}
	}
	return true
}

// normalize lower-cases the text and reduces it to words separated by single spaces,
// so that line breaks, indentation, punctuation, Markdown and comment markers do not
// matter ("and/or" becomes "and or", "2.0" becomes "2 0").
func normalize(text string) string {
	var b strings.Builder
	b.Grow(len(text))
	space := true
	for _, r := range strings.ToLower(text) {
		if unicode.IsLetter(r) || unicode.IsDigit(r) {
			b.WriteRune(r)
			space = false
			continue
		}
		if !space {
			b.WriteByte(' ')
			space = true
		}
	}
	return strings.TrimSpace(b.String())
}
