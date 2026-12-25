package finding

import (
	"regexp"
	"strings"
	"unicode"
	"unicode/utf8"
)

// searchKind is how a search text (ListOptions.Query) is matched.
type searchKind int

const (
	// searchVulnerability: an exact canonical vulnerability ID.
	searchVulnerability searchKind = iota + 1
	// searchPackage: a package key (purl without version) prefix.
	searchPackage
	// searchTitle: words of the title, matched with the FULLTEXT index.
	searchTitle
)

// search is a parsed search text.
type search struct {
	kind searchKind
	// values: the ID spellings to match, the package prefix, or the title words.
	values []string
}

// maxSearchWords bounds the number of words of a title search.
const maxSearchWords = 8

// minSearchWordLength is innodb_ft_min_token_size (default 3): shorter words are
// not in the FULLTEXT index and would never match.
const minSearchWordLength = 3

// vulnerabilityIDPattern matches IDs such as CVE-2024-3094, GHSA-xxxx-xxxx-xxxx,
// GO-2024-1234, PYSEC-2021-63 or RUSTSEC-2021-0001.
var vulnerabilityIDPattern = regexp.MustCompile(`^[A-Za-z]{2,10}-[A-Za-z0-9][A-Za-z0-9._-]{2,62}$`)

// ftStopwords is InnoDB's default FULLTEXT stopword list
// (INFORMATION_SCHEMA.INNODB_FT_DEFAULT_STOPWORD). Required stopwords would make a
// boolean-mode search match nothing.
var ftStopwords = map[string]bool{
	"a": true, "about": true, "an": true, "are": true, "as": true, "at": true, "be": true, "by": true,
	"com": true, "de": true, "en": true, "for": true, "from": true, "how": true, "i": true, "in": true,
	"is": true, "it": true, "la": true, "of": true, "on": true, "or": true, "that": true, "the": true,
	"this": true, "to": true, "was": true, "what": true, "when": true, "where": true, "who": true,
	"will": true, "with": true, "und": true, "www": true,
}

// parseSearch classifies a search text. It reports false when the text contains
// nothing searchable (only short words or stopwords).
func parseSearch(q string) (search, bool) {
	q = strings.TrimSpace(q)
	switch {
	case q == "":
		return search{}, false
	case strings.HasPrefix(strings.ToLower(q), "pkg:") && !strings.ContainsAny(q, " \t"):
		// Package keys are stored without version, qualifiers and subpath.
		key, _, _ := strings.Cut(q, "@")
		key, _, _ = strings.Cut(key, "?")
		key, _, _ = strings.Cut(key, "#")
		return search{kind: searchPackage, values: []string{"pkg:" + key[len("pkg:"):]}}, true
	case vulnerabilityIDPattern.MatchString(q) && strings.ContainsFunc(q, unicode.IsDigit):
		values := []string{q}
		if n := normalizeVulnerabilityID(q); n != q {
			values = append(values, n)
		}
		return search{kind: searchVulnerability, values: values}, true
	}
	var words []string
	seen := map[string]bool{}
	for _, w := range strings.FieldsFunc(strings.ToLower(q), func(r rune) bool {
		return !unicode.IsLetter(r) && !unicode.IsDigit(r)
	}) {
		if utf8.RuneCountInString(w) < minSearchWordLength || ftStopwords[w] || seen[w] {
			continue
		}
		seen[w] = true
		words = append(words, w)
		if len(words) == maxSearchWords {
			break
		}
	}
	if len(words) == 0 {
		return search{}, false
	}
	return search{kind: searchTitle, values: words}, true
}

// booleanQuery returns the words as a FULLTEXT boolean-mode query in which every
// word is required and may be a prefix ("+open* +ssl*"). The words contain only
// letters and digits, so they cannot carry boolean operators.
func (s search) booleanQuery() string {
	var b strings.Builder
	for i, w := range s.values {
		if i > 0 {
			b.WriteByte(' ')
		}
		b.WriteByte('+')
		b.WriteString(w)
		b.WriteByte('*')
	}
	return b.String()
}

// normalizeVulnerabilityID returns the usual spelling of an ID: the prefix in upper
// case, the rest in lower case for GHSA IDs and in upper case otherwise.
func normalizeVulnerabilityID(id string) string {
	prefix, rest, _ := strings.Cut(id, "-")
	prefix = strings.ToUpper(prefix)
	if prefix == "GHSA" {
		return prefix + "-" + strings.ToLower(rest)
	}
	return prefix + "-" + strings.ToUpper(rest)
}
