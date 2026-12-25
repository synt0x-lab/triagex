package catalog

import (
	"regexp"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/synt0x-lab/triagex/internal/platform/database"
)

// Column sizes (see the catalog section of the schema migration, 00001_initial_schema.sql).
const (
	maxNameLength        = 128
	maxAssetNameLength   = 255
	maxDescriptionLength = 2000
	maxVersionNameLength = 255
	maxIdentityLength    = 512
	maxSearchLength      = 128
)

// slugPattern: 1-64 lowercase letters, digits and inner hyphens. Slugs appear in
// URLs and CI pipeline configuration, so they are restricted to ASCII.
var slugPattern = regexp.MustCompile(`^[a-z0-9](?:[a-z0-9-]{0,62}[a-z0-9])?$`)

// NormalizeSlug trims and lowercases a slug and validates it.
func NormalizeSlug(s string) (string, error) {
	slug := strings.ToLower(strings.TrimSpace(s))
	if !slugPattern.MatchString(slug) {
		return "", &ValidationError{
			Field:  "slug",
			Reason: "must be 1-64 characters: lowercase letters, digits and hyphens, not starting or ending with a hyphen",
		}
	}
	return slug, nil
}

// normalizeName trims a display name and validates its length and characters.
func normalizeName(s string, maxLen int) (string, error) {
	name := collapseSpaces(strings.TrimSpace(s))
	if name == "" || utf8.RuneCountInString(name) > maxLen {
		return "", &ValidationError{Field: "name", Reason: "must be 1-" + strconv.Itoa(maxLen) + " characters"}
	}
	if !utf8.ValidString(name) || strings.IndexFunc(name, unicode.IsControl) >= 0 {
		return "", &ValidationError{Field: "name", Reason: "must not contain control characters"}
	}
	return name, nil
}

// normalizeDescription trims a description. Line breaks and tabs are allowed,
// other control characters are not.
func normalizeDescription(s string) (string, error) {
	desc := strings.TrimSpace(strings.ReplaceAll(s, "\r\n", "\n"))
	if utf8.RuneCountInString(desc) > maxDescriptionLength {
		return "", &ValidationError{Field: "description", Reason: "must be at most " + strconv.Itoa(maxDescriptionLength) + " characters"}
	}
	bad := func(r rune) bool { return unicode.IsControl(r) && r != '\n' && r != '\t' }
	if !utf8.ValidString(desc) || strings.IndexFunc(desc, bad) >= 0 {
		return "", &ValidationError{Field: "description", Reason: "must not contain control characters other than line breaks and tabs"}
	}
	return desc, nil
}

// NormalizeVersionName trims a version name and validates it. Version names are
// kept case-sensitive (Git branch names are).
func NormalizeVersionName(s string) (string, error) {
	name := strings.TrimSpace(s)
	if name == "" || utf8.RuneCountInString(name) > maxVersionNameLength {
		return "", &ValidationError{Field: "name", Reason: "must be 1-" + strconv.Itoa(maxVersionNameLength) + " characters"}
	}
	if !utf8.ValidString(name) || strings.IndexFunc(name, func(r rune) bool { return unicode.IsControl(r) || unicode.IsSpace(r) }) >= 0 {
		return "", &ValidationError{Field: "name", Reason: "must not contain whitespace or control characters"}
	}
	return name, nil
}

// likePattern returns a MySQL LIKE pattern matching values that contain q. LIKE
// wildcards in q match literally. An empty q matches everything.
func likePattern(q string) (string, error) {
	q = strings.TrimSpace(q)
	if utf8.RuneCountInString(q) > maxSearchLength {
		return "", &ValidationError{Field: "q", Reason: "must be at most " + strconv.Itoa(maxSearchLength) + " characters"}
	}
	return database.ContainsPattern(q), nil
}

// collapseSpaces replaces runs of whitespace with a single space, so that names
// differing only in spacing are recognized as the same.
func collapseSpaces(s string) string {
	return strings.Join(strings.Fields(s), " ")
}
