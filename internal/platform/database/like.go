package database

import "strings"

var likeEscaper = strings.NewReplacer(`\`, `\\`, `%`, `\%`, `_`, `\_`)

// ContainsPattern returns a LIKE pattern matching values that contain s. LIKE
// wildcards in s match literally (MySQL's default escape character is the
// backslash). An empty s matches everything.
func ContainsPattern(s string) string {
	return "%" + likeEscaper.Replace(s) + "%"
}

// PrefixPattern returns a LIKE pattern matching values that start with s, with
// the same escaping as ContainsPattern. Unlike a contains pattern, it can use an index.
func PrefixPattern(s string) string {
	return likeEscaper.Replace(s) + "%"
}
