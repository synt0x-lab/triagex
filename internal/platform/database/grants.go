package database

import (
	"context"
	"database/sql"
	"fmt"
	"regexp"
	"slices"
	"strings"
)

// applicationPrivileges are the privileges the application account needs:
// it reads and writes rows and nothing else, so it can neither change the schema nor
// drop the triggers that keep the audit log and the history append-only.
var applicationPrivileges = []string{"USAGE", "SELECT", "INSERT", "UPDATE", "DELETE"}

// grantPattern matches a privilege grant of SHOW GRANTS:
// GRANT <privileges> ON <object> TO <account> [WITH GRANT OPTION].
var grantPattern = regexp.MustCompile(`(?is)^GRANT\s+(.+?)\s+ON\s+(.+?)\s+TO\s+(.+)$`)

// ExcessGrants returns what the grants of the connected account allow beyond reading
// and writing rows: other privileges, the grant option, granted roles and proxy
// grants, one entry per grant line. An empty result means the account is DML-only.
func ExcessGrants(ctx context.Context, db *sql.DB) ([]string, error) {
	rows, err := db.QueryContext(ctx, "SHOW GRANTS")
	if err != nil {
		return nil, fmt.Errorf("database: reading the account's grants: %w", err)
	}
	defer func() { _ = rows.Close() }()
	var grants []string
	for rows.Next() {
		var g string
		if err := rows.Scan(&g); err != nil {
			return nil, fmt.Errorf("database: reading the account's grants: %w", err)
		}
		grants = append(grants, g)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("database: reading the account's grants: %w", err)
	}
	return excessOf(grants), nil
}

// excessOf returns the grant lines that allow more than applicationPrivileges.
func excessOf(grants []string) []string {
	var excess []string
	for _, g := range grants {
		g = strings.TrimSpace(g)
		m := grantPattern.FindStringSubmatch(g)
		if m == nil {
			// GRANT role TO account has no ON; anything unparsed is reported too.
			excess = append(excess, g)
			continue
		}
		privileges, target := strings.TrimSpace(m[1]), strings.ToUpper(m[3])
		if strings.HasPrefix(strings.ToUpper(privileges), "PROXY") || strings.Contains(target, "WITH GRANT OPTION") {
			excess = append(excess, g)
			continue
		}
		for _, p := range splitPrivileges(privileges) {
			// Column privileges look like "SELECT (a, b)": the privilege is the first word.
			name := strings.ToUpper(strings.TrimSpace(p))
			if i := strings.Index(name, "("); i >= 0 {
				name = strings.TrimSpace(name[:i])
			}
			if name != "" && !slices.Contains(applicationPrivileges, name) {
				excess = append(excess, g)
				break
			}
		}
	}
	return excess
}

// splitPrivileges splits a privilege list at the commas outside column lists.
func splitPrivileges(s string) []string {
	var out []string
	depth, start := 0, 0
	for i, r := range s {
		switch r {
		case '(':
			depth++
		case ')':
			depth--
		case ',':
			if depth == 0 {
				out = append(out, s[start:i])
				start = i + 1
			}
		}
	}
	return append(out, s[start:])
}
