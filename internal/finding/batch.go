package finding

import (
	"context"
	"database/sql"
	"fmt"
	"slices"
	"strings"
	"unicode/utf8"
)

// execer is satisfied by *sql.Tx and *sql.DB.
type execer interface {
	ExecContext(ctx context.Context, query string, args ...any) (sql.Result, error)
}

// insertRows executes a multi-row INSERT of len(args)/len(cols) rows into table,
// followed by suffix (e.g. an ON DUPLICATE KEY UPDATE clause). The statement is built
// from constant table and column names only; all values are bound parameters.
//
// authz: by its callers, like the sqlc queries: the import of a
// scan authorized by its upload, and the version rows of a decision or proposal of a
// finding locked and authorized by Service.triage.
func insertRows(ctx context.Context, conn execer, table string, cols []string, args []any, suffix string) error {
	if len(args) == 0 {
		return nil
	}
	if len(args)%len(cols) != 0 {
		return fmt.Errorf("finding: %d values for %d columns of %s", len(args), len(cols), table)
	}
	row := "(" + strings.TrimSuffix(strings.Repeat("?,", len(cols)), ",") + ")"
	rows := len(args) / len(cols)
	var b strings.Builder
	b.Grow(64 + len(table) + 16*len(cols) + rows*(len(row)+1) + len(suffix))
	b.WriteString("INSERT INTO ")
	b.WriteString(table)
	b.WriteString(" (")
	b.WriteString(strings.Join(cols, ", "))
	b.WriteString(") VALUES ")
	for i := range rows {
		if i > 0 {
			b.WriteByte(',')
		}
		b.WriteString(row)
	}
	if suffix != "" {
		b.WriteByte(' ')
		b.WriteString(suffix)
	}
	if _, err := conn.ExecContext(ctx, b.String(), args...); err != nil {
		return fmt.Errorf("finding: writing %d rows of %s: %w", rows, table, err)
	}
	return nil
}

// updateIfNewer returns ON DUPLICATE KEY UPDATE assignments that take the new row's
// values only when it was seen at least as late as the stored row, so that a scan of
// another version uploaded earlier does not overwrite newer data. The row alias of
// the inserted values must be "new"; last_seen_at must be assigned after these,
// because MySQL evaluates the assignments in order.
func updateIfNewer(table string, cols ...string) string {
	parts := make([]string, len(cols))
	for i, c := range cols {
		parts[i] = fmt.Sprintf("%[1]s = IF(new.last_seen_at >= %[2]s.last_seen_at, new.%[1]s, %[2]s.%[1]s)", c, table)
	}
	return strings.Join(parts, ", ")
}

// maxFixedVersions is the length of occurrence_sources.fixed_versions (characters).
const maxFixedVersions = 1024

// canonicalVersions returns fixed versions in their canonical form:
// unique, sorted by bytes, joined with ", ", leaving out versions that would make
// it longer than the column. It is a grouping key, not a version order.
func canonicalVersions(vs []string) string {
	vs = slices.Clone(vs)
	slices.Sort(vs)
	vs = slices.Compact(vs)
	var b strings.Builder
	n := 0
	for _, v := range vs {
		if v == "" {
			continue
		}
		add := utf8.RuneCountInString(v)
		if n > 0 {
			add += 2
		}
		if n+add > maxFixedVersions {
			continue
		}
		if n > 0 {
			b.WriteString(", ")
		}
		b.WriteString(v)
		n += add
	}
	return b.String()
}

// pairs returns "(?,?),(?,?),..." for n row constructors of two values.
func pairs(n int) string {
	return strings.TrimSuffix(strings.Repeat("(?,?),", n), ",")
}

// list returns "?,?,..." for n values.
func list(n int) string {
	return strings.TrimSuffix(strings.Repeat("?,", n), ",")
}
