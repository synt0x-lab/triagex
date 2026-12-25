package component

import (
	"cmp"
	"context"
	"database/sql"
	"errors"
	"fmt"
	"slices"
	"strings"

	"github.com/synt0x-lab/triagex/internal/component/db"
	"github.com/synt0x-lab/triagex/internal/importer/parser"
)

// Rows per INSERT statement: 12 parameters per version component, well below the
// 65,535 placeholders of a prepared statement.
const batchSize = 1000

// Counts are what the import of an SBOM changed in a version's components.
type Counts struct {
	// Reported is the number of distinct components (package and version) of the
	// SBOM for the version.
	Reported int `json:"reported"`
	// Added are the components the version did not list before in the scope.
	Added int `json:"added"`
	// Removed are the components the scope listed that the SBOM no longer does (full
	// scans only).
	Removed int `json:"removed"`
}

// ImportParams identify the version and scope an import writes.
type ImportParams struct {
	ScanID    int64
	ProductID int64
	AssetID   int64
	VersionID int64
	Format    parser.Format
	Tool      string
	// Full: the SBOM lists every component of the scope, so that components it no
	// longer lists are removed. Partial scans only add and update.
	Full bool
}

// Import collects the components of one version from an SBOM and writes them in
// Finish, in the transaction of the scan's import. The caller has locked the scope
// (finding.BeginImport), so that a superseded scan writes nothing.
type Import struct {
	tx    *sql.Tx
	p     ImportParams
	items map[itemKey]*parser.Component
}

type itemKey struct{ key, version string }

// BeginImport starts the import of a version's components.
func BeginImport(tx *sql.Tx, p ImportParams) (*Import, error) {
	if p.ScanID == 0 || p.ProductID == 0 || p.AssetID == 0 || p.VersionID == 0 || p.Format == "" || p.Tool == "" {
		return nil, errors.New("component: import parameters are incomplete")
	}
	return &Import{tx: tx, p: p, items: map[itemKey]*parser.Component{}}, nil
}

// Add records a component. A component listed twice (the same package and version,
// for example at two paths of an image) is one: it is direct when either is, and
// keeps the first package URL and licenses that are not empty.
func (imp *Import) Add(c *parser.Component) {
	k := itemKey{key: c.Key(), version: c.Version}
	prev, ok := imp.items[k]
	if !ok {
		cp := *c
		imp.items[k] = &cp
		return
	}
	prev.Dependency = merge(prev.Dependency, c.Dependency)
	if prev.PackageURL == "" {
		prev.PackageURL = c.PackageURL
	}
	if prev.Licenses == "" {
		prev.Licenses = c.Licenses
	}
}

// Components returns the components collected so far, de-duplicated, in key order.
func (imp *Import) Components() []*parser.Component {
	items := make([]*parser.Component, 0, len(imp.items))
	for _, c := range imp.items {
		items = append(items, c)
	}
	slices.SortFunc(items, func(a, b *parser.Component) int {
		return cmp.Or(strings.Compare(a.Key(), b.Key()), strings.Compare(a.Version, b.Version))
	})
	return items
}

// merge returns the stronger of two dependency kinds: direct, transitive, unknown.
func merge(a, b parser.Dependency) parser.Dependency {
	rank := func(d parser.Dependency) int {
		switch d {
		case parser.DependencyDirect:
			return 2
		case parser.DependencyTransitive:
			return 1
		}
		return 0
	}
	if rank(b) > rank(a) {
		return b
	}
	return a
}

// Finish writes the components: new packages into the catalog, the version's
// components of the scope (inserted or updated to this scan), and for full scans
// removes the components the SBOM no longer lists. Rows are written in key order, so
// that concurrent imports lock them in the same order.
func (imp *Import) Finish(ctx context.Context) (Counts, error) {
	items := imp.Components()
	ids, err := imp.catalog(ctx, items)
	if err != nil {
		return Counts{}, err
	}
	cols := []string{
		"version_id", "component_id", "asset_id", "product_id", "format", "tool", "component_version",
		"package_url", "dependency", "licenses", "first_scan_id", "last_scan_id",
	}
	const update = "AS new ON DUPLICATE KEY UPDATE package_url = new.package_url, dependency = new.dependency, " +
		"licenses = new.licenses, last_scan_id = new.last_scan_id"
	for chunk := range slices.Chunk(items, batchSize) {
		args := make([]any, 0, len(chunk)*len(cols))
		for _, c := range chunk {
			args = append(args, imp.p.VersionID, ids[c.Key()], imp.p.AssetID, imp.p.ProductID, string(imp.p.Format),
				imp.p.Tool, c.Version, c.PackageURL, string(c.Dependency), c.Licenses, imp.p.ScanID, imp.p.ScanID)
		}
		if err := insertRows(ctx, imp.tx, "version_components", cols, args, update); err != nil {
			return Counts{}, err
		}
	}
	q := db.New(imp.tx)
	counts := Counts{Reported: len(items)}
	if imp.p.Full {
		n, err := q.DeleteStaleVersionComponents(ctx, db.DeleteStaleVersionComponentsParams{
			VersionID: imp.p.VersionID, Format: string(imp.p.Format), Tool: imp.p.Tool, ScanID: imp.p.ScanID,
		})
		if err != nil {
			return Counts{}, fmt.Errorf("component: removing components of version %d: %w", imp.p.VersionID, err)
		}
		counts.Removed = int(n)
	}
	added, err := q.CountNewVersionComponents(ctx, db.CountNewVersionComponentsParams{
		VersionID: imp.p.VersionID, Format: string(imp.p.Format), Tool: imp.p.Tool, ScanID: imp.p.ScanID,
	})
	if err != nil {
		return Counts{}, fmt.Errorf("component: counting components of version %d: %w", imp.p.VersionID, err)
	}
	counts.Added = int(added)
	return counts, nil
}

// catalog inserts the packages of items that the catalog lacks and returns the IDs
// of all, by package key. items are sorted by key.
func (imp *Import) catalog(ctx context.Context, items []*parser.Component) (map[string]int64, error) {
	ids := make(map[string]int64, len(items))
	keys := make([]string, 0, len(items))
	seen := make(map[string]bool, len(items))
	cols := []string{"package_key", "ecosystem", "name", "short_name"}
	var args []any
	for _, c := range items {
		k := c.Key()
		if seen[k] {
			continue
		}
		seen[k] = true
		keys = append(keys, k)
		args = append(args, k, c.Ecosystem, catalogName(c), shortName(catalogName(c)))
	}
	// The catalog is shared by all imports: an existing row is left as it is (the
	// name of a package is its key's), and no lock beyond the key is taken.
	for start := 0; start < len(keys); start += batchSize {
		end := min(start+batchSize, len(keys))
		if err := insertRows(ctx, imp.tx, "components", cols, args[start*len(cols):end*len(cols)],
			"AS new ON DUPLICATE KEY UPDATE id = components.id"); err != nil {
			return nil, err
		}
		rows, err := db.New(imp.tx).ListComponentIDs(ctx, keys[start:end])
		if err != nil {
			return nil, fmt.Errorf("component: reading component IDs: %w", err)
		}
		for _, r := range rows {
			ids[r.PackageKey] = r.ID
		}
	}
	for _, k := range keys {
		if ids[k] == 0 {
			return nil, fmt.Errorf("component: package %q is missing from the catalog", k)
		}
	}
	return ids, nil
}

// catalogName is the display name of a package in the catalog: the package URL's
// namespace and name, so that every SBOM names a package alike, else the
// document's name.
func catalogName(c *parser.Component) string {
	if n := parser.PURLName(c.PackageURL); n != "" {
		return truncate(n, parser.MaxComponentNameLength)
	}
	return c.Name
}

// shortName is the last segment of a name: "log4j-core" of
// "org.apache.logging.log4j/log4j-core", "utils" of "@acme/utils".
func shortName(name string) string {
	if i := strings.LastIndexByte(name, '/'); i >= 0 && i+1 < len(name) {
		name = name[i+1:]
	}
	return truncate(name, 255)
}

func truncate(s string, n int) string {
	r := []rune(s)
	if len(r) <= n {
		return s
	}
	return string(r[:n])
}

// execer is satisfied by *sql.Tx and *sql.DB.
type execer interface {
	ExecContext(ctx context.Context, query string, args ...any) (sql.Result, error)
}

// insertRows executes a multi-row INSERT of len(args)/len(cols) rows into table,
// followed by suffix. The statement is built from constant table and column names
// only; all values are bound parameters.
//
// authz: by its caller, Import.Finish: the import of a scan authorized by its upload.
func insertRows(ctx context.Context, conn execer, table string, cols []string, args []any, suffix string) error {
	if len(args) == 0 {
		return nil
	}
	if len(args)%len(cols) != 0 {
		return fmt.Errorf("component: %d values for %d columns of %s", len(args), len(cols), table)
	}
	row := "(" + strings.TrimSuffix(strings.Repeat("?,", len(cols)), ",") + ")"
	rows := len(args) / len(cols)
	var b strings.Builder
	b.Grow(64 + 16*len(cols) + rows*(len(row)+1) + len(suffix))
	b.WriteString("INSERT INTO " + table + " (" + strings.Join(cols, ", ") + ") VALUES ")
	for i := range rows {
		if i > 0 {
			b.WriteByte(',')
		}
		b.WriteString(row)
	}
	b.WriteString(" " + suffix)
	if _, err := conn.ExecContext(ctx, b.String(), args...); err != nil {
		return fmt.Errorf("component: writing %d rows of %s: %w", rows, table, err)
	}
	return nil
}
