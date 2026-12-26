package main

import (
	"bytes"
	"context"
	"database/sql"
	"errors"
	"fmt"
	"io"
	"strings"
	"time"

	"github.com/synt0x-lab/triagex/internal/authz"
	"github.com/synt0x-lab/triagex/internal/catalog"
	"github.com/synt0x-lab/triagex/internal/component"
	"github.com/synt0x-lab/triagex/internal/finding"
	"github.com/synt0x-lab/triagex/internal/importer/parser"
	"github.com/synt0x-lab/triagex/internal/importer/parser/cyclonedx"
	"github.com/synt0x-lab/triagex/internal/license"
	licensedb "github.com/synt0x-lab/triagex/internal/license/db"
	"github.com/synt0x-lab/triagex/internal/platform/pagination"
)

// Sizes of the component measurement: 500 products × 20 active versions × 2,000
// components = 20 million version components, over 20,000 packages, and an SBOM of 10,000
// components.
const (
	componentProducts   = 500
	componentVersions   = 20
	componentsPerVer    = 2000
	componentPackages   = 20_000
	componentSBOMSize   = 10_000
	componentMarker     = "measure-components"
	componentScopeShare = 25 // products of the team-scoped caller
	// Packages gplFirst … gplFirst+gplPackages-1 are under GPL-3.0-only: the versions
	// whose package range covers them, about a tenth.
	gplFirst    = 5000
	gplPackages = 20
)

// measureComponents times the import of a 10,000-component SBOM and the component
// view over 20 million version components. It creates its own team,
// products, assets, versions, scans and packages, all named with componentMarker,
// and removes them again, also when it fails. Nothing is audited: the import is
// timed below the upload (parse and write), which is what the components add.
func measureComponents(ctx context.Context, db *sql.DB, out io.Writer) (err error) {
	if err := cleanupComponents(ctx, db); err != nil {
		return err
	}
	// The measurement changes the license policy; it is restored after the
	// measurement's findings are removed.
	saved, err := saveLicensePolicy(ctx, db)
	if err != nil {
		return err
	}
	defer func() {
		cctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), time.Hour)
		defer cancel()
		start := time.Now()
		if cerr := cleanupComponents(cctx, db); cerr != nil {
			err = errors.Join(err, fmt.Errorf("cleanup: %w", cerr))
			return
		}
		if cerr := saved.restore(cctx, db); cerr != nil {
			err = errors.Join(err, fmt.Errorf("restoring the license policy: %w", cerr))
			return
		}
		fmt.Fprintf(out, "cleanup %s\n", time.Since(start).Round(time.Millisecond))
	}()
	// The first import evaluates with the default policy; the re-evaluation starts
	// from no evaluated state.
	if _, err := db.ExecContext(ctx, `UPDATE license_policy SET schema_version = NULL, document = NULL, revision = 0,
		updated_by = NULL, updated_at = NULL, evaluated_revision = NULL, evaluated_document = NULL,
		evaluated_normalizer = NULL, evaluated_at = NULL WHERE id = 1`); err != nil {
		return err
	}
	w, err := buildComponentWorld(ctx, db, out)
	if err != nil {
		return err
	}

	// The import: parse and write 10,000 components, first and replaced (10% changed).
	fmt.Fprintf(out, "\nimport of an SBOM of %d components with license findings (target < 30 s)\n", componentSBOMSize)
	for run, changed := range []int{0, componentSBOMSize / 10} {
		d, counts, fcounts, err := timeComponentImport(ctx, db, w, changed)
		if err != nil {
			return err
		}
		fmt.Fprintf(out, "  %-10s %10s  %+v  findings %+v\n", [...]string{"first", "replaced"}[run], d.Round(time.Millisecond), counts, fcounts)
	}

	if err := fillVersionComponents(ctx, db, w, out); err != nil {
		return err
	}

	cat := catalog.NewService(catalog.Options{DB: db, Authorizer: authz.System{}})
	// Unbounded, to measure the queries themselves (the server stops them after
	// database.query_timeout).
	global := component.NewService(component.Options{DB: db, Authorizer: authz.System{}, Catalog: cat})
	scoped := component.NewService(component.Options{DB: db, Authorizer: productScope(w.products[:componentScopeShare]), Catalog: cat})
	var log4j int64
	if err := db.QueryRowContext(ctx, "SELECT id FROM components WHERE package_key = ?", "pkg:maven/"+componentMarker+"/log4j-core").Scan(&log4j); err != nil {
		return err
	}
	fmt.Fprintf(out, "\ncomponent view over %d version components (median of %d; targets: who contains < 1 s, version list < 300 ms)\n",
		componentProducts*componentVersions*componentsPerVer, measureRuns)
	// The searches must find something: a fast empty answer measures nothing. The last
	// result is printed with the time.
	var result string
	searched := func(page pagination.Page[component.Summary], err error) error {
		if err != nil {
			return err
		}
		if len(page.Items) == 0 {
			return errors.New("no components found")
		}
		versions := 0
		for i := range page.Items {
			versions += page.Items[i].Versions
		}
		result = fmt.Sprintf("%d components in %d versions", len(page.Items), versions)
		return nil
	}
	cases := []struct {
		name string
		f    func() error
	}{
		{"search log4j (global)", func() error {
			return searched(global.Search(ctx, component.SearchOptions{Q: "log4j"}))
		}},
		{"search log4j (25 products)", func() error {
			return searched(scoped.Search(ctx, component.SearchOptions{Q: "log4j"}))
		}},
		{"search pkg:maven/ (all, global)", func() error {
			return searched(global.Search(ctx, component.SearchOptions{Q: "pkg:maven/" + componentMarker}))
		}},
		{"search pkg:maven/ (all, 25 products)", func() error {
			return searched(scoped.Search(ctx, component.SearchOptions{Q: "pkg:maven/" + componentMarker}))
		}},
		{"search …/pkg- (page of busy, global)", func() error {
			return searched(global.Search(ctx, component.SearchOptions{Q: "pkg:maven/" + componentMarker + "/pkg-"}))
		}},
		{"search …/pkg- (page of busy, 25 products)", func() error {
			return searched(scoped.Search(ctx, component.SearchOptions{Q: "pkg:maven/" + componentMarker + "/pkg-"}))
		}},
		{"component log4j (global)", func() error {
			_, err := global.Get(ctx, log4j, false)
			return err
		}},
		{"who contains log4j, page 1 (global)", func() error {
			_, err := global.Containers(ctx, log4j, component.ContainerOptions{})
			return err
		}},
		{"who contains log4j, page 1 (25 products)", func() error {
			_, err := scoped.Containers(ctx, log4j, component.ContainerOptions{})
			return err
		}},
		{"who contains log4j 2.14.1 (global)", func() error {
			_, err := global.Containers(ctx, log4j, component.ContainerOptions{ComponentVersion: "2.14.1"})
			return err
		}},
		{"version components, page 1", func() error {
			_, err := global.ListVersionComponents(ctx, w.versions[len(w.versions)/2], 50, "")
			return err
		}},
		{"version components, all pages", func() error {
			cursor := ""
			for {
				page, err := global.ListVersionComponents(ctx, w.versions[len(w.versions)/2], 200, cursor)
				if err != nil || page.NextCursor == "" {
					return err
				}
				cursor = page.NextCursor
			}
		}},
	}
	for _, c := range cases {
		result = ""
		d, err := median(c.f)
		if err != nil {
			return fmt.Errorf("%s: %w", c.name, err)
		}
		fmt.Fprintf(out, "  %-44s %10s  %s\n", c.name, d.Round(time.Microsecond), result)
	}
	return measureLicenseReevaluation(ctx, db, out)
}

// productScope sees findings (and components) of some products only.
type productScope []int64

func (p productScope) Authorize(context.Context, authz.Permission, authz.Resource) error { return nil }

func (p productScope) Scope(context.Context, authz.Permission) (authz.Filter, error) {
	return authz.Filter{ProductIDs: p}, nil
}

type componentWorld struct {
	team     int64
	products []int64
	assets   []int64 // one per product
	versions []int64 // componentVersions per product, in product order
	scan     int64   // the scan all filled rows name
}

func buildComponentWorld(ctx context.Context, db *sql.DB, out io.Writer) (*componentWorld, error) {
	start := time.Now()
	w := &componentWorld{}
	res, err := db.ExecContext(ctx, "INSERT INTO teams (slug, name) VALUES (?, ?)", componentMarker, componentMarker)
	if err != nil {
		return nil, err
	}
	if w.team, err = res.LastInsertId(); err != nil {
		return nil, err
	}
	for p := range componentProducts {
		res, err := db.ExecContext(ctx, "INSERT INTO products (team_id, slug, name, criticality) VALUES (?, ?, ?, 'medium')",
			w.team, fmt.Sprintf("%s-%03d", componentMarker, p), fmt.Sprintf("%s %03d", componentMarker, p))
		if err != nil {
			return nil, err
		}
		pid, _ := res.LastInsertId()
		w.products = append(w.products, pid)
		res, err = db.ExecContext(ctx, "INSERT INTO assets (product_id, type, name, identity_key) VALUES (?, 'repository', ?, ?)",
			pid, fmt.Sprintf("%s-%03d", componentMarker, p), fmt.Sprintf("github.com/%s/repo-%03d", componentMarker, p))
		if err != nil {
			return nil, err
		}
		aid, _ := res.LastInsertId()
		w.assets = append(w.assets, aid)
		for v := range componentVersions {
			res, err := db.ExecContext(ctx, "INSERT INTO versions (asset_id, name, kind) VALUES (?, ?, 'branch')", aid, fmt.Sprintf("release-%02d", v))
			if err != nil {
				return nil, err
			}
			vid, _ := res.LastInsertId()
			w.versions = append(w.versions, vid)
		}
		if _, err := db.ExecContext(ctx, "UPDATE assets SET default_version_id = ? WHERE id = ?", w.versions[len(w.versions)-1], aid); err != nil {
			return nil, err
		}
	}
	if w.scan, err = insertMeasureScan(ctx, db, w.products[0], w.assets[0], w.versions[0]); err != nil {
		return nil, err
	}
	fmt.Fprintf(out, "catalog: %d products, %d versions in %s\n", len(w.products), len(w.versions), time.Since(start).Round(time.Millisecond))
	return w, nil
}

// insertMeasureScan records a succeeded CycloneDX scan for the version components to
// name; it has no stored report.
func insertMeasureScan(ctx context.Context, db *sql.DB, product, asset, version int64) (int64, error) {
	key := fmt.Sprintf("%s/%d", componentMarker, time.Now().UnixNano())
	res, err := db.ExecContext(ctx,
		`INSERT INTO scans (product_id, asset_id, version_id, format, status, report_key, report_size, report_sha256,
		                    report_compressed, uploader_name, close_missing, uploaded_at, stats)
		 VALUES (?, ?, ?, 'cyclonedx', 'succeeded', ?, 1, UNHEX(SHA2(?, 256)), FALSE, ?, TRUE, ?, '{}')`,
		product, asset, version, key, key, componentMarker, time.Now().UTC())
	if err != nil {
		return 0, err
	}
	return res.LastInsertId()
}

// componentSBOM is a CycloneDX SBOM of componentSBOMSize Maven packages; changed of
// them have another version than in the first SBOM. Every tenth package is under
// GPL-3.0-only, which the default license policy denies: 1,000 license
// findings.
func componentSBOM(changed int) []byte {
	var b strings.Builder
	b.WriteString(`{"bomFormat":"CycloneDX","specVersion":"1.6","metadata":{"tools":{"components":[{"name":"measure","version":"1"}]},` +
		`"component":{"bom-ref":"root","type":"application","name":"app"}},"components":[`)
	deps := make([]string, 0, componentSBOMSize)
	for i := range componentSBOMSize {
		if i > 0 {
			b.WriteByte(',')
		}
		version := "1.0.0"
		if i < changed {
			version = "1.0.1"
		}
		lic := "Apache-2.0"
		if i%10 == 5 {
			lic = "GPL-3.0-only"
		}
		fmt.Fprintf(&b, `{"bom-ref":"c%d","type":"library","name":"lib-%05d","group":"%s","version":"%s","purl":"pkg:maven/%s/lib-%05d@%s","licenses":[{"license":{"id":%q}}]}`,
			i, i, componentMarker, version, componentMarker, i, version, lic)
		if i%10 == 0 {
			deps = append(deps, fmt.Sprintf(`"c%d"`, i))
		}
	}
	b.WriteString(`],"dependencies":[{"ref":"root","dependsOn":[` + strings.Join(deps, ",") + `]}]}`)
	return []byte(b.String())
}

// timeComponentImport parses an SBOM and writes its components into the first
// version in one transaction, as the import of a scan does, with the license findings
// of the components by the license policy in force.
func timeComponentImport(ctx context.Context, db *sql.DB, w *componentWorld, changed int) (time.Duration, component.Counts, finding.Counts, error) {
	scan, err := insertMeasureScan(ctx, db, w.products[0], w.assets[0], w.versions[0])
	if err != nil {
		return 0, component.Counts{}, finding.Counts{}, err
	}
	report := componentSBOM(changed)
	start := time.Now()
	tx, err := db.BeginTx(ctx, &sql.TxOptions{Isolation: sql.LevelReadCommitted})
	if err != nil {
		return 0, component.Counts{}, finding.Counts{}, err
	}
	defer func() { _ = tx.Rollback() }()
	imp, err := component.BeginImport(tx, component.ImportParams{
		ScanID: scan, ProductID: w.products[0], AssetID: w.assets[0], VersionID: w.versions[0],
		Format: parser.FormatCycloneDX, Tool: "measure", Full: true,
	})
	if err != nil {
		return 0, component.Counts{}, finding.Counts{}, err
	}
	var uploaded time.Time
	if err := tx.QueryRowContext(ctx, "SELECT uploaded_at FROM scans WHERE id = ?", scan).Scan(&uploaded); err != nil {
		return 0, component.Counts{}, finding.Counts{}, err
	}
	findings, err := finding.NewService(finding.Options{DB: db, Authorizer: authz.System{}}).BeginImport(ctx, tx, finding.ImportParams{
		ScanID: scan, UploadedAt: uploaded, ProductID: w.products[0], AssetID: w.assets[0], VersionID: w.versions[0],
		Format: parser.FormatCycloneDX, Tools: []string{"measure"}, CloseMissing: true,
	})
	if err != nil {
		return 0, component.Counts{}, finding.Counts{}, err
	}
	// The import parses the report twice: once to count, once to apply.
	for pass := range 2 {
		if _, err := parser.RunInventory(ctx, cyclonedx.Parser{}, bytes.NewReader(report), func(parser.Finding) error { return nil },
			func(c parser.Component) error {
				if pass == 1 {
					imp.Add(&c)
				}
				return nil
			}); err != nil {
			return 0, component.Counts{}, finding.Counts{}, err
		}
	}
	// As importer.addLicenseFindings: the policy in force, each finding once.
	policy, err := license.Load(ctx, licensedb.New(tx))
	if err != nil {
		return 0, component.Counts{}, finding.Counts{}, err
	}
	ev := license.NewEvaluator(&policy.Policy)
	seen := map[string]bool{}
	for _, c := range imp.Components() {
		fs, err := ev.Findings("measure", c)
		if err != nil {
			return 0, component.Counts{}, finding.Counts{}, err
		}
		for i := range fs {
			if key := strings.Join(fs[i].Identity.Components, "\x00"); !seen[key] {
				seen[key] = true
				if err := findings.Add(ctx, &fs[i]); err != nil {
					return 0, component.Counts{}, finding.Counts{}, err
				}
			}
		}
	}
	fcounts, err := findings.Finish(ctx)
	if err != nil {
		return 0, component.Counts{}, finding.Counts{}, err
	}
	counts, err := imp.Finish(ctx)
	if err != nil {
		return 0, component.Counts{}, finding.Counts{}, err
	}
	if err := tx.Commit(); err != nil {
		return 0, component.Counts{}, finding.Counts{}, err
	}
	return time.Since(start), counts, fcounts, nil
}

// fillVersionComponents gives every version componentsPerVer of componentPackages
// packages: version k holds the packages from (k × 97) on, so that each package is in
// a tenth of the versions. Package 0 is log4j-core, in versions 2.14.1 and 2.17.1.
func fillVersionComponents(ctx context.Context, db *sql.DB, w *componentWorld, out io.Writer) error {
	start := time.Now()
	var b strings.Builder
	args := []any{}
	flush := func() error {
		if len(args) == 0 {
			return nil
		}
		// Placeholders only: the values are bound.
		_, err := db.ExecContext(ctx, "INSERT INTO components (package_key, ecosystem, name, short_name) VALUES "+ //nolint:gosec // G202: placeholders only
			strings.TrimSuffix(b.String(), ",")+" ON DUPLICATE KEY UPDATE id = id", args...)
		b.Reset()
		args = args[:0]
		return err
	}
	for i := range componentPackages {
		name := fmt.Sprintf("%s/pkg-%05d", componentMarker, i)
		short := fmt.Sprintf("pkg-%05d", i)
		if i == 0 {
			name, short = componentMarker+"/log4j-core", "log4j-core"
		}
		b.WriteString("(?, 'maven', ?, ?),")
		args = append(args, "pkg:maven/"+name, name, short)
		if i%1000 == 999 {
			if err := flush(); err != nil {
				return err
			}
		}
	}
	if err := flush(); err != nil {
		return err
	}
	ids, err := measurePackageIDs(ctx, db)
	if err != nil {
		return err
	}
	var log4j int64
	if err := db.QueryRowContext(ctx, "SELECT id FROM components WHERE package_key = ?", "pkg:maven/"+componentMarker+"/log4j-core").Scan(&log4j); err != nil {
		return err
	}
	ids = append([]int64{log4j}, ids...)
	if len(ids) != componentPackages {
		return fmt.Errorf("%d packages, want %d", len(ids), componentPackages)
	}
	// The packages of a version are a contiguous range of the package IDs list, but
	// the IDs need not be contiguous: insert from Go in batches.
	const batch = 2000
	cols := 12
	for k, vid := range w.versions {
		p := k / componentVersions
		var sb strings.Builder
		vals := make([]any, 0, batch*cols)
		sb.WriteString(`INSERT INTO version_components (version_id, component_id, asset_id, product_id, format, tool,
			component_version, package_url, dependency, licenses, first_scan_id, last_scan_id) VALUES `)
		for j := range componentsPerVer {
			idx := (k*97 + j) % componentPackages
			version := "1.0.0"
			if idx == 0 {
				version = [...]string{"2.14.1", "2.17.1"}[k%2]
			}
			if j > 0 {
				sb.WriteByte(',')
			}
			sb.WriteString("(?,?,?,?,'cyclonedx','syft',?,'',?,?,?,?)")
			dep := "transitive"
			if j%10 == 0 {
				dep = "direct"
			}
			lic := "Apache-2.0"
			if idx >= gplFirst && idx < gplFirst+gplPackages {
				lic = "GPL-3.0-only"
			}
			vals = append(vals, vid, ids[idx], w.assets[p], w.products[p], version, dep, lic, w.scan, w.scan)
		}
		if _, err := db.ExecContext(ctx, sb.String(), vals...); err != nil {
			return err
		}
		if k%1000 == 999 {
			fmt.Fprintf(out, "  %d of %d versions filled (%s)\n", k+1, len(w.versions), time.Since(start).Round(time.Second))
		}
	}
	fmt.Fprintf(out, "filled %d version components in %s\n", len(w.versions)*componentsPerVer, time.Since(start).Round(time.Second))
	// The scopes the version components belong to: the license.reevaluate job
	// re-applies the findings of scopes with a scan.
	if _, err := db.ExecContext(ctx, `INSERT INTO scan_scopes (version_id, format, tool, last_scan_id, last_uploaded_at, updated_at)
		SELECT v.id, 'cyclonedx', 'syft', ?, NOW(6), NOW(6) FROM versions v JOIN assets a ON a.id = v.asset_id
		JOIN products p ON p.id = a.product_id WHERE p.team_id = ?`, w.scan, w.team); err != nil {
		return err
	}
	if _, err := db.ExecContext(ctx, "ANALYZE TABLE components, version_components"); err != nil {
		return err
	}
	return nil
}

// measurePackageIDs returns the IDs of the measurement's pkg-* packages by name.
func measurePackageIDs(ctx context.Context, db *sql.DB) ([]int64, error) {
	rows, err := db.QueryContext(ctx, "SELECT id FROM components WHERE package_key LIKE ? ORDER BY package_key",
		"pkg:maven/"+componentMarker+"/pkg-%")
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	ids := make([]int64, 0, componentPackages)
	for rows.Next() {
		var id int64
		if err := rows.Scan(&id); err != nil {
			return nil, err
		}
		ids = append(ids, id)
	}
	return ids, rows.Err()
}

// cleanupComponents removes everything measureComponents created.
func cleanupComponents(ctx context.Context, db *sql.DB) error {
	products := "SELECT p.id FROM products p JOIN teams t ON t.id = p.team_id WHERE t.slug = '" + componentMarker + "'"
	if err := cleanupLicenseFindings(ctx, db, products); err != nil {
		return err
	}
	for {
		res, err := db.ExecContext(ctx, "DELETE FROM version_components WHERE product_id IN ("+products+") LIMIT 50000")
		if err != nil {
			return err
		}
		if n, _ := res.RowsAffected(); n == 0 {
			break
		}
	}
	stmts := []string{
		"DELETE FROM components WHERE package_key LIKE 'pkg:maven/" + componentMarker + "/%' AND NOT EXISTS (SELECT 1 FROM version_components vc WHERE vc.component_id = components.id)",
		"DELETE FROM scans WHERE product_id IN (" + products + ")",
		"UPDATE assets SET default_version_id = NULL WHERE product_id IN (" + products + ")",
		"DELETE v FROM versions v JOIN assets a ON a.id = v.asset_id WHERE a.product_id IN (" + products + ")",
		"DELETE FROM assets WHERE product_id IN (" + products + ")",
		"DELETE p FROM products p JOIN teams t ON t.id = p.team_id WHERE t.slug = '" + componentMarker + "'",
		"DELETE FROM teams WHERE slug = '" + componentMarker + "'",
	}
	for _, s := range stmts {
		if _, err := db.ExecContext(ctx, s); err != nil {
			return fmt.Errorf("%s: %w", s, err)
		}
	}
	return nil
}
