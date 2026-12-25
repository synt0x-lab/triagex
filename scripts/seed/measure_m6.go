package main

import (
	"context"
	"database/sql"
	"fmt"
	"io"
	"time"

	"github.com/synt0x-lab/triagex/internal/authz"
	"github.com/synt0x-lab/triagex/internal/catalog"
	"github.com/synt0x-lab/triagex/internal/finding"
	"github.com/synt0x-lab/triagex/internal/metrics"
	"github.com/synt0x-lab/triagex/internal/severity"
)

// measureM6 times the asset context filters of Milestone 6 part 3 on the
// seeded database: the findings list by effective tag, product tag, environment and
// exposure, and the dashboards and trends by product tag.
//
// It first gives the seeded catalog a deterministic context (idempotent): assets get
// environments and exposures by ID, every tenth product the tag pci, every tenth
// asset data:pii, the smallest product tier:gold and one asset of the largest product
// the tag rare. This changes the catalog of the measured database; the findings stay.
func measureM6(ctx context.Context, db *sql.DB, out io.Writer) error {
	var bigProduct, smallProduct, bigTeam, rareAsset int64
	if err := db.QueryRowContext(ctx,
		"SELECT product_id FROM findings GROUP BY product_id ORDER BY COUNT(*) DESC LIMIT 1").Scan(&bigProduct); err != nil {
		return err
	}
	if err := db.QueryRowContext(ctx,
		"SELECT product_id FROM findings GROUP BY product_id ORDER BY COUNT(*), product_id LIMIT 1").Scan(&smallProduct); err != nil {
		return err
	}
	if err := db.QueryRowContext(ctx, `SELECT p.team_id FROM findings f JOIN products p ON p.id = f.product_id
		GROUP BY p.team_id ORDER BY COUNT(*) DESC LIMIT 1`).Scan(&bigTeam); err != nil {
		return err
	}
	// The asset of the largest product with the fewest findings: a rare asset tag
	// in a product whose other findings the list has to skip.
	if err := db.QueryRowContext(ctx, `SELECT a.id FROM assets a LEFT JOIN findings f ON f.asset_id = a.id
		WHERE a.product_id = ? GROUP BY a.id HAVING COUNT(f.id) > 0 ORDER BY COUNT(f.id), a.id LIMIT 1`, bigProduct).Scan(&rareAsset); err != nil {
		return err
	}
	for _, stmt := range []string{
		`UPDATE assets SET environment = ELT(id % 4 + 1, 'production', 'staging', 'development', 'none'),
			exposure = IF(id % 10 < 2, 'internet_facing', IF(id % 10 < 6, 'internal', 'unknown'))`,
		`INSERT IGNORE INTO tags (tag_key, tag_value, description) VALUES
			('pci', '', 'PCI DSS scope'), ('data', 'pii', 'Personal data'), ('tier', 'gold', 'Gold tier'), ('rare', '', 'One asset')`,
		`INSERT IGNORE INTO product_tags (product_id, tag_id)
			SELECT p.id, t.id FROM products p JOIN tags t ON t.name = 'pci' WHERE p.id % 10 = 0`,
		`INSERT IGNORE INTO asset_tags (asset_id, tag_id)
			SELECT a.id, t.id FROM assets a JOIN tags t ON t.name = 'data:pii' WHERE a.id % 10 = 3`,
	} {
		if _, err := db.ExecContext(ctx, stmt); err != nil {
			return fmt.Errorf("preparing the catalog: %w", err)
		}
	}
	if _, err := db.ExecContext(ctx, `INSERT IGNORE INTO product_tags (product_id, tag_id)
		SELECT ?, id FROM tags WHERE name = 'tier:gold'`, smallProduct); err != nil {
		return err
	}
	if _, err := db.ExecContext(ctx, `INSERT IGNORE INTO asset_tags (asset_id, tag_id)
		SELECT ?, id FROM tags WHERE name = 'rare'`, rareAsset); err != nil {
		return err
	}

	var total, pci, pii, production, internet, rare int
	for _, c := range []struct {
		n     *int
		query string
	}{
		{&total, "SELECT COUNT(*) FROM findings"},
		{&pci, `SELECT COUNT(*) FROM findings f JOIN product_tags pt ON pt.product_id = f.product_id
			JOIN tags t ON t.id = pt.tag_id AND t.name = 'pci'`},
		{&pii, `SELECT COUNT(*) FROM findings f JOIN asset_tags at ON at.asset_id = f.asset_id
			JOIN tags t ON t.id = at.tag_id AND t.name = 'data:pii'`},
		{&production, "SELECT COUNT(*) FROM findings f JOIN assets a ON a.id = f.asset_id WHERE a.environment = 'production'"},
		{&internet, "SELECT COUNT(*) FROM findings f JOIN assets a ON a.id = f.asset_id WHERE a.exposure = 'internet_facing'"},
		{&rare, fmt.Sprintf("SELECT COUNT(*) FROM findings WHERE asset_id = %d", rareAsset)},
	} {
		if err := db.QueryRowContext(ctx, c.query).Scan(c.n); err != nil {
			return err
		}
	}
	fmt.Fprintf(out, "%d findings; tag pci (product) %d, data:pii (asset) %d, production %d, internet-facing %d, "+
		"rare (one asset of product %d) %d\n\n", total, pci, pii, production, internet, bigProduct, rare)

	// The products tagged pci as a plain product filter: the baseline of the tag cases.
	pciProducts, err := taggedProducts(ctx, db, "pci")
	if err != nil {
		return err
	}

	svc := finding.NewService(finding.Options{DB: db, Authorizer: authz.System{}})
	prod := []catalog.Environment{catalog.EnvironmentProduction}
	internetFacing := []catalog.Exposure{catalog.ExposureInternetFacing}
	product, team := []int64{bigProduct}, []int64{bigTeam}
	severe := []severity.Level{severity.Critical, severity.High}
	cases := []struct {
		name string
		opts finding.ListOptions
		deep bool
	}{
		{"global, default", finding.ListOptions{}, false},
		{"pci products as product filter", finding.ListOptions{ProductIDs: pciProducts}, true},
		{"global, tag pci (product)", finding.ListOptions{Tags: []string{"pci"}}, true},
		{"global, product_tag pci", finding.ListOptions{ProductTags: []string{"pci"}}, true},
		{"global, active, tag pci", finding.ListOptions{Active: true, Tags: []string{"pci"}}, true},
		{"global, tag data:pii (asset)", finding.ListOptions{Tags: []string{"data:pii"}}, true},
		{"global, tag tier:gold (1 product)", finding.ListOptions{Tags: []string{"tier:gold"}}, false},
		{"global, tag rare (1 asset)", finding.ListOptions{Tags: []string{"rare"}}, false},
		{"global, production", finding.ListOptions{Environments: prod}, true},
		{"global, internet-facing, crit+high", finding.ListOptions{Active: true, Exposures: internetFacing, Severities: severe}, true},
		{"global, prod+internet+data:pii", finding.ListOptions{Environments: prod, Exposures: internetFacing, Tags: []string{"data:pii"}}, true},
		{"large team, default", finding.ListOptions{TeamIDs: team}, true},
		{"large team, production", finding.ListOptions{TeamIDs: team, Environments: prod}, true},
		{"large team, active, tag data:pii", finding.ListOptions{TeamIDs: team, Active: true, Tags: []string{"data:pii"}}, false},
		{"large product, internet-facing", finding.ListOptions{ProductIDs: product, Exposures: internetFacing}, true},
		{"large product, tag rare", finding.ListOptions{ProductIDs: product, Tags: []string{"rare"}}, false},
		{"large product, by ID, production", finding.ListOptions{ProductIDs: product, Environments: prod, Sort: finding.Sort{Key: finding.SortID, Desc: true}}, false},
	}
	fmt.Fprintf(out, "%-38s %10s %10s\n", "case (median of 5, 50 rows)", "page 1", "page 20")
	for i := range cases {
		c := &cases[i]
		first, cursor, err := timeList(ctx, svc, c.opts)
		if err != nil {
			return fmt.Errorf("%s: %w", c.name, err)
		}
		deep := "-"
		if c.deep && cursor != "" {
			opts := c.opts
			opts.Cursor = cursor
			for range 18 {
				page, err := svc.List(ctx, withLimit(opts))
				if err != nil {
					return err
				}
				opts.Cursor = page.NextCursor
			}
			if opts.Cursor != "" {
				d, _, err := timeList(ctx, svc, opts)
				if err != nil {
					return fmt.Errorf("%s, page 20: %w", c.name, err)
				}
				deep = format(d)
			}
		}
		fmt.Fprintf(out, "%-38s %10s %10s\n", c.name, format(first), deep)
	}

	ms := metrics.NewService(metrics.Options{DB: db, Authorizer: authz.System{}})
	yesterday := time.Now().UTC().Truncate(24*time.Hour).AddDate(0, 0, -1)
	twoYears := metrics.TrendOptions{From: yesterday.AddDate(0, 0, -(metrics.MaxTrendDays - 1)), To: yesterday, Tags: []string{"pci"}}
	pciOnly := metrics.DashboardOptions{Tags: []string{"pci"}}
	fmt.Fprintf(out, "\n%-38s %10s\n", "dashboards (median of 5)", "time")
	for _, c := range []struct {
		name string
		f    func() error
	}{
		{"global dashboard", func() error { _, err := ms.Global(ctx, metrics.DashboardOptions{}); return err }},
		{"global dashboard, tag pci", func() error { _, err := ms.Global(ctx, pciOnly); return err }},
		{"team dashboard, tag pci", func() error { _, err := ms.Team(ctx, bigTeam, pciOnly); return err }},
		{"global trends, 2 years daily, pci", func() error { _, err := ms.GlobalTrends(ctx, twoYears); return err }},
	} {
		d, err := median(c.f)
		if err != nil {
			return fmt.Errorf("%s: %w", c.name, err)
		}
		fmt.Fprintf(out, "%-38s %10s\n", c.name, format(d))
	}
	return nil
}

// taggedProducts returns the IDs of the products with a tag.
func taggedProducts(ctx context.Context, db *sql.DB, tag string) ([]int64, error) {
	rows, err := db.QueryContext(ctx, `SELECT pt.product_id FROM product_tags pt JOIN tags t ON t.id = pt.tag_id
		WHERE t.name = ? ORDER BY pt.product_id`, tag)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var ids []int64
	for rows.Next() {
		var id int64
		if err := rows.Scan(&id); err != nil {
			return nil, err
		}
		ids = append(ids, id)
	}
	return ids, rows.Err()
}
