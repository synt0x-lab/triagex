package main

import (
	"bytes"
	"context"
	"database/sql"
	"fmt"
	"io"
	"log/slog"
	"os"
	"slices"
	"time"

	"github.com/synt0x-lab/triagex/internal/authz"
	"github.com/synt0x-lab/triagex/internal/catalog"
	"github.com/synt0x-lab/triagex/internal/finding"
	"github.com/synt0x-lab/triagex/internal/importer"
	"github.com/synt0x-lab/triagex/internal/importer/parser"
	"github.com/synt0x-lab/triagex/internal/platform/jobs"
	"github.com/synt0x-lab/triagex/internal/platform/storage"
)

// measureRemediation times on the seeded database: the remediation views, a branch
// gate on a version with about 50,000 findings, rule groups, and an import of a report
// with 1,000 targets. The imports write a new product with 1,111 hosts; nothing else is
// changed.
//
// part selects "reads", "imports" or "all".
func measureRemediation(ctx context.Context, db *sql.DB, out io.Writer, part string) error {
	if part != "all" && part != "reads" && part != "imports" {
		return fmt.Errorf("unknown -remediation-part %q (reads, imports or all)", part)
	}
	if part != "imports" {
		svc := finding.NewService(finding.Options{DB: db, Authorizer: authz.System{}})
		if err := measureRemediationReads(ctx, db, svc, out); err != nil {
			return err
		}
	}
	if part == "reads" {
		return nil
	}
	return measureImports(ctx, db, out, 1000, 50)
}

// median runs f once to warm up, then measureRuns times, and returns the median.
func median(f func() error) (time.Duration, error) {
	if err := f(); err != nil {
		return 0, err
	}
	times := make([]time.Duration, measureRuns)
	for i := range times {
		start := time.Now()
		if err := f(); err != nil {
			return 0, err
		}
		times[i] = time.Since(start)
	}
	slices.Sort(times)
	return times[len(times)/2], nil
}

func measureRemediationReads(ctx context.Context, db *sql.DB, svc *finding.Service, out io.Writer) error {
	var bigProduct, midProduct, remediationVersion, gateVersion, gateScan int64
	var inProduct, inMid, remediationOccurrences, gateActive int
	if err := db.QueryRowContext(ctx,
		"SELECT product_id, COUNT(*) FROM findings GROUP BY product_id ORDER BY COUNT(*) DESC LIMIT 1").Scan(&bigProduct, &inProduct); err != nil {
		return err
	}
	// The product closest to 50,000 findings, like the dashboard targets.
	if err := db.QueryRowContext(ctx, `SELECT product_id, COUNT(*) FROM findings GROUP BY product_id
		ORDER BY ABS(COUNT(*) - 50000), product_id LIMIT 1`).Scan(&midProduct, &inMid); err != nil {
		return err
	}
	// The version with the most open, active vulnerability occurrences: the largest
	// remediation view.
	if err := db.QueryRowContext(ctx, `SELECT o.version_id, COUNT(*) FROM occurrences o JOIN findings f ON f.id = o.finding_id
		WHERE f.product_id = ? AND f.kind = 'vulnerability' AND o.status = 'open' AND o.triage_state IN ('new', 'confirmed')
		GROUP BY o.version_id ORDER BY COUNT(*) DESC LIMIT 1`, bigProduct).Scan(&remediationVersion, &remediationOccurrences); err != nil {
		return err
	}
	// A branch (not the default version) with about 50,000 active occurrences, and its
	// Trivy scan: the branch gate compares it with the default version.
	if err := db.QueryRowContext(ctx, `SELECT o.version_id, COUNT(*) FROM occurrences o
		JOIN versions v ON v.id = o.version_id JOIN assets a ON a.id = v.asset_id
		WHERE o.status = 'open' AND o.triage_state IN ('new', 'confirmed') AND a.default_version_id <> v.id
		GROUP BY o.version_id ORDER BY ABS(COUNT(*) - 50000), o.version_id LIMIT 1`).Scan(&gateVersion, &gateActive); err != nil {
		return err
	}
	if err := db.QueryRowContext(ctx, "SELECT id FROM scans WHERE version_id = ? AND format = 'trivy'", gateVersion).Scan(&gateScan); err != nil {
		return err
	}
	fmt.Fprintf(out, "largest product %d (%d findings), product %d (%d findings); remediation version %d (%d active vulnerability occurrences); "+
		"gate version %d (%d active occurrences, scan %d)\n\n",
		bigProduct, inProduct, midProduct, inMid, remediationVersion, remediationOccurrences, gateVersion, gateActive, gateScan)

	rules := func(s ...string) []finding.GateRule {
		out := make([]finding.GateRule, len(s))
		for i, r := range s {
			out[i], _ = finding.ParseGateRule(r)
		}
		return out
	}
	product, mid := []int64{bigProduct}, []int64{midProduct}
	cases := []struct {
		name   string
		target string
		f      func() error
	}{
		{"remediation, largest version", "< 1 s", func() error { _, err := svc.VersionRemediation(ctx, remediationVersion); return err }},
		{"remediation, largest product", "< 1 s", func() error { _, err := svc.ProductRemediation(ctx, bigProduct); return err }},
		{"gate, introduced:high active:critical", "< 1 s", func() error {
			_, err := svc.Gate(ctx, gateScan, rules("introduced:high", "active:critical"), finding.GateOptions{})
			return err
		}},
		{"gate, introduced:info", "< 1 s", func() error {
			_, err := svc.Gate(ctx, gateScan, rules("introduced:info"), finding.GateOptions{})
			return err
		}},
		{"gate, new:high active:high", "< 1 s", func() error {
			_, err := svc.Gate(ctx, gateScan, rules("new:high", "active:high"), finding.GateOptions{})
			return err
		}},
		// Rule groups need one product, asset or version; global and team
		// grouping took 65 to 120 s and 14 s at 5 million findings.
		{"rule groups, 50k product", "< 1 s", func() error {
			_, err := svc.RuleGroups(ctx, finding.ListOptions{ProductIDs: mid})
			return err
		}},
		{"rule groups, 50k product, active", "< 1 s", func() error {
			_, err := svc.RuleGroups(ctx, finding.ListOptions{ProductIDs: mid, Active: true})
			return err
		}},
		{"rule groups, gate version", "-", func() error {
			_, err := svc.RuleGroups(ctx, finding.ListOptions{VersionID: gateVersion})
			return err
		}},
		{"rule groups, largest product", "-", func() error {
			_, err := svc.RuleGroups(ctx, finding.ListOptions{ProductIDs: product})
			return err
		}},
		{"rule groups, largest product, active", "-", func() error {
			_, err := svc.RuleGroups(ctx, finding.ListOptions{ProductIDs: product, Active: true})
			return err
		}},
		{"rule groups, largest product, ZAP", "-", func() error {
			_, err := svc.RuleGroups(ctx, finding.ListOptions{ProductIDs: product, Tools: []string{"ZAP"}})
			return err
		}},
	}
	fmt.Fprintf(out, "%-40s %12s %8s\n", "case (median of 5)", "time", "target")
	for _, c := range cases {
		d, err := median(c.f)
		if err != nil {
			return fmt.Errorf("%s: %w", c.name, err)
		}
		fmt.Fprintf(out, "%-40s %12s %8s\n", c.name, format(d), c.target)
	}
	return nil
}

// nessusHosts returns a Nessus report of hosts hosts with perHost findings each;
// first is the number of the first host.
func nessusHosts(first, hosts, perHost int) []byte {
	var b bytes.Buffer
	b.WriteString(`<?xml version="1.0"?><NessusClientData_v2><Report name="measure">`)
	for h := range hosts {
		fmt.Fprintf(&b, `<ReportHost name="host-%07d.measure.internal">`, first+h)
		for p := range perHost {
			fmt.Fprintf(&b, `<ReportItem port="443" protocol="tcp" severity="%d" pluginID="%d" pluginName="Plugin %d">`+
				`<synopsis>Synopsis %d.</synopsis><solution>Upgrade.</solution></ReportItem>`, 1+p%4, 100000+p, p, p)
		}
		b.WriteString(`</ReportHost>`)
	}
	b.WriteString(`</Report></NessusClientData_v2>`)
	return b.Bytes()
}

// measuredImporter measures imports through the importer service and its job runner, like
// the server: parse twice, resolve and create the assets, apply in one transaction.
type measuredImporter struct {
	svc     *importer.Service
	product string
}

func (m *measuredImporter) upload(ctx context.Context, report []byte) (int64, error) {
	up, err := m.svc.PrepareUpload(ctx, importer.UploadRequest{Product: m.product, Format: parser.FormatNessus, CloseMissing: new(true)})
	if err != nil {
		return 0, err
	}
	scan, err := up.Store(ctx, bytes.NewReader(report))
	if err != nil {
		return 0, err
	}
	return scan.ID, nil
}

func (m *measuredImporter) wait(ctx context.Context, id int64) (importer.Scan, error) {
	for {
		scan, err := m.svc.Get(ctx, id)
		if err != nil {
			return scan, err
		}
		switch scan.Status {
		case importer.StatusSucceeded, importer.StatusSuperseded:
			return scan, nil
		case importer.StatusFailed:
			return scan, fmt.Errorf("scan %d failed: %s: %s", id, scan.ErrorCode, scan.ErrorMessage)
		}
		select {
		case <-ctx.Done():
			return scan, ctx.Err()
		case <-time.After(20 * time.Millisecond):
		}
	}
}

// run uploads a report, waits for it and returns its processing time.
func (m *measuredImporter) run(ctx context.Context, report []byte) (time.Duration, importer.Scan, error) {
	id, err := m.upload(ctx, report)
	if err != nil {
		return 0, importer.Scan{}, err
	}
	scan, err := m.wait(ctx, id)
	return scan.FinishedAt.Sub(scan.StartedAt), scan, err
}

// measureImports imports reports with the same number of findings (hosts × perHost)
// spread over 1, 10, 100 … hosts targets, first and again, to show how the cost grows
// with the number of targets; then it times an import of one host that waits for the
// import of all hosts.
func measureImports(ctx context.Context, db *sql.DB, out io.Writer, hosts, perHost int) error {
	dir, err := os.MkdirTemp("", "triagex-measure-*")
	if err != nil {
		return err
	}
	defer os.RemoveAll(dir)
	store, err := storage.OpenLocal(dir)
	if err != nil {
		return err
	}
	defer store.Close()
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	cat := catalog.NewService(catalog.Options{DB: db, Authorizer: authz.System{}})
	suffix := time.Now().UTC().Format("20060102150405")
	team, err := cat.CreateTeam(ctx, catalog.TeamInput{Slug: "measure-" + suffix, Name: "Measurement " + suffix})
	if err != nil {
		return err
	}
	product, err := cat.CreateProduct(ctx, catalog.ProductInput{TeamID: team.ID, Slug: "measure-import-" + suffix, Name: "Measured imports " + suffix})
	if err != nil {
		return err
	}
	queue := jobs.NewQueue(db)
	svc := importer.NewService(importer.Options{
		DB: db, Authorizer: authz.System{}, Store: store, Queue: queue, Logger: logger, Catalog: cat,
		Limits: importer.Limits{
			MaxUploadSize: 256 << 20, MaxReportSize: 1 << 30, MaxFindingsPerScan: 200_000, MaxTargetsPerScan: hosts,
		},
	})
	runner := jobs.NewRunner(queue, jobs.Config{
		Workers: 2, PollInterval: 20 * time.Millisecond, Lease: 30 * time.Minute, Logger: logger,
	}, svc.JobHandlers())
	runner.Start(ctx)
	defer func() {
		stopCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), time.Minute)
		defer cancel()
		_ = runner.Stop(stopCtx)
	}()
	m := &measuredImporter{svc: svc, product: product.Slug}

	total := hosts * perHost
	fmt.Fprintf(out, "\nimports of %d findings into product %s\n", total, product.Slug)
	fmt.Fprintf(out, "%-36s %12s %12s %8s\n", "targets (processing time)", "first", "again", "vs 1")
	var counts []int
	for n := 1; n < hosts; n *= 10 {
		counts = append(counts, n)
	}
	counts = append(counts, hosts)
	var (
		single    time.Duration
		many      []byte // the report of all hosts
		manyScan  int64
		manyFirst int // the number of its first host
		assets    int
	)
	for i, n := range counts {
		first := (i + 1) * 100_000
		report := nessusHosts(first, n, total/n)
		var times [2]time.Duration
		var scan importer.Scan
		for run := range times {
			if times[run], scan, err = m.run(ctx, report); err != nil {
				return fmt.Errorf("%d targets: %w", n, err)
			}
		}
		if n == 1 {
			single = times[1]
		}
		fmt.Fprintf(out, "%-36s %12s %12s %7.2f×\n", fmt.Sprintf("%d × %d findings", n, total/n),
			format(times[0]), format(times[1]), float64(times[1])/float64(single))
		many, manyScan, manyFirst = report, scan.ID, first
		assets += n
	}
	small := nessusHosts(manyFirst, 1, perHost)
	d, _, err := m.run(ctx, small)
	if err != nil {
		return err
	}
	fmt.Fprintf(out, "%-36s %12s\n", fmt.Sprintf("1 × %d findings (one of the %d)", perHost, hosts), format(d))

	// A single-host import while the large report is being applied: it waits for the
	// import lock of its asset. The large import takes the locks of its assets in ID
	// order; once it holds the last one, it applies.
	var lastAsset int64
	if err := db.QueryRowContext(ctx, "SELECT MAX(asset_id) FROM scan_targets WHERE scan_id = ?", manyScan).Scan(&lastAsset); err != nil {
		return err
	}
	big, err := m.upload(ctx, many)
	if err != nil {
		return err
	}
	lock := fmt.Sprintf("import/asset/%d", lastAsset)
	observed := false
	for !observed {
		if err := db.QueryRowContext(ctx, "SELECT IS_USED_LOCK(CONCAT('triagex:', LEFT(SHA2(CONCAT(DATABASE(), '/', ?), 256), 48))) IS NOT NULL",
			lock).Scan(&observed); err != nil {
			return err
		}
		s, err := svc.Get(ctx, big)
		if err != nil {
			return err
		}
		if s.Status != importer.StatusQueued && s.Status != importer.StatusProcessing {
			break // too fast to observe (small test reports)
		}
		time.Sleep(2 * time.Millisecond)
	}
	smallID, err := m.upload(ctx, small)
	if err != nil {
		return err
	}
	smallScan, err := m.wait(ctx, smallID)
	if err != nil {
		return err
	}
	bigScan, err := m.wait(ctx, big)
	if err != nil {
		return err
	}
	fmt.Fprintf(out, "%-36s %12s  (upload to finish; the %d-target import took %s)\n", "the same during all of them",
		format(smallScan.FinishedAt.Sub(smallScan.UploadedAt)), hosts, format(bigScan.FinishedAt.Sub(bigScan.StartedAt)))
	if !observed {
		fmt.Fprintln(out, "  (the large import finished before it was seen holding its locks)")
	}
	if smallScan.Status == importer.StatusSuperseded {
		fmt.Fprintln(out, "  (the single-host scan was superseded by the large one)")
	}
	var got int
	if err := db.QueryRowContext(ctx, "SELECT COUNT(*) FROM assets WHERE product_id = ?", product.ID).Scan(&got); err != nil {
		return err
	}
	if got != assets {
		return fmt.Errorf("the import product has %d assets, want %d", got, assets)
	}
	return nil
}
