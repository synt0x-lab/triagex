// Command seed fills a development database with a large, realistic set of
// findings for performance work on the findings list:
//
//	go run ./scripts/seed -findings 1000000
//
// It creates teams, products (sizes skewed like a real installation: a few large
// products, many small ones), assets, versions, scans and scan scopes, and findings
// with sources, occurrences and occurrence sources, written directly with multi-row
// INSERTs. Every product also has a web application with DAST findings (ZAP: few
// rules, one finding per URL), and dependency vulnerabilities carry fix data:
// installed and fixed versions, fix available, none or unknown. About a third
// of the findings are triaged by a seeded security
// lead, some only in one version, and some are assigned to a seeded member of their
// team. The members propose triage changes: some wait for approval, some
// were rejected. The connection is configured like the server (TRIAGEX_* environment,
// optional --config file); with database.migrate_user set, the schema is migrated first.
//
// It refuses to run against a database that already has findings, and against
// hosts other than loopback unless --allow-remote is given. Not for production use.
//
// With -measure it seeds nothing and times the main findings list requests on an
// already seeded database instead (see measure.go); -measure-metrics
// times the dashboards and -measure-remediation the remediation views, branch
// gates, rule groups and imports of many targets (measure_remediation.go);
// -measure-context the tag, environment and exposure filters (measure_context.go);
// -measure-export the exports of the findings list (measure_export.go);
// -measure-archiving automatic version archiving over 100,000 added versions, which
// it removes again (measure_archiving.go); -measure-notify the deadline
// scan, the dispatcher, the unread count and the daily digest with temporary people,
// which it removes again (measure_notify.go); -measure-jira the Jira
// synchronization of 20,000 issues against the fake Jira, which it removes again
// (measure_jira.go); -measure-components SBOM imports and the component view
// over 20 million version components, which it removes again (measure_components.go).
package main

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/binary"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"math"
	"math/rand/v2"
	"net"
	"os"
	"os/signal"
	"strings"
	"time"

	"github.com/synt0x-lab/triagex/internal/audit"

	"github.com/synt0x-lab/triagex/internal/config"
	"github.com/synt0x-lab/triagex/internal/platform/database"
	"github.com/synt0x-lab/triagex/internal/severity"
	"github.com/synt0x-lab/triagex/internal/sla"
)

func main() {
	if err := run(); err != nil {
		fmt.Fprintln(os.Stderr, "seed:", err)
		os.Exit(1)
	}
}

type options struct {
	findings    int
	products    int
	teams       int
	seed        uint64
	allowRemote bool
	configFile  string
	measure     bool
	metrics     bool
	remediation bool
	remedPart   string
	context     bool
	export      bool
	archiving   bool
	notify      bool
	jira        bool
	components  bool
	intel       string
	intelKeep   bool
	intelClean  bool
	risk        bool
	riskPart    string
}

func run() error {
	var o options
	flag.IntVar(&o.findings, "findings", 1_000_000, "number of findings to create")
	flag.IntVar(&o.products, "products", 500, "number of products")
	flag.IntVar(&o.teams, "teams", 50, "number of teams")
	flag.Uint64Var(&o.seed, "seed", 1, "random seed (the same seed creates the same data)")
	flag.BoolVar(&o.allowRemote, "allow-remote", false, "allow a database host other than loopback")
	flag.StringVar(&o.configFile, "config", "", "optional YAML configuration file")
	flag.BoolVar(&o.measure, "measure", false, "measure the findings list on the seeded database instead of seeding")
	flag.BoolVar(&o.metrics, "measure-metrics", false, "measure the dashboard jobs and reads on the seeded database (writes the metrics tables)")
	flag.BoolVar(&o.remediation, "measure-remediation", false, "measure remediation views, branch gates, rule groups and imports of many targets (imports into a new product)")
	flag.StringVar(&o.remedPart, "remediation-part", "all", "with -measure-remediation: reads, imports or all")
	flag.BoolVar(&o.context, "measure-context", false, "measure the tag, environment and exposure filters (gives the seeded catalog tags and asset context first)")
	flag.BoolVar(&o.export, "measure-export", false, "measure exports of the findings list through the HTTP handler (audited: needs audit.keys_file)")
	flag.BoolVar(&o.archiving, "measure-archiving", false, "measure automatic version archiving over 100,000 temporary versions (audited: needs audit.keys_file)")
	flag.BoolVar(&o.jira, "measure-jira", false, "measure the Jira synchronization of 20,000 issues against the fake Jira (needs empty Jira tables; removes what it writes)")
	flag.BoolVar(&o.notify, "measure-notify", false, "measure the deadline scan, the dispatcher, the unread count and the daily digest (needs empty notification tables; removes what it writes)")
	flag.StringVar(&o.intel, "measure-intel", "", "measure loading and applying the KEV catalog and EPSS scores of a directory (kev.json, epss.csv.gz) and the intelligence filters (removes what it writes)")
	flag.BoolVar(&o.intelKeep, "intel-keep", false, "with -measure-intel: keep the loaded intelligence afterwards (to examine query plans; remove it with -intel-cleanup)")
	flag.BoolVar(&o.intelClean, "intel-cleanup", false, "remove the intelligence a -measure-intel -intel-keep run left")
	flag.BoolVar(&o.risk, "measure-risk", false, "measure recomputing every risk score after a policy change and the list sorted and filtered by risk (audited: needs audit.keys_file; restores the policy)")
	flag.StringVar(&o.riskPart, "risk-part", "all", "with -measure-risk: recompute, list or all")
	flag.BoolVar(&o.components, "measure-components", false, "measure SBOM imports and the component view over 20 million version components (removes what it writes)")
	flag.Parse()
	if o.findings < 1 || o.products < 1 || o.teams < 1 || o.teams > o.products {
		return errors.New("need findings ≥ 1 and 1 ≤ teams ≤ products")
	}

	cfg, err := config.Load(config.LoadOptions{File: o.configFile})
	if err != nil {
		return err
	}
	if !o.allowRemote && !loopback(cfg.Database.Host) {
		return fmt.Errorf("database host %q is not loopback; pass --allow-remote if you really mean it", cfg.Database.Host)
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()

	// The schema belongs to the migration account.
	if cfg.Database.MigrateUser != "" {
		mdb, err := database.Open(ctx, cfg.Database.Migration())
		if err != nil {
			return err
		}
		err = database.Migrate(ctx, mdb, slog.New(slog.NewTextHandler(io.Discard, nil)))
		_ = mdb.Close()
		if err != nil {
			return err
		}
	}
	db, err := database.Open(ctx, cfg.Database)
	if err != nil {
		return err
	}
	defer db.Close()
	var existing int
	if err := db.QueryRowContext(ctx, "SELECT COUNT(*) FROM (SELECT 1 FROM findings LIMIT 1) f").Scan(&existing); err != nil {
		return err
	}
	if o.intelClean {
		return cleanupIntel(ctx, db, os.Stdout)
	}
	if o.intel != "" {
		if existing == 0 {
			return errors.New("the database has no findings; seed it first")
		}
		// Loads are audited (sealed with the key ring).
		if cfg.Audit.KeysFile == "" {
			return errors.New("-measure-intel audits its loads: set audit.keys_file (TRIAGEX_AUDIT__KEYS_FILE)")
		}
		ring, err := audit.LoadKeyRing(cfg.Audit.KeysFile)
		if err != nil {
			return err
		}
		audit.InstallKeyRing(ring)
		return measureIntel(ctx, cfg.Database, db, os.Stdout, o.intel, o.intelKeep)
	}
	if o.risk {
		if existing == 0 {
			return errors.New("the database has no findings; seed it first")
		}
		// Policy changes are audited (sealed with the key ring).
		if cfg.Audit.KeysFile == "" {
			return errors.New("-measure-risk audits its policy changes: set audit.keys_file (TRIAGEX_AUDIT__KEYS_FILE)")
		}
		ring, err := audit.LoadKeyRing(cfg.Audit.KeysFile)
		if err != nil {
			return err
		}
		audit.InstallKeyRing(ring)
		return measureRisk(ctx, cfg.Database, db, os.Stdout, o.riskPart)
	}
	if o.components {
		// Independent of the seeded findings: it builds its own catalog.
		return measureComponents(ctx, db, os.Stdout)
	}
	if o.measure || o.metrics || o.remediation || o.context || o.export || o.archiving || o.notify || o.jira {
		if existing == 0 {
			return errors.New("the database has no findings; seed it first")
		}
		if o.remediation || o.export || o.archiving {
			// The measured imports audit their asset creation, the exports themselves
			// (seals with the key ring).
			if cfg.Audit.KeysFile == "" {
				return errors.New("-measure-remediation, -measure-export and -measure-archiving audit: set audit.keys_file (TRIAGEX_AUDIT__KEYS_FILE)")
			}
			ring, err := audit.LoadKeyRing(cfg.Audit.KeysFile)
			if err != nil {
				return err
			}
			audit.InstallKeyRing(ring)
		}
		if o.remediation {
			return measureRemediation(ctx, db, os.Stdout, o.remedPart)
		}
		if o.export {
			return measureExport(ctx, db, os.Stdout)
		}
		if o.archiving {
			return measureArchiving(ctx, db, os.Stdout, 100_000)
		}
		if o.notify {
			return measureNotify(ctx, cfg.Database, db, os.Stdout)
		}
		if o.jira {
			return measureJira(ctx, cfg.Database, db, os.Stdout)
		}
		if o.metrics {
			return measureMetrics(ctx, db, os.Stdout)
		}
		if o.context {
			return measureContext(ctx, db, os.Stdout)
		}
		return measure(ctx, db, os.Stdout)
	}
	if existing > 0 {
		return errors.New("the database already has findings; seed an empty database")
	}

	conn, err := db.Conn(ctx)
	if err != nil {
		return err
	}
	defer conn.Close()
	// Bulk loading: the generated data is consistent by construction.
	for _, stmt := range []string{"SET unique_checks = 0", "SET foreign_key_checks = 0"} {
		if _, err := conn.ExecContext(ctx, stmt); err != nil {
			return err
		}
	}
	g, err := newGenerator(ctx, conn, o)
	if err != nil {
		return err
	}
	start := time.Now()
	if err := g.generate(ctx); err != nil {
		return err
	}
	for _, t := range []string{"findings", "finding_sources", "occurrences", "occurrence_sources", "triage_decisions", "triage_proposals"} {
		if _, err := conn.ExecContext(ctx, "ANALYZE TABLE "+t); err != nil {
			return err
		}
	}
	fmt.Printf("created %d findings, %d sources, %d occurrences, %d triage decisions, %d proposals in %d products in %s\n",
		g.findings.rows, g.sources.rows, g.occurrences.rows, g.decisions.rows, g.proposals.rows, o.products,
		time.Since(start).Round(time.Second))
	return nil
}

func loopback(host string) bool {
	if host == "localhost" {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

// generator writes the data set. IDs are assigned here (after the current maximum
// of each table), so that rows can reference each other without reading back.
type generator struct {
	o   options
	rnd *rand.Rand
	now time.Time

	ids map[string]int64

	teams, products, assets, versions, scans, scopes *writer
	targets                                          *writer
	findings, sources, occurrences, occSources       *writer
	users, roles, decisions, decisionVersions        *writer
	proposals                                        *writer

	// lead decides; members[i] is the member of the i-th team, who gets assignments.
	lead    int64
	members []int64
	// original is the latest finding of the current product that is no duplicate:
	// the original of the next duplicate.
	original int64
	// sla is the instance SLA policy; criticality that of the current product.
	sla         sla.Policy
	criticality string
}

func newGenerator(ctx context.Context, conn *sql.Conn, o options) (*generator, error) {
	g := &generator{
		o:   o,
		rnd: rand.New(rand.NewPCG(o.seed, 0x7269616765)), //nolint:gosec // G404: test data, not security relevant.
		now: time.Now().UTC().Truncate(time.Microsecond),
		ids: map[string]int64{},
		sla: sla.Default(),
	}
	for _, t := range []string{
		"teams", "products", "assets", "versions", "scans", "scan_scopes", "findings", "finding_sources", "occurrences",
		"users", "triage_decisions", "triage_proposals",
	} {
		var id int64
		if err := conn.QueryRowContext(ctx, "SELECT COALESCE(MAX(id), 0) FROM "+t).Scan(&id); err != nil {
			return nil, err
		}
		g.ids[t] = id
	}
	w := func(table string, cols ...string) *writer {
		return &writer{ctx: ctx, conn: conn, table: table, cols: cols}
	}
	g.teams = w("teams", "id", "slug", "name")
	g.products = w("products", "id", "team_id", "slug", "name", "criticality")
	g.assets = w("assets", "id", "product_id", "type", "name", "identity_key", "default_version_id")
	g.versions = w("versions", "id", "asset_id", "name", "kind")
	g.scans = w("scans", "id", "product_id", "asset_id", "version_id", "format", "status", "tool_name",
		"report_key", "report_size", "report_sha256", "report_compressed", "uploader_name", "uploaded_at",
		"started_at", "finished_at", "stats")
	g.targets = w("scan_targets", "scan_id", "version_id", "asset_id", "status", "findings", "close_missing")
	g.scopes = w("scan_scopes", "id", "version_id", "format", "tool", "last_scan_id", "last_uploaded_at", "updated_at")
	g.findings = w("findings", "id", "product_id", "asset_id", "dedup_key", "kind", "title", "rule_id",
		"vulnerability_id", "package", "severity", "severity_source", "severity_override", "severity_override_reason",
		"severity_override_by", "severity_override_at", "occurrence_count", "open_count", "triage_state", "decision_id",
		"active_count", "assignee_id", "pending_proposal_id", "first_seen_at", "last_seen_at", "sla_days",
		"sla_warning_days", "counted_active_count", "mitigated_at", "fix_state")
	g.sources = w("finding_sources", "id", "finding_id", "asset_id", "fingerprint", "format", "tool", "kind",
		"rule_id", "title", "tool_severity", "severity", "severity_source", "details", "first_seen_at",
		"last_seen_at", "last_scan_id")
	g.occurrences = w("occurrences", "id", "finding_id", "version_id", "status", "triage_state", "decision_id",
		"first_seen_at", "last_seen_at", "mitigated_at", "first_scan_id", "last_scan_id", "fix_state")
	g.occSources = w("occurrence_sources", "occurrence_id", "source_id", "scope_id", "present", "first_seen_at",
		"last_seen_at", "last_scan_id", "installed_version", "fixed_versions", "fix_state")
	g.users = w("users", "id", "username", "display_name")
	g.roles = w("role_assignments", "user_id", "role", "scope_type", "team_id")
	g.decisions = w("triage_decisions", "id", "finding_id", "state", "justification", "expires_at", "duplicate_of_id",
		"version_scope", "decided_by", "created_at")
	g.decisionVersions = w("triage_decision_versions", "decision_id", "version_id")
	g.proposals = w("triage_proposals", "id", "finding_id", "product_id", "kind", "state", "justification", "version_scope",
		"proposed_by", "created_at", "status", "resolved_by", "resolved_at", "resolution_reason")
	return g, nil
}

func (g *generator) next(table string) int64 {
	g.ids[table]++
	return g.ids[table]
}

// version is a generated version with its two scan scopes (Trivy and CodeQL), or the
// version of a web application with its ZAP scope (in trivyScan and trivyScope).
type version struct {
	id                       int64
	trivyScan, sarifScan     int64
	trivyScope, sarifScope   int64
	web                      bool
	scannedAt                time.Time
	assetID                  int64
	assetIndex, versionIndex int
}

func (g *generator) generate(ctx context.Context) error {
	sizes := g.productSizes()
	g.lead = g.next("users")
	if err := g.users.add(g.lead, "seed-lead", "Seed security lead"); err != nil {
		return err
	}
	if err := g.roles.add(g.lead, "security_lead", "global", nil); err != nil {
		return err
	}
	teamIDs := make([]int64, g.o.teams)
	g.members = make([]int64, g.o.teams)
	for i := range teamIDs {
		teamIDs[i] = g.next("teams")
		if err := g.teams.add(teamIDs[i], fmt.Sprintf("seed-team-%02d", i+1), fmt.Sprintf("Seed team %02d", i+1)); err != nil {
			return err
		}
		g.members[i] = g.next("users")
		if err := g.users.add(g.members[i], fmt.Sprintf("seed-member-%02d", i+1), fmt.Sprintf("Seed member %02d", i+1)); err != nil {
			return err
		}
		if err := g.roles.add(g.members[i], "team_member", "team", teamIDs[i]); err != nil {
			return err
		}
	}
	criticalities := []string{"critical", "high", "medium", "low"}
	for p, size := range sizes {
		if err := ctx.Err(); err != nil {
			return err
		}
		productID := g.next("products")
		g.criticality = criticalities[g.rnd.IntN(len(criticalities))]
		if err := g.products.add(productID, teamIDs[p%len(teamIDs)], fmt.Sprintf("seed-product-%03d", p+1),
			fmt.Sprintf("Seed product %03d", p+1), g.criticality); err != nil {
			return err
		}
		if err := g.product(productID, g.members[p%len(teamIDs)], p, size); err != nil {
			return err
		}
		if (p+1)%50 == 0 {
			fmt.Printf("  %d / %d products\n", p+1, len(sizes))
		}
	}
	for _, w := range []*writer{
		g.users, g.teams, g.roles, g.products, g.assets, g.versions, g.scans, g.targets, g.scopes, g.findings, g.sources,
		g.occurrences, g.occSources, g.decisions, g.decisionVersions, g.proposals,
	} {
		if err := w.flush(); err != nil {
			return err
		}
	}
	return nil
}

// productSizes distributes the findings over the products with a Zipf-like skew
// (s = 0.9): with 500 products the largest has about a tenth of all findings.
func (g *generator) productSizes() []int {
	weights := make([]float64, g.o.products)
	var sum float64
	for i := range weights {
		weights[i] = 1 / math.Pow(float64(i+1), 0.9)
		sum += weights[i]
	}
	g.rnd.Shuffle(len(weights), func(i, j int) { weights[i], weights[j] = weights[j], weights[i] })
	sizes := make([]int, len(weights))
	left := g.o.findings
	for i, w := range weights {
		sizes[i] = int(float64(g.o.findings) * w / sum)
		left -= sizes[i]
	}
	for i := 0; left > 0; i, left = (i+1)%len(sizes), left-1 {
		sizes[i]++
	}
	return sizes
}

// product creates the assets and versions of a product and its findings; member
// is the team member findings are assigned to.
func (g *generator) product(productID, member int64, index, size int) error {
	g.original = 0
	assetCount := min(1+size/40_000, 4)
	var versions []version
	for a := range assetCount {
		assetID := g.next("assets")
		typ, name := "repository", fmt.Sprintf("github.com/seed/product-%03d-%d", index+1, a+1)
		if a%2 == 1 {
			typ, name = "container_image", fmt.Sprintf("registry.example.com/seed/product-%03d-%d", index+1, a+1)
		}
		names := []string{"main", "release/1.x", "release/2.x"}[:1+g.rnd.IntN(3)]
		firstVersion := g.ids["versions"] + 1
		if err := g.assets.add(assetID, productID, typ, name, name, firstVersion); err != nil {
			return err
		}
		for v, vname := range names {
			kind := "branch"
			if v > 0 {
				kind = "release"
			}
			ver := version{
				id: g.next("versions"), assetID: assetID, assetIndex: a, versionIndex: v,
				scannedAt: g.now.Add(-time.Duration(g.rnd.IntN(72*60)) * time.Minute),
			}
			if err := g.versions.add(ver.id, assetID, vname, kind); err != nil {
				return err
			}
			for _, f := range []struct {
				format, tool string
				scan, scope  *int64
			}{{"trivy", "Trivy", &ver.trivyScan, &ver.trivyScope}, {"sarif", "CodeQL", &ver.sarifScan, &ver.sarifScope}} {
				*f.scan = g.next("scans")
				key := fmt.Sprintf("seed/%d", *f.scan)
				sum := sha256.Sum256([]byte(key))
				if err := g.scans.add(*f.scan, productID, assetID, ver.id, f.format, "succeeded", f.tool,
					key, 1024, sum[:], false, "seed", ver.scannedAt, ver.scannedAt, ver.scannedAt, "{}"); err != nil {
					return err
				}
				if err := g.targets.add(*f.scan, ver.id, assetID, "applied", 0, true); err != nil {
					return err
				}
				*f.scope = g.next("scan_scopes")
				if err := g.scopes.add(*f.scope, ver.id, f.format, f.tool, *f.scan, ver.scannedAt, ver.scannedAt); err != nil {
					return err
				}
			}
			versions = append(versions, ver)
		}
	}
	web, err := g.webApplication(productID, index)
	if err != nil {
		return err
	}
	for i := range size {
		if err := g.finding(productID, member, versions, web, i); err != nil {
			return err
		}
	}
	return nil
}

// webApplication creates the web application of a product, with its single version
// and the scan scope of ZAP.
func (g *generator) webApplication(productID int64, index int) (version, error) {
	assetID := g.next("assets")
	name := fmt.Sprintf("https://product-%03d.seed.example", index+1)
	ver := version{
		id: g.next("versions"), assetID: assetID, web: true,
		scannedAt: g.now.Add(-time.Duration(g.rnd.IntN(72*60)) * time.Minute),
	}
	if err := g.assets.add(assetID, productID, "web_application", name, name, ver.id); err != nil {
		return ver, err
	}
	if err := g.versions.add(ver.id, assetID, "current", "release"); err != nil {
		return ver, err
	}
	ver.trivyScan = g.next("scans")
	key := fmt.Sprintf("seed/%d", ver.trivyScan)
	sum := sha256.Sum256([]byte(key))
	if err := g.scans.add(ver.trivyScan, productID, assetID, ver.id, "zap-json", "succeeded", "ZAP",
		key, 1024, sum[:], false, "seed", ver.scannedAt, ver.scannedAt, ver.scannedAt, "{}"); err != nil {
		return ver, err
	}
	if err := g.targets.add(ver.trivyScan, ver.id, assetID, "applied", 0, true); err != nil {
		return ver, err
	}
	ver.trivyScope = g.next("scan_scopes")
	return ver, g.scopes.add(ver.trivyScope, ver.id, "zap-json", "ZAP", ver.trivyScan, ver.scannedAt, ver.scannedAt)
}

var (
	severities = []weight{{"critical", 5}, {"high", 20}, {"medium", 40}, {"low", 25}, {"info", 5}, {"unknown", 5}}
	// triageStates are the states of the all-versions decisions (new: none).
	triageStates = []weight{
		{"new", 66}, {"confirmed", 14}, {"false_positive", 7}, {"risk_accepted", 6}, {"not_applicable", 4}, {"duplicate", 3},
	}
	packages = []string{
		"openssl", "libxml2", "zlib", "curl", "glibc", "busybox", "lodash", "express", "jackson-databind",
		"log4j-core", "spring-web", "netty-codec", "requests", "urllib3", "django", "golang.org/x/net",
		"golang.org/x/crypto", "protobuf", "xz-utils", "sqlite", "nginx", "pillow", "axios", "minimist",
	}
	problems = []string{
		"buffer overflow", "denial of service", "remote code execution", "path traversal", "use after free",
		"integer overflow", "out-of-bounds read", "improper input validation", "request smuggling",
		"regular expression denial of service", "prototype pollution", "information disclosure",
	}
	weaknesses = []struct{ rule, title string }{
		{"go/sql-injection", "Database query built from user-controlled sources"},
		{"go/path-injection", "Uncontrolled data used in path expression"},
		{"js/xss", "Client-side cross-site scripting"},
		{"java/ssrf", "Server-side request forgery"},
		{"py/clear-text-logging-sensitive-data", "Clear-text logging of sensitive information"},
		{"go/weak-crypto-algorithm", "Use of a broken or weak cryptographic algorithm"},
		{"js/insecure-randomness", "Insecure randomness"},
		{"java/hardcoded-credential", "Hard-coded credentials"},
	}
	misconfigs = []struct{ rule, title string }{
		{"AVD-KSV-0001", "Process can elevate its own privileges"},
		{"AVD-KSV-0012", "Runs as root user"},
		{"AVD-DS-0002", "Image user should not be 'root'"},
		{"AVD-AWS-0086", "S3 Access block should block public ACL"},
	}
	// zapRules are passive ZAP rules; a few of them report most URLs (pickZAP).
	zapRules = []struct{ rule, title, severity string }{
		{"10038", "Content Security Policy (CSP) Header Not Set", "medium"},
		{"10020-1", "Missing Anti-clickjacking Header", "medium"},
		{"10021", "X-Content-Type-Options Header Missing", "low"},
		{"10035-1", "Strict-Transport-Security Header Not Set", "low"},
		{"10063-1", "Permissions Policy Header Not Set", "low"},
		{"10096", "Timestamp Disclosure - Unix", "low"},
		{"10037", "Server Leaks Information via \"X-Powered-By\" HTTP Response Header Field(s)", "low"},
		{"10036", "Server Leaks Version Information via \"Server\" HTTP Response Header Field", "low"},
		{"10049-1", "Non-Storable Content", "info"},
		{"10109", "Modern Web Application", "info"},
		{"10027", "Information Disclosure - Suspicious Comments", "info"},
		{"10011", "Cookie Without Secure Flag", "low"},
		{"10010", "Cookie No HttpOnly Flag", "low"},
		{"10054-1", "Cookie without SameSite Attribute", "low"},
		{"10202", "Absence of Anti-CSRF Tokens", "medium"},
		{"10098", "Cross-Domain Misconfiguration", "medium"},
		{"10017", "Cross-Domain JavaScript Source File Inclusion", "low"},
		{"10055-6", "CSP: Wildcard Directive", "medium"},
		{"90022", "Application Error Disclosure", "medium"},
		{"40012", "Cross Site Scripting (Reflected)", "high"},
		{"40018", "SQL Injection", "high"},
		{"6-1", "Path Traversal", "high"},
		{"90033", "Loosely Scoped Cookie", "info"},
		{"10015", "Re-examine Cache-control Directives", "info"},
	}
	files = []string{"internal/api/handler.go", "cmd/server/main.go", "src/app.ts", "src/main/java/App.java", "app/views.py"}
)

// weight is a value with its weight in percent.
type weight struct {
	value   string
	percent int
}

// pick picks a value by weight (the weights sum to 100).
func (g *generator) pick(values []weight) string {
	n := g.rnd.IntN(100)
	for _, v := range values {
		if n < v.percent {
			return v.value
		}
		n -= v.percent
	}
	return values[0].value
}

func (g *generator) severity() string { return g.pick(severities) }

// pickZAP picks a ZAP rule with a Zipf-like skew: the first rules (missing headers)
// are reported for most URLs, like in real DAST reports.
func (g *generator) pickZAP() int {
	return min(int(float64(len(zapRules))*math.Pow(g.rnd.Float64(), 2.5)), len(zapRules)-1)
}

// fixData returns the installed and fixed versions and the fix state of a
// vulnerability: the installed version depends on the package and the
// asset, so that the remediation views group findings like real ones; 70 % have a
// fix, 15 % have none, 15 % are unknown (the scanner did not say).
func (g *generator) fixData(pkg string, assetID int64, index int) (installed, fixed, state string) {
	h := sha256.Sum256(fmt.Appendf(nil, "%s/%d", pkg, assetID))
	major, minor, patch := 1+int(h[0])%3, int(h[1])%20, int(h[2])%30
	installed = fmt.Sprintf("%d.%d.%d", major, minor, patch)
	switch n := index % 20; {
	case n < 14:
		fixed = fmt.Sprintf("%d.%d.%d", major, minor, patch+1+n%3)
		if n%7 == 0 {
			fixed += fmt.Sprintf(", %d.0.0", major+1) // two fix lines, in canonical (byte) order
		}
		return installed, fixed, "available"
	case n < 17:
		return installed, "", "none"
	default:
		return "", "", "unknown"
	}
}

// decision records an open triage decision and returns its ID.
func (g *generator) decision(findingID int64, state, scope string, duplicateOf int64, at time.Time) (int64, error) {
	id := g.next("triage_decisions")
	var expires, original any
	justification := ""
	switch state {
	case "risk_accepted":
		expires = g.now.Add(time.Duration(1+g.rnd.IntN(365*24)) * time.Hour)
		justification = "Accepted until the next release (seeded)."
	case "duplicate":
		original = duplicateOf
	case "confirmed":
	default:
		justification = "Seeded decision."
	}
	return id, g.decisions.add(id, findingID, state, justification, expires, original, scope, g.lead, at)
}

// proposal records triage proposals of the member for some untriaged findings:
// about 2 % wait for approval (the returned ID, else nil) and 1 % were rejected.
func (g *generator) proposal(findingID, productID, member int64, state string, at time.Time) (any, error) {
	if state != "new" {
		return nil, nil
	}
	n := g.rnd.IntN(100)
	if n >= 3 {
		return nil, nil
	}
	id := g.next("triage_proposals")
	if n < 2 {
		return id, g.proposals.add(id, findingID, productID, "decision", "false_positive", "Only used in tests (seeded).",
			"all", member, at, "pending", nil, nil, "")
	}
	return nil, g.proposals.add(id, findingID, productID, "decision", "not_applicable", "Not deployed (seeded).",
		"all", member, at, "rejected", g.lead, at.Add(time.Hour), "It is deployed (seeded).")
}

// finding creates one finding with one source (two for some vulnerabilities) and
// occurrences in one or more versions of a random asset of the product, and
// triages and assigns some of them.
func (g *generator) finding(productID, member int64, versions []version, web version, index int) error {
	// A fifth of the findings are DAST findings of the web application.
	dast := g.rnd.IntN(5) == 0
	if dast {
		versions = []version{web}
	}
	// The versions of one asset.
	first := versions[g.rnd.IntN(len(versions))]
	var assetVersions []version
	for _, v := range versions {
		if v.assetID == first.assetID {
			assetVersions = append(assetVersions, v)
		}
	}
	var found []version
	for _, v := range assetVersions {
		if v.id == first.id || g.rnd.IntN(10) < 4 {
			found = append(found, v)
		}
	}

	findingID := g.next("findings")
	level := g.severity()
	firstSeen := g.now.Add(-time.Duration(g.rnd.IntN(365*24*60)) * time.Minute)
	lastSeen := firstSeen.Add(time.Duration(g.rnd.Int64N(int64(g.now.Sub(firstSeen)) + 1)))
	kind, title, rule, vulnID, pkg, format, tool := "vulnerability", "", "", "", "", "trivy", "Trivy"
	location := map[string]any{"path": files[index%len(files)], "start_line": 1 + index%500}
	switch n := g.rnd.IntN(10); {
	case dast:
		z := zapRules[g.pickZAP()]
		kind, rule, title, format, tool, level = "weakness", z.rule, z.title, "zap-json", "ZAP", z.severity
		location = map[string]any{"method": "GET", "url": fmt.Sprintf("/app/page-%d", index), "parameter": ""}
	case n < 6:
		name := packages[g.rnd.IntN(len(packages))]
		vulnID = fmt.Sprintf("CVE-%d-%d", 2015+g.rnd.IntN(12), 1000+g.rnd.IntN(60000))
		pkg = "pkg:generic/" + name
		rule = vulnID
		title = fmt.Sprintf("%s: %s in %s", name, problems[g.rnd.IntN(len(problems))], name)
	case n < 9:
		w := weaknesses[g.rnd.IntN(len(weaknesses))]
		kind, rule, title, format, tool = "weakness", w.rule, w.title, "sarif", "CodeQL"
	default:
		m := misconfigs[g.rnd.IntN(len(misconfigs))]
		kind, rule, title = "misconfiguration", m.rule, m.title
	}
	key := digest("dedup", findingID)

	// The all-versions decision: the default of every occurrence.
	state := g.pick(triageStates)
	if state == "duplicate" && g.original == 0 {
		state = "new"
	}
	var decision any
	if state != "new" {
		id, err := g.decision(findingID, state, "all", g.original, lastSeen)
		if err != nil {
			return err
		}
		decision = id
	}
	if state != "duplicate" {
		g.original = findingID
	}

	open, active := 0, 0
	type occ struct {
		id       int64
		v        version
		isOpen   bool
		state    string
		decision any
	}
	occs := make([]occ, len(found))
	for i, v := range found {
		occs[i] = occ{id: g.next("occurrences"), v: v, isOpen: g.rnd.IntN(100) < 55, state: state, decision: decision}
	}
	// Some findings of several versions are false positives in one version only.
	if len(occs) > 1 && state != "duplicate" && g.rnd.IntN(100) < 10 {
		o := &occs[len(occs)-1]
		id, err := g.decision(findingID, "false_positive", "versions", 0, lastSeen)
		if err != nil {
			return err
		}
		if err := g.decisionVersions.add(id, o.v.id); err != nil {
			return err
		}
		o.state, o.decision = "false_positive", id
	}
	for i := range occs {
		if o := &occs[i]; o.isOpen {
			open++
			if o.state == "new" || o.state == "confirmed" {
				active++
			}
		}
	}
	var assignee any
	if g.rnd.IntN(100) < 15 {
		assignee = member
	}
	pending, err := g.proposal(findingID, productID, member, state, lastSeen)
	if err != nil {
		return err
	}
	var override, overrideBy, overrideAt any
	overrideReason := ""
	effective := level
	if g.rnd.IntN(100) == 0 {
		effective = g.severity()
		override, overrideReason, overrideBy, overrideAt = effective, "Seeded override.", g.lead, lastSeen
	}
	// The SLA of the default policy: assets inherit the product's
	// criticality, and every version is active, so all active occurrences count.
	var slaDays any
	if days, ok := g.sla.DaysFor(severity.Level(effective), sla.Criticality(g.criticality)); ok {
		slaDays = days
	}
	// Mitigated occurrences are mitigated at lastSeen, so a finding without an open
	// one was too.
	var mitigatedAt any
	if open == 0 {
		mitigatedAt = lastSeen
	}
	// Fix data of dependency vulnerabilities: an occurrence has the fix
	// state of its present sources, a finding the best one of its active occurrences.
	installed, fixedVersions, fixState := "", "", "unknown"
	if kind == "vulnerability" {
		installed, fixedVersions, fixState = g.fixData(pkg, first.assetID, index)
	}
	findingFix := "unknown"
	for i := range occs {
		if o := &occs[i]; o.isOpen && (o.state == "new" || o.state == "confirmed") {
			findingFix = fixState
		}
	}
	if err := g.findings.add(findingID, productID, first.assetID, key, kind, title, rule, vulnID, pkg, level,
		"parser", override, overrideReason, overrideBy, overrideAt, len(occs), open, state, decision, active, assignee,
		pending, firstSeen, lastSeen, slaDays, g.sla.WarningDays, active, mitigatedAt, findingFix); err != nil {
		return err
	}

	sourceCount := 1
	if kind == "vulnerability" && g.rnd.IntN(10) == 0 {
		sourceCount = 2
	}
	details, err := json.Marshal(map[string]any{
		"description": title + ". " + strings.Repeat("Details of the issue as reported by the scanner. ", 4),
		"location":    location,
	})
	if err != nil {
		return err
	}
	for s := range sourceCount {
		sourceID := g.next("finding_sources")
		srcTool := tool
		if s == 1 {
			srcTool = "Grype"
		}
		if err := g.sources.add(sourceID, findingID, first.assetID, digest("fingerprint", sourceID), format, srcTool,
			kind, rule, title, strings.ToUpper(level), level, "parser", string(details), firstSeen, lastSeen,
			first.trivyScan); err != nil {
			return err
		}
		for i := range occs {
			o := &occs[i]
			scan, scope := o.v.trivyScan, o.v.trivyScope
			if format == "sarif" {
				scan, scope = o.v.sarifScan, o.v.sarifScope
			}
			if s == 0 {
				var mitigatedAt any
				status, occFix := "open", fixState
				if !o.isOpen {
					status, mitigatedAt, occFix = "mitigated", lastSeen, "unknown"
				}
				if err := g.occurrences.add(o.id, findingID, o.v.id, status, o.state, o.decision, firstSeen, lastSeen,
					mitigatedAt, scan, scan, occFix); err != nil {
					return err
				}
			}
			if err := g.occSources.add(o.id, sourceID, scope, o.isOpen, firstSeen, lastSeen, scan,
				installed, fixedVersions, fixState); err != nil {
				return err
			}
		}
	}
	return nil
}

func digest(domain string, id int64) []byte {
	var b [8]byte
	binary.BigEndian.PutUint64(b[:], uint64(id)) //nolint:gosec // G115: IDs are positive.
	sum := sha256.Sum256(append([]byte("seed/"+domain+"/"), b[:]...))
	return sum[:]
}

// writer buffers rows of one table and writes them with multi-row INSERTs.
type writer struct {
	ctx   context.Context //nolint:containedctx // A short-lived helper of one run.
	conn  *sql.Conn
	table string
	cols  []string
	args  []any
	rows  int
}

const rowsPerInsert = 1000

func (w *writer) add(values ...any) error {
	if len(values) != len(w.cols) {
		return fmt.Errorf("%s: %d values for %d columns", w.table, len(values), len(w.cols))
	}
	w.args = append(w.args, values...)
	w.rows++
	if len(w.args) >= rowsPerInsert*len(w.cols) {
		return w.flush()
	}
	return nil
}

func (w *writer) flush() error {
	if len(w.args) == 0 {
		return nil
	}
	n := len(w.args) / len(w.cols)
	row := "(" + strings.TrimSuffix(strings.Repeat("?,", len(w.cols)), ",") + ")"
	//nolint:gosec // G202: table and column names are constants; values are bound.
	query := "INSERT INTO " + w.table + " (" + strings.Join(w.cols, ", ") + ") VALUES " +
		strings.TrimSuffix(strings.Repeat(row+",", n), ",")
	if _, err := w.conn.ExecContext(w.ctx, query, w.args...); err != nil {
		return fmt.Errorf("writing %s: %w", w.table, err)
	}
	w.args = w.args[:0]
	return nil
}
