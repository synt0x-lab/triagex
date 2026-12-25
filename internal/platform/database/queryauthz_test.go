package database

import (
	"bufio"
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
)

// The SQL authorization convention: every sqlc query that reads
// or writes a scope-bound table either takes the caller's scope as parameters
// (all_visible with team_ids or product_ids), or carries exactly one comment
//
//	-- authz: by <name>[: <note>]
//	-- authz: unscoped: job|import|cli|admin|login: <reason>
//
// "by" names what authorizes the rows: a query of the same file (keyed by an object
// that query loaded and the caller authorized), a function or method of the same
// package (Func, Type.Method) or of another package (pkg.Func, pkg.Type.Method),
// for queries whose rows are checked by that function, before or after they are
// read. The name must exist, so a renamed check cannot leave a stale comment.
// "unscoped" marks queries that run without a caller: background jobs, the import
// of a scan the uploader was authorized for, CLI commands and checks of the
// instance itself.
//
// Queries without scope-bound tables carry no authz comment.

// scopeBound are the tables whose rows belong to a team or product: reading or
// writing them needs an authorization decision about that team or product.
var scopeBound = map[string]bool{
	"teams": true, "products": true, "assets": true, "versions": true, "role_assignments": true,
	"scans": true, "scan_scopes": true, "scan_targets": true, "findings": true, "finding_sources": true, "occurrences": true,
	"occurrence_sources": true, "triage_decisions": true, "triage_decision_versions": true,
	"finding_comments": true, "finding_events": true, "triage_policies": true, "triage_proposals": true,
	"triage_proposal_versions": true, "held_mitigations": true,
	// SLA policies and recompute requests.
	"sla_policies": true, "sla_recompute": true,
	// Files on findings.
	"attachments": true,
	// Dashboard summaries and their change log, per product.
	"metrics_changes": true, "metrics_products": true, "metrics_severities": true, "metrics_tools": true,
	// Daily snapshots and SLA compliance per product; the instance sums are
	// the totals of every product, readable only with a global scope.
	"metrics_daily": true, "metrics_daily_ttr": true, "metrics_compliance": true,
	"metrics_instance_daily": true, "metrics_instance_ttr": true,
	// Notifications of a product: written by the dispatcher and the
	// notification jobs, read by their recipient within the recipient's finding.view
	// scope; digest items and deadline marks are read and written by jobs only.
	"notifications": true, "notification_digest_items": true, "notification_marks": true,
	// Saved filters: personal ones of their owner, shared ones of a team or
	// the instance; every query names its check.
	"saved_filters": true,
	// Tags applied to products and assets: configuration of their subject.
	"product_tags": true, "asset_tags": true,
	// Jira: the mapping is configuration of its product; issues and their
	// links belong to the product of their findings.
	"jira_product_mappings": true, "jira_issues": true, "jira_issue_findings": true,
	// Assignment rules: configuration of their product; CODEOWNERS files
	// belong to the scan or asset that brought them, runs to their product.
	"assignment_rules": true, "scan_codeowners": true, "asset_codeowners": true, "assignment_runs": true,
	// The components of versions: rows of a version of a product.
	"version_components": true,
	// The KEV flag and EPSS band of findings: rows of a finding.
	"finding_intel": true,
	// The risk scores of findings and the products waiting for their recompute:
	// rows of a finding or product.
	"finding_risk": true, "risk_recompute": true,
	// Assessments and manual findings: an assessment belongs to its
	// products (and its testers), drafts and manual findings to their product.
	"assessments": true, "assessment_products": true, "assessment_assets": true, "assessment_testers": true,
	"assessment_drafts": true, "manual_findings": true, "finding_retests": true,
}

// ownerBound are personal tables: every query must be keyed by the owner column.
var ownerBound = map[string]string{
	// Upload slots of an account (concurrent uploads).
	"upload_slots": "account_id",
	// Notification preferences of a person.
	"notification_preferences": "user_id",
}

// unbound are the other tables, with the reason why they are not scope-bound.
var unbound = map[string]string{
	"instance_settings": "instance configuration, changed only by the CLI and migrations",
	"jira_connections": "instance configuration: managed with integration.manage in the global scope; " +
		"product managers see names only, through the product's Jira configuration",
	"tags": "the instance's tag catalog: changed with tag.manage in the global scope, " +
		"readable by everyone who may view part of the catalog",
	"users": "people are instance-wide (user.view is unscoped); service accounts are " +
		"authorized by the access service on their owner team, covered by the authorization matrix",
	"sessions":       "authentication: looked up by token hash before a principal exists",
	"api_tokens":     "credentials of a service account: authentication looks them up by hash, management is authorized on the account",
	"audit_events":   "instance-wide; audit.view is only effective in the global scope",
	"audit_state":    "the head of the audit chain and the forwarding position; no user data",
	"login_throttle": "failure counters per client address, before authentication",
	// Multi-factor authentication: credentials of a person, changed only for
	// the caller's own account or by user.manage, covered by the authorization matrix.
	"user_mfa_factors":    "credentials of a person: read and changed for the caller's own account, reset with user.manage",
	"user_recovery_codes": "credentials of a person: read and changed for the caller's own account, reset with user.manage",
	"mfa_challenges":      "authentication: looked up by token hash before a principal exists",
	// OIDC single sign-on.
	"user_identities": "credentials of a person: written by the SSO login of that person, linked " +
		"and unlinked with user.manage, covered by the authorization matrix",
	"oidc_logins": "authentication: looked up by token hash before a principal exists",
	"oidc_group_mappings": "instance configuration: managed with user.manage in the global scope, " +
		"read by the SSO login of the person whose groups it maps",
	"jobs": "internal work queue, never exposed to callers",
	"components": "the instance-wide catalog of package names and keys, without product data; " +
		"which versions contain a component is in version_components, read within the caller's scope",
	"risk_policy": "instance configuration: the weights of the risk score, read with finding.view " +
		"anywhere and changed with risk_policy.manage in the global scope; no product data",
	"license_policy": "instance configuration: the license policy, read with finding.view anywhere " +
		"and changed with risk_policy.manage in the global scope; no product data",
	// Vulnerability intelligence: public data about CVEs, loaded with
	// settings.manage in the global scope or by the operator; no product data.
	"intel_loads": "loads of public KEV and EPSS files: loaded with settings.manage in the global scope, " +
		"listed with finding.view anywhere; no product data",
	"kev_entries":   "the public CISA KEV catalog; no product data",
	"epss_scores":   "the public FIRST EPSS scores; no product data",
	"intel_state":   "which KEV and EPSS loads are in use and the state of the download; no product data",
	"metrics_state": "the clock of the dashboard refresh job; no product data",
	"metrics_days":  "which days have trend data, and whether they were reconstructed; no product data",
	// Notifications.
	"notification_outbox": "transient event queue: written in the transactions of authorized changes, " +
		"read and deleted only by the notification dispatcher, never exposed to callers",
	"email_deliveries": "messages of the e-mail job to one person each; listed only to instance " +
		"administrators (global scope), covered by the authorization matrix",
}

var (
	createTable   = regexp.MustCompile(`(?i)\bCREATE\s+TABLE\s+(?:IF\s+NOT\s+EXISTS\s+)?` + "`?" + `(\w+)`)
	queryName     = regexp.MustCompile(`^-- name: (\w+) :\w+`)
	tableRef      = regexp.MustCompile(`(?i)\b(?:FROM|JOIN|UPDATE|INTO)\s+` + "`?" + `(\w+)`)
	scopeParams   = regexp.MustCompile(`sqlc\.slice\((?:team|product)_ids\)`)
	authzComment  = regexp.MustCompile(`^--\s*authz:\s*(.*)$`)
	byComment     = regexp.MustCompile(`^by ([A-Za-z_][\w.]*)(?:: (.+))?$`)
	unscoped      = regexp.MustCompile(`^unscoped: (job|import|cli|admin|login): (\S.*)$`)
	sqlLineRemark = regexp.MustCompile(`--.*$`)
)

// sqlQuery is one named query of a queries.sql file.
type sqlQuery struct {
	file     string
	line     int
	name     string
	comments []string // the comment lines after "-- name:"
	body     string   // the statement without comments
}

func TestEveryTableIsClassified(t *testing.T) {
	t.Parallel()
	tables := migrationTables(t)
	for _, name := range tables {
		n := 0
		if scopeBound[name] {
			n++
		}
		if _, ok := ownerBound[name]; ok {
			n++
		}
		if _, ok := unbound[name]; ok {
			n++
		}
		if n != 1 {
			t.Errorf("table %s must be listed in exactly one of scopeBound, ownerBound and unbound (found in %d)", name, n)
		}
	}
	for _, list := range []map[string]bool{scopeBound, keys(ownerBound), keys(unbound)} {
		for name := range list {
			if !slices.Contains(tables, name) {
				t.Errorf("classified table %s does not exist in the migrations", name)
			}
		}
	}
}

func TestQueriesDeclareAuthorization(t *testing.T) {
	t.Parallel()
	known := map[string]bool{}
	for _, name := range migrationTables(t) {
		known[name] = true
	}
	files := queryFiles(t)
	if len(files) < 5 {
		t.Fatalf("found only %d queries.sql files", len(files))
	}
	all := allPackageDecls(t)
	checked := 0
	for _, file := range files {
		queries := parseQueries(t, file)
		names := map[string]bool{}
		for _, q := range queries {
			names[q.name] = true
		}
		decls := goDecls(t, filepath.Dir(file), all)
		for _, q := range queries {
			checked++
			for _, problem := range checkQuery(q, known, names, decls) {
				t.Errorf("%s:%d: %s: %s", filepath.ToSlash(q.file), q.line, q.name, problem)
			}
		}
	}
	if checked < 100 {
		t.Fatalf("checked only %d queries", checked)
	}
}

// TestCheckQueryCatchesViolations proves the check with planted violations.
func TestCheckQueryCatchesViolations(t *testing.T) {
	t.Parallel()
	known := map[string]bool{"findings": true, "users": true, "notification_preferences": true}
	names := map[string]bool{"GetFinding": true}
	decls := map[string]bool{"Service.authorize": true}
	tests := []struct {
		name     string
		comments []string
		body     string
		want     string // substring of the first problem; empty: no problem
	}{
		{name: "scoped", body: "SELECT id FROM findings WHERE CAST(sqlc.arg(all_visible) AS SIGNED) = 1 OR product_id IN (sqlc.slice(product_ids))"},
		{name: "by query", comments: []string{"-- authz: by GetFinding"}, body: "SELECT 1 FROM findings WHERE id = ?"},
		{name: "by function with note", comments: []string{"-- authz: by Service.authorize: on the returned row"}, body: "UPDATE findings SET x = 1"},
		{name: "unscoped job", comments: []string{"-- authz: unscoped: job: the hourly expiry"}, body: "SELECT id FROM findings"},
		{name: "not bound", body: "SELECT id FROM users WHERE id = ?"},
		{name: "owner keyed", body: "SELECT kind FROM notification_preferences WHERE user_id = ?"},
		{name: "missing", body: "SELECT id FROM findings WHERE id = ?", want: "scope-bound"},
		{name: "join", body: "SELECT u.id FROM users u JOIN findings f ON f.assignee_id = u.id", want: "scope-bound"},
		{name: "subquery", body: "SELECT id FROM users WHERE EXISTS (SELECT 1 FROM findings)", want: "scope-bound"},
		{name: "slice without all_visible", body: "SELECT id FROM findings WHERE product_id IN (sqlc.slice(product_ids))", want: "scope-bound"},
		{name: "unknown name", comments: []string{"-- authz: by Service.authorizeTypo"}, body: "SELECT 1 FROM findings", want: "unknown"},
		{name: "unknown category", comments: []string{"-- authz: unscoped: api: because"}, body: "SELECT 1 FROM findings", want: "malformed"},
		{name: "no reason", comments: []string{"-- authz: unscoped: job:"}, body: "SELECT 1 FROM findings", want: "malformed"},
		{name: "two comments", comments: []string{"-- authz: by GetFinding", "-- authz: unscoped: cli: x"}, body: "SELECT 1 FROM findings", want: "more than one"},
		{name: "needless comment", comments: []string{"-- authz: by GetFinding"}, body: "SELECT 1 FROM users", want: "not scope-bound"},
		{name: "comment on scoped", comments: []string{"-- authz: by GetFinding"}, body: "SELECT id FROM findings WHERE sqlc.arg(all_visible) = 1 OR product_id IN (sqlc.slice(product_ids))", want: "scoped"},
		{name: "owner not keyed", body: "SELECT kind FROM notification_preferences WHERE kind = ?", want: "user_id"},
	}
	for _, tt := range tests {
		problems := checkQuery(sqlQuery{name: tt.name, comments: tt.comments, body: tt.body}, known, names, decls)
		switch {
		case tt.want == "" && len(problems) > 0:
			t.Errorf("%s: unexpected problems %q", tt.name, problems)
		case tt.want != "" && (len(problems) == 0 || !strings.Contains(problems[0], tt.want)):
			t.Errorf("%s: problems = %q, want one containing %q", tt.name, problems, tt.want)
		}
	}
}

// checkQuery returns the convention violations of q. known are the tables of the
// schema, names the queries of q's file and decls the functions that "by" may name.
func checkQuery(q sqlQuery, known, names, decls map[string]bool) []string {
	var problems []string
	bound := ""
	for _, m := range tableRef.FindAllStringSubmatch(q.body, -1) {
		table := strings.ToLower(m[1])
		if !known[table] {
			continue // a keyword or column, e.g. FOR UPDATE at the end
		}
		if scopeBound[table] && bound == "" {
			bound = table
		}
		if col, ok := ownerBound[table]; ok && !strings.Contains(q.body, col) {
			problems = append(problems, fmt.Sprintf("the personal table %s must be keyed by %s", table, col))
		}
	}
	scoped := strings.Contains(q.body, "sqlc.arg(all_visible)") && scopeParams.MatchString(q.body)

	var annotations []string
	for _, c := range q.comments {
		if m := authzComment.FindStringSubmatch(c); m != nil {
			annotations = append(annotations, strings.TrimSpace(m[1]))
		}
	}
	switch {
	case len(annotations) > 1:
		return append(problems, "more than one authz comment")
	case bound == "" && len(annotations) == 1:
		return append(problems, "the query is not scope-bound and needs no authz comment")
	case bound == "":
		return problems
	case scoped && len(annotations) == 1:
		return append(problems, "the query is scoped by the caller's scope and needs no authz comment")
	case scoped:
		return problems
	case len(annotations) == 0:
		return append(problems, fmt.Sprintf("uses the scope-bound table %s without the caller's scope "+
			"(all_visible with team_ids/product_ids) or an authz comment: "+
			"-- authz: by <query or function> or -- authz: unscoped: job|import|cli|admin|login: <reason>", bound))
	}
	a := annotations[0]
	if m := byComment.FindStringSubmatch(a); m != nil {
		if !names[m[1]] && !decls[m[1]] {
			problems = append(problems, fmt.Sprintf("authz comment names %s, an unknown query or function", m[1]))
		}
		return problems
	}
	if !unscoped.MatchString(a) {
		problems = append(problems, fmt.Sprintf("malformed authz comment %q", a))
	}
	return problems
}

// migrationTables returns the tables created by the migrations.
func migrationTables(t *testing.T) []string {
	t.Helper()
	var tables []string
	err := fs.WalkDir(os.DirFS("migrations"), ".", func(path string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() || !strings.HasSuffix(path, ".sql") {
			return err
		}
		b, err := os.ReadFile(filepath.Join("migrations", path))
		if err != nil {
			return err
		}
		for _, m := range createTable.FindAllStringSubmatch(string(b), -1) {
			tables = append(tables, strings.ToLower(m[1]))
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(tables) < 10 {
		t.Fatalf("found only %d tables", len(tables))
	}
	return tables
}

// internalDir is the internal/ directory of the repository.
const internalDir = "../.."

// queryFiles returns the queries.sql files of the repository.
func queryFiles(t *testing.T) []string {
	t.Helper()
	var files []string
	err := filepath.WalkDir(internalDir, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if !d.IsDir() && d.Name() == "queries.sql" {
			files = append(files, path)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	return files
}

// parseQueries splits a queries.sql file into its named queries.
func parseQueries(t *testing.T, path string) []sqlQuery {
	t.Helper()
	f, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	var (
		out     []sqlQuery
		cur     *sqlQuery
		header  bool // still in the comment lines after "-- name:"
		lineNo  int
		builder strings.Builder
	)
	flush := func() {
		if cur != nil {
			cur.body = builder.String()
			out = append(out, *cur)
		}
		builder.Reset()
	}
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		lineNo++
		line := sc.Text()
		if m := queryName.FindStringSubmatch(line); m != nil {
			flush()
			cur, header = &sqlQuery{file: path, line: lineNo, name: m[1]}, true
			continue
		}
		if cur == nil {
			continue
		}
		trimmed := strings.TrimSpace(line)
		if header && strings.HasPrefix(trimmed, "--") {
			cur.comments = append(cur.comments, trimmed)
			continue
		}
		header = false
		builder.WriteString(sqlLineRemark.ReplaceAllString(line, ""))
		builder.WriteByte('\n')
	}
	if err := sc.Err(); err != nil {
		t.Fatal(err)
	}
	flush()
	return out
}

// goDecls returns the names that a "by" comment of the package in dir may use: its
// functions and methods (Func, Type.Method), and those of every package under
// internal/ qualified with the package's directory name (pkg.Func, pkg.Type.Method).
func goDecls(t *testing.T, dir string, all map[string]map[string]bool) map[string]bool {
	t.Helper()
	out := map[string]bool{}
	for name := range packageDecls(t, dir) {
		out[name] = true
	}
	for pkg, decls := range all {
		for name := range decls {
			out[pkg+"."+name] = true
		}
	}
	return out
}

// allPackageDecls returns the declarations of every package under internal/, by
// the directory name of the package.
func allPackageDecls(t *testing.T) map[string]map[string]bool {
	t.Helper()
	out := map[string]map[string]bool{}
	err := filepath.WalkDir(internalDir, func(path string, d fs.DirEntry, err error) error {
		if err != nil || !d.IsDir() {
			return err
		}
		// Directory names are not unique (every domain package has a db/): merge.
		for name := range packageDecls(t, path) {
			pkg := filepath.Base(path)
			if out[pkg] == nil {
				out[pkg] = map[string]bool{}
			}
			out[pkg][name] = true
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	return out
}

// packageDecls returns the functions and methods of the (non-test) Go files in dir.
func packageDecls(t *testing.T, dir string) map[string]bool {
	t.Helper()
	out := map[string]bool{}
	files, err := filepath.Glob(filepath.Join(dir, "*.go"))
	if err != nil {
		t.Fatal(err)
	}
	fset := token.NewFileSet()
	for _, path := range files {
		if strings.HasSuffix(path, "_test.go") {
			continue
		}
		file, err := parser.ParseFile(fset, path, nil, parser.SkipObjectResolution)
		if err != nil {
			t.Fatal(err)
		}
		for _, d := range file.Decls {
			fd, ok := d.(*ast.FuncDecl)
			if !ok {
				continue
			}
			name := fd.Name.Name
			if fd.Recv != nil && len(fd.Recv.List) == 1 {
				typ := fd.Recv.List[0].Type
				if star, ok := typ.(*ast.StarExpr); ok {
					typ = star.X
				}
				if id, ok := typ.(*ast.Ident); ok {
					name = id.Name + "." + name
				}
			}
			out[name] = true
		}
	}
	return out
}

func keys[V any](m map[string]V) map[string]bool {
	out := make(map[string]bool, len(m))
	for k := range m {
		out[k] = true
	}
	return out
}
