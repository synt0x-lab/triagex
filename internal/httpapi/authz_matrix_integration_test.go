//go:build integration

package httpapi_test

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"maps"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/danielgtaylor/huma/v2"

	"github.com/synt0x-lab/triagex/internal/authz"
	"github.com/synt0x-lab/triagex/internal/httpapi"
)

// The authorization matrix sends every operation of the API as
// every kind of principal against own (team A), foreign (team B) and missing
// objects, through the production router and services on a real database, and
//
//   - records the status of every request in testdata/authz_matrix.golden, so that
//     every change of authorization is a reviewable diff (rewrite it with
//     go test -tags integration ./internal/httpapi -run TestAuthorizationMatrix -update);
//   - checks that a foreign object answers exactly like a missing one (status and
//     body) for everybody who may not see it, also when it is referenced from the
//     body of a request on an own object;
//   - checks that no response shows an object of a team the principal may not see;
//   - checks that the rows of the other team are unchanged after the requests of the
//     principals who may not see it;
//   - checks that every operation succeeds for somebody on own objects and that
//     global roles treat both teams alike.
//
// An operation without fixtures fails the test, as does a fixture without operation.

var updateMatrix = flag.Bool("update", false, "rewrite testdata/authz_matrix.golden")

const goldenPath = "testdata/authz_matrix.golden"

// Scopes of principals.
const (
	scopeAnonymous = iota
	scopeNone
	scopeTeamA
	scopeTeamB
	scopeGlobal
)

// principal is a kind of caller of the matrix.
type principal struct {
	key   string
	role  authz.Role
	scope int
	// machine principals are service accounts of team A with an API token.
	machine bool

	user     int64
	username string
	cookie   *http.Cookie
	token    string
}

// sees reports whether p may see objects of team in principle.
func (p *principal) sees(team int) bool {
	switch p.scope {
	case scopeGlobal:
		return true
	case scopeTeamA:
		return team == teamA
	case scopeTeamB:
		return team == teamB
	}
	return false
}

// principals in the order of the golden file's columns. The phases group them by
// what they may change: see runMatrix.
func newPrincipals() []*principal {
	return []*principal{
		{key: "anon", scope: scopeAnonymous},
		{key: "none", scope: scopeNone},
		{key: "tv", role: authz.RoleTeamViewer, scope: scopeTeamA},
		{key: "tm", role: authz.RoleTeamMember, scope: scopeTeamA},
		{key: "tc", role: authz.RoleSecurityChampion, scope: scopeTeamA},
		{key: "to", role: authz.RoleTeamOwner, scope: scopeTeamA},
		{key: "st", role: authz.RoleSecurityTester, scope: scopeTeamA},
		{key: "sa", role: authz.RoleServiceAccount, scope: scopeTeamA, machine: true},
		{key: "sar", role: authz.RoleServiceAccountReader, scope: scopeTeamA, machine: true},
		{key: "an_b", role: authz.RoleSecurityAnalyst, scope: scopeTeamB},
		{key: "aud", role: authz.RoleSecurityAuditor, scope: scopeGlobal},
		{key: "lead", role: authz.RoleSecurityLead, scope: scopeGlobal},
		{key: "adm", role: authz.RoleInstanceAdmin, scope: scopeGlobal},
	}
}

// setUp creates the accounts of the principals.
func (w *world) setUp(ps []*principal) {
	for _, p := range ps {
		switch {
		case p.scope == scopeAnonymous:
		case p.machine:
			p.user = w.newServiceAccount(teamA, p.role)
			p.token = w.secretToken(p.user)
		default:
			p.username = "matrix-" + strings.ReplaceAll(p.key, "_", "-")
			var scope authz.Scope
			switch p.scope {
			case scopeTeamA:
				scope = authz.TeamScope(w.teams[teamA].id)
			case scopeTeamB:
				scope = authz.TeamScope(w.teams[teamB].id)
			case scopeGlobal:
				scope = authz.GlobalScope
			}
			p.user = w.newUser(p.username, p.role, scope)
			p.cookie = w.login(p.username)
			// A notification about each team: the one about a team the person
			// cannot see (any more) must not be listed.
			w.newNotification(p.user, teamA)
			w.newNotification(p.user, teamB)
		}
	}
}

// request is an HTTP request of the matrix.
type request struct {
	method, path string
	body         []byte
	contentType  string
	// freshSession sends the request with a new session of the principal (logout).
	freshSession bool
}

// noTeam marks variants whose object does not exist.
const noTeam = -1

// variant is one request of an operation for one principal.
type variant struct {
	// name is own, foreign or missing (the object of the operation), or
	// <axis>:own/foreign/missing for an object referenced by an own request, or "-"
	// for requests without object.
	name string
	team int
	// ref is how the request names the varied object (an ID or a slug); it is
	// replaced before responses are compared, like subject: the own object of an
	// axis variant, which a response may echo.
	ref, subject string
	req          request
}

// axis returns the axis of a variant name: "" for the operation's object.
func axis(name string) string {
	if i := strings.IndexByte(name, ':'); i >= 0 {
		return name[:i]
	}
	return ""
}

// missingOf returns the name of the missing variant on the axis of name.
func missingOf(name string) string {
	if a := axis(name); a != "" {
		return a + ":missing"
	}
	return "missing"
}

// Operation classes.
const (
	// classTeam: the objects belong to a team (the default).
	classTeam = iota
	// classOwner: the objects belong to a person; foreign ones are another person's.
	classOwner
	// classGlobal: instance-wide objects (people); own and foreign are only fixtures.
	classGlobal
)

// operation is the fixture of an API operation.
type operation struct {
	build func(p *principal) []variant
	class int
	// list is the kind of objects the operation lists (leak check by ID).
	list string
	// noSuccess says why no principal succeeds on the own object.
	noSuccess string
	// leadCannotRead says why the security lead does not read the object.
	leadCannotRead string
}

// result is the answer to one request.
type result struct {
	status int
	body   []byte
}

// cellKey identifies a request of the matrix.
type cellKey struct{ op, variant, principal string }

// matrix holds the outcome of a run.
type matrix struct {
	w          *world
	ops        map[string]*operation
	principals []*principal
	variants   map[string][]variant // op -> the variants of the first principal (names and order)
	sent       map[cellKey]variant  // the variant each principal sent (fresh objects differ)
	results    map[cellKey]result
	problems   []string
}

func (m *matrix) problemf(format string, args ...any) {
	m.problems = append(m.problems, fmt.Sprintf(format, args...))
}

// phases group the principals: those who may not see team B first (team B's rows
// must not change), then the analyst of team B (team A's rows must not change),
// then the global roles.
var phases = []struct {
	keys      []string
	unchanged int // the team whose rows must not change, or noTeam
}{
	{keys: []string{"anon", "none", "tv", "tm", "tc", "to", "st", "sa", "sar"}, unchanged: teamB},
	{keys: []string{"an_b"}, unchanged: teamA},
	{keys: []string{"aud", "lead", "adm"}, unchanged: noTeam},
}

// runMatrix sends every operation of ops as every principal and checks the
// invariants; the problems are returned in m.problems.
func runMatrix(w *world, ops map[string]*operation, principals []*principal) *matrix {
	m := &matrix{w: w, ops: ops, principals: principals, variants: map[string][]variant{}, sent: map[cellKey]variant{}, results: map[cellKey]result{}}
	names := slices.Sorted(maps.Keys(ops))
	byKey := map[string]*principal{}
	for _, p := range principals {
		byKey[p.key] = p
	}
	for _, phase := range phases {
		start := time.Now()
		type cell struct {
			op string
			p  *principal
			v  variant
		}
		var cells []cell
		// Fixtures are created before the snapshot: only the requests count.
		for _, name := range names {
			for _, key := range phase.keys {
				p := byKey[key]
				if p == nil {
					continue
				}
				vs := ops[name].build(p)
				if _, ok := m.variants[name]; !ok {
					m.variants[name] = vs
				}
				for i := range vs {
					m.sent[cellKey{name, vs[i].name, p.key}] = vs[i]
					cells = append(cells, cell{op: name, p: p, v: vs[i]})
				}
			}
		}
		built := time.Now()
		var before map[string]string
		if phase.unchanged != noTeam {
			before = w.snapshot(phase.unchanged)
		}
		for i := range cells {
			c := &cells[i]
			m.results[cellKey{c.op, c.v.name, c.p.key}] = w.send(c.p, &c.v.req)
		}
		w.t.Logf("phase %v: %d requests, fixtures %s, requests %s", phase.keys, len(cells), built.Sub(start).Round(time.Millisecond), time.Since(built).Round(time.Millisecond))
		if phase.unchanged != noTeam {
			after := w.snapshot(phase.unchanged)
			for _, table := range slices.Sorted(maps.Keys(before)) {
				if before[table] != after[table] {
					m.problemf("rows of team %s in %s changed by principals %v who may not see it", marker(phase.unchanged), table, phase.keys)
				}
			}
		}
	}
	m.checkInvariants()
	return m
}

// send sends a request as p.
func (w *world) send(p *principal, r *request) result {
	req := httptest.NewRequest(r.method, httpapi.APIPrefix+r.path, bytes.NewReader(r.body))
	if r.body != nil {
		ct := r.contentType
		if ct == "" {
			ct = "application/json"
		}
		req.Header.Set("Content-Type", ct)
	}
	switch {
	case p.token != "":
		req.Header.Set("Authorization", "Bearer "+p.token)
	case p.cookie != nil && r.freshSession:
		req.AddCookie(w.login(p.username))
	case p.cookie != nil:
		req.AddCookie(p.cookie)
	}
	rec := httptest.NewRecorder()
	w.h.ServeHTTP(rec, req)
	return result{status: rec.Code, body: rec.Body.Bytes()}
}

// checkInvariants checks the results of a run.
func (m *matrix) checkInvariants() {
	for _, name := range slices.Sorted(maps.Keys(m.ops)) {
		op := m.ops[name]
		vs := m.variants[name]
		succeeded := false
		for _, p := range m.principals {
			for i := range vs {
				key := cellKey{name, vs[i].name, p.key}
				res, ok := m.results[key]
				if !ok {
					continue
				}
				v := m.sent[key]
				if succeededOn(res) && (op.class == classGlobal || v.name == "own" || v.name == "-") {
					succeeded = true
				}
				m.checkHidden(name, op, p, v, res)
				m.checkLeaks(name, op, p, v, res)
			}
			if p.scope == scopeGlobal && op.class == classTeam {
				own, okOwn := m.results[cellKey{name, "own", p.key}]
				foreign, okForeign := m.results[cellKey{name, "foreign", p.key}]
				if okOwn && okForeign && own.status != foreign.status {
					m.problemf("%s: %s treats the teams differently: own %d, foreign %d", name, p.key, own.status, foreign.status)
				}
				if okForeign && p.key == "lead" && strings.HasPrefix(name, "get-") && op.leadCannotRead == "" && foreign.status >= 300 {
					m.problemf("%s: the security lead cannot read the foreign object: %d %s", name, foreign.status, foreign.body)
				}
			}
		}
		switch {
		case op.noSuccess == "" && !succeeded:
			m.problemf("%s: no principal succeeds on the own object; fix the fixture or set noSuccess with the reason", name)
		case op.noSuccess != "" && succeeded:
			m.problemf("%s: succeeds although noSuccess says %q; remove the exemption", name, op.noSuccess)
		}
	}
}

// checkHidden checks that an object p may not see answers like a missing one.
func (m *matrix) checkHidden(name string, op *operation, p *principal, v variant, res result) {
	if v.name == "-" || strings.HasSuffix(v.name, "missing") {
		return
	}
	hidden := false
	switch {
	case axis(v.name) != "":
		// A reference to another product's object is never valid.
		hidden = strings.HasSuffix(v.name, "foreign")
	case op.class == classOwner:
		hidden = v.name == "foreign"
	case op.class == classTeam:
		hidden = !p.sees(v.team)
	}
	if !hidden {
		return
	}
	missing, ok := m.results[cellKey{name, missingOf(v.name), p.key}]
	if !ok {
		m.problemf("%s: variant %s has no %s variant", name, v.name, missingOf(v.name))
		return
	}
	mv := m.sent[cellKey{name, missingOf(v.name), p.key}]
	got, want := normalize(res.body, v.ref, v.subject), normalize(missing.body, mv.ref, mv.subject)
	if res.status != missing.status || got != want {
		m.problemf("%s: %s %s answers %d %s, but %s answers %d %s", name, p.key, v.name, res.status, got, mv.name, missing.status, want)
	}
}

// checkLeaks checks that a response shows no object of a team p may not see.
func (m *matrix) checkLeaks(name string, op *operation, p *principal, v variant, res result) {
	if p.scope == scopeGlobal {
		return
	}
	for team := range m.w.teams {
		if p.sees(team) {
			continue
		}
		mk := marker(team)
		reqText := v.req.path + string(v.req.body)
		if bytes.Contains(res.body, []byte(mk)) && !strings.Contains(reqText, mk) {
			m.problemf("%s: %s %s: the response shows objects of team %s: %s", name, p.key, v.name, mk, res.body)
		}
		if op.list == "" || res.status >= 300 {
			continue
		}
		var page struct {
			Items []struct {
				ID int64 `json:"id"`
			} `json:"items"`
		}
		if err := json.Unmarshal(res.body, &page); err != nil {
			m.problemf("%s: %s %s: not a list: %s", name, p.key, v.name, res.body)
			continue
		}
		for _, it := range page.Items {
			if owner, ok := m.w.owners[op.list][it.ID]; ok && owner == team {
				m.problemf("%s: %s %s lists %s %d of team %s", name, p.key, v.name, op.list, it.ID, mk)
			}
		}
	}
}

// normalize prepares a response body for comparison: the request's references to
// the varied object (and the own object of an axis) are replaced, and so are the
// team markers.
func normalize(body []byte, refs ...string) string {
	s := string(body)
	for _, ref := range refs {
		s = replaceRef(s, ref)
	}
	for team := range 2 {
		s = strings.ReplaceAll(s, marker(team), "{marker}")
	}
	return s
}

func replaceRef(s, ref string) string {
	switch {
	case ref == "":
	case strings.Trim(ref, "0123456789") == "":
		// A numeric ID is replaced where it names an object (an "...id" field, an
		// array of IDs, or a word in a message), not where it is another number (a
		// count, or the version in a schema URL).
		q := regexp.QuoteMeta(ref)
		s = regexp.MustCompile(`("\w*id"\s*:\s*)`+q+`\b`).ReplaceAllString(s, "${1}{ref}")
		s = regexp.MustCompile(`([\[, ])`+q+`\b`).ReplaceAllString(s, "${1}{ref}")
	default:
		s = strings.ReplaceAll(s, ref, "{ref}")
	}
	return s
}

// bulkOutcomes abbreviate the outcomes of bulk operations.
var bulkOutcomes = map[string]string{
	"applied": "app", "proposed": "prop", "unchanged": "unch", "forbidden": "forb",
	"conflict": "conf", "invalid": "inv", "not_found": "nf",
}

// cellText is the golden cell of a result: the status, or the outcome of the one
// finding of a bulk request.
func cellText(res result) string {
	var bulk struct {
		Results []struct {
			Outcome string `json:"outcome"`
		} `json:"results"`
	}
	if res.status == http.StatusOK && json.Unmarshal(res.body, &bulk) == nil && len(bulk.Results) == 1 {
		if s, ok := bulkOutcomes[bulk.Results[0].Outcome]; ok {
			return s
		}
		return bulk.Results[0].Outcome
	}
	return strconv.Itoa(res.status)
}

// succeededOn reports whether a request did what it asked, also in bulk.
func succeededOn(res result) bool {
	switch cellText(res) {
	case "forb", "conf", "inv", "nf":
		return false
	}
	return res.status < 300
}

// golden renders the statuses of a run.
func (m *matrix) golden() string {
	var b strings.Builder
	b.WriteString("# Authorization matrix: the status of every operation for every\n")
	b.WriteString("# principal against an own (team A), a foreign (team B) and a missing object.\n")
	b.WriteString("# <axis>:foreign/missing variants reference another product's or a missing object\n")
	b.WriteString("# from the body of a request on an own object; \"-\" are requests without object.\n")
	b.WriteString("# Principals: anon (no credentials), none (a person without roles), tv/tm/tc/to\n")
	b.WriteString("# (team viewer, member, security champion, owner of team A), st (security tester\n")
	b.WriteString("# of team A, listed on the assessments of draft fixtures of team A), sa/sar (service\n")
	b.WriteString("# account and reader service account of team A), an_b (security analyst of team B),\n")
	b.WriteString("# aud/lead (global security auditor and lead), adm (instance administrator).\n")
	b.WriteString("# Bulk operations answer 200 with an outcome per finding, shown instead: app(lied),\n")
	b.WriteString("# prop(osed), unch(anged), forb(idden), conf(lict), inv(alid), nf (not found).\n")
	b.WriteString("# Generated by TestAuthorizationMatrix -update; review every change.\n\n")
	fmt.Fprintf(&b, "%-30s %-17s", "operation", "variant")
	for _, p := range m.principals {
		fmt.Fprintf(&b, " %4s", p.key)
	}
	b.WriteString("\n")
	for _, name := range slices.Sorted(maps.Keys(m.ops)) {
		for i := range m.variants[name] {
			vname := m.variants[name][i].name
			fmt.Fprintf(&b, "%-30s %-17s", name, vname)
			for _, p := range m.principals {
				if res, ok := m.results[cellKey{name, vname, p.key}]; ok {
					fmt.Fprintf(&b, " %4s", cellText(res))
				} else {
					fmt.Fprintf(&b, " %4s", "-")
				}
			}
			b.WriteString("\n")
		}
	}
	return b.String()
}

// TestAuthorizationMatrix sends every operation as every kind of principal through the
// production router and compares the answers with the reviewed matrix.
func TestAuthorizationMatrix(t *testing.T) {
	t.Parallel()
	// The fixture table does not need the world: a missing fixture fails at once.
	checkFixturesCoverAPI(t, operations(&world{t: t}))
	if t.Failed() {
		t.FailNow()
	}
	start := time.Now()
	w := newWorld(t, worldOptions{})
	t.Logf("world built in %s", time.Since(start).Round(time.Millisecond))
	principals := newPrincipals()
	w.setUp(principals)
	ops := operations(w)

	m := runMatrix(w, ops, principals)
	for _, p := range m.problems {
		t.Error(p)
	}
	got := m.golden()
	if *updateMatrix {
		if err := os.MkdirAll(filepath.Dir(goldenPath), 0o750); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(goldenPath, []byte(got), 0o600); err != nil {
			t.Fatal(err)
		}
		checkRestrictedSessions(t, w, ops)
		return
	}
	want, err := os.ReadFile(goldenPath)
	if err != nil {
		t.Fatalf("%v (create it with -update)", err)
	}
	if got != strings.ReplaceAll(string(want), "\r\n", "\n") {
		t.Errorf("the authorization matrix differs from %s; review the change and rerun with -update:\n%s", goldenPath, lineDiff(string(want), got))
	}
	// Last: it changes the MFA setting of the world.
	checkRestrictedSessions(t, w, ops)
}

// TestAuthorizationMatrixCatchesPlantedFault proves the checks: with services that
// skip their authorization (an authorizer that lets everybody see and comment on
// every finding), the matrix must report the foreign findings and the comments
// written into the other team.
func TestAuthorizationMatrixCatchesPlantedFault(t *testing.T) {
	t.Parallel()
	w := newWorld(t, worldOptions{authorizer: func(a authz.Authorizer) authz.Authorizer {
		return leaky{Authorizer: a, perms: []authz.Permission{authz.FindingView, authz.FindingComment}}
	}})
	var principals []*principal
	for _, p := range newPrincipals() {
		if p.key == "tv" || p.key == "none" {
			principals = append(principals, p)
		}
	}
	w.setUp(principals)
	all := operations(w)
	ops := map[string]*operation{}
	for _, name := range []string{"get-finding", "list-findings", "list-finding-events", "add-finding-comment"} {
		ops[name] = all[name]
	}
	m := runMatrix(w, ops, principals)
	for _, want := range []string{
		"get-finding: tv foreign answers 200",
		"get-finding: none own answers 200",
		"list-findings: tv - lists finding",
		"list-finding-events: tv foreign answers 200",
		"add-finding-comment: tv foreign answers 201",
		"rows of team zqbravo in finding_comments changed",
		"rows of team zqbravo in finding_events changed",
	} {
		found := false
		for _, p := range m.problems {
			found = found || strings.HasPrefix(p, want)
		}
		if !found {
			t.Errorf("the planted fault was not reported as %q; problems: %q", want, m.problems)
		}
	}
}

// leaky grants perms on everything: services that forgot to check them.
type leaky struct {
	authz.Authorizer
	perms []authz.Permission
}

func (l leaky) Authorize(ctx context.Context, perm authz.Permission, res authz.Resource) error {
	if slices.Contains(l.perms, perm) {
		return nil
	}
	return l.Authorizer.Authorize(ctx, perm, res)
}

func (l leaky) Scope(ctx context.Context, perm authz.Permission) (authz.Filter, error) {
	if slices.Contains(l.perms, perm) {
		return authz.Filter{All: true}, nil
	}
	return l.Authorizer.Scope(ctx, perm)
}

// checkFixturesCoverAPI fails for operations without fixtures and fixtures without
// operations.
func checkFixturesCoverAPI(t *testing.T, ops map[string]*operation) {
	t.Helper()
	_, api, err := httpapi.NewRouter(httpapi.Options{Logger: slog.New(slog.NewTextHandler(io.Discard, nil))})
	if err != nil {
		t.Fatal(err)
	}
	seen := map[string]bool{}
	for _, item := range api.OpenAPI().Paths {
		for _, op := range []*huma.Operation{item.Get, item.Post, item.Put, item.Patch, item.Delete} {
			if op == nil {
				continue
			}
			seen[op.OperationID] = true
			if ops[op.OperationID] == nil {
				t.Errorf("operation %s has no fixture in the authorization matrix (authz_fixtures_integration_test.go)", op.OperationID)
			}
		}
	}
	for name := range ops {
		if !seen[name] {
			t.Errorf("the authorization matrix has a fixture for %s, which is not an operation", name)
		}
	}
}

// snapshotQueries select the rows of a team (?) in every table that belongs to a
// team or product, and the service accounts, tokens and saved filters of the team.
var snapshotQueries = map[string]string{
	"teams":                    "SELECT * FROM teams WHERE id = ?",
	"products":                 "SELECT * FROM products WHERE team_id = ?",
	"assets":                   "SELECT * FROM assets WHERE product_id IN (SELECT id FROM products WHERE team_id = ?)",
	"versions":                 "SELECT * FROM versions WHERE asset_id IN (SELECT a.id FROM assets a JOIN products p ON p.id = a.product_id WHERE p.team_id = ?)",
	"role_assignments":         "SELECT * FROM role_assignments WHERE team_id = ? OR product_id IN (SELECT id FROM products WHERE team_id = ?)",
	"scans":                    "SELECT * FROM scans WHERE product_id IN (SELECT id FROM products WHERE team_id = ?)",
	"scan_targets":             "SELECT * FROM scan_targets WHERE scan_id IN (SELECT s.id FROM scans s JOIN products p ON p.id = s.product_id WHERE p.team_id = ?)",
	"scan_scopes":              "SELECT * FROM scan_scopes WHERE version_id IN (SELECT v.id FROM versions v JOIN assets a ON a.id = v.asset_id JOIN products p ON p.id = a.product_id WHERE p.team_id = ?)",
	"findings":                 "SELECT * FROM findings WHERE product_id IN (SELECT id FROM products WHERE team_id = ?)",
	"finding_sources":          "SELECT * FROM finding_sources WHERE finding_id IN (SELECT f.id FROM findings f JOIN products p ON p.id = f.product_id WHERE p.team_id = ?)",
	"occurrences":              "SELECT * FROM occurrences WHERE finding_id IN (SELECT f.id FROM findings f JOIN products p ON p.id = f.product_id WHERE p.team_id = ?)",
	"occurrence_sources":       "SELECT * FROM occurrence_sources WHERE occurrence_id IN (SELECT o.id FROM occurrences o JOIN findings f ON f.id = o.finding_id JOIN products p ON p.id = f.product_id WHERE p.team_id = ?)",
	"held_mitigations":         "SELECT * FROM held_mitigations WHERE scan_id IN (SELECT s.id FROM scans s JOIN products p ON p.id = s.product_id WHERE p.team_id = ?)",
	"triage_decisions":         "SELECT * FROM triage_decisions WHERE finding_id IN (SELECT f.id FROM findings f JOIN products p ON p.id = f.product_id WHERE p.team_id = ?)",
	"triage_decision_versions": "SELECT * FROM triage_decision_versions WHERE decision_id IN (SELECT d.id FROM triage_decisions d JOIN findings f ON f.id = d.finding_id JOIN products p ON p.id = f.product_id WHERE p.team_id = ?)",
	"finding_comments":         "SELECT * FROM finding_comments WHERE finding_id IN (SELECT f.id FROM findings f JOIN products p ON p.id = f.product_id WHERE p.team_id = ?)",
	"finding_events":           "SELECT * FROM finding_events WHERE finding_id IN (SELECT f.id FROM findings f JOIN products p ON p.id = f.product_id WHERE p.team_id = ?)",
	"triage_policies":          "SELECT * FROM triage_policies WHERE product_id IN (SELECT id FROM products WHERE team_id = ?)",
	"sla_policies":             "SELECT * FROM sla_policies WHERE product_id IN (SELECT id FROM products WHERE team_id = ?)",
	"sla_recompute":            "SELECT * FROM sla_recompute WHERE product_id IN (SELECT id FROM products WHERE team_id = ?)",
	"metrics_changes":          "SELECT * FROM metrics_changes WHERE product_id IN (SELECT id FROM products WHERE team_id = ?)",
	"metrics_products":         "SELECT * FROM metrics_products WHERE product_id IN (SELECT id FROM products WHERE team_id = ?)",
	"metrics_severities":       "SELECT * FROM metrics_severities WHERE product_id IN (SELECT id FROM products WHERE team_id = ?)",
	"metrics_tools":            "SELECT * FROM metrics_tools WHERE product_id IN (SELECT id FROM products WHERE team_id = ?)",
	"metrics_daily":            "SELECT * FROM metrics_daily WHERE product_id IN (SELECT id FROM products WHERE team_id = ?)",
	"metrics_daily_ttr":        "SELECT * FROM metrics_daily_ttr WHERE product_id IN (SELECT id FROM products WHERE team_id = ?)",
	"metrics_compliance":       "SELECT * FROM metrics_compliance WHERE product_id IN (SELECT id FROM products WHERE team_id = ?)",
	"triage_proposals":         "SELECT * FROM triage_proposals WHERE product_id IN (SELECT id FROM products WHERE team_id = ?)",
	"triage_proposal_versions": "SELECT * FROM triage_proposal_versions WHERE proposal_id IN (SELECT pr.id FROM triage_proposals pr JOIN products p ON p.id = pr.product_id WHERE p.team_id = ?)",
	"users":                    "SELECT * FROM users WHERE owner_team_id = ?",
	"api_tokens":               "SELECT id, user_id, name, token_hash, hint, created_at, created_by, expires_at FROM api_tokens WHERE user_id IN (SELECT id FROM users WHERE owner_team_id = ?)",
	"saved_filters":            "SELECT * FROM saved_filters WHERE team_id = ? OR (scope = 'personal' AND user_id IN (SELECT ra.user_id FROM role_assignments ra WHERE ra.team_id = ?))",
	"product_tags":             "SELECT * FROM product_tags WHERE product_id IN (SELECT id FROM products WHERE team_id = ?)",
	"asset_tags":               "SELECT * FROM asset_tags WHERE asset_id IN (SELECT a.id FROM assets a JOIN products p ON p.id = a.product_id WHERE p.team_id = ?)",
	"oidc_group_mappings":      "SELECT * FROM oidc_group_mappings WHERE team_id = ? OR product_id IN (SELECT id FROM products WHERE team_id = ?)",
	"jira_product_mappings":    "SELECT * FROM jira_product_mappings WHERE product_id IN (SELECT id FROM products WHERE team_id = ?)",
	"jira_issues":              "SELECT * FROM jira_issues WHERE product_id IN (SELECT id FROM products WHERE team_id = ?)",
	"jira_issue_findings":      "SELECT * FROM jira_issue_findings WHERE finding_id IN (SELECT f.id FROM findings f JOIN products p ON p.id = f.product_id WHERE p.team_id = ?)",
	// Assignment rules.
	"assignment_rules": "SELECT * FROM assignment_rules WHERE product_id IN (SELECT id FROM products WHERE team_id = ?)",
	"assignment_runs":  "SELECT * FROM assignment_runs WHERE product_id IN (SELECT id FROM products WHERE team_id = ?)",
	// Components of versions.
	"version_components": "SELECT * FROM version_components WHERE product_id IN (SELECT id FROM products WHERE team_id = ?)",
	"finding_intel":      "SELECT * FROM finding_intel WHERE product_id IN (SELECT id FROM products WHERE team_id = ?)",
	// Risk scores and recompute requests.
	"finding_risk": "SELECT * FROM finding_risk WHERE product_id IN (SELECT id FROM products WHERE team_id = ?)",
	// Files of findings and drafts have the product; those of assessments
	// are the assessment's.
	"attachments":    "SELECT * FROM attachments WHERE product_id IN (SELECT id FROM products WHERE team_id = ?) OR assessment_id IN (" + teamAssessments + ")",
	"risk_recompute": "SELECT product_id FROM risk_recompute WHERE product_id IN (SELECT id FROM products WHERE team_id = ?)",
	// Manual findings and assessments; an assessment belongs to the teams
	// of its products.
	"assessments":         "SELECT * FROM assessments WHERE id IN (" + teamAssessments + ")",
	"assessment_products": "SELECT * FROM assessment_products WHERE product_id IN (SELECT id FROM products WHERE team_id = ?)",
	"assessment_assets":   "SELECT * FROM assessment_assets WHERE product_id IN (SELECT id FROM products WHERE team_id = ?)",
	"assessment_testers":  "SELECT * FROM assessment_testers WHERE assessment_id IN (" + teamAssessments + ")",
	"assessment_drafts":   "SELECT * FROM assessment_drafts WHERE product_id IN (SELECT id FROM products WHERE team_id = ?)",
	"manual_findings":     "SELECT * FROM manual_findings WHERE product_id IN (SELECT id FROM products WHERE team_id = ?)",
	"finding_retests":     "SELECT * FROM finding_retests WHERE product_id IN (SELECT id FROM products WHERE team_id = ?)",
	"asset_codeowners":    "SELECT * FROM asset_codeowners WHERE asset_id IN (SELECT a.id FROM assets a JOIN products p ON p.id = a.product_id WHERE p.team_id = ?)",
	"scan_codeowners":     "SELECT * FROM scan_codeowners WHERE scan_id IN (SELECT s.id FROM scans s JOIN products p ON p.id = s.product_id WHERE p.team_id = ?)",
}

// teamAssessments selects the assessments of a team's products (?).
const teamAssessments = "SELECT ap.assessment_id FROM assessment_products ap JOIN products p ON p.id = ap.product_id WHERE p.team_id = ?"

// unsnapshotted are the tables without team rows. Upload slots belong to the
// uploading account and exist only while its upload runs.
var unsnapshotted = map[string]bool{
	"instance_settings": true, "sessions": true, "audit_events": true, "audit_state": true, "login_throttle": true, "jobs": true, "goose_db_version": true,
	"upload_slots": true,
	// The instance-wide catalog of packages: no product data.
	"components": true,
	// Credentials of people, who are instance-wide.
	"user_mfa_factors": true, "user_recovery_codes": true, "mfa_challenges": true,
	// SSO identities of people and logins in progress.
	"user_identities": true, "oidc_logins": true,
	// The clock of the dashboard refresh job.
	"metrics_state": true,
	// The days with trend data and the instance-wide trend sums, written
	// only by the snapshot job; read only with a global scope.
	"metrics_days": true, "metrics_instance_daily": true, "metrics_instance_ttr": true,
	// Notifications are personal: the rows of a recipient, changed only
	// through the recipient's own requests (keyed by the caller) and by the
	// dispatcher and jobs, which do not run in the matrix. The outbox is written by
	// successful changes only, which change the snapshotted rows themselves.
	"notifications": true, "notification_preferences": true, "notification_digest_items": true,
	"notification_outbox": true, "notification_marks": true, "email_deliveries": true,
	// The tag catalog is the instance's; applied tags are snapshotted.
	"tags": true,
	// Jira connections are the instance's; mappings and issues are
	// snapshotted.
	"jira_connections": true,
	// The license policy is the instance's; the license findings it
	// decides are snapshotted.
	"license_policy": true,
	// Vulnerability intelligence: public KEV and EPSS data and the
	// instance's loads; finding_intel, which belongs to findings, is snapshotted.
	"intel_loads": true, "kev_entries": true, "epss_scores": true, "intel_state": true,
	// The risk policy is the instance's; the scores it decides are
	// snapshotted.
	"risk_policy": true,
}

// tables returns the tables of the database.
func (w *world) tables() []string {
	rows, err := w.db.QueryContext(w.ctx, "SELECT table_name FROM information_schema.tables WHERE table_schema = DATABASE()")
	check(w.t, err)
	defer rows.Close()
	var tables []string
	for rows.Next() {
		var name string
		check(w.t, rows.Scan(&name))
		tables = append(tables, name)
	}
	check(w.t, rows.Err())
	return tables
}

// snapshot returns the rows of a team, per table.
func (w *world) snapshot(team int) map[string]string {
	t := w.t
	t.Helper()
	out := map[string]string{}
	for _, table := range w.tables() {
		q, ok := snapshotQueries[table]
		if !ok {
			if !unsnapshotted[table] {
				t.Fatalf("table %s is neither in snapshotQueries nor in unsnapshotted", table)
			}
			continue
		}
		args := make([]any, strings.Count(q, "?"))
		for i := range args {
			args[i] = w.teams[team].id
		}
		out[table] = dumpRows(t, w.db, q+" ORDER BY 1", args)
	}
	return out
}

func dumpRows(t *testing.T, db *sql.DB, q string, args []any) string {
	t.Helper()
	rows, err := db.Query(q, args...)
	check(t, err)
	defer rows.Close()
	cols, err := rows.Columns()
	check(t, err)
	var b strings.Builder
	vals := make([]sql.RawBytes, len(cols))
	ptrs := make([]any, len(cols))
	for i := range vals {
		ptrs[i] = &vals[i]
	}
	for rows.Next() {
		check(t, rows.Scan(ptrs...))
		for i, v := range vals {
			fmt.Fprintf(&b, "%s=%q ", cols[i], v)
		}
		b.WriteByte('\n')
	}
	check(t, rows.Err())
	return b.String()
}

// lineDiff lists the lines that differ between two texts.
func lineDiff(want, got string) string {
	wl, gl := strings.Split(want, "\n"), strings.Split(got, "\n")
	inWant := map[string]bool{}
	for _, l := range wl {
		inWant[l] = true
	}
	inGot := map[string]bool{}
	for _, l := range gl {
		inGot[l] = true
	}
	var b strings.Builder
	for _, l := range wl {
		if !inGot[l] {
			b.WriteString("- " + l + "\n")
		}
	}
	for _, l := range gl {
		if !inWant[l] {
			b.WriteString("+ " + l + "\n")
		}
	}
	return b.String()
}
