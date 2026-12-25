//go:build integration

package jira_test

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/synt0x-lab/triagex/internal/access"
	"github.com/synt0x-lab/triagex/internal/auth"
	"github.com/synt0x-lab/triagex/internal/authz"
	"github.com/synt0x-lab/triagex/internal/catalog"
	"github.com/synt0x-lab/triagex/internal/finding"
	"github.com/synt0x-lab/triagex/internal/importer/parser"
	"github.com/synt0x-lab/triagex/internal/jira"
	"github.com/synt0x-lab/triagex/internal/jira/jiratest"
	"github.com/synt0x-lab/triagex/internal/platform/database"
	"github.com/synt0x-lab/triagex/internal/platform/database/dbtest"
	"github.com/synt0x-lab/triagex/internal/platform/jobs"
	"github.com/synt0x-lab/triagex/internal/platform/outbound"
	"github.com/synt0x-lab/triagex/internal/severity"
)

// fixture is a team with a product and an asset, people with real role
// assignments, a fake Jira and the Jira service.
type fixture struct {
	db       *sql.DB
	jira     *jira.Service
	findings *finding.Service
	fake     *jiratest.Server
	product  catalog.Product
	other    catalog.Product
	asset    catalog.Asset
	now      time.Time
	scans    int
	// admin: instance admin; lead: security lead; owner, member, viewer of the team;
	// stranger: member of another team.
	admin, lead, owner, member, viewer, stranger int64
}

func newFixture(t *testing.T, cloud bool) *fixture {
	t.Helper()
	db := dbtest.OpenMigrated(t)
	ctx := t.Context()
	fx := &fixture{db: db, now: time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC), fake: jiratest.New(t, cloud)}
	cat := catalog.NewService(catalog.Options{DB: db, Authorizer: authz.System{}, Now: fx.clock})
	team, err := cat.CreateTeam(ctx, catalog.TeamInput{Slug: "team", Name: "Team"})
	if err != nil {
		t.Fatal(err)
	}
	otherTeam, err := cat.CreateTeam(ctx, catalog.TeamInput{Slug: "other", Name: "Other"})
	if err != nil {
		t.Fatal(err)
	}
	if fx.product, err = cat.CreateProduct(ctx, catalog.ProductInput{TeamID: team.ID, Slug: "app", Name: "Payments [API]"}); err != nil {
		t.Fatal(err)
	}
	if fx.other, err = cat.CreateProduct(ctx, catalog.ProductInput{TeamID: otherTeam.ID, Slug: "other", Name: "Other"}); err != nil {
		t.Fatal(err)
	}
	if fx.asset, err = cat.CreateAsset(ctx, catalog.AssetInput{
		ProductID: fx.product.ID, Type: catalog.AssetRepository, Identifier: "https://github.com/acme/app",
	}); err != nil {
		t.Fatal(err)
	}
	for _, u := range []struct {
		id    *int64
		name  string
		role  authz.Role
		scope string
		team  int64
	}{
		{&fx.admin, "admin", authz.RoleInstanceAdmin, "global", 0},
		{&fx.lead, "lead", authz.RoleSecurityLead, "global", 0},
		{&fx.owner, "owner", authz.RoleTeamOwner, "team", team.ID},
		{&fx.member, "member", authz.RoleTeamMember, "team", team.ID},
		{&fx.viewer, "viewer", authz.RoleTeamViewer, "team", team.ID},
		{&fx.stranger, "stranger", authz.RoleTeamMember, "team", otherTeam.ID},
	} {
		*u.id = fx.user(t, u.name)
		if _, err := db.ExecContext(ctx,
			"INSERT INTO role_assignments (user_id, role, scope_type, team_id) VALUES (?, ?, ?, NULLIF(?, 0))",
			*u.id, u.role, u.scope, u.team); err != nil {
			t.Fatal(err)
		}
	}
	rbac := authz.NewRBAC(access.NewAssignmentSource(db))
	fx.findings = finding.NewService(finding.Options{DB: db, Authorizer: rbac, Now: fx.clock})
	fx.jira = jira.NewService(jira.Options{
		DB: db, Authorizer: rbac, Secrets: dbtest.Secrets(), HTTP: outbound.New(fx.fake.ClientConfig()),
		Queue: jobs.NewQueue(db), PublicURL: "https://triagex.example.com", Now: fx.clock,
	})
	return fx
}

func (fx *fixture) clock() time.Time { return fx.now }

func (fx *fixture) user(t *testing.T, name string) int64 {
	t.Helper()
	res, err := fx.db.ExecContext(t.Context(), "INSERT INTO users (username, display_name, email) VALUES (?, ?, ?)",
		name, strings.ToUpper(name[:1])+name[1:], name+"@example.com")
	if err != nil {
		t.Fatal(err)
	}
	id, _ := res.LastInsertId()
	return id
}

func as(ctx context.Context, userID int64) context.Context {
	return authz.WithCache(auth.WithPrincipal(ctx, auth.Principal{UserID: userID, Username: fmt.Sprint(userID)}))
}

// scan imports a full scan of the default version that reports the given CVEs and
// returns the IDs of their findings.
func (fx *fixture) scan(t *testing.T, cves ...string) map[string]int64 {
	t.Helper()
	ctx := t.Context()
	fx.scans++
	fx.now = fx.now.Add(time.Minute)
	version := fx.asset.DefaultVersion.ID
	res, err := fx.db.ExecContext(ctx,
		`INSERT INTO scans (product_id, asset_id, version_id, format, status, report_key, report_size, report_sha256,
		                    report_compressed, uploader_name, uploaded_at, stats)
		 VALUES (?, ?, ?, 'trivy', 'processing', ?, 1, UNHEX(SHA2(?, 256)), FALSE, 'test', ?, '{}')`,
		fx.product.ID, fx.asset.ID, version, fmt.Sprintf("test/%d", fx.scans), fmt.Sprint(fx.scans), fx.now)
	if err != nil {
		t.Fatal(err)
	}
	scanID, _ := res.LastInsertId()
	tx, err := fx.db.BeginTx(ctx, &sql.TxOptions{Isolation: sql.LevelReadCommitted})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback() }()
	imp, err := fx.findings.BeginImport(ctx, tx, finding.ImportParams{
		ScanID: scanID, UploadedAt: fx.now, ProductID: fx.product.ID, AssetID: fx.asset.ID,
		VersionID: version, Format: parser.FormatTrivy, Tools: []string{"trivy"}, CloseMissing: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	for _, cve := range cves {
		purl := "pkg:npm/lib-" + strings.ToLower(cve) + "@1.0.0"
		if err := imp.Add(ctx, &parser.Finding{
			Tool: "trivy", Kind: parser.KindVulnerability, Title: "Vulnerable [package|https://evil.example] " + cve,
			RuleID: cve, VulnerabilityIDs: []string{cve},
			Description: "scanner description of " + cve,
			Location:    parser.Location{PackageURL: purl, PackageName: purl},
			Severity:    severity.High, SeveritySource: severity.SourceParser,
			Identity: parser.Identity{Components: []string{parser.PackageKey(purl, "", "")}},
		}); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := imp.Finish(ctx); err != nil {
		t.Fatal(err)
	}
	if err := tx.Commit(); err != nil {
		t.Fatal(err)
	}
	ids := map[string]int64{}
	for _, cve := range cves {
		var id int64
		if err := fx.db.QueryRowContext(ctx, "SELECT id FROM findings WHERE vulnerability_id = ?", cve).Scan(&id); err != nil {
			t.Fatal(err)
		}
		ids[cve] = id
	}
	return ids
}

// runJobs runs the pending jobs of a kind once, like a worker would, and returns
// the errors of failed runs. A failed job's Failed handler runs when the error is
// permanent.
func (fx *fixture) runJobs(t *testing.T, kind string) []error {
	t.Helper()
	ctx := t.Context()
	h := fx.jira.JobHandlers()[kind]
	list := pendingJobs(t, fx.db, kind)
	var errs []error
	for _, j := range list {
		err := h.Run(ctx, j)
		state := "succeeded"
		if err != nil {
			errs = append(errs, err)
			state = "pending"
			if jobs.IsPermanent(err) {
				state = "dead"
				tx, txErr := fx.db.BeginTx(ctx, nil)
				if txErr != nil {
					t.Fatal(txErr)
				}
				if fErr := h.Failed(ctx, tx, j, err); fErr != nil {
					t.Fatal(fErr)
				}
				if err := tx.Commit(); err != nil {
					t.Fatal(err)
				}
			}
		}
		if _, err := fx.db.ExecContext(ctx, "UPDATE jobs SET state = ? WHERE id = ?", state, j.ID); err != nil {
			t.Fatal(err)
		}
	}
	return errs
}

func pendingJobs(t *testing.T, db *sql.DB, kind string) []jobs.Job {
	t.Helper()
	rows, err := db.QueryContext(t.Context(), "SELECT id, payload FROM jobs WHERE kind = ? AND state = 'pending' ORDER BY id", kind)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	var list []jobs.Job
	for rows.Next() {
		j := jobs.Job{Kind: kind, Attempt: 1, MaxAttempts: 10}
		if err := rows.Scan(&j.ID, &j.Payload); err != nil {
			t.Fatal(err)
		}
		list = append(list, j)
	}
	if err := rows.Err(); err != nil {
		t.Fatal(err)
	}
	return list
}

func (fx *fixture) connect(t *testing.T) jira.Connection {
	t.Helper()
	in := jira.ConnectionInput{
		Name: "Jira", BaseURL: fx.fake.URL, Kind: jira.KindDataCenter, Token: jiratest.Token, Enabled: true,
	}
	if fx.fake.Cloud {
		in.Kind, in.AccountEmail = jira.KindCloud, jiratest.Email
	}
	c, err := fx.jira.CreateConnection(as(t.Context(), fx.admin), in)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func (fx *fixture) mapProduct(t *testing.T, c jira.Connection, done string) {
	t.Helper()
	if _, err := fx.jira.PutMapping(as(t.Context(), fx.owner), fx.product.ID, jira.MappingInput{
		ConnectionID: c.ID, ProjectKey: "SEC", IssueTypeID: "1", DoneStatus: done,
	}); err != nil {
		t.Fatal(err)
	}
}

func (fx *fixture) auditActions(t *testing.T) []string {
	t.Helper()
	rows, err := fx.db.QueryContext(t.Context(), "SELECT action FROM audit_events WHERE action LIKE '%jira%' ORDER BY id")
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	var out []string
	for rows.Next() {
		var a string
		if err := rows.Scan(&a); err != nil {
			t.Fatal(err)
		}
		out = append(out, a)
	}
	if err := rows.Err(); err != nil {
		t.Fatal(err)
	}
	return out
}

func TestConnections(t *testing.T) {
	t.Parallel()
	fx := newFixture(t, true)
	ctx := as(t.Context(), fx.admin)

	for name, in := range map[string]jira.ConnectionInput{
		"base_url":      {Name: "x", BaseURL: "http://jira.example.com", Kind: jira.KindDataCenter, Token: "t"},
		"account_email": {Name: "x", BaseURL: "https://x.atlassian.net", Kind: jira.KindCloud, Token: "t"},
		"token":         {Name: "x", BaseURL: "https://jira.example.com", Kind: jira.KindDataCenter},
		"kind":          {Name: "x", BaseURL: "https://jira.example.com", Kind: "server", Token: "t"},
	} {
		var ve *jira.ValidationError
		if _, err := fx.jira.CreateConnection(ctx, in); !errors.As(err, &ve) || ve.Field != name {
			t.Errorf("%s: CreateConnection() = %v, want a validation error", name, err)
		}
	}
	if _, err := fx.jira.CreateConnection(as(t.Context(), fx.lead), jira.ConnectionInput{}); !errors.Is(err, authz.ErrForbidden) {
		t.Errorf("security lead: %v, want forbidden", err)
	}

	c := fx.connect(t)
	var raw []byte
	if err := fx.db.QueryRowContext(ctx, "SELECT token_ciphertext FROM jira_connections WHERE id = ?", c.ID).Scan(&raw); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(raw), jiratest.Token) || len(raw) == 0 {
		t.Error("the token is stored in plain text")
	}

	tested, err := fx.jira.TestConnection(ctx, c.ID)
	if err != nil || tested.AccountName != "TriageX Bot" || tested.LastError != "" {
		t.Fatalf("TestConnection() = %+v, %v", tested, err)
	}

	// Another address needs the token again: otherwise an editor could send the
	// stored token anywhere.
	moved := jira.ConnectionInput{Name: "Jira", BaseURL: "https://other.example.com", Kind: jira.KindCloud, AccountEmail: jiratest.Email, Enabled: true}
	var ce *jira.ConflictError
	if _, err := fx.jira.UpdateConnection(ctx, c.ID, moved); !errors.As(err, &ce) || ce.Reason != jira.ReasonTokenRequired {
		t.Errorf("moving without token: %v", err)
	}
	renamed, err := fx.jira.UpdateConnection(ctx, c.ID, jira.ConnectionInput{
		Name: "Jira Cloud", BaseURL: fx.fake.URL + "/", Kind: jira.KindCloud, AccountEmail: jiratest.Email, Enabled: true,
	})
	if err != nil || renamed.Name != "Jira Cloud" || renamed.AccountName != "TriageX Bot" {
		t.Fatalf("rename keeps the token: %+v, %v", renamed, err)
	}
	if _, err := fx.jira.CreateConnection(ctx, jira.ConnectionInput{
		Name: "Jira Cloud", BaseURL: fx.fake.URL, Kind: jira.KindDataCenter, Token: "t",
	}); !errors.As(err, &ce) || ce.Reason != jira.ReasonNameTaken {
		t.Errorf("duplicate name: %v", err)
	}

	// A wrong token is recorded as the connection's error.
	if _, err := fx.jira.UpdateConnection(ctx, c.ID, jira.ConnectionInput{
		Name: "Jira Cloud", BaseURL: fx.fake.URL, Kind: jira.KindCloud, AccountEmail: jiratest.Email, Token: "wrong", Enabled: true,
	}); err != nil {
		t.Fatal(err)
	}
	var re *jira.RemoteError
	if _, err := fx.jira.TestConnection(ctx, c.ID); !errors.As(err, &re) || re.Reason != jira.RemoteUnauthorized {
		t.Fatalf("wrong token: %v", err)
	}
	got, _ := fx.jira.Connection(ctx, c.ID)
	if got.LastError != "Jira rejected the credentials" || got.AccountName != "" {
		t.Errorf("after a failed test: %+v", got)
	}

	// The outbound policy: an internal address is refused when connecting.
	internal, err := fx.jira.CreateConnection(ctx, jira.ConnectionInput{
		Name: "Internal", BaseURL: "https://127.0.0.2:1", Kind: jira.KindDataCenter, Token: "t", Enabled: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	strict := jira.NewService(jira.Options{DB: fx.db, Authorizer: authz.System{}, Secrets: dbtest.Secrets(), HTTP: outbound.New(outbound.Config{})})
	if _, err := strict.TestConnection(ctx, internal.ID); !errors.As(err, &re) || re.Reason != jira.RemoteRefused {
		t.Errorf("internal address: %v", err)
	}

	if err := fx.jira.DeleteConnection(ctx, internal.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := fx.jira.UpdateConnection(ctx, c.ID, jira.ConnectionInput{
		Name: "Jira Cloud", BaseURL: fx.fake.URL, Kind: jira.KindCloud, AccountEmail: jiratest.Email, Token: jiratest.Token, Enabled: true,
	}); err != nil {
		t.Fatal(err)
	}
	fx.mapProduct(t, c, "")
	if err := fx.jira.DeleteConnection(ctx, c.ID); !errors.As(err, &ce) || ce.Reason != jira.ReasonConnectionInUse {
		t.Errorf("deleting a mapped connection: %v", err)
	}

	want := []string{
		"settings.jira_connection_create", "settings.jira_connection_update", "settings.jira_connection_update",
		"settings.jira_connection_create", "settings.jira_connection_delete", "settings.jira_connection_update",
		"product.jira_mapping_update",
	}
	if got := fx.auditActions(t); strings.Join(got, ",") != strings.Join(want, ",") {
		t.Errorf("audit = %v, want %v", got, want)
	}

	rotated, checked, err := jira.RotateSecrets(t.Context(), fx.db, dbtest.Secrets())
	if err != nil || rotated != 0 || checked != 1 {
		t.Errorf("RotateSecrets() = %d, %d, %v", rotated, checked, err)
	}
}

func TestMapping(t *testing.T) {
	t.Parallel()
	fx := newFixture(t, false)
	c := fx.connect(t)
	ctx := t.Context()

	var ve *jira.ValidationError
	for field, in := range map[string]jira.MappingInput{
		"project_key":   {ConnectionID: c.ID, ProjectKey: "NOPE", IssueTypeID: "1"},
		"issue_type_id": {ConnectionID: c.ID, ProjectKey: "SEC", IssueTypeID: "3"}, // a sub-task type
		"done_status":   {ConnectionID: c.ID, ProjectKey: "SEC", IssueTypeID: "1", DoneStatus: "Closed"},
		"connection_id": {ConnectionID: c.ID + 100, ProjectKey: "SEC", IssueTypeID: "1"},
	} {
		if _, err := fx.jira.PutMapping(as(ctx, fx.owner), fx.product.ID, in); !errors.As(err, &ve) || ve.Field != field {
			t.Errorf("%s: PutMapping() = %v", field, err)
		}
	}
	in := jira.MappingInput{ConnectionID: c.ID, ProjectKey: "SEC", IssueTypeID: "1", DoneStatus: "done"}
	if _, err := fx.jira.PutMapping(as(ctx, fx.member), fx.product.ID, in); !errors.Is(err, authz.ErrForbidden) {
		t.Errorf("member: %v, want forbidden", err)
	}
	if _, err := fx.jira.PutMapping(as(ctx, fx.stranger), fx.product.ID, in); !errors.Is(err, jira.ErrNotFound) {
		t.Errorf("stranger: %v, want not found", err)
	}
	pj, err := fx.jira.PutMapping(as(ctx, fx.owner), fx.product.ID, in)
	if err != nil || pj.Mapping == nil || pj.Mapping.ProjectName != "Security" || pj.Mapping.IssueTypeName != "Bug" || len(pj.Connections) != 1 {
		t.Fatalf("PutMapping() = %+v, %v", pj, err)
	}
	// Members see the mapping, not the connections to choose from.
	pj, err = fx.jira.ProductJira(as(ctx, fx.member), fx.product.ID)
	if err != nil || pj.Mapping == nil || len(pj.Connections) != 0 {
		t.Errorf("member view: %+v, %v", pj, err)
	}
	ps, err := fx.jira.Projects(as(ctx, fx.owner), fx.product.ID, c.ID)
	if err != nil || len(ps) != 2 {
		t.Errorf("Projects() = %v, %v", ps, err)
	}
	if _, err := fx.jira.Projects(as(ctx, fx.member), fx.product.ID, c.ID); !errors.Is(err, authz.ErrForbidden) {
		t.Errorf("member projects: %v", err)
	}
	if err := fx.jira.DeleteMapping(as(ctx, fx.owner), fx.product.ID); err != nil {
		t.Fatal(err)
	}
	if pj, _ := fx.jira.ProductJira(as(ctx, fx.owner), fx.product.ID); pj.Mapping != nil {
		t.Error("the mapping is still there")
	}
}

func TestIssueLifecycle(t *testing.T) {
	t.Parallel()
	for _, cloud := range []bool{true, false} {
		t.Run(fmt.Sprintf("cloud=%v", cloud), func(t *testing.T) {
			t.Parallel()
			fx := newFixture(t, cloud)
			c := fx.connect(t)
			fx.mapProduct(t, c, "Done")
			ids := fx.scan(t, "CVE-2026-0001", "CVE-2026-0002", "CVE-2026-0003")
			f1, f2, f3 := ids["CVE-2026-0001"], ids["CVE-2026-0002"], ids["CVE-2026-0003"]
			ctx := t.Context()

			// Who may: members yes, viewers no, strangers do not see the finding.
			res, err := fx.jira.CreateIssues(as(ctx, fx.viewer), jira.TicketRequest{FindingIDs: []int64{f1}})
			if err != nil || res[0].Outcome != jira.OutcomeForbidden {
				t.Fatalf("viewer: %+v, %v", res, err)
			}
			res, err = fx.jira.CreateIssues(as(ctx, fx.stranger), jira.TicketRequest{FindingIDs: []int64{f1, 999999}})
			if err != nil || res[0].Outcome != jira.OutcomeNotFound || res[1].Outcome != jira.OutcomeNotFound {
				t.Fatalf("stranger: %+v, %v", res, err)
			}
			res, err = fx.jira.CreateIssues(as(ctx, fx.member), jira.TicketRequest{FindingIDs: []int64{f1}})
			if err != nil || res[0].Outcome != jira.OutcomeQueued {
				t.Fatalf("member: %+v, %v", res, err)
			}
			if errs := fx.runJobs(t, jira.JobCreateIssue); len(errs) > 0 {
				t.Fatal(errs)
			}
			created := fx.fake.Issues()["SEC-1"]
			if created.Summary != "[TriageX] High: Vulnerable [package|https://evil.example] CVE-2026-0001" ||
				!strings.Contains(created.Description, `Vulnerable \[package\|https://evil.example\] CVE\-2026\-0001`) ||
				!strings.Contains(created.Description, "[Finding "+fmt.Sprint(f1)+"|https://triagex.example.com/findings/") ||
				!strings.Contains(created.Description, `Payments \[API\]`) ||
				strings.Contains(created.Description, "scanner description") {
				t.Errorf("issue content:\n%s\n%s", created.Summary, created.Description)
			}
			issues, err := fx.jira.Issues(as(ctx, fx.viewer), f1)
			if err != nil || len(issues) != 1 || issues[0].Key != "SEC-1" || issues[0].State != jira.IssueStateCreated ||
				issues[0].URL != fx.fake.URL+"/browse/SEC-1" || issues[0].StatusCategory != jira.CategoryToDo || issues[0].CreatedBy != "Member" {
				t.Fatalf("Issues() = %+v, %v", issues, err)
			}
			if _, err := fx.jira.Issues(as(ctx, fx.stranger), f1); !errors.Is(err, jira.ErrNotFound) {
				t.Errorf("stranger issues: %v", err)
			}

			// A second issue for the same finding is refused with the existing key.
			res, err = fx.jira.CreateIssues(as(ctx, fx.owner), jira.TicketRequest{FindingIDs: []int64{f1, f2}})
			if err != nil || res[0].Outcome != jira.OutcomeExists || res[0].IssueKey != "SEC-1" || res[1].Outcome != jira.OutcomeQueued {
				t.Fatalf("second request: %+v, %v", res, err)
			}
			fx.runJobs(t, jira.JobCreateIssue)

			// One issue for a selection; a linked finding fails it as a whole.
			var ce *jira.ConflictError
			if _, err := fx.jira.CreateIssues(as(ctx, fx.member), jira.TicketRequest{
				FindingIDs: []int64{f2, f3}, Grouped: true, Summary: "Upgrade libs",
			}); !errors.As(err, &ce) || ce.Reason != jira.ReasonAlreadyLinked || ce.IssueKey != "SEC-2" {
				t.Fatalf("grouped with a linked finding: %v", err)
			}
			if err := fx.jira.Unlink(as(ctx, fx.member), f2, issueOf(t, fx, f2).ID); err != nil {
				t.Fatal(err)
			}
			res, err = fx.jira.CreateIssues(as(ctx, fx.member), jira.TicketRequest{
				FindingIDs: []int64{f2, f3}, Grouped: true, Summary: "Upgrade libs",
			})
			if err != nil || res[0].IssueID != res[1].IssueID {
				t.Fatalf("grouped: %+v, %v", res, err)
			}
			fx.runJobs(t, jira.JobCreateIssue)
			grouped := fx.fake.Issues()["SEC-3"]
			if grouped.Summary != "Upgrade libs" || !strings.Contains(grouped.Description, "2 findings of product") {
				t.Errorf("grouped issue: %+v", grouped)
			}

			// Synchronization shows Jira's status; it never changes the finding.
			fx.fake.SetStatus("SEC-1", jiratest.InProgress, "Grace Hopper")
			fx.fake.Delete("SEC-2")
			if err := fx.jira.Sync(ctx); err != nil {
				t.Fatal(err)
			}
			if is := issueOf(t, fx, f1); is.StatusCategory != jira.CategoryInProgress || is.Assignee != "Grace Hopper" {
				t.Errorf("synced issue: %+v", is)
			}
			// The findings list filters by issue.
			for filter, want := range map[finding.TicketFilter][]int64{
				finding.TicketInProgress: {f1},
				finding.TicketToDo:       {f2, f3},
				finding.TicketAny:        {f1, f2, f3},
				finding.TicketNone:       nil,
				finding.TicketDone:       nil,
			} {
				page, err := fx.findings.List(as(ctx, fx.member), finding.ListOptions{Tickets: []finding.TicketFilter{filter}, Sort: finding.Sort{Key: finding.SortID}})
				if err != nil {
					t.Fatal(err)
				}
				var got []int64
				for _, f := range page.Items {
					got = append(got, f.ID)
				}
				if fmt.Sprint(got) != fmt.Sprint(want) {
					t.Errorf("jira=%s lists %v, want %v", filter, got, want)
				}
			}
			conn, _ := fx.jira.Connection(as(ctx, fx.admin), c.ID)
			if conn.LastSyncAt.IsZero() || conn.LastError != "" {
				t.Errorf("connection after sync: %+v", conn)
			}

			// All findings mitigated: a comment, and the issue moves to Done. The
			// issue of the selection waits until both of its findings are mitigated.
			fx.scan(t, "CVE-2026-0003")
			if err := fx.jira.Sync(ctx); err != nil {
				t.Fatal(err)
			}
			if errs := fx.runJobs(t, jira.JobNotify); len(errs) > 0 {
				t.Fatal(errs)
			}
			one := fx.fake.Issues()["SEC-1"]
			if len(one.Comments) != 1 || !strings.Contains(one.Comments[0], "no longer reported") || one.Status != jiratest.Done {
				t.Errorf("mitigated issue: %+v", one)
			}
			if g := fx.fake.Issues()["SEC-3"]; len(g.Comments) != 0 {
				t.Errorf("the selection is commented while a finding is open: %v", g.Comments)
			}
			// Nothing changed: no second comment.
			if err := fx.jira.Sync(ctx); err != nil {
				t.Fatal(err)
			}
			fx.runJobs(t, jira.JobNotify)
			if n := len(fx.fake.Issues()["SEC-1"].Comments); n != 1 {
				t.Errorf("%d comments after an idle sync", n)
			}

			// Reported again: a comment, the issue is not reopened.
			fx.scan(t, "CVE-2026-0001", "CVE-2026-0003")
			if err := fx.jira.Sync(ctx); err != nil {
				t.Fatal(err)
			}
			fx.runJobs(t, jira.JobNotify)
			one = fx.fake.Issues()["SEC-1"]
			if len(one.Comments) != 2 || !strings.Contains(one.Comments[1], "reported again") || one.Status != jiratest.Done {
				t.Errorf("reopened issue: %+v", one)
			}

			want := []string{
				"settings.jira_connection_create", "product.jira_mapping_update",
				"jira.issue_request", "jira.issue_request", "jira.issue_unlink", "jira.issue_request",
			}
			if got := fx.auditActions(t); strings.Join(got, ",") != strings.Join(want, ",") {
				t.Errorf("audit = %v, want %v", got, want)
			}
		})
	}
}

func issueOf(t *testing.T, fx *fixture, findingID int64) jira.Issue {
	t.Helper()
	issues, err := fx.jira.Issues(as(t.Context(), fx.lead), findingID)
	if err != nil || len(issues) != 1 {
		t.Fatalf("Issues(%d) = %+v, %v", findingID, issues, err)
	}
	return issues[0]
}

func TestIssueRequestRules(t *testing.T) {
	t.Parallel()
	fx := newFixture(t, false)
	c := fx.connect(t)
	ids := fx.scan(t, "CVE-2026-0101")
	f := ids["CVE-2026-0101"]
	ctx := as(t.Context(), fx.lead)

	res, err := fx.jira.CreateIssues(ctx, jira.TicketRequest{FindingIDs: []int64{f}})
	if err != nil || res[0].Outcome != jira.OutcomeNotMapped {
		t.Fatalf("unmapped: %+v, %v", res, err)
	}
	var ve *jira.ValidationError
	for name, req := range map[string]jira.TicketRequest{
		"empty":            {},
		"duplicate":        {FindingIDs: []int64{f, f}},
		"grouped without":  {FindingIDs: []int64{f}, Grouped: true},
		"summary per item": {FindingIDs: []int64{f}, Summary: "x"},
		"too many":         {FindingIDs: make([]int64, jira.MaxTicketFindings+1)},
	} {
		if _, err := fx.jira.CreateIssues(ctx, req); !errors.As(err, &ve) {
			t.Errorf("%s: %v, want a validation error", name, err)
		}
	}

	fx.mapProduct(t, c, "")
	// Jira refuses the issue: the job gives up at once and the finding shows why.
	fx.fake.Fail(`^/rest/api/2/issue$`, 400, "")
	if _, err := fx.jira.CreateIssues(ctx, jira.TicketRequest{FindingIDs: []int64{f}}); err != nil {
		t.Fatal(err)
	}
	errs := fx.runJobs(t, jira.JobCreateIssue)
	if len(errs) != 1 || !jobs.IsPermanent(errs[0]) {
		t.Fatalf("rejected issue: %v", errs)
	}
	is := issueOf(t, fx, f)
	if is.State != jira.IssueStateFailed || is.LastError != "Jira rejected the request" {
		t.Errorf("failed issue: %+v", is)
	}
	// Unlink forgets it; a new request may then be rate limited and is retried.
	if err := fx.jira.Unlink(ctx, f, is.ID); err != nil {
		t.Fatal(err)
	}
	fx.fake.Fail(`^/rest/api/2/issue$`, 429, "120")
	if _, err := fx.jira.CreateIssues(ctx, jira.TicketRequest{FindingIDs: []int64{f}}); err != nil {
		t.Fatal(err)
	}
	errs = fx.runJobs(t, jira.JobCreateIssue)
	if len(errs) != 1 || jobs.IsPermanent(errs[0]) {
		t.Fatalf("rate limited: %v", errs)
	}
	if errs := fx.runJobs(t, jira.JobCreateIssue); len(errs) > 0 {
		t.Fatal(errs)
	}
	if is := issueOf(t, fx, f); is.Key != "SEC-1" {
		t.Errorf("after the retry: %+v", is)
	}

	// A pending issue that is unlinked is never created.
	ids = fx.scan(t, "CVE-2026-0101", "CVE-2026-0102")
	g := ids["CVE-2026-0102"]
	if _, err := fx.jira.CreateIssues(ctx, jira.TicketRequest{FindingIDs: []int64{g}}); err != nil {
		t.Fatal(err)
	}
	if err := fx.jira.Unlink(ctx, g, issueOf(t, fx, g).ID); err != nil {
		t.Fatal(err)
	}
	fx.runJobs(t, jira.JobCreateIssue)
	if n := len(fx.fake.Issues()); n != 1 {
		t.Errorf("%d issues in Jira, want 1", n)
	}

	// A disabled connection takes no new issues.
	if _, err := fx.jira.UpdateConnection(as(t.Context(), fx.admin), c.ID, jira.ConnectionInput{
		Name: c.Name, BaseURL: c.BaseURL, Kind: c.Kind, Enabled: false,
	}); err != nil {
		t.Fatal(err)
	}
	res, err = fx.jira.CreateIssues(ctx, jira.TicketRequest{FindingIDs: []int64{g}})
	if err != nil || res[0].Outcome != jira.OutcomeConnectionDisabled {
		t.Errorf("disabled connection: %+v, %v", res, err)
	}
}

// Writes that Jira may have carried out are never repeated: a 504 or 502
// after the issue or comment was made fails the job at once, without a second issue
// or comment, and says so on the finding.
func TestAmbiguousWritesAreNotRepeated(t *testing.T) {
	t.Parallel()
	fx := newFixture(t, false)
	c := fx.connect(t)
	fx.mapProduct(t, c, "")
	ids := fx.scan(t, "CVE-2026-0201", "CVE-2026-0202")
	f := ids["CVE-2026-0201"]
	ctx := as(t.Context(), fx.lead)

	fx.fake.FailAfter(`^/rest/api/2/issue$`, 504)
	if _, err := fx.jira.CreateIssues(ctx, jira.TicketRequest{FindingIDs: []int64{f}}); err != nil {
		t.Fatal(err)
	}
	errs := fx.runJobs(t, jira.JobCreateIssue)
	if len(errs) != 1 || !jobs.IsPermanent(errs[0]) {
		t.Fatalf("504 after creating: %v, want a permanent error", errs)
	}
	if n := len(fx.fake.Issues()); n != 1 {
		t.Fatalf("%d issues in Jira, want the one created before the 504", n)
	}
	is := issueOf(t, fx, f)
	if is.State != jira.IssueStateFailed || !strings.Contains(is.LastError, "may have been created") {
		t.Errorf("failed issue: %+v", is)
	}

	// 503 is refused before processing: retried.
	g := ids["CVE-2026-0202"]
	fx.fake.Fail(`^/rest/api/2/issue$`, 503, "")
	if _, err := fx.jira.CreateIssues(ctx, jira.TicketRequest{FindingIDs: []int64{g}}); err != nil {
		t.Fatal(err)
	}
	if errs := fx.runJobs(t, jira.JobCreateIssue); len(errs) != 1 || jobs.IsPermanent(errs[0]) {
		t.Fatalf("503: %v, want a retry", errs)
	}
	if errs := fx.runJobs(t, jira.JobCreateIssue); len(errs) > 0 {
		t.Fatal(errs)
	}
	key := issueOf(t, fx, g).Key

	// A comment answered 502 after it was written is not written again.
	fx.scan(t, "CVE-2026-0201")
	if err := fx.jira.Sync(t.Context()); err != nil {
		t.Fatal(err)
	}
	fx.fake.FailAfter(`/comment$`, 502)
	if errs := fx.runJobs(t, jira.JobNotify); len(errs) != 1 || !jobs.IsPermanent(errs[0]) {
		t.Fatalf("502 after commenting: %v, want a permanent error", errs)
	}
	if n := len(fx.fake.Issues()[key].Comments); n != 1 {
		t.Errorf("%d comments, want 1", n)
	}
	if is := issueOf(t, fx, g); !strings.Contains(is.LastError, "may have been written") {
		t.Errorf("comment error: %q", is.LastError)
	}
}

// An existing Jira issue is linked by key: the issue that a failed request
// did create, an issue opened by hand, or one shared with findings of the product.
func TestLinkExistingIssue(t *testing.T) {
	t.Parallel()
	fx := newFixture(t, true)
	c := fx.connect(t)
	ids := fx.scan(t, "CVE-2026-0301", "CVE-2026-0302", "CVE-2026-0303")
	f1, f2, f3 := ids["CVE-2026-0301"], ids["CVE-2026-0302"], ids["CVE-2026-0303"]
	ctx := t.Context()
	member := as(ctx, fx.member)
	handmade := fx.fake.Add("SEC", "Opened by hand")
	elsewhere := fx.fake.Add("OPS", "Another project")

	var ce *jira.ConflictError
	if err := fx.jira.Link(member, f1, handmade.Key); !errors.As(err, &ce) || ce.Reason != jira.ReasonNotMapped {
		t.Fatalf("unmapped: %v", err)
	}
	fx.mapProduct(t, c, "")

	// Who may: like creating issues.
	if err := fx.jira.Link(as(ctx, fx.viewer), f1, handmade.Key); !errors.Is(err, authz.ErrForbidden) {
		t.Errorf("viewer: %v", err)
	}
	if err := fx.jira.Link(as(ctx, fx.stranger), f1, handmade.Key); !errors.Is(err, jira.ErrNotFound) {
		t.Errorf("stranger: %v", err)
	}
	var ve *jira.ValidationError
	for name, key := range map[string]string{"malformed": "not a key", "unknown": "SEC-999", "other project": elsewhere.Key} {
		if err := fx.jira.Link(member, f1, key); !errors.As(err, &ve) || ve.Field != "key" {
			t.Errorf("%s: %v, want a validation error of key", name, err)
		}
	}

	// An issue opened by hand; the key's case does not matter.
	if err := fx.jira.Link(member, f1, strings.ToLower(handmade.Key)); err != nil {
		t.Fatal(err)
	}
	is := issueOf(t, fx, f1)
	if is.State != jira.IssueStateCreated || is.Key != handmade.Key || is.StatusCategory != jira.CategoryToDo {
		t.Errorf("linked issue: %+v", is)
	}
	if err := fx.jira.Link(member, f1, handmade.Key); !errors.As(err, &ce) || ce.Reason != jira.ReasonAlreadyLinked {
		t.Errorf("linked twice: %v", err)
	}
	// Another finding of the product shares it.
	if err := fx.jira.Link(member, f2, handmade.Key); err != nil {
		t.Fatal(err)
	}
	if is := issueOf(t, fx, f2); is.ID != issueOf(t, fx, f1).ID || !is.Grouped || is.FindingCount != 2 {
		t.Errorf("shared issue: %+v", is)
	}

	// The issue a failed request did create: the failed issue becomes it.
	fx.fake.FailAfter(`^/rest/api/2/issue$`, 504)
	if _, err := fx.jira.CreateIssues(member, jira.TicketRequest{FindingIDs: []int64{f3}}); err != nil {
		t.Fatal(err)
	}
	fx.runJobs(t, jira.JobCreateIssue)
	failed := issueOf(t, fx, f3)
	var made string
	for key, i := range fx.fake.Issues() {
		if strings.Contains(i.Summary, "CVE-2026-0303") {
			made = key
		}
	}
	if failed.State != jira.IssueStateFailed || made == "" {
		t.Fatalf("failed request: %+v, issue in Jira %q", failed, made)
	}
	if err := fx.jira.Link(member, f3, made); err != nil {
		t.Fatal(err)
	}
	if is := issueOf(t, fx, f3); is.ID != failed.ID || is.State != jira.IssueStateCreated || is.Key != made || is.LastError != "" {
		t.Errorf("recovered issue: %+v", is)
	}
	if n := len(fx.fake.Issues()); n != 3 {
		t.Errorf("%d issues in Jira, want 3", n)
	}
	if got := fx.auditActions(t); !slices.Equal(got[len(got)-4:], []string{
		"jira.issue_link", "jira.issue_link", "jira.issue_request", "jira.issue_link",
	}) {
		t.Errorf("audit: %v", got)
	}
}

// syncRequests counts the fake's searches and single issue reads since mark.
func syncRequests(fx *fixture, mark int) (searches, reads int) {
	for _, r := range fx.fake.Requests()[mark:] {
		switch {
		case strings.HasPrefix(r.Path, "/rest/api/2/search"):
			searches++
		case r.Method == http.MethodGet && strings.HasPrefix(r.Path, "/rest/api/2/issue/") && !strings.HasSuffix(r.Path, "/transitions"):
			reads++
		}
	}
	return searches, reads
}

// The synchronization goes past an issue it cannot read, always reconciles, and does
// not repeat a search that Jira Data Center refuses for a deleted issue.
func TestSyncRobustness(t *testing.T) {
	t.Parallel()
	fx := newFixture(t, false)
	fx.fake.StrictSearch = true
	c := fx.connect(t)
	fx.mapProduct(t, c, "")
	ids := fx.scan(t, "CVE-2026-0401", "CVE-2026-0402", "CVE-2026-0403")
	f1, f2, f3 := ids["CVE-2026-0401"], ids["CVE-2026-0402"], ids["CVE-2026-0403"]
	ctx := t.Context()
	if _, err := fx.jira.CreateIssues(as(ctx, fx.lead), jira.TicketRequest{FindingIDs: []int64{f1, f2, f3}}); err != nil {
		t.Fatal(err)
	}
	if errs := fx.runJobs(t, jira.JobCreateIssue); len(errs) > 0 {
		t.Fatal(errs)
	}
	remote := func(f int64) jiratest.Issue { return fx.fake.Issues()[issueOf(t, fx, f).Key] }

	// SEC-1 is deleted: the strict search refuses the batch, every issue is read on
	// its own, and SEC-2 answers 500. f3 was mitigated meanwhile.
	fx.fake.Delete(issueOf(t, fx, f1).Key)
	fx.fake.SetStatus(remote(f3).Key, jiratest.InProgress, "Ada")
	fx.fake.Fail(`^/rest/api/2/issue/`+remote(f2).ID+`$`, 500, "")
	fx.scan(t, "CVE-2026-0401", "CVE-2026-0402")
	if err := fx.jira.Sync(ctx); err != nil {
		t.Fatal(err)
	}
	if is := issueOf(t, fx, f1); !is.Missing {
		t.Errorf("deleted issue: %+v", is)
	}
	if is := issueOf(t, fx, f2); is.SyncError != "Jira answered with a server error" {
		t.Errorf("unreadable issue: %+v", is)
	}
	if is := issueOf(t, fx, f3); is.StatusCategory != jira.CategoryInProgress {
		t.Errorf("issue after the unreadable one: %+v", is)
	}
	if n := len(pendingJobs(t, fx.db, jira.JobNotify)); n != 1 {
		t.Errorf("%d comment jobs, want 1 for the mitigated finding", n)
	}
	var lastError string
	if err := fx.db.QueryRowContext(ctx, "SELECT last_error FROM jira_connections WHERE id = ?", c.ID).Scan(&lastError); err != nil || lastError != "" {
		t.Errorf("connection error %q, %v: one issue is not the connection's failure", lastError, err)
	}

	// The next run searches without the deleted issue: no single reads, and the
	// unreadable issue is read fine again.
	mark := len(fx.fake.Requests())
	if err := fx.jira.Sync(ctx); err != nil {
		t.Fatal(err)
	}
	if searches, reads := syncRequests(fx, mark); searches != 1 || reads != 0 {
		t.Errorf("second run: %d searches, %d single reads; want 1 and 0", searches, reads)
	}
	if is := issueOf(t, fx, f2); is.SyncError != "" {
		t.Errorf("issue read again: %+v", is)
	}

	// A day later the missing issue is read once more.
	fx.now = fx.now.Add(25 * time.Hour)
	mark = len(fx.fake.Requests())
	if err := fx.jira.Sync(ctx); err != nil {
		t.Fatal(err)
	}
	if _, reads := syncRequests(fx, mark); reads != 1 {
		t.Errorf("a day later: %d single reads, want 1", reads)
	}

	// Jira refusing the credentials stops the run before reconciling: every comment
	// would fail. Jira being unavailable does not.
	fx.scan(t, "CVE-2026-0401", "CVE-2026-0402", "CVE-2026-0403")
	fx.fake.Fail(`^/rest/api/2/search$`, 401, "")
	before := len(pendingJobs(t, fx.db, jira.JobNotify))
	if err := fx.jira.Sync(ctx); err != nil {
		t.Fatal(err)
	}
	if n := len(pendingJobs(t, fx.db, jira.JobNotify)); n != before {
		t.Errorf("after a 401: %d comment jobs, want %d", n, before)
	}
	fx.fake.Fail(`^/rest/api/2/search$`, 503, "")
	if err := fx.jira.Sync(ctx); err != nil {
		t.Fatal(err)
	}
	if n := len(pendingJobs(t, fx.db, jira.JobNotify)); n != before+1 {
		t.Errorf("after a 503: %d comment jobs, want %d", n, before+1)
	}
	if err := fx.db.QueryRowContext(ctx, "SELECT last_error FROM jira_connections WHERE id = ?", c.ID).Scan(&lastError); err != nil || lastError == "" {
		t.Errorf("connection error %q, %v: a refused search is the connection's failure", lastError, err)
	}
}

// A run that finds the previous one still working on a connection skips it.
func TestSyncDoesNotOverlap(t *testing.T) {
	t.Parallel()
	fx := newFixture(t, true)
	c := fx.connect(t)
	fx.mapProduct(t, c, "")
	f := fx.scan(t, "CVE-2026-0501")["CVE-2026-0501"]
	ctx := t.Context()
	if _, err := fx.jira.CreateIssues(as(ctx, fx.lead), jira.TicketRequest{FindingIDs: []int64{f}}); err != nil {
		t.Fatal(err)
	}
	fx.runJobs(t, jira.JobCreateIssue)

	release := make(chan struct{})
	held := make(chan struct{})
	done := make(chan error, 1)
	go func() {
		done <- database.WithLock(ctx, fx.db, "jira/sync/"+fmt.Sprint(c.ID), time.Second, func() error {
			close(held)
			<-release
			return nil
		})
	}()
	<-held
	mark := len(fx.fake.Requests())
	err := fx.jira.Sync(ctx)
	close(release)
	if err != nil {
		t.Fatal(err)
	}
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	if searches, reads := syncRequests(fx, mark); searches+reads != 0 {
		t.Errorf("overlapping run sent %d searches and %d reads", searches, reads)
	}
	mark = len(fx.fake.Requests())
	if err := fx.jira.Sync(ctx); err != nil {
		t.Fatal(err)
	}
	if searches, _ := syncRequests(fx, mark); searches != 1 {
		t.Errorf("run after the lock: %d searches, want 1", searches)
	}
}
