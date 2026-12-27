//go:build integration

package httpapi_test

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"image"
	"image/png"
	"io"
	"io/fs"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/danielgtaylor/huma/v2"

	"github.com/synt0x-lab/triagex/internal/assign"

	"github.com/synt0x-lab/triagex/internal/access"
	"github.com/synt0x-lab/triagex/internal/assessment"
	"github.com/synt0x-lab/triagex/internal/attachment"
	"github.com/synt0x-lab/triagex/internal/auditlog"
	"github.com/synt0x-lab/triagex/internal/auth"
	"github.com/synt0x-lab/triagex/internal/authz"
	"github.com/synt0x-lab/triagex/internal/catalog"
	"github.com/synt0x-lab/triagex/internal/component"
	"github.com/synt0x-lab/triagex/internal/config"
	"github.com/synt0x-lab/triagex/internal/finding"
	"github.com/synt0x-lab/triagex/internal/httpapi"
	v1 "github.com/synt0x-lab/triagex/internal/httpapi/v1"
	"github.com/synt0x-lab/triagex/internal/importer"
	"github.com/synt0x-lab/triagex/internal/importer/parser"
	"github.com/synt0x-lab/triagex/internal/intel"
	"github.com/synt0x-lab/triagex/internal/jira"
	"github.com/synt0x-lab/triagex/internal/jira/jiratest"
	"github.com/synt0x-lab/triagex/internal/license"
	"github.com/synt0x-lab/triagex/internal/manual"
	"github.com/synt0x-lab/triagex/internal/metrics"
	"github.com/synt0x-lab/triagex/internal/notify"
	"github.com/synt0x-lab/triagex/internal/platform/database/dbtest"
	"github.com/synt0x-lab/triagex/internal/platform/jobs"
	"github.com/synt0x-lab/triagex/internal/platform/outbound"
	"github.com/synt0x-lab/triagex/internal/platform/storage"
	"github.com/synt0x-lab/triagex/internal/risk"
	"github.com/synt0x-lab/triagex/internal/severity"
)

// The object world of the authorization matrix: two teams with
// the same object graph, built through the services. Team A is "own" for the team
// roles and service accounts of the matrix, team B is "foreign"; the Security
// Analyst is scoped to team B. Every name of a team's objects contains the team's
// marker, so that a response leaking a foreign object is found by its text.

// Teams of the world.
const (
	teamA = iota
	teamB
)

// missingID is an ID that no object has.
const missingID = 999_999_999

// findingPool is the number of findings imported per team: every request that
// changes a finding gets one of its own, also those of the restricted sessions
// (checkRestrictedSessions builds the fixtures of two more principals).
const findingPool = 400

// marker returns the text that every name of team's objects contains. Accounts
// are instance-wide (user.view is unscoped), so their names use letter instead.
func marker(team int) string { return [...]string{"zqalpha", "zqbravo"}[team] }

func letter(team int) string { return [...]string{"a", "b"}[team] }

// teamWorld is the object graph of one team.
type teamWorld struct {
	id, productID, assetID, versionID, version2ID int64
	productSlug                                   string
	// scanID is the scan of the pool (no secrets), secretScanID a scan whose report
	// contains a secret.
	scanID, secretScanID int64
	// findingID is shared by the operations that only read a finding or add to it.
	findingID int64
	// proposalID is a pending proposal of member on proposalFindingID, for lists.
	proposalID int64
	// saID is a service account of the team with a token (saTokenID).
	saID, saTokenID int64
	// member is a team member who proposes, is assigned and owns saved filters.
	member int64
	// heldScanID is a scan of saID whose mitigation is held, for lists.
	heldScanID int64
	// pool are unused findings.
	pool []int64
	// componentID is the component only the team's SBOM lists; both teams
	// list the package shared-lib.
	componentID int64
	// attachmentID is a text file and imageID an image on a comment of member on
	// findingID.
	attachmentID, imageID int64
	// assessmentID is an assessment of the product with a published draft, an open
	// draft (draftID) and a file of its own; manualID is the manual
	// finding published from it.
	assessmentID, draftID, manualID int64
}

// world is the system under test with its fixtures.
type world struct {
	t       *testing.T
	ctx     context.Context
	db      *sql.DB
	h       http.Handler
	api     huma.API
	authSvc *auth.Service
	// System services build fixtures without authorization.
	catalog  *catalog.Service
	access   *access.Service
	findings *finding.Service
	scans    *importer.Service
	// attachments uploads files without authorization.
	attachments *attachment.Service
	// manual and assessments create manual findings, assessments and drafts as
	// assessor, without authorization.
	manual      *manual.Service
	assessments *assessment.Service
	assessor    int64
	// draftAssessment is the assessment of every fresh draft.
	draftAssessment map[int64]int64
	// jira acts on the fake Jira site jiraSite through connection jiraConn.
	jira     *jira.Service
	jiraSite *jiratest.Server
	jiraConn int64
	// jiraAdmin creates the Jira fixtures.
	jiraAdmin int64
	// ruleOwner is a Security Lead whom the matrix's assignment rules assign:
	// assignable in every product.
	ruleOwner int64
	teams     [2]*teamWorld
	// proposer proposes the pending proposals that others approve or reject.
	proposer [2]int64
	// policyDocument is the instance default policy as the API returns it.
	policyDocument json.RawMessage
	// slaDocument is the instance SLA policy as the API returns it.
	slaDocument json.RawMessage
	// licenseDocument is the instance license policy's document.
	licenseDocument json.RawMessage
	// riskDocument is the instance risk policy's document.
	riskDocument json.RawMessage
	// owners records the team of every fixture object by kind, for the leak checks.
	owners map[string]map[int64]int
	seq    int
}

// worldOptions configure newWorld.
type worldOptions struct {
	// authorizer wraps the role-based authorizer of the request path (planted faults).
	authorizer func(authz.Authorizer) authz.Authorizer
	// auth wraps the authentication service of the request path (planted faults).
	auth func(httpapi.AuthService) httpapi.AuthService
	// clientMaxFailures replaces auth.client_max_failures, if it is not 0.
	clientMaxFailures int
	// attachmentMaxSize replaces attachments.max_size on the request path, if it is not 0.
	attachmentMaxSize int64
	// ui is the built web UI; without it the router serves the API only.
	ui fs.FS
}

// newWorld builds the production router on a fresh database and the object graphs
// of both teams.
func newWorld(t *testing.T, opts worldOptions) *world {
	t.Helper()
	db := dbtest.OpenMigrated(t)
	ctx := t.Context()
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	authConfig := config.Default().Auth
	if opts.clientMaxFailures != 0 {
		authConfig.ClientMaxFailures = opts.clientMaxFailures
	}
	authSvc := auth.NewService(auth.Options{DB: db, Config: authConfig, Logger: logger, Secrets: dbtest.Secrets()})
	var requestAuth httpapi.AuthService = authSvc
	if opts.auth != nil {
		requestAuth = opts.auth(authSvc)
	}
	// The matrix logs in with passwords only: nobody must use a second factor. The
	// restricted sessions are checked by TestRestrictedSessions.
	if _, err := authSvc.SetMFAPolicy(ctx, auth.MFAOptional); err != nil {
		t.Fatal(err)
	}
	realRBAC := authz.NewRBAC(access.NewAssignmentSource(db))
	var rbac authz.Authorizer = realRBAC
	if opts.authorizer != nil {
		rbac = opts.authorizer(rbac)
	}
	store, err := storage.OpenLocal(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = store.Close() })
	queue := jobs.NewQueue(db)
	limits := importer.Limits{MaxUploadSize: 8 << 20, MaxReportSize: 64 << 20, MaxFindingsPerScan: 100_000}
	people := assignees{people: access.NewPeople(db)}
	findings := finding.NewService(finding.Options{DB: db, Authorizer: rbac, People: people})
	manualSvc := manual.NewService(manual.Options{DB: db, Authorizer: rbac, Findings: findings, Logger: logger})
	assessments := assessment.NewService(assessment.Options{DB: db, Authorizer: rbac, Manual: manualSvc, Logger: logger})
	scans := importer.NewService(importer.Options{
		DB: db, Authorizer: rbac, Store: store, Queue: queue, Logger: logger, Findings: findings, Limits: limits,
	})
	// Jira: a fake site on loopback; issue jobs do not run in the matrix.
	site := jiratest.New(t, true)
	jiraHTTP := outbound.New(site.ClientConfig())
	jiraOptions := func(a authz.Authorizer) jira.Options {
		return jira.Options{DB: db, Authorizer: a, Secrets: dbtest.Secrets(), HTTP: jiraHTTP, Queue: queue, Logger: logger}
	}
	h, api, err := httpapi.NewRouter(httpapi.Options{
		Logger: logger, Auth: requestAuth, Cookie: v1.SessionCookie{Secure: true}, UI: opts.ui,
		Catalog:  catalog.NewService(catalog.Options{DB: db, Authorizer: rbac}),
		Access:   access.NewService(access.Options{DB: db, Auth: authSvc, Authorizer: rbac}),
		AuditLog: auditlog.NewService(db, rbac),
		Scans:    scans, Findings: findings,
		Metrics: metrics.NewService(metrics.Options{DB: db, Authorizer: rbac}),
		// Notifications; the dispatcher does not run: the matrix reads
		// the notifications that setUp writes.
		Notifications: notify.NewService(notify.Options{
			DB: db, Authorizer: rbac, Assignments: access.NewAssignmentSource(db), Reviewers: findings, Queue: queue, Logger: logger,
		}),
		Jira: jira.NewService(jiraOptions(rbac)),
		// Assignment rules; the apply job does not run in the matrix.
		Assignment: assign.NewService(assign.Options{
			DB: db, Authorizer: rbac, People: people, Findings: findings, Queue: queue, Logger: logger,
		}),
		// Components of versions.
		Components: component.NewService(component.Options{DB: db, Authorizer: rbac, Catalog: catalog.NewService(catalog.Options{DB: db, Authorizer: rbac})}),
		License:    license.NewService(license.Options{DB: db, Authorizer: rbac}),
		Risk:       risk.NewService(risk.Options{DB: db, Authorizer: rbac}),
		// Vulnerability intelligence; the download is switched off in the
		// matrix, so the client is never used.
		Intel:  intel.NewService(intel.Options{DB: db, Authorizer: rbac, Queue: queue, HTTP: outbound.New(outbound.Config{}), Logger: logger}),
		Upload: v1.UploadConfig{Timeout: time.Minute, MaxSize: 8 << 20},
		// Attachments.
		Attachments: attachment.NewService(attachment.Options{DB: db, Authorizer: rbac, Store: store, Logger: logger, Gate: assessments, MaxSize: opts.attachmentMaxSize}),
		// Manual findings and assessments.
		Manual: manualSvc, Assessments: assessments,
		AttachmentConfig: v1.AttachmentConfig{Timeout: time.Minute},
		// The MFA setting depends on the caller's roles, like in production.
		Privileges: realRBAC,
	})
	if err != nil {
		t.Fatal(err)
	}

	sysFindings := finding.NewService(finding.Options{DB: db, Authorizer: authz.System{}, People: people})
	sysManual := manual.NewService(manual.Options{DB: db, Authorizer: authz.System{}, Findings: sysFindings, Logger: logger})
	sysAssessments := assessment.NewService(assessment.Options{DB: db, Authorizer: authz.System{}, Manual: sysManual, Logger: logger})
	w := &world{
		t: t, ctx: ctx, db: db, h: h, api: api, authSvc: authSvc,
		catalog:  catalog.NewService(catalog.Options{DB: db, Authorizer: authz.System{}}),
		access:   access.NewService(access.Options{DB: db, Auth: authSvc, Authorizer: authz.System{}}),
		findings: sysFindings,
		scans: importer.NewService(importer.Options{
			DB: db, Authorizer: authz.System{}, Store: store, Queue: queue, Logger: logger, Findings: sysFindings, Limits: limits,
		}),
		owners:          map[string]map[int64]int{},
		draftAssessment: map[int64]int64{},
		attachments:     attachment.NewService(attachment.Options{DB: db, Authorizer: authz.System{}, Store: store, Logger: logger, Gate: sysAssessments}),
		manual:          sysManual, assessments: sysAssessments,
		jira:     jira.NewService(jiraOptions(authz.System{})),
		jiraSite: site,
	}

	// Scans are processed only while the world is built: the matrix runs on a
	// stable database.
	// Every mitigation of a scope's only finding is unusual, so that a held scan
	// needs a single finding (heldScan).
	_, err = db.ExecContext(ctx, "UPDATE triage_policies SET document = JSON_SET(document, '$.mitigation_hold.min_count', 1) WHERE product_id IS NULL")
	check(t, err)
	runner := jobs.NewRunner(queue, jobs.Config{Workers: 2, PollInterval: 20 * time.Millisecond, Lease: time.Minute, Logger: logger}, scans.JobHandlers())
	runner.Start(ctx)
	for team := range w.teams {
		w.teams[team] = w.buildTeam(team)
	}
	for team, tw := range w.teams {
		tw.attachmentID = w.newAttachment(team, tw.member, "evidence.txt", []byte("Evidence of "+marker(team)), true)
		tw.imageID = w.newAttachment(team, tw.member, "screenshot.png", matrixPNG(t), true)
	}
	stopCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if err := runner.Stop(stopCtx); err != nil {
		t.Fatal(err)
	}
	// The dashboard summaries of both teams and a trend day,
	// like the jobs.
	ms := metrics.NewService(metrics.Options{DB: db, Authorizer: authz.System{}})
	if _, err := ms.Refresh(ctx); err != nil {
		t.Fatal(err)
	}
	if _, err := ms.Snapshot(ctx); err != nil {
		t.Fatal(err)
	}

	// The instance default policies as the API shows them, for the policy changes.
	w.newUser("policy-reader", authz.RoleSecurityLead, authz.GlobalScope)
	cookie := w.login("policy-reader")
	document := func(path string) json.RawMessage {
		req := httptest.NewRequest(http.MethodGet, httpapi.APIPrefix+path, http.NoBody)
		req.AddCookie(cookie)
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		var policy struct {
			Document json.RawMessage `json:"document"`
		}
		if rec.Code != http.StatusOK || json.Unmarshal(rec.Body.Bytes(), &policy) != nil {
			t.Fatalf("reading %s: %d %s", path, rec.Code, rec.Body)
		}
		return policy.Document
	}
	w.policyDocument = document("/triage-policy")
	w.slaDocument = document("/sla-policy")
	w.licenseDocument = document("/license-policy")
	w.riskDocument = document("/risk-policy")
	// The Jira connection and the teams' mappings.
	w.jiraConn = w.newJiraConnection()
	for team := range w.teams {
		w.mapJira(w.teams[team].productID)
	}
	// The person whom assignment rules assign, and a CODEOWNERS file of each team's
	// asset.
	w.ruleOwner = w.newUser("rule-owner", authz.RoleSecurityLead, authz.GlobalScope)
	for team := range w.teams {
		w.codeowners(team)
	}
	// An assessment of each team with a published finding, an open draft and a
	// file.
	w.assessor = w.newUser("assessor", authz.RoleSecurityLead, authz.GlobalScope)
	for team, tw := range w.teams {
		tw.assessmentID = w.newAssessment(team, 0)
		published := w.newDraft(team, tw.assessmentID)
		pub, err := w.assessments.Publish(w.as(w.assessor), tw.assessmentID, []int64{published})
		check(t, err)
		tw.manualID = pub.Findings[published]
		w.record("finding", tw.manualID, team)
		tw.draftID = w.newDraft(team, tw.assessmentID)
		w.newAssessmentFile(team, tw.assessmentID)
	}
	// The tag the product and asset updates apply.
	_, err = w.catalog.CreateTag(w.ctx, catalog.TagInput{Name: matrixTag})
	check(t, err)
	return w
}

// matrixTag is a tag of the catalog that the matrix applies to products and assets.
const matrixTag = "matrix-shared"

// buildTeam creates the object graph of a team.
func (w *world) buildTeam(team int) *teamWorld {
	t, ctx, m := w.t, w.ctx, marker(team)
	tw := &teamWorld{}
	tm, err := w.catalog.CreateTeam(ctx, catalog.TeamInput{Slug: "team-" + m, Name: "Team " + m})
	check(t, err)
	tw.id = tm.ID
	w.record("team", tw.id, team)
	tw.productID, tw.productSlug = w.newProduct(team)
	asset, err := w.catalog.CreateAsset(ctx, catalog.AssetInput{
		ProductID: tw.productID, Type: catalog.AssetRepository, Identifier: "https://github.com/acme/repo-" + m,
		Name: "Repository " + m, DefaultVersion: catalog.VersionInput{Name: "main-" + m},
	})
	check(t, err)
	tw.assetID, tw.versionID = asset.ID, asset.DefaultVersion.ID
	w.record("asset", tw.assetID, team)
	w.record("version", tw.versionID, team)
	tw.version2ID = w.newVersion(team, tw.assetID)

	tw.member = w.newUser("member-"+letter(team), authz.RoleTeamMember, authz.TeamScope(tw.id))
	w.proposer[team] = w.newUser("proposer-"+letter(team), authz.RoleTeamMember, authz.TeamScope(tw.id))
	sa, err := w.access.CreateServiceAccount(ctx, access.ServiceAccountInput{Username: "ci-" + letter(team), DisplayName: "CI " + letter(team), TeamID: tw.id})
	check(t, err)
	tw.saID = sa.ID
	w.record("service_account", tw.saID, team)
	tw.saTokenID = w.newToken(tw.saID)

	// One scan with the finding pool, uploaded and processed like any other.
	tw.scanID = w.importScan(team, tw, poolReport(team))
	rows, err := w.db.QueryContext(ctx, "SELECT id FROM findings WHERE product_id = ? ORDER BY id", tw.productID)
	check(t, err)
	defer rows.Close()
	for rows.Next() {
		var id int64
		check(t, rows.Scan(&id))
		tw.pool = append(tw.pool, id)
		w.record("finding", id, team)
	}
	check(t, rows.Err())
	if len(tw.pool) != findingPool {
		t.Fatalf("team %s: %d findings, want %d", m, len(tw.pool), findingPool)
	}
	// A secret scanner's report, whose download needs scan.report.read_sensitive.
	// Its finding is not part of the pool.
	tw.secretScanID = w.importScan(team, tw, secretReport(team))
	// An SBOM, so that the component view has something to leak.
	w.importReport(team, tw, parser.FormatCycloneDX, sbomReport(team))
	check(t, w.db.QueryRowContext(ctx, "SELECT id FROM components WHERE package_key = ?", "pkg:npm/lib-"+m).Scan(&tw.componentID))
	w.record("component", tw.componentID, team)
	tw.findingID = w.finding(team, tw)
	// A pending proposal and a comment, so that lists have something to leak.
	tw.proposalID = w.newProposal(team, w.proposer[team], w.finding(team, tw))
	w.newComment(w.proposer[team], tw.findingID, team)
	w.newSavedFilter(tw.member, team)
	w.teams[team] = tw
	tw.heldScanID = w.heldScan(team)
	return tw
}

// heldScan creates a scan of the team's service account whose mitigation is held:
// a new version gets one finding of a tool of its own, then an empty full
// scan of that tool. No job runner runs during the matrix, so the scans are applied
// directly, like the importer applies them.
func (w *world) heldScan(team int) int64 {
	tw := w.teams[team]
	version := w.newVersion(team, tw.assetID)
	tool := fmt.Sprintf("held-%s-%d", marker(team), w.next())
	w.applyScan(team, version, tool, &parser.Finding{
		Tool: tool, Kind: parser.KindWeakness, RuleID: tool, Title: "Held finding of " + tool,
		Location: parser.Location{Path: tool + ".go", StartLine: 1}, Severity: severity.Medium, SeveritySource: severity.SourceParser,
		Identity: parser.Identity{Components: []string{tool}},
	})
	id := w.applyScan(team, version, tool)
	var status sql.NullString
	check(w.t, w.db.QueryRowContext(w.ctx, "SELECT held_status FROM scans WHERE id = ?", id).Scan(&status))
	if status.String != string(finding.HeldPending) {
		w.t.Fatalf("scan %d: held_status %q, want held", id, status.String)
	}
	return id
}

// applyScan records a succeeded full scan of the team's service account and applies
// findings of tool to a version of the team's repository.
func (w *world) applyScan(team int, versionID int64, tool string, findings ...*parser.Finding) int64 {
	t, ctx, tw := w.t, w.ctx, w.teams[team]
	n, at := w.next(), time.Now().UTC()
	res, err := w.db.ExecContext(ctx,
		`INSERT INTO scans (product_id, asset_id, version_id, format, status, report_key, report_size, report_sha256,
		                    report_compressed, uploader_name, uploaded_by, token_id, token_name, close_missing, uploaded_at, stats)
		 VALUES (?, ?, ?, 'sarif', 'processing', ?, 1, UNHEX(SHA2(?, 256)), FALSE, ?, ?, ?, 'matrix', TRUE, ?, '{}')`,
		tw.productID, tw.assetID, versionID, fmt.Sprintf("matrix/%d", n), fmt.Sprint(n), "ci-"+letter(team), tw.saID, tw.saTokenID, at)
	check(t, err)
	id, err := res.LastInsertId()
	check(t, err)
	w.record("scan", id, team)

	tx, err := w.db.BeginTx(ctx, &sql.TxOptions{Isolation: sql.LevelReadCommitted})
	check(t, err)
	defer func() { _ = tx.Rollback() }()
	imp, err := w.findings.BeginImport(ctx, tx, finding.ImportParams{
		ScanID: id, UploadedAt: at, ProductID: tw.productID, AssetID: tw.assetID, VersionID: versionID,
		Format: parser.FormatSARIF, Tools: []string{tool}, CloseMissing: true,
	})
	check(t, err)
	for _, f := range findings {
		check(t, imp.Add(ctx, f))
	}
	counts, err := imp.Finish(ctx)
	check(t, err)
	var held any
	if counts.Held > 0 {
		held = string(finding.HeldPending)
	}
	_, err = tx.ExecContext(ctx, "UPDATE scans SET status = 'succeeded', mitigations_held = ?, held_status = ? WHERE id = ?", counts.Held, held, id)
	check(t, err)
	_, err = tx.ExecContext(ctx, "INSERT INTO scan_targets (scan_id, version_id, asset_id, status, findings, close_missing) VALUES (?, ?, ?, 'applied', ?, TRUE)",
		id, versionID, tw.assetID, len(findings))
	check(t, err)
	check(t, tx.Commit())

	rows, err := w.db.QueryContext(ctx, "SELECT finding_id FROM occurrences WHERE version_id = ?", versionID)
	check(t, err)
	defer rows.Close()
	for rows.Next() {
		var fid int64
		check(t, rows.Scan(&fid))
		w.record("finding", fid, team)
	}
	check(t, rows.Err())
	return id
}

// importScan uploads a SARIF report to the team's repository as the team's proposer
// and waits until it is processed.
func (w *world) importScan(team int, tw *teamWorld, report string) int64 {
	return w.importReport(team, tw, parser.FormatSARIF, report)
}

// importReport uploads a report of format to the team's repository as the team's
// proposer and waits until it is processed.
func (w *world) importReport(team int, tw *teamWorld, format parser.Format, report string) int64 {
	t, ctx, m := w.t, w.ctx, marker(team)
	up, err := w.scans.PrepareUpload(auth.WithPrincipal(ctx, auth.Principal{UserID: w.proposer[team], Username: "proposer-" + letter(team)}), importer.UploadRequest{
		Product: tw.productSlug, Format: format, CloseMissing: new(true),
		Target: importer.Target{AssetType: catalog.AssetRepository, Asset: "https://github.com/acme/repo-" + m, Version: "main-" + m},
	})
	check(t, err)
	scan, err := up.Store(ctx, strings.NewReader(report))
	check(t, err)
	w.record("scan", scan.ID, team)
	deadline := time.Now().Add(60 * time.Second)
	for scan.Status == importer.StatusQueued || scan.Status == importer.StatusProcessing {
		if time.Now().After(deadline) {
			t.Fatalf("scan %d still %s", scan.ID, scan.Status)
		}
		time.Sleep(20 * time.Millisecond)
		scan, err = w.scans.Get(ctx, scan.ID)
		check(t, err)
	}
	if scan.Status != importer.StatusSucceeded {
		t.Fatalf("scan %d: %s %s %s", scan.ID, scan.Status, scan.ErrorCode, scan.ErrorMessage)
	}
	return scan.ID
}

// sbomReport is a CycloneDX SBOM with a package of the team and one that both teams
// use.
func sbomReport(team int) string {
	m := marker(team)
	return `{"bomFormat":"CycloneDX","specVersion":"1.6","metadata":{"tools":{"components":[{"name":"matrixsbom","version":"1.0"}]},` +
		`"component":{"bom-ref":"root","type":"application","name":"repo-` + m + `"}},"components":[` +
		`{"bom-ref":"a","type":"library","name":"lib-` + m + `","version":"1.0.0","purl":"pkg:npm/lib-` + m + `@1.0.0","licenses":[{"license":{"id":"MIT"}}]},` +
		`{"bom-ref":"b","type":"library","name":"shared-lib","version":"2.0.0","purl":"pkg:npm/shared-lib@2.0.0"}],` +
		`"dependencies":[{"ref":"root","dependsOn":["a"]},{"ref":"a","dependsOn":["b"]}]}`
}

// secretReport is a gitleaks SARIF report with one (made-up) secret.
func secretReport(team int) string {
	m := marker(team)
	return `{"version":"2.1.0","runs":[{"tool":{"driver":{"name":"gitleaks","rules":[` +
		`{"id":"generic-api-key","shortDescription":{"text":"Generic API key in ` + m + `"}}]}},"results":[` +
		`{"ruleId":"generic-api-key","message":{"text":"generic-api-key has detected secret for file ` + m + `.env."},` +
		`"locations":[{"physicalLocation":{"artifactLocation":{"uri":"` + m + `.env"},"region":{"startLine":1,"snippet":{"text":"MATRIX-PLANTED-SECRET"}}}}]}]}]}`
}

// poolReport is a SARIF report with findingPool results of distinct rules.
func poolReport(team int) string {
	m := marker(team)
	rules := make([]string, 0, findingPool)
	results := make([]string, 0, findingPool)
	for i := range findingPool {
		rules = append(rules, fmt.Sprintf(`{"id":"%s-rule-%d","shortDescription":{"text":"Finding %d of %s"}}`, m, i, i, m))
		results = append(results, fmt.Sprintf(`{"ruleId":"%s-rule-%d","level":"error","message":{"text":"Finding %d of %s"},`+
			`"locations":[{"physicalLocation":{"artifactLocation":{"uri":"src/%s/file%d.go"},"region":{"startLine":%d}}}]}`, m, i, i, m, m, i, i+1))
	}
	return `{"version":"2.1.0","$schema":"https://json.schemastore.org/sarif-2.1.0.json","runs":[{"tool":{"driver":{"name":"matrixscan","version":"1.0.0","rules":[` +
		strings.Join(rules, ",") + `]}},"results":[` + strings.Join(results, ",") + `]}]}`
}

// record remembers the team of a fixture object.
func (w *world) record(kind string, id int64, team int) {
	if w.owners[kind] == nil {
		w.owners[kind] = map[int64]int{}
	}
	w.owners[kind][id] = team
}

// next returns a number unique within the world, for names.
func (w *world) next() int {
	w.seq++
	return w.seq
}

// finding takes an unused finding of a team from its pool.
func (w *world) finding(team int, tw *teamWorld) int64 {
	if tw == nil {
		tw = w.teams[team]
	}
	if len(tw.pool) == 0 {
		w.t.Fatalf("the finding pool of team %s is exhausted; raise findingPool", marker(team))
	}
	id := tw.pool[0]
	tw.pool = tw.pool[1:]
	return id
}

// newProduct creates a product of a team and returns its ID and slug.
func (w *world) newProduct(team int) (int64, string) {
	teamID := w.teamID(team)
	n := w.next()
	p, err := w.catalog.CreateProduct(w.ctx, catalog.ProductInput{
		TeamID: teamID, Slug: fmt.Sprintf("product-%s-%d", marker(team), n), Name: fmt.Sprintf("Product %s %d", marker(team), n),
	})
	check(w.t, err)
	w.record("product", p.ID, team)
	return p.ID, p.Slug
}

// teamID returns the ID of a team, also while it is being built.
func (w *world) teamID(team int) int64 {
	if tw := w.teams[team]; tw != nil {
		return tw.id
	}
	var id int64
	check(w.t, w.db.QueryRowContext(w.ctx, "SELECT id FROM teams WHERE slug = ?", "team-"+marker(team)).Scan(&id))
	return id
}

func (w *world) newAsset(team int) int64 {
	a, err := w.catalog.CreateAsset(w.ctx, catalog.AssetInput{
		ProductID: w.teams[team].productID, Type: catalog.AssetRepository,
		Identifier: fmt.Sprintf("https://github.com/acme/%s-%d", marker(team), w.next()),
	})
	check(w.t, err)
	w.record("asset", a.ID, team)
	w.record("version", a.DefaultVersion.ID, team)
	return a.ID
}

func (w *world) newVersion(team int, assetID int64) int64 {
	v, err := w.catalog.CreateVersion(w.ctx, assetID, catalog.VersionInput{Name: fmt.Sprintf("branch-%s-%d", marker(team), w.next())})
	check(w.t, err)
	w.record("version", v.ID, team)
	return v.ID
}

// newUser creates a person with a role (no role with an empty role).
func (w *world) newUser(username string, role authz.Role, scope authz.Scope) int64 {
	u, err := w.authSvc.CreateUser(w.ctx, auth.NewUser{Username: username, DisplayName: username, Password: password})
	check(w.t, err)
	if role != "" {
		_, err = w.access.Grant(w.ctx, access.AssignmentInput{UserID: u.ID, Role: role, Scope: scope})
		check(w.t, err)
	}
	return u.ID
}

// newServiceAccount creates a service account of a team, with a role in the team.
func (w *world) newServiceAccount(team int, role authz.Role) int64 {
	n := w.next()
	sa, err := w.access.CreateServiceAccount(w.ctx, access.ServiceAccountInput{
		Username: fmt.Sprintf("sa-%s-%d", letter(team), n), DisplayName: fmt.Sprintf("SA %s %d", letter(team), n), TeamID: w.teamID(team),
	})
	check(w.t, err)
	w.record("service_account", sa.ID, team)
	if role != "" {
		_, err = w.access.Grant(w.ctx, access.AssignmentInput{UserID: sa.ID, Role: role, Scope: authz.TeamScope(w.teamID(team))})
		check(w.t, err)
	}
	return sa.ID
}

func (w *world) newToken(saID int64) int64 {
	tok, err := w.access.CreateToken(w.ctx, saID, access.TokenInput{Name: fmt.Sprintf("token-%d", w.next()), ExpiresAt: time.Now().Add(24 * time.Hour)})
	check(w.t, err)
	return tok.ID
}

// secretToken creates a token and returns its secret.
func (w *world) secretToken(saID int64) string {
	tok, err := w.access.CreateToken(w.ctx, saID, access.TokenInput{Name: fmt.Sprintf("token-%d", w.next()), ExpiresAt: time.Now().Add(24 * time.Hour)})
	check(w.t, err)
	return tok.Secret
}

// assignment grants team_viewer on a team to a new person and returns the assignment.
func (w *world) newAssignment(team int) int64 {
	u, err := w.authSvc.CreateUser(w.ctx, auth.NewUser{Username: fmt.Sprintf("viewer-%d", w.next()), DisplayName: "Viewer", Password: password})
	check(w.t, err)
	a, err := w.access.Grant(w.ctx, access.AssignmentInput{UserID: u.ID, Role: authz.RoleTeamViewer, Scope: authz.TeamScope(w.teamID(team))})
	check(w.t, err)
	w.record("role_assignment", a.ID, team)
	return a.ID
}

// newGroupMapping maps a group to the team viewer role on the team.
func (w *world) newGroupMapping(team int) int64 {
	res, err := w.db.ExecContext(w.ctx, "INSERT INTO oidc_group_mappings (group_name, role, scope_type, team_id) VALUES (?, 'team_viewer', 'team', ?)",
		fmt.Sprintf("group-%d", w.next()), w.teamID(team))
	check(w.t, err)
	id, err := res.LastInsertId()
	check(w.t, err)
	return id
}

// newJiraConnection creates a connection to the fake Jira site.
func (w *world) newJiraConnection() int64 {
	if w.jiraAdmin == 0 {
		w.jiraAdmin = w.newUser("jira-admin", authz.RoleInstanceAdmin, authz.GlobalScope)
	}
	c, err := w.jira.CreateConnection(w.as(w.jiraAdmin), jira.ConnectionInput{
		Name: fmt.Sprintf("Jira %d", w.next()), BaseURL: w.jiraSite.URL, Kind: jira.KindCloud,
		AccountEmail: jiratest.Email, Token: jiratest.Token, Enabled: true,
	})
	check(w.t, err)
	return c.ID
}

// mapJira maps a product to the fake Jira's project SEC.
func (w *world) mapJira(productID int64) {
	_, err := w.jira.PutMapping(w.as(w.jiraAdmin), productID, jira.MappingInput{
		ConnectionID: w.jiraConn, ProjectKey: "SEC", IssueTypeID: "1", DoneStatus: "Done",
	})
	check(w.t, err)
}

// newJiraIssue requests an issue for a new finding of a team and returns the
// finding and the issue.
func (w *world) newJiraIssue(team int) (findingID, issueID int64) {
	findingID = w.finding(team, nil)
	res, err := w.jira.CreateIssues(w.as(w.teams[team].member), jira.TicketRequest{FindingIDs: []int64{findingID}})
	check(w.t, err)
	if len(res) != 1 || res[0].Outcome != jira.OutcomeQueued {
		w.t.Fatalf("requesting a Jira issue for finding %d: %+v", findingID, res)
	}
	w.record("jira_issue", res[0].IssueID, team)
	return findingID, res[0].IssueID
}

// as returns a context in which the system services act for a user.
func (w *world) as(userID int64) context.Context {
	return auth.WithPrincipal(w.ctx, auth.Principal{UserID: userID, Username: fmt.Sprintf("user-%d", userID)})
}

// newProposal records a pending decision proposal of userID on a finding.
func (w *world) newProposal(team int, userID, findingID int64) int64 {
	d, err := w.findings.Propose(w.as(userID), findingID, finding.ProposalInput{
		Kind: finding.ProposalDecision, Decision: finding.DecisionInput{State: finding.TriageFalsePositive, Justification: "Test code of " + marker(team)},
	})
	check(w.t, err)
	if d.PendingProposal == nil {
		w.t.Fatalf("finding %d has no pending proposal", findingID)
	}
	w.record("proposal", d.PendingProposal.ID, team)
	return d.PendingProposal.ID
}

// newComment adds a comment of userID to a finding.
func (w *world) newComment(userID, findingID int64, team int) int64 {
	c, err := w.findings.AddComment(w.as(userID), findingID, fmt.Sprintf("Comment %d about %s", w.next(), marker(team)), nil)
	check(w.t, err)
	w.record("comment", c.ID, team)
	return c.ID
}

// newAttachment uploads a file of userID for the team's shared finding,
// bound to a new comment of userID when bind is set, pending otherwise.
func (w *world) newAttachment(team int, userID int64, name string, content []byte, bind bool) int64 {
	a, err := w.attachments.Upload(w.as(userID), w.teams[team].findingID, name, bytes.NewReader(content))
	check(w.t, err)
	w.record("attachment", a.ID, team)
	if bind {
		_, err := w.findings.AddComment(w.as(userID), w.teams[team].findingID, fmt.Sprintf("Files %d of %s", w.next(), marker(team)), []int64{a.ID})
		check(w.t, err)
	}
	return a.ID
}

// matrixPNG returns a small PNG image.
func matrixPNG(t *testing.T) []byte {
	t.Helper()
	var buf bytes.Buffer
	check(t, png.Encode(&buf, image.NewGray(image.Rect(0, 0, 2, 2))))
	return buf.Bytes()
}

// newSavedFilter creates a saved filter of userID.
func (w *world) newSavedFilter(userID int64, team int) int64 {
	f, err := w.findings.CreateSavedFilter(w.as(userID), finding.SavedFilterInput{Name: fmt.Sprintf("Filter %s %d", marker(team), w.next()), Query: "triage=active"})
	check(w.t, err)
	w.record("saved_filter", f.ID, team)
	return f.ID
}

// newTag creates a tag of the catalog; tags belong to no team.
func (w *world) newTag() int64 {
	t, err := w.catalog.CreateTag(w.ctx, catalog.TagInput{Name: fmt.Sprintf("matrix-%d", w.next())})
	check(w.t, err)
	return t.ID
}

// newNotification records a notification of userID about the shared finding of
// team, as the dispatcher would.
func (w *world) newNotification(userID int64, team int) int64 {
	tw := w.teams[team]
	res, err := w.db.ExecContext(w.ctx,
		`INSERT INTO notifications (user_id, kind, product_id, finding_id, count, params, created_at)
		 VALUES (?, 'mention', ?, ?, 1, JSON_OBJECT('title', ?, 'product', ?), NOW(6))`,
		userID, tw.productID, tw.findingID, "Finding of "+marker(team), "Product "+marker(team))
	check(w.t, err)
	id, err := res.LastInsertId()
	check(w.t, err)
	w.record("notification", id, team)
	return id
}

// newTeamFilter creates a saved filter of the team, by its member.
func (w *world) newTeamFilter(team int) int64 {
	f, err := w.findings.CreateSavedFilter(w.as(w.teams[team].member), finding.SavedFilterInput{
		Name: fmt.Sprintf("Team filter %s %d", marker(team), w.next()), Query: "triage=active",
		Scope: finding.FilterTeam, TeamID: w.teams[team].id,
	})
	check(w.t, err)
	w.record("saved_filter", f.ID, team)
	return f.ID
}

// newPersonalFilter creates a personal saved filter of userID that names no team:
// every principal's own.
func (w *world) newPersonalFilter(userID int64) int64 {
	f, err := w.findings.CreateSavedFilter(w.as(userID), finding.SavedFilterInput{Name: fmt.Sprintf("Mine %d", w.next()), Query: "triage=active"})
	check(w.t, err)
	return f.ID
}

// login returns the session cookie of a new session of username.
func (w *world) login(username string) *http.Cookie {
	w.t.Helper()
	req := httptest.NewRequest(http.MethodPost, httpapi.APIPrefix+"/auth/login",
		strings.NewReader(fmt.Sprintf(`{"username":%q,"password":%q}`, username, password)))
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	w.h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		w.t.Fatalf("login %s: %d %s", username, rec.Code, rec.Body)
	}
	return rec.Result().Cookies()[0]
}

func check(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

// codeowners gives the team's asset a CODEOWNERS file (again).
func (w *world) codeowners(team int) {
	_, err := w.db.ExecContext(w.ctx, `INSERT INTO asset_codeowners (asset_id, scan_id, uploaded_at, content)
		VALUES (?, NULL, ?, ?) ON DUPLICATE KEY UPDATE content = VALUES(content)`,
		w.teams[team].assetID, time.Now().UTC(), []byte("/src/ @member-"+marker(team)+"\n"))
	check(w.t, err)
}

// newAssessment creates an assessment of the team's product, with tester as a
// listed tester unless 0.
func (w *world) newAssessment(team int, tester int64) int64 {
	in := assessment.Input{
		Name: fmt.Sprintf("Assessment %d of %s", w.next(), marker(team)), Type: assessment.TypePentest,
		Status: assessment.StatusInProgress, ProductIDs: []int64{w.teams[team].productID},
		Testers: []assessment.TesterInput{{Name: "Pentester " + marker(team)}},
	}
	if tester != 0 {
		in.Testers = append(in.Testers, assessment.TesterInput{UserID: tester})
	}
	id, err := w.assessments.Create(w.as(w.assessor), in)
	check(w.t, err)
	w.record("assessment", id, team)
	return id
}

// newDraft creates a draft on the team's asset in an assessment.
func (w *world) newDraft(team int, assessmentID int64) int64 {
	id, err := w.assessments.CreateDraft(w.as(w.assessor), assessmentID, assessment.DraftInput{
		AssetID: w.teams[team].assetID, Content: manualContent(team, w.next()),
	})
	check(w.t, err)
	w.record("draft", id, team)
	w.draftAssessment[id] = assessmentID
	return id
}

// newTesterDraft creates a draft in a new assessment that lists p as a tester when
// p is a person who sees the team: testers see an assessment without finding.view,
// so listing them on a team they do not see would make it theirs.
func (w *world) newTesterDraft(p *principal, team int) int64 {
	return w.newDraft(team, w.newAssessment(team, w.tester(p, team)))
}

// tester is the user to list as a tester of team's assessments for p, or 0.
func (w *world) tester(p *principal, team int) int64 {
	if p.user == 0 || p.machine || !p.sees(team) {
		return 0
	}
	return p.user
}

// newAssessmentFile uploads a file of an assessment.
func (w *world) newAssessmentFile(team int, assessmentID int64) int64 {
	up, err := w.attachments.PrepareAssessment(w.as(w.assessor), assessmentID)
	check(w.t, err)
	a, err := up.Store(w.as(w.assessor), "scope.txt", bytes.NewReader([]byte("Scope of "+marker(team))))
	check(w.t, err)
	w.record("attachment", a.ID, team)
	return a.ID
}

// newDraftFile uploads a file of a draft.
func (w *world) newDraftFile(team int, draftID int64) int64 {
	up, err := w.attachments.PrepareDraft(w.as(w.assessor), draftID)
	check(w.t, err)
	a, err := up.Store(w.as(w.assessor), "request.txt", bytes.NewReader([]byte("Request of "+marker(team))))
	check(w.t, err)
	w.record("attachment", a.ID, team)
	return a.ID
}

// newManual enters a manual finding on the team's asset.
func (w *world) newManual(team int) int64 {
	id, err := w.manual.Create(w.as(w.assessor), manual.CreateInput{AssetID: w.teams[team].assetID, Content: manualContent(team, w.next())})
	check(w.t, err)
	w.record("finding", id, team)
	return id
}

// manualContent is the content of a manual finding or draft.
func manualContent(team, n int) finding.ManualContent {
	return finding.ManualContent{
		Kind: parser.KindVulnerability, Title: fmt.Sprintf("Manual %d in %s", n, marker(team)), Severity: severity.High,
		Description: "Found by hand in " + marker(team) + ".",
	}
}
