//go:build integration

package notify_test

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/synt0x-lab/triagex/internal/access"
	"github.com/synt0x-lab/triagex/internal/auth"
	"github.com/synt0x-lab/triagex/internal/authz"
	"github.com/synt0x-lab/triagex/internal/catalog"
	"github.com/synt0x-lab/triagex/internal/finding"
	"github.com/synt0x-lab/triagex/internal/importer/parser"
	"github.com/synt0x-lab/triagex/internal/notify"
	"github.com/synt0x-lab/triagex/internal/notify/outbox"
	"github.com/synt0x-lab/triagex/internal/platform/database/dbtest"
	"github.com/synt0x-lab/triagex/internal/platform/jobs"
	"github.com/synt0x-lab/triagex/internal/severity"
)

// mailbox is a fake mailer that records messages and can fail.
type mailbox struct {
	mu   sync.Mutex
	sent []mailItem
	fail error
}

type mailItem struct{ to, subject, body string }

func (m *mailbox) Send(_ context.Context, to, subject, body string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.fail != nil {
		return m.fail
	}
	m.sent = append(m.sent, mailItem{to, subject, body})
	return nil
}

// people adapts access.People to finding.People, like the application does.
type people struct{ p *access.People }

func (a people) Assignable(ctx context.Context, userID int64, res authz.Resource) (bool, error) {
	return a.p.Has(ctx, userID, authz.FindingView, res)
}

func (a people) ListAssignable(ctx context.Context, res authz.Resource, q string, limit int) ([]finding.UserRef, error) {
	ps, err := a.p.With(ctx, authz.FindingView, res, q, limit)
	if err != nil {
		return nil, err
	}
	out := make([]finding.UserRef, 0, len(ps))
	for _, p := range ps {
		out = append(out, finding.UserRef{ID: p.ID, Username: p.Username, DisplayName: p.DisplayName})
	}
	return out, nil
}

// fixture is a team with one product and asset, people with real role assignments,
// a finding service authorizing with them and a notification service.
type fixture struct {
	db       *sql.DB
	cat      *catalog.Service
	findings *finding.Service
	notify   *notify.Service
	mail     *mailbox
	product  catalog.Product
	asset    catalog.Asset
	now      time.Time
	scans    int
	// People: global security lead and analyst, team champion, owner, two members,
	// a viewer, and a member of another team.
	lead, analyst, champion, owner, member, member2, viewer, stranger int64
	cfg                                                               notify.Config
}

func newFixture(t *testing.T) *fixture {
	t.Helper()
	return newFixtureWith(t, notify.Config{PublicURL: "https://triagex.example.com", DigestHour: 7})
}

func newFixtureWith(t *testing.T, cfg notify.Config) *fixture {
	t.Helper()
	db := dbtest.OpenMigrated(t)
	ctx := t.Context()
	fx := &fixture{db: db, mail: &mailbox{}, now: time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC), cfg: cfg}
	fx.cat = catalog.NewService(catalog.Options{DB: db, Authorizer: authz.System{}, Now: fx.clock})
	team, err := fx.cat.CreateTeam(ctx, catalog.TeamInput{Slug: "team", Name: "Team"})
	if err != nil {
		t.Fatal(err)
	}
	other, err := fx.cat.CreateTeam(ctx, catalog.TeamInput{Slug: "other", Name: "Other"})
	if err != nil {
		t.Fatal(err)
	}
	if fx.product, err = fx.cat.CreateProduct(ctx, catalog.ProductInput{TeamID: team.ID, Slug: "app", Name: "Payments API"}); err != nil {
		t.Fatal(err)
	}
	if fx.asset, err = fx.cat.CreateAsset(ctx, catalog.AssetInput{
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
		{&fx.lead, "lead", authz.RoleSecurityLead, "global", 0},
		{&fx.analyst, "analyst", authz.RoleSecurityAnalyst, "global", 0},
		{&fx.champion, "champion", authz.RoleSecurityChampion, "team", team.ID},
		{&fx.owner, "owner", authz.RoleTeamOwner, "team", team.ID},
		{&fx.member, "member", authz.RoleTeamMember, "team", team.ID},
		{&fx.member2, "member2", authz.RoleTeamMember, "team", team.ID},
		{&fx.viewer, "viewer", authz.RoleTeamViewer, "team", team.ID},
		{&fx.stranger, "stranger", authz.RoleTeamMember, "team", other.ID},
	} {
		*u.id = fx.user(t, u.name, u.name+"@example.com")
		fx.grant(t, *u.id, u.role, u.scope, u.team)
	}
	src := access.NewAssignmentSource(db)
	fx.findings = finding.NewService(finding.Options{
		DB: db, Authorizer: authz.NewRBAC(src), People: people{access.NewPeople(db)}, Now: fx.clock,
	})
	fx.notify = notify.NewService(notify.Options{
		DB: db, Authorizer: authz.NewRBAC(src), Assignments: src, Reviewers: fx.findings,
		Queue: jobs.NewQueue(db), Mailer: fx.mail, Config: cfg, Now: fx.clock,
	})
	return fx
}

func (fx *fixture) clock() time.Time { return fx.now }

func (fx *fixture) user(t *testing.T, name, email string) int64 {
	t.Helper()
	res, err := fx.db.ExecContext(t.Context(), "INSERT INTO users (username, display_name, email) VALUES (?, ?, NULLIF(?, ''))",
		name, strings.ToUpper(name[:1])+name[1:], email)
	if err != nil {
		t.Fatal(err)
	}
	id, err := res.LastInsertId()
	if err != nil {
		t.Fatal(err)
	}
	return id
}

func (fx *fixture) grant(t *testing.T, user int64, role authz.Role, scope string, team int64) {
	t.Helper()
	if _, err := fx.db.ExecContext(t.Context(),
		"INSERT INTO role_assignments (user_id, role, scope_type, team_id) VALUES (?, ?, ?, NULLIF(?, 0))",
		user, role, scope, team); err != nil {
		t.Fatal(err)
	}
}

// as is a request context of a user.
func as(ctx context.Context, userID int64) context.Context {
	return authz.WithCache(auth.WithPrincipal(ctx, auth.Principal{UserID: userID, Username: fmt.Sprint(userID)}))
}

// finding imports one finding and returns its ID.
func (fx *fixture) finding(t *testing.T, cve string, level severity.Level) int64 {
	t.Helper()
	return fx.findingOn(t, fx.asset.DefaultVersion.ID, cve, level)
}

// findingOn imports a finding into a version of the fixture's asset.
func (fx *fixture) findingOn(t *testing.T, versionID int64, cve string, level severity.Level) int64 {
	t.Helper()
	ctx := t.Context()
	fx.scans++
	res, err := fx.db.ExecContext(ctx,
		`INSERT INTO scans (product_id, asset_id, version_id, format, status, report_key, report_size, report_sha256,
		                    report_compressed, uploader_name, uploaded_at, stats)
		 VALUES (?, ?, ?, 'trivy', 'processing', ?, 1, UNHEX(SHA2(?, 256)), FALSE, 'test', ?, '{}')`,
		fx.product.ID, fx.asset.ID, versionID, fmt.Sprintf("test/%d", fx.scans), fmt.Sprint(fx.scans), fx.now)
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
		VersionID: versionID, Format: parser.FormatTrivy, Tools: []string{"trivy"},
	})
	if err != nil {
		t.Fatal(err)
	}
	purl := "pkg:npm/lib-" + strings.ToLower(cve) + "@1.0.0"
	if err := imp.Add(ctx, &parser.Finding{
		Tool: "trivy", Kind: parser.KindVulnerability, Title: "Vulnerable package " + cve, RuleID: cve,
		VulnerabilityIDs: []string{cve},
		Location:         parser.Location{PackageURL: purl, PackageName: purl},
		Severity:         level, SeveritySource: severity.SourceParser,
		Identity: parser.Identity{Components: []string{parser.PackageKey(purl, "", "")}},
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := imp.Finish(ctx); err != nil {
		t.Fatal(err)
	}
	if err := imp.Settle(ctx); err != nil {
		t.Fatal(err)
	}
	if err := tx.Commit(); err != nil {
		t.Fatal(err)
	}
	var id int64
	if err := fx.db.QueryRowContext(ctx, "SELECT id FROM findings WHERE vulnerability_id = ?", cve).Scan(&id); err != nil {
		t.Fatal(err)
	}
	return id
}

func (fx *fixture) assign(t *testing.T, actor, findingID, to int64) {
	t.Helper()
	ctx := as(t.Context(), actor)
	d, err := fx.findings.Get(ctx, findingID)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := fx.findings.SetAssignee(ctx, findingID, to, d.TriageRevision); err != nil {
		t.Fatal(err)
	}
}

// dispatch delivers everything in the outbox.
func (fx *fixture) dispatch(t *testing.T) {
	t.Helper()
	for {
		n, err := fx.notify.Dispatch(t.Context())
		if err != nil {
			t.Fatal(err)
		}
		if n == 0 {
			return
		}
	}
}

// inbox returns a person's notifications, newest first.
func (fx *fixture) inbox(t *testing.T, user int64) []notify.Notification {
	t.Helper()
	page, err := fx.notify.List(as(t.Context(), user), notify.ListOptions{Limit: 200})
	if err != nil {
		t.Fatal(err)
	}
	return page.Items
}

func kinds(items []notify.Notification) []notify.Kind {
	out := []notify.Kind{}
	for i := range items {
		out = append(out, items[i].Kind)
	}
	return out
}

// emails returns the addresses of the stored deliveries of a person.
func (fx *fixture) emails(t *testing.T, user int64) []string {
	t.Helper()
	rows, err := fx.db.QueryContext(t.Context(), "SELECT subject FROM email_deliveries WHERE user_id = ? ORDER BY id", user)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	out := []string{}
	for rows.Next() {
		var s string
		if err := rows.Scan(&s); err != nil {
			t.Fatal(err)
		}
		out = append(out, s)
	}
	if err := rows.Err(); err != nil {
		t.Fatal(err)
	}
	return out
}

// digest returns a person's digest items as kind/count strings.
func (fx *fixture) digest(t *testing.T, user int64) []string {
	t.Helper()
	rows, err := fx.db.QueryContext(t.Context(), "SELECT kind, count FROM notification_digest_items WHERE user_id = ? ORDER BY kind", user)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	out := []string{}
	for rows.Next() {
		var k string
		var n int
		if err := rows.Scan(&k, &n); err != nil {
			t.Fatal(err)
		}
		out = append(out, fmt.Sprintf("%s/%d", k, n))
	}
	if err := rows.Err(); err != nil {
		t.Fatal(err)
	}
	return out
}

func (fx *fixture) outboxSize(t *testing.T) int {
	t.Helper()
	var n int
	if err := fx.db.QueryRowContext(t.Context(), "SELECT COUNT(*) FROM notification_outbox").Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}

func TestAssignmentNotifiesTheAssignee(t *testing.T) {
	t.Parallel()
	fx := newFixture(t)
	a := fx.finding(t, "CVE-2026-0001", severity.High)
	b := fx.finding(t, "CVE-2026-0002", severity.High)
	c := fx.finding(t, "CVE-2026-0003", severity.High)

	fx.assign(t, fx.owner, a, fx.member)
	fx.assign(t, fx.owner, b, fx.member)
	// Assigning oneself notifies nobody.
	fx.assign(t, fx.member2, c, fx.member2)
	fx.dispatch(t)

	got := fx.inbox(t, fx.member)
	if len(got) != 1 || got[0].Kind != notify.KindAssigned || got[0].Count != 2 {
		t.Fatalf("member's inbox = %+v, want one assigned notification of 2 findings", got)
	}
	if got[0].Params.Actor != "Owner" || got[0].Params.Product != "Payments API" || got[0].FindingID != a {
		t.Errorf("params = %+v, finding %d", got[0].Params, got[0].FindingID)
	}
	if n := len(fx.inbox(t, fx.member2)); n != 0 {
		t.Errorf("self-assignment notified %d", n)
	}
	if n := len(fx.inbox(t, fx.owner)); n != 0 {
		t.Errorf("the actor got %d notifications", n)
	}
	if got := fx.emails(t, fx.member); len(got) != 1 || got[0] != "[TriageX] Findings were assigned to you" {
		t.Errorf("member's e-mails = %q", got)
	}
	if fx.outboxSize(t) != 0 {
		t.Error("outbox not emptied")
	}
	count, err := fx.notify.UnreadCount(as(t.Context(), fx.member))
	if err != nil || count != 1 {
		t.Errorf("UnreadCount = %d, %v", count, err)
	}
}

func TestMentionsNotifyOnlyPeopleWhoSeeTheFinding(t *testing.T) {
	t.Parallel()
	fx := newFixture(t)
	id := fx.finding(t, "CVE-2026-0010", severity.Medium)
	body := "@member2 please look, cc @stranger and @nobody (mail: x@member.example) and me @member, again @member2."
	if _, err := fx.findings.AddComment(as(t.Context(), fx.member), id, body, nil); err != nil {
		t.Fatal(err)
	}
	// Comments without @ write no outbox event.
	if _, err := fx.findings.AddComment(as(t.Context(), fx.member), id, "plain comment", nil); err != nil {
		t.Fatal(err)
	}
	if n := fx.outboxSize(t); n != 1 {
		t.Fatalf("outbox = %d events, want 1", n)
	}
	fx.dispatch(t)
	got := fx.inbox(t, fx.member2)
	if len(got) != 1 || got[0].Kind != notify.KindMention || got[0].Params.Title != "Vulnerable package CVE-2026-0010" ||
		got[0].Params.Actor != "Member" || got[0].Params.CommentID == 0 {
		t.Fatalf("member2's inbox = %+v", got)
	}
	for name, user := range map[string]int64{"stranger": fx.stranger, "author": fx.member} {
		if n := len(fx.inbox(t, user)); n != 0 {
			t.Errorf("%s got %d notifications", name, n)
		}
	}
}

func TestNotificationsHideProductsTheReaderNoLongerSees(t *testing.T) {
	t.Parallel()
	fx := newFixture(t)
	id := fx.finding(t, "CVE-2026-0020", severity.Low)
	fx.assign(t, fx.owner, id, fx.member)
	fx.dispatch(t)
	if n := len(fx.inbox(t, fx.member)); n != 1 {
		t.Fatalf("inbox before = %d", n)
	}
	if _, err := fx.db.ExecContext(t.Context(), "DELETE FROM role_assignments WHERE user_id = ?", fx.member); err != nil {
		t.Fatal(err)
	}
	if n := len(fx.inbox(t, fx.member)); n != 0 {
		t.Errorf("inbox after losing access = %d", n)
	}
	if n, err := fx.notify.UnreadCount(as(t.Context(), fx.member)); err != nil || n != 0 {
		t.Errorf("UnreadCount after losing access = %d, %v", n, err)
	}
}

func TestAccessIsCheckedAtFanOut(t *testing.T) {
	t.Parallel()
	fx := newFixture(t)
	id := fx.finding(t, "CVE-2026-0021", severity.Low)
	fx.assign(t, fx.owner, id, fx.member)
	// Disabled before the dispatcher runs: nothing is delivered.
	if _, err := fx.db.ExecContext(t.Context(), "UPDATE users SET disabled_at = NOW(6) WHERE id = ?", fx.member); err != nil {
		t.Fatal(err)
	}
	fx.dispatch(t)
	var n int
	if err := fx.db.QueryRowContext(t.Context(), "SELECT COUNT(*) FROM notifications").Scan(&n); err != nil || n != 0 {
		t.Errorf("notifications for a disabled person = %d, %v", n, err)
	}
}

func TestProposalsReachTheirReviewers(t *testing.T) {
	t.Parallel()
	fx := newFixture(t)
	high := fx.finding(t, "CVE-2026-0030", severity.High)
	critical := fx.finding(t, "CVE-2026-0031", severity.Critical)
	fp := finding.ProposalInput{Kind: finding.ProposalDecision, Decision: finding.DecisionInput{
		State: finding.TriageFalsePositive, Justification: "test",
	}}
	ctx := as(t.Context(), fx.member)
	pHigh, err := fx.findings.Propose(ctx, high, fp)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := fx.findings.Propose(ctx, critical, fp); err != nil {
		t.Fatal(err)
	}
	fx.dispatch(t)

	// The champion approves up to high (default policy): only the high proposal,
	// immediately (team role).
	got := fx.inbox(t, fx.champion)
	if len(got) != 1 || got[0].Kind != notify.KindProposalWaiting || got[0].FindingID != high {
		t.Errorf("champion's inbox = %+v, want the high proposal only", got)
	}
	// Global reviewers get both in their digest.
	for name, user := range map[string]int64{"lead": fx.lead, "analyst": fx.analyst} {
		if n := len(fx.inbox(t, user)); n != 0 {
			t.Errorf("%s got %d immediate notifications", name, n)
		}
		if got := fx.digest(t, user); !slices.Equal(got, []string{"proposal_waiting/2"}) {
			t.Errorf("%s's digest = %q", name, got)
		}
	}
	// The proposer, members and viewers cannot approve.
	for name, user := range map[string]int64{"proposer": fx.member, "member2": fx.member2, "viewer": fx.viewer, "owner": fx.owner} {
		if n := len(fx.inbox(t, user)) + len(fx.digest(t, user)); n != 0 {
			t.Errorf("%s was notified %d times", name, n)
		}
	}

	// Approval notifies the proposer.
	pending := pendingProposal(t, fx, high)
	_ = pHigh
	if _, err := fx.findings.Approve(as(t.Context(), fx.champion), pending); err != nil {
		t.Fatal(err)
	}
	fx.dispatch(t)
	got = fx.inbox(t, fx.member)
	if len(got) != 1 || got[0].Kind != notify.KindProposalDecided || got[0].Params.Outcome != "approved" || got[0].Params.Actor != "Champion" {
		t.Errorf("proposer's inbox = %+v", got)
	}
}

func pendingProposal(t *testing.T, fx *fixture, findingID int64) int64 {
	t.Helper()
	var id int64
	if err := fx.db.QueryRowContext(t.Context(), "SELECT id FROM triage_proposals WHERE finding_id = ? AND status = 'pending'", findingID).Scan(&id); err != nil {
		t.Fatal(err)
	}
	return id
}

func TestPreferences(t *testing.T) {
	t.Parallel()
	fx := newFixture(t)
	off, digest, no := notify.DeliveryOff, notify.DeliveryDigest, false
	ctx := as(t.Context(), fx.member)
	prefs, err := fx.notify.SetPreferences(ctx, notify.PreferencesInput{
		Locale: ptr("de"),
		Kinds:  []notify.PreferenceInput{{Kind: notify.KindMention, Delivery: &off}, {Kind: notify.KindAssigned, Delivery: &digest, Email: &no}},
	})
	if err != nil {
		t.Fatal(err)
	}
	if prefs.Locale != "de" || len(prefs.Kinds) != len(notify.Kinds) {
		t.Fatalf("preferences = %+v", prefs)
	}
	if _, err := fx.notify.SetPreferences(ctx, notify.PreferencesInput{Kinds: []notify.PreferenceInput{{Kind: notify.KindAccountSecurity, Delivery: &off}}}); err == nil {
		t.Error("account security could be turned off")
	}

	id := fx.finding(t, "CVE-2026-0040", severity.Low)
	if _, err := fx.findings.AddComment(as(t.Context(), fx.owner), id, "@member see", nil); err != nil {
		t.Fatal(err)
	}
	fx.assign(t, fx.owner, id, fx.member)
	fx.dispatch(t)
	if n := len(fx.inbox(t, fx.member)); n != 0 {
		t.Errorf("member got %d immediate notifications", n)
	}
	if got := fx.digest(t, fx.member); !slices.Equal(got, []string{"assigned/1"}) {
		t.Errorf("member's digest = %q", got)
	}
	var email bool
	if err := fx.db.QueryRowContext(t.Context(), "SELECT email FROM notification_digest_items WHERE user_id = ?", fx.member).Scan(&email); err != nil || email {
		t.Errorf("digest item e-mail = %v, %v", email, err)
	}

	// Reset to the default.
	if _, err := fx.notify.SetPreferences(ctx, notify.PreferencesInput{Kinds: []notify.PreferenceInput{{Kind: notify.KindMention}}}); err != nil {
		t.Fatal(err)
	}
	prefs, err = fx.notify.Preferences(ctx)
	if err != nil {
		t.Fatal(err)
	}
	for _, p := range prefs.Kinds {
		if p.Kind == notify.KindMention && (!p.Default || p.Delivery != notify.DeliveryImmediate) {
			t.Errorf("mention after reset = %+v", p)
		}
	}
}

func ptr[T any](v T) *T { return &v }

func TestDigest(t *testing.T) {
	t.Parallel()
	fx := newFixture(t) // digest hour 7 UTC; the clock is 12:00
	digest := notify.DeliveryDigest
	if _, err := fx.notify.SetPreferences(as(t.Context(), fx.member), notify.PreferencesInput{
		Kinds: []notify.PreferenceInput{{Kind: notify.KindAssigned, Delivery: &digest}},
	}); err != nil {
		t.Fatal(err)
	}
	a := fx.finding(t, "CVE-2026-0050", severity.Low)
	b := fx.finding(t, "CVE-2026-0051", severity.Low)
	fx.assign(t, fx.owner, a, fx.member)
	fx.dispatch(t)
	fx.now = fx.now.Add(time.Minute)
	fx.assign(t, fx.owner, b, fx.member)
	fx.dispatch(t)
	if got := fx.digest(t, fx.member); !slices.Equal(got, []string{"assigned/2"}) {
		t.Fatalf("digest items = %q", got)
	}
	// Today's digest (07:00) has passed before the items: they wait for tomorrow.
	if err := fx.notify.RunDigest(t.Context()); err != nil {
		t.Fatal(err)
	}
	if n := len(fx.inbox(t, fx.member)); n != 0 {
		t.Fatalf("digest sent early: %d notifications", n)
	}
	fx.now = time.Date(2026, 6, 2, 7, 30, 0, 0, time.UTC)
	if err := fx.notify.RunDigest(t.Context()); err != nil {
		t.Fatal(err)
	}
	got := fx.inbox(t, fx.member)
	if len(got) != 1 || got[0].Kind != notify.KindDigest || got[0].Count != 2 || got[0].Params.Items[notify.KindAssigned] != 2 {
		t.Fatalf("inbox after digest = %+v", got)
	}
	if got := fx.emails(t, fx.member); len(got) != 1 || got[0] != "[TriageX] Your daily summary" {
		t.Errorf("digest e-mails = %q", got)
	}
	if got := fx.digest(t, fx.member); len(got) != 0 {
		t.Errorf("digest items left: %q", got)
	}
}

func TestDeadlinesAreAnnouncedOncePerDueDate(t *testing.T) {
	t.Parallel()
	fx := newFixture(t)
	assigned := fx.finding(t, "CVE-2026-0060", severity.High)
	unassigned := fx.finding(t, "CVE-2026-0061", severity.High)
	fx.assign(t, fx.owner, assigned, fx.member)
	fx.dispatch(t)
	if _, err := fx.notify.MarkRead(as(t.Context(), fx.member), nil, true); err != nil {
		t.Fatal(err)
	}
	// Due in 3 days, warning period 7 days: due soon. The other one is overdue.
	// (The due date is first_seen_at + sla_days.)
	setDue := func(id int64, due time.Time) {
		t.Helper()
		if _, err := fx.db.ExecContext(t.Context(),
			"UPDATE findings SET sla_days = 10, sla_warning_days = 7, first_seen_at = ? WHERE id = ?",
			due.Add(-10*24*time.Hour), id); err != nil {
			t.Fatal(err)
		}
	}
	setDue(assigned, fx.now.Add(3*24*time.Hour))
	setDue(unassigned, fx.now.Add(-24*time.Hour))
	if err := fx.notify.RunDeadlines(t.Context()); err != nil {
		t.Fatal(err)
	}
	if got := fx.digest(t, fx.member); !slices.Equal(got, []string{"sla_due_soon/1"}) {
		t.Errorf("assignee's digest = %q", got)
	}
	// Without an assignee: the team owner and the champion.
	for name, user := range map[string]int64{"owner": fx.owner, "champion": fx.champion} {
		if got := fx.digest(t, user); !slices.Equal(got, []string{"sla_overdue/1"}) {
			t.Errorf("%s's digest = %q", name, got)
		}
	}
	if got := fx.digest(t, fx.member2); len(got) != 0 {
		t.Errorf("member2's digest = %q", got)
	}

	// Again: nothing new.
	if err := fx.notify.RunDeadlines(t.Context()); err != nil {
		t.Fatal(err)
	}
	if got := fx.digest(t, fx.member); !slices.Equal(got, []string{"sla_due_soon/1"}) {
		t.Errorf("repeated run: assignee's digest = %q", got)
	}
	// A new due date is announced again.
	setDue(assigned, fx.now.Add(2*24*time.Hour))
	if err := fx.notify.RunDeadlines(t.Context()); err != nil {
		t.Fatal(err)
	}
	if got := fx.digest(t, fx.member); !slices.Equal(got, []string{"sla_due_soon/2"}) {
		t.Errorf("after a due-date change: assignee's digest = %q", got)
	}
}

func TestExpiringRiskAcceptances(t *testing.T) {
	t.Parallel()
	fx := newFixture(t)
	id := fx.finding(t, "CVE-2026-0070", severity.Low)
	d, err := fx.findings.Get(as(t.Context(), fx.lead), id)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := fx.findings.Decide(as(t.Context(), fx.lead), id, finding.DecisionInput{
		State: finding.TriageRiskAccepted, Justification: "accepted", ExpiresAt: fx.now.Add(5 * 24 * time.Hour),
		Revision: d.TriageRevision,
	}); err != nil {
		t.Fatal(err)
	}
	fx.dispatch(t)
	if err := fx.notify.RunDeadlines(t.Context()); err != nil {
		t.Fatal(err)
	}
	for name, user := range map[string]int64{"decider": fx.lead, "owner": fx.owner} {
		if got := fx.digest(t, user); !slices.Equal(got, []string{"risk_acceptance_expiring/1"}) {
			t.Errorf("%s's digest = %q", name, got)
		}
	}
	if err := fx.notify.RunDeadlines(t.Context()); err != nil {
		t.Fatal(err)
	}
	if got := fx.digest(t, fx.owner); !slices.Equal(got, []string{"risk_acceptance_expiring/1"}) {
		t.Errorf("repeated run: owner's digest = %q", got)
	}
}

func TestAccountSecurityIsAlwaysMailed(t *testing.T) {
	t.Parallel()
	fx := newFixture(t)
	if err := outbox.Record(t.Context(), fx.db, outbox.Event{
		Event: outbox.EventAccountSecurity, ActorID: fx.lead, UserID: fx.member,
		Details: map[string]any{"action": "user.mfa_reset"},
	}, fx.now); err != nil {
		t.Fatal(err)
	}
	fx.dispatch(t)
	got := fx.inbox(t, fx.member)
	if len(got) != 1 || got[0].Kind != notify.KindAccountSecurity || got[0].ProductID != 0 || got[0].Params.Action != "user.mfa_reset" {
		t.Fatalf("inbox = %+v", got)
	}
	if got := fx.emails(t, fx.member); len(got) != 1 || got[0] != "[TriageX] Your account was changed" {
		t.Errorf("e-mails = %q", got)
	}
}

func TestOutboxIsRolledBackWithItsTransaction(t *testing.T) {
	t.Parallel()
	fx := newFixture(t)
	tx, err := fx.db.BeginTx(t.Context(), nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := outbox.Record(t.Context(), tx, outbox.Event{Event: outbox.EventAccountSecurity, UserID: fx.member}, fx.now); err != nil {
		t.Fatal(err)
	}
	if err := tx.Rollback(); err != nil {
		t.Fatal(err)
	}
	if n := fx.outboxSize(t); n != 0 {
		t.Errorf("outbox after rollback = %d", n)
	}
}

func TestHeldMitigationsAndEndOfLife(t *testing.T) {
	t.Parallel()
	fx := newFixture(t)
	if err := outbox.Record(t.Context(), fx.db, outbox.Event{
		Event: outbox.EventScanHeld, ProductID: fx.product.ID, UserID: fx.champion,
		Details: map[string]any{"scan_id": 42, "held": 7},
	}, fx.now); err != nil {
		t.Fatal(err)
	}
	// A version set to end of life by the team owner.
	v, err := fx.cat.CreateVersion(t.Context(), fx.asset.ID, catalog.VersionInput{Name: "release/1.x", Kind: catalog.VersionRelease})
	if err != nil {
		t.Fatal(err)
	}
	eol := catalog.VersionEndOfLife
	if _, err := fx.cat.UpdateVersion(as(t.Context(), fx.owner), v.ID, catalog.VersionPatch{State: &eol}); err != nil {
		t.Fatal(err)
	}
	fx.dispatch(t)

	// Held: those who can confirm (triage / approve), not the uploader.
	if got := kinds(fx.inbox(t, fx.lead)); !slices.Equal(got, []notify.Kind{notify.KindVersionEOL}) {
		t.Errorf("lead's inbox = %q", got)
	}
	if got := fx.digest(t, fx.lead); !slices.Equal(got, []string{"held_waiting/1"}) {
		t.Errorf("lead's digest = %q", got)
	}
	if got := fx.digest(t, fx.analyst); !slices.Equal(got, []string{"held_waiting/1"}) {
		t.Errorf("analyst's digest = %q", got)
	}
	if n := len(fx.inbox(t, fx.champion)) + len(fx.digest(t, fx.champion)); n != 0 {
		t.Errorf("uploader notified %d times", n)
	}
	for name, user := range map[string]int64{"member": fx.member, "viewer": fx.viewer} {
		if n := len(fx.inbox(t, user)) + len(fx.digest(t, user)); n != 0 {
			t.Errorf("%s notified %d times", name, n)
		}
	}
	got := fx.inbox(t, fx.lead)[0]
	if got.Params.Version != "release/1.x" || got.Params.Actor != "Owner" || got.ProductID != fx.product.ID {
		t.Errorf("end of life = %+v", got)
	}
}

func TestHourlyEmailLimit(t *testing.T) {
	t.Parallel()
	fx := newFixtureWith(t, notify.Config{PublicURL: "https://x.example", EmailHourlyLimit: 1})
	for i, cve := range []string{"CVE-2026-0080", "CVE-2026-0081"} {
		id := fx.finding(t, cve, severity.Low)
		if _, err := fx.findings.AddComment(as(t.Context(), fx.owner), id, fmt.Sprintf("@member %d", i), nil); err != nil {
			t.Fatal(err)
		}
		fx.dispatch(t)
	}
	if n := len(fx.inbox(t, fx.member)); n != 2 {
		t.Errorf("in-app notifications = %d, want 2", n)
	}
	if got := fx.emails(t, fx.member); len(got) != 1 {
		t.Errorf("e-mails = %q, want 1", got)
	}
	if got := fx.digest(t, fx.member); !slices.Equal(got, []string{"mention/1"}) {
		t.Errorf("digest = %q", got)
	}
}

func TestEmailJob(t *testing.T) {
	t.Parallel()
	fx := newFixture(t)
	id := fx.finding(t, "CVE-2026-0090", severity.Critical)
	fx.assign(t, fx.owner, id, fx.member)
	fx.dispatch(t)
	var deliveryID int64
	if err := fx.db.QueryRowContext(t.Context(), "SELECT id FROM email_deliveries WHERE user_id = ?", fx.member).Scan(&deliveryID); err != nil {
		t.Fatal(err)
	}
	h := fx.notify.JobHandlers()[notify.JobEmail]
	job := jobs.Job{ID: 1, Kind: notify.JobEmail, Payload: []byte(fmt.Sprintf(`{"delivery_id":%d}`, deliveryID))}

	fx.mail.fail = errors.New("451 try later")
	if err := h.Run(t.Context(), job); err == nil {
		t.Fatal("a failed send succeeded")
	}
	status := func() (string, int, string) {
		var s, e string
		var n int
		if err := fx.db.QueryRowContext(t.Context(), "SELECT status, attempts, last_error FROM email_deliveries WHERE id = ?", deliveryID).Scan(&s, &n, &e); err != nil {
			t.Fatal(err)
		}
		return s, n, e
	}
	if s, n, e := status(); s != "pending" || n != 1 || e != "451 try later" {
		t.Errorf("after a failed attempt: %s, %d, %q", s, n, e)
	}
	fx.mail.fail = nil
	if err := h.Run(t.Context(), job); err != nil {
		t.Fatal(err)
	}
	if s, n, e := status(); s != "sent" || n != 2 || e != "" {
		t.Errorf("after sending: %s, %d, %q", s, n, e)
	}
	if len(fx.mail.sent) != 1 || fx.mail.sent[0].to != "member@example.com" ||
		!strings.Contains(fx.mail.sent[0].body, "https://triagex.example.com/findings/"+fmt.Sprint(id)) ||
		!strings.Contains(fx.mail.sent[0].body, "Vulnerable package CVE-2026-0090") {
		t.Errorf("sent = %+v", fx.mail.sent)
	}
	// Sent once: a repeated job does not send again.
	if err := h.Run(t.Context(), job); err != nil || len(fx.mail.sent) != 1 {
		t.Errorf("repeated job: %v, %d sent", err, len(fx.mail.sent))
	}

	// A job that gives up marks its delivery failed.
	fx.assign(t, fx.owner, id, fx.member2)
	fx.dispatch(t)
	var second int64
	if err := fx.db.QueryRowContext(t.Context(), "SELECT id FROM email_deliveries WHERE user_id = ?", fx.member2).Scan(&second); err != nil {
		t.Fatal(err)
	}
	tx, err := fx.db.BeginTx(t.Context(), nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := h.Failed(t.Context(), tx, jobs.Job{Payload: []byte(fmt.Sprintf(`{"delivery_id":%d}`, second))}, errors.New("550 no such user")); err != nil {
		t.Fatal(err)
	}
	if err := tx.Commit(); err != nil {
		t.Fatal(err)
	}
	var s string
	if err := fx.db.QueryRowContext(t.Context(), "SELECT status FROM email_deliveries WHERE id = ?", second).Scan(&s); err != nil || s != "failed" {
		t.Errorf("given-up delivery = %q, %v", s, err)
	}
}

func TestMarkReadOnlyChangesOwnNotifications(t *testing.T) {
	t.Parallel()
	fx := newFixture(t)
	id := fx.finding(t, "CVE-2026-0100", severity.Low)
	fx.assign(t, fx.owner, id, fx.member)
	fx.dispatch(t)
	n := fx.inbox(t, fx.member)[0]
	if changed, err := fx.notify.MarkRead(as(t.Context(), fx.member2), []int64{n.ID}, false); err != nil || changed != 0 {
		t.Errorf("another person's MarkRead = %d, %v", changed, err)
	}
	if changed, err := fx.notify.MarkRead(as(t.Context(), fx.member), []int64{n.ID}, false); err != nil || changed != 1 {
		t.Errorf("MarkRead = %d, %v", changed, err)
	}
	page, err := fx.notify.List(as(t.Context(), fx.member), notify.ListOptions{UnreadOnly: true})
	if err != nil || len(page.Items) != 0 {
		t.Errorf("unread after MarkRead = %d, %v", len(page.Items), err)
	}
	// Service accounts have no notifications.
	sa := auth.WithPrincipal(t.Context(), auth.Principal{UserID: fx.member, ServiceAccount: true})
	if _, err := fx.notify.List(sa, notify.ListOptions{}); !errors.Is(err, notify.ErrNotPerson) {
		t.Errorf("service account List error = %v", err)
	}
}
