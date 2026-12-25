//go:build integration

package notify_test

import (
	"fmt"
	"io"
	"log/slog"
	"maps"
	"slices"
	"strings"
	"testing"

	"github.com/synt0x-lab/triagex/internal/authz"
	"github.com/synt0x-lab/triagex/internal/catalog"
	"github.com/synt0x-lab/triagex/internal/notify"
	"github.com/synt0x-lab/triagex/internal/notify/outbox"
	"github.com/synt0x-lab/triagex/internal/platform/jobs"
	"github.com/synt0x-lab/triagex/internal/severity"
)

// The end-of-M6 review: e-mails are re-checked before every attempt, and
// automatic archivings of versions with open findings are announced.

// delivery returns the ID of a person's only e-mail delivery.
func (fx *fixture) delivery(t *testing.T, user int64) int64 {
	t.Helper()
	var id int64
	if err := fx.db.QueryRowContext(t.Context(), "SELECT id FROM email_deliveries WHERE user_id = ?", user).Scan(&id); err != nil {
		t.Fatalf("delivery of user %d: %v", user, err)
	}
	return id
}

// send runs the e-mail job of a delivery and returns its status and skip reason.
func (fx *fixture) send(t *testing.T, deliveryID int64) (status, reason string) {
	t.Helper()
	job := jobs.Job{ID: deliveryID, Kind: notify.JobEmail, Payload: fmt.Appendf(nil, `{"delivery_id":%d}`, deliveryID)}
	if err := fx.notify.JobHandlers()[notify.JobEmail].Run(t.Context(), job); err != nil {
		t.Fatalf("sending delivery %d: %v", deliveryID, err)
	}
	if err := fx.db.QueryRowContext(t.Context(), "SELECT status, skip_reason FROM email_deliveries WHERE id = ?", deliveryID).
		Scan(&status, &reason); err != nil {
		t.Fatal(err)
	}
	return status, reason
}

func (fx *fixture) exec(t *testing.T, query string, args ...any) {
	t.Helper()
	if _, err := fx.db.ExecContext(t.Context(), query, args...); err != nil {
		t.Fatal(err)
	}
}

func (fx *fixture) sentTo(address string) int {
	fx.mail.mu.Lock()
	defer fx.mail.mu.Unlock()
	n := 0
	for _, m := range fx.mail.sent {
		if m.to == address {
			n++
		}
	}
	return n
}

// TestEmailsAreRecheckedBeforeSending queues e-mails while every recipient qualifies,
// changes the recipients, and sends: only the recipient who still qualifies gets one.
func TestEmailsAreRecheckedBeforeSending(t *testing.T) {
	t.Parallel()
	fx := newFixture(t)
	assignee := map[string]int64{
		"disabled":        fx.member,
		"address_changed": fx.member2,
		"role_removed":    fx.champion,
		"product_moved":   fx.owner,
		"still_qualifies": fx.analyst,
	}
	for i, name := range slices.Sorted(maps.Keys(assignee)) {
		id := fx.finding(t, fmt.Sprintf("CVE-2026-07%02d", i), severity.High)
		fx.assign(t, fx.lead, id, assignee[name])
	}
	// An account security e-mail of a person who is disabled before it is sent.
	if err := outbox.Record(t.Context(), fx.db, outbox.Event{
		Event: outbox.EventAccountSecurity, ActorID: fx.lead, UserID: fx.viewer,
		Details: map[string]any{"action": "user.password_set"},
	}, fx.now); err != nil {
		t.Fatal(err)
	}
	fx.dispatch(t)
	deliveries := map[string]int64{"account_security_disabled": fx.delivery(t, fx.viewer)}
	for name, user := range assignee {
		deliveries[name] = fx.delivery(t, user)
	}

	// The changes between fan-out and sending.
	fx.exec(t, "UPDATE users SET disabled_at = ? WHERE id IN (?, ?)", fx.now, fx.member, fx.viewer)
	fx.exec(t, "UPDATE users SET email = 'member2@new.example.com' WHERE id = ?", fx.member2)
	fx.exec(t, "DELETE FROM role_assignments WHERE user_id = ?", fx.champion)
	fx.exec(t, "UPDATE products SET team_id = (SELECT id FROM teams WHERE slug = 'other') WHERE id = ?", fx.product.ID)

	want := map[string][2]string{
		"disabled":                  {"skipped", notify.SkipInactive},
		"account_security_disabled": {"skipped", notify.SkipInactive},
		"address_changed":           {"skipped", notify.SkipAddressChanged},
		"role_removed":              {"skipped", notify.SkipNoAccess},
		"product_moved":             {"skipped", notify.SkipNoAccess},
		"still_qualifies":           {"sent", ""},
	}
	for name, id := range deliveries {
		status, reason := fx.send(t, id)
		if w := want[name]; status != w[0] || reason != w[1] {
			t.Errorf("%s: status %q, reason %q; want %q, %q", name, status, reason, w[0], w[1])
		}
	}
	if n := len(fx.mail.sent); n != 1 || fx.sentTo("analyst@example.com") != 1 {
		t.Errorf("sent = %+v, want one e-mail to the analyst", fx.mail.sent)
	}
	// A skipped delivery is final: running its job again sends nothing.
	if status, _ := fx.send(t, deliveries["disabled"]); status != "skipped" || len(fx.mail.sent) != 1 {
		t.Errorf("repeated job of a skipped delivery: %q, %d sent", status, len(fx.mail.sent))
	}

	// The delivery log shows skipped deliveries with their reason.
	admin := fx.user(t, "admin", "admin@example.com")
	fx.grant(t, admin, authz.RoleInstanceAdmin, "global", 0)
	page, err := fx.notify.Deliveries(as(t.Context(), admin), notify.DeliveryListOptions{Status: "skipped", Limit: 50})
	if err != nil {
		t.Fatal(err)
	}
	reasons := []string{}
	for _, d := range page.Items {
		reasons = append(reasons, d.SkipReason)
	}
	slices.Sort(reasons)
	if w := []string{"address_changed", "inactive", "inactive", "no_access", "no_access"}; !slices.Equal(reasons, w) {
		t.Errorf("skipped deliveries in the log = %q, want %q", reasons, w)
	}
}

// TestAutomaticArchivingIsAnnounced archives two stale branch versions of the
// product, one with an open finding, one without: the Security Lead hears about the
// first only, nobody else hears anything.
func TestAutomaticArchivingIsAnnounced(t *testing.T) {
	t.Parallel()
	fx := newFixture(t)
	ctx := t.Context()
	withFindings, err := fx.cat.CreateVersion(ctx, fx.asset.ID, catalog.VersionInput{Name: "feature/login", Kind: catalog.VersionBranch})
	if err != nil {
		t.Fatal(err)
	}
	clean, err := fx.cat.CreateVersion(ctx, fx.asset.ID, catalog.VersionInput{Name: "feature/clean", Kind: catalog.VersionBranch})
	if err != nil {
		t.Fatal(err)
	}
	fx.findingOn(t, withFindings.ID, "CVE-2026-0801", severity.Critical)
	fx.findingOn(t, withFindings.ID, "CVE-2026-0802", severity.High)
	old := fx.now.AddDate(0, 0, -60)
	fx.exec(t, "UPDATE versions SET created_at = ?, last_scan_at = ? WHERE id IN (?, ?)", old, old, withFindings.ID, clean.ID)
	if _, err := fx.cat.SetVersionArchiving(ctx, catalog.VersionArchiving{Mode: catalog.ArchivingEnabled, BranchDays: 30}); err != nil {
		t.Fatal(err)
	}
	// The lead reads it at once; the default (digest) is checked with the analyst's
	// absence and the lead's e-mail below.
	fx.exec(t, "INSERT INTO notification_preferences (user_id, kind, delivery) VALUES (?, 'version_archived', 'immediate')", fx.lead)

	run, err := fx.cat.ArchiveStaleVersions(ctx, slog.New(slog.NewTextHandler(io.Discard, nil)))
	if err != nil {
		t.Fatal(err)
	}
	if run.Archived != 2 {
		t.Fatalf("archived %d versions, want 2", run.Archived)
	}
	fx.dispatch(t)

	got := fx.inbox(t, fx.lead)
	if len(got) != 1 || got[0].Kind != notify.KindVersionArchived || got[0].Count != 1 || got[0].ProductID != fx.product.ID ||
		got[0].Params.Open != 2 || got[0].Params.Version != "feature/login" || got[0].Params.Product != "Payments API" {
		t.Fatalf("lead's inbox = %+v", got)
	}
	mails := fx.emails(t, fx.lead)
	if len(mails) != 1 || mails[0] != "[TriageX] Versions with open findings were archived automatically" {
		t.Errorf("lead's e-mails = %q", mails)
	}
	var body string
	if err := fx.db.QueryRowContext(ctx, "SELECT body FROM email_deliveries WHERE user_id = ?", fx.lead).Scan(&body); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(body, "1 version(s) without a recent scan were archived automatically: 2 open finding(s)") ||
		!strings.Contains(body, fmt.Sprintf("https://triagex.example.com/products/%d", fx.product.ID)) {
		t.Errorf("e-mail body = %q", body)
	}
	for name, user := range map[string]int64{
		"analyst": fx.analyst, "owner": fx.owner, "champion": fx.champion, "member": fx.member,
	} {
		if n := len(fx.inbox(t, user)) + len(fx.digest(t, user)); n != 0 {
			t.Errorf("%s notified %d times", name, n)
		}
	}
	// The archiving's audit event records what it took out of the SLAs.
	var open int
	if err := fx.db.QueryRowContext(ctx,
		`SELECT JSON_EXTRACT(details, '$.open_findings') FROM audit_events
		 WHERE action = 'version.update' AND target_id = ?`, withFindings.ID).Scan(&open); err != nil || open != 2 {
		t.Errorf("audited open findings = %d, %v", open, err)
	}
}

// TestArchivingNoticeDefaultsToTheDigest: without a preference the notice waits for
// the Security Lead's daily digest.
func TestArchivingNoticeDefaultsToTheDigest(t *testing.T) {
	t.Parallel()
	fx := newFixture(t)
	ctx := t.Context()
	var versions []int64
	for _, name := range []string{"feature/a", "feature/b"} {
		v, err := fx.cat.CreateVersion(ctx, fx.asset.ID, catalog.VersionInput{Name: name, Kind: catalog.VersionBranch})
		if err != nil {
			t.Fatal(err)
		}
		fx.findingOn(t, v.ID, "CVE-2026-09"+name[len(name)-1:]+"1", severity.Medium)
		versions = append(versions, v.ID)
	}
	old := fx.now.AddDate(0, 0, -60)
	fx.exec(t, "UPDATE versions SET created_at = ?, last_scan_at = ? WHERE id IN (?, ?)", old, old, versions[0], versions[1])
	if _, err := fx.cat.SetVersionArchiving(ctx, catalog.VersionArchiving{Mode: catalog.ArchivingEnabled, BranchDays: 30}); err != nil {
		t.Fatal(err)
	}
	if _, err := fx.cat.ArchiveStaleVersions(ctx, slog.New(slog.NewTextHandler(io.Discard, nil))); err != nil {
		t.Fatal(err)
	}
	fx.dispatch(t)
	if n := len(fx.inbox(t, fx.lead)); n != 0 {
		t.Errorf("lead's inbox has %d notifications before the digest", n)
	}
	// Two versions of one product, one digest item counting both.
	if got := fx.digest(t, fx.lead); !slices.Equal(got, []string{"version_archived/2"}) {
		t.Errorf("lead's digest = %q", got)
	}
}

// TestAccountsDisabledForSSOInactivity: the events of one run of the inactivity job
// become one notification for each Security Lead and instance administrator, with
// the number of accounts and a link to the list, and nobody else's.
func TestAccountsDisabledForSSOInactivity(t *testing.T) {
	t.Parallel()
	fx := newFixture(t)
	admin := fx.user(t, "admin", "admin@example.com")
	fx.grant(t, admin, authz.RoleInstanceAdmin, "global", 0)
	for _, n := range []int{100, 3} {
		if err := outbox.Record(t.Context(), fx.db, outbox.Event{
			Event: outbox.EventAccountsDisabledInactive, Details: map[string]any{"accounts": n, "days": 90},
		}, fx.now); err != nil {
			t.Fatal(err)
		}
	}
	fx.dispatch(t)
	for name, user := range map[string]int64{"lead": fx.lead, "admin": admin} {
		got := fx.inbox(t, user)
		if len(got) != 1 || got[0].Kind != notify.KindAccountsDisabled || got[0].Count != 103 || got[0].Params.Days != 90 || got[0].ProductID != 0 {
			t.Errorf("%s's inbox = %+v", name, got)
		}
		if mails := fx.emails(t, user); len(mails) != 1 || mails[0] != "[TriageX] Inactive single sign-on accounts were disabled" {
			t.Errorf("%s's e-mails = %q", name, mails)
		}
	}
	var body string
	if err := fx.db.QueryRowContext(t.Context(), "SELECT body FROM email_deliveries WHERE user_id = ?", admin).Scan(&body); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(body, "103 account(s) were disabled because nobody logged in to them through single sign-on for 90 days") ||
		!strings.Contains(body, "https://triagex.example.com/users?disabled=sso_inactive") {
		t.Errorf("e-mail body = %q", body)
	}
	for name, user := range map[string]int64{
		"analyst": fx.analyst, "owner": fx.owner, "champion": fx.champion, "member": fx.member,
	} {
		if n := len(fx.inbox(t, user)) + len(fx.digest(t, user)); n != 0 {
			t.Errorf("%s notified %d times", name, n)
		}
	}

	// The e-mail is checked again before sending: a lead who lost the role is skipped.
	fx.exec(t, "DELETE FROM role_assignments WHERE user_id = ?", fx.lead)
	if status, reason := fx.send(t, fx.delivery(t, fx.lead)); status != "skipped" || reason != notify.SkipNoAccess {
		t.Errorf("lead without the role: %s %s", status, reason)
	}
	if status, _ := fx.send(t, fx.delivery(t, admin)); status != "sent" {
		t.Errorf("admin: %s", status)
	}
}

// TestIntelProblem: each stale or failing kind of vulnerability intelligence becomes
// one notification for each instance administrator (settings.manage in the global
// scope), with the kind, the age and a link to the settings page; a Security
// Lead, who cannot load files, is not told.
func TestIntelProblem(t *testing.T) {
	t.Parallel()
	fx := newFixture(t)
	admin := fx.user(t, "admin", "admin@example.com")
	fx.grant(t, admin, authz.RoleInstanceAdmin, "global", 0)
	for _, d := range []map[string]any{
		{"kind": "epss", "problem": "stale", "days": 9},
		{"kind": "kev", "problem": "download_failing", "days": 3},
		{"kind": "nvd", "problem": "stale", "days": 1}, // unknown: skipped
	} {
		if err := outbox.Record(t.Context(), fx.db, outbox.Event{Event: outbox.EventIntelProblem, Details: d}, fx.now); err != nil {
			t.Fatal(err)
		}
	}
	fx.dispatch(t)
	got := fx.inbox(t, admin)
	if len(got) != 2 {
		t.Fatalf("admin's inbox = %+v", got)
	}
	problems := map[string]int{}
	for _, n := range got {
		if n.Kind != notify.KindIntelProblem || n.Count != 1 || n.ProductID != 0 {
			t.Errorf("notification = %+v", n)
		}
		problems[n.Params.Intel+"."+n.Params.Problem] = n.Params.Days
	}
	if problems["epss.stale"] != 9 || problems["kev.download_failing"] != 3 {
		t.Errorf("problems = %v", problems)
	}
	if n := len(fx.inbox(t, fx.lead)) + len(fx.digest(t, fx.lead)); n != 0 {
		t.Errorf("lead notified %d times", n)
	}
	var bodies []string
	rows, err := fx.db.QueryContext(t.Context(), "SELECT body FROM email_deliveries WHERE user_id = ? ORDER BY id", admin)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	for rows.Next() {
		var b string
		if err := rows.Scan(&b); err != nil {
			t.Fatal(err)
		}
		bodies = append(bodies, b)
	}
	if err := rows.Err(); err != nil {
		t.Fatal(err)
	}
	if len(bodies) != 2 || !strings.Contains(strings.Join(bodies, "\n"), "9 days old") ||
		!strings.Contains(bodies[0], "https://triagex.example.com/vulnerability-intelligence") {
		t.Errorf("e-mail bodies = %q", bodies)
	}
}
