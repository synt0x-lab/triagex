//go:build integration

package notify_test

import (
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/synt0x-lab/triagex/internal/catalog"
	"github.com/synt0x-lab/triagex/internal/notify"
	"github.com/synt0x-lab/triagex/internal/severity"
)

// setArchived archives or restores the fixture's asset, product or team as a person.
func (fx *fixture) setArchived(t *testing.T, user int64, level string, archived bool) {
	t.Helper()
	ctx := as(t.Context(), user)
	var err error
	switch level {
	case "asset":
		_, err = fx.cat.UpdateAsset(ctx, fx.asset.ID, catalog.AssetPatch{Archived: &archived})
	case "product":
		_, err = fx.cat.UpdateProduct(ctx, fx.product.ID, catalog.ProductPatch{Archived: &archived})
	default:
		_, err = fx.cat.UpdateTeam(ctx, fx.product.Team.ID, catalog.TeamPatch{Archived: &archived})
	}
	if err != nil {
		t.Fatal(err)
	}
}

// TestArchivingFindingsIsAnnounced: archiving an asset, product or team with findings
// that count is announced to the Security Lead at once, with the numbers.
func TestArchivingFindingsIsAnnounced(t *testing.T) {
	t.Parallel()
	for level, want := range map[string]struct{ line, link string }{
		"asset":   {"Owner archived the asset %s: 2 finding(s), 1 of them overdue, no longer count in SLAs and dashboards.", "/assets/%d"},
		"product": {"Owner archived the product %s: 2 finding(s), 1 of them overdue, no longer count in SLAs and dashboards.", "/products/%d"},
		"team":    {"Owner archived the team %s: 2 finding(s), 1 of them overdue, no longer count in SLAs and dashboards.", "/teams/%d"},
	} {
		t.Run(level, func(t *testing.T) {
			t.Parallel()
			fx := newFixture(t)
			overdue := fx.finding(t, "CVE-2026-0901", severity.High)
			fx.finding(t, "CVE-2026-0902", severity.High)
			fx.exec(t, "UPDATE findings SET sla_days = 10, first_seen_at = ? WHERE id = ?", fx.now.AddDate(0, 0, -11), overdue)
			fx.setArchived(t, fx.owner, level, true)
			fx.dispatch(t)

			name, id := fx.asset.Name, fx.asset.ID
			switch level {
			case "product":
				name, id = fx.product.Name, fx.product.ID
			case "team":
				name, id = "Team", fx.product.Team.ID
			}
			got := fx.inbox(t, fx.lead)
			if len(got) != 1 || got[0].Kind != notify.KindArchived || got[0].Params.Object != level ||
				got[0].Params.Open != 2 || got[0].Params.Overdue != 1 || got[0].Params.Actor != "Owner" {
				t.Fatalf("lead's inbox = %+v", got)
			}
			delivery := fx.delivery(t, fx.lead)
			var body string
			if err := fx.db.QueryRowContext(t.Context(), "SELECT body FROM email_deliveries WHERE id = ?", delivery).Scan(&body); err != nil {
				t.Fatal(err)
			}
			if !strings.Contains(body, fmt.Sprintf(want.line, name)) || !strings.Contains(body, "https://triagex.example.com"+fmt.Sprintf(want.link, id)) {
				t.Errorf("e-mail body = %q", body)
			}
			if status, reason := fx.send(t, delivery); status != "sent" {
				t.Errorf("delivery %s, %s", status, reason)
			}
			for name, user := range map[string]int64{
				"analyst": fx.analyst, "owner": fx.owner, "champion": fx.champion, "member": fx.member, "stranger": fx.stranger,
			} {
				if n := len(fx.inbox(t, user)) + len(fx.digest(t, user)); n != 0 {
					t.Errorf("%s notified %d times", name, n)
				}
			}

			// Restoring is no news.
			fx.setArchived(t, fx.owner, level, false)
			fx.dispatch(t)
			if n := len(fx.inbox(t, fx.lead)); n != 1 {
				t.Errorf("lead has %d notifications after the restore", n)
			}
		})
	}
}

// TestArchivingWithoutCountedFindingsIsQuiet: nothing counted, so there is no news; and a
// product is announced without the findings of an asset that was archived before.
func TestArchivingWithoutCountedFindingsIsQuiet(t *testing.T) {
	t.Parallel()
	fx := newFixture(t)
	fx.setArchived(t, fx.owner, "asset", true)
	fx.dispatch(t)
	if got := fx.inbox(t, fx.lead); len(got) != 0 {
		t.Errorf("an empty asset is announced: %+v", got)
	}
	fx.setArchived(t, fx.owner, "asset", false)
	fx.finding(t, "CVE-2026-0910", severity.High)
	for _, level := range []string{"asset", "product", "team"} {
		fx.setArchived(t, fx.owner, level, true) // the recompute job has not run in between
	}
	fx.dispatch(t)
	if got := fx.inbox(t, fx.lead); len(got) != 1 || got[0].Params.Object != "asset" {
		t.Errorf("lead's inbox = %+v, want the asset only", got)
	}
}

// TestNoDeadlinesWhileArchived: findings of an archived asset, product or team have no
// deadline notices; restored, their old due dates are announced.
func TestNoDeadlinesWhileArchived(t *testing.T) {
	t.Parallel()
	for _, level := range []string{"asset", "product", "team"} {
		t.Run(level, func(t *testing.T) {
			t.Parallel()
			fx := newFixture(t)
			fx.finding(t, "CVE-2026-0920", severity.High)
			fx.now = fx.now.Add(61 * 24 * time.Hour) // high: 60 days
			run := func() []string {
				t.Helper()
				if _, err := fx.findings.RecomputeSLA(t.Context()); err != nil {
					t.Fatal(err)
				}
				if err := fx.notify.RunDeadlines(t.Context()); err != nil {
					t.Fatal(err)
				}
				return fx.digest(t, fx.champion)
			}
			fx.setArchived(t, fx.owner, level, true)
			if got := run(); len(got) != 0 {
				t.Errorf("archived: digest = %q", got)
			}
			fx.setArchived(t, fx.owner, level, false)
			if got := run(); !slices.Equal(got, []string{"sla_overdue/1"}) {
				t.Errorf("restored: digest = %q", got)
			}
		})
	}
}
