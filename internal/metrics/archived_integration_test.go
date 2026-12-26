//go:build integration

package metrics_test

import (
	"fmt"
	"testing"
	"time"

	"github.com/synt0x-lab/triagex/internal/authz"
	"github.com/synt0x-lab/triagex/internal/catalog"
	"github.com/synt0x-lab/triagex/internal/metrics"
)

// setArchived archives or restores repo1, its product app or its team alpha, and
// recomputes the findings like the background job.
func (w *world) setArchived(t *testing.T, level string, archived bool) {
	t.Helper()
	ctx := t.Context()
	var err error
	switch level {
	case "asset":
		_, err = w.cat.UpdateAsset(ctx, w.repo1.ID, catalog.AssetPatch{Archived: &archived})
	case "product":
		_, err = w.cat.UpdateProduct(ctx, w.app.ID, catalog.ProductPatch{Archived: &archived})
	default:
		_, err = w.cat.UpdateTeam(ctx, w.alpha.ID, catalog.TeamPatch{Archived: &archived})
	}
	if err != nil {
		t.Fatal(err)
	}
	if _, err := w.findings.RecomputeSLA(ctx); err != nil {
		t.Fatal(err)
	}
}

// TestArchivedLeaveTheDashboardsAndTrends archives an asset, a product or a team: its
// findings leave the dashboards and the new trend days, captured live or reconstructed,
// while the days written before stay; restoring brings them back with their due dates.
func TestArchivedLeaveTheDashboardsAndTrends(t *testing.T) {
	t.Parallel()
	for _, tt := range []struct {
		level           string
		active, overdue metrics.Counts
	}{
		// repo1 has all active findings of app; web belongs to alpha too.
		{"asset", counts(1, 0, 1, 1), counts(1)},
		{"product", counts(1, 0, 1, 1), counts(1)},
		{"team", counts(1), counts(1)},
	} {
		t.Run(tt.level, func(t *testing.T) {
			t.Parallel()
			w := newWorld(t)
			w.build(t)
			svc := w.metrics(authz.System{})
			numbers := func() (active, overdue metrics.Counts) {
				t.Helper()
				w.refresh(t)
				d, err := svc.Global(t.Context(), metrics.DashboardOptions{})
				if err != nil {
					t.Fatal(err)
				}
				return d.Active, d.Overdue
			}
			critical := func(day time.Time) string {
				t.Helper()
				daily, _ := w.dailyRows(t)
				return daily[fmt.Sprintf("%d %s critical", w.app.ID, day.Format(time.DateOnly))]
			}
			before, after, missed := date(time.March, 1), date(time.March, 2), date(time.March, 3)

			w.now = after.Add(5 * time.Minute)
			w.snapshot(t)
			active, overdue := numbers()
			w.setArchived(t, tt.level, true)
			if a, o := numbers(); a != tt.active || o != tt.overdue {
				t.Errorf("archived: active %v, overdue %v; want %v, %v", a, o, tt.active, tt.overdue)
			}
			pd, err := svc.Product(t.Context(), w.app.ID)
			if err != nil || pd.Active != counts() || pd.Overdue != counts() {
				t.Errorf("product dashboard: active %v, overdue %v, %v", pd.Active, pd.Overdue, err)
			}

			// The next day is captured live, the one after it is missed and reconstructed.
			w.now = missed.Add(5 * time.Minute)
			w.snapshot(t)
			w.now = date(time.March, 4).Add(5 * time.Hour)
			if res := w.snapshot(t); res.Reconstructed != 1 {
				t.Fatalf("snapshot = %+v, want one reconstructed day", res)
			}
			if got := critical(before); got != "1 1 0 0 0 0" {
				t.Errorf("the day before the archiving = %q", got)
			}
			for name, day := range map[string]time.Time{"live": after, "reconstructed": missed} {
				if got := critical(day); got != "" {
					t.Errorf("%s day after the archiving = %q, want none", name, got)
				}
			}

			w.setArchived(t, tt.level, false)
			w.now = after.Add(5 * time.Minute) // the time of the first numbers
			if a, o := numbers(); a != active || o != overdue {
				t.Errorf("restored: active %v, overdue %v; want %v, %v", a, o, active, overdue)
			}
		})
	}
}
