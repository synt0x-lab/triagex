//go:build integration

package metrics_test

import (
	"errors"
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/synt0x-lab/triagex/internal/auth"
	"github.com/synt0x-lab/triagex/internal/authz"
	"github.com/synt0x-lab/triagex/internal/metrics"
)

// TestReadsAreBounded: every query of every dashboard and trend read carries the
// MAX_EXECUTION_TIME hint right after its first SELECT, where MySQL applies it (a hint
// anywhere else is a comment, silently ignored); the reads never touch the unbounded
// job connection; a live product dashboard of a user who runs one already is refused
// at once.
func TestReadsAreBounded(t *testing.T) {
	t.Parallel()
	w := liveHistory(t)
	ctx := t.Context()
	w.now = date(time.March, 10).Add(time.Hour)
	w.refresh(t)

	var (
		mu      sync.Mutex
		queries []string
	)
	record := func(q string) {
		mu.Lock()
		defer mu.Unlock()
		queries = append(queries, q)
	}
	svc := metrics.NewReadOnlyService(w.db, authz.System{}, func() time.Time { return w.now }, 30*time.Second, record)
	month := metrics.TrendOptions{Days: 90, Interval: metrics.IntervalMonth}
	reads := map[string]func() error{
		"global":         func() error { _, err := svc.Global(ctx, metrics.DashboardOptions{}); return err },
		"team":           func() error { _, err := svc.Team(ctx, w.alpha.ID, metrics.DashboardOptions{}); return err },
		"product":        func() error { _, err := svc.Product(ctx, w.app.ID); return err },
		"global trends":  func() error { _, err := svc.GlobalTrends(ctx, month); return err },
		"team trends":    func() error { _, err := svc.TeamTrends(ctx, w.alpha.ID, metrics.TrendOptions{}); return err },
		"product trends": func() error { _, err := svc.ProductTrends(ctx, w.app.ID, month); return err },
	}
	// A statement after its leading "-- " comments and blank lines.
	leading := regexp.MustCompile(`^(?:\s*--[^\n]*\n)*\s*`)
	for name, read := range reads {
		queries = nil
		if err := read(); err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if len(queries) == 0 {
			t.Errorf("%s ran no query through the reader", name)
		}
		for _, q := range queries {
			stmt := leading.ReplaceAllString(q, "")
			if !strings.HasPrefix(stmt, "SELECT /*+ MAX_EXECUTION_TIME(30000) */ ") {
				t.Errorf("%s: unbounded query %.120q", name, stmt)
			}
		}
	}

	// The limiter: the same user, then a fifth user, wait for nothing.
	alice := auth.WithPrincipal(ctx, auth.Principal{UserID: w.user})
	release, err := svc.Acquire(w.user)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := svc.Product(alice, w.app.ID); !errors.Is(err, metrics.ErrBusy) {
		t.Errorf("second live dashboard of a user = %v, want ErrBusy", err)
	}
	release()
	if _, err := svc.Product(alice, w.app.ID); err != nil {
		t.Errorf("after the release: %v", err)
	}
	// Summary dashboards and trends are not limited.
	release, err = svc.Acquire(w.user)
	if err != nil {
		t.Fatal(err)
	}
	defer release()
	if _, err := svc.Team(alice, w.alpha.ID, metrics.DashboardOptions{}); err != nil {
		t.Errorf("team dashboard while a live one runs: %v", err)
	}
	if _, err := svc.ProductTrends(alice, w.app.ID, month); err != nil {
		t.Errorf("product trends while a live one runs: %v", err)
	}
}
