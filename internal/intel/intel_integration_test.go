//go:build integration

package intel

import (
	"bytes"
	"compress/gzip"
	"context"
	"database/sql"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/synt0x-lab/triagex/internal/auth"
	"github.com/synt0x-lab/triagex/internal/authz"
	"github.com/synt0x-lab/triagex/internal/platform/database"
	"github.com/synt0x-lab/triagex/internal/platform/database/dbtest"
	"github.com/synt0x-lab/triagex/internal/platform/jobs"
	"github.com/synt0x-lab/triagex/internal/platform/outbound"
)

// testKEV returns a KEV catalog released on day with the CVEs.
func testKEV(day string, cves ...string) []byte {
	var b strings.Builder
	fmt.Fprintf(&b, `{"catalogVersion": "%s", "dateReleased": "%sT12:00:00Z", "count": %d, "vulnerabilities": [`,
		strings.ReplaceAll(day, "-", "."), day, len(cves))
	for i, c := range cves {
		if i > 0 {
			b.WriteString(",")
		}
		fmt.Fprintf(&b, `{"cveID": %q, "vendorProject": "Acme", "product": "Widget", "vulnerabilityName": "RCE",
			"dateAdded": "2026-11-01", "shortDescription": "x", "requiredAction": "Update.", "dueDate": "",
			"knownRansomwareCampaignUse": "Unknown", "notes": "", "cwes": []}`, c)
	}
	b.WriteString("]}")
	return []byte(b.String())
}

// testEPSS returns gzip-compressed EPSS scores of day for n CVEs.
func testEPSS(t *testing.T, day string, n int) []byte {
	t.Helper()
	var plain bytes.Buffer
	fmt.Fprintf(&plain, "#model_version:v2026.06.15,score_date:%sT12:00:00Z\ncve,epss,percentile\n", day)
	for i := range n {
		fmt.Fprintf(&plain, "CVE-2026-%05d,0.%05d,0.5\n", i+1, (i*37)%100000)
	}
	var gz bytes.Buffer
	w := gzip.NewWriter(&gz)
	if _, err := w.Write(plain.Bytes()); err != nil {
		t.Fatal(err)
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	return gz.Bytes()
}

// viewer holds finding.view in a team and nothing else.
type viewer struct{}

func (viewer) Authorize(context.Context, authz.Permission, authz.Resource) error {
	return authz.ErrForbidden
}

func (viewer) Scope(_ context.Context, perm authz.Permission) (authz.Filter, error) {
	if perm == authz.FindingView {
		return authz.Filter{TeamIDs: []int64{1}}, nil
	}
	return authz.Filter{}, nil
}

type fixture struct {
	db    *sql.DB
	svc   *Service
	clock time.Time
	mu    sync.Mutex
}

func (fx *fixture) now() time.Time {
	fx.mu.Lock()
	defer fx.mu.Unlock()
	return fx.clock
}

func (fx *fixture) advance(d time.Duration) {
	fx.mu.Lock()
	defer fx.mu.Unlock()
	fx.clock = fx.clock.Add(d)
}

func newFixture(t *testing.T, o Options) *fixture {
	t.Helper()
	conn := dbtest.OpenMigrated(t)
	if _, err := conn.ExecContext(t.Context(), "INSERT INTO users (id, username, display_name) VALUES (1, 'admin', 'Admin')"); err != nil {
		t.Fatal(err)
	}
	fx := &fixture{db: conn, clock: time.Date(2026, 12, 8, 13, 0, 0, 0, time.UTC)}
	o.DB, o.Authorizer, o.Queue, o.Now = conn, authz.System{}, jobs.NewQueue(conn), fx.now
	fx.svc = NewService(o)
	return fx
}

func (fx *fixture) count(t *testing.T, query string, args ...any) int {
	t.Helper()
	var n int
	if err := fx.db.QueryRowContext(t.Context(), query, args...).Scan(&n); err != nil {
		t.Fatalf("%s: %v", query, err)
	}
	return n
}

// TestStatusIsConsistent: while the job makes a load current, every status says either
// that data is being applied or that the new load is the current one.
func TestStatusIsConsistent(t *testing.T) {
	t.Parallel()
	fx := newFixture(t, Options{})
	ctx := auth.WithPrincipal(t.Context(), auth.Principal{UserID: 1, Username: "admin"})
	for day := range 30 {
		data := testEPSS(t, time.Date(2026, 11, 1+day, 0, 0, 0, 0, time.UTC).Format(time.DateOnly), 10)
		res, err := fx.svc.Load(ctx, LoadRequest{Kind: KindEPSS, Data: data, Source: SourceUpload})
		if err != nil {
			t.Fatal(err)
		}
		var readers sync.WaitGroup
		applied := make(chan struct{})
		for range 4 {
			readers.Go(func() {
				for {
					st, err := fx.svc.Status(ctx)
					if err != nil {
						t.Errorf("status: %v", err)
						return
					}
					if !st.EPSS.Applying && (st.EPSS.Current == nil || st.EPSS.Current.ID != res.Load.ID) {
						t.Errorf("load %d: nothing is being applied, but the current load is %+v", res.Load.ID, st.EPSS.Current)
						return
					}
					select {
					case <-applied:
						return
					default:
					}
				}
			})
		}
		_, err = fx.svc.Apply(ctx)
		close(applied)
		readers.Wait()
		if err != nil {
			t.Fatal(err)
		}
		if t.Failed() {
			return
		}
	}
}

// TestLoadAndApply: loads are validated, audited and staged; the job makes them
// current; the same file again is unchanged; a much smaller or older file needs
// force; rows of replaced loads are deleted; readers need finding.view, loads
// settings.manage.
func TestLoadAndApply(t *testing.T) {
	t.Parallel()
	fx := newFixture(t, Options{})
	ctx := auth.WithPrincipal(t.Context(), auth.Principal{UserID: 1, Username: "admin"})

	res, err := fx.svc.Load(ctx, LoadRequest{Kind: KindEPSS, Data: testEPSS(t, "2026-12-08", 1000), Source: SourceUpload})
	if err != nil {
		t.Fatal(err)
	}
	if res.Unchanged || res.Load.State != "staged" || res.Load.Entries != 1000 || res.Load.FileVersion != "v2026.06.15" ||
		res.Load.ActorName != "admin" || len(res.Load.SHA256) != 64 {
		t.Errorf("load = %+v", res)
	}
	if n := fx.count(t, "SELECT COUNT(*) FROM jobs WHERE kind = ? AND state = 'pending'", JobApply); n != 1 {
		t.Errorf("queued apply jobs = %d", n)
	}
	if n := fx.count(t, `SELECT COUNT(*) FROM audit_events WHERE action = 'intel.load' AND actor_user_id = 1
		AND JSON_EXTRACT(details, '$.entries') = 1000 AND JSON_UNQUOTE(JSON_EXTRACT(details, '$.sha256')) = ?`, res.Load.SHA256); n != 1 {
		t.Errorf("audit events = %d", n)
	}
	st, err := fx.svc.Status(ctx)
	if err != nil || st.EPSS.Current != nil || !st.EPSS.Applying {
		t.Errorf("status before apply = %+v, %v", st.EPSS, err)
	}
	if _, err := fx.svc.Apply(ctx); err != nil {
		t.Fatal(err)
	}
	st, err = fx.svc.Status(ctx)
	if err != nil || st.EPSS.Current == nil || st.EPSS.Current.ID != res.Load.ID || st.EPSS.Applying || st.EPSS.Stale ||
		st.EPSS.Current.State != "current" || st.EPSS.Current.ActivatedAt.IsZero() {
		t.Errorf("status after apply = %+v, %v", st.EPSS, err)
	}

	// The same file: nothing loaded.
	again, err := fx.svc.Load(ctx, LoadRequest{Kind: KindEPSS, Data: testEPSS(t, "2026-12-08", 1000), Source: SourceUpload})
	if err != nil || !again.Unchanged || again.Load.ID != res.Load.ID {
		t.Errorf("same file = %+v, %v", again, err)
	}

	// Implausible: far fewer entries, or older; force loads them.
	var ie *ImplausibleError
	if _, err := fx.svc.Load(ctx, LoadRequest{Kind: KindEPSS, Data: testEPSS(t, "2026-12-09", 400), Source: SourceUpload}); !errors.As(err, &ie) {
		t.Errorf("400 of 1000 entries: %v", err)
	}
	if _, err := fx.svc.Load(ctx, LoadRequest{Kind: KindEPSS, Data: testEPSS(t, "2026-12-07", 1000), Source: SourceUpload}); !errors.As(err, &ie) {
		t.Errorf("older file: %v", err)
	}
	var fe *FileError
	if _, err := fx.svc.Load(ctx, LoadRequest{Kind: KindKEV, Data: []byte(`{"count": 1}`), Source: SourceUpload}); !errors.As(err, &fe) {
		t.Errorf("invalid file: %v", err)
	}
	forced, err := fx.svc.Load(ctx, LoadRequest{Kind: KindEPSS, Data: testEPSS(t, "2026-12-09", 400), Source: SourceUpload, Force: true})
	if err != nil {
		t.Fatal(err)
	}
	if n := fx.count(t, "SELECT COUNT(*) FROM audit_events WHERE action = 'intel.load' AND JSON_EXTRACT(details, '$.forced') = true"); n != 1 {
		t.Errorf("forced loads audited = %d", n)
	}
	// Two staged loads: the newest wins, the older is discarded.
	newest, err := fx.svc.Load(ctx, LoadRequest{Kind: KindEPSS, Data: testEPSS(t, "2026-12-10", 600), Source: SourceUpload})
	if err != nil {
		t.Fatal(err)
	}
	stats, err := fx.svc.Apply(ctx)
	if err != nil || len(stats.Activated) != 1 || stats.Activated[0] != newest.Load.ID {
		t.Errorf("apply = %+v, %v", stats, err)
	}
	for id, want := range map[int64]string{res.Load.ID: "replaced", forced.Load.ID: "discarded", newest.Load.ID: "current"} {
		if n := fx.count(t, "SELECT COUNT(*) FROM intel_loads WHERE id = ? AND state = ?", id, want); n != 1 {
			t.Errorf("load %d is not %s", id, want)
		}
	}
	// The check deletes the rows of unused loads.
	if err := fx.svc.Check(ctx); err != nil {
		t.Fatal(err)
	}
	if n := fx.count(t, "SELECT COUNT(*) FROM epss_scores"); n != 600 {
		t.Errorf("EPSS rows after the check = %d, want 600", n)
	}

	// Readers and managers.
	ro := NewService(Options{DB: fx.db, Authorizer: viewer{}, Queue: jobs.NewQueue(fx.db), Now: fx.now})
	if _, err := ro.Status(ctx); err != nil {
		t.Errorf("status with finding.view: %v", err)
	}
	if _, err := ro.Load(ctx, LoadRequest{Kind: KindKEV, Data: testKEV("2026-12-08", "CVE-2026-0001"), Source: SourceUpload}); !errors.Is(err, authz.ErrForbidden) {
		t.Errorf("load without settings.manage: %v", err)
	}
	if _, err := ro.SetDownload(ctx, true); !errors.Is(err, authz.ErrForbidden) {
		t.Errorf("download toggle without settings.manage: %v", err)
	}
}

// TestSwitchWaitsForImports: an import holding the state FOR SHARE keeps the job
// from switching; the job retries without blocking new imports and switches once the
// import committed.
func TestSwitchWaitsForImports(t *testing.T) {
	t.Parallel()
	fx := newFixture(t, Options{switchWait: 2 * time.Second})
	ctx := t.Context()
	if _, err := fx.svc.Load(ctx, LoadRequest{Kind: KindKEV, Data: testKEV("2026-12-08", "CVE-2026-0001"), Source: SourceCLI}); err != nil {
		t.Fatal(err)
	}

	importTx, err := fx.db.BeginTx(ctx, database.ReadCommitted)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = importTx.Rollback() }()
	if _, err := importTx.ExecContext(ctx, ImportLock); err != nil {
		t.Fatal(err)
	}
	start := time.Now()
	if _, err := fx.svc.Apply(ctx); err == nil || !strings.Contains(err.Error(), "locked") {
		t.Errorf("apply while an import holds the state: %v", err)
	}
	if d := time.Since(start); d < 2*time.Second || d > 10*time.Second {
		t.Errorf("waited %s", d)
	}
	// Another import is not blocked by the waiting job.
	other, err := fx.db.BeginTx(ctx, database.ReadCommitted)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := other.ExecContext(ctx, ImportLock); err != nil {
		t.Fatal(err)
	}
	_ = other.Rollback()

	// The import commits during the next run's retries.
	go func() {
		time.Sleep(500 * time.Millisecond)
		_ = importTx.Commit()
	}()
	stats, err := fx.svc.Apply(ctx)
	if err != nil || len(stats.Activated) != 1 {
		t.Errorf("apply after the import committed = %+v, %v", stats, err)
	}
}

// TestStaleAndFailingDownload: stale data and a download failing for three days are
// announced once each; a new load and a successful download reset them.
func TestStaleAndFailingDownload(t *testing.T) {
	t.Parallel()
	var mu sync.Mutex
	failing := true
	kev := testKEV("2026-12-08", "CVE-2026-0001", "CVE-2026-0002")
	var epss []byte
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		switch {
		case failing:
			w.WriteHeader(http.StatusServiceUnavailable)
		case r.URL.Path == "/kev.json":
			_, _ = w.Write(kev)
		case r.URL.Path == "/epss_scores-2026-12-12.csv.gz":
			http.NotFound(w, r) // today's file is not out yet
		case r.URL.Path == "/epss_scores-2026-12-11.csv.gz":
			_, _ = w.Write(epss)
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()
	client := outbound.New(outbound.Config{
		AllowedNetworks: []netip.Prefix{netip.MustParsePrefix("127.0.0.0/8"), netip.MustParsePrefix("::1/128")},
		RootCAs:         srv.Client().Transport.(*http.Transport).TLSClientConfig.RootCAs,
		MaxResponse:     MaxDownload,
	})
	fx := newFixture(t, Options{HTTP: client, urls: &sources{KEV: srv.URL + "/kev.json", EPSS: srv.URL + "/epss_scores-%s.csv.gz"}})
	epss = testEPSS(t, "2026-12-11", 50)
	ctx := auth.WithPrincipal(t.Context(), auth.Principal{UserID: 1, Username: "admin"})
	announced := func(problem string) int {
		t.Helper()
		return fx.count(t, "SELECT COUNT(*) FROM notification_outbox WHERE event = 'intel_problem' AND JSON_UNQUOTE(JSON_EXTRACT(details, '$.problem')) = ?", problem)
	}

	// Disabled: the download does nothing.
	if err := fx.svc.Download(ctx); err != nil {
		t.Fatal(err)
	}
	if n := fx.count(t, "SELECT COUNT(*) FROM intel_state WHERE download_attempted_at IS NOT NULL"); n != 0 {
		t.Errorf("download ran while disabled")
	}
	if _, err := fx.svc.SetDownload(ctx, true); err != nil {
		t.Fatal(err)
	}
	if n := fx.count(t, "SELECT COUNT(*) FROM jobs WHERE kind = ?", JobDownload); n != 1 {
		t.Errorf("switching it on queued %d downloads", n)
	}
	if n := fx.count(t, "SELECT COUNT(*) FROM audit_events WHERE action = 'intel.download_update'"); n != 1 {
		t.Errorf("toggle audited %d times", n)
	}

	// Failing for three days: announced once per kind.
	for range 4 {
		if err := fx.svc.Download(ctx); err != nil {
			t.Fatal(err)
		}
		if err := fx.svc.Check(ctx); err != nil {
			t.Fatal(err)
		}
		fx.advance(24 * time.Hour)
	}
	st, err := fx.svc.Status(ctx)
	if err != nil || st.KEV.DownloadError != "the server answered 503" || st.KEV.DownloadFailingSince.IsZero() {
		t.Errorf("status = %+v, %v", st.KEV, err)
	}
	if n := announced(ProblemDownload); n != 2 {
		t.Errorf("failing downloads announced %d times, want once per kind", n)
	}

	// It works again (on 2026-12-12): both files are loaded, yesterday's EPSS.
	mu.Lock()
	failing = false
	mu.Unlock()
	if err := fx.svc.Download(ctx); err != nil {
		t.Fatal(err)
	}
	if _, err := fx.svc.Apply(ctx); err != nil {
		t.Fatal(err)
	}
	st, err = fx.svc.Status(ctx)
	if err != nil || st.KEV.Current == nil || st.KEV.Current.Source != SourceDownload || st.KEV.Current.ActorName != SourceDownload ||
		st.EPSS.Current == nil || st.EPSS.Current.Entries != 50 || st.KEV.DownloadError != "" || !st.KEV.DownloadFailingSince.IsZero() {
		t.Fatalf("status after a successful download = %+v / %+v, %v", st.KEV, st.EPSS, err)
	}

	// Eight days later the EPSS data is stale (7 days), the KEV catalog not yet (14):
	// announced once.
	mu.Lock()
	failing = true
	mu.Unlock()
	fx.advance(8 * 24 * time.Hour)
	for range 2 {
		if err := fx.svc.Check(ctx); err != nil {
			t.Fatal(err)
		}
	}
	if n := announced(ProblemStale); n != 1 {
		t.Errorf("stale data announced %d times, want 1", n)
	}
	if st, err := fx.svc.Status(ctx); err != nil || !st.EPSS.Stale || st.KEV.Stale {
		t.Errorf("stale = EPSS %v, KEV %v, %v", st.EPSS.Stale, st.KEV.Stale, err)
	}

	// Switching it off forgets the failure.
	if _, err := fx.svc.SetDownload(ctx, false); err != nil {
		t.Fatal(err)
	}
	if n := fx.count(t, "SELECT COUNT(*) FROM intel_state WHERE download_error <> '' OR download_failing_since IS NOT NULL"); n != 0 {
		t.Errorf("failure kept after switching off")
	}
}
