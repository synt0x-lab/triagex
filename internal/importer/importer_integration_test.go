//go:build integration

package importer_test

import (
	"bytes"
	"compress/gzip"
	"context"
	"database/sql"
	"errors"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/synt0x-lab/triagex/internal/authz"
	"github.com/synt0x-lab/triagex/internal/catalog"
	"github.com/synt0x-lab/triagex/internal/importer"
	"github.com/synt0x-lab/triagex/internal/importer/parser"
	"github.com/synt0x-lab/triagex/internal/platform/database/dbtest"
	"github.com/synt0x-lab/triagex/internal/platform/jobs"
	"github.com/synt0x-lab/triagex/internal/platform/storage"
)

type env struct {
	db      *sql.DB
	svc     *importer.Service
	store   *storage.Local
	catalog *catalog.Service
	product catalog.Product
	runner  *jobs.Runner
}

// setup returns a service with a running job runner.
func setup(t *testing.T, limits importer.Limits) *env {
	t.Helper()
	e := setupStopped(t, limits)
	e.runner.Start(t.Context())
	return e
}

// setupStopped returns a service whose job runner is not started yet.
func setupStopped(t *testing.T, limits importer.Limits) *env {
	t.Helper()
	return newEnv(t, t.TempDir(), limits, catalog.Limits{})
}

// setupStoppedIn is setupStopped with the reports stored in root.
func setupStoppedIn(t *testing.T, root string, limits importer.Limits) *env {
	t.Helper()
	return newEnv(t, root, limits, catalog.Limits{})
}

// setupWithCatalog returns a service with a running job runner whose catalog has
// limits.
func setupWithCatalog(t *testing.T, limits catalog.Limits) *env {
	t.Helper()
	e := newEnv(t, t.TempDir(), importer.Limits{}, limits)
	e.runner.Start(t.Context())
	return e
}

func newEnv(t *testing.T, root string, limits importer.Limits, catalogLimits catalog.Limits) *env {
	t.Helper()
	db := dbtest.OpenMigrated(t)
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	store, err := storage.OpenLocal(root)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = store.Close() })
	if limits.MaxUploadSize == 0 {
		limits.MaxUploadSize = 16 << 20
	}
	if limits.MaxReportSize == 0 {
		limits.MaxReportSize = 64 << 20
	}
	if limits.MaxFindingsPerScan == 0 {
		limits.MaxFindingsPerScan = 100_000
	}
	queue := jobs.NewQueue(db)
	cat := catalog.NewService(catalog.Options{DB: db, Authorizer: authz.System{}, Limits: catalogLimits})
	svc := importer.NewService(importer.Options{
		DB: db, Authorizer: authz.System{}, Store: store, Queue: queue, Limits: limits, Logger: logger, Catalog: cat,
	})
	runner := jobs.NewRunner(queue, jobs.Config{
		Workers: 2, PollInterval: 20 * time.Millisecond, Lease: time.Minute, Logger: logger,
		Backoff: func(int) time.Duration { return 0 },
	}, svc.JobHandlers())
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = runner.Stop(ctx)
	})

	team, err := cat.CreateTeam(t.Context(), catalog.TeamInput{Slug: "team", Name: "Team"})
	if err != nil {
		t.Fatal(err)
	}
	product, err := cat.CreateProduct(t.Context(), catalog.ProductInput{TeamID: team.ID, Slug: "app", Name: "App"})
	if err != nil {
		t.Fatal(err)
	}
	return &env{db: db, svc: svc, store: store, catalog: cat, product: product, runner: runner}
}

func (e *env) upload(t *testing.T, format parser.Format, data []byte) importer.Scan {
	t.Helper()
	return e.uploadTo(t, importer.Target{}, format, data)
}

// uploadTo uploads a report naming its asset and version (zero fields are inferred).
func (e *env) uploadTo(t *testing.T, target importer.Target, format parser.Format, data []byte) importer.Scan {
	t.Helper()
	up, err := e.svc.PrepareUpload(t.Context(), importer.UploadRequest{Product: "app", Format: format, Target: target, CloseMissing: new(true)})
	if err != nil {
		t.Fatal(err)
	}
	scan, err := up.Store(t.Context(), bytes.NewReader(data))
	if err != nil {
		t.Fatal(err)
	}
	return scan
}

func (e *env) wait(t *testing.T, id int64) importer.Scan {
	t.Helper()
	deadline := time.Now().Add(15 * time.Second)
	for {
		scan, err := e.svc.Get(t.Context(), id)
		if err != nil {
			t.Fatal(err)
		}
		if scan.Status == importer.StatusSucceeded || scan.Status == importer.StatusFailed || scan.Status == importer.StatusSuperseded {
			return scan
		}
		if time.Now().After(deadline) {
			t.Fatalf("scan %d still %s", id, scan.Status)
		}
		time.Sleep(20 * time.Millisecond)
	}
}

func sample(t *testing.T, name string) []byte {
	t.Helper()
	dir := "trivy"
	if strings.HasSuffix(name, ".sarif") {
		dir = "sarif"
	}
	data, err := os.ReadFile(filepath.Join("parser", dir, "testdata", "reports", name))
	if err != nil {
		t.Fatal(err)
	}
	return data
}

func gzipped(data []byte) []byte {
	var buf bytes.Buffer
	zw := gzip.NewWriter(&buf)
	_, _ = zw.Write(data)
	_ = zw.Close()
	return buf.Bytes()
}

func TestProcessSARIF(t *testing.T) {
	t.Parallel()
	e := setup(t, importer.Limits{})
	// SARIF does not name the scanned asset: it is named on upload.
	repo := importer.Target{AssetType: catalog.AssetRepository, Asset: "https://github.com/acme/app"}
	scan := e.wait(t, e.uploadTo(t, repo, parser.FormatSARIF, sample(t, "osv-scanner-2.7.1.sarif")).ID)
	if scan.Status != importer.StatusSucceeded || scan.Stats.Findings == 0 || scan.Tool.Name == "" ||
		scan.Stats.ByKind[parser.KindVulnerability] != scan.Stats.Findings || len(scan.Stats.Tools) == 0 {
		t.Errorf("scan = %+v", scan)
	}
	if scan.UploaderName != "system" || scan.Report.Compressed {
		t.Errorf("uploader/report = %q %+v", scan.UploaderName, scan.Report)
	}
}

func TestProcessTargetsAreNormalized(t *testing.T) {
	t.Parallel()
	e := setup(t, importer.Limits{})
	scan := e.wait(t, e.upload(t, parser.FormatTrivy, sample(t, "trivy-0.76.2-image-alpine.json")).ID)
	if len(scan.Stats.Targets) != 1 || scan.Stats.Targets[0].AssetType != catalog.AssetContainerImage ||
		!strings.HasPrefix(scan.Stats.Targets[0].Asset, "docker.io/library/") {
		t.Errorf("targets = %+v", scan.Stats.Targets)
	}
}

func TestProcessLimits(t *testing.T) {
	t.Parallel()
	e := setup(t, importer.Limits{MaxFindingsPerScan: 3, MaxReportSize: 200_000})
	report := sample(t, "trivy-0.76.2-fs-demo.json")

	tooMany := e.wait(t, e.upload(t, parser.FormatTrivy, report).ID)
	if tooMany.Status != importer.StatusFailed || tooMany.ErrorCode != importer.CodeTooManyFindings {
		t.Errorf("too many findings: %+v", tooMany)
	}

	// A gzip bomb: small upload, large report.
	bomb := gzipped(append([]byte(`{"SchemaVersion": 2, "ArtifactName": "x", "ArtifactType": "filesystem", "Results": []}`), bytes.Repeat([]byte(" "), 300_000)...))
	tooLarge := e.wait(t, e.upload(t, parser.FormatTrivy, bomb).ID)
	if tooLarge.Status != importer.StatusFailed || tooLarge.ErrorCode != importer.CodeReportTooLarge || !tooLarge.Report.Compressed {
		t.Errorf("gzip bomb: %+v", tooLarge)
	}
}

func TestProcessFailures(t *testing.T) {
	t.Parallel()
	e := setup(t, importer.Limits{})

	corrupt := gzipped([]byte(`{"SchemaVersion": 2, "Results": []}`))
	corrupt[len(corrupt)-5] ^= 0xff // break the CRC
	if s := e.wait(t, e.upload(t, parser.FormatTrivy, corrupt).ID); s.ErrorCode != importer.CodeInvalidGzip {
		t.Errorf("corrupt gzip: %+v", s)
	}
	notGzip := append([]byte{0x1f, 0x8b}, []byte("not really gzip")...)
	if s := e.wait(t, e.upload(t, parser.FormatTrivy, notGzip).ID); s.ErrorCode != importer.CodeInvalidGzip {
		t.Errorf("fake gzip: %+v", s)
	}
	if s := e.wait(t, e.upload(t, parser.FormatSARIF, []byte(`{"version": "1.0.0", "runs": []}`)).ID); s.ErrorCode != string(parser.CodeUnsupportedReport) {
		t.Errorf("SARIF 1.0: %+v", s)
	}
}

func TestProcessMissingReport(t *testing.T) {
	t.Parallel()
	e := setupStopped(t, importer.Limits{})
	// The file disappears before a worker reads it: the scan fails permanently
	// instead of being retried, and downloads report it as deleted.
	scan := e.upload(t, parser.FormatTrivy, []byte(`{"SchemaVersion": 2}`))
	var key string
	if err := e.db.QueryRowContext(t.Context(), "SELECT report_key FROM scans WHERE id = ?", scan.ID).Scan(&key); err != nil {
		t.Fatal(err)
	}
	if err := e.store.Delete(t.Context(), key); err != nil {
		t.Fatal(err)
	}
	e.runner.Start(t.Context())
	if got := e.wait(t, scan.ID); got.Status != importer.StatusFailed || got.ErrorCode != importer.CodeReportMissing {
		t.Errorf("missing report: %+v", got)
	}
	if _, _, err := e.svc.OpenReport(t.Context(), scan.ID); !errors.Is(err, importer.ErrReportDeleted) {
		t.Errorf("OpenReport() of a missing file = %v, want ErrReportDeleted", err)
	}
}

// TestDuplicateJobIsIgnored delivers the processing job of a finished scan again
// (at-least-once delivery): the scan is not processed twice.
func TestDuplicateJobIsIgnored(t *testing.T) {
	t.Parallel()
	e := setup(t, importer.Limits{})
	scan := e.wait(t, e.upload(t, parser.FormatTrivy, sample(t, "trivy-0.76.2-image-alpine.json")).ID)
	q := jobs.NewQueue(e.db)
	id, err := q.Enqueue(t.Context(), e.db, importer.JobProcessScan, map[string]int64{"scan_id": scan.ID}, jobs.EnqueueOptions{})
	if err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(10 * time.Second)
	for {
		info, err := q.Get(t.Context(), id)
		if err != nil {
			t.Fatal(err)
		}
		if info.State == jobs.StateSucceeded {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("duplicate job: %+v", info)
		}
		time.Sleep(20 * time.Millisecond)
	}
	again, _ := e.svc.Get(t.Context(), scan.ID)
	if !again.FinishedAt.Equal(scan.FinishedAt) || !again.StartedAt.Equal(scan.StartedAt) {
		t.Errorf("scan processed again: %+v -> %+v", scan, again)
	}
}

func TestUploadRejectsArchivedAndInvalidInput(t *testing.T) {
	t.Parallel()
	e := setup(t, importer.Limits{MaxUploadSize: 10})
	ctx := t.Context()

	if _, err := e.svc.PrepareUpload(ctx, importer.UploadRequest{Product: "nope", Format: parser.FormatTrivy}); !errors.Is(err, importer.ErrNotFound) {
		t.Errorf("unknown product: %v", err)
	}
	var ve *importer.ValidationError
	for _, req := range []importer.UploadRequest{
		{Product: "app", Format: "openvas"},
		{Product: "", Format: parser.FormatTrivy},
		{Product: "app", Format: parser.FormatTrivy, Target: importer.Target{AssetType: "repository"}},
		{Product: "app", Format: parser.FormatTrivy, Target: importer.Target{AssetType: "spaceship", Asset: "x"}},
		{Product: "app", Format: parser.FormatTrivy, Target: importer.Target{AssetType: "repository", Asset: "::::"}},
		{Product: "app", Format: parser.FormatTrivy, Target: importer.Target{VersionKind: catalog.VersionBranch}},
		{Product: "app", Format: parser.FormatTrivy, Target: importer.Target{Version: "has space"}},
		{Product: "app", Format: parser.FormatTrivy, Target: importer.Target{Version: "v1", VersionKind: "nightly"}},
	} {
		if _, err := e.svc.PrepareUpload(ctx, req); !errors.As(err, &ve) {
			t.Errorf("PrepareUpload(%+v) error = %v, want a validation error", req, err)
		}
	}

	// Products are found by slug (case-insensitive) and by ID.
	up, err := e.svc.PrepareUpload(ctx, importer.UploadRequest{Product: " APP ", Format: parser.FormatTrivy})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := up.Store(ctx, strings.NewReader("01234567890")); !errors.Is(err, importer.ErrTooLarge) {
		t.Errorf("Store() of 11 bytes with a limit of 10: %v", err)
	}

	// The product is archived between authorization and storing: nothing is kept.
	up, err = e.svc.PrepareUpload(ctx, importer.UploadRequest{Product: strconv.FormatInt(e.product.ID, 10), Format: parser.FormatTrivy})
	if err != nil {
		t.Fatal(err)
	}
	archived := true
	if _, err := e.catalog.UpdateProduct(ctx, e.product.ID, catalog.ProductPatch{Archived: &archived}); err != nil {
		t.Fatal(err)
	}
	var ce *importer.ConflictError
	if _, err := up.Store(ctx, strings.NewReader("{}")); !errors.As(err, &ce) || ce.Reason != importer.ReasonArchived {
		t.Errorf("Store() into an archived product: %v", err)
	}
	if _, err := e.svc.PrepareUpload(ctx, importer.UploadRequest{Product: "app", Format: parser.FormatTrivy}); !errors.As(err, &ce) {
		t.Errorf("PrepareUpload() for an archived product: %v", err)
	}
	page, err := e.svc.List(ctx, importer.ListOptions{})
	if err != nil || len(page.Items) != 0 {
		t.Errorf("scans after rejected uploads = %d, %v", len(page.Items), err)
	}
	// Rejected uploads leave nothing behind that would keep the product from being deleted.
	if err := e.catalog.DeleteProduct(ctx, e.product.ID); err != nil {
		t.Errorf("DeleteProduct() of a product without scans: %v", err)
	}
}

func TestProductWithScansCannotBeDeleted(t *testing.T) {
	t.Parallel()
	e := setup(t, importer.Limits{})
	e.wait(t, e.upload(t, parser.FormatTrivy, sample(t, "trivy-0.76.2-image-alpine.json")).ID)
	var ce *catalog.ConflictError
	if err := e.catalog.DeleteProduct(t.Context(), e.product.ID); !errors.As(err, &ce) || ce.Reason != catalog.ReasonNotEmpty {
		t.Errorf("DeleteProduct() with scans = %v, want not_empty", err)
	}
}

func TestListValidation(t *testing.T) {
	t.Parallel()
	e := setup(t, importer.Limits{})
	var ve *importer.ValidationError
	if _, err := e.svc.List(t.Context(), importer.ListOptions{Status: "done"}); !errors.As(err, &ve) {
		t.Errorf("unknown status: %v", err)
	}
	if _, err := e.svc.List(t.Context(), importer.ListOptions{Cursor: "%%%"}); !errors.As(err, &ve) {
		t.Errorf("bad cursor: %v", err)
	}
	if _, err := e.svc.Get(t.Context(), 999); !errors.Is(err, importer.ErrNotFound) {
		t.Errorf("Get(999) = %v", err)
	}
}
