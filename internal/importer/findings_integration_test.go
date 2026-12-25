//go:build integration

package importer_test

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"testing"
	"time"

	"github.com/synt0x-lab/triagex/internal/authz"
	"github.com/synt0x-lab/triagex/internal/catalog"
	"github.com/synt0x-lab/triagex/internal/finding"
	"github.com/synt0x-lab/triagex/internal/importer"
	"github.com/synt0x-lab/triagex/internal/importer/parser"
	"github.com/synt0x-lab/triagex/internal/platform/jobs"
)

var repoTarget = importer.Target{AssetType: catalog.AssetRepository, Asset: "https://github.com/acme/app"}

func (e *env) findings(t *testing.T, opts finding.ListOptions) []finding.Finding {
	t.Helper()
	svc := finding.NewService(finding.Options{DB: e.db, Authorizer: authz.System{}})
	opts.Limit = 200
	var all []finding.Finding
	for {
		page, err := svc.List(t.Context(), opts)
		if err != nil {
			t.Fatal(err)
		}
		all = append(all, page.Items...)
		if page.NextCursor == "" {
			return all
		}
		opts.Cursor = page.NextCursor
	}
}

func TestImportCreatesAssetAndReimports(t *testing.T) {
	t.Parallel()
	e := setup(t, importer.Limits{})
	report := sample(t, "trivy-0.76.2-image-alpine.json")

	first := e.wait(t, e.upload(t, parser.FormatTrivy, report).ID)
	if first.Status != importer.StatusSucceeded || first.Asset.ID == 0 || first.Asset.Type != catalog.AssetContainerImage ||
		first.Version.ID == 0 || !first.Stats.AssetCreated || first.Stats.Changes == nil {
		t.Fatalf("first scan = %+v", first)
	}
	c := first.Stats.Changes
	if c.New == 0 || c.New+c.Duplicates > first.Stats.Findings || c.Unchanged+c.Reopened+c.Mitigated != 0 {
		t.Errorf("first changes = %+v (findings %d)", c, first.Stats.Findings)
	}
	if got := e.findings(t, finding.ListOptions{AssetID: first.Asset.ID}); len(got) != c.New {
		t.Errorf("findings = %d, want %d", len(got), c.New)
	}
	// The scanned version became the asset's default version.
	asset, err := e.catalog.GetAsset(t.Context(), first.Asset.ID)
	if err != nil || asset.DefaultVersion.ID != first.Version.ID {
		t.Errorf("asset = %+v, %v; want default version %d", asset, err, first.Version.ID)
	}

	second := e.wait(t, e.upload(t, parser.FormatTrivy, report).ID)
	if second.Status != importer.StatusSucceeded || second.Asset.ID != first.Asset.ID || second.Version.ID != first.Version.ID ||
		second.Stats.AssetCreated || second.Stats.VersionCreated {
		t.Fatalf("second scan = %+v", second)
	}
	if got := *second.Stats.Changes; got != (finding.Counts{Unchanged: c.New, Duplicates: c.Duplicates}) {
		t.Errorf("second changes = %+v, want %d unchanged", got, c.New)
	}

	// Scans can be listed per asset and version.
	page, err := e.svc.List(t.Context(), importer.ListOptions{AssetID: first.Asset.ID, VersionID: first.Version.ID})
	if err != nil || len(page.Items) != 2 {
		t.Errorf("scans of the version = %d, %v", len(page.Items), err)
	}
}

func TestImportNamedAssetAndVersion(t *testing.T) {
	t.Parallel()
	e := setup(t, importer.Limits{})
	report := sample(t, "golangci-lint-2.15.0-gosec.sarif")

	feature := repoTarget
	feature.Version = "feature/login"
	scan := e.wait(t, e.uploadTo(t, feature, parser.FormatSARIF, report).ID)
	if scan.Status != importer.StatusSucceeded || scan.Asset.Type != catalog.AssetRepository ||
		scan.Version.Name != "feature/login" || !scan.Stats.AssetCreated || !scan.Stats.VersionCreated {
		t.Fatalf("scan = %+v", scan)
	}
	// A second version of the same asset is created next to the first one.
	main := e.wait(t, e.uploadTo(t, repoTarget, parser.FormatSARIF, report).ID)
	if main.Status != importer.StatusSucceeded || main.Asset.ID != scan.Asset.ID || main.Version.ID != scan.Version.ID {
		t.Errorf("scan without version = %+v; want the default version %d", main, scan.Version.ID)
	}
	release := repoTarget
	release.Version, release.VersionKind = "v1.0.0", catalog.VersionRelease
	rel := e.wait(t, e.uploadTo(t, release, parser.FormatSARIF, report).ID)
	if rel.Status != importer.StatusSucceeded || rel.Version.Name != "v1.0.0" || !rel.Stats.VersionCreated || rel.Stats.AssetCreated {
		t.Errorf("release scan = %+v", rel)
	}
	versions, err := e.catalog.ListVersions(t.Context(), scan.Asset.ID, catalog.VersionListOptions{IncludeArchived: true})
	if err != nil || len(versions.Items) != 2 {
		t.Errorf("versions = %+v, %v", versions.Items, err)
	}
}

func TestImportWithoutAutoCreate(t *testing.T) {
	t.Parallel()
	e := setup(t, importer.Limits{})
	ctx := t.Context()
	off := false
	if _, err := e.catalog.UpdateProduct(ctx, e.product.ID, catalog.ProductPatch{AutoCreateAssets: &off}); err != nil {
		t.Fatal(err)
	}

	// Named on upload: rejected at once.
	var ce *importer.ConflictError
	_, err := e.svc.PrepareUpload(ctx, importer.UploadRequest{Product: "app", Format: parser.FormatSARIF, Target: repoTarget})
	if !errors.As(err, &ce) || ce.Reason != importer.ReasonAssetNotFound {
		t.Errorf("upload to an unknown asset = %v, want asset_not_found", err)
	}
	// Found in the report: the scan fails.
	scan := e.wait(t, e.upload(t, parser.FormatTrivy, sample(t, "trivy-0.76.2-image-alpine.json")).ID)
	if scan.Status != importer.StatusFailed || scan.ErrorCode != importer.CodeAssetNotFound {
		t.Errorf("scan = %+v", scan)
	}

	// Existing assets still receive scans.
	if _, err := e.catalog.CreateAsset(ctx, catalog.AssetInput{
		ProductID: e.product.ID, Type: repoTarget.AssetType, Identifier: repoTarget.Asset,
	}); err != nil {
		t.Fatal(err)
	}
	ok := e.wait(t, e.uploadTo(t, repoTarget, parser.FormatSARIF, sample(t, "golangci-lint-2.15.0-gosec.sarif")).ID)
	if ok.Status != importer.StatusSucceeded || ok.Stats.AssetCreated {
		t.Errorf("scan of an existing asset = %+v", ok)
	}
	// New versions are still created.
	dev := repoTarget
	dev.Version = "dev"
	if s := e.wait(t, e.uploadTo(t, dev, parser.FormatSARIF, sample(t, "golangci-lint-2.15.0-gosec.sarif")).ID); s.Status != importer.StatusSucceeded || !s.Stats.VersionCreated {
		t.Errorf("scan of a new version = %+v", s)
	}
}

func TestImportReactivatesArchivedVersion(t *testing.T) {
	t.Parallel()
	e := setup(t, importer.Limits{})
	ctx := t.Context()
	asset, err := e.catalog.CreateAsset(ctx, catalog.AssetInput{
		ProductID: e.product.ID, Type: repoTarget.AssetType, Identifier: repoTarget.Asset,
	})
	if err != nil {
		t.Fatal(err)
	}
	old, err := e.catalog.CreateVersion(ctx, asset.ID, catalog.VersionInput{Name: "old"})
	if err != nil {
		t.Fatal(err)
	}
	archivedState := catalog.VersionArchived
	if _, err := e.catalog.UpdateVersion(ctx, old.ID, catalog.VersionPatch{State: &archivedState}); err != nil {
		t.Fatal(err)
	}
	target := repoTarget
	target.Version = "old"
	s := e.wait(t, e.uploadTo(t, target, parser.FormatSARIF, sample(t, "golangci-lint-2.15.0-gosec.sarif")).ID)
	if s.Status != importer.StatusSucceeded || s.Version.ID != old.ID || !s.Stats.VersionReactivated || s.Stats.VersionCreated {
		t.Errorf("scan of an archived version = %+v", s)
	}
	if v, err := e.catalog.GetVersion(ctx, old.ID); err != nil || v.State != catalog.VersionActive {
		t.Errorf("version after the scan = %+v, %v; want active", v, err)
	}
}

func TestImportIntoArchivedAsset(t *testing.T) {
	t.Parallel()
	e := setupStopped(t, importer.Limits{})
	ctx := t.Context()
	asset, err := e.catalog.CreateAsset(ctx, catalog.AssetInput{
		ProductID: e.product.ID, Type: repoTarget.AssetType, Identifier: repoTarget.Asset,
	})
	if err != nil {
		t.Fatal(err)
	}
	// The asset is archived after the upload was accepted.
	scan := e.uploadTo(t, repoTarget, parser.FormatSARIF, sample(t, "golangci-lint-2.15.0-gosec.sarif"))
	archived := true
	if _, err := e.catalog.UpdateAsset(ctx, asset.ID, catalog.AssetPatch{Archived: &archived}); err != nil {
		t.Fatal(err)
	}
	e.runner.Start(ctx)
	if s := e.wait(t, scan.ID); s.Status != importer.StatusFailed || s.ErrorCode != importer.CodeAssetArchived {
		t.Errorf("scan of an asset archived meanwhile = %+v", s)
	}
	// Uploads naming an archived asset are rejected at once.
	var ce *importer.ConflictError
	if _, err := e.svc.PrepareUpload(ctx, importer.UploadRequest{Product: "app", Format: parser.FormatSARIF, Target: repoTarget}); !errors.As(err, &ce) || ce.Reason != importer.ReasonArchived {
		t.Errorf("upload to an archived asset = %v, want archived", err)
	}
}

// TestImportSupersededScan applies a scan after a later upload of the same scope:
// it is recorded as superseded and changes no finding.
func TestImportSupersededScan(t *testing.T) {
	t.Parallel()
	e := setupStopped(t, importer.Limits{})
	ctx := t.Context()
	report := sample(t, "golangci-lint-2.15.0-gosec.sarif")
	older := e.uploadTo(t, repoTarget, parser.FormatSARIF, []byte(`{"version": "2.1.0", "runs": [{"tool": {"driver": {"name": "golangci-lint"}}, "results": []}]}`))
	newer := e.uploadTo(t, repoTarget, parser.FormatSARIF, report)
	// The older upload's job runs last, however long the uploads took.
	if _, err := e.db.ExecContext(ctx, `UPDATE jobs o JOIN jobs n ON JSON_EXTRACT(n.payload, '$.scan_id') = ?
		SET o.run_at = n.run_at + INTERVAL 1 SECOND WHERE JSON_EXTRACT(o.payload, '$.scan_id') = ?`, newer.ID, older.ID); err != nil {
		t.Fatal(err)
	}
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	runner := jobs.NewRunner(jobs.NewQueue(e.db), jobs.Config{
		Workers: 1, PollInterval: 20 * time.Millisecond, Lease: time.Minute, Logger: logger,
	}, e.svc.JobHandlers())
	runner.Start(ctx)
	t.Cleanup(func() {
		stopCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = runner.Stop(stopCtx)
	})

	applied := e.wait(t, newer.ID)
	if applied.Status != importer.StatusSucceeded || applied.Stats.Changes == nil || applied.Stats.Changes.New == 0 {
		t.Fatalf("newer scan = %+v", applied)
	}
	superseded := e.wait(t, older.ID)
	if superseded.Status != importer.StatusSuperseded || superseded.Stats.Changes != nil ||
		superseded.Asset.ID != applied.Asset.ID || superseded.Version.ID != applied.Version.ID {
		t.Fatalf("older scan = %+v", superseded)
	}
	// The empty older report would have mitigated everything.
	if open := e.findings(t, finding.ListOptions{Status: finding.StatusOpen}); len(open) != applied.Stats.Changes.New {
		t.Errorf("open findings = %d, want %d", len(open), applied.Stats.Changes.New)
	}
}

func TestReportRetention(t *testing.T) {
	t.Parallel()
	e := setup(t, importer.Limits{ReportRetention: 90 * 24 * time.Hour})
	ctx := t.Context()
	report := sample(t, "golangci-lint-2.15.0-gosec.sarif")
	replaced := e.wait(t, e.uploadTo(t, repoTarget, parser.FormatSARIF, report).ID)
	latest := e.wait(t, e.uploadTo(t, repoTarget, parser.FormatSARIF, report).ID)
	failed := e.wait(t, e.upload(t, parser.FormatSARIF, []byte(`{"version": "1.0.0", "runs": []}`)).ID)
	recent := e.wait(t, e.upload(t, parser.FormatSARIF, []byte(`{"version": "1.0.0"}`)).ID)
	for _, s := range []importer.Scan{replaced, latest, failed} {
		if _, err := e.db.ExecContext(ctx, "UPDATE scans SET uploaded_at = uploaded_at - INTERVAL 100 DAY WHERE id = ?", s.ID); err != nil {
			t.Fatal(err)
		}
	}

	run := e.svc.JobHandlers()[importer.JobReportRetention].Run
	if err := run(ctx, jobs.Job{}); err != nil {
		t.Fatal(err)
	}
	for _, tt := range []struct {
		scan    importer.Scan
		deleted bool
	}{{replaced, true}, {latest, false}, {failed, true}, {recent, false}} {
		got, err := e.svc.Get(ctx, tt.scan.ID)
		if err != nil {
			t.Fatal(err)
		}
		if got.Report.DeletedAt.IsZero() == tt.deleted {
			t.Errorf("scan %d: report deleted at %v, want deleted = %v", got.ID, got.Report.DeletedAt, tt.deleted)
		}
		_, rc, err := e.svc.OpenReport(ctx, tt.scan.ID)
		if tt.deleted != errors.Is(err, importer.ErrReportDeleted) {
			t.Errorf("OpenReport(%d) = %v, want deleted = %v", tt.scan.ID, err, tt.deleted)
		}
		if rc != nil {
			_ = rc.Close()
		}
	}
	// A second run finds nothing more to do.
	if err := run(ctx, jobs.Job{}); err != nil {
		t.Fatal(err)
	}
}

// containsSecrets formats Report.ContainsSecrets for messages and comparisons.
func containsSecrets(s importer.Scan) string {
	if s.Report.ContainsSecrets == nil {
		return "unknown"
	}
	return fmt.Sprint(*s.Report.ContainsSecrets)
}

// TestReportSecrets covers what processing records about secrets in reports and
// where the secrets end up.
func TestReportSecrets(t *testing.T) {
	t.Parallel()
	e := setup(t, importer.Limits{})
	ctx := t.Context()
	gitleaks := sample(t, "gitleaks-8.30.1.sarif")

	// A real gitleaks report: five secrets, none of them stored.
	scan := e.wait(t, e.uploadTo(t, repoTarget, parser.FormatSARIF, gitleaks).ID)
	if scan.Status != importer.StatusSucceeded || containsSecrets(scan) != "true" || scan.Stats.ByKind[parser.KindSecret] != 5 ||
		!scan.Report.Sensitive() {
		t.Fatalf("gitleaks scan = %+v (secrets %s)", scan, containsSecrets(scan))
	}
	var sources, leaking int
	err := e.db.QueryRowContext(ctx, `SELECT COUNT(*),
		COALESCE(SUM(kind <> 'secret' OR JSON_SEARCH(details, 'one', '%REDACTED-SECRET%') IS NOT NULL
		             OR JSON_SEARCH(details, 'one', '%redacted@example.com%') IS NOT NULL), 0)
		FROM finding_sources WHERE last_scan_id = ?`, scan.ID).Scan(&sources, &leaking)
	if err != nil || sources != 5 || leaking != 0 {
		t.Errorf("finding sources = %d, leaking = %d, %v; want 5 secrets without snippets", sources, leaking, err)
	}

	// The other states: no secrets, a skipped (suppressed) secret, unknown (failed
	// before the report was read), and secrets seen before processing failed.
	clean := e.wait(t, e.uploadTo(t, repoTarget, parser.FormatSARIF, sample(t, "golangci-lint-2.15.0-gosec.sarif")).ID)
	suppressed := e.wait(t, e.uploadTo(t, repoTarget, parser.FormatSARIF, []byte(`{"version": "2.1.0", "runs": [{
		"tool": {"driver": {"name": "gitleaks"}},
		"results": [{"ruleId": "aws-access-token", "message": {"text": "m"}, "suppressions": [{"kind": "external"}]}]}]}`)).ID)
	invalid := e.wait(t, e.upload(t, parser.FormatSARIF, []byte(`{"version": "2.1.0", "runs": [ {"x"`)).ID)
	tooMany := setup(t, importer.Limits{MaxFindingsPerScan: 2})
	failedLate := tooMany.wait(t, tooMany.uploadTo(t, repoTarget, parser.FormatSARIF, gitleaks).ID)
	for _, tt := range []struct {
		name   string
		scan   importer.Scan
		status importer.Status
		want   string
	}{
		{"clean", clean, importer.StatusSucceeded, "false"},
		{"suppressed secret", suppressed, importer.StatusSucceeded, "true"},
		{"invalid", invalid, importer.StatusFailed, "unknown"},
		{"too many findings", failedLate, importer.StatusFailed, "true"},
	} {
		if tt.scan.Status != tt.status || containsSecrets(tt.scan) != tt.want || tt.scan.Report.Sensitive() == (tt.want == "false") {
			t.Errorf("%s: status %s, secrets %s; want %s, %s", tt.name, tt.scan.Status, containsSecrets(tt.scan), tt.status, tt.want)
		}
	}
	if suppressed.Stats.Findings != 0 {
		t.Errorf("suppressed secret became a finding: %+v", suppressed.Stats)
	}
}

// TestSecretReportRetention: reports with secrets are deleted after the shorter
// secret retention, even the last applied report of a scope; other reports follow
// the normal retention.
func TestSecretReportRetention(t *testing.T) {
	t.Parallel()
	e := setup(t, importer.Limits{ReportRetention: 90 * 24 * time.Hour, SecretReportRetention: 7 * 24 * time.Hour})
	ctx := t.Context()
	gitleaks := sample(t, "gitleaks-8.30.1.sarif")
	other := importer.Target{AssetType: catalog.AssetRepository, Asset: "https://github.com/acme/other"}

	oldSecrets := e.wait(t, e.uploadTo(t, other, parser.FormatSARIF, gitleaks).ID) // last applied of its scope
	oldClean := e.wait(t, e.uploadTo(t, repoTarget, parser.FormatSARIF, sample(t, "golangci-lint-2.15.0-gosec.sarif")).ID)
	oldUnknown := e.wait(t, e.upload(t, parser.FormatSARIF, []byte(`{"version": "2.1.0", "runs": [ {"x"`)).ID)
	newSecrets := e.wait(t, e.uploadTo(t, repoTarget, parser.FormatSARIF, gitleaks).ID)
	for _, s := range []importer.Scan{oldSecrets, oldClean, oldUnknown} {
		if _, err := e.db.ExecContext(ctx, "UPDATE scans SET uploaded_at = uploaded_at - INTERVAL 8 DAY WHERE id = ?", s.ID); err != nil {
			t.Fatal(err)
		}
	}
	// One day short of the retention is kept.
	if _, err := e.db.ExecContext(ctx, "UPDATE scans SET uploaded_at = uploaded_at - INTERVAL 6 DAY WHERE id = ?", newSecrets.ID); err != nil {
		t.Fatal(err)
	}

	run := e.svc.JobHandlers()[importer.JobReportRetention].Run
	for range 2 { // the second run finds nothing more to do
		if err := run(ctx, jobs.Job{}); err != nil {
			t.Fatal(err)
		}
	}
	for _, tt := range []struct {
		name   string
		scan   importer.Scan
		reason importer.DeletionReason
	}{
		{"old with secrets", oldSecrets, importer.DeletedBySecretRetention},
		{"old without secrets", oldClean, ""},
		{"old of unknown content", oldUnknown, ""},
		{"recent with secrets", newSecrets, ""},
	} {
		got, err := e.svc.Get(ctx, tt.scan.ID)
		if err != nil {
			t.Fatal(err)
		}
		if got.Report.DeletedReason != tt.reason || got.Report.DeletedAt.IsZero() != (tt.reason == "") {
			t.Errorf("%s: deleted %v (%q), want %q", tt.name, got.Report.DeletedAt, got.Report.DeletedReason, tt.reason)
		}
		// The findings and counts stay.
		if tt.reason != "" && (got.Stats.Findings != tt.scan.Stats.Findings || containsSecrets(got) != "true") {
			t.Errorf("%s: stats or flag changed: %+v", tt.name, got)
		}
	}
	if n := len(e.findings(t, finding.ListOptions{})); n == 0 {
		t.Error("findings were deleted with the report")
	}
}
