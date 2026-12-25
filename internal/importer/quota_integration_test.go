//go:build integration

package importer_test

import (
	"bytes"
	"context"
	"database/sql"
	"errors"
	"io"
	"os"
	"path/filepath"
	"testing"

	"github.com/synt0x-lab/triagex/internal/auth"
	"github.com/synt0x-lab/triagex/internal/catalog"
	"github.com/synt0x-lab/triagex/internal/importer"
	"github.com/synt0x-lab/triagex/internal/importer/parser"
)

// Quotas of uploads. The job runner is not started: queued scans stay
// queued, and the reports are never parsed.

func (e *env) prepare(ctx context.Context, t *testing.T) (*importer.Upload, error) {
	t.Helper()
	return e.svc.PrepareUpload(ctx, importer.UploadRequest{Product: "app", Format: parser.FormatTrivy, CloseMissing: new(false)})
}

func (e *env) count(t *testing.T, query string) int {
	t.Helper()
	var n int
	if err := e.db.QueryRowContext(t.Context(), query).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}

// storedFiles counts the report files in storage.
func (e *env) storedFiles(t *testing.T, root string) int {
	t.Helper()
	n := 0
	err := filepath.WalkDir(root, func(_ string, d os.DirEntry, err error) error {
		if err == nil && !d.IsDir() {
			n++
		}
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	return n
}

// countingReader counts the bytes read from r.
type countingReader struct {
	r io.Reader
	n int64
}

func (c *countingReader) Read(p []byte) (int, error) {
	n, err := c.r.Read(p)
	c.n += int64(n)
	return n, err
}

// testQuota is the default product quota of the quota tests, in bytes.
const testQuota = 100

func wantQuotaError(t *testing.T, what string, err error, used int64) {
	t.Helper()
	var qe *importer.QuotaError
	if !errors.As(err, &qe) || qe.Used != used || qe.Quota != testQuota {
		t.Errorf("%s: error = %v, want a quota error with %d of %d bytes used", what, err, used, testQuota)
	}
}

// attachFile inserts a stored attachment of size bytes on a new finding of a product.
func attachFile(t *testing.T, db *sql.DB, productID, size int64) {
	t.Helper()
	insert := func(query string, args ...any) int64 {
		t.Helper()
		res, err := db.ExecContext(t.Context(), query, args...)
		if err != nil {
			t.Fatal(err)
		}
		id, err := res.LastInsertId()
		if err != nil {
			t.Fatal(err)
		}
		return id
	}
	uploader := insert("INSERT INTO users (username, display_name, kind) VALUES ('uploader', 'Uploader', 'human')")
	asset := insert("INSERT INTO assets (product_id, type, name, identity_key) VALUES (?, 'repository', 'attached', 'attached')", productID)
	finding := insert("INSERT INTO findings (product_id, asset_id, dedup_key, kind, title, severity, severity_source, first_seen_at, last_seen_at) "+
		"VALUES (?, ?, UNHEX(SHA2('f', 256)), 'weakness', 'Finding', 'low', 'parser', NOW(6), NOW(6))", productID, asset)
	insert("INSERT INTO attachments (finding_id, product_id, uploaded_by, file_name, kind, media_type, size, sha256, storage_key, created_at) "+
		"VALUES (?, ?, ?, 'a.txt', 'text', 'text/plain', ?, UNHEX(SHA2('x', 256)), 'attachments/a', NOW(6))", finding, productID, uploader, size)
}

// removeAttachments removes the attachments of a product and their files.
func removeAttachments(t *testing.T, db *sql.DB, productID int64) {
	t.Helper()
	if _, err := db.ExecContext(t.Context(), "UPDATE attachments SET storage_key = NULL, removal = 'deleted', removed_at = NOW(6) WHERE product_id = ?", productID); err != nil {
		t.Fatal(err)
	}
}

func TestProductReportQuota(t *testing.T) {
	t.Parallel()
	root := t.TempDir()
	e := setupStoppedIn(t, root, importer.Limits{ProductQuota: testQuota})
	ctx := t.Context()
	report := func(n int) *bytes.Reader { return bytes.NewReader(bytes.Repeat([]byte("x"), n)) }

	up, err := e.prepare(ctx, t)
	if err != nil {
		t.Fatal(err)
	}
	first, err := up.Store(ctx, report(60))
	if err != nil {
		t.Fatal(err)
	}

	// The file exceeds the rest of the quota: aborted while streaming (not only when
	// the scan is recorded), nothing kept.
	up, err = e.prepare(ctx, t)
	if err != nil {
		t.Fatal(err)
	}
	big := &countingReader{r: report(8 << 20)}
	_, err = up.Store(ctx, big)
	wantQuotaError(t, "8 MiB into 40 bytes", err, 60)
	if big.n > 1<<20 {
		t.Errorf("read %d bytes of a report beyond the quota, want the upload aborted early", big.n)
	}
	if up, err = e.prepare(ctx, t); err != nil {
		t.Fatal(err)
	}
	_, err = up.Store(ctx, report(41))
	wantQuotaError(t, "41 bytes into 40", err, 60)
	if n := e.count(t, "SELECT COUNT(*) FROM scans"); n != 1 || e.storedFiles(t, root) != 1 {
		t.Errorf("after the refused upload: %d scans, %d files; want 1 and 1", n, e.storedFiles(t, root))
	}

	// Exactly the rest fits; then the quota is reached before the first byte.
	if up, err = e.prepare(ctx, t); err != nil {
		t.Fatal(err)
	}
	if _, err := up.Store(ctx, report(40)); err != nil {
		t.Fatalf("Store() of the last 40 bytes = %v", err)
	}
	_, err = e.prepare(ctx, t)
	wantQuotaError(t, "full quota", err, 100)

	// Retention frees the quota: deleted reports do not count.
	if _, err := e.db.ExecContext(ctx, "UPDATE scans SET report_deleted_at = NOW(6), report_deleted_reason = 'retention' WHERE id = ?", first.ID); err != nil {
		t.Fatal(err)
	}
	if up, err = e.prepare(ctx, t); err != nil {
		t.Fatalf("PrepareUpload() after retention = %v", err)
	}
	up.Release(ctx)

	// Attachments use the same quota as long as their files exist.
	attachFile(t, e.db, e.product.ID, 60)
	_, err = e.prepare(ctx, t)
	wantQuotaError(t, "quota filled by an attachment", err, 100)
	removeAttachments(t, e.db, e.product.ID)
	if up, err = e.prepare(ctx, t); err != nil {
		t.Fatalf("PrepareUpload() after the attachment was removed = %v", err)
	}
	up.Release(ctx)

	// The product's own quota replaces the default.
	override := catalog.MinReportQuota
	if _, err := e.catalog.UpdateProduct(ctx, e.product.ID, catalog.ProductPatch{ReportQuota: &override}); err != nil {
		t.Fatal(err)
	}
	if up, err = e.prepare(ctx, t); err != nil {
		t.Fatal(err)
	}
	if _, err := up.Store(ctx, report(1000)); err != nil {
		t.Errorf("Store() under the product's own quota = %v", err)
	}
}

// TestProductReportQuotaAtCommit: two uploads prepared against the same free space
// both stream; the second is refused when its scan would be recorded.
func TestProductReportQuotaAtCommit(t *testing.T) {
	t.Parallel()
	root := t.TempDir()
	e := setupStoppedIn(t, root, importer.Limits{ProductQuota: testQuota})
	ctx := t.Context()

	a, err := e.prepare(ctx, t)
	if err != nil {
		t.Fatal(err)
	}
	b, err := e.prepare(ctx, t)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := a.Store(ctx, bytes.NewReader(bytes.Repeat([]byte("a"), 70))); err != nil {
		t.Fatal(err)
	}
	_, err = b.Store(ctx, bytes.NewReader(bytes.Repeat([]byte("b"), 70)))
	wantQuotaError(t, "second upload at commit", err, 70)
	if n := e.count(t, "SELECT COUNT(*) FROM scans"); n != 1 || e.storedFiles(t, root) != 1 {
		t.Errorf("after the refused upload: %d scans, %d files; want 1 and 1", n, e.storedFiles(t, root))
	}
}

func TestQueuedScansLimit(t *testing.T) {
	t.Parallel()
	e := setupStopped(t, importer.Limits{MaxQueuedScans: 2})
	ctx := t.Context()
	wantQueueFull := func(what string, err error) {
		t.Helper()
		var le *importer.LimitError
		if !errors.As(err, &le) || le.Reason != importer.ReasonQueueFull || le.RetryAfter <= 0 {
			t.Errorf("%s: error = %v, want queue_full with Retry-After", what, err)
		}
	}

	e.upload(t, parser.FormatTrivy, []byte(`{}`))
	// Two uploads prepared with one queued scan: the second is refused at commit.
	a, err := e.prepare(ctx, t)
	if err != nil {
		t.Fatal(err)
	}
	b, err := e.prepare(ctx, t)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := a.Store(ctx, bytes.NewReader([]byte(`{}`))); err != nil {
		t.Fatal(err)
	}
	_, err = b.Store(ctx, bytes.NewReader([]byte(`{}`)))
	wantQueueFull("at commit", err)
	_, err = e.prepare(ctx, t)
	wantQueueFull("before the file", err)

	// Finished scans do not count; other products have their own queue.
	if _, err := e.db.ExecContext(ctx, "UPDATE scans SET status = 'failed', error_code = 'processing_failed', finished_at = NOW(6) ORDER BY id LIMIT 1"); err != nil {
		t.Fatal(err)
	}
	up, err := e.prepare(ctx, t)
	if err != nil {
		t.Fatalf("PrepareUpload() after a scan finished = %v", err)
	}
	up.Release(ctx)
	other, err := e.catalog.CreateProduct(ctx, catalog.ProductInput{TeamID: e.product.Team.ID, Slug: "other", Name: "Other"})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := e.svc.PrepareUpload(ctx, importer.UploadRequest{Product: other.Slug, Format: parser.FormatTrivy}); err != nil {
		t.Errorf("PrepareUpload() for another product = %v", err)
	}
}

func TestConcurrentUploadsPerAccount(t *testing.T) {
	t.Parallel()
	e := setupStopped(t, importer.Limits{MaxConcurrentUploads: 2})
	person := func(name string) context.Context {
		res, err := e.db.ExecContext(t.Context(), "INSERT INTO users (username, display_name) VALUES (?, ?)", name, name)
		if err != nil {
			t.Fatal(err)
		}
		id, _ := res.LastInsertId()
		return auth.WithPrincipal(t.Context(), auth.Principal{UserID: id, Username: name})
	}
	alice, bob := person("alice"), person("bob")
	wantTooMany := func(what string, err error) {
		t.Helper()
		var le *importer.LimitError
		if !errors.As(err, &le) || le.Reason != importer.ReasonTooManyUploads || le.RetryAfter <= 0 {
			t.Errorf("%s: error = %v, want too_many_uploads with Retry-After", what, err)
		}
	}

	first, err := e.prepare(alice, t)
	if err != nil {
		t.Fatal(err)
	}
	second, err := e.prepare(alice, t)
	if err != nil {
		t.Fatal(err)
	}
	_, err = e.prepare(alice, t)
	wantTooMany("third upload", err)
	// Accounts are counted separately.
	other, err := e.prepare(bob, t)
	if err != nil {
		t.Errorf("another account's upload = %v", err)
	}

	// A finished upload frees its slot, a failed one too, and so does Release.
	if _, err := first.Store(alice, bytes.NewReader([]byte(`{}`))); err != nil {
		t.Fatal(err)
	}
	third, err := e.prepare(alice, t)
	if err != nil {
		t.Fatalf("upload after one finished = %v", err)
	}
	if _, err := second.Store(alice, bytes.NewReader(nil)); err == nil {
		t.Fatal("Store() of an empty file succeeded")
	}
	third.Release(alice)
	third.Release(alice) // twice is harmless
	other.Release(bob)
	if n := e.count(t, "SELECT COUNT(*) FROM upload_slots"); n != 0 {
		t.Errorf("%d upload slots left, want none", n)
	}

	// Slots of uploads that never ended (a crashed server) expire.
	a, err := e.prepare(alice, t)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := e.prepare(alice, t); err != nil {
		t.Fatal(err)
	}
	if _, err := e.db.ExecContext(t.Context(), "UPDATE upload_slots SET expires_at = NOW(6) - INTERVAL 1 SECOND WHERE id <> (SELECT id FROM (SELECT MIN(id) AS id FROM upload_slots) m)"); err != nil {
		t.Fatal(err)
	}
	if _, err := e.prepare(alice, t); err != nil {
		t.Errorf("upload after a slot expired = %v", err)
	}
	if n := e.count(t, "SELECT COUNT(*) FROM upload_slots WHERE expires_at < NOW(6)"); n != 0 {
		t.Errorf("%d expired slots kept, want them removed", n)
	}
	a.Release(alice)
}

// TestImportCatalogLimits: an import that would create an asset or version beyond
// the catalog limits fails with limit_reached; existing targets still import.
func TestImportCatalogLimits(t *testing.T) {
	t.Parallel()
	e := setupWithCatalog(t, catalog.Limits{MaxAssetsPerProduct: 1, MaxActiveVersionsPerAsset: 2})
	report := sample(t, "osv-scanner-2.7.1.sarif")
	repo := func(url, version string) importer.Target {
		return importer.Target{AssetType: catalog.AssetRepository, Asset: url, Version: version}
	}

	// The first asset (with its default version "main"), and a second version.
	for _, target := range []importer.Target{repo("https://github.com/acme/app", ""), repo("https://github.com/acme/app", "dev")} {
		if s := e.wait(t, e.uploadTo(t, target, parser.FormatSARIF, report).ID); s.Status != importer.StatusSucceeded {
			t.Fatalf("import into %+v: %+v", target, s)
		}
	}
	for name, target := range map[string]importer.Target{
		"second asset":  repo("https://github.com/acme/other", ""),
		"third version": repo("https://github.com/acme/app", "feature"),
	} {
		if s := e.wait(t, e.uploadTo(t, target, parser.FormatSARIF, report).ID); s.Status != importer.StatusFailed || s.ErrorCode != importer.CodeLimitReached {
			t.Errorf("%s: scan %s %q, want failed limit_reached", name, s.Status, s.ErrorCode)
		}
	}
	// Existing versions are not limited.
	if s := e.wait(t, e.uploadTo(t, repo("https://github.com/acme/app", "dev"), parser.FormatSARIF, report).ID); s.Status != importer.StatusSucceeded {
		t.Errorf("import into an existing version: %+v", s)
	}
	// Reactivating an archived version counts like creating one: archive "dev", add
	// "feature" by hand, and an import of "dev" fails.
	asset, err := e.catalog.ListAssets(t.Context(), catalog.AssetListOptions{ProductID: e.product.ID})
	if err != nil || len(asset.Items) != 1 {
		t.Fatalf("assets = %+v, %v", asset.Items, err)
	}
	versions, err := e.catalog.ListVersions(t.Context(), asset.Items[0].ID, catalog.VersionListOptions{Query: "dev"})
	if err != nil || len(versions.Items) != 1 {
		t.Fatalf("versions = %+v, %v", versions.Items, err)
	}
	archived := catalog.VersionArchived
	if _, err := e.catalog.UpdateVersion(t.Context(), versions.Items[0].ID, catalog.VersionPatch{State: &archived}); err != nil {
		t.Fatal(err)
	}
	if _, err := e.catalog.CreateVersion(t.Context(), asset.Items[0].ID, catalog.VersionInput{Name: "feature"}); err != nil {
		t.Fatal(err)
	}
	if s := e.wait(t, e.uploadTo(t, repo("https://github.com/acme/app", "dev"), parser.FormatSARIF, report).ID); s.Status != importer.StatusFailed || s.ErrorCode != importer.CodeLimitReached {
		t.Errorf("import into an archived version at the limit: scan %s %q, want failed limit_reached", s.Status, s.ErrorCode)
	}
}
