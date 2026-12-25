//go:build integration

package catalog_test

import (
	"context"
	"database/sql"
	"errors"
	"strings"
	"sync"
	"testing"

	"github.com/synt0x-lab/triagex/internal/audit"
	"github.com/synt0x-lab/triagex/internal/authz"
	"github.com/synt0x-lab/triagex/internal/catalog"
)

// Catalog limits and report quotas.

func TestAssetLimit(t *testing.T) {
	t.Parallel()
	e := newEnvWith(t, catalog.Limits{MaxAssetsPerProduct: 2})
	p := e.product(t, e.team(t, "team", "Team").ID, "app", "App")
	other := e.product(t, p.Team.ID, "other", "Other")

	e.asset(t, p.ID, catalog.AssetRepository, "https://github.com/acme/one")
	archived := e.asset(t, p.ID, catalog.AssetRepository, "https://github.com/acme/two")
	if _, err := e.svc.UpdateAsset(e.ctx, archived.ID, catalog.AssetPatch{Archived: ptr(true)}); err != nil {
		t.Fatal(err)
	}
	// Archived assets count: they keep their findings and scans.
	_, err := e.svc.CreateAsset(e.ctx, catalog.AssetInput{ProductID: p.ID, Type: catalog.AssetHost, Identifier: "db1.example.com"})
	wantConflict(t, err, catalog.ReasonLimitReached)
	// Restoring is not creating.
	if _, err := e.svc.UpdateAsset(e.ctx, archived.ID, catalog.AssetPatch{Archived: ptr(false)}); err != nil {
		t.Errorf("restoring an asset at the limit = %v", err)
	}
	// Other products have their own limit; deleting frees a place.
	e.asset(t, other.ID, catalog.AssetHost, "db1.example.com")
	if err := e.svc.DeleteAsset(e.ctx, archived.ID); err != nil {
		t.Fatal(err)
	}
	e.asset(t, p.ID, catalog.AssetHost, "db1.example.com")
}

// TestAssetLimitConcurrent: concurrent creations never exceed the limit.
func TestAssetLimitConcurrent(t *testing.T) {
	t.Parallel()
	e := newEnvWith(t, catalog.Limits{MaxAssetsPerProduct: 3})
	p := e.product(t, e.team(t, "team", "Team").ID, "app", "App")
	var wg sync.WaitGroup
	for i := range 8 {
		wg.Go(func() {
			_, err := e.svc.CreateAsset(e.ctx, catalog.AssetInput{
				ProductID: p.ID, Type: catalog.AssetHost, Identifier: "host" + string(rune('a'+i)) + ".example.com",
			})
			var ce *catalog.ConflictError
			if err != nil && (!errors.As(err, &ce) || ce.Reason != catalog.ReasonLimitReached) {
				t.Errorf("CreateAsset() = %v", err)
			}
		})
	}
	wg.Wait()
	page, err := e.svc.ListAssets(e.ctx, catalog.AssetListOptions{ProductID: p.ID})
	if err != nil || len(page.Items) != 3 {
		t.Errorf("assets after concurrent creation = %d, %v; want 3", len(page.Items), err)
	}
}

func TestActiveVersionLimit(t *testing.T) {
	t.Parallel()
	e := newEnvWith(t, catalog.Limits{MaxActiveVersionsPerAsset: 2})
	p := e.product(t, e.team(t, "team", "Team").ID, "app", "App")
	a := e.asset(t, p.ID, catalog.AssetRepository, "https://github.com/acme/app") // main

	dev, err := e.svc.CreateVersion(e.ctx, a.ID, catalog.VersionInput{Name: "dev"})
	if err != nil {
		t.Fatal(err)
	}
	_, err = e.svc.CreateVersion(e.ctx, a.ID, catalog.VersionInput{Name: "feature"})
	wantConflict(t, err, catalog.ReasonLimitReached)
	// Archived versions do not count, and may be created at the limit.
	if _, err := e.svc.CreateVersion(e.ctx, a.ID, catalog.VersionInput{Name: "old", State: catalog.VersionArchived}); err != nil {
		t.Errorf("creating an archived version at the limit = %v", err)
	}
	// End of life still counts: it is not archived.
	if _, err := e.svc.UpdateVersion(e.ctx, dev.ID, catalog.VersionPatch{State: ptr(catalog.VersionEndOfLife)}); err != nil {
		t.Fatal(err)
	}
	_, err = e.svc.CreateVersion(e.ctx, a.ID, catalog.VersionInput{Name: "feature"})
	wantConflict(t, err, catalog.ReasonLimitReached)

	// Archiving frees a place; restoring takes it again.
	if _, err := e.svc.UpdateVersion(e.ctx, dev.ID, catalog.VersionPatch{State: ptr(catalog.VersionArchived)}); err != nil {
		t.Fatal(err)
	}
	if _, err := e.svc.CreateVersion(e.ctx, a.ID, catalog.VersionInput{Name: "feature"}); err != nil {
		t.Fatalf("creating a version after archiving one = %v", err)
	}
	_, err = e.svc.UpdateVersion(e.ctx, dev.ID, catalog.VersionPatch{State: ptr(catalog.VersionActive)})
	wantConflict(t, err, catalog.ReasonLimitReached)
	// Changing an archived version's kind is not restoring it.
	if _, err := e.svc.UpdateVersion(e.ctx, dev.ID, catalog.VersionPatch{Kind: ptr(catalog.VersionRelease)}); err != nil {
		t.Errorf("changing the kind of an archived version at the limit = %v", err)
	}
}

// globalDenied denies one permission in the global scope only, like a team-scoped
// assignment of a role that holds it.
type globalDenied struct {
	*policy
	perm authz.Permission
}

func (g globalDenied) Authorize(ctx context.Context, perm authz.Permission, res authz.Resource) error {
	if perm == g.perm && res == authz.Global {
		return authz.ErrForbidden
	}
	return g.policy.Authorize(ctx, perm, res)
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
	e := newEnvWith(t, catalog.Limits{ReportQuota: 20 << 30})
	p := e.product(t, e.team(t, "team", "Team").ID, "app", "App")

	got, err := e.svc.GetProduct(e.ctx, p.ID)
	if err != nil {
		t.Fatal(err)
	}
	if got.ReportQuota != 0 || got.Storage == nil || got.Storage.Used != 0 || got.Storage.Quota != 20<<30 {
		t.Errorf("new product: quota %d, storage %+v", got.ReportQuota, got.Storage)
	}

	// Stored reports count until retention deletes them.
	for i, deleted := range []bool{false, false, true} {
		q := "INSERT INTO scans (product_id, format, close_missing, status, report_key, report_size, report_sha256, report_compressed, uploader_name, uploaded_at, stats, report_deleted_at, report_deleted_reason) " +
			"VALUES (?, 'trivy', TRUE, 'succeeded', ?, ?, UNHEX(SHA2('x', 256)), FALSE, 'ci', NOW(6), '{}', IF(?, NOW(6), NULL), IF(?, 'retention', NULL))"
		if _, err := e.db.ExecContext(e.ctx, q, p.ID, "reports/k"+string(rune('a'+i)), 1000*(i+1), deleted, deleted); err != nil {
			t.Fatal(err)
		}
	}
	if got, _ = e.svc.GetProduct(e.ctx, p.ID); got.Storage.Used != 3000 {
		t.Errorf("used = %d, want 3000 (the deleted report does not count)", got.Storage.Used)
	}

	// So do attachments until their files are removed.
	attachFile(t, e.db, p.ID, 500)
	if got, _ = e.svc.GetProduct(e.ctx, p.ID); got.Storage.Used != 3500 || got.Storage.Reports != 3000 || got.Storage.Attachments != 500 {
		t.Errorf("with an attachment: storage %+v, want 3000 of reports and 500 of attachments", got.Storage)
	}
	removeAttachments(t, e.db, p.ID)
	if got, _ = e.svc.GetProduct(e.ctx, p.ID); got.Storage.Used != 3000 || got.Storage.Attachments != 0 {
		t.Errorf("after the file was removed: storage %+v, want 3000 of reports only", got.Storage)
	}

	// The override: validated, audited, and back to the default with 0.
	for _, bad := range []int64{1, catalog.MinReportQuota - 1, catalog.MaxReportQuota + 1, -1} {
		_, err := e.svc.UpdateProduct(e.ctx, p.ID, catalog.ProductPatch{ReportQuota: &bad})
		wantValidation(t, err, "report_quota")
	}
	got, err = e.svc.UpdateProduct(e.ctx, p.ID, catalog.ProductPatch{ReportQuota: ptr(int64(50 << 30))})
	if err != nil {
		t.Fatal(err)
	}
	if got.ReportQuota != 50<<30 || got.Storage == nil || got.Storage.Quota != 50<<30 || got.Storage.Used != 3000 {
		t.Errorf("after the override: quota %d, storage %+v", got.ReportQuota, got.Storage)
	}
	if ev := e.lastEvent(t); ev.Action != audit.ActionProductUpdate || !strings.Contains(string(ev.Details), `"report_quota"`) {
		t.Errorf("audit event = %s %s", ev.Action, ev.Details)
	}
	if got, _ = e.svc.UpdateProduct(e.ctx, p.ID, catalog.ProductPatch{ReportQuota: ptr(int64(0))}); got.ReportQuota != 0 || got.Storage.Quota != 20<<30 {
		t.Errorf("after resetting: quota %d, storage %+v", got.ReportQuota, got.Storage)
	}

	// A team-scoped catalog.manage holder (Team Owner) manages the product but must
	// not raise its own quota, not even send the current value.
	teamOnly := catalog.NewService(catalog.Options{
		DB: e.db, Authorizer: globalDenied{policy: e.policy, perm: authz.CatalogManage}, Limits: catalog.Limits{ReportQuota: 20 << 30},
	})
	for _, q := range []int64{100 << 30, 0} {
		if _, err := teamOnly.UpdateProduct(e.ctx, p.ID, catalog.ProductPatch{ReportQuota: &q}); !errors.Is(err, authz.ErrForbidden) {
			t.Errorf("team-scoped UpdateProduct(report_quota %d) = %v, want forbidden", q, err)
		}
	}
	if _, err := teamOnly.UpdateProduct(e.ctx, p.ID, catalog.ProductPatch{Description: ptr("still allowed")}); err != nil {
		t.Errorf("team-scoped UpdateProduct(description) = %v", err)
	}
}
