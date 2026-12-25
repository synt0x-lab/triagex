//go:build integration

package catalog_test

import (
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"strconv"
	"testing"
	"time"

	"github.com/synt0x-lab/triagex/internal/audit"
	"github.com/synt0x-lab/triagex/internal/auth"
	"github.com/synt0x-lab/triagex/internal/authz"
	"github.com/synt0x-lab/triagex/internal/catalog"
	"github.com/synt0x-lab/triagex/internal/platform/database/dbtest"
)

// Automatic version archiving.

var quiet = slog.New(slog.NewTextHandler(io.Discard, nil))

// newArchivingEnv is an env whose clock is the database's: version rows get their
// creation time from MySQL, and the tests move them into the past.
func newArchivingEnv(t *testing.T) *env {
	t.Helper()
	db := dbtest.OpenMigrated(t)
	pol := &policy{}
	svc := catalog.NewService(catalog.Options{DB: db, Authorizer: pol})
	ctx := auth.WithPrincipal(t.Context(), auth.Principal{UserID: 7, Username: "alice"})
	return &env{db: db, svc: svc, policy: pol, ctx: ctx}
}

// version creates a version whose last scan was scanDays ago (never scanned when
// negative) and that was created createdDays ago.
func (e *env) staleVersion(t *testing.T, assetID int64, name string, kind catalog.VersionKind, state catalog.VersionState, createdDays, scanDays int) catalog.Version {
	t.Helper()
	v, err := e.svc.CreateVersion(e.ctx, assetID, catalog.VersionInput{Name: name, Kind: kind, State: state})
	if err != nil {
		t.Fatalf("CreateVersion(%s) = %v", name, err)
	}
	e.age(t, v.ID, createdDays, scanDays)
	return v
}

func (e *env) age(t *testing.T, versionID int64, createdDays, scanDays int) {
	t.Helper()
	now := time.Now().UTC()
	var scan any
	if scanDays >= 0 {
		scan = now.AddDate(0, 0, -scanDays)
	}
	if _, err := e.db.ExecContext(e.ctx, "UPDATE versions SET created_at = ?, last_scan_at = ? WHERE id = ?",
		now.AddDate(0, 0, -createdDays), scan, versionID); err != nil {
		t.Fatal(err)
	}
}

func (e *env) version(t *testing.T, id int64) catalog.Version {
	t.Helper()
	v, err := e.svc.GetVersion(e.ctx, id)
	if err != nil {
		t.Fatal(err)
	}
	return v
}

func (e *env) archive(t *testing.T) catalog.ArchivingRun {
	t.Helper()
	// The job runs without a caller: its changes are the system's.
	run, err := e.svc.ArchiveStaleVersions(t.Context(), quiet)
	if err != nil {
		t.Fatalf("ArchiveStaleVersions() = %v", err)
	}
	return run
}

func previewIDs(t *testing.T, p catalog.ArchivingPreview) map[int64]int {
	t.Helper()
	out := map[int64]int{}
	for i := range p.Versions {
		out[p.Versions[i].ID] = p.Versions[i].ThresholdDays
	}
	return out
}

func TestVersionArchiving(t *testing.T) {
	t.Parallel()
	e := newArchivingEnv(t)
	team := e.team(t, "team", "Team")
	p := e.product(t, team.ID, "app", "App")
	a := e.asset(t, p.ID, catalog.AssetRepository, "https://github.com/acme/app") // main, the default
	e.age(t, a.DefaultVersion.ID, 400, 400)

	staleBranch := e.staleVersion(t, a.ID, "feature/old", catalog.VersionBranch, catalog.VersionActive, 100, 40)
	neverScanned := e.staleVersion(t, a.ID, "feature/never", catalog.VersionBranch, catalog.VersionActive, 40, -1)
	freshBranch := e.staleVersion(t, a.ID, "feature/new", catalog.VersionBranch, catalog.VersionActive, 100, 10)
	youngNeverScanned := e.staleVersion(t, a.ID, "feature/young", catalog.VersionBranch, catalog.VersionActive, 5, -1)
	staleRelease := e.staleVersion(t, a.ID, "v1.0", catalog.VersionRelease, catalog.VersionActive, 400, 400)
	maintained := e.staleVersion(t, a.ID, "release/2.x", catalog.VersionBranch, catalog.VersionMaintained, 400, 400)
	endOfLife := e.staleVersion(t, a.ID, "release/1.x", catalog.VersionBranch, catalog.VersionEndOfLife, 400, 400)

	// An archived asset is read-only: its versions stay as they are.
	archivedAsset := e.asset(t, p.ID, catalog.AssetRepository, "https://github.com/acme/old")
	underArchived := e.staleVersion(t, archivedAsset.ID, "feature/x", catalog.VersionBranch, catalog.VersionActive, 100, 100)
	if _, err := e.svc.UpdateAsset(e.ctx, archivedAsset.ID, catalog.AssetPatch{Archived: ptr(true)}); err != nil {
		t.Fatal(err)
	}
	// A product that never archives branches.
	keep := e.product(t, team.ID, "keep", "Keep")
	keepAsset := e.asset(t, keep.ID, catalog.AssetRepository, "https://github.com/acme/keep")
	keptBranch := e.staleVersion(t, keepAsset.ID, "feature/kept", catalog.VersionBranch, catalog.VersionActive, 100, 100)
	if _, err := e.svc.SetProductArchiving(e.ctx, keep.ID, catalog.ProductArchiving{BranchDays: ptr(0)}); err != nil {
		t.Fatal(err)
	}

	// The default: a dry run that archives branches after 30 days, releases never.
	if s, err := e.svc.VersionArchiving(e.ctx); err != nil || s != catalog.DefaultVersionArchiving {
		t.Fatalf("VersionArchiving() = %+v, %v; want the default", s, err)
	}
	run := e.archive(t)
	if run.Mode != catalog.ArchivingDryRun || run.Stale != 2 || run.Archived != 0 {
		t.Errorf("dry run = %+v, want 2 stale, none archived", run)
	}
	for _, id := range []int64{staleBranch.ID, neverScanned.ID} {
		if v := e.version(t, id); v.State != catalog.VersionActive {
			t.Errorf("version %s after a dry run = %s, want active", v.Name, v.State)
		}
	}
	preview, err := e.svc.VersionArchivingPreview(e.ctx)
	if err != nil {
		t.Fatal(err)
	}
	if got := previewIDs(t, preview); preview.Total != 2 || len(got) != 2 || got[staleBranch.ID] != 30 || got[neverScanned.ID] != 30 {
		t.Errorf("preview = %d %v, want feature/old and feature/never at 30 days", preview.Total, got)
	}
	if preview.LastRun == nil || preview.LastRun.Stale != 2 || preview.LastRun.Mode != catalog.ArchivingDryRun {
		t.Errorf("preview last run = %+v", preview.LastRun)
	}
	for _, v := range preview.Versions {
		if v.ID == staleBranch.ID && (v.Asset.ID != a.ID || v.Product.Name != "App" || v.LastScanAt.IsZero()) {
			t.Errorf("preview names %+v", v)
		}
		if v.ID == neverScanned.ID && !v.LastScanAt.IsZero() {
			t.Errorf("never scanned version has a last scan: %+v", v)
		}
	}

	// Enabled, releases after 300 days.
	if _, err := e.svc.SetVersionArchiving(e.ctx, catalog.VersionArchiving{
		Mode: catalog.ArchivingEnabled, BranchDays: 30, ReleaseDays: 300,
	}); err != nil {
		t.Fatal(err)
	}
	ev := e.lastEvent(t)
	if ev.Action != audit.ActionSettingsVersionArchivingUpdate || ev.ActorName != "alice" ||
		detail(t, ev, "changes") != `{"mode":{"from":"dry_run","to":"enabled"},"release_days":{"from":0,"to":300}}` {
		t.Errorf("setting audit = %s %s %s", ev.Action, ev.ActorName, ev.Details)
	}
	run = e.archive(t)
	if run.Mode != catalog.ArchivingEnabled || run.Stale != 3 || run.Archived != 3 || run.Remaining != 0 {
		t.Errorf("run = %+v, want 3 archived", run)
	}
	for _, id := range []int64{staleBranch.ID, neverScanned.ID, staleRelease.ID} {
		if v := e.version(t, id); v.State != catalog.VersionArchived || !v.ArchivedAutomatically {
			t.Errorf("version %s = %s (automatic %v), want archived automatically", v.Name, v.State, v.ArchivedAutomatically)
		}
	}
	for _, id := range []int64{a.DefaultVersion.ID, freshBranch.ID, youngNeverScanned.ID, maintained.ID, underArchived.ID, keptBranch.ID} {
		if v := e.version(t, id); v.State == catalog.VersionArchived || v.ArchivedAutomatically {
			t.Errorf("version %s was archived", v.Name)
		}
	}
	if v := e.version(t, endOfLife.ID); v.State != catalog.VersionEndOfLife {
		t.Errorf("end-of-life version = %s", v.State)
	}

	// Audited as the system, with the threshold; the SLAs of the product follow.
	var archivedEvents int
	for _, ev := range e.events(t) {
		if ev.Action != audit.ActionVersionUpdate || ev.ActorName != "system" {
			continue
		}
		archivedEvents++
		var d struct {
			Automatic     bool           `json:"automatic"`
			ThresholdDays int            `json:"threshold_days"`
			Changes       map[string]any `json:"changes"`
			LastScanAt    *time.Time     `json:"last_scan_at"`
			CreatedAt     *time.Time     `json:"created_at"`
		}
		if err := json.Unmarshal(ev.Details, &d); err != nil {
			t.Fatal(err)
		}
		want := 30
		if ev.TargetID == idString(staleRelease.ID) {
			want = 300
		}
		if !d.Automatic || d.ThresholdDays != want || d.Changes["state"] == nil || (d.LastScanAt == nil) == (d.CreatedAt == nil) {
			t.Errorf("archiving audit of %s = %s", ev.TargetID, ev.Details)
		}
		if ev.TargetID == idString(neverScanned.ID) && d.CreatedAt == nil {
			t.Errorf("never scanned version audited without its creation: %s", ev.Details)
		}
	}
	if archivedEvents != 3 {
		t.Errorf("archiving audit events = %d, want 3", archivedEvents)
	}
	var requested int
	if err := e.db.QueryRowContext(e.ctx, "SELECT COUNT(*) FROM sla_recompute WHERE product_id = ?", p.ID).Scan(&requested); err != nil {
		t.Fatal(err)
	}
	if requested == 0 {
		t.Error("archiving did not request the SLA recompute of the product")
	}
	if run := e.archive(t); run.Stale != 0 || run.Archived != 0 {
		t.Errorf("second run = %+v, want nothing", run)
	}

	// A new scan reactivates a version and ends the mark.
	scanned := time.Now().UTC().Truncate(time.Microsecond)
	res, err := e.svc.ResolveImportTarget(e.ctx, catalog.ImportTarget{
		ProductID: p.ID, AssetType: catalog.AssetRepository, IdentityKey: a.IdentityKey, Version: staleBranch.Name,
		ScanID: 1, ScannedAt: scanned,
	}, catalog.Actor{UserID: 7, Name: "alice"})
	if err != nil || !res.VersionReactivated {
		t.Fatalf("ResolveImportTarget() = %+v, %v; want the version reactivated", res, err)
	}
	if v := e.version(t, staleBranch.ID); v.State != catalog.VersionActive || v.ArchivedAutomatically || !v.LastScanAt.Equal(scanned) {
		t.Errorf("reactivated version = %s, automatic %v, last scan %v", v.State, v.ArchivedAutomatically, v.LastScanAt)
	}
	// An older scan does not move the last scan back.
	if _, err := e.svc.ResolveImportTarget(e.ctx, catalog.ImportTarget{
		ProductID: p.ID, AssetType: catalog.AssetRepository, IdentityKey: a.IdentityKey, Version: staleBranch.Name,
		ScanID: 2, ScannedAt: scanned.AddDate(0, 0, -50),
	}, catalog.Actor{UserID: 7, Name: "alice"}); err != nil {
		t.Fatal(err)
	}
	if v := e.version(t, staleBranch.ID); !v.LastScanAt.Equal(scanned) {
		t.Errorf("last scan after an older scan = %v, want %v", v.LastScanAt, scanned)
	}
	// So does a person who restores it; a kind change keeps it.
	if v, err := e.svc.UpdateVersion(e.ctx, neverScanned.ID, catalog.VersionPatch{Kind: ptr(catalog.VersionRelease)}); err != nil || !v.ArchivedAutomatically {
		t.Errorf("kind change = %+v, %v; want still archived automatically", v, err)
	}
	if v, err := e.svc.UpdateVersion(e.ctx, neverScanned.ID, catalog.VersionPatch{State: ptr(catalog.VersionActive)}); err != nil || v.ArchivedAutomatically {
		t.Errorf("restored version = %+v, %v; want the mark gone", v, err)
	}

	// Disabled: nothing is stale, nothing happens.
	if _, err := e.svc.SetVersionArchiving(e.ctx, catalog.VersionArchiving{Mode: catalog.ArchivingDisabled, BranchDays: 1}); err != nil {
		t.Fatal(err)
	}
	if run := e.archive(t); run.Stale != 0 || run.Archived != 0 {
		t.Errorf("disabled run = %+v", run)
	}
}

func TestVersionArchivingSettings(t *testing.T) {
	t.Parallel()
	e := newArchivingEnv(t)
	team := e.team(t, "team", "Team")
	p := e.product(t, team.ID, "app", "App")

	for _, in := range []struct {
		v     catalog.VersionArchiving
		field string
	}{
		{catalog.VersionArchiving{Mode: "sometimes", BranchDays: 30}, "mode"},
		{catalog.VersionArchiving{Mode: catalog.ArchivingEnabled, BranchDays: -1}, "branch_days"},
		{catalog.VersionArchiving{Mode: catalog.ArchivingEnabled, ReleaseDays: catalog.MaxArchiveDays + 1}, "release_days"},
	} {
		_, err := e.svc.SetVersionArchiving(e.ctx, in.v)
		wantValidation(t, err, in.field)
	}
	_, err := e.svc.SetProductArchiving(e.ctx, p.ID, catalog.ProductArchiving{ReleaseDays: ptr(catalog.MaxArchiveDays + 1)})
	wantValidation(t, err, "release_days")

	// The instance setting needs settings.manage, the product's catalog.manage.
	e.policy.deny(authz.SettingsManage)
	if _, err := e.svc.SetVersionArchiving(e.ctx, catalog.DefaultVersionArchiving); !errors.Is(err, authz.ErrForbidden) {
		t.Errorf("SetVersionArchiving() without settings.manage = %v", err)
	}
	if _, err := e.svc.VersionArchivingPreview(e.ctx); !errors.Is(err, authz.ErrForbidden) {
		t.Errorf("VersionArchivingPreview() without settings.manage = %v", err)
	}
	if _, err := e.svc.VersionArchiving(e.ctx); err != nil {
		t.Errorf("reading the setting = %v; every caller may", err)
	}
	e.policy.deny(authz.CatalogManage)
	if _, err := e.svc.SetProductArchiving(e.ctx, p.ID, catalog.ProductArchiving{BranchDays: ptr(7)}); !errors.Is(err, authz.ErrForbidden) {
		t.Errorf("SetProductArchiving() without catalog.manage = %v", err)
	}
	e.policy.deny()

	got, err := e.svc.SetProductArchiving(e.ctx, p.ID, catalog.ProductArchiving{BranchDays: ptr(7), ReleaseDays: ptr(0)})
	if err != nil || got.Archiving.BranchDays == nil || *got.Archiving.BranchDays != 7 || got.Archiving.ReleaseDays == nil || *got.Archiving.ReleaseDays != 0 {
		t.Fatalf("SetProductArchiving() = %+v, %v", got.Archiving, err)
	}
	ev := e.lastEvent(t)
	if ev.Action != audit.ActionProductUpdate ||
		detail(t, ev, "changes") != `{"archive_branch_days":{"from":"instance","to":7},"archive_release_days":{"from":"instance","to":0}}` {
		t.Errorf("product audit = %s %s", ev.Action, ev.Details)
	}
	// Back to the instance setting; unchanged values record nothing.
	before := len(e.events(t))
	if got, err := e.svc.SetProductArchiving(e.ctx, p.ID, catalog.ProductArchiving{BranchDays: ptr(7), ReleaseDays: ptr(0)}); err != nil || len(e.events(t)) != before {
		t.Errorf("unchanged override = %+v, %v, %d events", got.Archiving, err, len(e.events(t))-before)
	}
	if got, err := e.svc.SetProductArchiving(e.ctx, p.ID, catalog.ProductArchiving{}); err != nil || got.Archiving.BranchDays != nil || got.Archiving.ReleaseDays != nil {
		t.Errorf("cleared override = %+v, %v", got.Archiving, err)
	}

	// Archived products are read-only.
	if _, err := e.svc.UpdateProduct(e.ctx, p.ID, catalog.ProductPatch{Archived: ptr(true)}); err != nil {
		t.Fatal(err)
	}
	_, err = e.svc.SetProductArchiving(e.ctx, p.ID, catalog.ProductArchiving{BranchDays: ptr(7)})
	wantConflict(t, err, catalog.ReasonArchived)

	// An unreadable stored value is the default, never "enabled".
	if _, err := e.db.ExecContext(e.ctx,
		"INSERT INTO instance_settings (setting_key, setting_value) VALUES (?, ?) ON DUPLICATE KEY UPDATE setting_value = VALUES(setting_value)",
		catalog.SettingVersionArchiving, `{"mode":"enabled","branch_days":-5}`); err != nil {
		t.Fatal(err)
	}
	if s, err := e.svc.VersionArchiving(e.ctx); err != nil || s != catalog.DefaultVersionArchiving {
		t.Errorf("invalid stored setting = %+v, %v; want the default", s, err)
	}
}

// TestVersionArchivingLastScan: imports keep the newest scan time of the version,
// the default version's too.
func TestVersionArchivingLastScan(t *testing.T) {
	t.Parallel()
	e := newArchivingEnv(t)
	p := e.product(t, e.team(t, "team", "Team").ID, "app", "App")
	at := time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC)
	res, err := e.svc.ResolveImportTarget(e.ctx, catalog.ImportTarget{
		ProductID: p.ID, AssetType: catalog.AssetContainerImage, IdentityKey: "registry.example.com/acme/app", ScanID: 1, ScannedAt: at,
	}, catalog.Actor{UserID: 7, Name: "alice"})
	if err != nil || !res.AssetCreated {
		t.Fatalf("ResolveImportTarget() = %+v, %v", res, err)
	}
	if v := e.version(t, res.VersionID); !v.IsDefault || !v.LastScanAt.Equal(at) {
		t.Errorf("new asset's version = default %v, last scan %v; want %v", v.IsDefault, v.LastScanAt, at)
	}
	later := at.Add(time.Hour)
	if _, err := e.svc.ResolveImportTarget(e.ctx, catalog.ImportTarget{
		ProductID: p.ID, AssetType: catalog.AssetContainerImage, IdentityKey: "registry.example.com/acme/app", ScanID: 2, ScannedAt: later,
	}, catalog.Actor{UserID: 7, Name: "alice"}); err != nil {
		t.Fatal(err)
	}
	if v := e.version(t, res.VersionID); !v.LastScanAt.Equal(later) {
		t.Errorf("default version's last scan = %v, want %v", v.LastScanAt, later)
	}
	created, err := e.svc.ResolveImportTarget(e.ctx, catalog.ImportTarget{
		ProductID: p.ID, AssetType: catalog.AssetContainerImage, IdentityKey: "registry.example.com/acme/app", Version: "1.2.3",
		ScanID: 3, ScannedAt: later,
	}, catalog.Actor{UserID: 7, Name: "alice"})
	if err != nil || !created.VersionCreated {
		t.Fatal(created, err)
	}
	if v := e.version(t, created.VersionID); !v.LastScanAt.Equal(later) {
		t.Errorf("created version's last scan = %v, want %v", v.LastScanAt, later)
	}
}

func idString(id int64) string {
	return strconv.FormatInt(id, 10)
}
