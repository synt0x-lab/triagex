//go:build integration

package catalog_test

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/synt0x-lab/triagex/internal/audit"
	"github.com/synt0x-lab/triagex/internal/auth"
	"github.com/synt0x-lab/triagex/internal/authz"
	"github.com/synt0x-lab/triagex/internal/catalog"
	"github.com/synt0x-lab/triagex/internal/platform/database/dbtest"
	"github.com/synt0x-lab/triagex/internal/platform/requestmeta"
)

// policy is a configurable authorizer: it allows everything except the denied
// permissions, and restricts lists to scope when set.
type policy struct {
	mu     sync.Mutex
	denied map[authz.Permission]bool
	scope  *authz.Filter
}

func (p *policy) Authorize(_ context.Context, perm authz.Permission, _ authz.Resource) error {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.denied[perm] {
		return authz.ErrForbidden
	}
	return nil
}

func (p *policy) Scope(context.Context, authz.Permission) (authz.Filter, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.scope != nil {
		return *p.scope, nil
	}
	return authz.Filter{All: true}, nil
}

func (p *policy) deny(perms ...authz.Permission) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.denied = map[authz.Permission]bool{}
	for _, perm := range perms {
		p.denied[perm] = true
	}
}

func (p *policy) restrict(f authz.Filter) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.scope = &f
}

type env struct {
	db     *sql.DB
	svc    *catalog.Service
	policy *policy
	ctx    context.Context
}

func newEnv(t *testing.T) *env {
	t.Helper()
	return newEnvWith(t, catalog.Limits{})
}

func newEnvWith(t *testing.T, limits catalog.Limits) *env {
	t.Helper()
	db := dbtest.OpenMigrated(t)
	pol := &policy{}
	svc := catalog.NewService(catalog.Options{
		DB:         db,
		Authorizer: pol,
		Limits:     limits,
		Now:        func() time.Time { return time.Date(2026, 11, 11, 9, 0, 0, 0, time.UTC) },
	})
	ctx := auth.WithPrincipal(t.Context(), auth.Principal{UserID: 7, Username: "alice"})
	ctx = requestmeta.With(ctx, requestmeta.Meta{RequestID: "req-1", ClientIP: "192.0.2.1"})
	return &env{db: db, svc: svc, policy: pol, ctx: ctx}
}

func (e *env) team(t *testing.T, slug, name string) catalog.Team {
	t.Helper()
	team, err := e.svc.CreateTeam(e.ctx, catalog.TeamInput{Slug: slug, Name: name})
	if err != nil {
		t.Fatalf("CreateTeam(%s) error = %v", slug, err)
	}
	return team
}

func (e *env) product(t *testing.T, teamID int64, slug, name string) catalog.Product {
	t.Helper()
	p, err := e.svc.CreateProduct(e.ctx, catalog.ProductInput{TeamID: teamID, Slug: slug, Name: name})
	if err != nil {
		t.Fatalf("CreateProduct(%s) error = %v", slug, err)
	}
	return p
}

func (e *env) asset(t *testing.T, productID int64, typ catalog.AssetType, identifier string) catalog.Asset {
	t.Helper()
	a, err := e.svc.CreateAsset(e.ctx, catalog.AssetInput{ProductID: productID, Type: typ, Identifier: identifier})
	if err != nil {
		t.Fatalf("CreateAsset(%s) error = %v", identifier, err)
	}
	return a
}

func (e *env) events(t *testing.T) []audit.Entry {
	t.Helper()
	events, err := audit.Recent(e.ctx, e.db, 100)
	if err != nil {
		t.Fatal(err)
	}
	return events
}

func (e *env) lastEvent(t *testing.T) audit.Entry {
	t.Helper()
	events := e.events(t)
	if len(events) == 0 {
		t.Fatal("no audit events")
	}
	return events[0]
}

func wantConflict(t *testing.T, err error, reason string) {
	t.Helper()
	var ce *catalog.ConflictError
	if !errors.As(err, &ce) || ce.Reason != reason {
		t.Fatalf("error = %v, want conflict %q", err, reason)
	}
}

func wantValidation(t *testing.T, err error, field string) {
	t.Helper()
	var ve *catalog.ValidationError
	if !errors.As(err, &ve) || ve.Field != field {
		t.Fatalf("error = %v, want validation error on %q", err, field)
	}
}

func ptr[T any](v T) *T { return &v }

func TestTeamLifecycle(t *testing.T) {
	t.Parallel()
	e := newEnv(t)

	team, err := e.svc.CreateTeam(e.ctx, catalog.TeamInput{Slug: " Payments ", Name: "  Payments   Team ", Description: "Owns\r\nbilling"})
	if err != nil {
		t.Fatalf("CreateTeam() error = %v", err)
	}
	if team.Slug != "payments" || team.Name != "Payments Team" || team.Description != "Owns\nbilling" || team.Archived() {
		t.Errorf("CreateTeam() = %+v", team)
	}
	ev := e.lastEvent(t)
	if ev.Action != audit.ActionTeamCreate || ev.ActorUserID != 7 || ev.TargetType != audit.TargetTypeTeam || ev.RequestID != "req-1" {
		t.Errorf("audit event = %+v", ev)
	}

	// Slugs are unique; names are unique case- and accent-insensitively.
	_, err = e.svc.CreateTeam(e.ctx, catalog.TeamInput{Slug: "payments", Name: "Other"})
	wantConflict(t, err, catalog.ReasonSlugTaken)
	_, err = e.svc.CreateTeam(e.ctx, catalog.TeamInput{Slug: "other", Name: "PAYMENTS team"})
	wantConflict(t, err, catalog.ReasonNameTaken)
	_, err = e.svc.CreateTeam(e.ctx, catalog.TeamInput{Slug: "-bad", Name: "Bad"})
	wantValidation(t, err, "slug")

	updated, err := e.svc.UpdateTeam(e.ctx, team.ID, catalog.TeamPatch{Name: ptr("Payments")})
	if err != nil || updated.Name != "Payments" {
		t.Fatalf("UpdateTeam() = %+v, %v", updated, err)
	}
	ev = e.lastEvent(t)
	var details map[string]map[string]map[string]string
	if err := json.Unmarshal(ev.Details, &details); err != nil || ev.Action != audit.ActionTeamUpdate ||
		details["changes"]["name"]["from"] != "Payments Team" || details["changes"]["name"]["to"] != "Payments" {
		t.Errorf("audit event = %s %s", ev.Action, ev.Details)
	}

	// A no-op update records nothing.
	before := len(e.events(t))
	if _, err := e.svc.UpdateTeam(e.ctx, team.ID, catalog.TeamPatch{Name: ptr("Payments")}); err != nil {
		t.Fatal(err)
	}
	if after := len(e.events(t)); after != before {
		t.Errorf("no-op update recorded %d events", after-before)
	}

	// Archived teams are read-only and hidden from the default list.
	archived, err := e.svc.UpdateTeam(e.ctx, team.ID, catalog.TeamPatch{Archived: ptr(true)})
	if err != nil || !archived.Archived() {
		t.Fatalf("archive: %+v, %v", archived, err)
	}
	if e.lastEvent(t).Action != audit.ActionTeamArchive {
		t.Errorf("archive event = %s", e.lastEvent(t).Action)
	}
	_, err = e.svc.UpdateTeam(e.ctx, team.ID, catalog.TeamPatch{Name: ptr("Renamed")})
	wantConflict(t, err, catalog.ReasonArchived)

	page, err := e.svc.ListTeams(e.ctx, catalog.TeamListOptions{})
	if err != nil || len(page.Items) != 0 {
		t.Errorf("ListTeams() = %+v, %v; want archived team hidden", page, err)
	}
	page, err = e.svc.ListTeams(e.ctx, catalog.TeamListOptions{IncludeArchived: true})
	if err != nil || len(page.Items) != 1 {
		t.Errorf("ListTeams(include archived) = %+v, %v", page, err)
	}

	// Restoring and renaming in one request is allowed and recorded as two events.
	restored, err := e.svc.UpdateTeam(e.ctx, team.ID, catalog.TeamPatch{Archived: ptr(false), Name: ptr("Payments EU")})
	if err != nil || restored.Archived() || restored.Name != "Payments EU" {
		t.Fatalf("restore: %+v, %v", restored, err)
	}
	evs := e.events(t)
	if evs[0].Action != audit.ActionTeamRestore || evs[1].Action != audit.ActionTeamUpdate {
		t.Errorf("events = %s, %s; want restore after update", evs[0].Action, evs[1].Action)
	}

	if err := e.svc.DeleteTeam(e.ctx, team.ID); err != nil {
		t.Fatalf("DeleteTeam() error = %v", err)
	}
	if _, err := e.svc.GetTeam(e.ctx, team.ID); !errors.Is(err, catalog.ErrNotFound) {
		t.Errorf("GetTeam(deleted) error = %v, want ErrNotFound", err)
	}
	if e.lastEvent(t).Action != audit.ActionTeamDelete {
		t.Errorf("delete event = %s", e.lastEvent(t).Action)
	}
}

func TestDeleteRequiresEmptyParent(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	team := e.team(t, "platform", "Platform")
	product := e.product(t, team.ID, "shared-infra", "Shared Infrastructure")
	asset := e.asset(t, product.ID, catalog.AssetHost, "web01.example.com")

	wantConflict(t, e.svc.DeleteTeam(e.ctx, team.ID), catalog.ReasonNotEmpty)
	wantConflict(t, e.svc.DeleteProduct(e.ctx, product.ID), catalog.ReasonNotEmpty)

	// Archived objects can still be emptied and deleted.
	if _, err := e.svc.UpdateTeam(e.ctx, team.ID, catalog.TeamPatch{Archived: ptr(true)}); err != nil {
		t.Fatal(err)
	}
	if err := e.svc.DeleteAsset(e.ctx, asset.ID); err != nil {
		t.Fatalf("DeleteAsset() error = %v", err)
	}
	if err := e.svc.DeleteProduct(e.ctx, product.ID); err != nil {
		t.Fatalf("DeleteProduct() error = %v", err)
	}
	if err := e.svc.DeleteTeam(e.ctx, team.ID); err != nil {
		t.Fatalf("DeleteTeam() error = %v", err)
	}
}

func TestProducts(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	payments := e.team(t, "payments", "Payments")
	identity := e.team(t, "identity", "Identity")

	p, err := e.svc.CreateProduct(e.ctx, catalog.ProductInput{TeamID: payments.ID, Slug: "checkout", Name: "Checkout"})
	if err != nil {
		t.Fatal(err)
	}
	if p.Criticality != catalog.CriticalityMedium || p.Team.Slug != "payments" || !p.AutoCreateAssets {
		t.Errorf("CreateProduct() = %+v", p)
	}
	// Only assets created beforehand receive scans.
	manual, err := e.svc.CreateProduct(e.ctx, catalog.ProductInput{TeamID: payments.ID, Slug: "manual", Name: "Manual", AutoCreateAssets: ptr(false)})
	if err != nil || manual.AutoCreateAssets {
		t.Fatalf("CreateProduct(auto_create_assets=false) = %+v, %v", manual, err)
	}
	if manual, err = e.svc.UpdateProduct(e.ctx, manual.ID, catalog.ProductPatch{AutoCreateAssets: ptr(true)}); err != nil || !manual.AutoCreateAssets {
		t.Errorf("UpdateProduct(auto_create_assets=true) = %+v, %v", manual, err)
	}
	if err := e.svc.DeleteProduct(e.ctx, manual.ID); err != nil {
		t.Fatal(err)
	}

	// Slugs are globally unique, names per team.
	_, err = e.svc.CreateProduct(e.ctx, catalog.ProductInput{TeamID: identity.ID, Slug: "checkout", Name: "Other"})
	wantConflict(t, err, catalog.ReasonSlugTaken)
	_, err = e.svc.CreateProduct(e.ctx, catalog.ProductInput{TeamID: payments.ID, Slug: "checkout-2", Name: "checkout"})
	wantConflict(t, err, catalog.ReasonNameTaken)
	if _, err := e.svc.CreateProduct(e.ctx, catalog.ProductInput{TeamID: identity.ID, Slug: "checkout-2", Name: "Checkout"}); err != nil {
		t.Errorf("same name in another team: %v", err)
	}
	_, err = e.svc.CreateProduct(e.ctx, catalog.ProductInput{TeamID: 999999, Slug: "x", Name: "X"})
	wantValidation(t, err, "team_id")
	_, err = e.svc.CreateProduct(e.ctx, catalog.ProductInput{TeamID: payments.ID, Slug: "y", Name: "Y", Criticality: "extreme"})
	wantValidation(t, err, "criticality")

	// Moving to another team: the name must be free there.
	_, err = e.svc.UpdateProduct(e.ctx, p.ID, catalog.ProductPatch{TeamID: &identity.ID})
	wantConflict(t, err, catalog.ReasonNameTaken)
	moved, err := e.svc.UpdateProduct(e.ctx, p.ID, catalog.ProductPatch{
		TeamID: &identity.ID, Name: ptr("Checkout Legacy"), Criticality: ptr(catalog.CriticalityCritical),
	})
	if err != nil || moved.Team.ID != identity.ID || moved.Criticality != catalog.CriticalityCritical {
		t.Fatalf("move: %+v, %v", moved, err)
	}

	// Products of an archived team are read-only and cannot be created.
	if _, err := e.svc.UpdateTeam(e.ctx, identity.ID, catalog.TeamPatch{Archived: ptr(true)}); err != nil {
		t.Fatal(err)
	}
	_, err = e.svc.UpdateProduct(e.ctx, p.ID, catalog.ProductPatch{Name: ptr("New")})
	wantConflict(t, err, catalog.ReasonParentArchived)
	_, err = e.svc.CreateProduct(e.ctx, catalog.ProductInput{TeamID: identity.ID, Slug: "z", Name: "Z"})
	wantConflict(t, err, catalog.ReasonParentArchived)
	_, err = e.svc.UpdateProduct(e.ctx, p.ID, catalog.ProductPatch{})
	if err != nil {
		t.Errorf("empty patch on product of archived team: %v", err)
	}

	page, err := e.svc.ListProducts(e.ctx, catalog.ProductListOptions{})
	if err != nil || len(page.Items) != 0 {
		t.Errorf("ListProducts() = %d items, %v; want products of archived teams hidden", len(page.Items), err)
	}
	page, err = e.svc.ListProducts(e.ctx, catalog.ProductListOptions{IncludeArchived: true, TeamID: identity.ID})
	if err != nil || len(page.Items) != 2 {
		t.Errorf("ListProducts(identity, archived) = %d items, %v; want 2", len(page.Items), err)
	}
}

func TestPaginationAndSearch(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	team := e.team(t, "t", "T")
	names := []string{"Alpha", "beta", "Gamma", "delta", "Epsilon", "100% coverage", "snake_case"}
	for i, n := range names {
		e.product(t, team.ID, "p"+string(rune('a'+i)), n)
	}

	var got []string
	cursor := ""
	for range 10 {
		page, err := e.svc.ListProducts(e.ctx, catalog.ProductListOptions{Limit: 2, Cursor: cursor})
		if err != nil {
			t.Fatal(err)
		}
		for _, p := range page.Items {
			got = append(got, p.Name)
		}
		if cursor = page.NextCursor; cursor == "" {
			break
		}
	}
	want := []string{"100% coverage", "Alpha", "beta", "delta", "Epsilon", "Gamma", "snake_case"}
	if !slices.Equal(got, want) {
		t.Errorf("paged names = %v, want %v (case-insensitive order, no gaps or duplicates)", got, want)
	}

	// LIKE wildcards in the search match literally.
	for q, want := range map[string]int{"%": 1, "_": 1, "ALP": 1, "a": 6, "": 7} {
		page, err := e.svc.ListProducts(e.ctx, catalog.ProductListOptions{Query: q})
		if err != nil || len(page.Items) != want {
			t.Errorf("ListProducts(q=%q) = %d items, %v; want %d", q, len(page.Items), err, want)
		}
	}

	_, err := e.svc.ListProducts(e.ctx, catalog.ProductListOptions{Cursor: "garbage!"})
	wantValidation(t, err, "cursor")
}

func TestAssetsAndVersions(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	team := e.team(t, "payments", "Payments")
	product := e.product(t, team.ID, "checkout", "Checkout")

	repo, err := e.svc.CreateAsset(e.ctx, catalog.AssetInput{
		ProductID: product.ID, Type: catalog.AssetRepository, Identifier: "https://github.com/Acme/Checkout.git",
		Environment: catalog.EnvironmentNone,
	})
	if err != nil {
		t.Fatal(err)
	}
	if repo.IdentityKey != "github.com/acme/checkout" || repo.Name != repo.IdentityKey ||
		repo.DefaultVersion.Name != "main" || repo.EffectiveCriticality() != catalog.CriticalityMedium {
		t.Errorf("CreateAsset() = %+v", repo)
	}

	// The same target in another spelling is the same asset.
	_, err = e.svc.CreateAsset(e.ctx, catalog.AssetInput{ProductID: product.ID, Type: catalog.AssetRepository, Identifier: "git@github.com:acme/checkout"})
	wantConflict(t, err, catalog.ReasonIdentityTaken)

	// Versions.
	main := repo.DefaultVersion
	release, err := e.svc.CreateVersion(e.ctx, repo.ID, catalog.VersionInput{Name: "release/2.x", Kind: catalog.VersionRelease})
	if err != nil || release.IsDefault || release.State != catalog.VersionActive {
		t.Fatalf("CreateVersion() = %+v, %v", release, err)
	}
	feature, err := e.svc.CreateVersion(e.ctx, repo.ID, catalog.VersionInput{Name: "feature/Login"})
	if err != nil || feature.Kind != catalog.VersionBranch {
		t.Fatalf("CreateVersion(branch) = %+v, %v", feature, err)
	}
	_, err = e.svc.CreateVersion(e.ctx, repo.ID, catalog.VersionInput{Name: "feature/Login"})
	wantConflict(t, err, catalog.ReasonVersionExists)
	// Version names are case-sensitive, like Git branches.
	if _, err := e.svc.CreateVersion(e.ctx, repo.ID, catalog.VersionInput{Name: "feature/login"}); err != nil {
		t.Errorf("case-different branch: %v", err)
	}

	// The default version cannot be deleted or retired.
	wantConflict(t, e.svc.DeleteVersion(e.ctx, main.ID), catalog.ReasonDefaultVersion)
	_, err = e.svc.UpdateVersion(e.ctx, main.ID, catalog.VersionPatch{State: ptr(catalog.VersionArchived)})
	wantConflict(t, err, catalog.ReasonDefaultVersion)

	// An inactive version cannot become the default.
	if _, err := e.svc.UpdateVersion(e.ctx, feature.ID, catalog.VersionPatch{State: ptr(catalog.VersionArchived)}); err != nil {
		t.Fatal(err)
	}
	_, err = e.svc.UpdateAsset(e.ctx, repo.ID, catalog.AssetPatch{DefaultVersionID: &feature.ID})
	wantConflict(t, err, catalog.ReasonInactiveVersion)

	updated, err := e.svc.UpdateAsset(e.ctx, repo.ID, catalog.AssetPatch{DefaultVersionID: &release.ID, Criticality: ptr(catalog.CriticalityHigh)})
	if err != nil || updated.DefaultVersion.ID != release.ID || updated.EffectiveCriticality() != catalog.CriticalityHigh {
		t.Fatalf("UpdateAsset(default) = %+v, %v", updated, err)
	}
	if err := e.svc.DeleteVersion(e.ctx, main.ID); err != nil {
		t.Errorf("deleting the former default: %v", err)
	}

	// Archived versions are hidden by default.
	page, err := e.svc.ListVersions(e.ctx, repo.ID, catalog.VersionListOptions{})
	if err != nil || len(page.Items) != 2 {
		t.Errorf("ListVersions() = %+v, %v; want 2 (archived hidden)", page.Items, err)
	}
	page, err = e.svc.ListVersions(e.ctx, repo.ID, catalog.VersionListOptions{IncludeArchived: true})
	if err != nil || len(page.Items) != 3 {
		t.Errorf("ListVersions(include archived) = %d, %v; want 3", len(page.Items), err)
	}

	// A version of another asset cannot become the default.
	other := e.asset(t, product.ID, catalog.AssetContainerImage, "ghcr.io/acme/checkout:1.0")
	if other.DefaultVersion.Name != "latest" {
		t.Errorf("image default version = %q, want latest", other.DefaultVersion.Name)
	}
	_, err = e.svc.UpdateAsset(e.ctx, repo.ID, catalog.AssetPatch{DefaultVersionID: &other.DefaultVersion.ID})
	wantValidation(t, err, "default_version_id")

	// Non-versioned assets have exactly one version.
	host := e.asset(t, product.ID, catalog.AssetWebApplication, "https://pay.acme.com/login")
	if host.DefaultVersion.Name != catalog.ImplicitVersionName || host.IdentityKey != "https://pay.acme.com" {
		t.Errorf("web application = %+v", host)
	}
	_, err = e.svc.CreateVersion(e.ctx, host.ID, catalog.VersionInput{Name: "v2"})
	wantConflict(t, err, catalog.ReasonNotVersioned)

	// Archived assets are read-only, including their versions.
	if _, err := e.svc.UpdateAsset(e.ctx, repo.ID, catalog.AssetPatch{Archived: ptr(true)}); err != nil {
		t.Fatal(err)
	}
	_, err = e.svc.CreateVersion(e.ctx, repo.ID, catalog.VersionInput{Name: "hotfix"})
	wantConflict(t, err, catalog.ReasonParentArchived)
	_, err = e.svc.UpdateAsset(e.ctx, repo.ID, catalog.AssetPatch{Name: ptr("x")})
	wantConflict(t, err, catalog.ReasonArchived)

	// Search covers the identity key.
	assets, err := e.svc.ListAssets(e.ctx, catalog.AssetListOptions{ProductID: product.ID, Query: "GHCR.io"})
	if err != nil || len(assets.Items) != 1 || assets.Items[0].ID != other.ID {
		t.Errorf("ListAssets(q) = %+v, %v", assets.Items, err)
	}

	// Deleting an asset deletes its versions.
	if err := e.svc.DeleteAsset(e.ctx, repo.ID); err != nil {
		t.Fatalf("DeleteAsset() error = %v", err)
	}
	if _, err := e.svc.GetVersion(e.ctx, release.ID); !errors.Is(err, catalog.ErrNotFound) {
		t.Errorf("version of deleted asset: %v", err)
	}
	ev := e.lastEvent(t)
	if ev.Action != audit.ActionAssetDelete || string(ev.Details) == "{}" {
		t.Errorf("delete event = %+v", ev)
	}
}

func TestAuthorizationCallPoints(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	team := e.team(t, "payments", "Payments")
	product := e.product(t, team.ID, "checkout", "Checkout")
	asset := e.asset(t, product.ID, catalog.AssetOther, "thing")
	other := e.team(t, "identity", "Identity")
	e.product(t, other.ID, "login", "Login")

	// Without manage permissions, every change is forbidden but reads work.
	e.policy.deny(authz.TeamCreate, authz.TeamManage, authz.CatalogManage)
	if _, err := e.svc.CreateTeam(e.ctx, catalog.TeamInput{Slug: "x", Name: "X"}); !errors.Is(err, authz.ErrForbidden) {
		t.Errorf("CreateTeam: %v", err)
	}
	if _, err := e.svc.UpdateTeam(e.ctx, team.ID, catalog.TeamPatch{Name: ptr("Y")}); !errors.Is(err, authz.ErrForbidden) {
		t.Errorf("UpdateTeam: %v", err)
	}
	if err := e.svc.DeleteTeam(e.ctx, team.ID); !errors.Is(err, authz.ErrForbidden) {
		t.Errorf("DeleteTeam: %v", err)
	}
	if _, err := e.svc.CreateProduct(e.ctx, catalog.ProductInput{TeamID: team.ID, Slug: "x", Name: "X"}); !errors.Is(err, authz.ErrForbidden) {
		t.Errorf("CreateProduct: %v", err)
	}
	if _, err := e.svc.UpdateProduct(e.ctx, product.ID, catalog.ProductPatch{Name: ptr("Y")}); !errors.Is(err, authz.ErrForbidden) {
		t.Errorf("UpdateProduct: %v", err)
	}
	if err := e.svc.DeleteProduct(e.ctx, product.ID); !errors.Is(err, authz.ErrForbidden) {
		t.Errorf("DeleteProduct: %v", err)
	}
	if _, err := e.svc.CreateAsset(e.ctx, catalog.AssetInput{ProductID: product.ID, Type: catalog.AssetOther, Identifier: "y"}); !errors.Is(err, authz.ErrForbidden) {
		t.Errorf("CreateAsset: %v", err)
	}
	if _, err := e.svc.UpdateAsset(e.ctx, asset.ID, catalog.AssetPatch{Name: ptr("Y")}); !errors.Is(err, authz.ErrForbidden) {
		t.Errorf("UpdateAsset: %v", err)
	}
	if err := e.svc.DeleteAsset(e.ctx, asset.ID); !errors.Is(err, authz.ErrForbidden) {
		t.Errorf("DeleteAsset: %v", err)
	}
	if _, err := e.svc.CreateVersion(e.ctx, asset.ID, catalog.VersionInput{Name: "v2"}); !errors.Is(err, authz.ErrForbidden) {
		t.Errorf("CreateVersion: %v", err)
	}
	if _, err := e.svc.UpdateVersion(e.ctx, asset.DefaultVersion.ID, catalog.VersionPatch{Kind: ptr(catalog.VersionBranch)}); !errors.Is(err, authz.ErrForbidden) {
		t.Errorf("UpdateVersion: %v", err)
	}
	if err := e.svc.DeleteVersion(e.ctx, asset.DefaultVersion.ID); !errors.Is(err, authz.ErrForbidden) {
		t.Errorf("DeleteVersion: %v", err)
	}
	if _, err := e.svc.GetAsset(e.ctx, asset.ID); err != nil {
		t.Errorf("GetAsset with view permission: %v", err)
	}

	// Without view permission, objects do not exist for the caller.
	e.policy.deny(authz.CatalogView)
	for name, err := range map[string]error{
		"GetTeam":    second(e.svc.GetTeam(e.ctx, team.ID)),
		"GetProduct": second(e.svc.GetProduct(e.ctx, product.ID)),
		"GetAsset":   second(e.svc.GetAsset(e.ctx, asset.ID)),
		"GetVersion": second(e.svc.GetVersion(e.ctx, asset.DefaultVersion.ID)),
		"UpdateTeam": second(e.svc.UpdateTeam(e.ctx, team.ID, catalog.TeamPatch{})),
		"DeleteTeam": e.svc.DeleteTeam(e.ctx, team.ID),
	} {
		if !errors.Is(err, catalog.ErrNotFound) {
			t.Errorf("%s without view permission: %v, want ErrNotFound", name, err)
		}
	}
	_, err := e.svc.CreateProduct(e.ctx, catalog.ProductInput{TeamID: team.ID, Slug: "x", Name: "X"})
	wantValidation(t, err, "team_id") // an invisible team is unknown

	// Lists are filtered by the scope.
	e.policy.deny()
	e.policy.restrict(authz.Filter{ProductIDs: []int64{product.ID}})
	teams, err := e.svc.ListTeams(e.ctx, catalog.TeamListOptions{})
	if err != nil || len(teams.Items) != 1 || teams.Items[0].ID != team.ID {
		t.Errorf("ListTeams(product scope) = %+v, %v; want only the product's team", teams.Items, err)
	}
	products, err := e.svc.ListProducts(e.ctx, catalog.ProductListOptions{})
	if err != nil || len(products.Items) != 1 || products.Items[0].ID != product.ID {
		t.Errorf("ListProducts(product scope) = %+v, %v", products.Items, err)
	}
	e.policy.restrict(authz.Filter{TeamIDs: []int64{other.ID}})
	assets, err := e.svc.ListAssets(e.ctx, catalog.AssetListOptions{})
	if err != nil || len(assets.Items) != 0 {
		t.Errorf("ListAssets(other team scope) = %+v, %v; want none", assets.Items, err)
	}
	e.policy.restrict(authz.Filter{})
	products, err = e.svc.ListProducts(e.ctx, catalog.ProductListOptions{})
	if err != nil || len(products.Items) != 0 {
		t.Errorf("ListProducts(empty scope) = %+v, %v; want none", products.Items, err)
	}
}

func TestConcurrentArchiveAndCreate(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	team := e.team(t, "race", "Race")

	// Archiving a team while products are created in it: afterwards, either a
	// product was created before the archive or it was rejected; never a product
	// created in an already archived team.
	var wg sync.WaitGroup
	errs := make([]error, 10)
	for i := range errs {
		wg.Go(func() {
			_, errs[i] = e.svc.CreateProduct(e.ctx, catalog.ProductInput{TeamID: team.ID, Slug: "p" + string(rune('a'+i)), Name: "P" + string(rune('a'+i))})
		})
	}
	wg.Go(func() {
		if _, err := e.svc.UpdateTeam(e.ctx, team.ID, catalog.TeamPatch{Archived: ptr(true)}); err != nil {
			t.Errorf("archive: %v", err)
		}
	})
	wg.Wait()

	// Both timestamps come from the database clock: updated_at is set when the
	// archiving UPDATE runs, created_at when the INSERT runs.
	var late int
	if err := e.db.QueryRowContext(e.ctx,
		"SELECT COUNT(*) FROM products p JOIN teams t ON t.id = p.team_id WHERE t.id = ? AND p.created_at > t.updated_at",
		team.ID).Scan(&late); err != nil {
		t.Fatal(err)
	}
	if late != 0 {
		t.Errorf("%d products created after the team was archived", late)
	}
	for _, err := range errs {
		var ce *catalog.ConflictError
		if err != nil && (!errors.As(err, &ce) || ce.Reason != catalog.ReasonParentArchived) {
			t.Errorf("unexpected error: %v", err)
		}
	}
}

// TestConcurrentTeamArchiveAndProductUpdates archives and restores a team while its
// products change: the two lock teams and products in different orders, and nobody may
// see a deadlock.
func TestConcurrentTeamArchiveAndProductUpdates(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	team := e.team(t, "race", "Race")
	products := make([]catalog.Product, 6)
	for i := range products {
		products[i] = e.product(t, team.ID, fmt.Sprintf("p%d", i), fmt.Sprintf("P%d", i))
	}
	var wg sync.WaitGroup
	for i := range products {
		wg.Go(func() {
			for round := range 20 {
				_, err := e.svc.UpdateProduct(e.ctx, products[i].ID, catalog.ProductPatch{Name: ptr(fmt.Sprintf("P%d-%d", i, round))})
				var ce *catalog.ConflictError
				if err != nil && (!errors.As(err, &ce) || ce.Reason != catalog.ReasonParentArchived) {
					t.Errorf("product: %v", err)
				}
			}
		})
	}
	wg.Go(func() {
		for round := range 20 {
			if _, err := e.svc.UpdateTeam(e.ctx, team.ID, catalog.TeamPatch{Archived: ptr(round%2 == 0)}); err != nil {
				t.Errorf("team: %v", err)
			}
		}
	})
	wg.Wait()
}

func second[T any](_ T, err error) error { return err }
