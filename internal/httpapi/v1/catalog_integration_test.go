//go:build integration

package v1_test

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/danielgtaylor/huma/v2"
	"github.com/danielgtaylor/huma/v2/humatest"

	"github.com/synt0x-lab/triagex/internal/auth"
	"github.com/synt0x-lab/triagex/internal/authz"
	"github.com/synt0x-lab/triagex/internal/catalog"
	v1 "github.com/synt0x-lab/triagex/internal/httpapi/v1"
	"github.com/synt0x-lab/triagex/internal/platform/database/dbtest"
)

// newCatalogAPI serves the v1 API against a real database, as the logged-in user
// alice, who may do everything (the policy itself is tested in package authz and
// end to end in access_integration_test.go).
func newCatalogAPI(t *testing.T) humatest.TestAPI {
	t.Helper()
	svc := catalog.NewService(catalog.Options{DB: dbtest.OpenMigrated(t), Authorizer: authz.System{}})
	_, api := humatest.New(t)
	api.UseMiddleware(func(ctx huma.Context, next func(huma.Context)) {
		next(huma.WithContext(ctx, auth.WithPrincipal(ctx.Context(), auth.Principal{UserID: 1, Username: "alice"})))
	})
	v1.Register(api, v1.Deps{Catalog: svc})
	return api
}

func decode[T any](t *testing.T, body string) T {
	t.Helper()
	var v T
	if err := json.Unmarshal([]byte(body), &v); err != nil {
		t.Fatalf("decoding %s: %v", body, err)
	}
	return v
}

// problem is the subset of RFC 9457 problem details the tests look at.
type problem struct {
	Status int `json:"status"`
	Errors []struct {
		Location string `json:"location"`
		// A map for the API's own errors ({"reason": …}), the rejected value for
		// schema validation errors.
		Value any `json:"value"`
	} `json:"errors"`
}

// field returns a field of an error detail's value, nil when the value is no object.
func field(value any, key string) any {
	m, _ := value.(map[string]any)
	return m[key]
}

func expect(t *testing.T, resp *httptest.ResponseRecorder, status int) {
	t.Helper()
	if resp.Code != status {
		t.Fatalf("status = %d, want %d; body: %s", resp.Code, status, resp.Body)
	}
}

func expectReason(t *testing.T, resp *httptest.ResponseRecorder, status int, reason, location string) {
	t.Helper()
	expect(t, resp, status)
	p := decode[problem](t, resp.Body.String())
	if len(p.Errors) != 1 {
		t.Fatalf("problem = %s, want one error", resp.Body)
	}
	// Schema validation errors carry no reason ("").
	if got, _ := field(p.Errors[0].Value, "reason").(string); got != reason || p.Errors[0].Location != location {
		t.Errorf("problem = %s, want reason %q at %q", resp.Body, reason, location)
	}
}

func TestCatalogAPI(t *testing.T) {
	t.Parallel()
	api := newCatalogAPI(t)

	// Teams.
	resp := api.Post("/teams", map[string]any{"slug": "payments", "name": "Payments"})
	expect(t, resp, http.StatusCreated)
	team := decode[v1.Team](t, resp.Body.String())

	resp = api.Post("/teams", map[string]any{"slug": "payments", "name": "Other"})
	expectReason(t, resp, http.StatusConflict, catalog.ReasonSlugTaken, "body.slug")
	resp = api.Post("/teams", map[string]any{"slug": "Not Valid!", "name": "Other"})
	expectReason(t, resp, http.StatusUnprocessableEntity, "invalid", "body.slug")

	resp = api.Get(fmt.Sprintf("/teams/%d", team.ID+1000))
	expect(t, resp, http.StatusNotFound)

	// Products: defaults and embedded team reference.
	resp = api.Post("/products", map[string]any{"team_id": team.ID, "slug": "checkout", "name": "Checkout"})
	expect(t, resp, http.StatusCreated)
	product := decode[v1.Product](t, resp.Body.String())
	if product.Criticality != "medium" || product.Team.Slug != "payments" || product.ArchivedAt != nil {
		t.Errorf("product = %+v", product)
	}
	resp = api.Post("/products", map[string]any{"team_id": 999999, "slug": "x", "name": "X"})
	expectReason(t, resp, http.StatusUnprocessableEntity, "invalid", "body.team_id")

	// Assets: normalized identity, default version, effective criticality.
	resp = api.Post("/assets", map[string]any{
		"product_id": product.ID, "type": "repository", "identifier": "git@github.com:Acme/Checkout.git",
	})
	expect(t, resp, http.StatusCreated)
	asset := decode[v1.Asset](t, resp.Body.String())
	if asset.IdentityKey != "github.com/acme/checkout" || asset.DefaultVersion.Name != "main" ||
		asset.EffectiveCriticality != "medium" || !asset.Versioned || asset.Environment != "none" {
		t.Errorf("asset = %+v", asset)
	}
	resp = api.Post("/assets", map[string]any{"product_id": product.ID, "type": "repository", "identifier": "https://github.com/acme/checkout"})
	expectReason(t, resp, http.StatusConflict, catalog.ReasonIdentityTaken, "body.identifier")
	resp = api.Post("/assets", map[string]any{"product_id": product.ID, "type": "spaceship", "identifier": "x"})
	expect(t, resp, http.StatusUnprocessableEntity) // rejected by the schema

	// Versions.
	resp = api.Post(fmt.Sprintf("/assets/%d/versions", asset.ID), map[string]any{"name": "release/1.x", "kind": "release"})
	expect(t, resp, http.StatusCreated)
	release := decode[v1.AssetVersion](t, resp.Body.String())
	resp = api.Delete(fmt.Sprintf("/versions/%d", asset.DefaultVersion.ID))
	expectReason(t, resp, http.StatusConflict, catalog.ReasonDefaultVersion, "")

	resp = api.Patch(fmt.Sprintf("/assets/%d", asset.ID), map[string]any{"default_version_id": release.ID, "exposure": "internet_facing"})
	expect(t, resp, http.StatusOK)
	asset = decode[v1.Asset](t, resp.Body.String())
	if asset.DefaultVersion.ID != release.ID || asset.Exposure != "internet_facing" || asset.Environment != "none" {
		t.Errorf("patched asset = %+v (unspecified fields must stay unchanged)", asset)
	}

	resp = api.Get(fmt.Sprintf("/assets/%d/versions?limit=1", asset.ID))
	expect(t, resp, http.StatusOK)
	page := decode[v1.AssetVersionList](t, resp.Body.String())
	if len(page.Items) != 1 || page.NextCursor == "" {
		t.Fatalf("first page = %+v", page)
	}
	resp = api.Get(fmt.Sprintf("/assets/%d/versions?limit=1&cursor=%s", asset.ID, page.NextCursor))
	page2 := decode[v1.AssetVersionList](t, resp.Body.String())
	if len(page2.Items) != 1 || page2.NextCursor != "" || page2.Items[0].ID == page.Items[0].ID {
		t.Errorf("second page = %+v", page2)
	}
	resp = api.Get("/products?cursor=bogus!")
	expectReason(t, resp, http.StatusUnprocessableEntity, "invalid", "query.cursor")

	// Archiving and deletion rules.
	resp = api.Delete(fmt.Sprintf("/teams/%d", team.ID))
	expectReason(t, resp, http.StatusConflict, catalog.ReasonNotEmpty, "")
	resp = api.Patch(fmt.Sprintf("/products/%d", product.ID), map[string]any{"archived": true})
	expect(t, resp, http.StatusOK)
	if p := decode[v1.Product](t, resp.Body.String()); !p.Archived || p.ArchivedAt == nil {
		t.Errorf("archived product = %+v", p)
	}
	resp = api.Patch(fmt.Sprintf("/assets/%d", asset.ID), map[string]any{"name": "x"})
	expectReason(t, resp, http.StatusConflict, catalog.ReasonParentArchived, "")

	resp = api.Get("/products")
	if list := decode[v1.ProductList](t, resp.Body.String()); len(list.Items) != 0 {
		t.Errorf("archived product listed by default: %+v", list)
	}
	resp = api.Get("/products?include_archived=true&q=CHECK")
	if list := decode[v1.ProductList](t, resp.Body.String()); len(list.Items) != 1 {
		t.Errorf("include_archived search = %s", resp.Body.String())
	}

	for _, path := range []string{fmt.Sprintf("/assets/%d", asset.ID), fmt.Sprintf("/products/%d", product.ID), fmt.Sprintf("/teams/%d", team.ID)} {
		resp = api.Delete(path)
		expect(t, resp, http.StatusNoContent)
	}
}

func TestCatalogBodyLimit(t *testing.T) {
	t.Parallel()
	api := newCatalogAPI(t)
	resp := api.Post("/teams", strings.NewReader(`{"slug":"a","name":"`+strings.Repeat("x", 20*1024)+`"}`))
	if resp.Code != http.StatusRequestEntityTooLarge {
		t.Errorf("status = %d, want 413", resp.Code)
	}
}
