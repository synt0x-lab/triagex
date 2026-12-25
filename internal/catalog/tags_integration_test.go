//go:build integration

package catalog_test

import (
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"testing"

	"github.com/synt0x-lab/triagex/internal/audit"
	"github.com/synt0x-lab/triagex/internal/authz"
	"github.com/synt0x-lab/triagex/internal/catalog"
)

// newTagEnv is an env whose principal (user 7) exists: tags record their author.
func newTagEnv(t *testing.T) *env {
	t.Helper()
	e := newEnv(t)
	if _, err := e.db.ExecContext(t.Context(), "INSERT INTO users (id, username, display_name) VALUES (7, 'alice', 'Alice')"); err != nil {
		t.Fatal(err)
	}
	return e
}

func (e *env) tag(t *testing.T, name string) catalog.Tag {
	t.Helper()
	tag, err := e.svc.CreateTag(e.ctx, catalog.TagInput{Name: name})
	if err != nil {
		t.Fatalf("CreateTag(%s) error = %v", name, err)
	}
	return tag
}

func TestTagCatalog(t *testing.T) {
	t.Parallel()
	e := newTagEnv(t)

	// Names are lowered; key:value pairs keep their parts.
	pii, err := e.svc.CreateTag(e.ctx, catalog.TagInput{Name: " Data:PII ", Description: "Personal  data"})
	if err != nil {
		t.Fatal(err)
	}
	if pii.Name != "data:pii" || pii.Key != "data" || pii.Value != "pii" || pii.Description != "Personal data" || pii.CreatedBy != "alice" {
		t.Errorf("created tag = %+v", pii)
	}
	if ev := e.lastEvent(t); ev.Action != audit.ActionTagCreate || ev.TargetType != audit.TargetTypeTag {
		t.Errorf("audit = %s %s", ev.Action, ev.TargetType)
	}
	_, err = e.svc.CreateTag(e.ctx, catalog.TagInput{Name: "data:pii"})
	wantConflict(t, err, catalog.ReasonNameTaken)
	for _, bad := range []string{"", "pci dss", "a:b:c", "ä", ":x", "x:", string(make([]byte, 65))} {
		_, err := e.svc.CreateTag(e.ctx, catalog.TagInput{Name: bad})
		wantValidation(t, err, "name")
	}

	// Only the description changes; an unchanged one records nothing.
	updated, err := e.svc.UpdateTag(e.ctx, pii.ID, "Personally identifiable information")
	if err != nil || updated.Description != "Personally identifiable information" || updated.Name != "data:pii" {
		t.Fatalf("UpdateTag = %+v, %v", updated, err)
	}
	before := len(e.events(t))
	if _, err := e.svc.UpdateTag(e.ctx, pii.ID, "Personally identifiable information"); err != nil {
		t.Fatal(err)
	}
	if n := len(e.events(t)); n != before {
		t.Errorf("an unchanged description recorded %d events", n-before)
	}
	if _, err := e.svc.UpdateTag(e.ctx, pii.ID+100, "x"); !errors.Is(err, catalog.ErrNotFound) {
		t.Errorf("UpdateTag(missing) = %v, want ErrNotFound", err)
	}

	// The catalog is managed with tag.manage only; everyone with catalog.view reads
	// it, without the usage.
	e.policy.deny(authz.TagManage)
	for name, f := range map[string]func() error{
		"create": func() error { _, err := e.svc.CreateTag(e.ctx, catalog.TagInput{Name: "pci"}); return err },
		"update": func() error { _, err := e.svc.UpdateTag(e.ctx, pii.ID, "x"); return err },
		"delete": func() error { return e.svc.DeleteTag(e.ctx, pii.ID) },
	} {
		if err := f(); !errors.Is(err, authz.ErrForbidden) {
			t.Errorf("%s without tag.manage = %v, want forbidden", name, err)
		}
	}
	tags, err := e.svc.ListTags(e.ctx)
	if err != nil || len(tags) != 1 || tags[0].Usage != nil {
		t.Errorf("ListTags without tag.manage = %+v, %v", tags, err)
	}
	e.policy.restrict(authz.Filter{})
	if tags, err := e.svc.ListTags(e.ctx); err != nil || len(tags) != 0 {
		t.Errorf("ListTags without catalog.view = %+v, %v", tags, err)
	}
}

func TestTagLimit(t *testing.T) {
	t.Parallel()
	e := newTagEnv(t)
	for i := range catalog.MaxTags {
		if _, err := e.db.ExecContext(e.ctx, "INSERT INTO tags (tag_key, created_at, updated_at) VALUES (?, NOW(6), NOW(6))", fmt.Sprintf("t%d", i)); err != nil {
			t.Fatal(err)
		}
	}
	_, err := e.svc.CreateTag(e.ctx, catalog.TagInput{Name: "one-more"})
	wantConflict(t, err, catalog.ReasonTooManyTags)
}

func TestApplyingTags(t *testing.T) {
	t.Parallel()
	e := newTagEnv(t)
	e.tag(t, "pci")
	pii := e.tag(t, "data:pii")
	e.tag(t, "tier:1")
	team := e.team(t, "payments", "Payments")

	// Products: tags on create, normalized and sorted; unknown tags are refused.
	p, err := e.svc.CreateProduct(e.ctx, catalog.ProductInput{TeamID: team.ID, Slug: "checkout", Name: "Checkout", Tags: []string{"PCI", "data:pii", "pci"}})
	if err != nil || !slices.Equal(p.Tags, []string{"data:pii", "pci"}) {
		t.Fatalf("CreateProduct with tags = %v, %v", p.Tags, err)
	}
	if ev := e.lastEvent(t); ev.Action != audit.ActionProductCreate || detail(t, ev, "tags") != `["data:pii","pci"]` {
		t.Errorf("create event = %s %s", ev.Action, ev.Details)
	}
	_, err = e.svc.CreateProduct(e.ctx, catalog.ProductInput{TeamID: team.ID, Slug: "other", Name: "Other", Tags: []string{"nope"}})
	wantValidation(t, err, "tags")
	tooMany := make([]string, catalog.MaxTagsPerSubject+1)
	for i := range tooMany {
		tooMany[i] = fmt.Sprintf("t%d", i)
	}
	_, err = e.svc.CreateProduct(e.ctx, catalog.ProductInput{TeamID: team.ID, Slug: "other", Name: "Other", Tags: tooMany})
	wantValidation(t, err, "tags")

	// Assets: own tags and the product's.
	a, err := e.svc.CreateAsset(e.ctx, catalog.AssetInput{
		ProductID: p.ID, Type: catalog.AssetRepository, Identifier: "https://github.com/acme/checkout", Tags: []string{"tier:1"},
	})
	if err != nil || !slices.Equal(a.Tags, []string{"tier:1"}) || !slices.Equal(a.ProductTags, []string{"data:pii", "pci"}) {
		t.Fatalf("CreateAsset with tags = %v / %v, %v", a.Tags, a.ProductTags, err)
	}
	if got := a.EffectiveTags(); !slices.Equal(got, []string{"data:pii", "pci", "tier:1"}) {
		t.Errorf("effective tags = %v", got)
	}
	plain := e.asset(t, p.ID, catalog.AssetHost, "db.internal")

	// Updates replace the tags; the change is audited with both sets.
	p, err = e.svc.UpdateProduct(e.ctx, p.ID, catalog.ProductPatch{Tags: &[]string{"pci"}})
	if err != nil || !slices.Equal(p.Tags, []string{"pci"}) {
		t.Fatalf("UpdateProduct tags = %v, %v", p.Tags, err)
	}
	if ev := e.lastEvent(t); ev.Action != audit.ActionProductUpdate || detail(t, ev, "changes") != `{"tags":{"from":["data:pii","pci"],"to":["pci"]}}` {
		t.Errorf("update event = %s %s", ev.Action, ev.Details)
	}
	got, err := e.svc.GetAsset(e.ctx, a.ID)
	if err != nil || !slices.Equal(got.ProductTags, []string{"pci"}) {
		t.Errorf("inherited tags after the product change = %v, %v", got.ProductTags, err)
	}
	if _, err := e.svc.UpdateAsset(e.ctx, a.ID, catalog.AssetPatch{Tags: &[]string{}}); err != nil {
		t.Fatal(err)
	}
	if got, _ := e.svc.GetAsset(e.ctx, a.ID); len(got.Tags) != 0 {
		t.Errorf("asset tags after clearing = %v", got.Tags)
	}
	if _, err := e.svc.UpdateAsset(e.ctx, a.ID, catalog.AssetPatch{Tags: &[]string{"data:pii", "tier:1"}}); err != nil {
		t.Fatal(err)
	}

	// Archived subjects are read-only, tags included.
	if _, err := e.svc.UpdateAsset(e.ctx, plain.ID, catalog.AssetPatch{Archived: ptr(true)}); err != nil {
		t.Fatal(err)
	}
	_, err = e.svc.UpdateAsset(e.ctx, plain.ID, catalog.AssetPatch{Tags: &[]string{"pci"}})
	wantConflict(t, err, catalog.ReasonArchived)

	// List filters: products by their own tags, assets by their effective tags.
	other := e.product(t, team.ID, "other", "Other")
	e.asset(t, other.ID, catalog.AssetHost, "web.internal")
	names := func(items []catalog.Asset) []string {
		var out []string
		for _, a := range items {
			out = append(out, a.Name)
		}
		return out
	}
	products, err := e.svc.ListProducts(e.ctx, catalog.ProductListOptions{Tags: []string{"pci"}})
	if err != nil || len(products.Items) != 1 || products.Items[0].ID != p.ID || !slices.Equal(products.Items[0].Tags, []string{"pci"}) {
		t.Errorf("products tagged pci = %+v, %v", products.Items, err)
	}
	assets, err := e.svc.ListAssets(e.ctx, catalog.AssetListOptions{Tags: []string{"pci"}, IncludeArchived: true})
	if err != nil || len(assets.Items) != 2 {
		t.Errorf("assets with effective tag pci = %v, %v", names(assets.Items), err)
	}
	assets, err = e.svc.ListAssets(e.ctx, catalog.AssetListOptions{Tags: []string{"data:pii"}})
	if err != nil || len(assets.Items) != 1 || assets.Items[0].ID != a.ID {
		t.Errorf("assets with own tag data:pii = %v, %v", names(assets.Items), err)
	}
	for _, unknown := range [][]string{{"nope"}, {"nope", "other:x"}} {
		if page, err := e.svc.ListAssets(e.ctx, catalog.AssetListOptions{Tags: unknown}); err != nil || len(page.Items) != 0 {
			t.Errorf("assets with unknown tags %v = %v, %v", unknown, names(page.Items), err)
		}
	}
	if _, err := e.svc.ListProducts(e.ctx, catalog.ProductListOptions{Tags: []string{"no tag"}}); err == nil {
		t.Error("an invalid tag filter was accepted")
	}

	// Deleting a tag removes it everywhere and counts the subjects.
	tags, err := e.svc.ListTags(e.ctx)
	if err != nil {
		t.Fatal(err)
	}
	for _, tg := range tags {
		if tg.Name == "data:pii" && (tg.Usage == nil || *tg.Usage != catalog.TagUsage{Products: 0, Assets: 1}) {
			t.Errorf("usage of data:pii = %+v", tg.Usage)
		}
	}
	if err := e.svc.DeleteTag(e.ctx, pii.ID); err != nil {
		t.Fatal(err)
	}
	if ev := e.lastEvent(t); ev.Action != audit.ActionTagDelete || detail(t, ev, "assets_untagged") != "1" {
		t.Errorf("delete event = %s %s", ev.Action, ev.Details)
	}
	if got, _ := e.svc.GetAsset(e.ctx, a.ID); !slices.Equal(got.Tags, []string{"tier:1"}) {
		t.Errorf("asset tags after deleting data:pii = %v", got.Tags)
	}

	// Deleting a product or an asset takes its tags along.
	if err := e.svc.DeleteAsset(e.ctx, a.ID); err != nil {
		t.Fatal(err)
	}
	var n int
	if err := e.db.QueryRowContext(e.ctx, "SELECT COUNT(*) FROM asset_tags WHERE asset_id = ?", a.ID).Scan(&n); err != nil || n != 0 {
		t.Errorf("asset tags of a deleted asset = %d, %v", n, err)
	}
}

// detail returns a field of an event's details as compact JSON.
func detail(t *testing.T, ev audit.Entry, key string) string {
	t.Helper()
	var details map[string]any
	if err := json.Unmarshal(ev.Details, &details); err != nil {
		t.Fatal(err)
	}
	b, err := json.Marshal(details[key])
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}
