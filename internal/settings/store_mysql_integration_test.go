//go:build integration

package settings_test

import (
	"encoding/json"
	"errors"
	"reflect"
	"testing"

	"github.com/synt0x-lab/triagex/internal/platform/database/dbtest"
	"github.com/synt0x-lab/triagex/internal/settings"
)

func TestMySQLStore(t *testing.T) {
	store := settings.NewMySQLStore(dbtest.OpenMigrated(t))
	ctx := t.Context()

	// Empty table: List returns an empty, non-nil slice; Get reports ErrNotFound.
	all, err := store.List(ctx)
	if err != nil {
		t.Fatalf("List() error = %v", err)
	}
	if all == nil || len(all) != 0 {
		t.Fatalf("List() = %#v, want empty non-nil slice", all)
	}
	if _, err := store.Get(ctx, "triage.approval"); !errors.Is(err, settings.ErrNotFound) {
		t.Fatalf("Get(missing) error = %v, want ErrNotFound", err)
	}

	// Insert, then overwrite via the upsert path.
	mustSet(t, store, "triage.approval", `{"required": false}`)
	mustSet(t, store, "triage.approval", `{"required": true, "approvers": 2}`)
	mustSet(t, store, "asset.auto_archive", `{"after_days": 90}`)

	got, err := store.Get(ctx, "triage.approval")
	if err != nil {
		t.Fatalf("Get() error = %v", err)
	}
	assertJSONEqual(t, got, `{"required": true, "approvers": 2}`)

	all, err = store.List(ctx)
	if err != nil {
		t.Fatalf("List() error = %v", err)
	}
	keys := make([]string, 0, len(all))
	for _, s := range all {
		keys = append(keys, s.Key)
		if s.UpdatedAt.IsZero() {
			t.Errorf("setting %q has zero UpdatedAt", s.Key)
		}
	}
	if want := []string{"asset.auto_archive", "triage.approval"}; !reflect.DeepEqual(keys, want) {
		t.Errorf("List() keys = %v, want %v", keys, want)
	}
}

func mustSet(t *testing.T, store *settings.MySQLStore, key, value string) {
	t.Helper()
	if err := store.Set(t.Context(), key, json.RawMessage(value)); err != nil {
		t.Fatalf("Set(%q) error = %v", key, err)
	}
}

// assertJSONEqual compares JSON semantically: MySQL normalizes stored JSON documents
// (key order, whitespace), so a byte comparison would be brittle.
func assertJSONEqual(t *testing.T, got json.RawMessage, want string) {
	t.Helper()
	var g, w any
	if err := json.Unmarshal(got, &g); err != nil {
		t.Fatalf("unmarshal got %s: %v", got, err)
	}
	if err := json.Unmarshal([]byte(want), &w); err != nil {
		t.Fatalf("unmarshal want %s: %v", want, err)
	}
	if !reflect.DeepEqual(g, w) {
		t.Errorf("value = %s, want %s", got, want)
	}
}
