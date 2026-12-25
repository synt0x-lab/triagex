//go:build integration

package database_test

import (
	"testing"

	"github.com/synt0x-lab/triagex/internal/platform/database"
	"github.com/synt0x-lab/triagex/internal/platform/database/dbtest"
)

// TestMigrationsRoundTrip rolls every migration back and applies them again, so
// that the Down sections stay usable for recovering from a failed upgrade. Rolled back,
// the schema holds nothing but the migration table.
func TestMigrationsRoundTrip(t *testing.T) {
	db := dbtest.Open(t)
	ctx := t.Context()
	p, err := database.NewMigrationProvider(db)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := p.Up(ctx); err != nil {
		t.Fatalf("Up() error = %v", err)
	}
	if _, err := p.DownTo(ctx, 0); err != nil {
		t.Fatalf("DownTo(0) error = %v", err)
	}
	var left string
	if err := db.QueryRowContext(ctx, `SELECT COALESCE(GROUP_CONCAT(name ORDER BY name), '') FROM (
		SELECT TABLE_NAME AS name FROM information_schema.TABLES WHERE TABLE_SCHEMA = DATABASE()
		UNION ALL SELECT TRIGGER_NAME FROM information_schema.TRIGGERS WHERE TRIGGER_SCHEMA = DATABASE()) AS objects`).Scan(&left); err != nil {
		t.Fatal(err)
	}
	if left != "goose_db_version" {
		t.Errorf("after DownTo(0): %s, want goose_db_version only", left)
	}
	if _, err := p.Up(ctx); err != nil {
		t.Fatalf("Up() after DownTo(0) error = %v", err)
	}
}
