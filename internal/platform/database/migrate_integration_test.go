//go:build integration

package database_test

import (
	"io"
	"log/slog"
	"testing"

	"github.com/synt0x-lab/triagex/internal/platform/database"
	"github.com/synt0x-lab/triagex/internal/platform/database/dbtest"
)

func TestMigrateAgainstMySQL(t *testing.T) {
	db := dbtest.Open(t)
	ctx := t.Context()
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))

	// Applying twice must be idempotent.
	for range 2 {
		if err := database.Migrate(ctx, db, logger); err != nil {
			t.Fatalf("Migrate() error = %v", err)
		}
	}

	statuses, err := database.Status(ctx, db)
	if err != nil {
		t.Fatalf("Status() error = %v", err)
	}
	for _, s := range statuses {
		if !s.Applied {
			t.Errorf("migration %s not applied", s.File)
		}
	}
}
