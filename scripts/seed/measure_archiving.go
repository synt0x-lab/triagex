package main

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"strings"
	"time"

	"github.com/synt0x-lab/triagex/internal/authz"
	"github.com/synt0x-lab/triagex/internal/catalog"
	"github.com/synt0x-lab/triagex/internal/settings"
)

// measureVersionPrefix names the versions that measureArchiving adds and removes.
const measureVersionPrefix = "measure-archiving/"

// measureArchiving times automatic version archiving at the target of 100,000 versions:
// it adds that many active branch versions to the seeded assets (half stale, a tenth of
// those never scanned), times a dry run, the preview and an enabled run, and then removes
// them again. Versions of the seeded catalog that the enabled run archives are restored,
// and the setting is put back as it was. Archiving is audited, so the audit key ring must
// be installed.
func measureArchiving(ctx context.Context, db *sql.DB, out io.Writer, versions int) (err error) {
	store := settings.NewMySQLStore(db)
	saved := map[string][]byte{}
	for _, key := range []string{catalog.SettingVersionArchiving, catalog.SettingVersionArchivingLastRun} {
		v, err := store.Get(ctx, key)
		switch {
		case err == nil:
			saved[key] = v
		case !errors.Is(err, settings.ErrNotFound):
			return err
		}
	}
	defer func() {
		err = errors.Join(err, cleanupArchiving(context.WithoutCancel(ctx), db, saved))
	}()

	start := time.Now()
	stale, err := addMeasureVersions(ctx, db, versions)
	if err != nil {
		return err
	}
	fmt.Fprintf(out, "added %d versions (%d stale) in %s\n\n", versions, stale, time.Since(start).Round(time.Millisecond))

	svc := catalog.NewService(catalog.Options{DB: db, Authorizer: authz.System{}})
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	fmt.Fprintf(out, "%-30s %10s %8s %9s\n", "case", "time", "stale", "archived")
	for _, mode := range []catalog.ArchivingMode{catalog.ArchivingDryRun, catalog.ArchivingEnabled} {
		if _, err := svc.SetVersionArchiving(ctx, catalog.VersionArchiving{Mode: mode, BranchDays: 30}); err != nil {
			return err
		}
		if mode == catalog.ArchivingDryRun {
			t := time.Now()
			p, err := svc.VersionArchivingPreview(ctx)
			if err != nil {
				return err
			}
			fmt.Fprintf(out, "%-30s %10s %8d %9s\n", "preview", time.Since(t).Round(time.Millisecond), p.Total, "-")
		}
		t := time.Now()
		run, err := svc.ArchiveStaleVersions(ctx, log)
		if err != nil {
			return err
		}
		fmt.Fprintf(out, "%-30s %10s %8d %9d\n", "run ("+string(mode)+")", time.Since(t).Round(time.Millisecond), run.Stale, run.Archived)
		if run.Archived > 0 {
			fmt.Fprintf(out, "%-30s %10s\n", "  per archived version", (time.Since(t) / time.Duration(run.Archived)).Round(time.Microsecond))
		}
	}
	return nil
}

// addMeasureVersions adds n branch versions round-robin to the seeded assets and
// returns how many of them are stale at a threshold of 30 days.
func addMeasureVersions(ctx context.Context, db *sql.DB, n int) (int, error) {
	var assets []int64
	rows, err := db.QueryContext(ctx, "SELECT id FROM assets WHERE archived_at IS NULL ORDER BY id")
	if err != nil {
		return 0, err
	}
	defer rows.Close()
	for rows.Next() {
		var id int64
		if err := rows.Scan(&id); err != nil {
			return 0, err
		}
		assets = append(assets, id)
	}
	if err := rows.Err(); err != nil {
		return 0, err
	}
	if len(assets) == 0 {
		return 0, errors.New("the database has no assets; seed it first")
	}
	const batch = 1000
	now := time.Now().UTC()
	stale := 0
	for from := 0; from < n; from += batch {
		var b strings.Builder
		b.WriteString("INSERT INTO versions (asset_id, name, kind, state, created_at, last_scan_at) VALUES ")
		args := make([]any, 0, batch*5)
		for i := from; i < min(from+batch, n); i++ {
			if i > from {
				b.WriteString(",")
			}
			b.WriteString("(?, ?, 'branch', 'active', ?, ?)")
			created := now.AddDate(0, 0, -90)
			var scanned any = now.AddDate(0, 0, -(i % 20)) // fresh: 0 to 19 days
			switch {
			case i%2 == 1 && i%20 == 1:
				scanned = nil // never scanned, created 90 days ago: stale
				stale++
			case i%2 == 1:
				scanned = now.AddDate(0, 0, -(31 + i%60))
				stale++
			}
			args = append(args, assets[i%len(assets)], fmt.Sprintf("%s%07d", measureVersionPrefix, i), created, scanned)
		}
		if _, err := db.ExecContext(ctx, b.String(), args...); err != nil {
			return 0, fmt.Errorf("adding versions: %w", err)
		}
	}
	return stale, nil
}

// cleanupArchiving removes the measured versions, restores seeded versions that the
// enabled run archived, and puts the settings back as saved (absent ones deleted).
func cleanupArchiving(ctx context.Context, db *sql.DB, saved map[string][]byte) error {
	var errs []error
	for {
		res, err := db.ExecContext(ctx, "DELETE FROM versions WHERE name LIKE ? LIMIT 5000", measureVersionPrefix+"%")
		if err != nil {
			errs = append(errs, err)
			break
		}
		if n, _ := res.RowsAffected(); n == 0 {
			break
		}
	}
	// No version had the mark before the measurement ran on this database.
	if _, err := db.ExecContext(ctx,
		"UPDATE versions SET state = 'active', archived_automatically = FALSE WHERE archived_automatically"); err != nil {
		errs = append(errs, err)
	}
	// Seeded versions with open findings that the run archived were announced; the
	// measurement delivers nothing.
	if _, err := db.ExecContext(ctx, "DELETE FROM notification_outbox WHERE event = 'version_archived'"); err != nil {
		errs = append(errs, err)
	}
	store := settings.NewMySQLStore(db)
	for _, key := range []string{catalog.SettingVersionArchiving, catalog.SettingVersionArchivingLastRun} {
		if v, ok := saved[key]; ok {
			errs = append(errs, store.Set(ctx, key, v))
		} else if _, err := db.ExecContext(ctx, "DELETE FROM instance_settings WHERE setting_key = ?", key); err != nil {
			errs = append(errs, err)
		}
	}
	return errors.Join(errs...)
}
