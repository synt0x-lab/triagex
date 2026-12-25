package main

import (
	"context"
	"database/sql"
	"fmt"
	"io"
	"log/slog"
	"time"

	"github.com/synt0x-lab/triagex/internal/authz"
	"github.com/synt0x-lab/triagex/internal/importer"
)

// measureLicenseReevaluation times the license.reevaluate job over the 20 million
// version components of the component measurement (target < 5 min after a
// policy change). The policy is the measurement's: it is reset first and restored by
// cleanupComponents.
func measureLicenseReevaluation(ctx context.Context, db *sql.DB, out io.Writer) error {
	svc := importer.NewService(importer.Options{
		DB: db, Authorizer: authz.System{}, Logger: slog.New(slog.NewTextHandler(io.Discard, nil)),
	})
	steps := []struct {
		name, document string
	}{
		// The first run evaluates everything (no evaluated state): the upgrade.
		{"first run (full)", ""},
		// GPL-3.0-only from denied to review: the versions with the GPL packages.
		{"GPL-3.0-only denied → review", `{"default":"review","unrecognized":"review","not_reported":"allowed","include_os_packages":false,
			"licenses":{"Apache-2.0":"allowed","GPL-3.0-only":"review"}}`},
		// A license no component has: the scan alone.
		{"a license nobody uses", `{"default":"review","unrecognized":"review","not_reported":"allowed","include_os_packages":false,
			"licenses":{"Apache-2.0":"allowed","GPL-3.0-only":"review","Zed":"denied"}}`},
	}
	fmt.Fprintf(out, "\nlicense re-evaluation over %d version components (target < 5 min)\n", componentProducts*componentVersions*componentsPerVer)
	for i, step := range steps {
		if step.document != "" {
			if _, err := db.ExecContext(ctx, "UPDATE license_policy SET schema_version = 1, document = ?, revision = ? WHERE id = 1",
				step.document, i); err != nil {
				return err
			}
		}
		start := time.Now()
		st, err := svc.ReevaluateLicenses(ctx)
		if err != nil {
			return fmt.Errorf("%s: %w", step.name, err)
		}
		fmt.Fprintf(out, "  %-32s %10s  read %d, %d scopes (%d skipped), new %d, mitigated %d, unchanged %d\n",
			step.name, time.Since(start).Round(time.Millisecond), st.Scanned, st.Scopes, st.Skipped,
			st.Changes.New, st.Changes.Mitigated, st.Changes.Unchanged)
	}
	return nil
}

// licensePolicyRow is the license policy as the measurement found it.
type licensePolicyRow struct {
	schemaVersion, revision, updatedBy, evaluatedRevision, evaluatedNormalizer sql.NullInt64
	document, evaluatedDocument                                                sql.NullString
	updatedAt, evaluatedAt                                                     sql.NullTime
}

func saveLicensePolicy(ctx context.Context, db *sql.DB) (*licensePolicyRow, error) {
	var r licensePolicyRow
	err := db.QueryRowContext(ctx, `SELECT schema_version, CAST(document AS CHAR), revision, updated_by, updated_at,
		evaluated_revision, CAST(evaluated_document AS CHAR), evaluated_normalizer, evaluated_at FROM license_policy WHERE id = 1`).
		Scan(&r.schemaVersion, &r.document, &r.revision, &r.updatedBy, &r.updatedAt,
			&r.evaluatedRevision, &r.evaluatedDocument, &r.evaluatedNormalizer, &r.evaluatedAt)
	return &r, err
}

// restore writes the saved policy back; the measurement's findings are gone by then,
// so the instance's evaluated state is right again.
func (r *licensePolicyRow) restore(ctx context.Context, db *sql.DB) error {
	_, err := db.ExecContext(ctx, `UPDATE license_policy SET schema_version = ?, document = ?, revision = ?, updated_by = ?,
		updated_at = ?, evaluated_revision = ?, evaluated_document = ?, evaluated_normalizer = ?, evaluated_at = ? WHERE id = 1`,
		r.schemaVersion, r.document, r.revision, r.updatedBy, r.updatedAt,
		r.evaluatedRevision, r.evaluatedDocument, r.evaluatedNormalizer, r.evaluatedAt)
	return err
}

// cleanupLicenseFindings removes the findings of the measurement's products, with
// their sources, occurrences and history, the scopes and the dashboard change log.
func cleanupLicenseFindings(ctx context.Context, db *sql.DB, products string) error {
	findings := "SELECT id FROM findings WHERE product_id IN (" + products + ")"
	batched := []string{
		"DELETE FROM occurrence_sources WHERE occurrence_id IN (SELECT id FROM occurrences WHERE finding_id IN (" + findings + ")) LIMIT 50000",
		"DELETE FROM finding_events WHERE finding_id IN (" + findings + ") LIMIT 50000",
		"DELETE FROM occurrences WHERE finding_id IN (" + findings + ") LIMIT 50000",
		"DELETE FROM finding_sources WHERE finding_id IN (" + findings + ") LIMIT 50000",
		"DELETE FROM findings WHERE product_id IN (" + products + ") LIMIT 50000",
		"DELETE FROM scan_scopes WHERE version_id IN (SELECT v.id FROM versions v JOIN assets a ON a.id = v.asset_id WHERE a.product_id IN (" + products + ")) LIMIT 50000",
		"DELETE FROM metrics_changes WHERE product_id IN (" + products + ") LIMIT 50000",
	}
	for _, q := range batched {
		for {
			res, err := db.ExecContext(ctx, q)
			if err != nil {
				return fmt.Errorf("%s: %w", q, err)
			}
			if n, _ := res.RowsAffected(); n == 0 {
				break
			}
		}
	}
	return nil
}
