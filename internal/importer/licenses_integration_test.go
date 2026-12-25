//go:build integration

package importer_test

import (
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/synt0x-lab/triagex/internal/catalog"
	"github.com/synt0x-lab/triagex/internal/finding"
	"github.com/synt0x-lab/triagex/internal/importer"
	"github.com/synt0x-lab/triagex/internal/importer/parser"
)

// License findings.

// licensedCDX returns a CycloneDX SBOM of tool listing npm packages
// "name@version=license expression"; an empty expression is no license data.
func licensedCDX(tool string, packages ...string) []byte {
	var comps []string
	for i, p := range packages {
		pkg, expr, _ := strings.Cut(p, "=")
		name, version, _ := strings.Cut(pkg, "@")
		lic := ""
		if expr != "" {
			lic = fmt.Sprintf(`,"licenses":[{"expression":%q}]`, expr)
		}
		comps = append(comps, fmt.Sprintf(`{"bom-ref":"c%d","type":"library","name":%q,"version":%q,"purl":"pkg:npm/%s@%s"%s}`,
			i, name, version, name, version, lic))
	}
	return []byte(`{"bomFormat":"CycloneDX","specVersion":"1.6","metadata":{"tools":{"components":[{"name":"` + tool +
		`","version":"1.0"}]}},"components":[` + strings.Join(comps, ",") + `]}`)
}

// licenseFindings returns the license findings as "package rule severity open:N sources:N".
func licenseFindings(t *testing.T, e *env) []string {
	t.Helper()
	rows, err := e.db.QueryContext(t.Context(), `SELECT f.package, f.rule_id, f.severity, f.open_count,
			(SELECT COUNT(*) FROM finding_sources s WHERE s.finding_id = f.id)
		FROM findings f WHERE f.kind = 'license' ORDER BY 1, 2`)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	var out []string
	for rows.Next() {
		var pkg, rule, sev string
		var open, sources int
		if err := rows.Scan(&pkg, &rule, &sev, &open, &sources); err != nil {
			t.Fatal(err)
		}
		out = append(out, fmt.Sprintf("%s %s %s open:%d sources:%d", pkg, rule, sev, open, sources))
	}
	if err := rows.Err(); err != nil {
		t.Fatal(err)
	}
	return out
}

func wantFindings(t *testing.T, step string, got []string, want ...string) {
	t.Helper()
	if strings.Join(got, "\n") != strings.Join(want, "\n") {
		t.Errorf("%s: license findings\n got %q\nwant %q", step, got, want)
	}
}

func (e *env) succeeded(t *testing.T, s importer.Scan) importer.Scan {
	t.Helper()
	s = e.wait(t, s.ID)
	if s.Status != importer.StatusSucceeded {
		t.Fatalf("scan %d: %s %s %s", s.ID, s.Status, s.ErrorCode, s.ErrorMessage)
	}
	return s
}

// TestImportLicenseFindings: an SBOM's components give license findings by the
// default policy, which follow the components like any finding and are one finding
// per package and license across tools.
func TestImportLicenseFindings(t *testing.T) {
	t.Parallel()
	e := setup(t, importer.Limits{})
	repo := importer.Target{AssetType: catalog.AssetRepository, Asset: "https://github.com/acme/shop", Version: "main"}

	first := e.succeeded(t, e.uploadTo(t, repo, parser.FormatCycloneDX, licensedCDX("syft",
		"express@4.17.1=MIT",
		"gpl-lib@1.0.0=GPL-3.0-only",
		"gpl-lib@1.1.0=GPL-3.0-only", // two versions of a package: one finding
		"dual@1.0.0=MIT OR GPL-3.0-only",
		"both@1.0.0=MIT AND GPL-2.0+",
		"lgpl@1.0.0=LGPL-2.1-or-later",
		"weird@1.0.0=Acme Proprietary",
		"silent@1.0.0=",
	)))
	// Two versions of gpl-lib are one finding, not a duplicate; MIT and the choice of
	// MIT are allowed; no license data is allowed by default.
	if first.Stats.Findings != 4 || first.Stats.ByKind[parser.KindLicense] != 4 || first.Stats.Changes == nil ||
		first.Stats.Changes.New != 4 || first.Stats.Changes.Duplicates != 0 {
		t.Errorf("first: stats = %+v, changes %+v", first.Stats, first.Stats.Changes)
	}
	wantFindings(t, "first", licenseFindings(t, e),
		"pkg:npm/both GPL-2.0-or-later high open:1 sources:1",
		"pkg:npm/gpl-lib GPL-3.0-only high open:1 sources:1",
		"pkg:npm/lgpl LGPL-2.1-or-later medium open:1 sources:1",
		"pkg:npm/weird unrecognized medium open:1 sources:1",
	)

	// The next SBOM no longer lists gpl-lib: its license finding is mitigated.
	second := e.succeeded(t, e.uploadTo(t, repo, parser.FormatCycloneDX, licensedCDX("syft",
		"express@4.17.1=MIT", "both@1.0.0=MIT AND GPL-2.0+", "lgpl@1.0.0=LGPL-2.1-or-later", "weird@1.0.0=Acme Proprietary",
	)))
	if second.Stats.Changes == nil || second.Stats.Changes.Mitigated != 1 || second.Stats.Changes.Unchanged != 3 {
		t.Errorf("second: changes = %+v", second.Stats.Changes)
	}
	// Another tool listing lgpl, in another version, reports the same finding.
	e.succeeded(t, e.uploadTo(t, repo, parser.FormatCycloneDX, licensedCDX("cdxgen", "lgpl@1.0.1=LGPL-2.1-or-later")))
	wantFindings(t, "cdxgen", licenseFindings(t, e),
		"pkg:npm/both GPL-2.0-or-later high open:1 sources:1",
		"pkg:npm/gpl-lib GPL-3.0-only high open:0 sources:1",
		"pkg:npm/lgpl LGPL-2.1-or-later medium open:1 sources:2",
		"pkg:npm/weird unrecognized medium open:1 sources:1",
	)
}

// TestReevaluateLicenses: a policy change re-applies the license findings of the
// stored components that it affects, in the scope of their scans.
func TestReevaluateLicenses(t *testing.T) {
	t.Parallel()
	e := setup(t, importer.Limits{})
	repo := importer.Target{AssetType: catalog.AssetRepository, Asset: "https://github.com/acme/shop", Version: "main"}
	scan := e.succeeded(t, e.uploadTo(t, repo, parser.FormatCycloneDX, licensedCDX("syft",
		"express@4.17.1=MIT", "gpl-lib@1.0.0=GPL-3.0-only", "dual@1.0.0=MIT OR GPL-3.0-only", "weird@1.0.0=Acme Proprietary",
	)))
	ctx := t.Context()

	// The first run evaluates everything; the imports applied the same policy.
	st, err := e.svc.ReevaluateLicenses(ctx)
	if err != nil || !st.Full || st.Scanned != 4 || st.Scopes != 1 || st.Changes.New != 0 || st.Changes.Mitigated != 0 {
		t.Fatalf("first run = %+v, %v", st, err)
	}
	if st, err := e.svc.ReevaluateLicenses(ctx); err != nil || st.Scanned != 0 {
		t.Fatalf("idle run = %+v, %v", st, err)
	}

	// A stricter and a more lenient change at once: MIT denied, GPL-3.0 allowed,
	// unrecognized licenses allowed.
	before := time.Now()
	if _, err := e.db.ExecContext(ctx, `UPDATE license_policy SET schema_version = 1, revision = 1, updated_at = NOW(6),
		document = '{"default":"review","unrecognized":"allowed","not_reported":"allowed","include_os_packages":false,
			"licenses":{"MIT":"denied","GPL-3.0-only":"allowed"}}' WHERE id = 1`); err != nil {
		t.Fatal(err)
	}
	st, err = e.svc.ReevaluateLicenses(ctx)
	if err != nil {
		t.Fatal(err)
	}
	// express and dual (MIT OR GPL: GPL is allowed, so the choice is) change, gpl-lib
	// and weird no longer have findings; all in the one scope.
	if st.Full || st.Scanned != 4 || st.Scopes != 1 || st.Changes.New != 1 || st.Changes.Mitigated != 2 {
		t.Errorf("change = %+v", st)
	}
	wantFindings(t, "after change", licenseFindings(t, e),
		"pkg:npm/express MIT high open:1 sources:1",
		"pkg:npm/gpl-lib GPL-3.0-only high open:0 sources:1",
		"pkg:npm/weird unrecognized medium open:0 sources:1",
	)
	// The new finding is due from the change, and belongs to the scope's scan; the
	// history says why it changed.
	var firstSeen time.Time
	var scanID int64
	if err := e.db.QueryRowContext(ctx, `SELECT f.first_seen_at, o.first_scan_id FROM findings f JOIN occurrences o ON o.finding_id = f.id
		WHERE f.kind = 'license' AND f.package = 'pkg:npm/express'`).Scan(&firstSeen, &scanID); err != nil {
		t.Fatal(err)
	}
	if firstSeen.Before(before.Add(-time.Second)) || scanID != scan.ID {
		t.Errorf("express: first seen %v (change at %v), scan %d, want %d", firstSeen, before, scanID, scan.ID)
	}
	var reasons int
	if err := e.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM finding_events WHERE type = ? AND details->>'$.reason' = ?`,
		string(finding.EventOccurrenceMitigated), importer.ReasonLicensePolicy).Scan(&reasons); err != nil || reasons != 2 {
		t.Errorf("mitigation events with the reason = %d, %v", reasons, err)
	}
	// The vulnerability-free scan stays the scope's last; a new scan of the tool
	// still replaces the findings as usual.
	next := e.succeeded(t, e.uploadTo(t, repo, parser.FormatCycloneDX, licensedCDX("syft", "gpl-lib@1.0.0=GPL-3.0-only")))
	if next.Stats.Changes == nil || next.Stats.Changes.Mitigated != 1 || next.Stats.Findings != 0 {
		t.Errorf("next scan: stats %+v, changes %+v", next.Stats, next.Stats.Changes)
	}

	// Going back reopens gpl-lib; an archived version keeps its findings.
	if _, err := e.db.ExecContext(ctx, `UPDATE license_policy SET revision = 2, document = NULL, schema_version = NULL WHERE id = 1`); err != nil {
		t.Fatal(err)
	}
	if st, err := e.svc.ReevaluateLicenses(ctx); err != nil || st.Changes.Reopened != 1 || st.Changes.New != 0 {
		t.Errorf("back to the default = %+v, %v", st, err)
	}
	wantFindings(t, "default again", licenseFindings(t, e),
		"pkg:npm/express MIT high open:0 sources:1",
		"pkg:npm/gpl-lib GPL-3.0-only high open:1 sources:1",
		"pkg:npm/weird unrecognized medium open:0 sources:1",
	)
	if _, err := e.db.ExecContext(ctx, `UPDATE versions SET state = 'archived' WHERE id = ?`, scan.Version.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := e.db.ExecContext(ctx, `UPDATE license_policy SET revision = 3, schema_version = 1,
		document = '{"default":"allowed","unrecognized":"allowed","not_reported":"allowed","include_os_packages":false,"licenses":{}}' WHERE id = 1`); err != nil {
		t.Fatal(err)
	}
	if st, err := e.svc.ReevaluateLicenses(ctx); err != nil || st.Skipped != 1 || st.Scopes != 0 {
		t.Errorf("archived = %+v, %v", st, err)
	}
}
