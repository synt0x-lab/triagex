//go:build integration

package main

import (
	"io"
	"testing"

	"github.com/synt0x-lab/triagex/internal/authz"
	"github.com/synt0x-lab/triagex/internal/finding"
	"github.com/synt0x-lab/triagex/internal/platform/database/dbtest"
)

// TestSeedIsConsistent seeds a small data set (written without foreign key checks,
// like a real run) and checks it like the application would: summary columns,
// references, the triage and approval invariants, and every measured list request.
func TestSeedIsConsistent(t *testing.T) {
	t.Parallel()
	db := dbtest.OpenMigrated(t)
	ctx := t.Context()
	conn, err := db.Conn(ctx)
	if err != nil {
		t.Fatal(err)
	}
	for _, stmt := range []string{"SET unique_checks = 0", "SET foreign_key_checks = 0"} {
		if _, err := conn.ExecContext(ctx, stmt); err != nil {
			t.Fatal(err)
		}
	}
	g, err := newGenerator(ctx, conn, options{findings: 3000, products: 6, teams: 2, seed: 7})
	if err != nil {
		t.Fatal(err)
	}
	if err := g.generate(ctx); err != nil {
		t.Fatal(err)
	}
	if err := conn.Close(); err != nil {
		t.Fatal(err)
	}

	svc := finding.NewService(finding.Options{DB: db, Authorizer: authz.System{}})
	if _, err := svc.Verify(ctx, func(i finding.Inconsistency) error {
		t.Errorf("inconsistent finding: %+v", i)
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := svc.VerifyProposals(ctx, func(i finding.ProposalInconsistency) error {
		t.Errorf("inconsistent pending proposal: %+v", i)
		return nil
	}); err != nil {
		t.Fatal(err)
	}

	// Each query counts rows that must not exist.
	for name, query := range map[string]string{
		"decision by a missing user": `SELECT COUNT(*) FROM triage_decisions d LEFT JOIN users u ON u.id = d.decided_by WHERE u.id IS NULL`,
		"missing assignee":           `SELECT COUNT(*) FROM findings f LEFT JOIN users u ON u.id = f.assignee_id WHERE f.assignee_id IS NOT NULL AND u.id IS NULL`,
		"assignee outside the team": `SELECT COUNT(*) FROM findings f JOIN products p ON p.id = f.product_id
			WHERE f.assignee_id IS NOT NULL
			  AND NOT EXISTS (SELECT 1 FROM role_assignments ra WHERE ra.user_id = f.assignee_id AND ra.team_id = p.team_id)`,
		"duplicate of another product or a duplicate": `SELECT COUNT(*) FROM triage_decisions d
			JOIN findings f ON f.id = d.finding_id JOIN findings o ON o.id = d.duplicate_of_id
			WHERE o.product_id <> f.product_id OR o.triage_state = 'duplicate'`,
		"occurrence with a different decision": `SELECT COUNT(*) FROM occurrences o JOIN triage_decisions d ON d.id = o.decision_id
			WHERE d.ended_at IS NOT NULL OR d.state <> o.triage_state OR d.finding_id <> o.finding_id`,
		"decided occurrence without decision": `SELECT COUNT(*) FROM occurrences WHERE decision_id IS NULL AND triage_state <> 'new'`,
		"finding default with a different decision": `SELECT COUNT(*) FROM findings f JOIN triage_decisions d ON d.id = f.decision_id
			WHERE d.state <> f.triage_state OR d.version_scope <> 'all' OR d.finding_id <> f.id`,
		"decided finding without decision": `SELECT COUNT(*) FROM findings WHERE decision_id IS NULL AND triage_state <> 'new'`,
		"version decision without versions": `SELECT COUNT(*) FROM triage_decisions d WHERE d.version_scope = 'versions'
			AND NOT EXISTS (SELECT 1 FROM triage_decision_versions v WHERE v.decision_id = d.id)`,
		"scan without its target": `SELECT COUNT(*) FROM scans s
			WHERE NOT EXISTS (SELECT 1 FROM scan_targets t WHERE t.scan_id = s.id AND t.version_id = s.version_id)`,
		"DAST finding outside a web application": `SELECT COUNT(*) FROM finding_sources fs JOIN assets a ON a.id = fs.asset_id
			WHERE (fs.format = 'zap-json') <> (a.type = 'web_application')`,
	} {
		var n int
		if err := db.QueryRowContext(ctx, query).Scan(&n); err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if n != 0 {
			t.Errorf("%s: %d rows", name, n)
		}
	}
	// The data set covers what the triage filters look at.
	for name, query := range map[string]string{
		"all-versions decisions": "SELECT COUNT(*) FROM triage_decisions WHERE version_scope = 'all'",
		"version decisions":      "SELECT COUNT(*) FROM triage_decisions WHERE version_scope = 'versions'",
		"duplicates":             "SELECT COUNT(*) FROM findings WHERE triage_state = 'duplicate'",
		"risk acceptances":       "SELECT COUNT(*) FROM findings WHERE triage_state = 'risk_accepted'",
		"assignments":            "SELECT COUNT(*) FROM findings WHERE assignee_id IS NOT NULL",
		"overrides":              "SELECT COUNT(*) FROM findings WHERE severity_override IS NOT NULL",
		"pending proposals":      "SELECT COUNT(*) FROM findings WHERE pending_proposal_id IS NOT NULL",
		"rejected proposals":     "SELECT COUNT(*) FROM triage_proposals WHERE status = 'rejected'",
		"fixes available":        "SELECT COUNT(*) FROM occurrence_sources WHERE fix_state = 'available' AND fixed_versions <> ''",
		"no fixes":               "SELECT COUNT(*) FROM findings WHERE fix_state = 'none'",
		"DAST findings":          "SELECT COUNT(*) FROM finding_sources WHERE format = 'zap-json'",
		"scan targets":           "SELECT COUNT(*) FROM scan_targets",
	} {
		var n int
		if err := db.QueryRowContext(ctx, query).Scan(&n); err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if n == 0 {
			t.Errorf("no %s", name)
		}
	}

	if err := measure(ctx, db, io.Discard); err != nil {
		t.Errorf("measure() = %v", err)
	}
	svc = finding.NewService(finding.Options{DB: db, Authorizer: authz.System{}})
	if err := measureRemediationReads(ctx, db, svc, io.Discard); err != nil {
		t.Errorf("measureRemediationReads() = %v", err)
	}
	if err := measureImports(ctx, db, io.Discard, 10, 5); err != nil {
		t.Errorf("measureImports() = %v", err)
	}
	if err := measureExport(ctx, db, io.Discard); err != nil {
		t.Errorf("measureExport() = %v", err)
	}
	if err := measureArchiving(ctx, db, io.Discard, 200); err != nil {
		t.Errorf("measureArchiving() = %v", err)
	}
	var left int
	if err := db.QueryRowContext(ctx, "SELECT COUNT(*) FROM versions WHERE name LIKE 'measure-archiving/%' OR archived_automatically").Scan(&left); err != nil || left != 0 {
		t.Errorf("versions left by measureArchiving = %d, %v", left, err)
	}
	if err := db.QueryRowContext(ctx, "SELECT COUNT(*) FROM instance_settings WHERE setting_key LIKE 'catalog.version_archiving%'").Scan(&left); err != nil || left != 0 {
		t.Errorf("settings left by measureArchiving = %d, %v", left, err)
	}
}
