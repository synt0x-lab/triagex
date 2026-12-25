//go:build integration

package assessment_test

import (
	"bytes"
	"context"
	"database/sql"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/synt0x-lab/triagex/internal/assessment"
	"github.com/synt0x-lab/triagex/internal/attachment"
	"github.com/synt0x-lab/triagex/internal/auth"
	"github.com/synt0x-lab/triagex/internal/authz"
	"github.com/synt0x-lab/triagex/internal/catalog"
	"github.com/synt0x-lab/triagex/internal/finding"
	"github.com/synt0x-lab/triagex/internal/importer/parser"
	"github.com/synt0x-lab/triagex/internal/manual"
	"github.com/synt0x-lab/triagex/internal/platform/database/dbtest"
	"github.com/synt0x-lab/triagex/internal/platform/storage"
	"github.com/synt0x-lab/triagex/internal/severity"
)

// grant is a permission of a person on a product (0: everywhere).
type grant struct {
	perm    authz.Permission
	product int64
}

// rbac is a fake authorizer: each person holds the listed grants.
type rbac map[int64][]grant

func (r rbac) Authorize(ctx context.Context, perm authz.Permission, res authz.Resource) error {
	p, ok := auth.PrincipalFrom(ctx)
	if !ok {
		return authz.ErrUnauthenticated
	}
	for _, g := range r[p.UserID] {
		if g.perm == perm && (g.product == 0 || (res.ProductID != 0 && g.product == res.ProductID)) {
			return nil
		}
	}
	return authz.ErrForbidden
}

func (r rbac) Scope(ctx context.Context, perm authz.Permission) (authz.Filter, error) {
	p, _ := auth.PrincipalFrom(ctx)
	var f authz.Filter
	for _, g := range r[p.UserID] {
		if g.perm != perm {
			continue
		}
		if g.product == 0 {
			return authz.Filter{All: true}, nil
		}
		f.ProductIDs = append(f.ProductIDs, g.product)
	}
	return f, nil
}

type fixture struct {
	db          *sql.DB
	assessments *assessment.Service
	manual      *manual.Service
	findings    *finding.Service
	files       *attachment.Service
	// app and api are products; asset and other are assets of app, apiAsset of api.
	app, api               int64
	asset, other, apiAsset int64
	// The asset's default version and a second version.
	main, release int64
	// lead manages assessments of both products; analyst of app only; tester is a
	// listed Security Tester of app; outsider has finding.create on app but is no
	// tester; viewer only sees findings of app; mixed manages app and is a listed
	// Security Tester of api.
	lead, analyst, tester, outsider, viewer, mixed int64
}

func newFixture(t *testing.T) *fixture {
	t.Helper()
	ctx := t.Context()
	db := dbtest.OpenMigrated(t)
	cat := catalog.NewService(catalog.Options{DB: db, Authorizer: authz.System{}})
	team, err := cat.CreateTeam(ctx, catalog.TeamInput{Slug: "team", Name: "Team"})
	if err != nil {
		t.Fatal(err)
	}
	fx := &fixture{db: db}
	product := func(slug string) int64 {
		p, err := cat.CreateProduct(ctx, catalog.ProductInput{TeamID: team.ID, Slug: slug, Name: slug})
		if err != nil {
			t.Fatal(err)
		}
		return p.ID
	}
	asset := func(product int64, url string) catalog.Asset {
		a, err := cat.CreateAsset(ctx, catalog.AssetInput{ProductID: product, Type: catalog.AssetRepository, Identifier: url})
		if err != nil {
			t.Fatal(err)
		}
		return a
	}
	fx.app, fx.api = product("app"), product("api")
	a := asset(fx.app, "https://github.com/acme/app")
	fx.asset, fx.main = a.ID, a.DefaultVersion.ID
	fx.other = asset(fx.app, "https://github.com/acme/web").ID
	fx.apiAsset = asset(fx.api, "https://github.com/acme/api").ID
	v, err := cat.CreateVersion(ctx, fx.asset, catalog.VersionInput{Name: "release"})
	if err != nil {
		t.Fatal(err)
	}
	fx.release = v.ID
	user := func(name string) int64 {
		res, err := db.ExecContext(ctx, "INSERT INTO users (username, display_name) VALUES (?, ?)", name, name)
		if err != nil {
			t.Fatal(err)
		}
		id, _ := res.LastInsertId()
		return id
	}
	fx.lead, fx.analyst, fx.tester, fx.outsider, fx.viewer = user("lead"), user("analyst"), user("tester"), user("outsider"), user("viewer")
	fx.mixed = user("mixed")
	security := func(product int64) []grant {
		return []grant{
			{authz.FindingView, product},
			{authz.FindingTriage, product},
			{authz.FindingComment, product},
			{authz.FindingCreate, product},
			{authz.AssessmentManage, product},
		}
	}
	testerGrants := func(product int64) []grant {
		return []grant{{authz.FindingView, product}, {authz.FindingComment, product}, {authz.FindingCreate, product}}
	}
	perms := rbac{
		fx.lead:     security(0),
		fx.analyst:  security(fx.app),
		fx.tester:   testerGrants(fx.app),
		fx.outsider: testerGrants(fx.app),
		fx.viewer:   {{authz.FindingView, fx.app}},
		fx.mixed:    append(security(fx.app), testerGrants(fx.api)...),
	}
	store, err := storage.OpenLocal(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = store.Close() })
	fx.findings = finding.NewService(finding.Options{DB: db, Authorizer: perms})
	fx.manual = manual.NewService(manual.Options{DB: db, Authorizer: perms, Findings: fx.findings})
	fx.assessments = assessment.NewService(assessment.Options{DB: db, Authorizer: perms, Manual: fx.manual})
	fx.files = attachment.NewService(attachment.Options{DB: db, Authorizer: perms, Store: store, Gate: fx.assessments})
	return fx
}

func as(ctx context.Context, userID int64) context.Context {
	return auth.WithPrincipal(ctx, auth.Principal{UserID: userID, Username: fmt.Sprint("user", userID)})
}

func content(title string) finding.ManualContent {
	return finding.ManualContent{
		Kind: parser.KindVulnerability, Title: title, Description: "**SQL injection** in `/search`.",
		Remediation: "Use bound parameters.", References: []string{"https://owasp.org/x", "https://cwe.mitre.org/y"},
		CWEs: []int{89}, CVSSVector: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
	}
}

func wantErr(t *testing.T, err, target error) {
	t.Helper()
	if !errors.Is(err, target) {
		t.Fatalf("err = %v, want %v", err, target)
	}
}

func wantValidation(t *testing.T, err error, field string) {
	t.Helper()
	var ve *finding.ValidationError
	if !errors.As(err, &ve) || ve.Field != field {
		t.Fatalf("err = %v, want a validation error of %s", err, field)
	}
}

func wantConflict(t *testing.T, err error, reason string) {
	t.Helper()
	var ae *assessment.ConflictError
	var me *manual.ConflictError
	switch {
	case errors.As(err, &ae) && ae.Reason == reason, errors.As(err, &me) && me.Reason == reason:
	default:
		t.Fatalf("err = %v, want conflict %s", err, reason)
	}
}

func (fx *fixture) count(t *testing.T, query string, args ...any) int {
	t.Helper()
	var n int
	if err := fx.db.QueryRowContext(t.Context(), query, args...).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}

func (fx *fixture) occurrenceStatus(t *testing.T, findingID, versionID int64) string {
	t.Helper()
	var status string
	err := fx.db.QueryRowContext(t.Context(), "SELECT status FROM occurrences WHERE finding_id = ? AND version_id = ?", findingID, versionID).Scan(&status)
	if errors.Is(err, sql.ErrNoRows) {
		return ""
	}
	if err != nil {
		t.Fatal(err)
	}
	return status
}

func (fx *fixture) verifySourceTypes(t *testing.T) {
	t.Helper()
	if _, err := fx.findings.VerifySourceTypes(t.Context(), func(i finding.SourceTypeInconsistency) error {
		return fmt.Errorf("finding %d: source type %q, manual row %v", i.FindingID, i.SourceType, i.HasManualRow)
	}); err != nil {
		t.Fatal(err)
	}
}

func TestManualFinding(t *testing.T) {
	t.Parallel()
	fx := newFixture(t)
	ctx := t.Context()

	// Only people with finding.create on the product enter findings.
	_, err := fx.manual.Create(as(ctx, fx.viewer), manual.CreateInput{AssetID: fx.asset, Content: content("x")})
	wantErr(t, err, authz.ErrForbidden)
	_, err = fx.manual.Create(as(ctx, fx.tester), manual.CreateInput{AssetID: fx.apiAsset, Content: content("x")})
	wantErr(t, err, manual.ErrNotFound)
	bad := content("x")
	bad.CVSSVector = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H/E:P"
	_, err = fx.manual.Create(as(ctx, fx.tester), manual.CreateInput{AssetID: fx.asset, Content: bad})
	wantValidation(t, err, "cvss_vector")
	_, err = fx.manual.Create(as(ctx, fx.tester), manual.CreateInput{AssetID: fx.asset, VersionIDs: []int64{fx.main, 999_999}, Content: content("x")})
	wantValidation(t, err, "version_ids")

	id, err := fx.manual.Create(as(ctx, fx.tester), manual.CreateInput{
		AssetID: fx.asset, Content: content("SQL injection"), DiscoveredOn: time.Date(2026, 5, 2, 0, 0, 0, 0, time.UTC),
	})
	if err != nil {
		t.Fatal(err)
	}
	d, err := fx.findings.Get(as(ctx, fx.viewer), id)
	if err != nil {
		t.Fatal(err)
	}
	if d.SourceType != finding.SourceTypeManual || d.Severity != severity.Critical || d.Title != "SQL injection" {
		t.Errorf("finding = %s %s %q", d.SourceType, d.Severity, d.Title)
	}
	if got := fx.occurrenceStatus(t, id, fx.main); got != "open" {
		t.Errorf("occurrence in the default version = %q", got)
	}
	// One manual scan without a report.
	var format string
	var deleted sql.NullTime
	var key string
	if err := fx.db.QueryRowContext(ctx, `SELECT s.format, s.report_deleted_at, s.report_key FROM scans s
		JOIN finding_sources fs ON fs.last_scan_id = s.id WHERE fs.finding_id = ?`, id).Scan(&format, &deleted, &key); err != nil {
		t.Fatal(err)
	}
	if format != string(parser.FormatManual) || !deleted.Valid || !strings.HasPrefix(key, "manual/") {
		t.Errorf("scan = %s %v %q", format, deleted, key)
	}
	m, err := fx.manual.Get(as(ctx, fx.viewer), id)
	if err != nil {
		t.Fatal(err)
	}
	if m.DiscoveredOn.Format(time.DateOnly) != "2026-05-02" || m.CreatedBy.ID != fx.tester || m.Content.CVSS == nil ||
		m.Content.CVSS.Score != 9.8 || m.Content.Description != "**SQL injection** in `/search`." || len(m.Content.References) != 2 || m.CanEdit {
		t.Errorf("manual = %+v", m)
	}

	if m, _ := fx.manual.Get(as(ctx, fx.tester), id); !m.CanEdit {
		t.Error("the tester may not edit")
	}
	// Editing: the content and the rating, with optimistic concurrency.
	next := content("SQL injection in search")
	next.CVSSVector, next.Severity = "", severity.Medium
	wantErr(t, fx.manual.Edit(as(ctx, fx.viewer), id, manual.EditInput{Content: next}), authz.ErrForbidden)
	wantConflict(t, fx.manual.Edit(as(ctx, fx.tester), id, manual.EditInput{Content: next, Revision: 3}), manual.ReasonStale)
	if err := fx.manual.Edit(as(ctx, fx.tester), id, manual.EditInput{Content: next, Revision: 0}); err != nil {
		t.Fatal(err)
	}
	if d, _ = fx.findings.Get(as(ctx, fx.viewer), id); d.Severity != severity.Medium || d.Title != "SQL injection in search" {
		t.Errorf("after edit: %s %q", d.Severity, d.Title)
	}
	if n := fx.count(t, "SELECT COUNT(*) FROM finding_events WHERE finding_id = ? AND type = 'manual_edited'", id); n != 1 {
		t.Errorf("manual_edited events = %d", n)
	}
	kind := next
	kind.Kind = parser.KindWeakness
	wantValidation(t, fx.manual.Edit(as(ctx, fx.tester), id, manual.EditInput{Content: kind, Revision: 1}), "kind")
	// A change that changes nothing records nothing and keeps the revision.
	if err := fx.manual.Edit(as(ctx, fx.tester), id, manual.EditInput{Content: next, Revision: 1}); err != nil {
		t.Fatal(err)
	}
	if m, _ = fx.manual.Get(as(ctx, fx.viewer), id); m.Revision != 1 {
		t.Errorf("revision = %d", m.Revision)
	}

	// Evidence: a pending file of the editor, bound with an edit; it stays.
	upload, err := fx.files.Upload(as(ctx, fx.analyst), id, "evidence.txt", strings.NewReader("HTTP/1.1 500\n"))
	if err != nil {
		t.Fatal(err)
	}
	if err := fx.manual.Edit(as(ctx, fx.analyst), id, manual.EditInput{Content: next, Revision: 1, AttachmentIDs: []int64{upload.ID}}); err != nil {
		t.Fatal(err)
	}
	a, err := fx.files.Get(as(ctx, fx.viewer), upload.ID)
	if err != nil || a.Parent == nil || a.Parent.Type != attachment.ParentEvidence {
		t.Fatalf("evidence = %+v, %v", a, err)
	}
	var ce *attachment.ConflictError
	if err := fx.files.Delete(as(ctx, fx.analyst), upload.ID); !errors.As(err, &ce) || ce.Reason != attachment.ReasonKept {
		t.Errorf("deleting evidence: %v", err)
	}

	// Retests: fixed mitigates, present reopens; triage permission needed.
	_, err = fx.manual.Retest(as(ctx, fx.tester), id, manual.RetestInput{VersionID: fx.main, Result: manual.ResultFixed})
	wantErr(t, err, authz.ErrForbidden)
	_, err = fx.manual.Retest(as(ctx, fx.analyst), id, manual.RetestInput{VersionID: fx.release, Result: manual.ResultFixed})
	wantValidation(t, err, "version_id")
	res, err := fx.manual.Retest(as(ctx, fx.analyst), id, manual.RetestInput{VersionID: fx.main, Result: manual.ResultFixed, Note: "Parameterized."})
	if err != nil || !res.Changed {
		t.Fatalf("retest fixed: %+v, %v", res, err)
	}
	if got := fx.occurrenceStatus(t, id, fx.main); got != "mitigated" {
		t.Errorf("after fixed: %q", got)
	}
	if res, err = fx.manual.Retest(as(ctx, fx.analyst), id, manual.RetestInput{VersionID: fx.main, Result: manual.ResultPresent}); err != nil || !res.Changed {
		t.Fatalf("retest present: %+v, %v", res, err)
	}
	if got := fx.occurrenceStatus(t, id, fx.main); got != "open" {
		t.Errorf("after present: %q", got)
	}
	// Present in a version it was not known in reports it there.
	if _, err := fx.manual.Retest(as(ctx, fx.analyst), id, manual.RetestInput{VersionID: fx.release, Result: manual.ResultPresent}); err != nil {
		t.Fatal(err)
	}
	if got := fx.occurrenceStatus(t, id, fx.release); got != "open" {
		t.Errorf("present in release: %q", got)
	}
	if m, _ = fx.manual.Get(as(ctx, fx.viewer), id); len(m.Retests) != 3 || m.Retests[2].Note != "Parameterized." {
		t.Errorf("retests = %+v", m.Retests)
	}
	// The content survived the retests (they report the source again).
	if d, _ = fx.findings.Get(as(ctx, fx.viewer), id); d.Title != "SQL injection in search" || d.Severity != severity.Medium {
		t.Errorf("after retests: %s %q", d.Severity, d.Title)
	}
	// Scanner findings are not manual.
	if _, err := fx.manual.Get(as(ctx, fx.lead), id+1000); !errors.Is(err, manual.ErrNotFound) {
		t.Errorf("Get of a missing finding: %v", err)
	}
	fx.verifySourceTypes(t)
}

func TestAssessmentFlow(t *testing.T) {
	t.Parallel()
	fx := newFixture(t)
	ctx := t.Context()
	in := assessment.Input{
		Name: "Q3 pentest", Type: assessment.TypePentest, Status: assessment.StatusInProgress,
		StartsOn: time.Date(2026, 7, 1, 0, 0, 0, 0, time.UTC), EndsOn: time.Date(2026, 7, 14, 0, 0, 0, 0, time.UTC),
		Scope: "# Scope\n\nThe app.", ProductIDs: []int64{fx.app}, AssetIDs: []int64{fx.asset},
		Testers: []assessment.TesterInput{{UserID: fx.tester}, {Name: "External Pentest Ltd."}},
	}

	// Only managers of every product create assessments.
	_, err := fx.assessments.Create(as(ctx, fx.tester), in)
	wantErr(t, err, authz.ErrForbidden)
	both := in
	both.ProductIDs = []int64{fx.app, fx.api}
	_, err = fx.assessments.Create(as(ctx, fx.analyst), both)
	wantValidation(t, err, "product_ids")
	id, err := fx.assessments.Create(as(ctx, fx.analyst), in)
	if err != nil {
		t.Fatal(err)
	}

	// Visibility: findings viewers and testers see it; access differs.
	a, err := fx.assessments.Get(as(ctx, fx.viewer), id)
	if err != nil || a.Access.Manage || len(a.Access.WriteIn) != 0 || len(a.Testers) != 2 {
		t.Fatalf("viewer: %+v, %v", a.Access, err)
	}
	if a, err = fx.assessments.Get(as(ctx, fx.tester), id); err != nil || !a.Access.Tester || len(a.Access.WriteIn) != 1 || len(a.Access.ManageIn) != 0 {
		t.Fatalf("tester: %+v, %v", a.Access, err)
	}
	list, err := fx.assessments.List(as(ctx, fx.viewer), assessment.ListParams{Limit: 10})
	if err != nil || len(list) != 1 {
		t.Fatalf("list: %v, %v", list, err)
	}

	// Drafts: written by testers (with finding.create) and managers only, for assets
	// in scope.
	draft := assessment.DraftInput{AssetID: fx.asset, Content: content("XSS in profile")}
	_, err = fx.assessments.CreateDraft(as(ctx, fx.outsider), id, draft)
	wantErr(t, err, authz.ErrForbidden)
	_, err = fx.assessments.CreateDraft(as(ctx, fx.viewer), id, draft)
	wantErr(t, err, authz.ErrForbidden)
	outOfScope := draft
	outOfScope.AssetID = fx.other
	_, err = fx.assessments.CreateDraft(as(ctx, fx.tester), id, outOfScope)
	wantValidation(t, err, "asset_id")
	d1, err := fx.assessments.CreateDraft(as(ctx, fx.tester), id, draft)
	if err != nil {
		t.Fatal(err)
	}
	second := draft
	second.Content = content("IDOR in orders")
	second.VersionIDs = []int64{fx.main, fx.release}
	d2, err := fx.assessments.CreateDraft(as(ctx, fx.tester), id, second)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := fx.assessments.GetDraft(as(ctx, fx.viewer), d1); !errors.Is(err, assessment.ErrNotFound) {
		t.Errorf("viewer reads a draft: %v", err)
	}
	if drafts, err := fx.assessments.ListDrafts(as(ctx, fx.viewer), id); err != nil || len(drafts) != 0 {
		t.Errorf("viewer lists drafts: %v, %v", drafts, err)
	}

	// Draft files: the draft's writers; bound at once.
	file, err := fx.uploadDraft(as(ctx, fx.tester), d1, "request.txt", "GET /profile")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := fx.files.Get(as(ctx, fx.viewer), file.ID); !errors.Is(err, attachment.ErrNotFound) {
		t.Errorf("viewer reads a draft file: %v", err)
	}
	if _, err := fx.uploadDraft(as(ctx, fx.outsider), d1, "x.txt", "x"); !errors.Is(err, attachment.ErrNotFound) {
		t.Errorf("outsider uploads to a draft: %v", err)
	}
	// Assessment files: managers upload, viewers read.
	up, err := fx.files.PrepareAssessment(as(ctx, fx.analyst), id)
	if err != nil {
		t.Fatal(err)
	}
	scopeDoc, err := up.Store(as(ctx, fx.analyst), "scope.md", strings.NewReader("# Scope\n"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := fx.files.Get(as(ctx, fx.viewer), scopeDoc.ID); err != nil {
		t.Errorf("viewer reads an assessment file: %v", err)
	}
	if _, err := fx.files.PrepareAssessment(as(ctx, fx.tester), id); !errors.Is(err, authz.ErrForbidden) {
		t.Errorf("tester uploads to the assessment: %v", err)
	}

	// Updating a draft: optimistic concurrency.
	draft.Content.Title = "Stored XSS in profile"
	wantConflict(t, fx.assessments.UpdateDraft(as(ctx, fx.tester), d1, assessment.DraftInput{
		AssetID: fx.asset, Content: draft.Content, Revision: 5,
	}), assessment.ReasonStale)
	if err := fx.assessments.UpdateDraft(as(ctx, fx.tester), d1, assessment.DraftInput{AssetID: fx.asset, Content: draft.Content}); err != nil {
		t.Fatal(err)
	}

	// Publishing: managers of the drafts' product only.
	_, err = fx.assessments.Publish(as(ctx, fx.tester), id, []int64{d1, d2})
	wantErr(t, err, authz.ErrForbidden)
	pub, err := fx.assessments.Publish(as(ctx, fx.analyst), id, []int64{d1, d2})
	if err != nil {
		t.Fatal(err)
	}
	if len(pub.Findings) != 2 || len(pub.ScanIDs) != 1 || pub.Files != 1 {
		t.Fatalf("publication = %+v", pub)
	}
	f1, f2 := pub.Findings[d1], pub.Findings[d2]
	if got := fx.occurrenceStatus(t, f2, fx.release); got != "open" {
		t.Errorf("second finding in release: %q", got)
	}
	m, err := fx.manual.Get(as(ctx, fx.viewer), f1)
	if err != nil || m.AssessmentID != id || m.Content.Title != "Stored XSS in profile" {
		t.Fatalf("published: %+v, %v", m, err)
	}
	// The draft's file is evidence of the finding now, visible to finding viewers.
	ev, err := fx.files.Get(as(ctx, fx.viewer), file.ID)
	if err != nil || ev.FindingID != f1 || ev.DraftID != d1 || ev.Parent.Type != attachment.ParentEvidence {
		t.Fatalf("evidence = %+v, %v", ev, err)
	}
	// Published drafts are read-only and not published twice.
	wantConflict(t, fx.assessments.UpdateDraft(as(ctx, fx.tester), d1, assessment.DraftInput{AssetID: fx.asset, Content: draft.Content, Revision: 1}), assessment.ReasonPublished)
	_, err = fx.assessments.Publish(as(ctx, fx.analyst), id, []int64{d1})
	wantConflict(t, err, assessment.ReasonPublished)
	if _, err := fx.uploadDraft(as(ctx, fx.tester), d1, "late.txt", "x"); err == nil {
		t.Error("uploaded to a published draft")
	}
	findings, err := fx.assessments.ListFindings(as(ctx, fx.viewer), id)
	if err != nil || len(findings) != 2 {
		t.Fatalf("findings: %v, %v", findings, err)
	}
	// An assessment with published findings is not deleted.
	wantConflict(t, fx.assessments.Delete(as(ctx, fx.analyst), id), assessment.ReasonHasPublished)

	// Completed assessments keep their drafts read-only.
	done := in
	done.Status, done.Revision = assessment.StatusCompleted, 0
	if err := fx.assessments.Update(as(ctx, fx.analyst), id, done); err != nil {
		t.Fatal(err)
	}
	_, err = fx.assessments.CreateDraft(as(ctx, fx.tester), id, draft)
	wantConflict(t, err, assessment.ReasonCompleted)
	fx.verifySourceTypes(t)
}

func TestDeleteAssessment(t *testing.T) {
	t.Parallel()
	fx := newFixture(t)
	ctx := t.Context()
	id, err := fx.assessments.Create(as(ctx, fx.lead), assessment.Input{
		Name: "Review", Type: assessment.TypeCodeReview, Status: assessment.StatusPlanned, ProductIDs: []int64{fx.app, fx.api},
	})
	if err != nil {
		t.Fatal(err)
	}
	d, err := fx.assessments.CreateDraft(as(ctx, fx.lead), id, assessment.DraftInput{AssetID: fx.apiAsset, Content: content("Weak hash")})
	if err != nil {
		t.Fatal(err)
	}
	file, err := fx.uploadDraft(as(ctx, fx.lead), d, "hash.txt", "md5")
	if err != nil {
		t.Fatal(err)
	}
	// The analyst manages app only: not the assessment as a whole.
	wantErr(t, fx.assessments.Delete(as(ctx, fx.analyst), id), authz.ErrForbidden)
	// A product with drafts stays.
	wantConflict(t, fx.assessments.Update(as(ctx, fx.lead), id, assessment.Input{
		Name: "Review", Type: assessment.TypeCodeReview, Status: assessment.StatusPlanned, ProductIDs: []int64{fx.app},
	}), assessment.ReasonProductHasDrafts)
	if err := fx.assessments.Delete(as(ctx, fx.lead), id); err != nil {
		t.Fatal(err)
	}
	if _, err := fx.assessments.Get(as(ctx, fx.lead), id); !errors.Is(err, assessment.ErrNotFound) {
		t.Errorf("deleted assessment: %v", err)
	}
	if n := fx.count(t, "SELECT COUNT(*) FROM attachments WHERE id = ? AND removal = 'deleted'", file.ID); n != 1 {
		t.Error("the draft's file was not removed")
	}
}

// TestPublishOtherProduct checks that publishing needs assessment.manage on the
// product of every draft: a person who manages one product of the assessment and
// writes drafts of another as a tester cannot publish those.
func TestPublishOtherProduct(t *testing.T) {
	t.Parallel()
	fx := newFixture(t)
	ctx := t.Context()
	id, err := fx.assessments.Create(as(ctx, fx.lead), assessment.Input{
		Name: "Mixed", Type: assessment.TypePentest, Status: assessment.StatusInProgress, ProductIDs: []int64{fx.app, fx.api},
		Testers: []assessment.TesterInput{{UserID: fx.mixed}},
	})
	if err != nil {
		t.Fatal(err)
	}
	own, err := fx.assessments.CreateDraft(as(ctx, fx.mixed), id, assessment.DraftInput{AssetID: fx.asset, Content: content("In app")})
	if err != nil {
		t.Fatal(err)
	}
	tested, err := fx.assessments.CreateDraft(as(ctx, fx.mixed), id, assessment.DraftInput{AssetID: fx.apiAsset, Content: content("In api")})
	if err != nil {
		t.Fatal(err)
	}
	_, err = fx.assessments.Publish(as(ctx, fx.mixed), id, []int64{tested})
	wantErr(t, err, authz.ErrForbidden)
	_, err = fx.assessments.Publish(as(ctx, fx.mixed), id, []int64{own, tested})
	wantErr(t, err, authz.ErrForbidden)
	if n := fx.count(t, "SELECT COUNT(*) FROM assessment_drafts WHERE assessment_id = ? AND finding_id IS NOT NULL", id); n != 0 {
		t.Fatalf("%d drafts published by a refused request", n)
	}
	pub, err := fx.assessments.Publish(as(ctx, fx.mixed), id, []int64{own})
	if err != nil || len(pub.Findings) != 1 {
		t.Fatalf("publishing the managed product's draft: %+v, %v", pub, err)
	}
	if _, err := fx.assessments.Publish(as(ctx, fx.lead), id, []int64{tested}); err != nil {
		t.Fatal(err)
	}
	fx.verifySourceTypes(t)
}

// TestPublishPerformance checks the performance target: publishing 200 drafts takes
// less than 5 seconds.
func TestPublishPerformance(t *testing.T) {
	fx := newFixture(t)
	ctx := as(t.Context(), fx.lead)
	id, err := fx.assessments.Create(ctx, assessment.Input{
		Name: "Bounty", Type: assessment.TypeBugBounty, Status: assessment.StatusInProgress, ProductIDs: []int64{fx.app, fx.api},
	})
	if err != nil {
		t.Fatal(err)
	}
	ids := make([]int64, 0, assessment.MaxPublish)
	for i := range assessment.MaxPublish {
		asset := fx.asset
		if i%2 == 1 {
			asset = fx.apiAsset
		}
		d, err := fx.assessments.CreateDraft(ctx, id, assessment.DraftInput{AssetID: asset, Content: content(fmt.Sprintf("Finding %d", i))})
		if err != nil {
			t.Fatal(err)
		}
		ids = append(ids, d)
	}
	start := time.Now()
	pub, err := fx.assessments.Publish(ctx, id, ids)
	took := time.Since(start)
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("published %d drafts in %v", len(pub.Findings), took)
	if len(pub.Findings) != assessment.MaxPublish || len(pub.ScanIDs) != 2 {
		t.Fatalf("publication: %d findings, %d scans", len(pub.Findings), len(pub.ScanIDs))
	}
	if took > 5*time.Second {
		t.Errorf("publishing %d drafts took %v, want < 5s", assessment.MaxPublish, took)
	}
	var stats string
	if err := fx.db.QueryRowContext(t.Context(), "SELECT stats FROM scans WHERE id = ?", pub.ScanIDs[0]).Scan(&stats); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(stats, `"findings": 100`) {
		t.Errorf("stats = %s", stats)
	}
	fx.verifySourceTypes(t)
}

func (fx *fixture) uploadDraft(ctx context.Context, draftID int64, name, body string) (attachment.Attachment, error) {
	up, err := fx.files.PrepareDraft(ctx, draftID)
	if err != nil {
		return attachment.Attachment{}, err
	}
	return up.Store(ctx, name, bytes.NewReader([]byte(body)))
}
