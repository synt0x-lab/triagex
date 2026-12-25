//go:build integration

package attachment_test

import (
	"bytes"
	"context"
	"database/sql"
	"errors"
	"fmt"
	"image"
	"image/png"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/synt0x-lab/triagex/internal/attachment"
	"github.com/synt0x-lab/triagex/internal/auth"
	"github.com/synt0x-lab/triagex/internal/authz"
	"github.com/synt0x-lab/triagex/internal/catalog"
	"github.com/synt0x-lab/triagex/internal/finding"
	"github.com/synt0x-lab/triagex/internal/platform/database/dbtest"
	"github.com/synt0x-lab/triagex/internal/platform/storage"
)

// grant is a permission of a person on a product (0: everywhere, the global scope).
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

func (r rbac) Scope(context.Context, authz.Permission) (authz.Filter, error) {
	return authz.Filter{}, errors.New("not used")
}

type fixture struct {
	db       *sql.DB
	dir      string
	svc      *attachment.Service
	findings *finding.Service
	now      time.Time
	product  int64
	finding  int64
	other    int64 // a second finding of the same product
	// alice comments and triages the product, bob only sees it, carol sees nothing,
	// lead holds finding.triage everywhere.
	alice, bob, carol, lead int64
}

func newFixture(t *testing.T, quota, maxSize int64) *fixture {
	t.Helper()
	ctx := t.Context()
	db := dbtest.OpenMigrated(t)
	cat := catalog.NewService(catalog.Options{DB: db, Authorizer: authz.System{}})
	team, err := cat.CreateTeam(ctx, catalog.TeamInput{Slug: "team", Name: "Team"})
	if err != nil {
		t.Fatal(err)
	}
	product, err := cat.CreateProduct(ctx, catalog.ProductInput{TeamID: team.ID, Slug: "app", Name: "App"})
	if err != nil {
		t.Fatal(err)
	}
	asset, err := cat.CreateAsset(ctx, catalog.AssetInput{
		ProductID: product.ID, Type: catalog.AssetRepository, Identifier: "https://github.com/acme/app",
	})
	if err != nil {
		t.Fatal(err)
	}
	fx := &fixture{db: db, dir: t.TempDir(), now: time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC), product: product.ID}
	fx.finding = fx.insertFinding(t, asset.ID, "a")
	fx.other = fx.insertFinding(t, asset.ID, "b")
	fx.alice, fx.bob, fx.carol, fx.lead = fx.user(t, "alice"), fx.user(t, "bob"), fx.user(t, "carol"), fx.user(t, "lead")
	perms := rbac{
		fx.alice: {{authz.FindingView, product.ID}, {authz.FindingComment, product.ID}, {authz.FindingTriage, product.ID}},
		fx.bob:   {{authz.FindingView, product.ID}},
		fx.lead:  {{authz.FindingView, 0}, {authz.FindingComment, 0}, {authz.FindingTriage, 0}},
	}
	store, err := storage.OpenLocal(fx.dir)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = store.Close() })
	clock := func() time.Time { return fx.now }
	fx.svc = attachment.NewService(attachment.Options{
		DB: db, Authorizer: perms, Store: store, MaxSize: maxSize, ProductQuota: quota, Now: clock,
	})
	fx.findings = finding.NewService(finding.Options{DB: db, Authorizer: perms, Now: clock})
	return fx
}

func (fx *fixture) insertFinding(t *testing.T, assetID int64, key string) int64 {
	t.Helper()
	res, err := fx.db.ExecContext(t.Context(), `INSERT INTO findings
		(asset_id, product_id, dedup_key, kind, title, severity, severity_source, first_seen_at, last_seen_at)
		VALUES (?, ?, UNHEX(SHA2(?, 256)), 'vulnerability', 'Finding', 'high', 'parser', NOW(6), NOW(6))`,
		assetID, fx.product, key)
	if err != nil {
		t.Fatal(err)
	}
	id, _ := res.LastInsertId()
	return id
}

func (fx *fixture) user(t *testing.T, name string) int64 {
	t.Helper()
	res, err := fx.db.ExecContext(t.Context(), "INSERT INTO users (username, display_name) VALUES (?, ?)", name, name)
	if err != nil {
		t.Fatal(err)
	}
	id, _ := res.LastInsertId()
	return id
}

func as(ctx context.Context, userID int64) context.Context {
	return auth.WithPrincipal(ctx, auth.Principal{UserID: userID, Username: "u"})
}

func pngFile(t *testing.T) []byte {
	t.Helper()
	var buf bytes.Buffer
	if err := png.Encode(&buf, image.NewGray(image.Rect(0, 0, 4, 3))); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

func (fx *fixture) upload(t *testing.T, userID int64, name string, content []byte) attachment.Attachment {
	t.Helper()
	a, err := fx.svc.Upload(as(t.Context(), userID), fx.finding, name, bytes.NewReader(content))
	if err != nil {
		t.Fatalf("upload %s: %v", name, err)
	}
	return a
}

// files returns the regular files in the storage directory (temporary files of
// failed writes included).
func (fx *fixture) files(t *testing.T) []string {
	t.Helper()
	var out []string
	err := filepath.WalkDir(fx.dir, func(path string, d os.DirEntry, err error) error {
		if err == nil && d.Type().IsRegular() {
			out = append(out, path)
		}
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	return out
}

func (fx *fixture) auditCount(t *testing.T, action string) int {
	t.Helper()
	var n int
	if err := fx.db.QueryRowContext(t.Context(), "SELECT COUNT(*) FROM audit_events WHERE action = ?", action).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}

func TestUploadBindAndDownload(t *testing.T) {
	t.Parallel()
	fx := newFixture(t, 0, 0)
	ctx := t.Context()
	content := pngFile(t)
	a := fx.upload(t, fx.alice, `C:\shots\login.png`, content)
	if !a.Pending() || a.FileName != "login.png" || a.Kind != attachment.KindImage || a.Width != 4 || a.Height != 3 || a.Size != int64(len(content)) {
		t.Fatalf("uploaded = %+v", a)
	}
	if n := fx.auditCount(t, "attachment.upload"); n != 1 {
		t.Fatalf("upload audit events = %d", n)
	}

	// Pending files are the uploader's alone.
	if list, err := fx.svc.List(as(ctx, fx.bob), fx.finding); err != nil || len(list) != 0 {
		t.Fatalf("bob's list = %v, %v; want empty", list, err)
	}
	if _, _, err := fx.svc.Open(as(ctx, fx.bob), a.ID); !errors.Is(err, attachment.ErrNotFound) {
		t.Fatalf("bob opens a pending file: %v", err)
	}
	if list, err := fx.svc.List(as(ctx, fx.alice), fx.finding); err != nil || len(list) != 1 {
		t.Fatalf("alice's list = %v, %v", list, err)
	}

	c, err := fx.findings.AddComment(as(ctx, fx.alice), fx.finding, "see the screenshot", []int64{a.ID})
	if err != nil {
		t.Fatal(err)
	}
	got, err := fx.svc.Get(as(ctx, fx.bob), a.ID)
	if err != nil || got.Parent == nil || got.Parent.Type != attachment.ParentComment || got.Parent.ID != c.ID {
		t.Fatalf("bound file = %+v, %v", got, err)
	}
	_, f, err := fx.svc.Open(as(ctx, fx.bob), a.ID)
	if err != nil {
		t.Fatal(err)
	}
	data, _ := io.ReadAll(f)
	_ = f.Close()
	if !bytes.Equal(data, content) {
		t.Fatal("downloaded content differs")
	}
	if n := fx.auditCount(t, "attachment.download"); n != 1 {
		t.Fatalf("download audit events = %d", n)
	}
	// Previews are not audited.
	if _, f, err := fx.svc.OpenPreview(as(ctx, fx.bob), a.ID); err != nil {
		t.Fatal(err)
	} else {
		_ = f.Close()
	}
	if n := fx.auditCount(t, "attachment.download"); n != 1 {
		t.Fatalf("download audit events after a preview = %d", n)
	}
	// Carol does not see the product.
	if _, _, err := fx.svc.Open(as(ctx, fx.carol), a.ID); !errors.Is(err, attachment.ErrNotFound) {
		t.Fatalf("carol opens: %v", err)
	}
	// The history names the file.
	var details string
	if err := fx.db.QueryRowContext(ctx, "SELECT details FROM finding_events WHERE type = 'comment_added'").Scan(&details); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(details, `"attachment_ids"`) {
		t.Fatalf("comment_added details = %s", details)
	}
}

func TestUploadAuthorization(t *testing.T) {
	t.Parallel()
	fx := newFixture(t, 0, 0)
	ctx := t.Context()
	if _, err := fx.svc.Upload(as(ctx, fx.bob), fx.finding, "a.txt", strings.NewReader("x")); !errors.Is(err, authz.ErrForbidden) {
		t.Fatalf("viewer uploads: %v, want forbidden", err)
	}
	if _, err := fx.svc.Upload(as(ctx, fx.carol), fx.finding, "a.txt", strings.NewReader("x")); !errors.Is(err, attachment.ErrNotFound) {
		t.Fatalf("outsider uploads: %v, want not found", err)
	}
	if _, err := fx.svc.Upload(ctx, fx.finding, "a.txt", strings.NewReader("x")); !errors.Is(err, authz.ErrForbidden) {
		t.Fatalf("no caller uploads: %v, want forbidden", err)
	}
	if files := fx.files(t); len(files) != 0 {
		t.Fatalf("refused uploads left files: %v", files)
	}
}

func TestRefusedContentLeavesNothing(t *testing.T) {
	t.Parallel()
	fx := newFixture(t, 0, 1<<20)
	ctx := as(t.Context(), fx.alice)
	tests := []struct {
		name    string
		file    string
		content []byte
		want    error
	}{
		{"svg", "x.svg", []byte("<svg onload='alert(1)'/>"), nil},
		{"html as png", "x.png", []byte("<html><script>alert(1)</script></html>"), nil},
		{"invalid utf-8 late in a text file", "x.log", append(bytes.Repeat([]byte("a"), 100_000), 0xff), nil},
		{"NUL in a text file", "x.txt", []byte("a\x00b"), nil},
		{"truncated png", "x.png", pngFile(t)[:30], nil},
		{"empty", "x.txt", nil, nil},
		{"too large", "x.txt", bytes.Repeat([]byte("a"), 1<<20+1), attachment.ErrTooLarge},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := fx.svc.Upload(ctx, fx.finding, tt.file, bytes.NewReader(tt.content))
			var ve *attachment.ValidationError
			switch {
			case tt.want != nil && !errors.Is(err, tt.want):
				t.Fatalf("err = %v, want %v", err, tt.want)
			case tt.want == nil && !errors.As(err, &ve):
				t.Fatalf("err = %v, want a validation error", err)
			}
			if files := fx.files(t); len(files) != 0 {
				t.Fatalf("refused upload left files: %v", files)
			}
		})
	}
	var n int
	if err := fx.db.QueryRowContext(t.Context(), "SELECT COUNT(*) FROM attachments").Scan(&n); err != nil || n != 0 {
		t.Fatalf("attachments rows = %d, %v", n, err)
	}
}

func TestBindOnlyOwnPendingFilesOfTheFinding(t *testing.T) {
	t.Parallel()
	fx := newFixture(t, 0, 0)
	ctx := t.Context()
	mine := fx.upload(t, fx.alice, "a.txt", []byte("a"))
	lead := fx.upload(t, fx.lead, "b.txt", []byte("b"))
	other, err := fx.svc.Upload(as(ctx, fx.alice), fx.other, "c.txt", strings.NewReader("c"))
	if err != nil {
		t.Fatal(err)
	}
	for _, ids := range [][]int64{{lead.ID}, {other.ID}, {mine.ID, lead.ID}, {mine.ID, 999_999}} {
		_, err := fx.findings.AddComment(as(ctx, fx.alice), fx.finding, "x", ids)
		var ve *finding.ValidationError
		if !errors.As(err, &ve) || ve.Field != "attachment_ids" {
			t.Fatalf("binding %v: %v, want a validation error on attachment_ids", ids, err)
		}
	}
	// Nothing was bound, and no comment was added.
	if got, _ := fx.svc.Get(as(ctx, fx.alice), mine.ID); !got.Pending() {
		t.Fatalf("file bound by a failed comment: %+v", got)
	}
	var n int
	if err := fx.db.QueryRowContext(ctx, "SELECT COUNT(*) FROM finding_comments").Scan(&n); err != nil || n != 0 {
		t.Fatalf("comments = %d, %v", n, err)
	}
	// A bound file cannot be bound again.
	if _, err := fx.findings.AddComment(as(ctx, fx.alice), fx.finding, "x", []int64{mine.ID}); err != nil {
		t.Fatal(err)
	}
	if _, err := fx.findings.AddComment(as(ctx, fx.alice), fx.finding, "y", []int64{mine.ID}); err == nil {
		t.Fatal("a bound file was bound again")
	}
}

func TestDecisionFilesStayUntilPurged(t *testing.T) {
	t.Parallel()
	fx := newFixture(t, 0, 0)
	ctx := t.Context()
	a := fx.upload(t, fx.alice, "statement.pdf", []byte("%PDF-1.7 vendor statement"))
	if _, err := fx.findings.Decide(as(ctx, fx.alice), fx.finding, finding.DecisionInput{
		State: finding.TriageRiskAccepted, Justification: "compensated", ExpiresAt: fx.now.Add(30 * 24 * time.Hour),
		AttachmentIDs: []int64{a.ID},
	}); err != nil {
		t.Fatal(err)
	}
	got, err := fx.svc.Get(as(ctx, fx.bob), a.ID)
	if err != nil || got.Parent == nil || got.Parent.Type != attachment.ParentDecision {
		t.Fatalf("decision file = %+v, %v", got, err)
	}
	var ce *attachment.ConflictError
	if err := fx.svc.Delete(as(ctx, fx.alice), a.ID); !errors.As(err, &ce) || ce.Reason != attachment.ReasonKept {
		t.Fatalf("uploader deletes a decision's file: %v", err)
	}
	// A product-scoped finding.triage is not enough to purge.
	if err := fx.svc.Purge(as(ctx, fx.alice), a.ID, "contains a password"); !errors.Is(err, authz.ErrForbidden) {
		t.Fatalf("product-scoped purge: %v", err)
	}
	var ve *attachment.ValidationError
	if err := fx.svc.Purge(as(ctx, fx.lead), a.ID, "  "); !errors.As(err, &ve) {
		t.Fatalf("purge without a reason: %v", err)
	}
	if err := fx.svc.Purge(as(ctx, fx.lead), a.ID, "contains a password"); err != nil {
		t.Fatal(err)
	}
	got, err = fx.svc.Get(as(ctx, fx.bob), a.ID)
	if err != nil || got.Removal != attachment.RemovalPurged || got.RemovalReason != "contains a password" || got.RemovedBy == nil || got.RemovedBy.ID != fx.lead {
		t.Fatalf("purged = %+v, %v", got, err)
	}
	if _, _, err := fx.svc.Open(as(ctx, fx.bob), a.ID); !errors.Is(err, attachment.ErrRemoved) {
		t.Fatalf("open a purged file: %v", err)
	}
	if files := fx.files(t); len(files) != 0 {
		t.Fatalf("purged file still in storage: %v", files)
	}
	var key sql.NullString
	if err := fx.db.QueryRowContext(ctx, "SELECT storage_key FROM attachments WHERE id = ?", a.ID).Scan(&key); err != nil || key.Valid {
		t.Fatalf("storage key = %v, %v; want NULL", key, err)
	}
	var events int
	if err := fx.db.QueryRowContext(ctx, "SELECT COUNT(*) FROM finding_events WHERE type = 'attachment_removed' AND JSON_EXTRACT(details, '$.reason') = 'contains a password'").Scan(&events); err != nil || events != 1 {
		t.Fatalf("attachment_removed events = %d, %v", events, err)
	}
	if n := fx.auditCount(t, "attachment.purge"); n != 1 {
		t.Fatalf("purge audit events = %d", n)
	}
	if err := fx.svc.Purge(as(ctx, fx.lead), a.ID, "again"); !errors.Is(err, attachment.ErrRemoved) {
		t.Fatalf("purge twice: %v", err)
	}
}

func TestProposalFiles(t *testing.T) {
	t.Parallel()
	fx := newFixture(t, 0, 0)
	ctx := t.Context()
	a := fx.upload(t, fx.alice, "notes.md", []byte("# why"))
	if _, err := fx.findings.Propose(as(ctx, fx.alice), fx.finding, finding.ProposalInput{
		Kind: finding.ProposalDecision, AttachmentIDs: []int64{a.ID},
		Decision: finding.DecisionInput{State: finding.TriageFalsePositive, Justification: "test code"},
	}); err != nil {
		t.Fatal(err)
	}
	got, err := fx.svc.Get(as(ctx, fx.alice), a.ID)
	if err != nil || got.Parent == nil || got.Parent.Type != attachment.ParentProposal {
		t.Fatalf("proposal file = %+v, %v", got, err)
	}
}

func TestDeletingACommentRemovesItsFiles(t *testing.T) {
	t.Parallel()
	fx := newFixture(t, 0, 0)
	ctx := t.Context()
	a := fx.upload(t, fx.alice, "a.txt", []byte("a"))
	b := fx.upload(t, fx.alice, "b.txt", []byte("b"))
	c, err := fx.findings.AddComment(as(ctx, fx.alice), fx.finding, "two files", []int64{a.ID})
	if err != nil {
		t.Fatal(err)
	}
	// An edit adds a file.
	if _, err := fx.findings.EditComment(as(ctx, fx.alice), c.ID, "two files", []int64{b.ID}); err != nil {
		t.Fatal(err)
	}
	// The uploader deletes one file of their comment; bob may not.
	if err := fx.svc.Delete(as(ctx, fx.bob), a.ID); !errors.Is(err, authz.ErrForbidden) {
		t.Fatalf("bob deletes alice's file: %v", err)
	}
	if err := fx.svc.Delete(as(ctx, fx.alice), a.ID); err != nil {
		t.Fatal(err)
	}
	if err := fx.findings.DeleteComment(as(ctx, fx.alice), c.ID); err != nil {
		t.Fatal(err)
	}
	got, err := fx.svc.Get(as(ctx, fx.alice), b.ID)
	if err != nil || got.Removal != attachment.RemovalDeleted {
		t.Fatalf("file of the deleted comment = %+v, %v", got, err)
	}
	if len(fx.files(t)) != 1 {
		t.Fatalf("files before cleanup = %v", fx.files(t))
	}
	res, err := fx.svc.Cleanup(ctx)
	if err != nil || res.Deleted != 1 {
		t.Fatalf("cleanup = %+v, %v", res, err)
	}
	if files := fx.files(t); len(files) != 0 {
		t.Fatalf("files after cleanup = %v", files)
	}
}

func TestPendingFilesExpire(t *testing.T) {
	t.Parallel()
	fx := newFixture(t, 0, 0)
	ctx := t.Context()
	a := fx.upload(t, fx.alice, "a.txt", []byte("a"))
	fx.now = fx.now.Add(23 * time.Hour)
	if res, err := fx.svc.Cleanup(ctx); err != nil || res.Expired != 0 {
		t.Fatalf("early cleanup = %+v, %v", res, err)
	}
	fx.now = fx.now.Add(2 * time.Hour)
	if res, err := fx.svc.Cleanup(ctx); err != nil || res.Expired != 1 || res.Deleted != 1 {
		t.Fatalf("cleanup = %+v, %v", res, err)
	}
	if _, err := fx.findings.AddComment(as(ctx, fx.alice), fx.finding, "late", []int64{a.ID}); err == nil {
		t.Fatal("an expired file was bound")
	}
	if files := fx.files(t); len(files) != 0 {
		t.Fatalf("expired file still in storage: %v", files)
	}
}

func TestQuotaAndLimits(t *testing.T) {
	t.Parallel()
	const quota = 1000
	fx := newFixture(t, quota, 0)
	ctx := as(t.Context(), fx.alice)
	fx.upload(t, fx.alice, "a.txt", bytes.Repeat([]byte("a"), 600))
	var qe *attachment.QuotaError
	if _, err := fx.svc.Upload(ctx, fx.finding, "b.txt", bytes.NewReader(bytes.Repeat([]byte("b"), 500))); !errors.As(err, &qe) || qe.Used != 600 || qe.Quota != quota {
		t.Fatalf("upload beyond the quota: %v", err)
	}
	// Reports count too.
	if _, err := fx.db.ExecContext(t.Context(), `INSERT INTO scans (product_id, format, report_key, report_size, report_sha256,
		report_compressed, close_missing, uploader_name, uploaded_at, stats)
		VALUES (?, 'sarif', 'reports/2026/06/x', 400, UNHEX(SHA2('x', 256)), false, false, 'u', NOW(6), '{}')`, fx.product); err != nil {
		t.Fatal(err)
	}
	if _, err := fx.svc.Upload(ctx, fx.finding, "c.txt", strings.NewReader("c")); !errors.As(err, &qe) || qe.Used != 1000 {
		t.Fatalf("upload at a full quota: %v", err)
	}
	if files := fx.files(t); len(files) != 1 {
		t.Fatalf("files = %v", files)
	}
}

func TestPendingLimit(t *testing.T) {
	t.Parallel()
	fx := newFixture(t, 0, 0)
	for range attachment.MaxPendingPerPerson {
		fx.upload(t, fx.alice, "a.txt", []byte("a"))
	}
	var ce *attachment.ConflictError
	if _, err := fx.svc.Upload(as(t.Context(), fx.alice), fx.finding, "a.txt", strings.NewReader("a")); !errors.As(err, &ce) || ce.Reason != attachment.ReasonLimitReached {
		t.Fatalf("upload beyond the pending limit: %v", err)
	}
	if files := fx.files(t); len(files) != attachment.MaxPendingPerPerson {
		t.Fatalf("files = %d", len(files))
	}
	// Others still upload.
	fx.upload(t, fx.lead, "b.txt", []byte("b"))
}

// TestPerformanceTargets measures the performance targets: an upload of the default
// maximum size (25 MiB) in 2 s and the list of a finding with the most files in 300 ms.
// The durations are logged; the assertions leave room for slow CI machines.
func TestPerformanceTargets(t *testing.T) {
	fx := newFixture(t, 0, 0)
	ctx := as(t.Context(), fx.alice)

	// A text file is the slowest kind: its content is checked as it streams.
	big := bytes.Repeat([]byte("GET /search?q=' OR 1=1 -- HTTP/1.1\n"), int(attachment.DefaultMaxSize/36))
	start := time.Now()
	a, err := fx.svc.Upload(ctx, fx.finding, "requests.log", bytes.NewReader(big))
	if err != nil {
		t.Fatal(err)
	}
	upload := time.Since(start)
	t.Logf("upload of %d MiB: %v", a.Size>>20, upload)
	if upload > 10*time.Second {
		t.Errorf("upload took %v, target 2 s", upload)
	}
	if _, err := fx.findings.AddComment(ctx, fx.finding, "log", []int64{a.ID}); err != nil {
		t.Fatal(err)
	}

	// Fill the finding up to its limit, ten files per comment.
	for n := 1; n < attachment.MaxPerFinding; {
		ids := make([]int64, 0, attachment.MaxPerParent)
		for ; len(ids) < attachment.MaxPerParent && n < attachment.MaxPerFinding; n++ {
			ids = append(ids, fx.upload(t, fx.alice, fmt.Sprintf("shot-%d.png", n), pngFile(t)).ID)
		}
		if _, err := fx.findings.AddComment(ctx, fx.finding, "screenshots", ids); err != nil {
			t.Fatal(err)
		}
	}
	start = time.Now()
	list, err := fx.svc.List(ctx, fx.finding)
	if err != nil {
		t.Fatal(err)
	}
	took := time.Since(start)
	t.Logf("list of %d attachments: %v", len(list), took)
	if len(list) != attachment.MaxPerFinding {
		t.Fatalf("listed %d", len(list))
	}
	if took > time.Second {
		t.Errorf("list took %v, target 300 ms", took)
	}
}
