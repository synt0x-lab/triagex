package assessment

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strconv"
	"time"

	"github.com/synt0x-lab/triagex/internal/assessment/db"
	"github.com/synt0x-lab/triagex/internal/attachment"
	"github.com/synt0x-lab/triagex/internal/audit"
	"github.com/synt0x-lab/triagex/internal/auth"
	"github.com/synt0x-lab/triagex/internal/authz"
	"github.com/synt0x-lab/triagex/internal/finding"
	"github.com/synt0x-lab/triagex/internal/importer/parser"
	"github.com/synt0x-lab/triagex/internal/manual"
	"github.com/synt0x-lab/triagex/internal/platform/database"
	"github.com/synt0x-lab/triagex/internal/severity"
)

// DraftInput is the content of a draft.
type DraftInput struct {
	AssetID int64
	// VersionIDs are the versions to report it in; none means the asset's default
	// version at publication.
	VersionIDs   []int64
	Content      finding.ManualContent
	DiscoveredOn time.Time
	// Revision is the revision a change is based on (ignored on create).
	Revision int
}

// Draft is a finding being written.
type Draft struct {
	ID           int64
	AssessmentID int64
	ProductID    int64
	AssetID      int64
	AssetName    string
	VersionIDs   []int64
	Content      finding.Rated
	DiscoveredOn time.Time
	Revision     int
	CreatedBy    UserRef
	UpdatedBy    UserRef
	CreatedAt    time.Time
	UpdatedAt    time.Time
	// FindingID and PublishedAt are set once published; the draft is read-only then.
	FindingID   int64
	PublishedAt time.Time
	// Files counts the draft's files (in lists only).
	Files int
}

// checkedDraft is validated draft input with the asset's product.
type checkedDraft struct {
	in        DraftInput
	rated     finding.Rated
	productID int64
	versions  json.RawMessage
	refs      json.RawMessage
	cwes      json.RawMessage
}

// checkDraft validates a draft's input against its assessment: the asset must be in
// the assessment's scope (a product of it, and one of its listed assets if the
// product lists any), the versions of the asset.
func (s *Service) checkDraft(ctx context.Context, tx *sql.Tx, assessmentID int64, in DraftInput) (checkedDraft, error) {
	q := db.New(tx)
	rated, err := in.Content.Validate()
	if err != nil {
		return checkedDraft{}, err
	}
	if err := manual.ValidateDiscoveredOn(in.DiscoveredOn, s.now()); err != nil {
		return checkedDraft{}, err
	}
	asset, err := manual.GetAsset(ctx, tx, in.AssetID)
	if errors.Is(err, manual.ErrNotFound) {
		return checkedDraft{}, &ValidationError{Field: "asset_id", Reason: "must be an asset in the assessment's scope"}
	}
	if err != nil {
		return checkedDraft{}, err
	}
	products, err := q.ListAssessmentProducts(ctx, assessmentID)
	if err != nil {
		return checkedDraft{}, fmt.Errorf("assessment: reading products: %w", err)
	}
	if !slices.ContainsFunc(products, func(r db.ListAssessmentProductsRow) bool { return r.ProductID == asset.ProductID }) {
		return checkedDraft{}, &ValidationError{Field: "asset_id", Reason: "must be an asset in the assessment's scope"}
	}
	assets, err := q.ListAssessmentAssets(ctx, assessmentID)
	if err != nil {
		return checkedDraft{}, fmt.Errorf("assessment: reading assets: %w", err)
	}
	listed, inScope := false, false
	for _, a := range assets {
		if a.ProductID == asset.ProductID {
			listed = true
			inScope = inScope || a.AssetID == asset.ID
		}
	}
	if listed && !inScope {
		return checkedDraft{}, &ValidationError{Field: "asset_id", Reason: "must be an asset in the assessment's scope"}
	}
	versions, err := manual.ResolveVersions(ctx, tx, &asset, in.VersionIDs)
	if err != nil {
		return checkedDraft{}, err
	}
	if len(in.VersionIDs) == 0 {
		versions = []int64{} // the default version at publication
	}
	c := checkedDraft{in: in, rated: rated, productID: asset.ProductID}
	if c.versions, err = json.Marshal(versions); err != nil {
		return checkedDraft{}, err
	}
	if c.refs, err = json.Marshal(rated.References); err != nil {
		return checkedDraft{}, err
	}
	if c.cwes, err = json.Marshal(rated.CWEs); err != nil {
		return checkedDraft{}, err
	}
	return c, nil
}

func (c *checkedDraft) cvss() (version string, score sql.NullString) {
	if c.rated.CVSS == nil {
		return "", sql.NullString{}
	}
	return c.rated.CVSS.Version, sql.NullString{String: strconv.FormatFloat(c.rated.CVSS.Score, 'f', 1, 64), Valid: true}
}

// lockWritable locks an assessment for a change of its drafts: it must be visible,
// not completed, and the caller must write drafts in productID.
func (s *Service) lockWritable(ctx context.Context, q *db.Queries, assessmentID, productID int64, p auth.Principal) (access, error) {
	locked, err := q.LockAssessment(ctx, assessmentID)
	if errors.Is(err, sql.ErrNoRows) {
		return access{}, ErrNotFound
	}
	if err != nil {
		return access{}, fmt.Errorf("assessment: locking assessment %d: %w", assessmentID, err)
	}
	a, err := s.accessOf(ctx, q, assessmentID, p)
	if err != nil {
		return access{}, err
	}
	if len(a.WriteIn) == 0 {
		return access{}, authz.ErrForbidden
	}
	if productID != 0 && !a.writes(productID) {
		return access{}, &ValidationError{Field: "asset_id", Reason: "must be an asset of a product where you write drafts"}
	}
	if Status(locked.Status) == StatusCompleted {
		return access{}, &ConflictError{Reason: ReasonCompleted}
	}
	return a, nil
}

// CreateDraft writes a new draft in an assessment (a writer of drafts in the asset's
// product) and returns its ID. Audited.
func (s *Service) CreateDraft(ctx context.Context, assessmentID int64, in DraftInput) (int64, error) {
	p, err := caller(ctx)
	if err != nil {
		return 0, err
	}
	var id int64
	err = database.InTxWith(ctx, s.db, database.ReadCommitted, func(tx *sql.Tx) error {
		q := db.New(tx)
		// Visibility first: the input is not checked for an assessment the caller
		// does not see.
		if _, err := s.lockWritable(ctx, q, assessmentID, 0, p); err != nil {
			return err
		}
		c, err := s.checkDraft(ctx, tx, assessmentID, in)
		if err != nil {
			return err
		}
		a, err := s.accessOf(ctx, q, assessmentID, p)
		if err != nil {
			return err
		}
		if !a.writes(c.productID) {
			return &ValidationError{Field: "asset_id", Reason: "must be an asset of a product where you write drafts"}
		}
		n, err := q.CountDrafts(ctx, assessmentID)
		if err != nil {
			return fmt.Errorf("assessment: counting drafts: %w", err)
		}
		if n >= MaxDrafts {
			return &ConflictError{Reason: ReasonLimitReached}
		}
		version, score := c.cvss()
		now := s.now()
		if id, err = q.InsertDraft(ctx, db.InsertDraftParams{
			AssessmentID: assessmentID, ProductID: c.productID, AssetID: in.AssetID, VersionIds: c.versions,
			Kind: string(c.rated.Kind), Title: c.rated.Title, Description: c.rated.Description, Remediation: c.rated.Remediation,
			Refs: c.refs, Cwes: c.cwes, CvssVector: c.rated.CVSSVector, CvssVersion: version, CvssScore: score,
			Severity: string(c.rated.Severity), DiscoveredOn: date(in.DiscoveredOn),
			CreatedBy: p.UserID, UpdatedBy: p.UserID, CreatedAt: now, UpdatedAt: now,
		}); err != nil {
			return fmt.Errorf("assessment: recording a draft: %w", err)
		}
		return s.record(ctx, tx, p, audit.ActionDraftCreate, assessmentID, map[string]any{
			"draft_id": id, "product_id": c.productID, "asset_id": in.AssetID, "title": c.rated.Title,
		})
	})
	return id, err
}

// GetDraft returns a draft the caller reads (a writer of drafts in its product).
func (s *Service) GetDraft(ctx context.Context, id int64) (Draft, error) {
	p, err := caller(ctx)
	if err != nil {
		return Draft{}, err
	}
	q := db.New(s.db)
	row, err := q.GetDraft(ctx, id)
	if errors.Is(err, sql.ErrNoRows) {
		return Draft{}, ErrNotFound
	}
	if err != nil {
		return Draft{}, fmt.Errorf("assessment: reading draft %d: %w", id, err)
	}
	a, err := s.accessOf(ctx, q, row.AssessmentID, p)
	if err != nil {
		return Draft{}, err
	}
	if !a.writes(row.ProductID) {
		return Draft{}, ErrNotFound
	}
	return draftOf(&row)
}

func draftOf(r *db.GetDraftRow) (Draft, error) {
	d := Draft{
		ID: r.ID, AssessmentID: r.AssessmentID, ProductID: r.ProductID, AssetID: r.AssetID, AssetName: r.AssetName,
		DiscoveredOn: r.DiscoveredOn.Time, Revision: int(r.Revision),
		CreatedBy: UserRef{ID: r.CreatedBy, Username: r.CreatorUsername, DisplayName: r.CreatorDisplayName, Disabled: r.CreatorDisabledAt.Valid},
		UpdatedBy: UserRef{ID: r.UpdatedBy, Username: r.UpdaterUsername, DisplayName: r.UpdaterDisplayName, Disabled: r.UpdaterDisabledAt.Valid},
		CreatedAt: r.CreatedAt, UpdatedAt: r.UpdatedAt, FindingID: r.FindingID.Int64, PublishedAt: r.PublishedAt.Time,
	}
	d.Content = finding.Rated{ManualContent: finding.ManualContent{
		Kind: parser.Kind(r.Kind), Title: r.Title, Description: r.Description, Remediation: r.Remediation,
		CVSSVector: r.CvssVector, Severity: severity.Level(r.Severity),
	}, SeveritySource: severity.SourceParser}
	if err := decode(r.VersionIds, &d.VersionIDs); err != nil {
		return Draft{}, err
	}
	if err := decode(r.Refs, &d.Content.References); err != nil {
		return Draft{}, err
	}
	if err := decode(r.Cwes, &d.Content.CWEs); err != nil {
		return Draft{}, err
	}
	if r.CvssVector != "" {
		score, err := strconv.ParseFloat(r.CvssScore.String, 64)
		if err != nil {
			return Draft{}, fmt.Errorf("assessment: reading the CVSS score of draft %d: %w", r.ID, err)
		}
		d.Content.CVSS = &severity.CVSS{Version: r.CvssVersion, Vector: r.CvssVector, Score: score}
		d.Content.SeveritySource = severity.SourceCVSS
	}
	return d, nil
}

func decode[T any](raw json.RawMessage, out *[]T) error {
	if err := json.Unmarshal(raw, out); err != nil {
		return fmt.Errorf("assessment: decoding a draft: %w", err)
	}
	if *out == nil {
		*out = []T{}
	}
	return nil
}

// lockDraft locks a draft for a change by a writer of drafts in its product; the
// draft must not be published and its assessment not completed. The revision must
// match unless it is negative.
func (s *Service) lockDraft(ctx context.Context, q *db.Queries, id int64, p auth.Principal, revision int) (db.LockDraftRow, access, error) {
	row, err := q.GetDraft(ctx, id)
	if errors.Is(err, sql.ErrNoRows) {
		return db.LockDraftRow{}, access{}, ErrNotFound
	}
	if err != nil {
		return db.LockDraftRow{}, access{}, fmt.Errorf("assessment: reading draft %d: %w", id, err)
	}
	// The assessment's row first: the lock order of uploads to the draft (Gate
	// locks the draft only) is kept because they never lock the assessment.
	a, err := s.lockWritable(ctx, q, row.AssessmentID, 0, p)
	if errors.Is(err, authz.ErrForbidden) {
		return db.LockDraftRow{}, access{}, ErrNotFound // drafts are seen by their writers only
	}
	if err != nil {
		return db.LockDraftRow{}, access{}, err
	}
	locked, err := q.LockDraft(ctx, id)
	if errors.Is(err, sql.ErrNoRows) {
		return db.LockDraftRow{}, access{}, ErrNotFound
	}
	if err != nil {
		return db.LockDraftRow{}, access{}, fmt.Errorf("assessment: locking draft %d: %w", id, err)
	}
	if !a.writes(locked.ProductID) {
		return db.LockDraftRow{}, access{}, ErrNotFound
	}
	if locked.FindingID.Valid {
		return db.LockDraftRow{}, access{}, &ConflictError{Reason: ReasonPublished}
	}
	if revision >= 0 && int(locked.Revision) != revision {
		return db.LockDraftRow{}, access{}, &ConflictError{Reason: ReasonStale, Revision: int(locked.Revision)}
	}
	return locked, a, nil
}

// UpdateDraft changes a draft that is not published (a writer of drafts in its
// product, and in the product of a new asset). Audited.
func (s *Service) UpdateDraft(ctx context.Context, id int64, in DraftInput) error {
	p, err := caller(ctx)
	if err != nil {
		return err
	}
	return database.InTxWith(ctx, s.db, database.ReadCommitted, func(tx *sql.Tx) error {
		q := db.New(tx)
		locked, a, err := s.lockDraft(ctx, q, id, p, in.Revision)
		if err != nil {
			return err
		}
		c, err := s.checkDraft(ctx, tx, locked.AssessmentID, in)
		if err != nil {
			return err
		}
		if c.productID != locked.ProductID {
			// The product of a draft decides who reads it and where its files count;
			// moving it would move them.
			return &ValidationError{Field: "asset_id", Reason: "must be an asset of the draft's product"}
		}
		if !a.writes(c.productID) {
			return &ValidationError{Field: "asset_id", Reason: "must be an asset of a product where you write drafts"}
		}
		version, score := c.cvss()
		if _, err := q.UpdateDraft(ctx, db.UpdateDraftParams{
			AssetID: in.AssetID, VersionIds: c.versions, Kind: string(c.rated.Kind), Title: c.rated.Title,
			Description: c.rated.Description, Remediation: c.rated.Remediation, Refs: c.refs, Cwes: c.cwes,
			CvssVector: c.rated.CVSSVector, CvssVersion: version, CvssScore: score, Severity: string(c.rated.Severity),
			DiscoveredOn: date(in.DiscoveredOn), UpdatedBy: p.UserID, UpdatedAt: s.now(), ID: id,
		}); err != nil {
			return fmt.Errorf("assessment: changing draft %d: %w", id, err)
		}
		return s.record(ctx, tx, p, audit.ActionDraftUpdate, locked.AssessmentID, map[string]any{
			"draft_id": id, "product_id": c.productID, "asset_id": in.AssetID, "title": c.rated.Title,
		})
	})
}

// DeleteDraft deletes a draft that is not published, with its files (a writer of
// drafts in its product). Audited.
func (s *Service) DeleteDraft(ctx context.Context, id int64) error {
	p, err := caller(ctx)
	if err != nil {
		return err
	}
	return database.InTxWith(ctx, s.db, database.ReadCommitted, func(tx *sql.Tx) error {
		q := db.New(tx)
		locked, _, err := s.lockDraft(ctx, q, id, p, -1)
		if err != nil {
			return err
		}
		now := s.now()
		files, err := attachment.RemoveOwned(ctx, tx, id, 0, p.UserID, now)
		if err != nil {
			return err
		}
		if _, err := q.DeleteDraft(ctx, db.DeleteDraftParams{
			DeletedAt: sql.NullTime{Time: now, Valid: true}, DeletedBy: sql.NullInt64{Int64: p.UserID, Valid: true}, ID: id,
		}); err != nil {
			return fmt.Errorf("assessment: deleting draft %d: %w", id, err)
		}
		return s.record(ctx, tx, p, audit.ActionDraftDelete, locked.AssessmentID, map[string]any{
			"draft_id": id, "product_id": locked.ProductID, "files": files,
		})
	})
}

// ListDrafts returns the drafts of an assessment in the products where the caller
// writes drafts, published ones included.
func (s *Service) ListDrafts(ctx context.Context, assessmentID int64) ([]Draft, error) {
	p, err := caller(ctx)
	if err != nil {
		return nil, err
	}
	q := db.New(s.db)
	if _, err := q.GetAssessment(ctx, assessmentID); errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	} else if err != nil {
		return nil, fmt.Errorf("assessment: reading assessment %d: %w", assessmentID, err)
	}
	a, err := s.accessOf(ctx, q, assessmentID, p)
	if err != nil {
		return nil, err
	}
	if len(a.WriteIn) == 0 {
		return []Draft{}, nil
	}
	rows, err := q.ListDrafts(ctx, db.ListDraftsParams{AssessmentID: assessmentID, ProductIds: a.WriteIn})
	if err != nil {
		return nil, fmt.Errorf("assessment: listing drafts: %w", err)
	}
	out := make([]Draft, 0, len(rows))
	for i := range rows {
		r := &rows[i]
		d := Draft{
			ID: r.ID, AssessmentID: assessmentID, ProductID: r.ProductID, AssetID: r.AssetID, AssetName: r.AssetName,
			DiscoveredOn: r.DiscoveredOn.Time, Revision: int(r.Revision),
			CreatedBy: UserRef{ID: r.CreatedBy, Username: r.CreatorUsername, DisplayName: r.CreatorDisplayName, Disabled: r.CreatorDisabledAt.Valid},
			UpdatedAt: r.UpdatedAt, FindingID: r.FindingID.Int64, PublishedAt: r.PublishedAt.Time, Files: int(r.Files),
		}
		d.Content = finding.Rated{ManualContent: finding.ManualContent{
			Kind: parser.Kind(r.Kind), Title: r.Title, Severity: severity.Level(r.Severity),
		}}
		if r.CvssScore.Valid {
			score, err := strconv.ParseFloat(r.CvssScore.String, 64)
			if err != nil {
				return nil, fmt.Errorf("assessment: reading the CVSS score of draft %d: %w", r.ID, err)
			}
			d.Content.CVSS = &severity.CVSS{Score: score}
		}
		out = append(out, d)
	}
	return out, nil
}

// Publication is the result of Publish.
type Publication struct {
	// Findings maps the published drafts to their findings.
	Findings map[int64]int64
	// ScanIDs are the manual scans, one per product.
	ScanIDs []int64
	// Files counts the files that became evidence.
	Files int64
}

// Publish publishes drafts of an assessment as manual findings
// (assessment.manage on the product of every draft): one manual scan per product,
// the drafts' files become the findings' evidence, and the drafts become read-only.
// All drafts are published or none. Audited.
func (s *Service) Publish(ctx context.Context, assessmentID int64, draftIDs []int64) (Publication, error) {
	p, err := caller(ctx)
	if err != nil {
		return Publication{}, err
	}
	draftIDs, err = ids("draft_ids", draftIDs, 1, MaxPublish)
	if err != nil {
		return Publication{}, err
	}
	// The assets to lock, read before the transaction; checked again under the locks.
	q := db.New(s.db)
	if _, err := q.GetAssessment(ctx, assessmentID); errors.Is(err, sql.ErrNoRows) {
		return Publication{}, ErrNotFound
	} else if err != nil {
		return Publication{}, fmt.Errorf("assessment: reading assessment %d: %w", assessmentID, err)
	}
	// A caller who publishes in none of its products is told so before the drafts
	// are checked; they see the assessment, so this tells them nothing new.
	if a, err := s.accessOf(ctx, q, assessmentID, p); err != nil {
		return Publication{}, err
	} else if len(a.ManageIn) == 0 {
		return Publication{}, authz.ErrForbidden
	}
	pre, err := q.LockDrafts(ctx, db.LockDraftsParams{AssessmentID: assessmentID, Ids: draftIDs})
	if err != nil {
		return Publication{}, fmt.Errorf("assessment: reading drafts: %w", err)
	}
	assets := make([]int64, 0, len(pre))
	for i := range pre {
		d := &pre[i]
		assets = append(assets, d.AssetID)
	}

	locker, err := database.NewLocker(ctx, s.db)
	if err != nil {
		return Publication{}, err
	}
	defer func() { _ = locker.Close() }()
	if err := manual.LockAssets(ctx, locker, assets); err != nil {
		return Publication{}, err
	}
	var out Publication
	err = database.InTxWith(ctx, s.db, database.ReadCommitted, func(tx *sql.Tx) error {
		out, err = s.publish(ctx, tx, assessmentID, draftIDs, assets, p)
		return err
	})
	return out, err
}

func (s *Service) publish(ctx context.Context, tx *sql.Tx, assessmentID int64, draftIDs, lockedAssets []int64, p auth.Principal) (Publication, error) {
	q := db.New(tx)
	if _, err := q.LockAssessment(ctx, assessmentID); errors.Is(err, sql.ErrNoRows) {
		return Publication{}, ErrNotFound
	} else if err != nil {
		return Publication{}, fmt.Errorf("assessment: locking assessment %d: %w", assessmentID, err)
	}
	a, err := s.accessOf(ctx, q, assessmentID, p)
	if err != nil {
		return Publication{}, err
	}
	rows, err := q.LockDrafts(ctx, db.LockDraftsParams{AssessmentID: assessmentID, Ids: draftIDs})
	if err != nil {
		return Publication{}, fmt.Errorf("assessment: locking drafts: %w", err)
	}
	if len(rows) != len(draftIDs) {
		return Publication{}, &ValidationError{Field: "draft_ids", Reason: "must be drafts of the assessment"}
	}
	byProduct := map[int64][]manual.Entry{}
	draftsOf := map[int64][]int64{}
	for i := range rows {
		r := &rows[i]
		switch {
		case !a.writes(r.ProductID):
			// Drafts of products where the caller reads no drafts are not theirs to see.
			return Publication{}, &ValidationError{Field: "draft_ids", Reason: "must be drafts of the assessment"}
		case !a.manages(r.ProductID):
			return Publication{}, authz.ErrForbidden
		case r.FindingID.Valid:
			return Publication{}, &ConflictError{Reason: ReasonPublished}
		case !slices.Contains(lockedAssets, r.AssetID):
			// Changed between the read and the lock: try again.
			return Publication{}, &ConflictError{Reason: ReasonStale}
		}
		entry, err := s.entryOf(ctx, tx, assessmentID, r)
		if err != nil {
			return Publication{}, err
		}
		byProduct[r.ProductID] = append(byProduct[r.ProductID], entry)
		draftsOf[r.ProductID] = append(draftsOf[r.ProductID], r.ID)
	}
	products := make([]int64, 0, len(byProduct))
	for pid := range byProduct {
		products = append(products, pid)
	}
	slices.Sort(products)
	out := Publication{Findings: make(map[int64]int64, len(rows))}
	now := s.now()
	for _, pid := range products {
		pub, err := s.manual.Publish(ctx, tx, pid, p, byProduct[pid])
		if err != nil {
			return Publication{}, err
		}
		out.ScanIDs = append(out.ScanIDs, pub.ScanID)
		for i, draftID := range draftsOf[pid] {
			findingID := pub.FindingIDs[i]
			out.Findings[draftID] = findingID
			if _, err := q.MarkDraftPublished(ctx, db.MarkDraftPublishedParams{
				FindingID: sql.NullInt64{Int64: findingID, Valid: true}, PublishedBy: sql.NullInt64{Int64: p.UserID, Valid: true},
				PublishedAt: sql.NullTime{Time: now, Valid: true}, ID: draftID,
			}); err != nil {
				return Publication{}, fmt.Errorf("assessment: publishing draft %d: %w", draftID, err)
			}
			n, err := attachment.MoveToFinding(ctx, tx, draftID, findingID)
			if err != nil {
				return Publication{}, err
			}
			out.Files += n
		}
	}
	published := make([]map[string]int64, 0, len(rows))
	for _, d := range draftIDs {
		published = append(published, map[string]int64{"draft_id": d, "finding_id": out.Findings[d]})
	}
	return out, s.record(ctx, tx, p, audit.ActionAssessmentPublish, assessmentID, map[string]any{
		"product_ids": products, "scan_ids": out.ScanIDs, "published": published, "files": out.Files,
	})
}

// entryOf turns a locked draft into the entry of a publication; the content and the
// versions are checked again (versions may have been archived since).
func (s *Service) entryOf(ctx context.Context, tx *sql.Tx, assessmentID int64, r *db.LockDraftsRow) (manual.Entry, error) {
	fail := func(err error) (manual.Entry, error) {
		var ve *ValidationError
		if errors.As(err, &ve) {
			return manual.Entry{}, &ValidationError{Field: "draft_ids", Reason: fmt.Sprintf("draft %d: %s %s", r.ID, ve.Field, ve.Reason)}
		}
		return manual.Entry{}, err
	}
	var versions []int64
	var refs []string
	var cwes []int
	for raw, out := range map[*json.RawMessage]any{&r.VersionIds: &versions, &r.Refs: &refs, &r.Cwes: &cwes} {
		if err := json.Unmarshal(*raw, out); err != nil {
			return manual.Entry{}, fmt.Errorf("assessment: decoding draft %d: %w", r.ID, err)
		}
	}
	content := finding.ManualContent{
		Kind: parser.Kind(r.Kind), Title: r.Title, Description: r.Description, Remediation: r.Remediation,
		References: refs, CWEs: cwes, CVSSVector: r.CvssVector,
	}
	if r.CvssVector == "" {
		content.Severity = severity.Level(r.Severity)
	}
	rated, err := content.Validate()
	if err != nil {
		return fail(err)
	}
	asset, err := manual.GetAsset(ctx, tx, r.AssetID)
	if errors.Is(err, manual.ErrNotFound) {
		return fail(&ValidationError{Field: "asset_id", Reason: "is archived"})
	}
	if err != nil {
		return manual.Entry{}, err
	}
	if asset.ProductID != r.ProductID {
		return fail(&ValidationError{Field: "asset_id", Reason: "moved to another product"})
	}
	resolved, err := manual.ResolveVersions(ctx, tx, &asset, versions)
	if err != nil {
		return fail(err)
	}
	return manual.Entry{
		Content: &rated, AssetID: r.AssetID, VersionIDs: resolved, DiscoveredOn: r.DiscoveredOn.Time,
		AssessmentID: assessmentID,
	}, nil
}
