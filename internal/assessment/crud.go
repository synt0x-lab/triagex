package assessment

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/synt0x-lab/triagex/internal/assessment/db"
	"github.com/synt0x-lab/triagex/internal/attachment"
	"github.com/synt0x-lab/triagex/internal/audit"
	"github.com/synt0x-lab/triagex/internal/auth"
	"github.com/synt0x-lab/triagex/internal/authz"
	"github.com/synt0x-lab/triagex/internal/finding"
	"github.com/synt0x-lab/triagex/internal/platform/database"
)

// TesterInput names a tester: a TriageX user or an external person.
type TesterInput struct {
	UserID int64
	Name   string
}

// Input is the content of an assessment.
type Input struct {
	Name     string
	Type     Type
	Status   Status
	StartsOn time.Time
	EndsOn   time.Time
	// Scope and Rules (of engagement) are Markdown.
	Scope, Rules string
	// ProductIDs are the products under test (at least one); AssetIDs optionally
	// narrow a product's scope to some of its assets.
	ProductIDs []int64
	AssetIDs   []int64
	Testers    []TesterInput
	// Revision is the revision a change is based on (ignored on create).
	Revision int
}

// valid is an Input after validation.
type valid struct {
	Input
	testerUsers []int64
}

// validate normalizes and checks an Input.
func validate(in Input) (valid, error) {
	v := valid{Input: in}
	v.Name = strings.TrimSpace(in.Name)
	switch {
	case v.Name == "":
		return valid{}, &ValidationError{Field: "name", Reason: "is required"}
	case !utf8.ValidString(v.Name) || strings.ContainsFunc(v.Name, unicode.IsControl):
		return valid{}, &ValidationError{Field: "name", Reason: "must be text on one line"}
	case utf8.RuneCountInString(v.Name) > MaxName:
		return valid{}, &ValidationError{Field: "name", Reason: fmt.Sprintf("must have at most %d characters", MaxName)}
	case !slices.Contains(Types, in.Type):
		return valid{}, &ValidationError{Field: "type", Reason: "is not a known type"}
	case !slices.Contains(Statuses, in.Status):
		return valid{}, &ValidationError{Field: "status", Reason: "is not a known status"}
	case !in.StartsOn.IsZero() && !in.EndsOn.IsZero() && in.EndsOn.Before(in.StartsOn):
		return valid{}, &ValidationError{Field: "ends_on", Reason: "must not be before starts_on"}
	}
	var err error
	if v.Scope, err = finding.Markdown("scope", in.Scope); err != nil {
		return valid{}, err
	}
	if v.Rules, err = finding.Markdown("rules", in.Rules); err != nil {
		return valid{}, err
	}
	if v.ProductIDs, err = ids("product_ids", in.ProductIDs, 1, MaxProducts); err != nil {
		return valid{}, err
	}
	if v.AssetIDs, err = ids("asset_ids", in.AssetIDs, 0, MaxAssets); err != nil {
		return valid{}, err
	}
	if len(in.Testers) > MaxTesters {
		return valid{}, &ValidationError{Field: "testers", Reason: fmt.Sprintf("must have at most %d testers", MaxTesters)}
	}
	v.Testers = make([]TesterInput, 0, len(in.Testers))
	names := map[string]bool{}
	for _, t := range in.Testers {
		t.Name = strings.TrimSpace(t.Name)
		switch {
		case (t.UserID == 0) == (t.Name == ""):
			return valid{}, &ValidationError{Field: "testers", Reason: "each needs a user or a name"}
		case t.UserID < 0:
			return valid{}, &ValidationError{Field: "testers", Reason: "must name users"}
		case !utf8.ValidString(t.Name) || strings.ContainsFunc(t.Name, unicode.IsControl):
			return valid{}, &ValidationError{Field: "testers", Reason: "names must be text on one line"}
		case utf8.RuneCountInString(t.Name) > MaxTesterName:
			return valid{}, &ValidationError{Field: "testers", Reason: fmt.Sprintf("names must have at most %d characters", MaxTesterName)}
		case t.UserID != 0 && slices.Contains(v.testerUsers, t.UserID), t.Name != "" && names[t.Name]:
			return valid{}, &ValidationError{Field: "testers", Reason: "must not repeat a tester"}
		}
		if t.UserID != 0 {
			v.testerUsers = append(v.testerUsers, t.UserID)
		} else {
			names[t.Name] = true
		}
		v.Testers = append(v.Testers, t)
	}
	return v, nil
}

// ids checks a list of IDs: distinct, positive, between lo and hi of them; sorted.
func ids(field string, in []int64, lo, hi int) ([]int64, error) {
	out := slices.Clone(in)
	slices.Sort(out)
	out = slices.Compact(out)
	switch {
	case len(out) != len(in):
		return nil, &ValidationError{Field: field, Reason: "must not repeat an ID"}
	case len(out) < lo:
		return nil, &ValidationError{Field: field, Reason: "are required"}
	case len(out) > hi:
		return nil, &ValidationError{Field: field, Reason: fmt.Sprintf("must have at most %d entries", hi)}
	case len(out) > 0 && out[0] <= 0:
		return nil, &ValidationError{Field: field, Reason: "must be IDs"}
	}
	return out, nil
}

func date(t time.Time) sql.NullTime {
	if t.IsZero() {
		return sql.NullTime{}
	}
	return sql.NullTime{Time: time.Date(t.Year(), t.Month(), t.Day(), 0, 0, 0, 0, time.UTC), Valid: true}
}

// authorizeProducts checks assessment.manage on each product (ErrNotFound for
// products the caller does not see, as a ValidationError of product_ids, so that
// IDs cannot be probed; authz.ErrForbidden without the permission).
func (s *Service) authorizeProducts(ctx context.Context, q *db.Queries, productIDs []int64) error {
	for _, id := range productIDs {
		team, err := q.GetProductTeam(ctx, id)
		if errors.Is(err, sql.ErrNoRows) {
			return &ValidationError{Field: "product_ids", Reason: "must be products you manage assessments of"}
		}
		if err != nil {
			return fmt.Errorf("assessment: reading product %d: %w", id, err)
		}
		res := authz.Product(team, id)
		view, err := s.can(ctx, authz.FindingView, res)
		if err != nil {
			return err
		}
		if !view {
			return &ValidationError{Field: "product_ids", Reason: "must be products you manage assessments of"}
		}
		if err := s.authz.Authorize(ctx, authz.AssessmentManage, res); err != nil {
			return err
		}
	}
	return nil
}

// insertProducts records products of an assessment.
func insertProducts(ctx context.Context, q *db.Queries, id int64, productIDs []int64) error {
	for _, pid := range productIDs {
		if err := q.InsertAssessmentProduct(ctx, db.InsertAssessmentProductParams{AssessmentID: id, ProductID: pid}); err != nil {
			return fmt.Errorf("assessment: recording a product: %w", err)
		}
	}
	return nil
}

// insertAssets records the assets of an assessment, which must be assets of its
// products that are not archived.
func insertAssets(ctx context.Context, q *db.Queries, id int64, assetIDs, productIDs []int64) error {
	for _, aid := range assetIDs {
		pid, err := q.GetAssetProduct(ctx, aid)
		if errors.Is(err, sql.ErrNoRows) || (err == nil && !slices.Contains(productIDs, pid)) {
			return &ValidationError{Field: "asset_ids", Reason: "must be assets of the assessment's products"}
		}
		if err != nil {
			return fmt.Errorf("assessment: reading asset %d: %w", aid, err)
		}
		if err := q.InsertAssessmentAsset(ctx, db.InsertAssessmentAssetParams{AssessmentID: id, AssetID: aid, ProductID: pid}); err != nil {
			return fmt.Errorf("assessment: recording an asset: %w", err)
		}
	}
	return nil
}

// insertTesters records the testers of an assessment; users must be people.
func insertTesters(ctx context.Context, q *db.Queries, id int64, v *valid) error {
	if len(v.testerUsers) > 0 {
		n, err := q.CountPeople(ctx, v.testerUsers)
		if err != nil {
			return fmt.Errorf("assessment: reading testers: %w", err)
		}
		if int(n) != len(v.testerUsers) {
			return &ValidationError{Field: "testers", Reason: "must be people"}
		}
	}
	for _, t := range v.Testers {
		if err := q.InsertTester(ctx, db.InsertTesterParams{
			AssessmentID: id, UserID: sql.NullInt64{Int64: t.UserID, Valid: t.UserID != 0}, Name: t.Name,
		}); err != nil {
			return fmt.Errorf("assessment: recording a tester: %w", err)
		}
	}
	return nil
}

// Create creates an assessment (assessment.manage on each of its products) and
// returns its ID. Audited.
func (s *Service) Create(ctx context.Context, in Input) (int64, error) {
	p, err := caller(ctx)
	if err != nil {
		return 0, err
	}
	v, err := validate(in)
	if err != nil {
		return 0, err
	}
	if err := s.authorizeProducts(ctx, db.New(s.db), v.ProductIDs); err != nil {
		return 0, err
	}
	var id int64
	err = database.InTxWith(ctx, s.db, database.ReadCommitted, func(tx *sql.Tx) error {
		q := db.New(tx)
		now := s.now()
		var err error
		if id, err = q.InsertAssessment(ctx, db.InsertAssessmentParams{
			Name: v.Name, Type: string(v.Type), Status: string(v.Status), StartsOn: date(v.StartsOn), EndsOn: date(v.EndsOn),
			Scope: v.Scope, Rules: v.Rules, CreatedBy: p.UserID, CreatedAt: now, UpdatedAt: now,
		}); err != nil {
			return fmt.Errorf("assessment: recording an assessment: %w", err)
		}
		if err := insertProducts(ctx, q, id, v.ProductIDs); err != nil {
			return err
		}
		if err := insertAssets(ctx, q, id, v.AssetIDs, v.ProductIDs); err != nil {
			return err
		}
		if err := insertTesters(ctx, q, id, &v); err != nil {
			return err
		}
		return s.record(ctx, tx, p, audit.ActionAssessmentCreate, id, map[string]any{
			"name": v.Name, "type": v.Type, "status": v.Status, "product_ids": v.ProductIDs,
			"asset_ids": v.AssetIDs, "testers": len(v.Testers),
		})
	})
	return id, err
}

// record writes an audit event of an assessment; last in its transaction.
func (s *Service) record(ctx context.Context, tx *sql.Tx, p auth.Principal, action string, id int64, details map[string]any) error {
	return s.audit.Record(ctx, tx, audit.Event{
		Action: action, Outcome: audit.OutcomeSuccess, ActorUserID: p.UserID, ActorName: p.Username,
		TargetType: audit.TargetTypeAssessment, TargetID: strconv.FormatInt(id, 10), Details: details,
	})
}

// Assessment is an assessment with its scope and the caller's access.
type Assessment struct {
	ID       int64
	Name     string
	Type     Type
	Status   Status
	StartsOn time.Time
	EndsOn   time.Time
	Scope    string
	Rules    string
	Revision int
	Products []ProductRef
	Assets   []AssetRef
	Testers  []Tester
	// Published counts the findings published from the assessment.
	Published int
	CreatedBy UserRef
	CreatedAt time.Time
	UpdatedAt time.Time
	Access    Access
}

// Get returns an assessment the caller sees.
func (s *Service) Get(ctx context.Context, id int64) (Assessment, error) {
	p, err := caller(ctx)
	if err != nil {
		return Assessment{}, err
	}
	q := db.New(s.db)
	row, err := q.GetAssessment(ctx, id)
	if errors.Is(err, sql.ErrNoRows) {
		return Assessment{}, ErrNotFound
	}
	if err != nil {
		return Assessment{}, fmt.Errorf("assessment: reading assessment %d: %w", id, err)
	}
	a, err := s.accessOf(ctx, q, id, p)
	if err != nil {
		return Assessment{}, err
	}
	out := Assessment{
		ID: row.ID, Name: row.Name, Type: Type(row.Type), Status: Status(row.Status),
		StartsOn: row.StartsOn.Time, EndsOn: row.EndsOn.Time, Scope: row.Scope, Rules: row.Rules,
		Revision: int(row.Revision), Products: a.products,
		CreatedBy: UserRef{ID: row.CreatedBy, Username: row.CreatorUsername, DisplayName: row.CreatorDisplayName, Disabled: row.CreatorDisabledAt.Valid},
		CreatedAt: row.CreatedAt, UpdatedAt: row.UpdatedAt, Access: a.Access,
	}
	assets, err := q.ListAssessmentAssets(ctx, id)
	if err != nil {
		return Assessment{}, fmt.Errorf("assessment: reading the assets of assessment %d: %w", id, err)
	}
	out.Assets = make([]AssetRef, 0, len(assets))
	for _, r := range assets {
		out.Assets = append(out.Assets, AssetRef{ID: r.AssetID, ProductID: r.ProductID, Name: r.Name, Type: r.Type})
	}
	testers, err := q.ListTesters(ctx, id)
	if err != nil {
		return Assessment{}, fmt.Errorf("assessment: reading the testers of assessment %d: %w", id, err)
	}
	out.Testers = make([]Tester, 0, len(testers))
	for _, t := range testers {
		if t.UserID.Valid {
			out.Testers = append(out.Testers, Tester{User: &UserRef{
				ID: t.UserID.Int64, Username: t.Username, DisplayName: t.DisplayName, Disabled: t.DisabledAt.Valid,
			}})
			continue
		}
		out.Testers = append(out.Testers, Tester{Name: t.Name})
	}
	published, err := q.CountPublished(ctx, sql.NullInt64{Int64: id, Valid: true})
	if err != nil {
		return Assessment{}, fmt.Errorf("assessment: counting the findings of assessment %d: %w", id, err)
	}
	out.Published = int(published)
	return out, nil
}

// Summary is an assessment in a list.
type Summary struct {
	ID        int64
	Name      string
	Type      Type
	Status    Status
	StartsOn  time.Time
	EndsOn    time.Time
	Drafts    int
	Published int
	CreatedAt time.Time
	UpdatedAt time.Time
}

// ListParams filter and page a list of assessments.
type ListParams struct {
	Status    Status
	ProductID int64
	// BeforeID continues after the last assessment of the previous page.
	BeforeID int64
	Limit    int
}

// List returns the assessments the caller sees, newest first: of products where
// they see findings, or where they are a tester.
func (s *Service) List(ctx context.Context, lp ListParams) ([]Summary, error) {
	p, err := caller(ctx)
	if err != nil {
		return nil, err
	}
	scope, err := s.authz.Scope(ctx, authz.FindingView)
	if err != nil {
		return nil, err
	}
	all := int64(0)
	if scope.All {
		all = 1
	}
	rows, err := db.New(s.db).ListAssessments(ctx, db.ListAssessmentsParams{
		AllVisible: all, TeamIds: scope.TeamIDs, ProductIds: scope.ProductIDs,
		CallerID:  sql.NullInt64{Int64: p.UserID, Valid: true},
		Status:    sql.NullString{String: string(lp.Status), Valid: lp.Status != ""},
		ProductID: sql.NullInt64{Int64: lp.ProductID, Valid: lp.ProductID != 0},
		BeforeID:  sql.NullInt64{Int64: lp.BeforeID, Valid: lp.BeforeID != 0},
		Limit:     int32(min(max(lp.Limit, 1), 200)),
	})
	if err != nil {
		return nil, fmt.Errorf("assessment: listing assessments: %w", err)
	}
	out := make([]Summary, 0, len(rows))
	for i := range rows {
		r := &rows[i]
		out = append(out, Summary{
			ID: r.ID, Name: r.Name, Type: Type(r.Type), Status: Status(r.Status), StartsOn: r.StartsOn.Time, EndsOn: r.EndsOn.Time,
			Drafts: int(r.Drafts), Published: int(r.Published), CreatedAt: r.CreatedAt, UpdatedAt: r.UpdatedAt,
		})
	}
	return out, nil
}

// lockManaged locks an assessment for a change by its managers: the caller must
// still manage it after the lock (assessment.manage on every product); the revision
// must match unless it is negative.
func (s *Service) lockManaged(ctx context.Context, q *db.Queries, id int64, p auth.Principal, revision int) (access, error) {
	locked, err := q.LockAssessment(ctx, id)
	if errors.Is(err, sql.ErrNoRows) {
		return access{}, ErrNotFound
	}
	if err != nil {
		return access{}, fmt.Errorf("assessment: locking assessment %d: %w", id, err)
	}
	a, err := s.accessOf(ctx, q, id, p)
	if err != nil {
		return access{}, err
	}
	if !a.Manage {
		return access{}, authz.ErrForbidden
	}
	if revision >= 0 && int(locked.Revision) != revision {
		return access{}, &ConflictError{Reason: ReasonStale, Revision: int(locked.Revision)}
	}
	return a, nil
}

// Update changes an assessment (assessment.manage on every product, before and
// after the change). Products with drafts stay (ConflictError product_has_drafts).
// Audited.
func (s *Service) Update(ctx context.Context, id int64, in Input) error {
	p, err := caller(ctx)
	if err != nil {
		return err
	}
	v, err := validate(in)
	if err != nil {
		return err
	}
	return database.InTxWith(ctx, s.db, database.ReadCommitted, func(tx *sql.Tx) error {
		q := db.New(tx)
		a, err := s.lockManaged(ctx, q, id, p, in.Revision)
		if err != nil {
			return err
		}
		had := func(pid int64) bool {
			return slices.ContainsFunc(a.products, func(r ProductRef) bool { return r.ID == pid })
		}
		var added []int64
		for _, pid := range v.ProductIDs {
			if !had(pid) {
				added = append(added, pid)
			}
		}
		if err := s.authorizeProducts(ctx, q, added); err != nil {
			return err
		}
		if _, err := q.DeleteAssessmentAssets(ctx, id); err != nil {
			return fmt.Errorf("assessment: changing assets: %w", err)
		}
		if _, err := q.DeleteTesters(ctx, id); err != nil {
			return fmt.Errorf("assessment: changing testers: %w", err)
		}
		for _, prev := range a.products {
			if slices.Contains(v.ProductIDs, prev.ID) {
				continue
			}
			n, err := q.CountDraftsOfProduct(ctx, db.CountDraftsOfProductParams{AssessmentID: id, ProductID: prev.ID})
			if err != nil {
				return fmt.Errorf("assessment: counting drafts: %w", err)
			}
			if n > 0 {
				return &ConflictError{Reason: ReasonProductHasDrafts}
			}
			if _, err := q.DeleteAssessmentProduct(ctx, db.DeleteAssessmentProductParams{AssessmentID: id, ProductID: prev.ID}); err != nil {
				return fmt.Errorf("assessment: removing a product: %w", err)
			}
		}
		if err := insertProducts(ctx, q, id, added); err != nil {
			return err
		}
		if err := insertAssets(ctx, q, id, v.AssetIDs, v.ProductIDs); err != nil {
			return err
		}
		if err := insertTesters(ctx, q, id, &v); err != nil {
			return err
		}
		if _, err := q.UpdateAssessment(ctx, db.UpdateAssessmentParams{
			Name: v.Name, Type: string(v.Type), Status: string(v.Status), StartsOn: date(v.StartsOn), EndsOn: date(v.EndsOn),
			Scope: v.Scope, Rules: v.Rules, UpdatedAt: s.now(), ID: id,
		}); err != nil {
			return fmt.Errorf("assessment: changing assessment %d: %w", id, err)
		}
		return s.record(ctx, tx, p, audit.ActionAssessmentUpdate, id, map[string]any{
			"name": v.Name, "type": v.Type, "status": v.Status, "product_ids": v.ProductIDs,
			"asset_ids": v.AssetIDs, "testers": len(v.Testers),
		})
	})
}

// Delete deletes an assessment without published findings (assessment.manage on
// every product; ConflictError has_published otherwise), with its drafts and files.
// Audited.
func (s *Service) Delete(ctx context.Context, id int64) error {
	p, err := caller(ctx)
	if err != nil {
		return err
	}
	return database.InTxWith(ctx, s.db, database.ReadCommitted, func(tx *sql.Tx) error {
		q := db.New(tx)
		a, err := s.lockManaged(ctx, q, id, p, -1)
		if err != nil {
			return err
		}
		n, err := q.CountPublished(ctx, sql.NullInt64{Int64: id, Valid: true})
		if err != nil {
			return fmt.Errorf("assessment: counting the findings of assessment %d: %w", id, err)
		}
		if n > 0 {
			return &ConflictError{Reason: ReasonHasPublished}
		}
		now := s.now()
		drafts, err := q.ListDraftIDsOfAssessment(ctx, id)
		if err != nil {
			return fmt.Errorf("assessment: reading drafts: %w", err)
		}
		files := int64(0)
		for _, d := range drafts {
			n, err := attachment.RemoveOwned(ctx, tx, d, 0, p.UserID, now)
			if err != nil {
				return err
			}
			files += n
		}
		n, err = attachment.RemoveOwned(ctx, tx, 0, id, p.UserID, now)
		if err != nil {
			return err
		}
		files += n
		deleted := sql.NullTime{Time: now, Valid: true}
		by := sql.NullInt64{Int64: p.UserID, Valid: true}
		if _, err := q.DeleteDraftsOfAssessment(ctx, db.DeleteDraftsOfAssessmentParams{DeletedAt: deleted, DeletedBy: by, AssessmentID: id}); err != nil {
			return fmt.Errorf("assessment: deleting drafts: %w", err)
		}
		if _, err := q.DeleteAssessment(ctx, db.DeleteAssessmentParams{DeletedAt: deleted, DeletedBy: by, ID: id}); err != nil {
			return fmt.Errorf("assessment: deleting assessment %d: %w", id, err)
		}
		productIDs := make([]int64, 0, len(a.products))
		for _, r := range a.products {
			productIDs = append(productIDs, r.ID)
		}
		return s.record(ctx, tx, p, audit.ActionAssessmentDelete, id, map[string]any{
			"product_ids": productIDs, "drafts": len(drafts), "files": files,
		})
	})
}

// Finding is a finding published from an assessment.
type Finding struct {
	ID                int64
	ProductID         int64
	Title             string
	Kind              string
	Severity          string
	EffectiveSeverity string
	OpenCount         int
	ActiveCount       int
	DiscoveredOn      time.Time
	PublishedAt       time.Time
}

// ListFindings returns the findings published from an assessment in the products
// where the caller sees findings.
func (s *Service) ListFindings(ctx context.Context, id int64) ([]Finding, error) {
	p, err := caller(ctx)
	if err != nil {
		return nil, err
	}
	q := db.New(s.db)
	if _, err := q.GetAssessment(ctx, id); errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	} else if err != nil {
		return nil, fmt.Errorf("assessment: reading assessment %d: %w", id, err)
	}
	a, err := s.accessOf(ctx, q, id, p)
	if err != nil {
		return nil, err
	}
	var visible []int64
	for pid, ok := range a.view {
		if ok {
			visible = append(visible, pid)
		}
	}
	if len(visible) == 0 {
		return []Finding{}, nil
	}
	rows, err := q.ListPublishedFindings(ctx, db.ListPublishedFindingsParams{
		AssessmentID: sql.NullInt64{Int64: id, Valid: true}, ProductIds: visible,
	})
	if err != nil {
		return nil, fmt.Errorf("assessment: listing the findings of assessment %d: %w", id, err)
	}
	out := make([]Finding, 0, len(rows))
	for i := range rows {
		r := &rows[i]
		out = append(out, Finding{
			ID: r.ID, ProductID: r.ProductID, Title: r.Title, Kind: r.Kind, Severity: r.Severity,
			EffectiveSeverity: r.EffectiveSeverity, OpenCount: int(r.OpenCount), ActiveCount: int(r.ActiveCount),
			DiscoveredOn: r.DiscoveredOn.Time, PublishedAt: r.CreatedAt,
		})
	}
	return out, nil
}
