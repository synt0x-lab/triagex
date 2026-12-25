package assign

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/synt0x-lab/triagex/internal/assign/db"
	"github.com/synt0x-lab/triagex/internal/audit"
	"github.com/synt0x-lab/triagex/internal/auth"
	"github.com/synt0x-lab/triagex/internal/authz"
	"github.com/synt0x-lab/triagex/internal/finding"
	"github.com/synt0x-lab/triagex/internal/importer/parser"
	"github.com/synt0x-lab/triagex/internal/platform/database"
)

// AssetRef names an asset.
type AssetRef struct {
	ID   int64
	Name string
	Type string
}

// Rule is a stored rule of a product.
type Rule struct {
	ID       int64
	Position int
	Pattern  string
	// Asset limits the rule to one asset; nil for all.
	Asset    *AssetRef
	Assignee finding.UserRef
	// Assignable is false when the assignee is disabled or cannot see the product's
	// findings any more: the rule is then skipped.
	Assignable bool
}

// CodeownersFile is the current CODEOWNERS file of an asset.
type CodeownersFile struct {
	Asset AssetRef
	// ScanID is the scan that brought it; 0 once the scan is deleted.
	ScanID     int64
	UploadedAt time.Time
	// Lines counts the valid rules, InvalidLines the skipped lines.
	Lines        int
	InvalidLines int
}

// Run is the last application of a product's rules.
type Run struct {
	// State is queued, running, done or failed.
	State       string
	RequestedBy *finding.UserRef
	RequestedAt time.Time
	FinishedAt  *time.Time
	Examined    int
	Assigned    int
	Summary     Summary
}

// Run states.
const (
	RunQueued  = "queued"
	RunRunning = "running"
	RunDone    = "done"
	RunFailed  = "failed"
)

// ProductRules are the assignment rules of a product, the CODEOWNERS files of its
// assets and the last application of the rules.
type ProductRules struct {
	Rules      []Rule
	Codeowners []CodeownersFile
	LastRun    *Run
}

// Rules returns the rules of a product (catalog.view).
func (s *Service) Rules(ctx context.Context, productID int64) (ProductRules, error) {
	q := db.New(s.db)
	p, err := s.product(ctx, q, productID, authz.CatalogView)
	if err != nil {
		return ProductRules{}, err
	}
	return s.read(ctx, q, p)
}

func (s *Service) read(ctx context.Context, q *db.Queries, p db.GetProductRow) (ProductRules, error) {
	out := ProductRules{Rules: []Rule{}, Codeowners: []CodeownersFile{}}
	rows, err := q.ListRules(ctx, p.ID)
	if err != nil {
		return out, fmt.Errorf("assign: reading the rules of product %d: %w", p.ID, err)
	}
	res := authz.Product(p.TeamID, p.ID)
	checked := map[int64]bool{}
	for i := range rows {
		r := &rows[i]
		ok, seen := checked[r.AssigneeID]
		if !seen {
			if ok, err = s.people.Assignable(ctx, r.AssigneeID, res); err != nil {
				return out, fmt.Errorf("assign: checking user %d: %w", r.AssigneeID, err)
			}
			checked[r.AssigneeID] = ok
		}
		rule := Rule{
			ID: r.ID, Position: int(r.Position), Pattern: r.Pattern, Assignable: ok,
			Assignee: finding.UserRef{
				ID: r.AssigneeID, Username: r.AssigneeUsername, DisplayName: r.AssigneeDisplayName,
				Disabled: r.AssigneeDisabledAt.Valid,
			},
		}
		if r.AssetID.Valid {
			rule.Asset = &AssetRef{ID: r.AssetID.Int64, Name: r.AssetName, Type: r.AssetType}
		}
		out.Rules = append(out.Rules, rule)
	}
	files, err := q.ListCodeowners(ctx, p.ID)
	if err != nil {
		return out, fmt.Errorf("assign: reading the CODEOWNERS files of product %d: %w", p.ID, err)
	}
	for _, f := range files {
		co := ParseCodeowners(f.Content)
		out.Codeowners = append(out.Codeowners, CodeownersFile{
			Asset:  AssetRef{ID: f.AssetID, Name: f.AssetName, Type: f.AssetType},
			ScanID: f.ScanID.Int64, UploadedAt: f.UploadedAt, Lines: len(co.Lines), InvalidLines: co.Invalid,
		})
	}
	run, err := q.GetRun(ctx, p.ID)
	switch {
	case errors.Is(err, sql.ErrNoRows):
	case err != nil:
		return out, fmt.Errorf("assign: reading the last run of product %d: %w", p.ID, err)
	default:
		r := &Run{
			State: run.State, RequestedAt: run.RequestedAt, Examined: int(run.Examined), Assigned: int(run.Assigned),
		}
		if run.RequestedBy.Valid {
			r.RequestedBy = &finding.UserRef{ID: run.RequestedBy.Int64, Username: run.RequestedByUsername, DisplayName: run.RequestedByDisplayName}
		}
		if run.FinishedAt.Valid {
			t := run.FinishedAt.Time
			r.FinishedAt = &t
		}
		if len(run.Skipped) > 0 {
			if err := json.Unmarshal(run.Skipped, &r.Summary); err != nil {
				return out, fmt.Errorf("assign: decoding the last run of product %d: %w", p.ID, err)
			}
		}
		out.LastRun = r
	}
	return out, nil
}

// RuleInput is a rule to store.
type RuleInput struct {
	Pattern string
	// AssetID limits the rule to an asset of the product; 0 for all.
	AssetID    int64
	AssigneeID int64
}

// PutRules replaces the rules of a product, in order (catalog.manage; audited).
// Every pattern must compile, every asset belong to the product and every assignee
// be an active person who can see the product's findings.
func (s *Service) PutRules(ctx context.Context, productID int64, in []RuleInput) (ProductRules, error) {
	if len(in) > MaxRules {
		return ProductRules{}, &ValidationError{Field: "rules", Reason: fmt.Sprintf("at most %d rules", MaxRules)}
	}
	patterns := make([]string, len(in))
	for i, r := range in {
		p, err := Compile(r.Pattern)
		if err != nil {
			return ProductRules{}, &ValidationError{Field: field(i, "pattern"), Reason: reason(err)}
		}
		patterns[i] = p.String()
		if r.AssigneeID <= 0 {
			return ProductRules{}, &ValidationError{Field: field(i, "assignee_id"), Reason: "is required"}
		}
		if r.AssetID < 0 {
			return ProductRules{}, &ValidationError{Field: field(i, "asset_id"), Reason: "is not an asset of the product"}
		}
	}
	q := db.New(s.db)
	p, err := s.product(ctx, q, productID, authz.CatalogManage)
	if err != nil {
		return ProductRules{}, err
	}
	res := authz.Product(p.TeamID, p.ID)
	checked := map[int64]bool{}
	for i, r := range in {
		if checked[r.AssigneeID] {
			continue
		}
		ok, err := s.people.Assignable(ctx, r.AssigneeID, res)
		if err != nil {
			return ProductRules{}, fmt.Errorf("assign: checking user %d: %w", r.AssigneeID, err)
		}
		if !ok {
			return ProductRules{}, &ValidationError{Field: field(i, "assignee_id"), Reason: "is not an active person who can see the product's findings"}
		}
		checked[r.AssigneeID] = true
	}
	var assets []int64
	for _, r := range in {
		if r.AssetID != 0 {
			assets = append(assets, r.AssetID)
		}
	}
	slices.Sort(assets)
	assets = slices.Compact(assets)
	actor, _ := auth.PrincipalFrom(ctx)
	err = database.InTx(ctx, s.db, func(tx *sql.Tx) error {
		q := db.New(tx)
		locked, err := q.LockProduct(ctx, productID)
		if errors.Is(err, sql.ErrNoRows) {
			return ErrNotFound
		}
		if err != nil {
			return fmt.Errorf("assign: locking product %d: %w", productID, err)
		}
		if locked.TeamID != p.TeamID {
			// Moved to another team meanwhile: authorize again.
			if _, err := s.product(ctx, q, productID, authz.CatalogManage); err != nil {
				return err
			}
		}
		if locked.ArchivedAt.Valid {
			return &ConflictError{Reason: ReasonArchived}
		}
		if len(assets) > 0 {
			rows, err := q.ListProductAssets(ctx, db.ListProductAssetsParams{ProductID: productID, Ids: assets})
			if err != nil {
				return fmt.Errorf("assign: reading assets: %w", err)
			}
			found := make(map[int64]bool, len(rows))
			for _, a := range rows {
				found[a.ID] = true
			}
			for i, r := range in {
				if r.AssetID != 0 && !found[r.AssetID] {
					return &ValidationError{Field: field(i, "asset_id"), Reason: "is not an asset of the product"}
				}
			}
		}
		if err := q.DeleteRules(ctx, productID); err != nil {
			return fmt.Errorf("assign: removing the rules of product %d: %w", productID, err)
		}
		now := s.now()
		for i, r := range in {
			if err := q.InsertRule(ctx, db.InsertRuleParams{
				ProductID: productID, Position: int32(i + 1), Pattern: patterns[i],
				AssetID: nullID(r.AssetID), AssigneeID: r.AssigneeID, CreatedAt: now, CreatedBy: nullID(actor.UserID),
			}); err != nil {
				return fmt.Errorf("assign: storing rule %d of product %d: %w", i+1, productID, err)
			}
		}
		audited := make([]map[string]any, 0, len(in))
		for i, r := range in {
			audited = append(audited, map[string]any{"pattern": patterns[i], "asset_id": r.AssetID, "assignee_id": r.AssigneeID})
		}
		return s.record(ctx, tx, audit.ActionAssignmentRulesUpdate, productID, map[string]any{"rules": audited})
	})
	if err != nil {
		return ProductRules{}, err
	}
	return s.read(ctx, db.New(s.db), p)
}

// DeleteCodeowners forgets the CODEOWNERS file of an asset of the product
// (catalog.manage; audited); the next scan with one brings it back.
func (s *Service) DeleteCodeowners(ctx context.Context, productID, assetID int64) error {
	q := db.New(s.db)
	if _, err := s.product(ctx, q, productID, authz.CatalogManage); err != nil {
		return err
	}
	if _, err := q.GetProductAsset(ctx, db.GetProductAssetParams{ProductID: productID, ID: assetID}); errors.Is(err, sql.ErrNoRows) {
		return ErrNotFound
	} else if err != nil {
		return fmt.Errorf("assign: reading asset %d: %w", assetID, err)
	}
	return database.InTx(ctx, s.db, func(tx *sql.Tx) error {
		n, err := db.New(tx).DeleteAssetCodeowners(ctx, assetID)
		if err != nil {
			return fmt.Errorf("assign: removing the CODEOWNERS file of asset %d: %w", assetID, err)
		}
		if n == 0 {
			return ErrNotFound
		}
		return s.record(ctx, tx, audit.ActionCodeownersDelete, productID, map[string]any{"asset_id": assetID})
	})
}

// TestInput is a location to test the rules with.
type TestInput struct {
	// AssetID is the asset whose asset rules and CODEOWNERS file apply; 0 for
	// product rules only.
	AssetID     int64
	Path        string
	PackageName string
	PackageURL  string
}

// TestResult is the decision for a test location and the owners it skipped.
type TestResult struct {
	Decision Decision
	Assignee *finding.UserRef
	Skipped  []Tried
	// Users are the people named by Skipped, by ID.
	Users map[int64]finding.UserRef
}

// Test returns which rule assigns a location, and to whom, with exactly the import's
// matcher (catalog.manage: the result reveals CODEOWNERS owners).
func (s *Service) Test(ctx context.Context, productID int64, in TestInput) (TestResult, error) {
	if in.Path == "" && in.PackageName == "" && in.PackageURL == "" {
		return TestResult{}, &ValidationError{Field: "path", Reason: "a path or a package is required"}
	}
	for f, v := range map[string]string{"path": in.Path, "package_name": in.PackageName, "package_url": in.PackageURL} {
		if len(v) > 1024 {
			return TestResult{}, &ValidationError{Field: f, Reason: "must be at most 1024 characters"}
		}
	}
	q := db.New(s.db)
	if _, err := s.product(ctx, q, productID, authz.CatalogManage); err != nil {
		return TestResult{}, err
	}
	if in.AssetID != 0 {
		if _, err := q.GetProductAsset(ctx, db.GetProductAssetParams{ProductID: productID, ID: in.AssetID}); errors.Is(err, sql.ErrNoRows) {
			return TestResult{}, &ValidationError{Field: "asset_id", Reason: "is not an asset of the product"}
		} else if err != nil {
			return TestResult{}, fmt.Errorf("assign: reading asset %d: %w", in.AssetID, err)
		}
	}
	m, err := s.newMatcher(ctx, s.db, productID)
	if err != nil {
		return TestResult{}, err
	}
	loc := cleanLocation(in)
	subject := Subject{Path: loc.Path, Package: finding.PackageKey(&loc), PackageName: loc.PackageName}
	out := TestResult{Skipped: []Tried{}}
	d, err := m.Decide(ctx, in.AssetID, &subject, func(t Tried) { out.Skipped = append(out.Skipped, t) })
	if err != nil {
		return TestResult{}, err
	}
	out.Decision = d
	ids := []int64{}
	if d.UserID != 0 {
		ids = append(ids, d.UserID)
	}
	for _, t := range out.Skipped {
		if t.UserID != 0 {
			ids = append(ids, t.UserID)
		}
	}
	slices.Sort(ids)
	out.Users = map[int64]finding.UserRef{}
	if ids = slices.Compact(ids); len(ids) > 0 {
		rows, err := q.ListUsersByID(ctx, ids)
		if err != nil {
			return TestResult{}, fmt.Errorf("assign: reading users: %w", err)
		}
		for _, r := range rows {
			out.Users[r.ID] = finding.UserRef{ID: r.ID, Username: r.Username, DisplayName: r.DisplayName, Disabled: r.DisabledAt.Valid}
		}
	}
	if ref, ok := out.Users[d.UserID]; ok && d.UserID != 0 {
		out.Assignee = &ref
	}
	return out, nil
}

// cleanLocation normalizes a test location like a parser normalizes a report's.
func cleanLocation(in TestInput) parser.Location {
	return parser.Location{
		Path:        parser.CleanPath(in.Path),
		PackageName: strings.TrimSpace(in.PackageName),
		PackageURL:  strings.TrimSpace(in.PackageURL),
	}
}

func field(i int, name string) string { return "rules[" + strconv.Itoa(i) + "]." + name }

func reason(err error) string {
	msg := err.Error()
	if p := len(ErrPattern.Error()) + 2; len(msg) > p {
		return msg[p:]
	}
	return msg
}

// AssignableUsers returns up to limit people that rules of the product may assign,
// whose username or display name contains q (catalog.manage).
func (s *Service) AssignableUsers(ctx context.Context, productID int64, q string, limit int) ([]finding.UserRef, error) {
	p, err := s.product(ctx, db.New(s.db), productID, authz.CatalogManage)
	if err != nil {
		return nil, err
	}
	return s.people.ListAssignable(ctx, authz.Product(p.TeamID, p.ID), strings.TrimSpace(q), limit)
}
