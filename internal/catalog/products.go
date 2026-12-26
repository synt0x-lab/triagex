package catalog

import (
	"context"
	"database/sql"
	"errors"
	"fmt"

	"github.com/synt0x-lab/triagex/internal/audit"
	"github.com/synt0x-lab/triagex/internal/authz"
	"github.com/synt0x-lab/triagex/internal/catalog/db"
	"github.com/synt0x-lab/triagex/internal/platform/database"
	"github.com/synt0x-lab/triagex/internal/platform/pagination"
)

var productActions = [3]string{audit.ActionProductUpdate, audit.ActionProductArchive, audit.ActionProductRestore}

// ProductListOptions filter and page the product list.
type ProductListOptions struct {
	// TeamID limits the list to one team; 0 lists all visible products.
	TeamID int64
	// Query matches products whose name contains it (case-insensitive).
	Query string
	// Tags lists the products with any of these tags; unknown tags match
	// nothing.
	Tags []string
	// IncludeArchived also lists archived products and products of archived teams.
	IncludeArchived bool
	Limit           int
	Cursor          string
}

// ListProducts returns the products visible to the caller, ordered by name.
func (s *Service) ListProducts(ctx context.Context, opts ProductListOptions) (pagination.Page[Product], error) {
	scope, err := s.authz.Scope(ctx, authz.CatalogView)
	if err != nil {
		return pagination.Page[Product]{}, err
	}
	lp, err := newListParams(opts.Query, opts.Cursor, opts.Limit)
	if err != nil || scope.Empty() {
		return pagination.Page[Product]{Items: []Product{}}, err
	}
	tagIDs, none, err := s.tagFilter(ctx, opts.Tags)
	if err != nil || none {
		return pagination.Page[Product]{Items: []Product{}}, err
	}
	rows, err := db.New(s.db).ListProducts(ctx, db.ListProductsParams{
		IncludeArchived: flag(opts.IncludeArchived),
		AllVisible:      flag(scope.All),
		TeamIds:         scope.TeamIDs,
		ProductIds:      scope.ProductIDs,
		TeamID:          sql.NullInt64{Int64: opts.TeamID, Valid: opts.TeamID != 0},
		AnyTag:          flag(len(tagIDs) == 0),
		TagIds:          tagIDs,
		NamePattern:     lp.pattern,
		AfterName:       lp.afterName,
		AfterID:         lp.afterID,
		Limit:           lp.queryLimit,
	})
	if err != nil {
		return pagination.Page[Product]{}, fmt.Errorf("catalog: listing products: %w", err)
	}
	page := pagination.Build(rows, lp.limit,
		func(r db.ListProductsRow) Product { return productRow(r).toProduct() },
		func(r db.ListProductsRow) any { return nameKey{r.Name, r.ID} },
	)
	if err := s.addProductTags(ctx, s.db, page.Items); err != nil {
		return pagination.Page[Product]{}, err
	}
	return page, nil
}

// GetProduct returns a product.
func (s *Service) GetProduct(ctx context.Context, id int64) (Product, error) {
	row, err := db.New(s.db).GetProduct(ctx, id)
	if err != nil {
		return Product{}, readErr(err, "product", id)
	}
	if err := s.canView(ctx, authz.Product(row.TeamID, id)); err != nil {
		return Product{}, err
	}
	p := productRow(row).toProduct()
	if err := s.addStorage(ctx, s.db, &p); err != nil {
		return Product{}, err
	}
	return s.withProductTags(ctx, s.db, p)
}

// Bounds of a product's report quota override (bytes).
const (
	MinReportQuota int64 = 1 << 20 // 1 MiB
	MaxReportQuota int64 = 1 << 50 // 1 PiB
)

// addStorage computes the report storage of p.
func (s *Service) addStorage(ctx context.Context, conn db.DBTX, p *Product) error {
	used, err := db.New(conn).GetProductReportUsage(ctx, db.GetProductReportUsageParams{
		ProductID: p.ID, ProductIDOfAttachments: sql.NullInt64{Int64: p.ID, Valid: true},
	})
	if err != nil {
		return fmt.Errorf("catalog: reading the storage usage of product %d: %w", p.ID, err)
	}
	p.Storage = &ReportStorage{
		Used: used.Reports + used.Attachments, Reports: used.Reports, Attachments: used.Attachments,
		Quota: p.EffectiveReportQuota(s.limits.ReportQuota),
	}
	return nil
}

// ProductInput is the data of a new product.
type ProductInput struct {
	TeamID      int64
	Slug        string
	Name        string
	Description string
	// Criticality defaults to medium.
	Criticality Criticality
	// AutoCreateAssets defaults to true (nil).
	AutoCreateAssets *bool
	// Tags are names from the tag catalog.
	Tags []string
}

// ProductPatch changes a product; nil fields stay unchanged. Changing TeamID moves
// the product to another team, which requires the manage permission in both teams.
type ProductPatch struct {
	TeamID           *int64
	Slug             *string
	Name             *string
	Description      *string
	Criticality      *Criticality
	AutoCreateAssets *bool
	// ReportQuota overrides the instance's quota of stored reports in bytes; 0 goes
	// back to the instance default. Changing it needs catalog.manage in the global
	// scope: a team must not raise its own quota.
	ReportQuota *int64
	// Tags replace the product's tags when not nil.
	Tags     *[]string
	Archived *bool
}

// CreateProduct creates a product in a team.
func (s *Service) CreateProduct(ctx context.Context, in ProductInput) (Product, error) {
	slug, err := NormalizeSlug(in.Slug)
	if err != nil {
		return Product{}, err
	}
	name, err := normalizeName(in.Name, maxNameLength)
	if err != nil {
		return Product{}, err
	}
	desc, err := normalizeDescription(in.Description)
	if err != nil {
		return Product{}, err
	}
	crit := in.Criticality
	if crit == "" {
		crit = CriticalityMedium
	}
	if err := oneOf("criticality", crit, ProductCriticalities); err != nil {
		return Product{}, err
	}
	autoCreate := in.AutoCreateAssets == nil || *in.AutoCreateAssets
	tags, err := subjectTags(in.Tags)
	if err != nil {
		return Product{}, err
	}

	var product Product
	err = database.InTx(ctx, s.db, func(tx *sql.Tx) error {
		q := db.New(tx)
		if err := s.lockTeamForChild(ctx, q, in.TeamID); err != nil {
			return err
		}
		id, err := q.CreateProduct(ctx, db.CreateProductParams{
			TeamID: in.TeamID, Slug: slug, Name: name, Description: desc, Criticality: string(crit),
			AutoCreateAssets: autoCreate,
		})
		if err != nil {
			return productWriteErr(err, 0)
		}
		if err := setProductTags(ctx, q, id, tags); err != nil {
			return err
		}
		row, err := q.GetProduct(ctx, id)
		if err != nil {
			return readErr(err, "product", id)
		}
		if product, err = s.withProductTags(ctx, tx, productRow(row).toProduct()); err != nil {
			return err
		}
		details := map[string]any{
			"team_id": in.TeamID, "slug": slug, "name": name, "criticality": crit, "auto_create_assets": autoCreate,
		}
		if len(tags) > 0 {
			details["tags"] = tags
		}
		return s.record(ctx, tx, event{
			action: audit.ActionProductCreate, targetType: audit.TargetTypeProduct, targetID: id, details: details,
		})
	})
	return product, err
}

// lockTeamForChild checks that a product may be created in (or moved to) a team
// and locks the team against concurrent archiving until the transaction ends.
func (s *Service) lockTeamForChild(ctx context.Context, q *db.Queries, teamID int64) error {
	unknown := &ValidationError{Field: "team_id", Reason: "unknown team"}
	team, err := q.GetTeamForShare(ctx, teamID)
	if errors.Is(err, sql.ErrNoRows) {
		return unknown
	}
	if err != nil {
		return readErr(err, "team", teamID)
	}
	if err := s.canChange(ctx, authz.CatalogManage, authz.Team(teamID)); err != nil {
		if errors.Is(err, ErrNotFound) {
			return unknown
		}
		return err
	}
	if team.ArchivedAt.Valid {
		return &ConflictError{Reason: ReasonParentArchived, Field: "team_id"}
	}
	return nil
}

// countProductArchiving is countAssetArchiving for a product.
func (s *Service) countProductArchiving(ctx context.Context, id int64, archived *bool) (*archiveImpact, error) {
	if archived == nil || !*archived {
		return nil, nil
	}
	q := db.New(s.db)
	row, err := q.GetProduct(ctx, id)
	if err != nil {
		return nil, readErr(err, "product", id)
	}
	if err := s.canChange(ctx, authz.CatalogManage, authz.Product(row.TeamID, id)); err != nil {
		return nil, err
	}
	if row.ArchivedAt.Valid {
		return nil, nil
	}
	impact, err := countArchiving(ctx, q, archiveTarget{teamID: row.TeamID, productID: id}, s.now())
	return &impact, err
}

// UpdateProduct changes a product. Products of an archived team cannot be changed;
// an archived product only accepts being restored (optionally with other changes).
func (s *Service) UpdateProduct(ctx context.Context, id int64, p ProductPatch) (Product, error) {
	counted, err := s.countProductArchiving(ctx, id, p.Archived)
	if err != nil {
		return Product{}, err
	}
	var product Product
	err = s.inUpdateTx(ctx, func(tx *sql.Tx) error {
		q := db.New(tx)
		row, err := q.GetProductForUpdate(ctx, id)
		if err != nil {
			return readErr(err, "product", id)
		}
		if err := s.canChange(ctx, authz.CatalogManage, authz.Product(row.TeamID, id)); err != nil {
			return err
		}
		cur, err := s.withProductTags(ctx, tx, productRow(row).toProduct())
		if err != nil {
			return err
		}

		next := cur
		c := changes{}
		if p.Tags != nil {
			if next.Tags, err = subjectTags(*p.Tags); err != nil {
				return err
			}
			c.addTags(cur.Tags, next.Tags)
		}
		if p.Slug != nil {
			if next.Slug, err = NormalizeSlug(*p.Slug); err != nil {
				return err
			}
			c.add("slug", cur.Slug, next.Slug)
		}
		if p.Name != nil {
			if next.Name, err = normalizeName(*p.Name, maxNameLength); err != nil {
				return err
			}
			c.add("name", cur.Name, next.Name)
		}
		if p.Description != nil {
			if next.Description, err = normalizeDescription(*p.Description); err != nil {
				return err
			}
			c.add("description", cur.Description, next.Description)
		}
		if p.Criticality != nil {
			if err := oneOf("criticality", *p.Criticality, ProductCriticalities); err != nil {
				return err
			}
			// Inheriting assets follow the product, so this covers them too.
			if err := s.authorizeCriticality(ctx, cur.Criticality, *p.Criticality); err != nil {
				return err
			}
			next.Criticality = *p.Criticality
			c.add("criticality", cur.Criticality, next.Criticality)
		}
		if p.AutoCreateAssets != nil {
			next.AutoCreateAssets = *p.AutoCreateAssets
			c.add("auto_create_assets", cur.AutoCreateAssets, next.AutoCreateAssets)
		}
		// Authorized whenever it is given, also unchanged: the answer must not depend on
		// the current value.
		if p.ReportQuota != nil {
			if err := s.authz.Authorize(ctx, authz.CatalogManage, authz.Global); err != nil {
				return err
			}
			if q := *p.ReportQuota; q != 0 && (q < MinReportQuota || q > MaxReportQuota) {
				return &ValidationError{Field: "report_quota", Reason: "must be 0 (the instance default) or between 1 MiB and 1 PiB"}
			}
			next.ReportQuota = *p.ReportQuota
			c.add("report_quota", cur.ReportQuota, next.ReportQuota)
		}
		if p.TeamID != nil && *p.TeamID != cur.Team.ID {
			if err := s.lockTeamForChild(ctx, q, *p.TeamID); err != nil {
				return err
			}
			next.Team = TeamRef{ID: *p.TeamID}
			c.add("team_id", cur.Team.ID, next.Team.ID)
		}
		var archive archiveChange
		next.ArchivedAt, archive = applyArchived(cur.ArchivedAt, p.Archived, s.now())
		if cur.Team.Archived && (len(c) > 0 || archive != archiveNone) {
			return &ConflictError{Reason: ReasonParentArchived}
		}
		if err := checkWritable(cur.Archived(), archive, c); err != nil {
			return err
		}
		if len(c) == 0 && archive == archiveNone {
			product = cur
			return s.addStorage(ctx, tx, &product)
		}

		_, err = q.UpdateProduct(ctx, db.UpdateProductParams{
			TeamID: next.Team.ID, Slug: next.Slug, Name: next.Name, Description: next.Description,
			Criticality: string(next.Criticality), AutoCreateAssets: next.AutoCreateAssets,
			ReportQuota: sql.NullInt64{Int64: next.ReportQuota, Valid: next.ReportQuota != 0},
			ArchivedAt:  nullTime(next.ArchivedAt), ID: id,
		})
		if err != nil {
			return productWriteErr(err, id)
		}
		if _, ok := c["tags"]; ok {
			if err := setProductTags(ctx, q, id, next.Tags); err != nil {
				return err
			}
		}
		updated, err := q.GetProduct(ctx, id)
		if err != nil {
			return readErr(err, "product", id)
		}
		if product, err = s.withProductTags(ctx, tx, productRow(updated).toProduct()); err != nil {
			return err
		}
		if err := s.addStorage(ctx, tx, &product); err != nil {
			return err
		}
		// The SLA of the findings of assets that inherit it depends on the product's
		// criticality.
		if _, ok := c["criticality"]; ok {
			if err := s.requestSLARecompute(ctx, q, id); err != nil {
				return err
			}
		}
		// The risk score of its findings on the criticality and tags.
		if riskContextChanged(c, "criticality", "tags") {
			if err := s.requestRiskRecompute(ctx, tx, id); err != nil {
				return err
			}
		}
		impact, err := s.archivingChanged(ctx, tx, q, archive, archiveTarget{teamID: next.Team.ID, productID: id}, counted)
		if err != nil {
			return err
		}
		return s.recordUpdate(ctx, tx, audit.TargetTypeProduct, id, c, archive, impact, productActions)
	})
	return product, err
}

// DeleteProduct deletes a product that has no assets (archived ones included).
func (s *Service) DeleteProduct(ctx context.Context, id int64) error {
	return database.InTx(ctx, s.db, func(tx *sql.Tx) error {
		q := db.New(tx)
		row, err := q.GetProductForUpdate(ctx, id)
		if err != nil {
			return readErr(err, "product", id)
		}
		if err := s.canChange(ctx, authz.CatalogManage, authz.Product(row.TeamID, id)); err != nil {
			return err
		}
		// Rolled back together with the deletion if the product is not empty.
		revoked, err := q.DeleteProductRoleAssignments(ctx, sql.NullInt64{Int64: id, Valid: true})
		if err != nil {
			return fmt.Errorf("catalog: removing role assignments of product %d: %w", id, err)
		}
		mappings, err := q.DeleteProductGroupMappings(ctx, sql.NullInt64{Int64: id, Valid: true})
		if err != nil {
			return fmt.Errorf("catalog: removing group mappings of product %d: %w", id, err)
		}
		policies, err := q.DeleteProductTriagePolicy(ctx, sql.NullInt64{Int64: id, Valid: true})
		if err != nil {
			return fmt.Errorf("catalog: removing the triage policy of product %d: %w", id, err)
		}
		slaPolicies, err := q.DeleteProductSLAPolicy(ctx, sql.NullInt64{Int64: id, Valid: true})
		if err != nil {
			return fmt.Errorf("catalog: removing the SLA policy of product %d: %w", id, err)
		}
		n, err := q.DeleteProduct(ctx, id)
		if database.IsRowReferenced(err) {
			return &ConflictError{Reason: ReasonNotEmpty}
		}
		if err := writeErr(n, err, "product", id); err != nil {
			return err
		}
		return s.record(ctx, tx, event{
			action: audit.ActionProductDelete, targetType: audit.TargetTypeProduct, targetID: id,
			details: map[string]any{
				"team_id": row.TeamID, "slug": row.Slug, "name": row.Name, "role_assignments_removed": revoked,
				"group_mappings_removed": mappings,
				"triage_policy_removed":  policies > 0,
				"sla_policy_removed":     slaPolicies > 0,
			},
		})
	})
}

// productWriteErr maps unique key violations of the products table.
func productWriteErr(err error, id int64) error {
	switch database.DuplicateKeyName(err) {
	case "uq_products_slug":
		return &ConflictError{Reason: ReasonSlugTaken, Field: "slug"}
	case "uq_products_team_name":
		return &ConflictError{Reason: ReasonNameTaken, Field: "name"}
	}
	return fmt.Errorf("catalog: writing product %d: %w", id, err)
}
