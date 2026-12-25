package catalog

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/synt0x-lab/triagex/internal/audit"
	"github.com/synt0x-lab/triagex/internal/auth"
	"github.com/synt0x-lab/triagex/internal/authz"
	"github.com/synt0x-lab/triagex/internal/catalog/db"
	"github.com/synt0x-lab/triagex/internal/platform/database"
	"github.com/synt0x-lab/triagex/internal/risk"
)

// Tags. The Security Lead keeps a catalog of the instance's tags; whoever
// manages a product or an asset applies tags from it. An asset's effective tags are
// its own and its product's. Filters and saved filters name tags ("pci",
// "data:pii"), so a tag's name never changes: only its description does.

// Limits of the tag catalog.
const (
	// MaxTags bounds the tags of the instance.
	MaxTags = 500
	// MaxTagsPerSubject bounds the own tags of a product or an asset.
	MaxTagsPerSubject = 20
	// MaxTagFilterValues bounds the tags of one list filter.
	MaxTagFilterValues = 20
	maxTagPartLength   = 64
	maxTagDescription  = 500
)

// tagPart: a key or a value, 1-64 lowercase ASCII letters, digits, '-', '_' and '.'
// (the CHECK constraints of the tags table repeat it).
var tagPart = regexp.MustCompile(`^[a-z0-9._-]{1,64}$`)

// ParseTag normalizes a tag name, "key" or "key:value", to lowercase and validates
// it. field names the input in the error.
func ParseTag(field, s string) (key, value string, err error) {
	name := strings.ToLower(strings.TrimSpace(s))
	key, value, hasValue := strings.Cut(name, ":")
	if !tagPart.MatchString(key) || (hasValue && !tagPart.MatchString(value)) {
		return "", "", &ValidationError{
			Field: field,
			Reason: quote(s) + " is not a tag: key or key:value, each 1-" + strconv.Itoa(maxTagPartLength) +
				" lowercase letters, digits, '-', '_' or '.'",
		}
	}
	return key, value, nil
}

// TagName returns the name of a tag: its key, or key:value.
func TagName(key, value string) string {
	if value == "" {
		return key
	}
	return key + ":" + value
}

// NormalizeTags parses, deduplicates and sorts tag names; at most limit are allowed.
func NormalizeTags(field string, names []string, limit int) ([]string, error) {
	out := make([]string, 0, len(names))
	for _, n := range names {
		k, v, err := ParseTag(field, n)
		if err != nil {
			return nil, err
		}
		out = append(out, TagName(k, v))
	}
	slices.Sort(out)
	out = slices.Compact(out)
	if len(out) > limit {
		return nil, &ValidationError{Field: field, Reason: "at most " + strconv.Itoa(limit) + " tags"}
	}
	return out, nil
}

// Tag is an entry of the tag catalog.
type Tag struct {
	ID          int64
	Key, Value  string
	Name        string
	Description string
	// CreatedBy and UpdatedBy are usernames; empty for the CLI.
	CreatedBy, UpdatedBy string
	CreatedAt, UpdatedAt time.Time
	// Usage counts the products and assets with the tag over every team; only for
	// holders of tag.manage.
	Usage *TagUsage
}

// TagUsage counts the subjects of a tag.
type TagUsage struct {
	Products, Assets int
}

// TagInput is a new tag.
type TagInput struct {
	// Name is "key" or "key:value".
	Name        string
	Description string
}

// ListTags returns the tag catalog, ordered by name: to everyone who may view part
// of the catalog (the tags are the instance's vocabulary), with their usage to
// holders of tag.manage. Others get an empty list.
func (s *Service) ListTags(ctx context.Context) ([]Tag, error) {
	scope, err := s.authz.Scope(ctx, authz.CatalogView)
	if err != nil {
		return nil, err
	}
	if scope.Empty() {
		return []Tag{}, nil
	}
	q := db.New(s.db)
	rows, err := q.ListTags(ctx)
	if err != nil {
		return nil, fmt.Errorf("catalog: listing tags: %w", err)
	}
	tags := make([]Tag, 0, len(rows))
	for i := range rows {
		tags = append(tags, tagFromRow(db.GetTagRow(rows[i])))
	}
	err = s.authz.Authorize(ctx, authz.TagManage, authz.Global)
	if errors.Is(err, authz.ErrForbidden) {
		return tags, nil
	}
	if err != nil {
		return nil, err
	}
	usage, err := q.CountTagUsage(ctx)
	if err != nil {
		return nil, fmt.Errorf("catalog: counting tag usage: %w", err)
	}
	byID := make(map[int64]TagUsage, len(usage))
	for _, u := range usage {
		byID[u.ID] = TagUsage{Products: int(u.Products), Assets: int(u.Assets)}
	}
	for i := range tags {
		u := byID[tags[i].ID]
		tags[i].Usage = &u
	}
	return tags, nil
}

// CreateTag adds a tag to the catalog (tag.manage in the global scope).
func (s *Service) CreateTag(ctx context.Context, in TagInput) (Tag, error) {
	if err := s.authz.Authorize(ctx, authz.TagManage, authz.Global); err != nil {
		return Tag{}, err
	}
	key, value, err := ParseTag("name", in.Name)
	if err != nil {
		return Tag{}, err
	}
	desc, err := tagDescription(in.Description)
	if err != nil {
		return Tag{}, err
	}
	var tag Tag
	err = database.InTx(ctx, s.db, func(tx *sql.Tx) error {
		q := db.New(tx)
		n, err := q.LockTags(ctx)
		if err != nil {
			return fmt.Errorf("catalog: counting tags: %w", err)
		}
		if n >= MaxTags {
			return &ConflictError{Reason: ReasonTooManyTags}
		}
		id, err := q.CreateTag(ctx, db.CreateTagParams{
			TagKey: key, TagValue: value, Description: desc, CreatedBy: callerID(ctx), Now: s.now(),
		})
		if database.DuplicateKeyName(err) == "uq_tags_name" {
			return &ConflictError{Reason: ReasonNameTaken, Field: "name"}
		}
		if err != nil {
			return fmt.Errorf("catalog: creating tag: %w", err)
		}
		if tag, err = s.readTag(ctx, q, id); err != nil {
			return err
		}
		return s.record(ctx, tx, event{
			action: audit.ActionTagCreate, targetType: audit.TargetTypeTag, targetID: id,
			details: map[string]any{"name": tag.Name, "description": desc},
		})
	})
	return tag, err
}

// UpdateTag changes the description of a tag (tag.manage in the global scope). The
// name cannot change: filters refer to it.
func (s *Service) UpdateTag(ctx context.Context, id int64, description string) (Tag, error) {
	if err := s.authz.Authorize(ctx, authz.TagManage, authz.Global); err != nil {
		return Tag{}, err
	}
	desc, err := tagDescription(description)
	if err != nil {
		return Tag{}, err
	}
	var tag Tag
	err = database.InTx(ctx, s.db, func(tx *sql.Tx) error {
		q := db.New(tx)
		cur, err := q.GetTagForUpdate(ctx, id)
		if err != nil {
			return readErr(err, "tag", id)
		}
		if cur.Description != desc {
			if _, err := q.UpdateTag(ctx, db.UpdateTagParams{
				Description: desc, UpdatedBy: callerID(ctx), UpdatedAt: s.now(), ID: id,
			}); err != nil {
				return fmt.Errorf("catalog: updating tag %d: %w", id, err)
			}
			c := changes{}
			c.add("description", cur.Description, desc)
			if err := s.record(ctx, tx, event{
				action: audit.ActionTagUpdate, targetType: audit.TargetTypeTag, targetID: id,
				details: map[string]any{"name": cur.Name, "changes": map[string]any(c)},
			}); err != nil {
				return err
			}
		}
		tag, err = s.readTag(ctx, q, id)
		return err
	})
	return tag, err
}

// DeleteTag removes a tag from every product and asset and deletes it (tag.manage in
// the global scope). Saved filters that name it match nothing from then on. A tag the
// risk policy weighs is not deleted (409 tag_in_risk_policy): scores would change
// without a policy change.
func (s *Service) DeleteTag(ctx context.Context, id int64) error {
	if err := s.authz.Authorize(ctx, authz.TagManage, authz.Global); err != nil {
		return err
	}
	return database.InTx(ctx, s.db, func(tx *sql.Tx) error {
		q := db.New(tx)
		// The policy first, like risk.Service.SetPolicy: policy, then tags.
		policy, err := risk.LockPolicy(ctx, tx)
		if err != nil {
			return err
		}
		cur, err := q.GetTagForUpdate(ctx, id)
		if err != nil {
			return readErr(err, "tag", id)
		}
		if _, ok := policy.Tags[cur.Name]; ok {
			return &ConflictError{Reason: ReasonTagInRiskPolicy}
		}
		products, err := q.UntagProducts(ctx, id)
		if err != nil {
			return fmt.Errorf("catalog: removing tag %d from products: %w", id, err)
		}
		assets, err := q.UntagAssets(ctx, id)
		if err != nil {
			return fmt.Errorf("catalog: removing tag %d from assets: %w", id, err)
		}
		n, err := q.DeleteTag(ctx, id)
		if err := writeErr(n, err, "tag", id); err != nil {
			return err
		}
		return s.record(ctx, tx, event{
			action: audit.ActionTagDelete, targetType: audit.TargetTypeTag, targetID: id,
			details: map[string]any{"name": cur.Name, "products_untagged": products, "assets_untagged": assets},
		})
	})
}

func (s *Service) readTag(ctx context.Context, q *db.Queries, id int64) (Tag, error) {
	row, err := q.GetTag(ctx, id)
	if err != nil {
		return Tag{}, readErr(err, "tag", id)
	}
	return tagFromRow(row), nil
}

func tagFromRow(r db.GetTagRow) Tag {
	return Tag{
		ID: r.ID, Key: r.TagKey, Value: r.TagValue, Name: r.Name, Description: r.Description,
		CreatedBy: r.CreatedByName, UpdatedBy: r.UpdatedByName, CreatedAt: r.CreatedAt, UpdatedAt: r.UpdatedAt,
	}
}

// tagDescription trims a tag description: one line of at most 500 characters.
func tagDescription(s string) (string, error) {
	desc := collapseSpaces(strings.TrimSpace(s))
	if utf8.RuneCountInString(desc) > maxTagDescription {
		return "", &ValidationError{Field: "description", Reason: "must be at most " + strconv.Itoa(maxTagDescription) + " characters"}
	}
	if !utf8.ValidString(desc) {
		return "", &ValidationError{Field: "description", Reason: "must be valid UTF-8"}
	}
	return desc, nil
}

// callerID is the user ID of the caller; NULL for the CLI.
func callerID(ctx context.Context) sql.NullInt64 {
	if p, ok := auth.PrincipalFrom(ctx); ok && p.UserID != 0 {
		return sql.NullInt64{Int64: p.UserID, Valid: true}
	}
	return sql.NullInt64{}
}

// subjectTags validates the tags of a product or an asset.
func subjectTags(names []string) ([]string, error) {
	return NormalizeTags("tags", names, MaxTagsPerSubject)
}

// resolveTags returns the IDs of tag names (normalized), locked against deletion
// until the end of the transaction; an unknown name is a validation error.
func resolveTags(ctx context.Context, q *db.Queries, names []string) ([]int64, error) {
	if len(names) == 0 {
		return nil, nil
	}
	rows, err := q.ResolveTags(ctx, names)
	if err != nil {
		return nil, fmt.Errorf("catalog: resolving tags: %w", err)
	}
	ids := make([]int64, 0, len(rows))
	known := make(map[string]bool, len(rows))
	for _, r := range rows {
		ids = append(ids, r.ID)
		known[r.Name] = true
	}
	for _, n := range names {
		if !known[n] {
			return nil, &ValidationError{Field: "tags", Reason: "unknown tag " + quote(n) + "; tags are created in the tag catalog"}
		}
	}
	return ids, nil
}

// setProductTags replaces the own tags of a product.
func setProductTags(ctx context.Context, q *db.Queries, productID int64, names []string) error {
	ids, err := resolveTags(ctx, q, names)
	if err != nil {
		return err
	}
	if err := q.ClearProductTags(ctx, productID); err != nil {
		return fmt.Errorf("catalog: clearing the tags of product %d: %w", productID, err)
	}
	if len(ids) == 0 {
		return nil
	}
	if err := q.AddProductTags(ctx, db.AddProductTagsParams{ProductID: productID, TagIds: ids}); err != nil {
		return fmt.Errorf("catalog: tagging product %d: %w", productID, err)
	}
	return nil
}

// setAssetTags replaces the own tags of an asset.
func setAssetTags(ctx context.Context, q *db.Queries, assetID int64, names []string) error {
	ids, err := resolveTags(ctx, q, names)
	if err != nil {
		return err
	}
	if err := q.ClearAssetTags(ctx, assetID); err != nil {
		return fmt.Errorf("catalog: clearing the tags of asset %d: %w", assetID, err)
	}
	if len(ids) == 0 {
		return nil
	}
	if err := q.AddAssetTags(ctx, db.AddAssetTagsParams{AssetID: assetID, TagIds: ids}); err != nil {
		return fmt.Errorf("catalog: tagging asset %d: %w", assetID, err)
	}
	return nil
}

// productTagsOf returns the tag names of products.
func productTagsOf(ctx context.Context, q *db.Queries, ids []int64) (map[int64][]string, error) {
	out := make(map[int64][]string, len(ids))
	if len(ids) == 0 {
		return out, nil
	}
	rows, err := q.ListProductTags(ctx, ids)
	if err != nil {
		return nil, fmt.Errorf("catalog: reading product tags: %w", err)
	}
	for _, r := range rows {
		out[r.ProductID] = append(out[r.ProductID], r.Name)
	}
	return out, nil
}

// addProductTags fills the tags of products the caller was authorized to read or change.
func (s *Service) addProductTags(ctx context.Context, conn db.DBTX, products []Product) error {
	ids := make([]int64, 0, len(products))
	for i := range products {
		ids = append(ids, products[i].ID)
	}
	tags, err := productTagsOf(ctx, db.New(conn), ids)
	if err != nil {
		return err
	}
	for i := range products {
		products[i].Tags = nonNil(tags[products[i].ID])
	}
	return nil
}

// withProductTags returns p with its tags.
func (s *Service) withProductTags(ctx context.Context, conn db.DBTX, p Product) (Product, error) {
	ps := []Product{p}
	err := s.addProductTags(ctx, conn, ps)
	return ps[0], err
}

// withAssetTags returns a with its own and inherited tags.
func (s *Service) withAssetTags(ctx context.Context, conn db.DBTX, a Asset) (Asset, error) {
	as := []Asset{a}
	err := s.addAssetTags(ctx, conn, as)
	return as[0], err
}

// addAssetTags fills the own and the inherited tags of assets the caller was
// authorized to read or change.
func (s *Service) addAssetTags(ctx context.Context, conn db.DBTX, assets []Asset) error {
	if len(assets) == 0 {
		return nil
	}
	q := db.New(conn)
	ids := make([]int64, 0, len(assets))
	var productIDs []int64
	for i := range assets {
		ids = append(ids, assets[i].ID)
		productIDs = append(productIDs, assets[i].Product.ID)
	}
	slices.Sort(productIDs)
	inherited, err := productTagsOf(ctx, q, slices.Compact(productIDs))
	if err != nil {
		return err
	}
	rows, err := q.ListAssetTags(ctx, ids)
	if err != nil {
		return fmt.Errorf("catalog: reading asset tags: %w", err)
	}
	own := make(map[int64][]string, len(assets))
	for _, r := range rows {
		own[r.AssetID] = append(own[r.AssetID], r.Name)
	}
	for i := range assets {
		assets[i].Tags = nonNil(own[assets[i].ID])
		assets[i].ProductTags = nonNil(inherited[assets[i].Product.ID])
	}
	return nil
}

// tagFilter resolves the tag names of a list filter to tag IDs. Unknown tags match
// nothing: none is set when no given tag exists.
func (s *Service) tagFilter(ctx context.Context, names []string) (ids []int64, none bool, err error) {
	if len(names) == 0 {
		return nil, false, nil
	}
	names, err = NormalizeTags("tag", names, MaxTagFilterValues)
	if err != nil {
		return nil, false, err
	}
	rows, err := db.New(s.db).FindTags(ctx, names)
	if err != nil {
		return nil, false, fmt.Errorf("catalog: resolving tags: %w", err)
	}
	for _, r := range rows {
		ids = append(ids, r.ID)
	}
	return ids, len(ids) == 0, nil
}

// addTags records a change of a subject's tags.
func (c changes) addTags(from, to []string) {
	if !slices.Equal(from, to) {
		c["tags"] = map[string]any{"from": nonNil(from), "to": nonNil(to)}
	}
}

func nonNil(s []string) []string {
	if s == nil {
		return []string{}
	}
	return s
}
