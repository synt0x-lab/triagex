package catalog

import (
	"database/sql"
	"errors"
	"fmt"
	"time"

	"github.com/synt0x-lab/triagex/internal/catalog/db"
	"github.com/synt0x-lab/triagex/internal/platform/pagination"
)

// sqlc generates one identical row type per query; they are converted to these.
type (
	productRow db.GetProductRow
	assetRow   db.GetAssetRow
	versionRow db.GetVersionRow
)

func teamFromRow(r db.Team) Team {
	return Team{
		ID:          r.ID,
		Slug:        r.Slug,
		Name:        r.Name,
		Description: r.Description,
		ArchivedAt:  r.ArchivedAt.Time,
		CreatedAt:   r.CreatedAt,
		UpdatedAt:   r.UpdatedAt,
	}
}

func (r productRow) toProduct() Product {
	return Product{
		ID:               r.ID,
		Team:             TeamRef{ID: r.TeamID, Slug: r.TeamSlug, Name: r.TeamName, Archived: r.TeamArchivedAt.Valid},
		Slug:             r.Slug,
		Name:             r.Name,
		Description:      r.Description,
		Criticality:      Criticality(r.Criticality),
		AutoCreateAssets: r.AutoCreateAssets,
		ReportQuota:      r.ReportQuota.Int64,
		Archiving:        ProductArchiving{BranchDays: nullDays(r.ArchiveBranchDays), ReleaseDays: nullDays(r.ArchiveReleaseDays)},
		ArchivedAt:       r.ArchivedAt.Time,
		CreatedAt:        r.CreatedAt,
		UpdatedAt:        r.UpdatedAt,
	}
}

func (r assetRow) toAsset() Asset {
	return Asset{
		ID:   r.ID,
		Team: TeamRef{ID: r.TeamID, Slug: r.TeamSlug, Name: r.TeamName, Archived: r.TeamArchivedAt.Valid},
		Product: ProductRef{
			ID:          r.ProductID,
			Slug:        r.ProductSlug,
			Name:        r.ProductName,
			Criticality: Criticality(r.ProductCriticality),
			Archived:    r.ProductArchivedAt.Valid,
		},
		Type:           AssetType(r.Type),
		Name:           r.Name,
		IdentityKey:    r.IdentityKey,
		Environment:    Environment(r.Environment),
		Exposure:       Exposure(r.Exposure),
		Criticality:    Criticality(r.Criticality),
		DefaultVersion: VersionRef{ID: r.DefaultVersionID.Int64, Name: r.DefaultVersionName.String},
		ArchivedAt:     r.ArchivedAt.Time,
		CreatedAt:      r.CreatedAt,
		UpdatedAt:      r.UpdatedAt,
	}
}

func (r versionRow) toVersion() Version {
	return Version{
		ID:                    r.ID,
		AssetID:               r.AssetID,
		Name:                  r.Name,
		Kind:                  VersionKind(r.Kind),
		State:                 VersionState(r.State),
		IsDefault:             r.IsDefault == 1,
		LastScanAt:            r.LastScanAt.Time,
		ArchivedAutomatically: r.ArchivedAutomatically,
		CreatedAt:             r.CreatedAt,
		UpdatedAt:             r.UpdatedAt,
	}
}

// nullDays reads an archiving threshold of a product; NULL is the instance setting.
func nullDays(v sql.NullInt16) *int {
	if !v.Valid {
		return nil
	}
	d := int(v.Int16)
	return &d
}

// nameKey is the keyset pagination key of all catalog lists.
type nameKey struct {
	Name string `json:"n"`
	ID   int64  `json:"i"`
}

// listParams holds the parameters shared by all list queries.
type listParams struct {
	pattern   string
	afterName sql.NullString
	afterID   int64
	limit     int
	// queryLimit asks for one extra row, which signals a next page.
	queryLimit int32
}

func newListParams(query, cursor string, limit int) (listParams, error) {
	pattern, err := likePattern(query)
	if err != nil {
		return listParams{}, err
	}
	var after nameKey
	ok, err := pagination.Decode(cursor, &after)
	if err != nil {
		return listParams{}, &ValidationError{Field: "cursor", Reason: "is not a cursor returned by this list"}
	}
	limit = pagination.Limit(limit)
	return listParams{
		pattern:    pattern,
		afterName:  sql.NullString{String: after.Name, Valid: ok},
		afterID:    after.ID,
		limit:      limit,
		queryLimit: int32(limit + 1), //nolint:gosec // G115: limit is at most pagination.MaxLimit.
	}, nil
}

// flag converts a boolean query parameter (see queries.sql).
func flag(b bool) int64 {
	if b {
		return 1
	}
	return 0
}

func nullTime(t time.Time) sql.NullTime {
	return sql.NullTime{Time: t, Valid: !t.IsZero()}
}

// readErr maps "no rows" to ErrNotFound and wraps other errors.
func readErr(err error, what string, id int64) error {
	if errors.Is(err, sql.ErrNoRows) {
		return ErrNotFound
	}
	return fmt.Errorf("catalog: reading %s %d: %w", what, id, err)
}

// writeErr wraps a failed write; n is the number of affected rows.
func writeErr(n int64, err error, what string, id int64) error {
	if err != nil {
		return fmt.Errorf("catalog: writing %s %d: %w", what, id, err)
	}
	if n == 0 {
		return ErrNotFound
	}
	return nil
}
