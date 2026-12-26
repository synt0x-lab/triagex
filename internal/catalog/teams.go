package catalog

import (
	"context"
	"database/sql"
	"fmt"

	"github.com/synt0x-lab/triagex/internal/audit"
	"github.com/synt0x-lab/triagex/internal/authz"
	"github.com/synt0x-lab/triagex/internal/catalog/db"
	"github.com/synt0x-lab/triagex/internal/platform/database"
	"github.com/synt0x-lab/triagex/internal/platform/pagination"
)

var teamActions = [3]string{audit.ActionTeamUpdate, audit.ActionTeamArchive, audit.ActionTeamRestore}

// TeamListOptions filter and page the team list.
type TeamListOptions struct {
	// Query matches teams whose name contains it (case-insensitive).
	Query           string
	IncludeArchived bool
	Limit           int
	Cursor          string
}

// ListTeams returns the teams visible to the caller, ordered by name.
func (s *Service) ListTeams(ctx context.Context, opts TeamListOptions) (pagination.Page[Team], error) {
	scope, err := s.authz.Scope(ctx, authz.CatalogView)
	if err != nil {
		return pagination.Page[Team]{}, err
	}
	lp, err := newListParams(opts.Query, opts.Cursor, opts.Limit)
	if err != nil || scope.Empty() {
		return pagination.Page[Team]{Items: []Team{}}, err
	}
	rows, err := db.New(s.db).ListTeams(ctx, db.ListTeamsParams{
		IncludeArchived: flag(opts.IncludeArchived),
		AllVisible:      flag(scope.All),
		TeamIds:         scope.TeamIDs,
		ProductIds:      scope.ProductIDs,
		NamePattern:     lp.pattern,
		AfterName:       lp.afterName,
		AfterID:         lp.afterID,
		Limit:           lp.queryLimit,
	})
	if err != nil {
		return pagination.Page[Team]{}, fmt.Errorf("catalog: listing teams: %w", err)
	}
	return pagination.Build(rows, lp.limit, teamFromRow, func(r db.Team) any { return nameKey{r.Name, r.ID} }), nil
}

// GetTeam returns a team.
func (s *Service) GetTeam(ctx context.Context, id int64) (Team, error) {
	row, err := db.New(s.db).GetTeam(ctx, id)
	if err != nil {
		return Team{}, readErr(err, "team", id)
	}
	if err := s.canView(ctx, authz.Team(id)); err != nil {
		return Team{}, err
	}
	return teamFromRow(row), nil
}

// TeamInput is the data of a new team.
type TeamInput struct {
	Slug        string
	Name        string
	Description string
}

// TeamPatch changes a team; nil fields stay unchanged.
type TeamPatch struct {
	Slug        *string
	Name        *string
	Description *string
	Archived    *bool
}

// CreateTeam creates a team.
func (s *Service) CreateTeam(ctx context.Context, in TeamInput) (Team, error) {
	if err := s.authz.Authorize(ctx, authz.TeamCreate, authz.Global); err != nil {
		return Team{}, err
	}
	slug, err := NormalizeSlug(in.Slug)
	if err != nil {
		return Team{}, err
	}
	name, err := normalizeName(in.Name, maxNameLength)
	if err != nil {
		return Team{}, err
	}
	desc, err := normalizeDescription(in.Description)
	if err != nil {
		return Team{}, err
	}

	var team Team
	err = database.InTx(ctx, s.db, func(tx *sql.Tx) error {
		q := db.New(tx)
		id, err := q.CreateTeam(ctx, db.CreateTeamParams{Slug: slug, Name: name, Description: desc})
		if err != nil {
			return teamWriteErr(err, 0)
		}
		row, err := q.GetTeam(ctx, id)
		if err != nil {
			return readErr(err, "team", id)
		}
		team = teamFromRow(row)
		return s.record(ctx, tx, event{
			action: audit.ActionTeamCreate, targetType: audit.TargetTypeTeam, targetID: id,
			details: map[string]any{"slug": slug, "name": name},
		})
	})
	return team, err
}

// countTeamArchiving is countAssetArchiving for a team.
func (s *Service) countTeamArchiving(ctx context.Context, id int64, archived *bool) (*archiveImpact, error) {
	if archived == nil || !*archived {
		return nil, nil
	}
	q := db.New(s.db)
	row, err := q.GetTeam(ctx, id)
	if err != nil {
		return nil, readErr(err, "team", id)
	}
	if err := s.canChange(ctx, authz.TeamManage, authz.Team(id)); err != nil {
		return nil, err
	}
	if row.ArchivedAt.Valid {
		return nil, nil
	}
	impact, err := countArchiving(ctx, q, archiveTarget{teamID: id}, s.now())
	return &impact, err
}

// UpdateTeam changes a team. An archived team only accepts being restored
// (optionally together with other changes).
func (s *Service) UpdateTeam(ctx context.Context, id int64, p TeamPatch) (Team, error) {
	// Archiving writes a row for each product of the team, which locks the products.
	// Product updates lock their product before the team, so do the same here. The IDs
	// are read outside the transaction, whose snapshot has to start after the locks.
	var products []int64
	counted, err := s.countTeamArchiving(ctx, id, p.Archived)
	if err != nil {
		return Team{}, err
	}
	if p.Archived != nil {
		if products, err = db.New(s.db).ListProductIDsOfTeam(ctx, id); err != nil {
			return Team{}, fmt.Errorf("catalog: reading the products of team %d: %w", id, err)
		}
	}
	var team Team
	err = s.inUpdateTx(ctx, func(tx *sql.Tx) error {
		q := db.New(tx)
		if len(products) > 0 {
			if _, err := q.LockProducts(ctx, products); err != nil {
				return fmt.Errorf("catalog: locking the products of team %d: %w", id, err)
			}
		}
		row, err := q.GetTeamForUpdate(ctx, id)
		if err != nil {
			return readErr(err, "team", id)
		}
		if err := s.canChange(ctx, authz.TeamManage, authz.Team(id)); err != nil {
			return err
		}
		cur := teamFromRow(row)

		next := cur
		c := changes{}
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
		var archive archiveChange
		next.ArchivedAt, archive = applyArchived(cur.ArchivedAt, p.Archived, s.now())
		if err := checkWritable(cur.Archived(), archive, c); err != nil {
			return err
		}
		if len(c) == 0 && archive == archiveNone {
			team = cur
			return nil
		}

		_, err = q.UpdateTeam(ctx, db.UpdateTeamParams{
			Slug: next.Slug, Name: next.Name, Description: next.Description,
			ArchivedAt: nullTime(next.ArchivedAt), ID: id,
		})
		if err != nil {
			return teamWriteErr(err, id)
		}
		if row, err = q.GetTeam(ctx, id); err != nil {
			return readErr(err, "team", id)
		}
		team = teamFromRow(row)
		impact, err := s.archivingChanged(ctx, tx, q, archive, archiveTarget{teamID: id}, counted)
		if err != nil {
			return err
		}
		return s.recordUpdate(ctx, tx, audit.TargetTypeTeam, id, c, archive, impact, teamActions)
	})
	return team, err
}

// DeleteTeam deletes a team that has no products (archived ones included).
func (s *Service) DeleteTeam(ctx context.Context, id int64) error {
	return database.InTx(ctx, s.db, func(tx *sql.Tx) error {
		q := db.New(tx)
		row, err := q.GetTeamForUpdate(ctx, id)
		if err != nil {
			return readErr(err, "team", id)
		}
		if err := s.canChange(ctx, authz.TeamManage, authz.Team(id)); err != nil {
			return err
		}
		// Rolled back together with the deletion if the team is not empty.
		revoked, err := q.DeleteTeamRoleAssignments(ctx, sql.NullInt64{Int64: id, Valid: true})
		if err != nil {
			return fmt.Errorf("catalog: removing role assignments of team %d: %w", id, err)
		}
		mappings, err := q.DeleteTeamGroupMappings(ctx, sql.NullInt64{Int64: id, Valid: true})
		if err != nil {
			return fmt.Errorf("catalog: removing group mappings of team %d: %w", id, err)
		}
		filters, err := q.DeleteTeamSavedFilters(ctx, sql.NullInt64{Int64: id, Valid: true})
		if err != nil {
			return fmt.Errorf("catalog: removing saved filters of team %d: %w", id, err)
		}
		n, err := q.DeleteTeam(ctx, id)
		if database.IsRowReferenced(err) {
			return &ConflictError{Reason: ReasonNotEmpty}
		}
		if err := writeErr(n, err, "team", id); err != nil {
			return err
		}
		return s.record(ctx, tx, event{
			action: audit.ActionTeamDelete, targetType: audit.TargetTypeTeam, targetID: id,
			details: map[string]any{"slug": row.Slug, "name": row.Name, "role_assignments_removed": revoked, "group_mappings_removed": mappings, "saved_filters_removed": filters},
		})
	})
}

// teamWriteErr maps unique key violations of the teams table.
func teamWriteErr(err error, id int64) error {
	switch database.DuplicateKeyName(err) {
	case "uq_teams_slug":
		return &ConflictError{Reason: ReasonSlugTaken, Field: "slug"}
	case "uq_teams_name":
		return &ConflictError{Reason: ReasonNameTaken, Field: "name"}
	}
	return fmt.Errorf("catalog: writing team %d: %w", id, err)
}
