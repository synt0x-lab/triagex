package access

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/synt0x-lab/triagex/internal/access/db"
	"github.com/synt0x-lab/triagex/internal/audit"
	"github.com/synt0x-lab/triagex/internal/authz"
	"github.com/synt0x-lab/triagex/internal/platform/database"
	"github.com/synt0x-lab/triagex/internal/platform/pagination"
	"github.com/synt0x-lab/triagex/internal/user"
)

// Service accounts are users of kind "service" that belong to a team or
// to the instance. Managing them, their tokens and their (machine) roles requires
// service_account.manage in the owner's scope; callers without it do not see them.

// ServiceAccountListOptions filter and page the service account list.
type ServiceAccountListOptions struct {
	// Query matches service accounts whose username or display name contains it.
	Query string
	// TeamID lists only the service accounts of this team.
	TeamID          int64
	IncludeDisabled bool
	Limit           int
	Cursor          string
}

// ListServiceAccounts returns the service accounts the caller manages, ordered by
// username.
func (s *Service) ListServiceAccounts(ctx context.Context, opts ServiceAccountListOptions) (pagination.Page[ServiceAccount], error) {
	scope, err := s.authz.Scope(ctx, authz.ServiceAccountManage)
	if err != nil {
		return pagination.Page[ServiceAccount]{}, err
	}
	q := strings.TrimSpace(opts.Query)
	if utf8.RuneCountInString(q) > maxSearchLength {
		return pagination.Page[ServiceAccount]{}, &ValidationError{Field: "q", Reason: "must be at most 128 characters"}
	}
	var after userKey
	if _, err := pagination.Decode(opts.Cursor, &after); err != nil {
		return pagination.Page[ServiceAccount]{}, &ValidationError{Field: "cursor", Reason: "is not a cursor returned by this list"}
	}
	limit := pagination.Limit(opts.Limit)
	if !scope.All && len(scope.TeamIDs) == 0 {
		return pagination.Page[ServiceAccount]{Items: []ServiceAccount{}}, nil
	}

	rows, err := db.New(s.db).ListServiceAccounts(ctx, db.ListServiceAccountsParams{
		AllVisible:      flag(scope.All),
		TeamIds:         nullInt64s(scope.TeamIDs),
		TeamID:          nullID(opts.TeamID),
		IncludeDisabled: flag(opts.IncludeDisabled),
		Pattern:         database.ContainsPattern(q),
		AfterUsername:   after.Username,
		Limit:           int32(limit + 1), //nolint:gosec // G115: limit is at most pagination.MaxLimit.
	})
	if err != nil {
		return pagination.Page[ServiceAccount]{}, fmt.Errorf("access: listing service accounts: %w", err)
	}
	return pagination.Build(rows, limit,
		func(r db.ListServiceAccountsRow) ServiceAccount { return serviceAccountRow(r).toServiceAccount() },
		func(r db.ListServiceAccountsRow) any { return userKey{r.Username} },
	), nil
}

// GetServiceAccount returns a service account the caller manages.
func (s *Service) GetServiceAccount(ctx context.Context, id int64) (ServiceAccount, error) {
	row, err := db.New(s.db).GetServiceAccount(ctx, id)
	if err != nil {
		return ServiceAccount{}, readErr(err, "service account", id)
	}
	sa := serviceAccountRow(row).toServiceAccount()
	if err := s.canManage(ctx, ownerResource(sa.ownerTeamID())); err != nil {
		return ServiceAccount{}, err
	}
	return sa, nil
}

// ServiceAccountInput is the data of a new service account.
type ServiceAccountInput struct {
	Username    string
	DisplayName string
	// TeamID is the owning team; 0 creates an instance-level service account.
	TeamID int64
}

// CreateServiceAccount creates a service account. It has no roles and no tokens
// until they are granted and created.
func (s *Service) CreateServiceAccount(ctx context.Context, in ServiceAccountInput) (ServiceAccount, error) {
	username := user.NormalizeUsername(in.Username)
	if err := user.ValidateUsername(username); err != nil {
		return ServiceAccount{}, err
	}
	displayName, err := user.NormalizeDisplayName(in.DisplayName)
	if err != nil {
		return ServiceAccount{}, err
	}
	if in.TeamID < 0 {
		return ServiceAccount{}, &ValidationError{Field: "team_id", Reason: "unknown team"}
	}

	var created ServiceAccount
	err = database.InTx(ctx, s.db, func(tx *sql.Tx) error {
		q := db.New(tx)
		if err := s.authorizeOwner(ctx, q, in.TeamID); err != nil {
			return err
		}
		id, err := user.NewMySQLStore(tx).Create(ctx, user.NewAccount{
			Kind:        user.KindService,
			OwnerTeamID: in.TeamID,
			Username:    username,
			DisplayName: displayName,
			CreatedAt:   s.now(),
		})
		if errors.Is(err, user.ErrUsernameTaken) {
			return &ConflictError{Reason: ReasonUsernameTaken, Field: "username"}
		}
		if err != nil {
			return err
		}
		row, err := q.GetServiceAccount(ctx, id)
		if err != nil {
			return readErr(err, "service account", id)
		}
		created = serviceAccountRow(row).toServiceAccount()
		return s.record(ctx, tx, audit.ActionServiceAccountCreate, audit.TargetTypeServiceAccount, id,
			serviceAccountDetails(created))
	})
	return created, err
}

// authorizeOwner checks that the caller may create service accounts for the team
// (or the instance, teamID 0), that the team is visible and not archived, and
// keeps it from changing until the end of the transaction.
func (s *Service) authorizeOwner(ctx context.Context, q *db.Queries, teamID int64) error {
	if teamID == 0 {
		return s.authz.Authorize(ctx, authz.ServiceAccountManage, authz.Global)
	}
	t, err := q.GetTeamForShare(ctx, teamID)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return &ValidationError{Field: "team_id", Reason: "unknown team"}
		}
		return fmt.Errorf("access: reading team %d: %w", teamID, err)
	}
	res := authz.Team(teamID)
	visible, err := s.allowed(ctx, authz.CatalogView, res)
	if err != nil {
		return err
	}
	if !visible {
		return &ValidationError{Field: "team_id", Reason: "unknown team"}
	}
	if err := s.authz.Authorize(ctx, authz.ServiceAccountManage, res); err != nil {
		return err
	}
	if t.ArchivedAt.Valid {
		return &ConflictError{Reason: ReasonScopeArchived, Field: "team_id"}
	}
	return nil
}

// ServiceAccountPatch changes a service account; nil fields stay unchanged.
type ServiceAccountPatch struct {
	DisplayName *string
	// Disabled disables (true) or enables (false) the account. The tokens of a
	// disabled account are rejected but kept, so enabling restores access.
	Disabled *bool
}

// UpdateServiceAccount changes a service account the caller manages.
func (s *Service) UpdateServiceAccount(ctx context.Context, id int64, p ServiceAccountPatch) (ServiceAccount, error) {
	var displayName string
	if p.DisplayName != nil {
		var err error
		if displayName, err = user.NormalizeDisplayName(*p.DisplayName); err != nil {
			return ServiceAccount{}, err
		}
	}

	var updated ServiceAccount
	err := database.InTx(ctx, s.db, func(tx *sql.Tx) error {
		cur, err := s.lockServiceAccount(ctx, tx, id)
		if err != nil {
			return err
		}
		users := user.NewMySQLStore(tx)
		var events []func() error
		if p.DisplayName != nil && displayName != cur.DisplayName {
			if err := users.UpdateProfile(ctx, id, displayName, ""); err != nil {
				return err
			}
			changes := map[string]any{"display_name": map[string]any{"from": cur.DisplayName, "to": displayName}}
			events = append(events, func() error {
				return s.record(ctx, tx, audit.ActionServiceAccountUpdate, audit.TargetTypeServiceAccount, id,
					map[string]any{"username": cur.Username, "changes": changes})
			})
		}
		if p.Disabled != nil && *p.Disabled != cur.Disabled {
			at, action := s.now(), audit.ActionServiceAccountDisable
			if !*p.Disabled {
				at, action = time.Time{}, audit.ActionServiceAccountEnable
			}
			if err := users.SetDisabled(ctx, id, at, s.now()); err != nil {
				return err
			}
			events = append(events, func() error {
				return s.record(ctx, tx, action, audit.TargetTypeServiceAccount, id, map[string]any{"username": cur.Username})
			})
		}
		row, err := db.New(tx).GetServiceAccount(ctx, id)
		if err != nil {
			return readErr(err, "service account", id)
		}
		updated = serviceAccountRow(row).toServiceAccount()
		// The audit events come last: recording locks the chain head until commit.
		for _, record := range events {
			if err := record(); err != nil {
				return err
			}
		}
		return nil
	})
	return updated, err
}

// DeleteServiceAccount deletes a service account the caller manages, with its
// tokens and role assignments. The audit log keeps its history.
func (s *Service) DeleteServiceAccount(ctx context.Context, id int64) error {
	return database.InTx(ctx, s.db, func(tx *sql.Tx) error {
		cur, err := s.lockServiceAccount(ctx, tx, id)
		if err != nil {
			return err
		}
		q := db.New(tx)
		tokens, err := q.DeleteAPITokensOfUser(ctx, id)
		if err != nil {
			return fmt.Errorf("access: revoking tokens of service account %d: %w", id, err)
		}
		assignments, err := q.DeleteAssignmentsOfUser(ctx, id)
		if err != nil {
			return fmt.Errorf("access: removing role assignments of service account %d: %w", id, err)
		}
		if err := user.NewMySQLStore(tx).DeleteServiceAccount(ctx, id); err != nil {
			return readErr(err, "service account", id)
		}
		details := map[string]any{"username": cur.Username, "tokens_revoked": tokens, "role_assignments_removed": assignments}
		if cur.OwnerTeamID != 0 {
			details["team_id"] = cur.OwnerTeamID
		}
		return s.record(ctx, tx, audit.ActionServiceAccountDelete, audit.TargetTypeServiceAccount, id, details)
	})
}

// lockServiceAccount reads a service account for a change, locks it until the end
// of tx and checks that the caller manages it.
func (s *Service) lockServiceAccount(ctx context.Context, tx *sql.Tx, id int64) (user.Account, error) {
	acct, err := user.NewMySQLStore(tx).GetByIDForUpdate(ctx, id)
	if err != nil {
		return user.Account{}, readErr(err, "service account", id)
	}
	if !acct.IsService() {
		return user.Account{}, ErrNotFound
	}
	if err := s.canManage(ctx, ownerResource(acct.OwnerTeamID)); err != nil {
		return user.Account{}, err
	}
	return acct, nil
}

// canManage checks service_account.manage on the owner of a service account.
// Service accounts are only visible to those who manage them, so a denial is
// reported as not found.
func (s *Service) canManage(ctx context.Context, res authz.Resource) error {
	err := s.authz.Authorize(ctx, authz.ServiceAccountManage, res)
	if errors.Is(err, authz.ErrForbidden) {
		return ErrNotFound
	}
	return err
}

// ownerResource is the authorization resource of a service account's owner.
func ownerResource(teamID int64) authz.Resource {
	if teamID == 0 {
		return authz.Global
	}
	return authz.Team(teamID)
}

// serviceAccountRow is the common shape of the service account queries.
type serviceAccountRow db.ListServiceAccountsRow

func (r serviceAccountRow) toServiceAccount() ServiceAccount {
	sa := ServiceAccount{
		ID:          r.ID,
		Username:    r.Username,
		DisplayName: r.DisplayName,
		Disabled:    r.DisabledAt.Valid,
		CreatedAt:   r.CreatedAt,
	}
	if r.OwnerTeamID.Valid {
		sa.Team = &ScopeRef{ID: r.OwnerTeamID.Int64, Slug: r.TeamSlug.String, Name: r.TeamName.String, TeamID: r.OwnerTeamID.Int64}
	}
	return sa
}

func (sa ServiceAccount) ownerTeamID() int64 {
	if sa.Team == nil {
		return 0
	}
	return sa.Team.ID
}

// serviceAccountDetails are the audit details describing a new service account.
func serviceAccountDetails(sa ServiceAccount) map[string]any {
	d := map[string]any{"username": sa.Username, "display_name": sa.DisplayName}
	if sa.Team != nil {
		d["team_id"] = sa.Team.ID
	}
	return d
}
