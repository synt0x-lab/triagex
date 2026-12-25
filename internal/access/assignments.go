package access

import (
	"context"
	"database/sql"
	"errors"
	"fmt"

	"github.com/synt0x-lab/triagex/internal/access/db"
	"github.com/synt0x-lab/triagex/internal/audit"
	"github.com/synt0x-lab/triagex/internal/authz"
	"github.com/synt0x-lab/triagex/internal/platform/database"
	"github.com/synt0x-lab/triagex/internal/platform/pagination"
	"github.com/synt0x-lab/triagex/internal/user"
)

// AssignmentListOptions filter and page the role assignment list. Zero IDs mean
// "no filter".
type AssignmentListOptions struct {
	UserID int64
	// TeamID lists the assignments on a team and on the team's products.
	TeamID int64
	// ProductID lists the assignments on a product.
	ProductID int64
	Limit     int
	Cursor    string
}

// idKey is the keyset pagination key of the assignment list.
type idKey struct {
	ID int64 `json:"i"`
}

// ListAssignments returns the role assignments visible to the caller, oldest
// first: their own ones and, with role.view, those in the scopes where they have
// it. Global assignments require role.view in the global scope.
func (s *Service) ListAssignments(ctx context.Context, opts AssignmentListOptions) (pagination.Page[Assignment], error) {
	callerID, _ := caller(ctx)
	scope, err := s.authz.Scope(ctx, authz.RoleView)
	if err != nil {
		return pagination.Page[Assignment]{}, err
	}
	var after idKey
	if _, err := pagination.Decode(opts.Cursor, &after); err != nil {
		return pagination.Page[Assignment]{}, &ValidationError{Field: "cursor", Reason: "is not a cursor returned by this list"}
	}
	limit := pagination.Limit(opts.Limit)

	rows, err := db.New(s.db).ListAssignments(ctx, db.ListAssignmentsParams{
		CallerID:       callerID,
		AllVisible:     flag(scope.All),
		TeamIds:        nullInt64s(scope.TeamIDs),
		ProductTeamIds: scope.TeamIDs,
		ProductIds:     scope.ProductIDs,
		UserID:         nullID(opts.UserID),
		TeamID:         nullID(opts.TeamID),
		ProductID:      nullID(opts.ProductID),
		AfterID:        after.ID,
		Limit:          int32(limit + 1), //nolint:gosec // G115: limit is at most pagination.MaxLimit.
	})
	if err != nil {
		return pagination.Page[Assignment]{}, fmt.Errorf("access: listing role assignments: %w", err)
	}
	return pagination.Build(rows, limit,
		func(r db.ListAssignmentsRow) Assignment { return assignmentRow(r).toAssignment() },
		func(r db.ListAssignmentsRow) any { return idKey{r.ID} },
	), nil
}

// AssignmentInput is a role to grant.
type AssignmentInput struct {
	UserID int64
	Role   authz.Role
	Scope  authz.Scope
}

// Grant assigns a role to a user in a scope. The caller needs the permission that
// assigns the role (authz.Role.AssignPermission) in that scope; teams and products
// the caller cannot see are reported as unknown. Granting a role to oneself is
// possible when permitted and marked in the audit log.
func (s *Service) Grant(ctx context.Context, in AssignmentInput) (Assignment, error) {
	if err := validateAssignment(in); err != nil {
		return Assignment{}, err
	}

	var created Assignment
	err := database.InTx(ctx, s.db, func(tx *sql.Tx) error {
		q := db.New(tx)
		res, err := s.lockScope(ctx, q, in.Scope)
		if err != nil {
			return err
		}
		if err := s.authz.Authorize(ctx, in.Role.AssignPermission(), res); err != nil {
			return err
		}
		target, err := user.NewMySQLStore(tx).GetByID(ctx, in.UserID)
		if errors.Is(err, user.ErrNotFound) {
			return &ValidationError{Field: "user_id", Reason: "unknown user"}
		}
		if err != nil {
			return err
		}
		if err := checkAssignee(target.User, in.Role, res); err != nil {
			return err
		}

		actorID, _ := caller(ctx)
		id, err := q.CreateAssignment(ctx, db.CreateAssignmentParams{
			UserID:    in.UserID,
			Role:      string(in.Role),
			ScopeType: string(in.Scope.Type),
			TeamID:    scopeColumn(in.Scope, authz.ScopeTeam),
			ProductID: scopeColumn(in.Scope, authz.ScopeProduct),
			CreatedBy: nullID(actorID),
		})
		if database.IsDuplicateKey(err) {
			return &ConflictError{Reason: ReasonAssignmentExists}
		}
		if err != nil {
			return fmt.Errorf("access: granting %s to user %d: %w", in.Role, in.UserID, err)
		}
		row, err := q.GetAssignment(ctx, id)
		if err != nil {
			return readErr(err, "role assignment", id)
		}
		created = assignmentRow(row).toAssignment()
		return s.record(ctx, tx, audit.ActionRoleGrant, audit.TargetTypeRoleAssignment, id,
			assignmentDetails(target.ID, target.Username, in.Role, in.Scope, actorID))
	})
	return created, err
}

// validateAssignment checks the role and that it can be assigned in the scope.
func validateAssignment(in AssignmentInput) error {
	if !in.Role.Valid() {
		return &ValidationError{Field: "role", Reason: "unknown role"}
	}
	switch in.Scope.Type {
	case authz.ScopeGlobal:
		if in.Scope.ID != 0 {
			return &ValidationError{Field: "scope_id", Reason: "must be empty for the global scope"}
		}
	case authz.ScopeTeam, authz.ScopeProduct:
		if in.Scope.ID <= 0 {
			return &ValidationError{Field: "scope_id", Reason: "is required for team and product scopes"}
		}
	default:
		return &ValidationError{Field: "scope_type", Reason: "unknown scope type"}
	}
	if !in.Role.AllowsScope(in.Scope.Type) {
		return &ValidationError{Field: "scope_type", Reason: "role " + string(in.Role) + " cannot be assigned in this scope"}
	}
	return nil
}

// checkAssignee keeps people and service accounts apart: machine roles
// only for service accounts, human roles only for people, and a team-owned
// service account only within its team (res is the resource of the scope).
func checkAssignee(u user.User, role authz.Role, res authz.Resource) error {
	switch {
	case u.IsService() && !role.Machine():
		return &ValidationError{Field: "role", Reason: "cannot be granted to a service account"}
	case !u.IsService() && role.Machine():
		return &ValidationError{Field: "role", Reason: "can only be granted to service accounts"}
	case u.IsService() && u.OwnerTeamID != 0 && res.TeamID != u.OwnerTeamID:
		return &ValidationError{Field: "scope_id", Reason: "must be the service account's team or one of its products"}
	}
	return nil
}

// lockScope resolves the scope of a new assignment to an authorization resource,
// checks that the caller can see it and that it is not archived, and keeps it from
// changing until the end of the transaction.
func (s *Service) lockScope(ctx context.Context, q *db.Queries, scope authz.Scope) (authz.Resource, error) {
	var (
		res      authz.Resource
		archived bool
		what     string
	)
	switch scope.Type {
	case authz.ScopeTeam:
		what = "team"
		t, err := q.GetTeamForShare(ctx, scope.ID)
		if err != nil {
			return res, unknownScope(err, what, scope.ID)
		}
		res, archived = authz.Team(t.ID), t.ArchivedAt.Valid
	case authz.ScopeProduct:
		what = "product"
		p, err := q.GetProductForShare(ctx, scope.ID)
		if err != nil {
			return res, unknownScope(err, what, scope.ID)
		}
		res, archived = authz.Product(p.TeamID, p.ID), p.ArchivedAt.Valid || p.TeamArchivedAt.Valid
	default:
		return authz.Global, nil
	}

	visible, err := s.allowed(ctx, authz.CatalogView, res)
	if err != nil {
		return res, err
	}
	if !visible {
		return res, &ValidationError{Field: "scope_id", Reason: "unknown " + what}
	}
	if archived {
		return res, &ConflictError{Reason: ReasonScopeArchived, Field: "scope_id"}
	}
	return res, nil
}

func unknownScope(err error, what string, id int64) error {
	if errors.Is(err, sql.ErrNoRows) {
		return &ValidationError{Field: "scope_id", Reason: "unknown " + what}
	}
	return fmt.Errorf("access: reading %s %d: %w", what, id, err)
}

// Revoke removes a role assignment. The caller needs the permission that assigns
// the role in its scope; assignments the caller cannot see are reported as not
// found. The last active instance administrator cannot lose the role.
func (s *Service) Revoke(ctx context.Context, id int64) error {
	return database.InTx(ctx, s.db, func(tx *sql.Tx) error {
		q := db.New(tx)
		// Lock order: administrators first, then the assignment (see LockActiveAdmins).
		admins, err := lockActiveAdmins(ctx, q)
		if err != nil {
			return err
		}
		row, err := q.GetAssignmentForUpdate(ctx, id)
		if err != nil {
			return readErr(err, "role assignment", id)
		}
		role := authz.Role(row.Role)
		scope := authz.Scope{Type: authz.ScopeType(row.ScopeType), ID: row.ScopeID}
		res := resource(scope, row.ProductTeamID)

		actorID, _ := caller(ctx)
		if row.UserID != actorID {
			visible, err := s.allowed(ctx, authz.RoleView, res)
			if err != nil {
				return err
			}
			if !visible {
				return ErrNotFound
			}
		}
		if err := s.authz.Authorize(ctx, role.AssignPermission(), res); err != nil {
			return err
		}
		if role == authz.RoleInstanceAdmin && lastActiveAdmin(admins, row.UserID) {
			return &ConflictError{Reason: ReasonLastAdmin}
		}
		// The next SSO login would grant it again: such roles end with the
		// group membership, the mapping, the link or the account.
		if row.Source == SourceOIDC {
			return &ConflictError{Reason: ReasonManagedBySSO}
		}

		n, err := q.DeleteAssignment(ctx, id)
		if err != nil {
			return fmt.Errorf("access: revoking role assignment %d: %w", id, err)
		}
		if n == 0 {
			return ErrNotFound
		}
		return s.record(ctx, tx, audit.ActionRoleRevoke, audit.TargetTypeRoleAssignment, id,
			assignmentDetails(row.UserID, row.Username, role, scope, actorID))
	})
}

// assignmentDetails are the audit details of a grant or revocation.
func assignmentDetails(userID int64, username string, role authz.Role, scope authz.Scope, actorID int64) map[string]any {
	d := map[string]any{
		"user_id":    userID,
		"username":   username,
		"role":       role,
		"scope_type": scope.Type,
	}
	if scope.ID != 0 {
		d["scope_id"] = scope.ID
	}
	if actorID == userID {
		d["self"] = true
	}
	return d
}

// LookupScope resolves a team or product slug to a scope (CLI).
func (s *Service) LookupScope(ctx context.Context, t authz.ScopeType, slug string) (authz.Scope, error) {
	q := db.New(s.db)
	var (
		id  int64
		err error
	)
	switch t {
	case authz.ScopeTeam:
		id, err = q.GetTeamIDBySlug(ctx, slug)
	case authz.ScopeProduct:
		id, err = q.GetProductIDBySlug(ctx, slug)
	default:
		return authz.GlobalScope, nil
	}
	if errors.Is(err, sql.ErrNoRows) {
		return authz.Scope{}, ErrNotFound
	}
	if err != nil {
		return authz.Scope{}, fmt.Errorf("access: resolving %s %q: %w", t, slug, err)
	}
	return authz.Scope{Type: t, ID: id}, nil
}

// LookupUser resolves a username to a user ID (CLI).
func (s *Service) LookupUser(ctx context.Context, username string) (int64, error) {
	acct, err := user.NewMySQLStore(s.db).GetByUsername(ctx, user.NormalizeUsername(username))
	if errors.Is(err, user.ErrNotFound) {
		return 0, ErrNotFound
	}
	if err != nil {
		return 0, err
	}
	return acct.ID, nil
}

func scopeColumn(s authz.Scope, t authz.ScopeType) sql.NullInt64 {
	return sql.NullInt64{Int64: s.ID, Valid: s.Type == t}
}

func nullID(id int64) sql.NullInt64 {
	return sql.NullInt64{Int64: id, Valid: id != 0}
}

func nullInt64s(ids []int64) []sql.NullInt64 {
	out := make([]sql.NullInt64, len(ids))
	for i, id := range ids {
		out[i] = sql.NullInt64{Int64: id, Valid: true}
	}
	return out
}

// flag converts a boolean query parameter (see queries.sql).
func flag(b bool) int64 {
	if b {
		return 1
	}
	return 0
}
