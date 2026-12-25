package access

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"strings"
	"unicode/utf8"

	"github.com/synt0x-lab/triagex/internal/access/db"
	"github.com/synt0x-lab/triagex/internal/audit"
	"github.com/synt0x-lab/triagex/internal/auth"
	"github.com/synt0x-lab/triagex/internal/authz"
	"github.com/synt0x-lab/triagex/internal/platform/database"
	"github.com/synt0x-lab/triagex/internal/user"
)

// maxGroupName is the size of oidc_group_mappings.group_name; maxSubject of
// user_identities.subject.
const (
	maxGroupName = 255
	maxSubject   = 255
)

// issuer returns the configured issuer or a conflict when single sign-on is off.
func (s *Service) issuer() (string, error) {
	if s.auth == nil || s.auth.SSOIssuer() == "" {
		return "", &ConflictError{Reason: ReasonSSODisabled}
	}
	return s.auth.SSOIssuer(), nil
}

// ListGroupMappings returns the group → role mappings (user.manage, global).
func (s *Service) ListGroupMappings(ctx context.Context) ([]GroupMapping, error) {
	if err := s.authz.Authorize(ctx, authz.UserManage, authz.Global); err != nil {
		return nil, err
	}
	rows, err := db.New(s.db).ListGroupMappings(ctx)
	if err != nil {
		return nil, fmt.Errorf("access: listing group mappings: %w", err)
	}
	out := make([]GroupMapping, 0, len(rows))
	for i := range rows {
		r := &rows[i]
		m := GroupMapping{
			ID: r.ID, Group: r.GroupName, Role: authz.Role(r.Role),
			Scope:     authz.Scope{Type: authz.ScopeType(r.ScopeType), ID: r.ScopeID},
			CreatedAt: r.CreatedAt,
		}
		switch m.Scope.Type {
		case authz.ScopeTeam:
			m.Team = &ScopeRef{ID: r.ScopeID, Slug: r.TeamSlug.String, Name: r.TeamName.String, TeamID: r.ScopeID}
		case authz.ScopeProduct:
			m.Product = &ScopeRef{ID: r.ScopeID, Slug: r.ProductSlug.String, Name: r.ProductName.String, TeamID: r.ProductTeamID.Int64}
		}
		out = append(out, m)
	}
	return out, nil
}

// GroupMappingInput is a new group mapping.
type GroupMappingInput struct {
	Group string
	Role  authz.Role
	Scope authz.Scope
}

// CreateGroupMapping maps a group to a role in a scope (user.manage, global). It
// applies at the next SSO login of each member, with the groups of that login.
// Instance administrator and machine roles cannot be mapped: the platform's
// administrators stay local accounts.
func (s *Service) CreateGroupMapping(ctx context.Context, in GroupMappingInput) (GroupMapping, error) {
	if err := s.authz.Authorize(ctx, authz.UserManage, authz.Global); err != nil {
		return GroupMapping{}, err
	}
	if _, err := s.issuer(); err != nil {
		return GroupMapping{}, err
	}
	if in.Group == "" || len(in.Group) > maxGroupName || !utf8.ValidString(in.Group) || strings.ContainsAny(in.Group, "\x00\r\n") {
		return GroupMapping{}, &ValidationError{Field: "group", Reason: "must be 1-255 bytes without line breaks"}
	}
	if err := validateAssignment(AssignmentInput{Role: in.Role, Scope: in.Scope}); err != nil {
		return GroupMapping{}, err
	}
	if in.Role == authz.RoleInstanceAdmin || in.Role.Machine() {
		return GroupMapping{}, &ValidationError{Field: "role", Reason: "cannot be mapped from a group"}
	}
	var id int64
	err := database.InTx(ctx, s.db, func(tx *sql.Tx) error {
		q := db.New(tx)
		if _, err := s.lockScope(ctx, q, in.Scope); err != nil {
			return err
		}
		actorID, _ := caller(ctx)
		var err error
		id, err = q.CreateGroupMapping(ctx, db.CreateGroupMappingParams{
			GroupName: in.Group, Role: string(in.Role), ScopeType: string(in.Scope.Type),
			TeamID: scopeColumn(in.Scope, authz.ScopeTeam), ProductID: scopeColumn(in.Scope, authz.ScopeProduct),
			CreatedBy: nullID(actorID),
		})
		if database.IsDuplicateKey(err) {
			return &ConflictError{Reason: ReasonMappingExists}
		}
		if err != nil {
			return fmt.Errorf("access: creating a group mapping: %w", err)
		}
		return s.record(ctx, tx, audit.ActionGroupMappingCreate, audit.TargetTypeInstance, 0, mappingDetails(id, in.Group, in.Role, in.Scope))
	})
	if err != nil {
		return GroupMapping{}, err
	}
	all, err := s.ListGroupMappings(ctx)
	if err != nil {
		return GroupMapping{}, err
	}
	for _, m := range all {
		if m.ID == id {
			return m, nil
		}
	}
	return GroupMapping{}, ErrNotFound
}

// DeleteGroupMapping removes a mapping (user.manage, global) and, at once, the
// assignments it gave that no remaining mapping justifies for the groups of their
// holder's last SSO login. Each revocation is audited.
func (s *Service) DeleteGroupMapping(ctx context.Context, id int64) error {
	if err := s.authz.Authorize(ctx, authz.UserManage, authz.Global); err != nil {
		return err
	}
	issuer := ""
	if s.auth != nil {
		issuer = s.auth.SSOIssuer()
	}
	return database.InTx(ctx, s.db, func(tx *sql.Tx) error {
		q := db.New(tx)
		m, err := q.GetGroupMappingForUpdate(ctx, id)
		if err != nil {
			return readErr(err, "group mapping", id)
		}
		if _, err := q.DeleteGroupMapping(ctx, id); err != nil {
			return fmt.Errorf("access: deleting group mapping %d: %w", id, err)
		}
		scope := authz.Scope{Type: authz.ScopeType(m.ScopeType), ID: m.ScopeID}
		revoked, err := s.revokeUnmapped(ctx, tx, db.ListUnmappedSSOAssignmentsParams{
			Issuer:    issuer,
			Role:      sql.NullString{String: m.Role, Valid: true},
			ScopeType: sql.NullString{String: m.ScopeType, Valid: true},
			ScopeID:   sql.NullInt64{Int64: m.ScopeID, Valid: true},
		})
		if err != nil {
			return err
		}
		d := mappingDetails(id, m.GroupName, authz.Role(m.Role), scope)
		d["role_assignments_removed"] = revoked
		return s.record(ctx, tx, audit.ActionGroupMappingDelete, audit.TargetTypeInstance, 0, d)
	})
}

// revokeUnmapped deletes the oidc assignments that ListUnmappedSSOAssignments
// returns for p, audits each, and returns how many it deleted.
func (s *Service) revokeUnmapped(ctx context.Context, tx *sql.Tx, p db.ListUnmappedSSOAssignmentsParams) (int, error) {
	q := db.New(tx)
	rows, err := q.ListUnmappedSSOAssignments(ctx, p)
	if err != nil {
		return 0, fmt.Errorf("access: reading assignments from group mappings: %w", err)
	}
	actorID, _ := caller(ctx)
	n := 0
	for _, r := range rows {
		deleted, err := q.DeleteSSOAssignment(ctx, r.ID)
		if err != nil {
			return n, fmt.Errorf("access: revoking role assignment %d: %w", r.ID, err)
		}
		if deleted == 0 {
			continue
		}
		n++
		d := assignmentDetails(r.UserID, r.Username, authz.Role(r.Role), authz.Scope{Type: authz.ScopeType(r.ScopeType), ID: r.ScopeID}, actorID)
		d["source"] = SourceOIDC
		if err := s.record(ctx, tx, audit.ActionRoleRevoke, audit.TargetTypeRoleAssignment, r.ID, d); err != nil {
			return n, err
		}
	}
	return n, nil
}

// mappingDetails are the audit details of a group mapping.
func mappingDetails(id int64, group string, role authz.Role, scope authz.Scope) map[string]any {
	d := map[string]any{"mapping_id": id, "group": group, "role": role, "scope_type": scope.Type}
	if scope.ID != 0 {
		d["scope_id"] = scope.ID
	}
	return d
}

// LinkIdentity links a person to an identity of the configured identity provider
// (user.manage, global), so that their first SSO login uses the existing account,
// e.g. when an instance moves to single sign-on.
func (s *Service) LinkIdentity(ctx context.Context, userID int64, subject string) (User, error) {
	if err := s.canManageUsers(ctx); err != nil {
		return User{}, err
	}
	issuer, err := s.issuer()
	if err != nil {
		return User{}, err
	}
	subject = strings.TrimSpace(subject)
	if subject == "" || len(subject) > maxSubject || !utf8.ValidString(subject) {
		return User{}, &ValidationError{Field: "subject", Reason: "must be 1-255 bytes"}
	}
	err = database.InTx(ctx, s.db, func(tx *sql.Tx) error {
		acct, err := user.NewMySQLStore(tx).GetByIDForUpdate(ctx, userID)
		if err != nil {
			return readErr(err, "user", userID)
		}
		if acct.IsService() {
			return ErrNotFound
		}
		q := db.New(tx)
		if _, err := q.GetIdentityOfUser(ctx, db.GetIdentityOfUserParams{UserID: userID, Issuer: issuer}); err == nil {
			return &ConflictError{Reason: ReasonIdentityExists}
		} else if !errors.Is(err, sql.ErrNoRows) {
			return fmt.Errorf("access: reading identities: %w", err)
		}
		actorID, _ := caller(ctx)
		_, err = q.CreateIdentity(ctx, db.CreateIdentityParams{
			UserID: userID, Issuer: issuer, Subject: subject, CreatedAt: s.now(), CreatedBy: nullID(actorID),
		})
		if database.IsDuplicateKey(err) {
			return &ConflictError{Reason: ReasonIdentityTaken, Field: "subject"}
		}
		if err != nil {
			return fmt.Errorf("access: linking an identity: %w", err)
		}
		return s.record(ctx, tx, audit.ActionIdentityLink, audit.TargetTypeUser, userID,
			map[string]any{"username": acct.Username, "issuer": issuer, "subject": subject, "by": "administrator"})
	})
	if err != nil {
		return User{}, err
	}
	return s.GetUser(ctx, userID)
}

// UnlinkIdentity removes the link of a person to the identity provider (user.manage,
// global). The person's SSO sessions and roles from group mappings end with it.
func (s *Service) UnlinkIdentity(ctx context.Context, userID int64) (User, error) {
	if err := s.canManageUsers(ctx); err != nil {
		return User{}, err
	}
	issuer, err := s.issuer()
	if err != nil {
		return User{}, err
	}
	// Unlinking ends the sessions of the person: administrators would end their own.
	if actorID, _ := caller(ctx); actorID == userID {
		return User{}, &ConflictError{Reason: ReasonSelf}
	}
	err = database.InTx(ctx, s.db, func(tx *sql.Tx) error {
		acct, err := user.NewMySQLStore(tx).GetByIDForUpdate(ctx, userID)
		if err != nil {
			return readErr(err, "user", userID)
		}
		if acct.IsService() {
			return ErrNotFound
		}
		q := db.New(tx)
		ident, err := q.GetIdentityOfUser(ctx, db.GetIdentityOfUserParams{UserID: userID, Issuer: issuer})
		if err != nil {
			return readErr(err, "identity of user", userID)
		}
		if _, err := q.DeleteIdentity(ctx, db.DeleteIdentityParams{UserID: userID, Issuer: issuer}); err != nil {
			return fmt.Errorf("access: unlinking an identity: %w", err)
		}
		revoked, err := s.revokeUnmapped(ctx, tx, db.ListUnmappedSSOAssignmentsParams{
			Issuer: issuer, UserID: sql.NullInt64{Int64: userID, Valid: true},
		})
		if err != nil {
			return err
		}
		ended, err := auth.EndSessions(ctx, tx, userID)
		if err != nil {
			return err
		}
		return s.record(ctx, tx, audit.ActionIdentityUnlink, audit.TargetTypeUser, userID, map[string]any{
			"username": acct.Username, "issuer": issuer, "subject": ident.Subject,
			"role_assignments_removed": revoked, "sessions_ended": ended,
		})
	})
	if err != nil {
		return User{}, err
	}
	return s.GetUser(ctx, userID)
}

// identityOf returns the person's identity of the configured issuer, if any.
func (s *Service) identityOf(ctx context.Context, conn db.DBTX, userID int64) (*Identity, error) {
	if s.auth == nil || s.auth.SSOIssuer() == "" {
		return nil, nil
	}
	r, err := db.New(conn).GetIdentityOfUser(ctx, db.GetIdentityOfUserParams{UserID: userID, Issuer: s.auth.SSOIssuer()})
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("access: reading identities: %w", err)
	}
	return &Identity{Issuer: r.Issuer, Subject: r.Subject, CreatedAt: r.CreatedAt, LastLoginAt: r.LastLoginAt.Time}, nil
}
