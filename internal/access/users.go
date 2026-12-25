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
	"github.com/synt0x-lab/triagex/internal/auth"
	"github.com/synt0x-lab/triagex/internal/authz"
	"github.com/synt0x-lab/triagex/internal/platform/database"
	"github.com/synt0x-lab/triagex/internal/platform/pagination"
	"github.com/synt0x-lab/triagex/internal/user"
)

// maxSearchLength bounds the search text of the user list.
const maxSearchLength = 128

// UserListOptions filter and page the user list.
type UserListOptions struct {
	// Query matches users whose username, display name or e-mail contains it.
	Query           string
	IncludeDisabled bool
	// OnlySSOInactive lists the people disabled for SSO inactivity.
	OnlySSOInactive bool
	Limit           int
	Cursor          string
}

// userKey is the keyset pagination key of the user list.
type userKey struct {
	Username string `json:"u"`
}

// ListUsers returns users ordered by username. It requires user.view; callers
// that also have user.manage see the administrative details.
func (s *Service) ListUsers(ctx context.Context, opts UserListOptions) (pagination.Page[User], error) {
	if err := s.authz.Authorize(ctx, authz.UserView, authz.Global); err != nil {
		return pagination.Page[User]{}, err
	}
	admin, err := s.allowed(ctx, authz.UserManage, authz.Global)
	if err != nil {
		return pagination.Page[User]{}, err
	}
	q := strings.TrimSpace(opts.Query)
	if utf8.RuneCountInString(q) > maxSearchLength {
		return pagination.Page[User]{}, &ValidationError{Field: "q", Reason: "must be at most 128 characters"}
	}
	var after userKey
	if _, err := pagination.Decode(opts.Cursor, &after); err != nil {
		return pagination.Page[User]{}, &ValidationError{Field: "cursor", Reason: "is not a cursor returned by this list"}
	}
	limit := pagination.Limit(opts.Limit)

	rows, err := user.NewMySQLStore(s.db).ListPage(ctx, user.ListOptions{
		Pattern:         database.ContainsPattern(q),
		IncludeDisabled: opts.IncludeDisabled,
		OnlySSOInactive: opts.OnlySSOInactive,
		AfterUsername:   after.Username,
		Limit:           int32(limit + 1), //nolint:gosec // G115: limit is at most pagination.MaxLimit.
	})
	if err != nil {
		return pagination.Page[User]{}, err
	}
	now := s.now()
	page := pagination.Build(rows, limit,
		func(u user.User) User { return userView(user.Account{User: u}, admin, now) },
		func(u user.User) any { return userKey{u.Username} },
	)
	if admin {
		if err := s.addIdentities(ctx, page.Items); err != nil {
			return pagination.Page[User]{}, err
		}
	}
	return page, nil
}

// addIdentities sets the SSO identities of a page of administrative user views.
func (s *Service) addIdentities(ctx context.Context, users []User) error {
	if s.auth == nil || s.auth.SSOIssuer() == "" || len(users) == 0 {
		return nil
	}
	ids := make([]int64, 0, len(users))
	for _, u := range users {
		ids = append(ids, u.ID)
	}
	rows, err := db.New(s.db).ListIdentitiesOfUsers(ctx, db.ListIdentitiesOfUsersParams{Issuer: s.auth.SSOIssuer(), UserIds: ids})
	if err != nil {
		return fmt.Errorf("access: reading identities: %w", err)
	}
	byUser := make(map[int64]*Identity, len(rows))
	for _, r := range rows {
		byUser[r.UserID] = &Identity{Issuer: r.Issuer, Subject: r.Subject, CreatedAt: r.CreatedAt, LastLoginAt: r.LastLoginAt.Time}
	}
	for i := range users {
		if users[i].Admin != nil {
			users[i].Admin.Identity = byUser[users[i].ID]
		}
	}
	return nil
}

// GetUser returns a user. Callers without user.view get ErrNotFound.
func (s *Service) GetUser(ctx context.Context, id int64) (User, error) {
	err := s.authz.Authorize(ctx, authz.UserView, authz.Global)
	if errors.Is(err, authz.ErrForbidden) {
		return User{}, ErrNotFound
	}
	if err != nil {
		return User{}, err
	}
	admin, err := s.allowed(ctx, authz.UserManage, authz.Global)
	if err != nil {
		return User{}, err
	}
	acct, err := user.NewMySQLStore(s.db).GetByID(ctx, id)
	if err != nil {
		return User{}, readErr(err, "user", id)
	}
	if acct.IsService() {
		// Service accounts are managed with their own operations.
		return User{}, ErrNotFound
	}
	u := userView(acct, admin, s.now())
	if admin {
		if u.Admin.Identity, err = s.identityOf(ctx, s.db, id); err != nil {
			return User{}, err
		}
	}
	return u, nil
}

// CreateUser creates a local account with an initial password (user.manage). The
// password is temporary: the administrator knows it, so the user must change it
// before doing anything else.
func (s *Service) CreateUser(ctx context.Context, in auth.NewUser) (User, error) {
	if err := s.authz.Authorize(ctx, authz.UserManage, authz.Global); err != nil {
		return User{}, err
	}
	in.Temporary = true
	created, err := s.auth.CreateUser(ctx, in)
	switch {
	case errors.Is(err, user.ErrUsernameTaken):
		return User{}, &ConflictError{Reason: ReasonUsernameTaken, Field: "username"}
	case errors.Is(err, user.ErrEmailTaken):
		return User{}, &ConflictError{Reason: ReasonEmailTaken, Field: "email"}
	case err != nil:
		return User{}, err
	}
	return userView(user.Account{User: created}, true, s.now()), nil
}

// UserPatch changes a user; nil fields stay unchanged.
type UserPatch struct {
	DisplayName *string
	// Email replaces the e-mail address; an empty string removes it.
	Email *string
	// Disabled disables (true) or enables (false) the account. Disabling ends all
	// of the user's sessions.
	Disabled *bool
}

// UpdateUser changes a user (user.manage). Administrators cannot disable
// themselves, and the last active instance administrator cannot be disabled.
func (s *Service) UpdateUser(ctx context.Context, id int64, p UserPatch) (User, error) {
	if err := s.canManageUsers(ctx); err != nil {
		return User{}, err
	}
	var displayName, email string
	var err error
	if p.DisplayName != nil {
		if displayName, err = user.NormalizeDisplayName(*p.DisplayName); err != nil {
			return User{}, err
		}
	}
	if p.Email != nil {
		if email, err = user.NormalizeEmail(*p.Email); err != nil {
			return User{}, err
		}
	}

	var updated User
	err = database.InTx(ctx, s.db, func(tx *sql.Tx) error {
		var admins []int64
		if p.Disabled != nil && *p.Disabled {
			// Lock order: administrators first, then the user (see LockActiveAdmins).
			locked, err := lockActiveAdmins(ctx, db.New(tx))
			if err != nil {
				return err
			}
			admins = locked
		}
		users := user.NewMySQLStore(tx)
		cur, err := users.GetByIDForUpdate(ctx, id)
		if err != nil {
			return readErr(err, "user", id)
		}
		if cur.IsService() {
			return ErrNotFound
		}

		next := cur
		c := map[string]any{}
		ident, err := s.identityOf(ctx, tx, id)
		if err != nil {
			return err
		}
		changesProfile := (p.DisplayName != nil && displayName != cur.DisplayName) || (p.Email != nil && email != cur.Email)
		if ident != nil && changesProfile {
			// Copied from the identity provider at every SSO login.
			return &ConflictError{Reason: ReasonManagedBySSO, Field: "email"}
		}
		if p.DisplayName != nil && displayName != cur.DisplayName {
			next.DisplayName = displayName
			c["display_name"] = map[string]any{"from": cur.DisplayName, "to": displayName}
		}
		if p.Email != nil && email != cur.Email {
			next.Email = email
			c["email"] = map[string]any{"from": cur.Email, "to": email}
		}
		if len(c) > 0 {
			if err := users.UpdateProfile(ctx, id, next.DisplayName, next.Email); err != nil {
				if errors.Is(err, user.ErrEmailTaken) {
					return &ConflictError{Reason: ReasonEmailTaken, Field: "email"}
				}
				return err
			}
		}
		var toggled *disableEvent
		if p.Disabled != nil && *p.Disabled != cur.Disabled {
			e, err := s.setDisabled(ctx, tx, cur.Username, id, *p.Disabled, admins)
			if err != nil {
				return err
			}
			toggled = &e
			next.Disabled = *p.Disabled
		}
		updated = userView(next, true, s.now())
		updated.Admin.Identity = ident

		// The audit events come last: recording locks the chain head until commit.
		if len(c) > 0 {
			if err := s.record(ctx, tx, audit.ActionUserUpdate, audit.TargetTypeUser, id,
				map[string]any{"username": cur.Username, "changes": c}); err != nil {
				return err
			}
		}
		if toggled != nil {
			return s.record(ctx, tx, toggled.action, audit.TargetTypeUser, id, toggled.details)
		}
		return nil
	})
	return updated, err
}

// disableEvent is the audit event of disabling or enabling a user, recorded by the
// caller of setDisabled once its other statements are done.
type disableEvent struct {
	action  string
	details map[string]any
}

// setDisabled disables or enables a user within tx; admins are the locked active
// instance administrators (only needed for disabling).
func (s *Service) setDisabled(ctx context.Context, tx *sql.Tx, username string, id int64, disable bool, admins []int64) (disableEvent, error) {
	users := user.NewMySQLStore(tx)
	if !disable {
		if err := users.SetDisabled(ctx, id, time.Time{}, s.now()); err != nil {
			return disableEvent{}, err
		}
		return disableEvent{audit.ActionUserEnable, map[string]any{"username": username}}, nil
	}

	if actorID, _ := caller(ctx); actorID == id {
		return disableEvent{}, &ConflictError{Reason: ReasonSelf, Field: "disabled"}
	}
	if lastActiveAdmin(admins, id) {
		return disableEvent{}, &ConflictError{Reason: ReasonLastAdmin, Field: "disabled"}
	}
	if err := users.SetDisabled(ctx, id, s.now(), s.now()); err != nil {
		return disableEvent{}, err
	}
	ended, err := auth.EndSessions(ctx, tx, id)
	if err != nil {
		return disableEvent{}, err
	}
	return disableEvent{audit.ActionUserDisable, map[string]any{"username": username, "sessions_ended": ended}}, nil
}

// ResetPassword sets a new password for another user (user.manage), lifts a login
// lockout and ends all of the user's sessions. Administrators change their own
// password with the current one instead.
func (s *Service) ResetPassword(ctx context.Context, id int64, password string) error {
	if err := s.canManageUsers(ctx); err != nil {
		return err
	}
	if actorID, _ := caller(ctx); actorID == id {
		return &ConflictError{Reason: ReasonSelf}
	}
	// A person with an SSO identity logs in through the identity provider; a
	// password set by an administrator would be refused at login anyway, except for
	// instance administrators (break glass), who set their own.
	ident, err := s.identityOf(ctx, s.db, id)
	if err != nil {
		return err
	}
	if ident != nil {
		return &ConflictError{Reason: ReasonManagedBySSO, Field: "password"}
	}
	err = s.auth.ResetPassword(ctx, id, password)
	if errors.Is(err, user.ErrNotFound) || errors.Is(err, auth.ErrServiceAccount) {
		return ErrNotFound
	}
	return err
}

// ResetMFA deletes the second factors, recovery codes and login challenges of
// another person and ends their sessions (user.manage). The user enrolls
// again at the next login when the instance setting requires a factor. Nobody resets
// their own factor this way; service accounts have none (not found).
func (s *Service) ResetMFA(ctx context.Context, id int64) error {
	if err := s.canManageUsers(ctx); err != nil {
		return err
	}
	if actorID, _ := caller(ctx); actorID == id {
		return &ConflictError{Reason: ReasonSelf}
	}
	_, err := s.auth.ResetMFA(ctx, id)
	if errors.Is(err, user.ErrNotFound) || errors.Is(err, auth.ErrServiceAccount) {
		return ErrNotFound
	}
	return err
}

// AuthSettings are the instance's authentication settings.
type AuthSettings struct {
	MFA auth.MFAPolicy
	// LocalLogin limits password logins once single sign-on is rolled out;
	// empty in an update means unchanged.
	LocalLogin auth.LocalLogin
	// SSOInactiveDays disables people with an SSO identity who have not logged in
	// through it for that many days, 0 never; nil in an update means
	// unchanged.
	SSOInactiveDays *int
	// SSOEnabled is read-only: single sign-on is configured.
	SSOEnabled bool
}

// GetAuthSettings returns the authentication settings (user.manage in the global scope).
func (s *Service) GetAuthSettings(ctx context.Context) (AuthSettings, error) {
	if err := s.authz.Authorize(ctx, authz.UserManage, authz.Global); err != nil {
		return AuthSettings{}, err
	}
	return s.authSettings(ctx)
}

func (s *Service) authSettings(ctx context.Context) (AuthSettings, error) {
	p, err := s.auth.MFAPolicy(ctx)
	if err != nil {
		return AuthSettings{}, err
	}
	l, err := s.auth.LocalLoginSetting(ctx)
	if err != nil {
		return AuthSettings{}, err
	}
	days, err := s.auth.SSOInactiveDays(ctx)
	if err != nil {
		return AuthSettings{}, err
	}
	return AuthSettings{MFA: p, LocalLogin: l, SSOInactiveDays: &days, SSOEnabled: s.auth.SSOEnabled()}, nil
}

// UpdateAuthSettings changes the authentication settings (user.manage in the global
// scope); a change is audited. Requiring a factor takes effect at the next request
// of every affected user, including the caller.
func (s *Service) UpdateAuthSettings(ctx context.Context, in AuthSettings) (AuthSettings, error) {
	if err := s.authz.Authorize(ctx, authz.UserManage, authz.Global); err != nil {
		return AuthSettings{}, err
	}
	if _, err := auth.ParseMFAPolicy(string(in.MFA)); err != nil {
		return AuthSettings{}, &ValidationError{Field: "mfa", Reason: "must be optional, required_for_privileged or required_for_all"}
	}
	if in.LocalLogin != "" {
		if _, err := auth.ParseLocalLogin(string(in.LocalLogin)); err != nil {
			return AuthSettings{}, &ValidationError{Field: "local_login", Reason: "must be everyone or instance_admins_only"}
		}
		if in.LocalLogin == auth.LocalLoginInstanceAdminsOnly && !s.auth.SSOEnabled() {
			return AuthSettings{}, &ConflictError{Reason: ReasonSSODisabled, Field: "local_login"}
		}
	}
	if d := in.SSOInactiveDays; d != nil && (*d < 0 || *d > auth.MaxSSOInactiveDays) {
		return AuthSettings{}, &ValidationError{Field: "sso_inactive_days", Reason: "must be 0 (off) to 3650"}
	}
	if _, err := s.auth.SetMFAPolicy(ctx, in.MFA); err != nil {
		return AuthSettings{}, err
	}
	if in.LocalLogin != "" {
		if _, err := s.auth.SetLocalLogin(ctx, in.LocalLogin); err != nil {
			return AuthSettings{}, err
		}
	}
	if in.SSOInactiveDays != nil {
		if _, err := s.auth.SetSSOInactiveDays(ctx, *in.SSOInactiveDays); err != nil {
			return AuthSettings{}, err
		}
	}
	return s.authSettings(ctx)
}
