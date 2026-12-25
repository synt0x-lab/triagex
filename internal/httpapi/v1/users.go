package v1

import (
	"context"
	"errors"
	"net/http"
	"time"

	"github.com/danielgtaylor/huma/v2"

	"github.com/synt0x-lab/triagex/internal/access"
	"github.com/synt0x-lab/triagex/internal/auth"
	"github.com/synt0x-lab/triagex/internal/authz"
	"github.com/synt0x-lab/triagex/internal/user"
)

// accessBodyLimit bounds the request bodies of the user and role operations.
const accessBodyLimit = 8 * 1024

// User is a user account.
type User struct {
	ID          int64  `json:"id"`
	Username    string `json:"username" example:"alice"`
	DisplayName string `json:"display_name" example:"Alice Smith"`
	Email       string `json:"email,omitempty" example:"alice@example.com"`
	Disabled    bool   `json:"disabled" doc:"Disabled users cannot log in"`
	// Admin is only present for callers with the user.manage permission.
	Admin *UserAdminInfo `json:"admin,omitempty" doc:"Account details, only for user administrators"`
}

// UserAdminInfo are account details for user administrators.
type UserAdminInfo struct {
	HasPassword        bool       `json:"has_password" doc:"The user can log in with a local password"`
	PasswordMustChange bool       `json:"password_must_change" doc:"The password was set by an administrator; the user must change it before doing anything else"`
	MFAEnrolled        bool       `json:"mfa_enrolled" doc:"The user has set up two-factor authentication"`
	LastLoginAt        *time.Time `json:"last_login_at,omitempty"`
	LockedUntil        *time.Time `json:"locked_until,omitempty" doc:"Logins are blocked until then after too many failed attempts"`
	CreatedAt          time.Time  `json:"created_at"`
	DisabledReason     string     `json:"disabled_reason,omitempty" enum:"manual,sso_inactive" doc:"Why a disabled user is disabled: by an administrator (manual), or by the daily job because nobody logged in through single sign-on for auth.sso_inactive_days (sso_inactive), which the next single sign-on login undoes"`
	Identity           *Identity  `json:"identity,omitempty" doc:"The user's identity at the single sign-on identity provider; absent without one. E-mail address and display name of a user with an identity are copied from the identity provider at every login and cannot be changed here."`
}

// Identity is a user's identity at the identity provider.
type Identity struct {
	Issuer      string     `json:"issuer" example:"https://login.example.com/realms/acme"`
	Subject     string     `json:"subject" doc:"The identity provider's ID of the person (the sub claim)"`
	CreatedAt   time.Time  `json:"created_at"`
	LastLoginAt *time.Time `json:"last_login_at,omitempty" doc:"Last single sign-on login; absent when linked by an administrator and not used yet"`
}

func userOut(u access.User) User {
	out := User{ID: u.ID, Username: u.Username, DisplayName: u.DisplayName, Email: u.Email, Disabled: u.Disabled}
	if a := u.Admin; a != nil {
		out.Admin = &UserAdminInfo{
			HasPassword:        a.HasPassword,
			PasswordMustChange: a.PasswordMustChange,
			MFAEnrolled:        a.MFAEnrolled,
			LastLoginAt:        optionalTime(a.LastLoginAt),
			LockedUntil:        optionalTime(a.LockedUntil),
			CreatedAt:          a.CreatedAt,
			DisabledReason:     string(a.DisabledReason),
		}
		if id := a.Identity; id != nil {
			out.Admin.Identity = &Identity{Issuer: id.Issuer, Subject: id.Subject, CreatedAt: id.CreatedAt, LastLoginAt: optionalTime(id.LastLoginAt)}
		}
	}
	return out
}

// optionalTime returns nil for the zero time.
func optionalTime(t time.Time) *time.Time {
	if t.IsZero() {
		return nil
	}
	return &t
}

// UserList is a page of users.
type UserList struct {
	Items      []User `json:"items" nullable:"false"`
	NextCursor string `json:"next_cursor,omitempty" doc:"Cursor of the next page; absent on the last page"`
}

// ListUsersInput is the request of the list-users operation.
type ListUsersInput struct {
	Q               string `query:"q" maxLength:"128" doc:"Only users whose username, name or e-mail address contains this text (case-insensitive)"`
	IncludeDisabled bool   `query:"include_disabled" doc:"Also list disabled users"`
	Disabled        string `query:"disabled" enum:"sso_inactive" doc:"Only the users disabled for single sign-on inactivity (sso_inactive)"`
	Limit           int    `query:"limit" minimum:"1" maximum:"200" default:"50" doc:"Maximum number of items"`
	Cursor          string `query:"cursor" maxLength:"1024" doc:"next_cursor of the previous page"`
}

// UserOutput returns a user.
type UserOutput struct {
	Body User
}

// UserListOutput returns a page of users.
type UserListOutput struct {
	Body UserList
}

// CreateUserInput is the request of the create-user operation.
type CreateUserInput struct {
	Body struct {
		Username    string `json:"username" minLength:"2" maxLength:"64" example:"alice"`
		DisplayName string `json:"display_name" minLength:"1" maxLength:"128" example:"Alice Smith"`
		Email       string `json:"email,omitempty" maxLength:"254" example:"alice@example.com"`
		Password    string `json:"password" minLength:"1" maxLength:"1024" doc:"Initial password; give it to the user over a secure channel"`
	}
}

// UpdateUserInput is the request of the update-user operation.
type UpdateUserInput struct {
	IDPath
	Body struct {
		DisplayName *string `json:"display_name,omitempty" minLength:"1" maxLength:"128"`
		Email       *string `json:"email,omitempty" maxLength:"254" doc:"An empty string removes the e-mail address"`
		Disabled    *bool   `json:"disabled,omitempty" doc:"Disable (true) or enable (false) the account. Disabling ends all of the user's sessions."`
	}
}

// ResetPasswordInput is the request of the reset-user-password operation.
type ResetPasswordInput struct {
	IDPath
	Body struct {
		Password string `json:"password" minLength:"1" maxLength:"1024"`
	}
}

// accessConflictMessages explain the conflict reasons of access administration.
var accessConflictMessages = map[string]string{
	access.ReasonUsernameTaken:    "The username is already in use.",
	access.ReasonEmailTaken:       "The e-mail address is already in use.",
	access.ReasonAssignmentExists: "The user already has this role in this scope.",
	access.ReasonLastAdmin:        "The instance must keep at least one active instance administrator.",
	access.ReasonSelf:             "You cannot do this to your own account.",
	access.ReasonScopeArchived:    "The team or product is archived.",
	access.ReasonTokenNameTaken:   "The service account already has a token with this name.",
	access.ReasonSSODisabled:      "Single sign-on is not configured.",
	access.ReasonManagedBySSO:     "The e-mail address and display name of this user come from the identity provider.",
	access.ReasonIdentityTaken:    "The identity is linked to another user.",
	access.ReasonIdentityExists:   "The user is linked to an identity already; unlink it first.",
	access.ReasonMappingExists:    "The group already maps to this role in this scope.",
}

// accessError translates errors of user and role administration into API problems.
func accessError(err error) error {
	var (
		ve  *access.ValidationError
		uve *user.ValidationError
		ce  *access.ConflictError
		pe  *auth.PasswordPolicyError
	)
	switch {
	case err == nil:
		return nil
	case errors.Is(err, access.ErrNotFound):
		return huma.Error404NotFound("Not found.")
	case errors.Is(err, authz.ErrForbidden):
		return huma.Error403Forbidden("You are not allowed to perform this action.")
	case errors.Is(err, authz.ErrUnauthenticated):
		return huma.Error401Unauthorized("Authentication required.")
	case errors.As(err, &ve):
		return invalid(ve.Field, ve.Reason)
	case errors.As(err, &uve):
		return invalid(uve.Field, uve.Reason)
	case errors.As(err, &pe):
		return passwordRejected("body.password", pe)
	case errors.As(err, &ce):
		return conflict(accessConflictMessages, ce.Reason, ce.Field)
	default:
		return err
	}
}

func registerUsers(api huma.API, svc *access.Service) {
	tags := []string{"Users"}

	huma.Register(api, huma.Operation{
		OperationID: "list-users",
		Method:      http.MethodGet,
		Path:        "/users",
		Summary:     "List users",
		Description: "Returns users ordered by username (requires user.view). Account details are only included for user administrators (user.manage). Service accounts are listed separately (list-service-accounts).",
		Tags:        tags,
		Errors:      []int{http.StatusForbidden, http.StatusUnprocessableEntity},
	}, func(ctx context.Context, in *ListUsersInput) (*UserListOutput, error) {
		page, err := svc.ListUsers(ctx, access.UserListOptions{
			Query: in.Q, IncludeDisabled: in.IncludeDisabled, OnlySSOInactive: in.Disabled == "sso_inactive", Limit: in.Limit, Cursor: in.Cursor,
		})
		if err != nil {
			return nil, accessError(err)
		}
		out := &UserListOutput{Body: UserList{Items: make([]User, 0, len(page.Items)), NextCursor: page.NextCursor}}
		for i := range page.Items {
			out.Body.Items = append(out.Body.Items, userOut(page.Items[i]))
		}
		return out, nil
	})

	huma.Register(api, huma.Operation{
		OperationID:   "create-user",
		Method:        http.MethodPost,
		Path:          "/users",
		Summary:       "Create a local user",
		Description:   "Creates an account with an initial password (requires user.manage). The password is temporary: the user must change it before doing anything else. The new user has no roles until they are granted.",
		Tags:          tags,
		MaxBodyBytes:  accessBodyLimit,
		DefaultStatus: http.StatusCreated,
		Errors:        []int{http.StatusForbidden, http.StatusConflict, http.StatusUnprocessableEntity},
	}, func(ctx context.Context, in *CreateUserInput) (*UserOutput, error) {
		b := in.Body
		u, err := svc.CreateUser(ctx, auth.NewUser{
			Username: b.Username, DisplayName: b.DisplayName, Email: b.Email, Password: b.Password,
		})
		if err != nil {
			return nil, accessError(err)
		}
		return &UserOutput{Body: userOut(u)}, nil
	})

	huma.Register(api, huma.Operation{
		OperationID: "get-user",
		Method:      http.MethodGet,
		Path:        "/users/{id}",
		Summary:     "Get a user",
		Tags:        tags,
		Errors:      []int{http.StatusNotFound},
	}, func(ctx context.Context, in *IDPath) (*UserOutput, error) {
		u, err := svc.GetUser(ctx, in.ID)
		if err != nil {
			return nil, accessError(err)
		}
		return &UserOutput{Body: userOut(u)}, nil
	})

	huma.Register(api, huma.Operation{
		OperationID:  "update-user",
		Method:       http.MethodPatch,
		Path:         "/users/{id}",
		Summary:      "Change, disable or enable a user",
		Description:  "Only the given fields change (requires user.manage). You cannot disable yourself (409 self), and the last active instance administrator cannot be disabled (409 last_admin). The e-mail address and display name of a user with a single sign-on identity come from the identity provider (409 managed_by_sso).",
		Tags:         tags,
		MaxBodyBytes: accessBodyLimit,
		Errors:       []int{http.StatusForbidden, http.StatusNotFound, http.StatusConflict, http.StatusUnprocessableEntity},
	}, func(ctx context.Context, in *UpdateUserInput) (*UserOutput, error) {
		b := in.Body
		u, err := svc.UpdateUser(ctx, in.ID, access.UserPatch{DisplayName: b.DisplayName, Email: b.Email, Disabled: b.Disabled})
		if err != nil {
			return nil, accessError(err)
		}
		return &UserOutput{Body: userOut(u)}, nil
	})

	huma.Register(api, huma.Operation{
		OperationID:   "reset-user-password",
		Method:        http.MethodPost,
		Path:          "/users/{id}/password",
		Summary:       "Reset a user's password",
		Description:   "Sets a new temporary password, lifts a login lockout and ends all of the user's sessions (requires user.manage); the user must change the password before doing anything else. Your own password is changed with the current one instead (409 self).",
		Tags:          tags,
		MaxBodyBytes:  accessBodyLimit,
		DefaultStatus: http.StatusNoContent,
		Errors:        []int{http.StatusForbidden, http.StatusNotFound, http.StatusConflict, http.StatusUnprocessableEntity},
	}, func(ctx context.Context, in *ResetPasswordInput) (*struct{}, error) {
		return nil, accessError(svc.ResetPassword(ctx, in.ID, in.Body.Password))
	})

	huma.Register(api, huma.Operation{
		OperationID:   "reset-user-mfa",
		Method:        http.MethodDelete,
		Path:          "/users/{id}/mfa",
		Summary:       "Reset a user's two-factor authentication",
		Description:   "Deletes the user's second factor, recovery codes and pending logins and ends all of their sessions (requires user.manage); audited. For a user who lost the device and the recovery codes: they set up a new factor at the next login if the instance setting requires one. Your own factor is managed with the own-factor operations instead (409 self).",
		Tags:          tags,
		DefaultStatus: http.StatusNoContent,
		Errors:        []int{http.StatusForbidden, http.StatusNotFound, http.StatusConflict},
	}, func(ctx context.Context, in *IDPath) (*struct{}, error) {
		return nil, accessError(svc.ResetMFA(ctx, in.ID))
	})
}
