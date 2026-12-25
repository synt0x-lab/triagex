// Package access implements access administration: managing user accounts and
// granting and revoking roles. It is the write side of authorization; the
// decisions themselves are made by internal/authz from the role assignments
// stored here. See roles.md.
//
// Every operation authorizes the caller and is recorded in the audit log in the
// same transaction as the change. Invariants that keep the instance manageable
// (at least one active instance administrator) are enforced with row locks.
package access

import (
	"errors"
	"time"

	"github.com/synt0x-lab/triagex/internal/authz"
	"github.com/synt0x-lab/triagex/internal/user"
)

// ErrNotFound is returned for users and role assignments that do not exist or
// that the caller may not see.
var ErrNotFound = errors.New("access: not found")

// Conflict reasons, part of the API contract (the web UI translates them).
const (
	// ReasonUsernameTaken: another user already has the username.
	ReasonUsernameTaken = "username_taken"
	// ReasonEmailTaken: another user already has the e-mail address.
	ReasonEmailTaken = "email_taken"
	// ReasonAssignmentExists: the user already has the role in the scope.
	ReasonAssignmentExists = "assignment_exists"
	// ReasonLastAdmin: the change would leave the instance without an active
	// instance administrator.
	ReasonLastAdmin = "last_admin"
	// ReasonSelf: administrators cannot disable themselves, reset their own
	// password this way (they change it with the current password instead) or
	// unlink their own SSO identity (which would end their sessions).
	ReasonSelf = "self"
	// ReasonScopeArchived: roles cannot be granted on archived teams or products,
	// and service accounts cannot be created in archived teams.
	ReasonScopeArchived = "scope_archived"
	// ReasonTokenNameTaken: the service account already has a token with this name.
	ReasonTokenNameTaken = "token_name_taken"
	// ReasonSSODisabled: single sign-on is not configured.
	ReasonSSODisabled = "sso_disabled"
	// ReasonManagedBySSO: the e-mail address and display name of a person with an SSO
	// identity come from the identity provider, and so do the role assignments of
	// group mappings (source oidc), which cannot be revoked by hand.
	ReasonManagedBySSO = "managed_by_sso"
	// ReasonIdentityTaken: the identity is linked to another account.
	ReasonIdentityTaken = "identity_taken"
	// ReasonIdentityExists: the account is linked to an identity already.
	ReasonIdentityExists = "identity_exists"
	// ReasonMappingExists: the group already maps to the role in the scope.
	ReasonMappingExists = "mapping_exists"
)

// ConflictError reports an operation that is not possible in the current state.
type ConflictError struct {
	Reason string
	// Field is the input field that caused the conflict, if any.
	Field string
}

func (e *ConflictError) Error() string {
	if e.Field != "" {
		return "access: conflict on " + e.Field + ": " + e.Reason
	}
	return "access: conflict: " + e.Reason
}

// ValidationError reports an invalid input value.
type ValidationError struct {
	Field  string
	Reason string
}

func (e *ValidationError) Error() string {
	return "access: invalid " + e.Field + ": " + e.Reason
}

// User is a user account as seen by the caller.
type User struct {
	ID          int64
	Username    string
	DisplayName string
	Email       string // empty when unknown
	Disabled    bool
	// Admin holds account details that only callers with the user.manage
	// permission see; it is nil for everybody else.
	Admin *UserAdminInfo
}

// UserAdminInfo are the account details visible to user administrators.
type UserAdminInfo struct {
	HasPassword bool
	// PasswordMustChange: the password was set by an administrator and is not
	// changed yet.
	PasswordMustChange bool
	// MFAEnrolled: the user has a confirmed second factor.
	MFAEnrolled bool
	LastLoginAt time.Time // zero if the user never logged in
	// LockedUntil is set while logins are blocked after failed attempts.
	LockedUntil time.Time
	CreatedAt   time.Time
	// DisabledReason tells why a disabled account is disabled: manual or
	// sso_inactive; empty when enabled.
	DisabledReason user.DisabledReason
	// Identity is the person's SSO identity; nil without one.
	Identity *Identity
}

// Identity is the identity of a person at the identity provider.
type Identity struct {
	Issuer      string
	Subject     string
	CreatedAt   time.Time
	LastLoginAt time.Time // zero before the first SSO login
}

// GroupMapping maps a group of the identity provider to a role in a scope.
type GroupMapping struct {
	ID    int64
	Group string
	Role  authz.Role
	Scope authz.Scope
	// Team is set for team-scoped mappings, Product for product-scoped ones.
	Team      *ScopeRef
	Product   *ScopeRef
	CreatedAt time.Time
}

// UserRef is a short reference to a user or service account.
type UserRef struct {
	ID             int64
	Username       string
	DisplayName    string
	Disabled       bool
	ServiceAccount bool
}

// ServiceAccount is a non-human identity that authenticates with API tokens.
type ServiceAccount struct {
	ID          int64
	Username    string
	DisplayName string
	Disabled    bool
	// Team is the owning team; nil for instance-level service accounts.
	Team      *ScopeRef
	CreatedAt time.Time
}

// Token describes an API token of a service account. The token itself is only
// available once, in NewToken.
type Token struct {
	ID   int64
	Name string
	// Hint is the beginning of the token ("tgx_ABCD"), to recognize it.
	Hint      string
	CreatedAt time.Time
	// CreatedBy is the user who created the token (zero for the CLI or when the
	// user no longer exists).
	CreatedBy  UserRef
	ExpiresAt  time.Time
	LastUsedAt time.Time // zero if never used
	LastUsedIP string
}

// NewToken is a token that has just been created, with its secret value.
type NewToken struct {
	Token
	// Secret is the token to give to the pipeline. It is not stored and cannot be
	// retrieved again.
	Secret string
}

// ScopeRef describes the object of a scoped role assignment.
type ScopeRef struct {
	ID   int64
	Slug string
	Name string
	// TeamID is the owning team of a product.
	TeamID int64
}

// Assignment is a role granted to a user in a scope.
type Assignment struct {
	ID    int64
	User  UserRef
	Role  authz.Role
	Scope authz.Scope
	// Team is set for team-scoped assignments, Product for product-scoped ones.
	Team      *ScopeRef
	Product   *ScopeRef
	CreatedAt time.Time
	// Source is SourceManual or SourceOIDC (synchronized from group mappings at every
	// SSO login).
	Source string
}

// Sources of role assignments.
const (
	SourceManual = "manual"
	SourceOIDC   = "oidc"
)
