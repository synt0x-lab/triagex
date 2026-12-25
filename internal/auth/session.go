package auth

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
)

// tokenBytes is the entropy of a session token (256 bits).
const tokenBytes = 32

// tokenLength is the length of an encoded session token.
var tokenLength = base64.RawURLEncoding.EncodedLen(tokenBytes)

// newSessionToken returns a random session token and the ID under which the
// session is stored (the token's SHA-256). The token is only ever sent to the
// client; the database never sees it.
func newSessionToken() (token string, id []byte) {
	var b [tokenBytes]byte
	// crypto/rand.Read never returns an error on supported platforms.
	_, _ = rand.Read(b[:])
	token = base64.RawURLEncoding.EncodeToString(b[:])
	return token, sessionID(token)
}

// sessionIDFromToken returns the storage ID for a token received from a client, or
// false if the token is malformed (which avoids a database lookup for garbage).
func sessionIDFromToken(token string) ([]byte, bool) {
	if len(token) != tokenLength {
		return nil, false
	}
	if _, err := base64.RawURLEncoding.DecodeString(token); err != nil {
		return nil, false
	}
	return sessionID(token), true
}

func sessionID(token string) []byte {
	sum := sha256.Sum256([]byte(token))
	return sum[:]
}

// Principal is the authenticated caller of a request: a person with a browser
// session or a service account with an API token.
type Principal struct {
	UserID      int64
	Username    string
	DisplayName string
	// ServiceAccount is set for service accounts (which always use API tokens).
	ServiceAccount bool
	// TokenID is the API token that authenticated the request; 0 for sessions.
	TokenID int64

	sessionID []byte
	// Read with the session; see Restriction.
	passwordMustChange bool
	mfaEnrolled        bool
	mfaPolicy          MFAPolicy
	// mfaRequired is resolved by the HTTP layer (ResolveMFA), which knows the roles.
	mfaRequired bool
	// sso: the session was created by a login through the identity provider,
	// which is responsible for the second factor.
	sso bool
}

// SSO reports whether the session was created by single sign-on.
func (p Principal) SSO() bool { return p.sso }

// HasSession reports whether p was authenticated with a browser session (as
// opposed to an API token).
func (p Principal) HasSession() bool { return len(p.sessionID) > 0 }

// Restriction limits what a session may do until the user has done something first.
// It is derived on every request, never stored.
type Restriction string

// Restrictions, in the order they apply.
const (
	// RestrictionNone: the session may do whatever the user's roles allow.
	RestrictionNone Restriction = ""
	// RestrictionPasswordChange: an administrator set the password; the user must
	// change it first.
	RestrictionPasswordChange Restriction = "password_change"
	// RestrictionMFAEnrollment: the instance setting requires a second factor for
	// the user, who has none yet.
	RestrictionMFAEnrollment Restriction = "mfa_enrollment"
)

// MFAEnrolled reports whether the user of a session has a confirmed factor.
func (p Principal) MFAEnrolled() bool { return p.mfaEnrolled }

// MFAPolicy returns the instance's MFA setting as read with the session.
func (p Principal) MFAPolicy() MFAPolicy { return p.mfaPolicy }

// MFARequired reports whether the instance setting requires a factor for the user;
// it is false until the HTTP layer resolved it with ResolveMFA.
func (p Principal) MFARequired() bool { return p.mfaRequired }

// NeedsPrivilegeCheck reports whether ResolveMFA depends on the user's roles, so
// that callers load them only when needed.
func (p Principal) NeedsPrivilegeCheck() bool {
	return p.HasSession() && !p.sso && p.mfaPolicy == MFARequiredForPrivileged
}

// ResolveMFA returns p with the MFA requirement decided: privileged says whether
// the user holds a privileged role (only consulted for required_for_privileged).
// API token principals (service accounts) are never required to use a factor, nor
// are SSO sessions: the identity provider is responsible for theirs.
func (p Principal) ResolveMFA(privileged bool) Principal {
	if !p.HasSession() || p.sso {
		p.mfaRequired = false
		return p
	}
	switch p.mfaPolicy {
	case MFARequiredForAll:
		p.mfaRequired = true
	case MFARequiredForPrivileged:
		p.mfaRequired = privileged
	default:
		p.mfaRequired = false
	}
	return p
}

// Restriction returns what restricts the session of p, if anything. Call it after
// ResolveMFA.
func (p Principal) Restriction() Restriction {
	switch {
	case !p.HasSession():
		return RestrictionNone
	case p.passwordMustChange && !p.sso:
		return RestrictionPasswordChange
	case p.mfaRequired && !p.mfaEnrolled:
		return RestrictionMFAEnrollment
	}
	return RestrictionNone
}

type principalKey struct{}

// WithPrincipal returns a copy of ctx carrying p.
func WithPrincipal(ctx context.Context, p Principal) context.Context {
	return context.WithValue(ctx, principalKey{}, p)
}

// PrincipalFrom returns the authenticated user of ctx, if any.
func PrincipalFrom(ctx context.Context) (Principal, bool) {
	p, ok := ctx.Value(principalKey{}).(Principal)
	return p, ok
}
