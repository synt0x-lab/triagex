// Package user manages user accounts: identity data, the stored password hash and
// the login throttling state. Authentication itself (password verification,
// sessions) lives in package auth.
package user

import (
	"errors"
	"net/mail"
	"regexp"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"
)

// Errors returned by the store.
var (
	ErrNotFound      = errors.New("user: not found")
	ErrUsernameTaken = errors.New("user: username already taken")
	ErrEmailTaken    = errors.New("user: e-mail address already in use")
)

// Kind distinguishes people from service accounts.
type Kind string

// Account kinds.
const (
	// KindHuman is a person who logs in with a password (or SSO, later).
	KindHuman Kind = "human"
	// KindService is a service account: a non-human identity used by pipelines
	// through API tokens. It has no password and never logs in.
	KindService Kind = "service"
)

// User is the public view of an account. It never contains credentials.
type User struct {
	ID   int64
	Kind Kind
	// OwnerTeamID is the team a service account belongs to; 0 for instance-level
	// service accounts and for people.
	OwnerTeamID int64
	Username    string
	Email       string // empty when unknown
	DisplayName string
	HasPassword bool
	// PasswordMustChange is set after a password reset by an administrator: the
	// user's sessions are restricted to changing it.
	PasswordMustChange bool
	// MFAEnrolled reports whether the user has a confirmed second factor.
	MFAEnrolled bool
	Disabled    bool
	// DisabledReason tells why a disabled account is disabled; empty when enabled.
	DisabledReason DisabledReason
	LastLoginAt    time.Time // zero if the user never logged in
	CreatedAt      time.Time
}

// DisabledReason is why an account is disabled.
type DisabledReason string

// Reasons of disabled accounts.
const (
	// DisabledManual: an administrator disabled the account.
	DisabledManual DisabledReason = "manual"
	// DisabledSSOInactive: the account has an SSO identity and was not used through
	// single sign-on for auth.sso_inactive_days; the next SSO login enables it again.
	DisabledSSOInactive DisabledReason = "sso_inactive"
)

// IsService reports whether u is a service account.
func (u User) IsService() bool { return u.Kind == KindService }

// Account is a user together with its credential and throttling state. It is
// only used by authentication code and must never be serialized or logged.
type Account struct {
	User
	PasswordHash      string // empty when the account has no local password
	PasswordChangedAt time.Time
	FailedLogins      int32
	LockedUntil       time.Time // zero when not locked
}

// ValidationError reports an invalid field value.
type ValidationError struct {
	Field  string
	Reason string
}

func (e *ValidationError) Error() string {
	return "user: invalid " + e.Field + ": " + e.Reason
}

const (
	maxEmailLength       = 254
	maxDisplayNameLength = 128
)

// usernamePattern: 2-64 characters, lowercase letters, digits, '.', '_' and '-',
// starting with a letter or digit. Restricting usernames to ASCII avoids homoglyph
// confusion ("аdmin" with a Cyrillic "а") and keeps them safe in logs and URLs.
var usernamePattern = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]{1,63}$`)

// NormalizeUsername returns the canonical form of a username as typed by a user.
func NormalizeUsername(s string) string {
	return strings.ToLower(strings.TrimSpace(s))
}

// ValidateUsername checks a normalized username.
func ValidateUsername(username string) error {
	if !usernamePattern.MatchString(username) {
		return &ValidationError{
			Field:  "username",
			Reason: "must be 2-64 characters: lowercase letters, digits, '.', '_' or '-', starting with a letter or digit",
		}
	}
	return nil
}

// NormalizeEmail trims and lowercases an e-mail address and validates it.
// An empty input is valid and means "no e-mail address".
func NormalizeEmail(s string) (string, error) {
	email := strings.ToLower(strings.TrimSpace(s))
	if email == "" {
		return "", nil
	}
	addr, err := mail.ParseAddress(email)
	// Reject forms with a display name ("Alice <alice@example.com>") as well.
	if err != nil || addr.Address != email || len(email) > maxEmailLength {
		return "", &ValidationError{Field: "email", Reason: "must be a plain e-mail address"}
	}
	return email, nil
}

// NormalizeDisplayName trims a display name and validates it.
func NormalizeDisplayName(s string) (string, error) {
	name := strings.TrimSpace(s)
	if name == "" || utf8.RuneCountInString(name) > maxDisplayNameLength {
		return "", &ValidationError{Field: "display_name", Reason: "must be 1-128 characters"}
	}
	if strings.IndexFunc(name, unicode.IsControl) >= 0 {
		return "", &ValidationError{Field: "display_name", Reason: "must not contain control characters"}
	}
	return name, nil
}
