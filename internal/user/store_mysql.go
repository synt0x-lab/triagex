package user

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/synt0x-lab/triagex/internal/platform/database"
	"github.com/synt0x-lab/triagex/internal/user/db"
)

// MySQLStore persists users in the users table.
type MySQLStore struct {
	q *db.Queries
}

// NewMySQLStore returns a store that runs its queries on conn, which may be a
// *sql.DB or a *sql.Tx.
func NewMySQLStore(conn db.DBTX) *MySQLStore {
	return &MySQLStore{q: db.New(conn)}
}

// NewAccount holds the already validated data of a new user.
type NewAccount struct {
	// Kind defaults to KindHuman. Service accounts have no password.
	Kind Kind
	// OwnerTeamID is the team of a service account (0: instance-level).
	OwnerTeamID  int64
	Username     string
	Email        string
	DisplayName  string
	PasswordHash string
	// PasswordMustChange makes the password a temporary one.
	PasswordMustChange bool
	CreatedAt          time.Time
}

// Create inserts a user and returns its ID. It returns ErrUsernameTaken or
// ErrEmailTaken on conflicts.
func (s *MySQLStore) Create(ctx context.Context, a NewAccount) (int64, error) {
	kind := a.Kind
	if kind == "" {
		kind = KindHuman
	}
	id, err := s.q.CreateUser(ctx, db.CreateUserParams{
		Kind:               string(kind),
		OwnerTeamID:        sql.NullInt64{Int64: a.OwnerTeamID, Valid: a.OwnerTeamID != 0},
		Username:           a.Username,
		Email:              nullString(a.Email),
		DisplayName:        a.DisplayName,
		PasswordHash:       nullString(a.PasswordHash),
		PasswordChangedAt:  sql.NullTime{Time: a.CreatedAt, Valid: a.PasswordHash != ""},
		PasswordMustChange: a.PasswordMustChange && a.PasswordHash != "",
	})
	if database.IsDuplicateKey(err) {
		if strings.Contains(err.Error(), "uq_users_email") {
			return 0, ErrEmailTaken
		}
		return 0, ErrUsernameTaken
	}
	if err != nil {
		return 0, fmt.Errorf("user: creating %q: %w", a.Username, err)
	}
	return id, nil
}

// GetByID returns the account with the given ID, or ErrNotFound.
func (s *MySQLStore) GetByID(ctx context.Context, id int64) (Account, error) {
	row, err := s.q.GetUserByID(ctx, id)
	if err != nil {
		return Account{}, notFound(err, "id %d", id)
	}
	return userRow(row).toAccount(), nil
}

// GetByUsername returns the account with the given (normalized) username, or ErrNotFound.
func (s *MySQLStore) GetByUsername(ctx context.Context, username string) (Account, error) {
	row, err := s.q.GetUserByUsername(ctx, username)
	if err != nil {
		return Account{}, notFound(err, "username %q", username)
	}
	return userRow(row).toAccount(), nil
}

// List returns all users ordered by username.
func (s *MySQLStore) List(ctx context.Context) ([]User, error) {
	rows, err := s.q.ListUsers(ctx)
	if err != nil {
		return nil, fmt.Errorf("user: listing: %w", err)
	}
	out := make([]User, 0, len(rows))
	for i := range rows {
		out = append(out, userRow(rows[i]).toAccount().User)
	}
	return out, nil
}

// ListOptions filter and page ListPage.
type ListOptions struct {
	// Pattern is a LIKE pattern matched against username, display name and e-mail.
	Pattern         string
	IncludeDisabled bool
	// OnlySSOInactive keeps the people disabled for SSO inactivity.
	OnlySSOInactive bool
	// AfterUsername continues after this username; empty for the first page.
	AfterUsername string
	Limit         int32
}

// ListPage returns up to opts.Limit people (no service accounts) ordered by username.
func (s *MySQLStore) ListPage(ctx context.Context, opts ListOptions) ([]User, error) {
	rows, err := s.q.ListUsersPage(ctx, db.ListUsersPageParams{
		IncludeDisabled: flag(opts.IncludeDisabled || opts.OnlySSOInactive),
		OnlySsoInactive: flag(opts.OnlySSOInactive),
		Pattern:         opts.Pattern,
		EmailPattern:    sql.NullString{String: opts.Pattern, Valid: true},
		AfterUsername:   nullString(opts.AfterUsername),
		Limit:           opts.Limit,
	})
	if err != nil {
		return nil, fmt.Errorf("user: listing: %w", err)
	}
	out := make([]User, 0, len(rows))
	for i := range rows {
		out = append(out, userRow(rows[i]).toAccount().User)
	}
	return out, nil
}

// GetByIDForUpdate returns the account with the given ID and locks it until the
// end of the transaction, or ErrNotFound. The store must run on a transaction.
func (s *MySQLStore) GetByIDForUpdate(ctx context.Context, id int64) (Account, error) {
	row, err := s.q.GetUserByIDForUpdate(ctx, id)
	if err != nil {
		return Account{}, notFound(err, "id %d", id)
	}
	return userRow(row).toAccount(), nil
}

// UpdateProfile changes display name and e-mail address (already validated; an
// empty e-mail address removes it). It returns ErrEmailTaken on conflicts.
func (s *MySQLStore) UpdateProfile(ctx context.Context, id int64, displayName, email string) error {
	n, err := s.q.UpdateUserProfile(ctx, db.UpdateUserProfileParams{
		DisplayName: displayName,
		Email:       nullString(email),
		ID:          id,
	})
	if database.IsDuplicateKey(err) {
		return ErrEmailTaken
	}
	return affected(n, err, "updating user %d", id)
}

// SetDisabled disables the user by hand as of at, or enables it again for a zero at,
// recording now as the time it was enabled.
func (s *MySQLStore) SetDisabled(ctx context.Context, id int64, at, now time.Time) error {
	p := db.SetUserDisabledParams{ID: id}
	if at.IsZero() {
		p.EnabledAt = sql.NullTime{Time: now, Valid: true}
	} else {
		p.DisabledAt = sql.NullTime{Time: at, Valid: true}
		p.DisabledReason = nullString(string(DisabledManual))
	}
	n, err := s.q.SetUserDisabled(ctx, p)
	return affected(n, err, "setting disabled state of user %d", id)
}

// SetPasswordHash replaces the password hash, clears the login throttling state and
// sets whether the user must change the password before doing anything else.
func (s *MySQLStore) SetPasswordHash(ctx context.Context, id int64, hash string, at time.Time, mustChange bool) error {
	n, err := s.q.SetPasswordHash(ctx, db.SetPasswordHashParams{
		PasswordHash:       nullString(hash),
		PasswordChangedAt:  sql.NullTime{Time: at, Valid: true},
		PasswordMustChange: mustChange,
		ID:                 id,
	})
	return affected(n, err, "setting password of user %d", id)
}

// RehashPassword replaces the hash of an unchanged password, e.g. after the cost
// parameters were raised. The throttling state stays as it is.
func (s *MySQLStore) RehashPassword(ctx context.Context, id int64, hash string) error {
	n, err := s.q.RehashPassword(ctx, db.RehashPasswordParams{PasswordHash: nullString(hash), ID: id})
	return affected(n, err, "rehashing password of user %d", id)
}

// RecordFailedLogin counts failures of a login and, unless lockedUntil is zero, blocks
// logins for the user until then. With 0 failures it changes nothing, but costs the
// same as counting one.
func (s *MySQLStore) RecordFailedLogin(ctx context.Context, id int64, failures int32, lockedUntil time.Time) error {
	n, err := s.q.RecordFailedLogin(ctx, db.RecordFailedLoginParams{
		Failures: failures, LockedUntil: sql.NullTime{Time: lockedUntil, Valid: !lockedUntil.IsZero()}, ID: id,
	})
	return affected(n, err, "counting failed login of user %d", id)
}

// RecordSuccessfulLogin stores the login time and clears the throttling state.
func (s *MySQLStore) RecordSuccessfulLogin(ctx context.Context, id int64, at time.Time) error {
	n, err := s.q.RecordSuccessfulLogin(ctx, db.RecordSuccessfulLoginParams{LastLoginAt: sql.NullTime{Time: at, Valid: true}, ID: id})
	return affected(n, err, "recording login of user %d", id)
}

// DeleteServiceAccount deletes a service account together with its tokens and
// role assignments. It returns ErrNotFound for people and unknown IDs.
func (s *MySQLStore) DeleteServiceAccount(ctx context.Context, id int64) error {
	n, err := s.q.DeleteServiceAccount(ctx, id)
	return affected(n, err, "deleting service account %d", id)
}

// userRow is the common shape of all user queries; sqlc generates one identical
// row type per query, which are converted to it.
type userRow db.GetUserByIDRow

func (r userRow) toAccount() Account {
	return Account{
		User: User{
			ID:                 r.ID,
			Kind:               Kind(r.Kind),
			OwnerTeamID:        r.OwnerTeamID.Int64,
			Username:           r.Username,
			Email:              r.Email.String,
			DisplayName:        r.DisplayName,
			HasPassword:        r.PasswordHash.Valid && r.PasswordHash.String != "",
			PasswordMustChange: r.PasswordMustChange,
			MFAEnrolled:        r.MfaEnrolled,
			Disabled:           r.DisabledAt.Valid,
			DisabledReason:     disabledReason(r.DisabledAt.Valid, r.DisabledReason.String),
			LastLoginAt:        r.LastLoginAt.Time,
			CreatedAt:          r.CreatedAt,
		},
		PasswordHash:      r.PasswordHash.String,
		PasswordChangedAt: r.PasswordChangedAt.Time,
		FailedLogins:      r.FailedLogins,
		LockedUntil:       r.LockedUntil.Time,
	}
}

// disabledReason is the reason of a disabled account; one without a reason was
// disabled by hand.
func disabledReason(disabled bool, reason string) DisabledReason {
	switch {
	case !disabled:
		return ""
	case DisabledReason(reason) == DisabledSSOInactive:
		return DisabledSSOInactive
	default:
		return DisabledManual
	}
}

func flag(b bool) int64 {
	if b {
		return 1
	}
	return 0
}

func nullString(s string) sql.NullString {
	return sql.NullString{String: s, Valid: s != ""}
}

func notFound(err error, format string, args ...any) error {
	if errors.Is(err, sql.ErrNoRows) {
		return ErrNotFound
	}
	return fmt.Errorf("user: reading "+format+": %w", append(args, err)...)
}

func affected(n int64, err error, format string, args ...any) error {
	if err != nil {
		return fmt.Errorf("user: "+format+": %w", append(args, err)...)
	}
	if n == 0 {
		return ErrNotFound
	}
	return nil
}
