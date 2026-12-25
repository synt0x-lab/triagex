// Package auth implements authentication: password login with throttling, browser
// sessions, password changes and the account administration used by the CLI.
package auth

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"strconv"
	"sync/atomic"
	"time"

	"github.com/synt0x-lab/triagex/internal/audit"
	"github.com/synt0x-lab/triagex/internal/auth/db"
	"github.com/synt0x-lab/triagex/internal/config"
	"github.com/synt0x-lab/triagex/internal/platform/database"
	"github.com/synt0x-lab/triagex/internal/platform/requestmeta"
	"github.com/synt0x-lab/triagex/internal/secrets"
	"github.com/synt0x-lab/triagex/internal/user"
)

// Errors returned by the service.
var (
	// ErrInvalidCredentials is returned for every failed login, whatever the reason
	// (unknown user, wrong password, locked or disabled account), so that responses
	// do not reveal which accounts exist.
	ErrInvalidCredentials = errors.New("auth: invalid username or password")
	// ErrUnauthenticated is returned for missing, expired or revoked sessions and
	// API tokens.
	ErrUnauthenticated = errors.New("auth: not authenticated")
	// ErrServiceAccount is returned for password operations on service accounts,
	// which never have a password.
	ErrServiceAccount = errors.New("auth: service accounts have no password")
	// ErrNoSession is returned for session operations (logout, password change)
	// called with an API token.
	ErrNoSession = errors.New("auth: operation requires a browser session")
)

const (
	// touchInterval limits how often session activity is written to the database.
	// The idle timeout is therefore accurate to about this interval.
	touchInterval = time.Minute
	// maxLockout caps the exponential login lockout.
	maxLockout = time.Hour
	// systemActor names actions that are not performed by a logged-in user (CLI).
	systemActor = "system"
	// maxUserAgentLength is the size of sessions.user_agent.
	maxUserAgentLength = 512
	// maxClientIPLength is the size of sessions.client_ip.
	maxClientIPLength = 45
)

// Service implements the authentication use cases.
type Service struct {
	db     *sql.DB
	hasher *PasswordHasher
	policy PasswordPolicy
	audit  *audit.Recorder
	cfg    config.AuthConfig
	now    func() time.Time
	logger *slog.Logger
	// breach is the optional breached-password API (nil when off).
	breach BreachChecker
	// secrets encrypts TOTP keys; nil only in setups without MFA (tests).
	secrets *secrets.Ring
	// sprayChecked is when this instance last ran the spraying detector (Unix ns).
	sprayChecked atomic.Int64
	// oidc is the identity provider of single sign-on; nil when off.
	oidc *oidcClient
}

// Options configure a Service.
type Options struct {
	DB     *sql.DB
	Config config.AuthConfig
	Logger *slog.Logger
	// Now is the clock; nil means time.Now. Tests use it to simulate expiry.
	Now func() time.Time
	// Hasher overrides the password hasher (tests use cheaper parameters).
	Hasher *PasswordHasher
	// Breach overrides the breached-password API used when
	// Config.BreachedPasswordAPI is on (tests use a local server).
	Breach BreachChecker
	// Secrets is the secrets key ring that encrypts TOTP keys. Without it, users
	// with a factor cannot log in and nobody can enroll; the server requires it.
	Secrets *secrets.Ring
	// PublicURL is server.public_url, the base of the SSO redirect URI.
	PublicURL string
	// OIDCClient overrides the HTTP client of requests to the identity provider
	// (tests); nil uses one with timeouts that follows no redirects.
	OIDCClient *http.Client
}

// NewService returns an authentication service.
func NewService(opts Options) *Service {
	now := opts.Now
	if now == nil {
		now = time.Now
	}
	hasher := opts.Hasher
	if hasher == nil {
		hasher = NewPasswordHasher()
	}
	var breach BreachChecker
	if opts.Config.TOTPIssuer == "" {
		opts.Config.TOTPIssuer = "TriageX"
	}
	if opts.Config.BreachedPasswordAPI {
		breach = opts.Breach
		if breach == nil {
			breach = NewHIBP()
		}
	}
	logger := opts.Logger
	if logger == nil {
		logger = slog.New(slog.DiscardHandler)
	}
	var oc *oidcClient
	if opts.Config.OIDC.Enabled() {
		oc = newOIDCClient(opts.Config.OIDC, opts.PublicURL, opts.OIDCClient, logger)
	}
	return &Service{
		oidc:    oc,
		db:      opts.DB,
		hasher:  hasher,
		policy:  PasswordPolicy{MinLength: opts.Config.PasswordMinLength},
		audit:   audit.NewRecorder(now),
		cfg:     opts.Config,
		now:     func() time.Time { return now().UTC() },
		logger:  logger,
		breach:  breach,
		secrets: opts.Secrets,
	}
}

// Session is a newly created login session.
type Session struct {
	// Token is the secret to hand to the client (session cookie value).
	Token     string
	ExpiresAt time.Time
	Principal Principal
}

// Login verifies a username and password. For a user without a second factor it
// starts a session; for a user with one it only issues a challenge, which
// CompleteMFA turns into a session. A client that failed too often is
// refused with a *ThrottledError before anything else happens.
func (s *Service) Login(ctx context.Context, username, password string) (LoginResult, error) {
	if err := s.checkClient(ctx, user.NormalizeUsername(username)); err != nil {
		return LoginResult{}, err
	}
	res, err := s.login(ctx, username, password)
	if errors.Is(err, ErrInvalidCredentials) {
		if cerr := s.recordClientFailure(ctx); cerr != nil {
			return LoginResult{}, cerr
		}
		s.detectSpray(ctx)
	}
	return res, err
}

// login does the same work for every attempt that it refuses, whatever the reason: one
// password derivation with the same parameters and the same database statements in the
// same order. The answer is the same 401, and its time must not tell either whether
// the username exists, in which state the account is, or whether the password was
// right (TestLoginFailuresCostTheSame).
func (s *Service) login(ctx context.Context, username, password string) (LoginResult, error) {
	name := user.NormalizeUsername(username)
	valid := user.ValidateUsername(name) == nil
	lookup := name
	if !valid {
		lookup = "" // no account has it
	}
	acct, err := user.NewMySQLStore(s.db).GetByUsername(ctx, lookup)
	found := err == nil
	if err != nil && !errors.Is(err, user.ErrNotFound) {
		return LoginResult{}, err
	}
	// Read for every attempt, used only after a right password.
	refused, err := s.passwordLoginRefused(ctx, acct.ID)
	if err != nil {
		return LoginResult{}, err
	}

	now := s.now()
	reason, outcome := "", audit.OutcomeDenied
	switch {
	case !valid:
		reason, outcome = "invalid_username", audit.OutcomeFailure
	case !found:
		reason, outcome = "unknown_user", audit.OutcomeFailure
	case acct.IsService():
		reason = "service_account"
	case acct.Disabled:
		reason = "disabled"
	case acct.LockedUntil.After(now):
		reason = "locked"
	case !acct.HasPassword:
		reason = "no_password"
	}
	if reason != "" {
		s.hasher.VerifyDummy(ctx, password)
		return LoginResult{}, s.refuseLogin(ctx, acct.ID, name, reason, outcome)
	}

	ok, needsRehash, err := s.hasher.Verify(ctx, password, acct.PasswordHash)
	if err != nil {
		return LoginResult{}, fmt.Errorf("auth: verifying password of user %d: %w", acct.ID, err)
	}
	if !ok {
		if err := s.registerFailedPassword(ctx, acct, audit.ActionLogin); err != nil {
			return LoginResult{}, err
		}
		return LoginResult{}, ErrInvalidCredentials
	}
	// After the password check, so that the audit log tells a right password from a
	// wrong one. The answer does not.
	if refused != "" {
		return LoginResult{}, s.refuseLogin(ctx, acct.ID, name, refused, audit.OutcomeDenied)
	}

	var newHash string
	if needsRehash {
		// Transparently upgrade hashes created with older cost parameters.
		if newHash, err = s.hasher.Hash(ctx, password); err != nil {
			return LoginResult{}, err
		}
	}

	if acct.MFAEnrolled {
		ch, err := s.issueChallenge(ctx, acct, newHash)
		if err != nil {
			return LoginResult{}, err
		}
		return LoginResult{Challenge: ch}, nil
	}

	var sess Session
	err = database.InTx(ctx, s.db, func(tx *sql.Tx) error {
		users := user.NewMySQLStore(tx)
		if err := users.RecordSuccessfulLogin(ctx, acct.ID, now); err != nil {
			return err
		}
		if newHash != "" {
			if err := users.RehashPassword(ctx, acct.ID, newHash); err != nil {
				return err
			}
		}
		if sess, err = s.createSession(ctx, tx, acct.User, now); err != nil {
			return err
		}
		return s.audit.Record(ctx, tx, audit.Event{
			Action:      audit.ActionLogin,
			Outcome:     audit.OutcomeSuccess,
			ActorUserID: acct.ID,
			ActorName:   acct.Username,
		})
	})
	if err != nil {
		return LoginResult{}, err
	}
	return LoginResult{Session: sess}, nil
}

// refuseLogin audits a login that is refused without counting it for the account's
// lockout, with the same database work as a counted one, and returns
// ErrInvalidCredentials. userID is 0 for an unknown username.
func (s *Service) refuseLogin(ctx context.Context, userID int64, attempted, reason string, outcome audit.Outcome) error {
	err := database.InTx(ctx, s.db, func(tx *sql.Tx) error {
		return s.recordFailure(ctx, tx, userID, 0, audit.Event{
			Action:    audit.ActionLogin,
			Outcome:   outcome,
			ActorName: attempted,
			Details:   map[string]any{"reason": reason},
		})
	})
	if err != nil {
		return err
	}
	return ErrInvalidCredentials
}

// registerFailedPassword counts a wrong password for acct, locks the account once
// the configured number of consecutive failures is reached, and audits the attempt.
func (s *Service) registerFailedPassword(ctx context.Context, acct user.Account, action string) error {
	return database.InTx(ctx, s.db, func(tx *sql.Tx) error {
		return s.countFailure(ctx, tx, acct, action, map[string]any{"reason": "wrong_password"})
	})
}

// countFailure counts a failed login (a wrong password or second factor) for acct
// within tx, locks the account once the configured number of consecutive failures
// is reached, and audits the attempt with details.
func (s *Service) countFailure(ctx context.Context, tx *sql.Tx, acct user.Account, action string, details map[string]any) error {
	return s.recordFailure(ctx, tx, acct.ID, 1, audit.Event{
		Action:    action,
		Outcome:   audit.OutcomeFailure,
		ActorName: acct.Username,
		Details:   details,
	})
}

// recordFailure adds failures (0 or 1) to the account's consecutive failed logins,
// locks the account when they reach the limit, and audits e with userID as the actor.
// Its statements are the same for every attempt, also when nothing is counted or
// userID is 0 (see login).
func (s *Service) recordFailure(ctx context.Context, tx *sql.Tx, userID int64, failures int32, e audit.Event) error {
	users := user.NewMySQLStore(tx)
	// An attempt that counts needs its account; an unknown username has none.
	missing := func(err error) bool { return failures == 0 && errors.Is(err, user.ErrNotFound) }
	// Read and locked inside the transaction: concurrent attempts may have counted too.
	current, err := users.GetByIDForUpdate(ctx, userID)
	if err != nil && !missing(err) {
		return err
	}
	var until time.Time
	if failures > 0 {
		total := current.FailedLogins + failures
		e.Details["failed_attempts"] = total
		if lockout := s.lockoutFor(total); lockout > 0 {
			until = s.now().Add(lockout)
			e.Details["locked_until"] = until
		}
	}
	if err := users.RecordFailedLogin(ctx, userID, failures, until); err != nil && !missing(err) {
		return err
	}
	e.ActorUserID = userID
	return s.audit.Record(ctx, tx, e)
}

// lockoutFor returns how long to lock an account after the given number of
// consecutive failures: nothing below the threshold, then the base lockout,
// doubling with every further failure up to maxLockout.
func (s *Service) lockoutFor(failures int32) time.Duration {
	over := int(failures) - s.cfg.LoginMaxFailures
	if over < 0 {
		return 0
	}
	d := s.cfg.LoginLockout
	for range min(over, 16) {
		d *= 2
		if d >= maxLockout {
			return maxLockout
		}
	}
	return min(d, maxLockout)
}

func (s *Service) createSession(ctx context.Context, conn db.DBTX, u user.User, now time.Time) (Session, error) {
	return s.createSessionWith(ctx, conn, u, now, methodPassword, "")
}

// createSessionWith starts a session created by method; SSO sessions keep the ID
// token for logout.
func (s *Service) createSessionWith(ctx context.Context, conn db.DBTX, u user.User, now time.Time, method, idToken string) (Session, error) {
	token, id := newSessionToken()
	meta := requestmeta.From(ctx)
	expires := now.Add(s.cfg.SessionMaxLifetime)

	sealed, _ := s.sealIDToken(u.ID, idToken)
	err := db.New(conn).CreateSession(ctx, db.CreateSessionParams{
		ID:                id,
		UserID:            u.ID,
		CreatedAt:         now,
		LastSeenAt:        now,
		ExpiresAt:         expires,
		ClientIp:          truncate(meta.ClientIP, maxClientIPLength),
		UserAgent:         truncate(meta.UserAgent, maxUserAgentLength),
		AuthMethod:        method,
		IDTokenKeyID:      sealed.KeyID,
		IDTokenCiphertext: orEmpty(sealed.Data),
	})
	if err != nil {
		return Session{}, fmt.Errorf("auth: creating session for user %d: %w", u.ID, err)
	}
	policy, err := mfaPolicy(ctx, conn)
	if err != nil {
		return Session{}, err
	}
	return Session{
		Token:     token,
		ExpiresAt: expires,
		Principal: Principal{
			UserID: u.ID, Username: u.Username, DisplayName: u.DisplayName, sessionID: id,
			passwordMustChange: u.PasswordMustChange, mfaEnrolled: u.MFAEnrolled, mfaPolicy: policy,
			sso: method == methodOIDC,
		},
	}, nil
}

// Authenticate resolves a session token to the logged-in user. It returns
// ErrUnauthenticated for unknown, expired, idle or revoked sessions and for
// sessions of disabled users.
func (s *Service) Authenticate(ctx context.Context, token string) (Principal, error) {
	id, ok := sessionIDFromToken(token)
	if !ok {
		return Principal{}, ErrUnauthenticated
	}

	now := s.now()
	q := db.New(s.db)
	row, err := q.GetActiveSession(ctx, db.GetActiveSessionParams{
		ID:         id,
		Now:        now,
		IdleCutoff: now.Add(-s.cfg.SessionIdleTimeout),
	})
	if errors.Is(err, sql.ErrNoRows) {
		return Principal{}, ErrUnauthenticated
	}
	if err != nil {
		return Principal{}, fmt.Errorf("auth: reading session: %w", err)
	}

	if now.Sub(row.LastSeenAt) >= touchInterval {
		// Best effort: a failed touch only shortens the idle window.
		if err := q.TouchSession(ctx, db.TouchSessionParams{LastSeenAt: now, ID: id}); err != nil {
			s.logger.WarnContext(ctx, "recording session activity failed", slog.Any("error", err))
		}
	}

	return Principal{
		UserID: row.UserID, Username: row.Username, DisplayName: row.DisplayName, sessionID: id,
		passwordMustChange: row.PasswordMustChange,
		mfaEnrolled:        row.MfaEnrolled,
		mfaPolicy:          storedMFAPolicy(row.MfaPolicy),
		sso:                row.AuthMethod == methodOIDC,
	}, nil
}

// orEmpty keeps a NOT NULL binary column from receiving NULL.
func orEmpty(b []byte) []byte {
	if b == nil {
		return []byte{}
	}
	return b
}

// Logout ends the session of p. For an SSO session it returns the identity
// provider's logout address (RP-initiated logout), or "" when there is none.
func (s *Service) Logout(ctx context.Context, p Principal) (string, error) {
	if !p.HasSession() {
		return "", ErrNoSession
	}
	next := s.logoutURL(ctx, p)
	return next, database.InTx(ctx, s.db, func(tx *sql.Tx) error {
		if err := db.New(tx).DeleteSession(ctx, p.sessionID); err != nil {
			return fmt.Errorf("auth: deleting session: %w", err)
		}
		return s.audit.Record(ctx, tx, audit.Event{
			Action:      audit.ActionLogout,
			Outcome:     audit.OutcomeSuccess,
			ActorUserID: p.UserID,
			ActorName:   p.Username,
		})
	})
}

// ChangePassword replaces the password of the logged-in user after verifying the
// current one. All other sessions of the user are ended.
func (s *Service) ChangePassword(ctx context.Context, p Principal, current, next string) error {
	if !p.HasSession() {
		return ErrNoSession
	}
	acct, err := user.NewMySQLStore(s.db).GetByID(ctx, p.UserID)
	if err != nil {
		return err
	}
	if !acct.HasPassword {
		return ErrInvalidCredentials
	}
	// Guessing the current password with a stolen session counts like logins.
	if err := s.checkClient(ctx, acct.Username); err != nil {
		return err
	}

	ok, _, err := s.hasher.Verify(ctx, current, acct.PasswordHash)
	if err != nil {
		return fmt.Errorf("auth: verifying password of user %d: %w", acct.ID, err)
	}
	if !ok {
		// Counts towards the lockout: a stolen session must not allow guessing
		// the password without limits.
		if err := s.registerFailedPassword(ctx, acct, audit.ActionPasswordChange); err != nil {
			return err
		}
		if err := s.recordClientFailure(ctx); err != nil {
			return err
		}
		return ErrInvalidCredentials
	}

	if err := s.checkNewPassword(ctx, next, acct.Username); err != nil {
		return err
	}
	// A temporary password set by an administrator must really be replaced.
	if same, _, err := s.hasher.Verify(ctx, next, acct.PasswordHash); err != nil {
		return fmt.Errorf("auth: comparing passwords of user %d: %w", acct.ID, err)
	} else if same {
		return &PasswordPolicyError{Reason: PasswordUnchanged, MinLength: s.policy.MinLength}
	}
	hash, err := s.hasher.Hash(ctx, next)
	if err != nil {
		return err
	}

	now := s.now()
	return database.InTx(ctx, s.db, func(tx *sql.Tx) error {
		if err := user.NewMySQLStore(tx).SetPasswordHash(ctx, acct.ID, hash, now, false); err != nil {
			return err
		}
		ended, err := db.New(tx).DeleteUserSessionsExcept(ctx, db.DeleteUserSessionsExceptParams{UserID: acct.ID, ID: p.sessionID})
		if err != nil {
			return fmt.Errorf("auth: ending other sessions: %w", err)
		}
		return s.recordAccount(ctx, tx, acct.ID, audit.Event{
			Action:      audit.ActionPasswordChange,
			Outcome:     audit.OutcomeSuccess,
			ActorUserID: acct.ID,
			ActorName:   acct.Username,
			TargetType:  audit.TargetTypeUser,
			TargetID:    strconv.FormatInt(acct.ID, 10),
			Details:     map[string]any{"sessions_ended": ended, "was_temporary": acct.PasswordMustChange},
		})
	})
}

// NewUser is the input for CreateUser.
type NewUser struct {
	Username    string
	Email       string
	DisplayName string
	Password    string
	// Temporary makes the user change the password before doing anything else:
	// always for accounts created by an administrator in the API.
	Temporary bool
}

// CreateUser creates a local account with a password. It does not authorize the
// caller: the CLI uses it directly, the administration API (package access) after
// checking the user.manage permission.
func (s *Service) CreateUser(ctx context.Context, in NewUser) (user.User, error) {
	username := user.NormalizeUsername(in.Username)
	if err := user.ValidateUsername(username); err != nil {
		return user.User{}, err
	}
	email, err := user.NormalizeEmail(in.Email)
	if err != nil {
		return user.User{}, err
	}
	displayName, err := user.NormalizeDisplayName(in.DisplayName)
	if err != nil {
		return user.User{}, err
	}
	if err := s.checkNewPassword(ctx, in.Password, username); err != nil {
		return user.User{}, err
	}
	hash, err := s.hasher.Hash(ctx, in.Password)
	if err != nil {
		return user.User{}, err
	}

	var created user.User
	err = database.InTx(ctx, s.db, func(tx *sql.Tx) error {
		users := user.NewMySQLStore(tx)
		id, err := users.Create(ctx, user.NewAccount{
			Username:           username,
			Email:              email,
			DisplayName:        displayName,
			PasswordHash:       hash,
			PasswordMustChange: in.Temporary,
			CreatedAt:          s.now(),
		})
		if err != nil {
			return err
		}
		acct, err := users.GetByID(ctx, id)
		if err != nil {
			return err
		}
		created = acct.User

		actorID, actorName := actor(ctx)
		return s.audit.Record(ctx, tx, audit.Event{
			Action:      audit.ActionUserCreate,
			Outcome:     audit.OutcomeSuccess,
			ActorUserID: actorID,
			ActorName:   actorName,
			TargetType:  audit.TargetTypeUser,
			TargetID:    strconv.FormatInt(id, 10),
			Details:     map[string]any{"username": username, "must_change": in.Temporary},
		})
	})
	if err != nil {
		return user.User{}, err
	}
	return created, nil
}

// SetPassword replaces a user's password without knowing the current one (admin
// reset via the CLI). It also lifts a login lockout and ends all of the user's
// sessions. With temporary the user must change the password at the next login;
// without, the operator sets a password they chose for themselves or for a
// bootstrap account.
func (s *Service) SetPassword(ctx context.Context, username, password string, temporary bool) error {
	acct, err := user.NewMySQLStore(s.db).GetByUsername(ctx, user.NormalizeUsername(username))
	if err != nil {
		return err
	}
	return s.resetPassword(ctx, acct, password, temporary)
}

// ResetPassword is SetPassword for a user identified by ID (administration API).
// The password is always temporary: the administrator knows it.
// Callers must have authorized the reset.
func (s *Service) ResetPassword(ctx context.Context, userID int64, password string) error {
	acct, err := user.NewMySQLStore(s.db).GetByID(ctx, userID)
	if err != nil {
		return err
	}
	return s.resetPassword(ctx, acct, password, true)
}

func (s *Service) resetPassword(ctx context.Context, acct user.Account, password string, temporary bool) error {
	if acct.IsService() {
		return ErrServiceAccount
	}
	if err := s.checkNewPassword(ctx, password, acct.Username); err != nil {
		return err
	}
	hash, err := s.hasher.Hash(ctx, password)
	if err != nil {
		return err
	}

	now := s.now()
	return database.InTx(ctx, s.db, func(tx *sql.Tx) error {
		if err := user.NewMySQLStore(tx).SetPasswordHash(ctx, acct.ID, hash, now, temporary); err != nil {
			return err
		}
		ended, err := EndSessions(ctx, tx, acct.ID)
		if err != nil {
			return err
		}
		actorID, actorName := actor(ctx)
		return s.recordAccount(ctx, tx, acct.ID, audit.Event{
			Action:      audit.ActionUserPasswordSet,
			Outcome:     audit.OutcomeSuccess,
			ActorUserID: actorID,
			ActorName:   actorName,
			TargetType:  audit.TargetTypeUser,
			TargetID:    strconv.FormatInt(acct.ID, 10),
			Details:     map[string]any{"username": acct.Username, "sessions_ended": ended, "must_change": temporary},
		})
	})
}

// checkNewPassword checks a password that is being set: the policy (length, username,
// the embedded list of common passwords) and, when configured, the breached-password
// API. The API fails open: when it cannot be reached, the password is accepted and a
// warning is logged, so that an outage does not block password changes.
func (s *Service) checkNewPassword(ctx context.Context, password, username string) error {
	if err := s.policy.Check(password, username); err != nil {
		return err
	}
	if s.breach == nil {
		return nil
	}
	breached, err := s.breach.Breached(ctx, password)
	if err != nil {
		s.logger.WarnContext(ctx, "the breached-password API could not be reached; the password was only checked locally",
			slog.Any("error", err))
		return nil
	}
	if breached {
		return &PasswordPolicyError{Reason: PasswordBreached, MinLength: s.policy.MinLength}
	}
	return nil
}

// EndSessions ends all sessions of a user using conn, which should be the
// transaction of the change that requires it (e.g. disabling the user). It returns
// the number of sessions ended.
func EndSessions(ctx context.Context, conn db.DBTX, userID int64) (int64, error) {
	n, err := db.New(conn).DeleteUserSessionsExcept(ctx, db.DeleteUserSessionsExceptParams{UserID: userID, ID: []byte{}})
	if err != nil {
		return 0, fmt.Errorf("auth: ending sessions of user %d: %w", userID, err)
	}
	return n, nil
}

// DeleteExpiredSessions removes sessions past their absolute or idle expiry and
// returns how many were removed.
func (s *Service) DeleteExpiredSessions(ctx context.Context) (int64, error) {
	now := s.now()
	n, err := db.New(s.db).DeleteExpiredSessions(ctx, db.DeleteExpiredSessionsParams{
		Now:        now,
		IdleCutoff: now.Add(-s.cfg.SessionIdleTimeout),
	})
	if err != nil {
		return 0, fmt.Errorf("auth: deleting expired sessions: %w", err)
	}
	return n, nil
}

// actor returns the user performing an administrative action: the logged-in user
// if there is one, otherwise the system (CLI).
func actor(ctx context.Context) (int64, string) {
	if p, ok := PrincipalFrom(ctx); ok {
		return p.UserID, p.Username
	}
	return 0, systemActor
}

func truncate(s string, n int) string {
	r := []rune(s)
	if len(r) <= n {
		return s
	}
	return string(r[:n])
}
