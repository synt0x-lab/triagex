package auth

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"strconv"
	"time"

	"github.com/synt0x-lab/triagex/internal/audit"
	"github.com/synt0x-lab/triagex/internal/auth/db"
	"github.com/synt0x-lab/triagex/internal/platform/database"
	"github.com/synt0x-lab/triagex/internal/secrets"
	"github.com/synt0x-lab/triagex/internal/settings"
	"github.com/synt0x-lab/triagex/internal/user"
)

// Multi-factor authentication: a TOTP factor with recovery codes, a login
// challenge between the password and the code, the instance setting that requires a
// factor, and the operations on one's own factor and on other people's.

// Errors of the MFA operations.
var (
	// ErrInvalidCode is returned for a wrong, replayed or malformed code in an
	// operation on one's own factor. Like ErrInvalidCredentials for the current
	// password, it has counted as a failed login.
	ErrInvalidCode = errors.New("auth: invalid code")
	// ErrNotEnrolled is returned for operations that need a confirmed factor.
	ErrNotEnrolled = errors.New("auth: no second factor enrolled")
	// ErrNoPendingEnrollment is returned when confirming without a started (or with
	// an expired) enrollment.
	ErrNoPendingEnrollment = errors.New("auth: no pending enrollment")
	// ErrMFARequiredByPolicy is returned when removing a factor that the instance
	// setting requires.
	ErrMFARequiredByPolicy = errors.New("auth: the instance setting requires a second factor")
	// ErrCodeRequired is returned when an operation needs a code (or recovery code)
	// and got none, or got both.
	ErrCodeRequired = errors.New("auth: exactly one of code and recovery code is required")
)

// MFAPolicy is the instance setting that decides who must use a second factor.
type MFAPolicy string

// MFA policies.
const (
	// MFAOptional: everybody may enroll, nobody must.
	MFAOptional MFAPolicy = "optional"
	// MFARequiredForPrivileged: holders of a privileged role must enroll (default).
	MFARequiredForPrivileged MFAPolicy = "required_for_privileged"
	// MFARequiredForAll: every person must enroll.
	MFARequiredForAll MFAPolicy = "required_for_all"
)

// DefaultMFAPolicy applies when the setting was never stored.
const DefaultMFAPolicy = MFARequiredForPrivileged

// MFAPolicies lists the valid values.
var MFAPolicies = []MFAPolicy{MFAOptional, MFARequiredForPrivileged, MFARequiredForAll}

// SettingMFA is the key of the MFA setting in instance_settings.
const SettingMFA = "auth.mfa"

// ParseMFAPolicy validates a policy value.
func ParseMFAPolicy(s string) (MFAPolicy, error) {
	for _, p := range MFAPolicies {
		if string(p) == s {
			return p, nil
		}
	}
	return "", fmt.Errorf("auth: unknown MFA setting %q (use optional, required_for_privileged or required_for_all)", s)
}

// storedMFAPolicy interprets the stored setting; a missing or unreadable value is
// the default.
func storedMFAPolicy(s string) MFAPolicy {
	if p, err := ParseMFAPolicy(s); err == nil {
		return p
	}
	return DefaultMFAPolicy
}

// FactorTOTP is the only factor type so far; the tables allow more (WebAuthn).
const FactorTOTP = "totp"

const (
	// challengeLifetime bounds the time between password and code.
	challengeLifetime = 5 * time.Minute
	// challengeMaxAttempts wrong codes delete a challenge.
	challengeMaxAttempts = 5
	// pendingLifetime bounds the time between starting and confirming an enrollment.
	pendingLifetime = 10 * time.Minute
)

// Methods of a second factor, as recorded in the audit log.
const (
	methodTOTP         = "totp"
	methodRecoveryCode = "recovery_code"
)

// Proof is a second factor presented by a user: a TOTP code or a recovery code,
// exactly one of them.
type Proof struct {
	Code         string
	RecoveryCode string
}

func (p Proof) valid() bool { return (p.Code == "") != (p.RecoveryCode == "") }

// Challenge is the login step between a correct password and the second factor.
type Challenge struct {
	// Token is the secret for the challenge cookie; the database stores its hash.
	Token     string
	ExpiresAt time.Time
}

// LoginResult is the outcome of a correct password: a session, or a challenge when
// the user has a second factor.
type LoginResult struct {
	Session   Session
	Challenge Challenge
}

// MFARequired reports whether the login waits for the second factor.
func (r LoginResult) MFARequired() bool { return r.Challenge.Token != "" }

// issueChallenge answers a correct password of a user with a factor: no session,
// only a challenge. The account's failure counter stays as it is until
// the code is right, so that alternating password and code guesses cannot reset it.
func (s *Service) issueChallenge(ctx context.Context, acct user.Account, newHash string) (Challenge, error) {
	now := s.now()
	token, id := newSessionToken()
	ch := Challenge{Token: token, ExpiresAt: now.Add(challengeLifetime)}
	err := database.InTx(ctx, s.db, func(tx *sql.Tx) error {
		if newHash != "" {
			if err := user.NewMySQLStore(tx).RehashPassword(ctx, acct.ID, newHash); err != nil {
				return err
			}
		}
		q := db.New(tx)
		if _, err := q.DeleteUserMFAChallenges(ctx, acct.ID); err != nil {
			return fmt.Errorf("auth: deleting earlier challenges: %w", err)
		}
		if err := q.CreateMFAChallenge(ctx, db.CreateMFAChallengeParams{
			ID: id, UserID: acct.ID, CreatedAt: now, ExpiresAt: ch.ExpiresAt,
		}); err != nil {
			return fmt.Errorf("auth: creating challenge: %w", err)
		}
		return s.audit.Record(ctx, tx, audit.Event{
			Action:      audit.ActionMFAChallenge,
			Outcome:     audit.OutcomeSuccess,
			ActorUserID: acct.ID,
			ActorName:   acct.Username,
		})
	})
	if err != nil {
		return Challenge{}, err
	}
	return ch, nil
}

// mfaAttempt is the outcome of a code check inside a transaction that commits
// either way (failures must be counted).
type mfaAttempt struct {
	session Session
	failed  bool
}

// CompleteMFA finishes a login with the second factor: token is the challenge
// cookie. Every failure, whatever the reason (unknown or expired challenge, wrong
// or replayed code, locked or disabled account), returns ErrInvalidCredentials; a
// client that failed too often gets a *ThrottledError before anything happens.
// Wrong codes count for the account's lockout and the client's limit like wrong
// passwords; the fifth wrong code deletes the challenge.
func (s *Service) CompleteMFA(ctx context.Context, token string, proof Proof) (Session, error) {
	if err := s.checkClient(ctx, ""); err != nil {
		return Session{}, err
	}
	id, ok := sessionIDFromToken(token)
	if !ok || !proof.valid() {
		// Malformed input proves nothing and is not audited, but counts.
		return Session{}, s.mfaFailed(ctx)
	}
	var out mfaAttempt
	err := database.InTx(ctx, s.db, func(tx *sql.Tx) error {
		var err error
		out, err = s.completeMFA(ctx, tx, id, proof)
		return err
	})
	if err != nil {
		return Session{}, err
	}
	if out.failed {
		return Session{}, s.mfaFailed(ctx)
	}
	return out.session, nil
}

// mfaFailed counts a failed second step for the client and returns ErrInvalidCredentials.
func (s *Service) mfaFailed(ctx context.Context) error {
	if err := s.recordClientFailure(ctx); err != nil {
		return err
	}
	return ErrInvalidCredentials
}

func (s *Service) completeMFA(ctx context.Context, tx *sql.Tx, id []byte, proof Proof) (mfaAttempt, error) {
	q := db.New(tx)
	now := s.now()
	failed := mfaAttempt{failed: true}
	ch, err := q.LockMFAChallenge(ctx, id)
	if errors.Is(err, sql.ErrNoRows) {
		return failed, s.recordMFAFailure(ctx, tx, user.Account{}, "unknown_challenge", nil)
	}
	if err != nil {
		return mfaAttempt{}, fmt.Errorf("auth: reading challenge: %w", err)
	}
	acct, err := user.NewMySQLStore(tx).GetByID(ctx, ch.UserID)
	if err != nil {
		return mfaAttempt{}, err
	}
	drop := func(reason string) (mfaAttempt, error) {
		if err := q.DeleteMFAChallenge(ctx, id); err != nil {
			return mfaAttempt{}, fmt.Errorf("auth: deleting challenge: %w", err)
		}
		return failed, s.recordMFAFailure(ctx, tx, acct, reason, nil)
	}
	switch {
	case !now.Before(ch.ExpiresAt):
		return drop("expired_challenge")
	case acct.Disabled:
		return drop("disabled")
	case acct.LockedUntil.After(now):
		return drop("locked")
	}

	method, reason, err := s.checkProof(ctx, tx, acct.ID, proof, now)
	if err != nil {
		return mfaAttempt{}, err
	}
	if reason != "" {
		attempts := ch.Attempts + 1
		if attempts >= challengeMaxAttempts {
			err = q.DeleteMFAChallenge(ctx, id)
		} else {
			err = q.CountMFAChallengeAttempt(ctx, id)
		}
		if err != nil {
			return mfaAttempt{}, fmt.Errorf("auth: counting a wrong code: %w", err)
		}
		return failed, s.countFailure(ctx, tx, acct, audit.ActionMFAFailure,
			map[string]any{"reason": reason, "method": method, "challenge_attempts": attempts})
	}

	if err := q.DeleteMFAChallenge(ctx, id); err != nil {
		return mfaAttempt{}, fmt.Errorf("auth: deleting challenge: %w", err)
	}
	if err := user.NewMySQLStore(tx).RecordSuccessfulLogin(ctx, acct.ID, now); err != nil {
		return mfaAttempt{}, err
	}
	sess, err := s.createSession(ctx, tx, acct.User, now)
	if err != nil {
		return mfaAttempt{}, err
	}
	details := map[string]any{"mfa": method}
	if method == methodRecoveryCode {
		left, err := q.CountUnusedRecoveryCodes(ctx, acct.ID)
		if err != nil {
			return mfaAttempt{}, fmt.Errorf("auth: counting recovery codes: %w", err)
		}
		details["recovery_codes_left"] = left
	}
	err = s.audit.Record(ctx, tx, audit.Event{
		Action:      audit.ActionLogin,
		Outcome:     audit.OutcomeSuccess,
		ActorUserID: acct.ID,
		ActorName:   acct.Username,
		Details:     details,
	})
	return mfaAttempt{session: sess}, err
}

// recordMFAFailure audits a failed second step that is not counted for the account
// (unknown or expired challenge, locked or disabled account).
func (s *Service) recordMFAFailure(ctx context.Context, tx *sql.Tx, acct user.Account, reason string, extra map[string]any) error {
	details := map[string]any{"reason": reason}
	for k, v := range extra {
		details[k] = v
	}
	outcome := audit.OutcomeFailure
	if reason == "disabled" || reason == "locked" {
		outcome = audit.OutcomeDenied
	}
	return s.audit.Record(ctx, tx, audit.Event{
		Action:      audit.ActionMFAFailure,
		Outcome:     outcome,
		ActorUserID: acct.ID,
		ActorName:   acct.Username,
		Details:     details,
	})
}

// checkProof checks a second factor of userID within tx and consumes it: the TOTP
// step is recorded (later codes of it are replays), a recovery code is marked used.
// It returns the method and, for a rejected proof, the reason.
func (s *Service) checkProof(ctx context.Context, tx *sql.Tx, userID int64, proof Proof, now time.Time) (method, reason string, err error) {
	q := db.New(tx)
	if proof.RecoveryCode != "" {
		code, ok := normalizeRecoveryCode(proof.RecoveryCode)
		if !ok {
			return methodRecoveryCode, "malformed_recovery_code", nil
		}
		n, err := q.UseRecoveryCode(ctx, db.UseRecoveryCodeParams{
			Now: sql.NullTime{Time: now, Valid: true}, UserID: userID, CodeHash: recoveryCodeHash(code),
		})
		if err != nil {
			return "", "", fmt.Errorf("auth: using a recovery code: %w", err)
		}
		if n == 0 {
			return methodRecoveryCode, "wrong_recovery_code", nil
		}
		return methodRecoveryCode, "", nil
	}

	if s.secrets == nil {
		return "", "", secrets.ErrNoKeyRing
	}
	f, err := q.GetConfirmedFactor(ctx, db.GetConfirmedFactorParams{UserID: userID, Type: FactorTOTP})
	if errors.Is(err, sql.ErrNoRows) {
		// Reset by an administrator since the challenge was issued.
		return methodTOTP, "no_factor", nil
	}
	if err != nil {
		return "", "", fmt.Errorf("auth: reading the factor of user %d: %w", userID, err)
	}
	key, err := s.secrets.Open(secrets.PurposeTOTP, userID, secrets.Sealed{KeyID: f.KeyID, Data: f.SecretCiphertext})
	if err != nil {
		return "", "", fmt.Errorf("auth: decrypting the factor of user %d: %w", userID, err)
	}
	last := int64(-1)
	if f.LastUsedStep.Valid {
		last = f.LastUsedStep.Int64
	}
	step, ok := verifyTOTP(key, proof.Code, now, last)
	if !ok {
		if _, valid := verifyTOTP(key, proof.Code, now, -1); valid {
			return methodTOTP, "replayed_code", nil
		}
		return methodTOTP, "wrong_code", nil
	}
	n, err := q.RecordFactorUse(ctx, db.RecordFactorUseParams{
		Step: sql.NullInt64{Int64: step, Valid: true}, Now: sql.NullTime{Time: now, Valid: true},
		ID: f.ID, UserID: userID,
	})
	if err != nil {
		return "", "", fmt.Errorf("auth: recording the use of a code: %w", err)
	}
	if n == 0 {
		// Another request used this step first.
		return methodTOTP, "replayed_code", nil
	}
	return methodTOTP, "", nil
}

// MFAStatus describes the second factor of a user.
type MFAStatus struct {
	Enrolled bool
	// Since is when the factor was confirmed.
	Since      time.Time
	LastUsedAt time.Time
	// RecoveryCodesLeft counts the unused recovery codes.
	RecoveryCodesLeft int64
}

// MFAStatus returns the second factor of the logged-in user.
func (s *Service) MFAStatus(ctx context.Context, p Principal) (MFAStatus, error) {
	if !p.HasSession() {
		return MFAStatus{}, ErrNoSession
	}
	return s.mfaStatus(ctx, s.db, p.UserID)
}

func (s *Service) mfaStatus(ctx context.Context, conn db.DBTX, userID int64) (MFAStatus, error) {
	q := db.New(conn)
	f, err := q.GetConfirmedFactor(ctx, db.GetConfirmedFactorParams{UserID: userID, Type: FactorTOTP})
	if errors.Is(err, sql.ErrNoRows) {
		return MFAStatus{}, nil
	}
	if err != nil {
		return MFAStatus{}, fmt.Errorf("auth: reading the factor of user %d: %w", userID, err)
	}
	left, err := q.CountUnusedRecoveryCodes(ctx, userID)
	if err != nil {
		return MFAStatus{}, fmt.Errorf("auth: counting recovery codes: %w", err)
	}
	return MFAStatus{Enrolled: true, Since: f.ConfirmedAt.Time, LastUsedAt: f.LastUsedAt.Time, RecoveryCodesLeft: left}, nil
}

// Enrollment is a started TOTP enrollment: the secret for the authenticator app,
// shown once.
type Enrollment struct {
	// Secret is the key in unpadded base32, for manual entry.
	Secret string
	// URI is the otpauth URI for the QR code.
	URI       string
	ExpiresAt time.Time
}

// StartTOTP starts an enrollment of the logged-in user: a pending factor that the
// next ConfirmTOTP turns into the user's factor. It always needs the current
// password (a stolen session alone cannot attach an attacker's device); replacing a
// confirmed factor also needs a current code. A second call replaces the pending
// enrollment.
func (s *Service) StartTOTP(ctx context.Context, p Principal, password string, proof Proof) (Enrollment, error) {
	if !p.HasSession() {
		return Enrollment{}, ErrNoSession
	}
	if s.secrets == nil {
		return Enrollment{}, secrets.ErrNoKeyRing
	}
	acct, err := s.verifyOwnCredentials(ctx, p, password, proof, true)
	if err != nil {
		return Enrollment{}, err
	}
	key := newTOTPSecret()
	sealed, err := s.secrets.Seal(secrets.PurposeTOTP, acct.ID, key)
	if err != nil {
		return Enrollment{}, err
	}
	now := s.now()
	e := Enrollment{
		Secret:    totpEncoding.EncodeToString(key),
		URI:       totpURI(s.cfg.TOTPIssuer, acct.Username, key),
		ExpiresAt: now.Add(pendingLifetime),
	}
	err = database.InTx(ctx, s.db, func(tx *sql.Tx) error {
		q := db.New(tx)
		if err := q.DeletePendingFactors(ctx, acct.ID); err != nil {
			return fmt.Errorf("auth: discarding the pending enrollment: %w", err)
		}
		return q.CreatePendingFactor(ctx, db.CreatePendingFactorParams{
			UserID: acct.ID, Type: FactorTOTP, KeyID: sealed.KeyID, SecretCiphertext: sealed.Data,
			CreatedAt: now, PendingExpiresAt: sql.NullTime{Time: e.ExpiresAt, Valid: true},
		})
	})
	if err != nil {
		return Enrollment{}, err
	}
	return e, nil
}

// ConfirmTOTP confirms the pending enrollment of the logged-in user with a code
// from the new device. It replaces an existing factor, creates a new set of
// recovery codes (returned once) and ends all other sessions of the user, so that
// a session opened with the password alone does not survive the enrollment.
func (s *Service) ConfirmTOTP(ctx context.Context, p Principal, code string) ([]string, error) {
	if !p.HasSession() {
		return nil, ErrNoSession
	}
	if s.secrets == nil {
		return nil, secrets.ErrNoKeyRing
	}
	now := s.now()
	codes, hashes := newRecoveryCodes()
	err := database.InTx(ctx, s.db, func(tx *sql.Tx) error {
		// The user row serializes the factor changes of one user.
		acct, err := user.NewMySQLStore(tx).GetByIDForUpdate(ctx, p.UserID)
		if err != nil {
			return err
		}
		q := db.New(tx)
		pending, err := q.GetPendingFactor(ctx, db.GetPendingFactorParams{UserID: acct.ID, Type: FactorTOTP, Now: sql.NullTime{Time: now, Valid: true}})
		if errors.Is(err, sql.ErrNoRows) {
			return ErrNoPendingEnrollment
		}
		if err != nil {
			return fmt.Errorf("auth: reading the pending enrollment: %w", err)
		}
		key, err := s.secrets.Open(secrets.PurposeTOTP, acct.ID, secrets.Sealed{KeyID: pending.KeyID, Data: pending.SecretCiphertext})
		if err != nil {
			return fmt.Errorf("auth: decrypting the pending enrollment: %w", err)
		}
		// The secret was just shown to this session: a wrong code is a typo, not a
		// guess, and is not counted.
		step, ok := verifyTOTP(key, code, now, -1)
		if !ok {
			return ErrInvalidCode
		}
		replaced, err := q.DeleteConfirmedFactors(ctx, db.DeleteConfirmedFactorsParams{UserID: acct.ID, Type: FactorTOTP})
		if err != nil {
			return fmt.Errorf("auth: removing the old factor: %w", err)
		}
		if _, err := q.ConfirmFactor(ctx, db.ConfirmFactorParams{
			Now: sql.NullTime{Time: now, Valid: true}, Step: sql.NullInt64{Int64: step, Valid: true},
			ID: pending.ID, UserID: acct.ID,
		}); err != nil {
			return fmt.Errorf("auth: confirming the factor: %w", err)
		}
		if err := replaceRecoveryCodes(ctx, q, acct.ID, hashes, now); err != nil {
			return err
		}
		ended, err := q.DeleteUserSessionsExcept(ctx, db.DeleteUserSessionsExceptParams{UserID: acct.ID, ID: p.sessionID})
		if err != nil {
			return fmt.Errorf("auth: ending other sessions: %w", err)
		}
		if _, err := q.DeleteUserMFAChallenges(ctx, acct.ID); err != nil {
			return fmt.Errorf("auth: deleting challenges: %w", err)
		}
		return s.recordAccount(ctx, tx, acct.ID, audit.Event{
			Action:      audit.ActionMFAEnroll,
			Outcome:     audit.OutcomeSuccess,
			ActorUserID: acct.ID,
			ActorName:   acct.Username,
			TargetType:  audit.TargetTypeUser,
			TargetID:    strconv.FormatInt(acct.ID, 10),
			Details:     map[string]any{"type": FactorTOTP, "replaced": replaced > 0, "sessions_ended": ended},
		})
	})
	if err != nil {
		return nil, err
	}
	return codes, nil
}

// RegenerateRecoveryCodes replaces the recovery codes of the logged-in user; it needs
// the current password and a code. The new codes are returned once.
func (s *Service) RegenerateRecoveryCodes(ctx context.Context, p Principal, password string, proof Proof) ([]string, error) {
	if !p.HasSession() {
		return nil, ErrNoSession
	}
	if !p.mfaEnrolled {
		return nil, ErrNotEnrolled
	}
	acct, err := s.verifyOwnCredentials(ctx, p, password, proof, false)
	if err != nil {
		return nil, err
	}
	codes, hashes := newRecoveryCodes()
	err = database.InTx(ctx, s.db, func(tx *sql.Tx) error {
		if err := replaceRecoveryCodes(ctx, db.New(tx), acct.ID, hashes, s.now()); err != nil {
			return err
		}
		return s.recordAccount(ctx, tx, acct.ID, audit.Event{
			Action:      audit.ActionRecoveryCodesRegenerate,
			Outcome:     audit.OutcomeSuccess,
			ActorUserID: acct.ID,
			ActorName:   acct.Username,
			TargetType:  audit.TargetTypeUser,
			TargetID:    strconv.FormatInt(acct.ID, 10),
		})
	})
	if err != nil {
		return nil, err
	}
	return codes, nil
}

// RemoveMFA removes the factor and the recovery codes of the logged-in user; it
// needs the current password and a code, and is refused while the instance setting
// requires a factor for the user.
func (s *Service) RemoveMFA(ctx context.Context, p Principal, password string, proof Proof) error {
	switch {
	case !p.HasSession():
		return ErrNoSession
	case !p.mfaEnrolled:
		return ErrNotEnrolled
	case p.mfaRequired:
		return ErrMFARequiredByPolicy
	}
	acct, err := s.verifyOwnCredentials(ctx, p, password, proof, false)
	if err != nil {
		return err
	}
	return database.InTx(ctx, s.db, func(tx *sql.Tx) error {
		q := db.New(tx)
		if _, err := q.DeleteUserFactors(ctx, acct.ID); err != nil {
			return fmt.Errorf("auth: removing factors: %w", err)
		}
		if _, err := q.DeleteRecoveryCodes(ctx, acct.ID); err != nil {
			return fmt.Errorf("auth: removing recovery codes: %w", err)
		}
		return s.recordAccount(ctx, tx, acct.ID, audit.Event{
			Action:      audit.ActionMFARemove,
			Outcome:     audit.OutcomeSuccess,
			ActorUserID: acct.ID,
			ActorName:   acct.Username,
			TargetType:  audit.TargetTypeUser,
			TargetID:    strconv.FormatInt(acct.ID, 10),
			Details:     map[string]any{"type": FactorTOTP},
		})
	})
}

// verifyOwnCredentials checks the current password of the logged-in user and, when
// the user has a factor, a code (a proof is optional for a user without a factor
// only when optionalProof is set). Wrong values count as failed logins for the
// account and the client: a stolen session must not allow
// guessing. It returns ErrInvalidCredentials for the password, ErrInvalidCode for
// the code and ErrCodeRequired when a needed proof is missing.
func (s *Service) verifyOwnCredentials(ctx context.Context, p Principal, password string, proof Proof, optionalProof bool) (user.Account, error) {
	acct, err := user.NewMySQLStore(s.db).GetByID(ctx, p.UserID)
	if err != nil {
		return user.Account{}, err
	}
	needProof := acct.MFAEnrolled || !optionalProof
	if needProof && !proof.valid() {
		return user.Account{}, ErrCodeRequired
	}
	if err := s.checkClient(ctx, acct.Username); err != nil {
		return user.Account{}, err
	}
	if !acct.HasPassword {
		return user.Account{}, ErrInvalidCredentials
	}
	ok, _, err := s.hasher.Verify(ctx, password, acct.PasswordHash)
	if err != nil {
		return user.Account{}, fmt.Errorf("auth: verifying password of user %d: %w", acct.ID, err)
	}
	if !ok {
		if err := s.registerFailedPassword(ctx, acct, audit.ActionMFAFailure); err != nil {
			return user.Account{}, err
		}
		if err := s.recordClientFailure(ctx); err != nil {
			return user.Account{}, err
		}
		return user.Account{}, ErrInvalidCredentials
	}
	if !acct.MFAEnrolled {
		return acct, nil
	}
	var reason string
	err = database.InTx(ctx, s.db, func(tx *sql.Tx) error {
		var method string
		method, reason, err = s.checkProof(ctx, tx, acct.ID, proof, s.now())
		if err != nil || reason == "" {
			return err
		}
		return s.countFailure(ctx, tx, acct, audit.ActionMFAFailure, map[string]any{"reason": reason, "method": method})
	})
	if err != nil {
		return user.Account{}, err
	}
	if reason != "" {
		if err := s.recordClientFailure(ctx); err != nil {
			return user.Account{}, err
		}
		return user.Account{}, ErrInvalidCode
	}
	return acct, nil
}

// replaceRecoveryCodes deletes the recovery codes of a user and stores new hashes.
func replaceRecoveryCodes(ctx context.Context, q *db.Queries, userID int64, hashes [][]byte, now time.Time) error {
	if _, err := q.DeleteRecoveryCodes(ctx, userID); err != nil {
		return fmt.Errorf("auth: removing recovery codes: %w", err)
	}
	for _, h := range hashes {
		if err := q.CreateRecoveryCode(ctx, db.CreateRecoveryCodeParams{UserID: userID, CodeHash: h, CreatedAt: now}); err != nil {
			return fmt.Errorf("auth: storing a recovery code: %w", err)
		}
	}
	return nil
}

// MFAReset is the result of ResetMFA.
type MFAReset struct {
	Username      string
	HadFactor     bool
	SessionsEnded int64
}

// ResetMFA deletes the factors, pending enrollment, recovery codes and login
// challenges of a person and ends their sessions. It does not authorize the caller:
// the administration API (package access) checks user.manage first, the CLI runs
// with host access. It returns ErrServiceAccount for service accounts.
func (s *Service) ResetMFA(ctx context.Context, userID int64) (MFAReset, error) {
	var out MFAReset
	err := database.InTx(ctx, s.db, func(tx *sql.Tx) error {
		acct, err := user.NewMySQLStore(tx).GetByIDForUpdate(ctx, userID)
		if err != nil {
			return err
		}
		if acct.IsService() {
			return ErrServiceAccount
		}
		q := db.New(tx)
		if _, err := q.DeleteUserFactors(ctx, acct.ID); err != nil {
			return fmt.Errorf("auth: removing factors: %w", err)
		}
		if _, err := q.DeleteRecoveryCodes(ctx, acct.ID); err != nil {
			return fmt.Errorf("auth: removing recovery codes: %w", err)
		}
		if _, err := q.DeleteUserMFAChallenges(ctx, acct.ID); err != nil {
			return fmt.Errorf("auth: removing challenges: %w", err)
		}
		ended, err := EndSessions(ctx, tx, acct.ID)
		if err != nil {
			return err
		}
		out = MFAReset{Username: acct.Username, HadFactor: acct.MFAEnrolled, SessionsEnded: ended}
		actorID, actorName := actor(ctx)
		return s.recordAccount(ctx, tx, acct.ID, audit.Event{
			Action:      audit.ActionUserMFAReset,
			Outcome:     audit.OutcomeSuccess,
			ActorUserID: actorID,
			ActorName:   actorName,
			TargetType:  audit.TargetTypeUser,
			TargetID:    strconv.FormatInt(acct.ID, 10),
			Details:     map[string]any{"username": acct.Username, "had_factor": acct.MFAEnrolled, "sessions_ended": ended},
		})
	})
	return out, err
}

// ResetMFAByUsername is ResetMFA for the CLI.
func (s *Service) ResetMFAByUsername(ctx context.Context, username string) (MFAReset, error) {
	acct, err := user.NewMySQLStore(s.db).GetByUsername(ctx, user.NormalizeUsername(username))
	if err != nil {
		return MFAReset{}, err
	}
	return s.ResetMFA(ctx, acct.ID)
}

// MFAPolicy returns the instance's MFA setting.
func (s *Service) MFAPolicy(ctx context.Context) (MFAPolicy, error) {
	return mfaPolicy(ctx, s.db)
}

func mfaPolicy(ctx context.Context, conn db.DBTX) (MFAPolicy, error) {
	v, err := settings.NewMySQLStore(conn).Get(ctx, SettingMFA)
	if errors.Is(err, settings.ErrNotFound) {
		return DefaultMFAPolicy, nil
	}
	if err != nil {
		return "", err
	}
	var str string
	if err := json.Unmarshal(v, &str); err != nil {
		return DefaultMFAPolicy, nil //nolint:nilerr // an unreadable value means the default, like a missing one
	}
	return storedMFAPolicy(str), nil
}

// SetMFAPolicy changes the instance's MFA setting and audits the change. It does
// not authorize the caller (see ResetMFA). It reports whether the value changed.
func (s *Service) SetMFAPolicy(ctx context.Context, policy MFAPolicy) (bool, error) {
	if _, err := ParseMFAPolicy(string(policy)); err != nil {
		return false, err
	}
	changed := false
	err := database.InTx(ctx, s.db, func(tx *sql.Tx) error {
		store := settings.NewMySQLStore(tx)
		old := DefaultMFAPolicy
		v, err := store.GetForUpdate(ctx, SettingMFA)
		switch {
		case errors.Is(err, settings.ErrNotFound):
		case err != nil:
			return err
		default:
			var str string
			if json.Unmarshal(v, &str) == nil {
				old = storedMFAPolicy(str)
			}
		}
		value, err := json.Marshal(string(policy))
		if err != nil {
			return err
		}
		if err := store.Set(ctx, SettingMFA, value); err != nil {
			return err
		}
		if old == policy {
			return nil
		}
		changed = true
		actorID, actorName := actor(ctx)
		return s.audit.Record(ctx, tx, audit.Event{
			Action:      audit.ActionSettingsAuthUpdate,
			Outcome:     audit.OutcomeSuccess,
			ActorUserID: actorID,
			ActorName:   actorName,
			Details:     map[string]any{"changes": map[string]any{"mfa": map[string]any{"from": old, "to": policy}}},
		})
	})
	return changed, err
}

// DeleteExpiredMFA removes expired login challenges, enrollments that were never
// confirmed and SSO logins that were never finished, and returns how many
// rows were removed.
func (s *Service) DeleteExpiredMFA(ctx context.Context) (int64, error) {
	now := s.now()
	q := db.New(s.db)
	n, err := q.DeleteExpiredMFAChallenges(ctx, now)
	if err != nil {
		return 0, fmt.Errorf("auth: deleting expired challenges: %w", err)
	}
	m, err := q.DeleteExpiredPendingFactors(ctx, sql.NullTime{Time: now, Valid: true})
	if err != nil {
		return n, fmt.Errorf("auth: deleting expired enrollments: %w", err)
	}
	o, err := q.DeleteExpiredOIDCLogins(ctx, now)
	if err != nil {
		return n + m, fmt.Errorf("auth: deleting expired SSO logins: %w", err)
	}
	return n + m + o, nil
}

// rotateBatch is the number of factors read per query by RotateSecrets.
const rotateBatch = 500

// RotateSecrets re-encrypts every stored factor secret that was not sealed with the
// newest key of ring (triagex secrets rotate). Afterwards the older keys can be
// removed from the key ring file. It returns how many secrets it re-encrypted and
// how many it checked.
func RotateSecrets(ctx context.Context, conn *sql.DB, ring *secrets.Ring) (rotated, checked int, err error) {
	q := db.New(conn)
	var after int64
	for {
		rows, err := q.ListFactorSecrets(ctx, db.ListFactorSecretsParams{ID: after, Limit: rotateBatch})
		if err != nil {
			return rotated, checked, fmt.Errorf("auth: listing factor secrets: %w", err)
		}
		if len(rows) == 0 {
			return rotated, checked, nil
		}
		for _, r := range rows {
			after = r.ID
			checked++
			old := secrets.Sealed{KeyID: r.KeyID, Data: r.SecretCiphertext}
			if !ring.NeedsRotation(old) {
				continue
			}
			plain, err := ring.Open(secrets.PurposeTOTP, r.UserID, old)
			if err != nil {
				return rotated, checked, fmt.Errorf("auth: factor %d of user %d: %w", r.ID, r.UserID, err)
			}
			sealed, err := ring.Seal(secrets.PurposeTOTP, r.UserID, plain)
			if err != nil {
				return rotated, checked, err
			}
			n, err := q.ReplaceFactorSecret(ctx, db.ReplaceFactorSecretParams{
				KeyID: sealed.KeyID, SecretCiphertext: sealed.Data, ID: r.ID, UserID: r.UserID, OldKeyID: r.KeyID,
			})
			if err != nil {
				return rotated, checked, fmt.Errorf("auth: storing factor %d: %w", r.ID, err)
			}
			// 0: the factor was deleted or replaced meanwhile; its successor uses
			// the newest key already.
			rotated += int(n)
		}
	}
}
