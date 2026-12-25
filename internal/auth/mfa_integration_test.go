//go:build integration

package auth_test

import (
	"crypto/hmac"
	"crypto/sha1"
	"encoding/base32"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"strings"
	"testing"
	"time"

	"github.com/synt0x-lab/triagex/internal/audit"
	"github.com/synt0x-lab/triagex/internal/auth"
	"github.com/synt0x-lab/triagex/internal/config"
	"github.com/synt0x-lab/triagex/internal/secrets"
	"github.com/synt0x-lab/triagex/internal/user"
)

// appCode computes the code an authenticator app shows for secret at t (RFC 6238,
// written independently of the implementation under test).
func appCode(t *testing.T, secret string, at time.Time) string {
	t.Helper()
	key, err := base32.StdEncoding.WithPadding(base32.NoPadding).DecodeString(secret)
	if err != nil {
		t.Fatal(err)
	}
	var msg [8]byte
	binary.BigEndian.PutUint64(msg[:], uint64(at.Unix()/30))
	mac := hmac.New(sha1.New, key)
	mac.Write(msg[:])
	sum := mac.Sum(nil)
	off := sum[len(sum)-1] & 0x0f
	return fmt.Sprintf("%06d", (binary.BigEndian.Uint32(sum[off:])&0x7fffffff)%1_000_000)
}

// details decodes the details of an audit event.
func details(t *testing.T, ev audit.Entry) map[string]any {
	t.Helper()
	var d map[string]any
	if err := json.Unmarshal(ev.Details, &d); err != nil {
		t.Fatalf("details %s: %v", ev.Details, err)
	}
	return d
}

// session logs in testUser before they have a factor and returns the session.
func (e *env) session(t *testing.T) auth.Session {
	t.Helper()
	res, err := e.svc.Login(e.ctx, testUser, password)
	if err != nil || res.MFARequired() {
		t.Fatalf("Login(%s) = %+v, %v", testUser, res, err)
	}
	return res.Session
}

// principal reads the session of token like a request would.
func (e *env) principal(t *testing.T, token string) auth.Principal {
	t.Helper()
	p, err := e.svc.Authenticate(e.ctx, token)
	if err != nil {
		t.Fatalf("Authenticate() error = %v", err)
	}
	return p
}

// testUser is the account the MFA tests enroll and log in.
const testUser = "alice"

// enroll sets up a TOTP factor for testUser and returns its secret, the recovery
// codes and the session used for it. The confirming code uses the current step.
func (e *env) enroll(t *testing.T) (string, []string, auth.Session) {
	t.Helper()
	sess := e.session(t)
	en, err := e.svc.StartTOTP(e.ctx, e.principal(t, sess.Token), password, auth.Proof{})
	if err != nil {
		t.Fatalf("StartTOTP() error = %v", err)
	}
	codes, err := e.svc.ConfirmTOTP(e.ctx, e.principal(t, sess.Token), appCode(t, en.Secret, e.clock.Now()))
	if err != nil {
		t.Fatalf("ConfirmTOTP() error = %v", err)
	}
	return en.Secret, codes, sess
}

// challenge logs in testUser (who has a factor) and returns the challenge token.
func (e *env) challenge(t *testing.T) string {
	t.Helper()
	res, err := e.svc.Login(e.ctx, testUser, password)
	if err != nil || !res.MFARequired() || res.Session.Token != "" {
		t.Fatalf("Login(%s) = %+v, %v; want a challenge and no session", testUser, res, err)
	}
	return res.Challenge.Token
}

func (e *env) count(t *testing.T, query string, args ...any) int {
	t.Helper()
	var n int
	if err := e.db.QueryRowContext(e.ctx, query, args...).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}

// account reads testUser's account.
func (e *env) account(t *testing.T) user.Account {
	t.Helper()
	a, err := user.NewMySQLStore(e.db).GetByUsername(e.ctx, testUser)
	if err != nil {
		t.Fatal(err)
	}
	return a
}

func TestMFALogin(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	alice := e.createAlice(t)
	secret, _, _ := e.enroll(t)

	// The secret is stored encrypted, bound to alice.
	var stored []byte
	if err := e.db.QueryRowContext(e.ctx, "SELECT secret_ciphertext FROM user_mfa_factors WHERE user_id = ?", alice.ID).Scan(&stored); err != nil {
		t.Fatal(err)
	}
	key, _ := base32.StdEncoding.WithPadding(base32.NoPadding).DecodeString(secret)
	if strings.Contains(string(stored), string(key)) {
		t.Fatal("the TOTP key is stored in plain text")
	}

	sessions := e.count(t, "SELECT COUNT(*) FROM sessions WHERE user_id = ?", alice.ID)
	token := e.challenge(t)
	if got := e.count(t, "SELECT COUNT(*) FROM sessions WHERE user_id = ?", alice.ID); got != sessions {
		t.Fatalf("the password alone created a session (%d → %d)", sessions, got)
	}
	if ev := e.lastEvent(t); ev.Action != audit.ActionMFAChallenge || ev.ActorUserID != alice.ID {
		t.Errorf("audit = %+v, want auth.mfa_challenge", ev)
	}

	// The code that confirmed the enrollment is used: same step, a replay.
	if _, err := e.svc.CompleteMFA(e.ctx, token, auth.Proof{Code: appCode(t, secret, e.clock.Now())}); !errors.Is(err, auth.ErrInvalidCredentials) {
		t.Fatalf("CompleteMFA(replayed code) error = %v", err)
	}
	if ev := e.lastEvent(t); ev.Action != audit.ActionMFAFailure || details(t, ev)["reason"] != "replayed_code" {
		t.Errorf("audit = %+v, want auth.mfa_failure replayed_code", ev)
	}
	if got := e.account(t).FailedLogins; got != 1 {
		t.Errorf("failed_logins = %d, want 1: a wrong code counts like a wrong password", got)
	}

	e.clock.Advance(30 * time.Second)
	code := appCode(t, secret, e.clock.Now())
	sess, err := e.svc.CompleteMFA(e.ctx, token, auth.Proof{Code: code})
	if err != nil || sess.Token == "" || sess.Principal.UserID != alice.ID {
		t.Fatalf("CompleteMFA() = %+v, %v", sess, err)
	}
	if ev := e.lastEvent(t); ev.Action != audit.ActionLogin || details(t, ev)["mfa"] != "totp" {
		t.Errorf("audit = %+v, want auth.login with mfa totp", ev)
	}
	if got := e.account(t).FailedLogins; got != 0 {
		t.Errorf("failed_logins = %d after a login, want 0", got)
	}
	if p := e.principal(t, sess.Token); !p.MFAEnrolled() {
		t.Error("the session does not report the factor")
	}
	// The challenge is used up.
	if _, err := e.svc.CompleteMFA(e.ctx, token, auth.Proof{Code: code}); !errors.Is(err, auth.ErrInvalidCredentials) {
		t.Errorf("second CompleteMFA with the same challenge error = %v", err)
	}
	// A new challenge does not accept the code of the step just used.
	if _, err := e.svc.CompleteMFA(e.ctx, e.challenge(t), auth.Proof{Code: code}); !errors.Is(err, auth.ErrInvalidCredentials) {
		t.Errorf("CompleteMFA(code of the used step) error = %v", err)
	}
	// The challenge token is no session.
	if _, err := e.svc.Authenticate(e.ctx, e.challenge(t)); !errors.Is(err, auth.ErrUnauthenticated) {
		t.Errorf("Authenticate(challenge token) error = %v", err)
	}
}

func TestMFAChallengeLimits(t *testing.T) {
	t.Parallel()
	e := newEnvWith(t, func(c *config.AuthConfig, _ *auth.Options) { c.LoginMaxFailures = 100 })
	e.createAlice(t)
	secret, _, _ := e.enroll(t)
	e.clock.Advance(30 * time.Second)

	// The fifth wrong code ends the challenge: the right code no longer helps.
	token := e.challenge(t)
	for i := range 5 {
		if _, err := e.svc.CompleteMFA(e.ctx, token, auth.Proof{Code: fmt.Sprintf("00000%d", i)}); !errors.Is(err, auth.ErrInvalidCredentials) {
			t.Fatalf("wrong code %d: %v", i, err)
		}
	}
	if _, err := e.svc.CompleteMFA(e.ctx, token, auth.Proof{Code: appCode(t, secret, e.clock.Now())}); !errors.Is(err, auth.ErrInvalidCredentials) {
		t.Fatalf("CompleteMFA after five wrong codes error = %v", err)
	}

	// An expired challenge.
	token = e.challenge(t)
	e.clock.Advance(5*time.Minute + time.Second)
	if _, err := e.svc.CompleteMFA(e.ctx, token, auth.Proof{Code: appCode(t, secret, e.clock.Now())}); !errors.Is(err, auth.ErrInvalidCredentials) {
		t.Fatalf("CompleteMFA(expired) error = %v", err)
	}
	if ev := e.lastEvent(t); details(t, ev)["reason"] != "expired_challenge" {
		t.Errorf("audit = %+v, want expired_challenge", ev)
	}

	// A new login replaces an earlier challenge.
	first := e.challenge(t)
	second := e.challenge(t)
	if _, err := e.svc.CompleteMFA(e.ctx, first, auth.Proof{Code: appCode(t, secret, e.clock.Now())}); !errors.Is(err, auth.ErrInvalidCredentials) {
		t.Errorf("CompleteMFA(replaced challenge) error = %v", err)
	}
	if _, err := e.svc.CompleteMFA(e.ctx, second, auth.Proof{Code: appCode(t, secret, e.clock.Now())}); err != nil {
		t.Errorf("CompleteMFA(latest challenge) error = %v", err)
	}
	// Malformed and unknown tokens.
	for _, tok := range []string{"", "garbage", strings.Repeat("A", 43)} {
		if _, err := e.svc.CompleteMFA(e.ctx, tok, auth.Proof{Code: "123456"}); !errors.Is(err, auth.ErrInvalidCredentials) {
			t.Errorf("CompleteMFA(%q) error = %v", tok, err)
		}
	}
}

// TestMFACodeFailuresLockTheAccount: wrong codes count towards the exponential
// lockout, and a correct password does not reset the counter, so guesses cannot be
// spread over many challenges.
func TestMFACodeFailuresLockTheAccount(t *testing.T) {
	t.Parallel()
	e := newEnvWith(t, func(c *config.AuthConfig, _ *auth.Options) { c.LoginMaxFailures = 3 })
	e.createAlice(t)
	secret, _, _ := e.enroll(t)
	e.clock.Advance(30 * time.Second)
	for range 3 {
		token := e.challenge(t) // a fresh challenge every time
		if _, err := e.svc.CompleteMFA(e.ctx, token, auth.Proof{Code: "000000"}); !errors.Is(err, auth.ErrInvalidCredentials) {
			t.Fatal(err)
		}
	}
	acct := e.account(t)
	if acct.FailedLogins != 3 || !acct.LockedUntil.After(e.clock.Now()) {
		t.Fatalf("failed_logins = %d, locked until %v; want 3 and locked", acct.FailedLogins, acct.LockedUntil)
	}
	// Locked: neither the password nor the right code gets in.
	if _, err := e.svc.Login(e.ctx, "alice", password); !errors.Is(err, auth.ErrInvalidCredentials) {
		t.Errorf("Login(locked) error = %v", err)
	}
	e.clock.Advance(2 * time.Hour)
	token := e.challenge(t)
	if _, err := e.svc.CompleteMFA(e.ctx, token, auth.Proof{Code: appCode(t, secret, e.clock.Now())}); err != nil {
		t.Errorf("CompleteMFA after the lockout error = %v", err)
	}
}

func TestMFARecoveryCodes(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	e.createAlice(t)
	_, codes, _ := e.enroll(t)
	if len(codes) != 10 {
		t.Fatalf("got %d recovery codes", len(codes))
	}
	// Case, spaces and hyphens do not matter.
	typed := strings.ToLower(strings.ReplaceAll(codes[0], "-", " "))
	sess, err := e.svc.CompleteMFA(e.ctx, e.challenge(t), auth.Proof{RecoveryCode: typed})
	if err != nil {
		t.Fatalf("CompleteMFA(recovery code) error = %v", err)
	}
	if ev := e.lastEvent(t); details(t, ev)["mfa"] != "recovery_code" || details(t, ev)["recovery_codes_left"] != float64(9) {
		t.Errorf("audit = %+v, want mfa recovery_code with 9 left", ev)
	}
	// Each code works once.
	if _, err := e.svc.CompleteMFA(e.ctx, e.challenge(t), auth.Proof{RecoveryCode: codes[0]}); !errors.Is(err, auth.ErrInvalidCredentials) {
		t.Errorf("CompleteMFA(used recovery code) error = %v", err)
	}
	st, err := e.svc.MFAStatus(e.ctx, e.principal(t, sess.Token))
	if err != nil || !st.Enrolled || st.RecoveryCodesLeft != 9 {
		t.Errorf("MFAStatus() = %+v, %v", st, err)
	}

	// A new set needs the password and a code; the old codes stop working.
	p := e.principal(t, sess.Token)
	if _, err := e.svc.RegenerateRecoveryCodes(e.ctx, p, password, auth.Proof{}); !errors.Is(err, auth.ErrCodeRequired) {
		t.Errorf("RegenerateRecoveryCodes(no code) error = %v", err)
	}
	if _, err := e.svc.RegenerateRecoveryCodes(e.ctx, p, password, auth.Proof{RecoveryCode: "AAAA-AAAA-AAAA-AAAA"}); !errors.Is(err, auth.ErrInvalidCode) {
		t.Errorf("RegenerateRecoveryCodes(wrong code) error = %v", err)
	}
	fresh, err := e.svc.RegenerateRecoveryCodes(e.ctx, p, password, auth.Proof{RecoveryCode: codes[1]})
	if err != nil || len(fresh) != 10 {
		t.Fatalf("RegenerateRecoveryCodes() = %v, %v", fresh, err)
	}
	if _, err := e.svc.CompleteMFA(e.ctx, e.challenge(t), auth.Proof{RecoveryCode: codes[2]}); !errors.Is(err, auth.ErrInvalidCredentials) {
		t.Errorf("an old recovery code still works: %v", err)
	}
	if _, err := e.svc.CompleteMFA(e.ctx, e.challenge(t), auth.Proof{RecoveryCode: fresh[0]}); err != nil {
		t.Errorf("a new recovery code does not work: %v", err)
	}
}

func TestMFAEnrollment(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	alice := e.createAlice(t)
	other := e.session(t)
	sess := e.session(t)
	p := e.principal(t, sess.Token)

	// Starting needs the current password; a wrong one counts.
	if _, err := e.svc.StartTOTP(e.ctx, p, "wrong password", auth.Proof{}); !errors.Is(err, auth.ErrInvalidCredentials) {
		t.Fatalf("StartTOTP(wrong password) error = %v", err)
	}
	if got := e.account(t).FailedLogins; got != 1 {
		t.Errorf("failed_logins = %d, want 1", got)
	}
	if _, err := e.svc.ConfirmTOTP(e.ctx, p, "123456"); !errors.Is(err, auth.ErrNoPendingEnrollment) {
		t.Errorf("ConfirmTOTP(not started) error = %v", err)
	}
	en, err := e.svc.StartTOTP(e.ctx, p, password, auth.Proof{})
	if err != nil || !strings.HasPrefix(en.URI, "otpauth://totp/TriageX:alice?") || !strings.Contains(en.URI, "secret="+en.Secret) {
		t.Fatalf("StartTOTP() = %+v, %v", en, err)
	}
	// A second start replaces the pending key.
	en2, err := e.svc.StartTOTP(e.ctx, p, password, auth.Proof{})
	if err != nil || en2.Secret == en.Secret {
		t.Fatalf("second StartTOTP() = %+v, %v", en2, err)
	}
	if _, err := e.svc.ConfirmTOTP(e.ctx, p, appCode(t, en.Secret, e.clock.Now())); !errors.Is(err, auth.ErrInvalidCode) {
		t.Errorf("ConfirmTOTP(code of the replaced key) error = %v", err)
	}
	// An expired enrollment.
	e.clock.Advance(11 * time.Minute)
	if _, err := e.svc.ConfirmTOTP(e.ctx, e.principal(t, sess.Token), appCode(t, en2.Secret, e.clock.Now())); !errors.Is(err, auth.ErrNoPendingEnrollment) {
		t.Errorf("ConfirmTOTP(expired) error = %v", err)
	}
	if n, err := e.svc.DeleteExpiredMFA(e.ctx); err != nil || n != 1 {
		t.Errorf("DeleteExpiredMFA() = %d, %v; want the expired enrollment", n, err)
	}

	other = e.session(t) // the sessions above idled out with the clock
	sess = e.session(t)
	en3, err := e.svc.StartTOTP(e.ctx, e.principal(t, sess.Token), password, auth.Proof{})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := e.svc.ConfirmTOTP(e.ctx, e.principal(t, sess.Token), appCode(t, en3.Secret, e.clock.Now())); err != nil {
		t.Fatalf("ConfirmTOTP() error = %v", err)
	}
	ev := e.lastEvent(t)
	// Three: the two idled-out sessions are still stored, and other.
	if ev.Action != audit.ActionMFAEnroll || details(t, ev)["replaced"] != false || details(t, ev)["sessions_ended"] != float64(3) || ev.ClientIP != "192.0.2.10" {
		t.Errorf("audit = %+v, want auth.mfa_enroll, not replaced, three sessions ended, with the client address", ev)
	}
	// The enrollment ends every other session: one opened with the password alone
	// (maybe by somebody else) does not survive it.
	if _, err := e.svc.Authenticate(e.ctx, other.Token); !errors.Is(err, auth.ErrUnauthenticated) {
		t.Errorf("other session survived the enrollment: %v", err)
	}
	if _, err := e.svc.Authenticate(e.ctx, sess.Token); err != nil {
		t.Errorf("the enrolling session ended: %v", err)
	}

	// Replacing needs a code of the current factor.
	p = e.principal(t, sess.Token)
	if _, err := e.svc.StartTOTP(e.ctx, p, password, auth.Proof{}); !errors.Is(err, auth.ErrCodeRequired) {
		t.Errorf("StartTOTP(replace without code) error = %v", err)
	}
	e.clock.Advance(30 * time.Second)
	en4, err := e.svc.StartTOTP(e.ctx, p, password, auth.Proof{Code: appCode(t, en3.Secret, e.clock.Now())})
	if err != nil {
		t.Fatalf("StartTOTP(replace) error = %v", err)
	}
	e.clock.Advance(30 * time.Second)
	if _, err := e.svc.ConfirmTOTP(e.ctx, p, appCode(t, en4.Secret, e.clock.Now())); err != nil {
		t.Fatalf("ConfirmTOTP(replace) error = %v", err)
	}
	if ev := e.lastEvent(t); details(t, ev)["replaced"] != true {
		t.Errorf("audit = %+v, want replaced", ev)
	}
	if n := e.count(t, "SELECT COUNT(*) FROM user_mfa_factors WHERE user_id = ?", alice.ID); n != 1 {
		t.Errorf("%d factors, want 1", n)
	}
	// The old key no longer works.
	e.clock.Advance(30 * time.Second)
	if _, err := e.svc.CompleteMFA(e.ctx, e.challenge(t), auth.Proof{Code: appCode(t, en3.Secret, e.clock.Now())}); !errors.Is(err, auth.ErrInvalidCredentials) {
		t.Errorf("the replaced key still works: %v", err)
	}
}

func TestMFARemoveAndReset(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	alice := e.createAlice(t)
	secret, codes, sess := e.enroll(t)
	e.clock.Advance(30 * time.Second)

	// While the setting requires a factor for alice, she cannot remove it.
	p := e.principal(t, sess.Token).ResolveMFA(true)
	if !p.MFARequired() || p.Restriction() != auth.RestrictionNone {
		t.Fatalf("resolved principal: required %v, restriction %q", p.MFARequired(), p.Restriction())
	}
	if err := e.svc.RemoveMFA(e.ctx, p, password, auth.Proof{Code: appCode(t, secret, e.clock.Now())}); !errors.Is(err, auth.ErrMFARequiredByPolicy) {
		t.Errorf("RemoveMFA(required) error = %v", err)
	}
	p = e.principal(t, sess.Token).ResolveMFA(false)
	if err := e.svc.RemoveMFA(e.ctx, p, password, auth.Proof{RecoveryCode: codes[0]}); err != nil {
		t.Fatalf("RemoveMFA() error = %v", err)
	}
	if ev := e.lastEvent(t); ev.Action != audit.ActionMFARemove {
		t.Errorf("audit = %+v", ev)
	}
	if n := e.count(t, "SELECT COUNT(*) FROM user_recovery_codes WHERE user_id = ?", alice.ID); n != 0 {
		t.Errorf("%d recovery codes left", n)
	}
	// The password alone logs in again; the user is restricted to enrolling when
	// the setting requires a factor.
	again := e.session(t)
	if r := e.principal(t, again.Token).ResolveMFA(true).Restriction(); r != auth.RestrictionMFAEnrollment {
		t.Errorf("restriction = %q, want mfa_enrollment", r)
	}

	// An administrator reset (or the CLI) deletes the factor and ends the sessions.
	e.enroll(t)
	r, err := e.svc.ResetMFA(e.ctx, alice.ID)
	if err != nil || !r.HadFactor || r.SessionsEnded == 0 {
		t.Fatalf("ResetMFA() = %+v, %v", r, err)
	}
	if ev := e.lastEvent(t); ev.Action != audit.ActionUserMFAReset || ev.ActorName != "system" || ev.TargetID != fmt.Sprint(alice.ID) {
		t.Errorf("audit = %+v", ev)
	}
	if n := e.count(t, "SELECT COUNT(*) FROM sessions WHERE user_id = ?", alice.ID); n != 0 {
		t.Errorf("%d sessions survived the reset", n)
	}
	e.session(t)
	if _, err := e.svc.ResetMFAByUsername(e.ctx, "nobody"); !errors.Is(err, user.ErrNotFound) {
		t.Errorf("ResetMFAByUsername(unknown) error = %v", err)
	}
}

func TestForcedPasswordChange(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	e.createAlice(t)
	if err := e.svc.SetPassword(e.ctx, "alice", "temporary passphrase 1", true); err != nil {
		t.Fatal(err)
	}
	if ev := e.lastEvent(t); details(t, ev)["must_change"] != true {
		t.Errorf("audit = %+v, want must_change", ev)
	}
	res, err := e.svc.Login(e.ctx, "alice", "temporary passphrase 1")
	if err != nil {
		t.Fatal(err)
	}
	p := e.principal(t, res.Session.Token).ResolveMFA(false)
	if p.Restriction() != auth.RestrictionPasswordChange {
		t.Fatalf("restriction = %q, want password_change", p.Restriction())
	}
	// The password change comes before the enrollment.
	if r := e.principal(t, res.Session.Token).ResolveMFA(true).Restriction(); r != auth.RestrictionPasswordChange {
		t.Errorf("restriction with a required factor = %q, want password_change first", r)
	}
	// The temporary password cannot simply be confirmed.
	var pe *auth.PasswordPolicyError
	if err := e.svc.ChangePassword(e.ctx, p, "temporary passphrase 1", "temporary passphrase 1"); !errors.As(err, &pe) || pe.Reason != auth.PasswordUnchanged {
		t.Fatalf("ChangePassword(same) error = %v, want unchanged", err)
	}
	if err := e.svc.ChangePassword(e.ctx, p, "temporary passphrase 1", password); err != nil {
		t.Fatal(err)
	}
	if r := e.principal(t, res.Session.Token).ResolveMFA(false).Restriction(); r != auth.RestrictionNone {
		t.Errorf("restriction after the change = %q", r)
	}
	// Without --temporary the CLI sets a final password.
	if err := e.svc.SetPassword(e.ctx, "alice", "chosen by the operator", false); err != nil {
		t.Fatal(err)
	}
	if e.account(t).PasswordMustChange {
		t.Error("SetPassword(temporary=false) set password_must_change")
	}
	// ResetPassword (the administration API) always makes it temporary.
	if err := e.svc.ResetPassword(e.ctx, e.account(t).ID, "reset by an administrator"); err != nil {
		t.Fatal(err)
	}
	if !e.account(t).PasswordMustChange {
		t.Error("ResetPassword did not set password_must_change")
	}
}

func TestMFAPolicySetting(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	e.createAlice(t)
	if p, err := e.svc.MFAPolicy(e.ctx); err != nil || p != auth.MFARequiredForPrivileged {
		t.Fatalf("default MFAPolicy() = %q, %v", p, err)
	}
	sess := e.session(t)
	if got := e.principal(t, sess.Token); !got.NeedsPrivilegeCheck() || got.ResolveMFA(false).Restriction() != auth.RestrictionNone {
		t.Errorf("default setting: needs privilege check %v", got.NeedsPrivilegeCheck())
	}
	changed, err := e.svc.SetMFAPolicy(e.ctx, auth.MFARequiredForAll)
	if err != nil || !changed {
		t.Fatalf("SetMFAPolicy() = %v, %v", changed, err)
	}
	ev := e.lastEvent(t)
	if ev.Action != audit.ActionSettingsAuthUpdate {
		t.Errorf("audit = %+v", ev)
	}
	// The next request sees the setting.
	if r := e.principal(t, sess.Token).ResolveMFA(false).Restriction(); r != auth.RestrictionMFAEnrollment {
		t.Errorf("required_for_all: restriction = %q, want mfa_enrollment", r)
	}
	if changed, err := e.svc.SetMFAPolicy(e.ctx, auth.MFARequiredForAll); err != nil || changed {
		t.Errorf("SetMFAPolicy(same) = %v, %v", changed, err)
	}
	if _, err := e.svc.SetMFAPolicy(e.ctx, "sometimes"); err == nil {
		t.Error("SetMFAPolicy accepted an unknown value")
	}
	if _, err := e.svc.SetMFAPolicy(e.ctx, auth.MFAOptional); err != nil {
		t.Fatal(err)
	}
	if r := e.principal(t, sess.Token).ResolveMFA(true).Restriction(); r != auth.RestrictionNone {
		t.Errorf("optional: restriction = %q", r)
	}
}

func TestRotateSecrets(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	e.createAlice(t)
	secret, _, _ := e.enroll(t)

	// The test ring has one key, test1; add one and rotate.
	newKey := "test2:" + "dHJpYWdleC10ZXN0LXNlY3JldHMta2V5LTItMDEyMzQ="
	both, err := secrets.Parse(strings.NewReader("test1:dHJpYWdleC10ZXN0LXNlY3JldHMta2V5LTEtMDEyMzQ=\n" + newKey + "\n"))
	if err != nil {
		t.Fatal(err)
	}
	rotated, checked, err := auth.RotateSecrets(e.ctx, e.db, both)
	if err != nil || rotated != 1 || checked != 1 {
		t.Fatalf("RotateSecrets() = %d, %d, %v", rotated, checked, err)
	}
	if again, _, err := auth.RotateSecrets(e.ctx, e.db, both); err != nil || again != 0 {
		t.Errorf("second RotateSecrets() = %d, %v", again, err)
	}
	// Only the new key is needed now.
	onlyNew, err := secrets.Parse(strings.NewReader(newKey + "\n"))
	if err != nil {
		t.Fatal(err)
	}
	e.svc = auth.NewService(auth.Options{
		DB: e.db, Config: config.Default().Auth, Now: e.clock.Now, Secrets: onlyNew,
		Logger: slog.New(slog.NewTextHandler(io.Discard, nil)),
	})
	e.clock.Advance(30 * time.Second)
	if _, err := e.svc.CompleteMFA(e.ctx, e.challenge(t), auth.Proof{Code: appCode(t, secret, e.clock.Now())}); err != nil {
		t.Errorf("login after the rotation error = %v", err)
	}
}
