package auth

import (
	"context"
	"crypto/rand"
	"crypto/subtle"
	"database/sql"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/coreos/go-oidc/v3/oidc"
	"golang.org/x/oauth2"

	"github.com/synt0x-lab/triagex/internal/audit"
	"github.com/synt0x-lab/triagex/internal/auth/db"
	"github.com/synt0x-lab/triagex/internal/config"
	"github.com/synt0x-lab/triagex/internal/platform/database"
	"github.com/synt0x-lab/triagex/internal/platform/redact"
	"github.com/synt0x-lab/triagex/internal/secrets"
	"github.com/synt0x-lab/triagex/internal/user"
)

// ErrSSODisabled is returned by the SSO operations when auth.oidc is not configured.
var ErrSSODisabled = errors.New("auth: single sign-on is not configured")

// Reasons of a failed SSO login (SSOError.Reason). They are part of the API: the
// callback redirects to the login page with one of them, and the web UI explains it.
const (
	// SSOFailed: the identity provider's answer was not acceptable (wrong state,
	// token that does not verify, ...). Details are only in the audit log.
	SSOFailed = "failed"
	// SSOUnavailable: the identity provider could not be reached.
	SSOUnavailable = "unavailable"
	// SSOExpired: the login took longer than ten minutes, or the browser lost the
	// login cookie (e.g. a second tab).
	SSOExpired = "expired"
	// SSODenied: the identity provider refused the login, or the ID token lacks the
	// required authentication context (auth.oidc.required_acr).
	SSODenied = "denied"
	// SSOAccountExists: an account with the e-mail address exists and is not linked
	// to the identity; an administrator links it.
	SSOAccountExists = "account_exists"
	// SSONotProvisioned: accounts are not created at the first login
	// (auth.oidc.create_accounts) and no administrator linked the identity.
	SSONotProvisioned = "not_provisioned"
	// SSOAccountDisabled: the account linked to the identity is disabled.
	SSOAccountDisabled = "disabled"
)

// SSOError is a failed SSO login.
type SSOError struct {
	Reason string
	err    error
}

func (e *SSOError) Error() string {
	if e.err != nil {
		return "auth: single sign-on failed (" + e.Reason + "): " + e.err.Error()
	}
	return "auth: single sign-on failed (" + e.Reason + ")"
}

func (e *SSOError) Unwrap() error { return e.err }

const (
	// oidcLoginLifetime bounds the time between the redirect to the identity
	// provider and the callback.
	oidcLoginLifetime = 10 * time.Minute
	// oidcHTTPTimeout bounds every request to the identity provider.
	oidcHTTPTimeout = 10 * time.Second
	// oidcDiscoveryRetry is how long a failed discovery is not repeated, so that an
	// unreachable identity provider does not slow every login attempt.
	oidcDiscoveryRetry = 30 * time.Second
	// CallbackPath is the redirect URI's path below server.public_url.
	CallbackPath = "/api/v1/auth/oidc/callback"
	// maxGroups and maxGroupLength bound the groups claim that is stored and mapped.
	maxGroups      = 256
	maxGroupLength = 255
	// maxReturnPath bounds the path the browser returns to after the login.
	maxReturnPath = 512
	// maxIDTokenHint is the largest ID token kept for RP-initiated logout (the
	// column holds 16 KiB with nonce and tag).
	maxIDTokenHint = 16384 - 64
	// maxIdentityLength is the size of user_identities.subject.
	maxIdentityLength = 255
	// methodPassword and methodOIDC are the auth_method of sessions.
	methodPassword = "password"
	methodOIDC     = "oidc"
)

// oidcClient talks to the configured identity provider. Discovery happens at the
// first use, so that the server starts while the identity provider is down.
type oidcClient struct {
	cfg         config.OIDCConfig
	redirectURL string
	http        *http.Client
	logger      *slog.Logger

	mu       sync.Mutex
	provider *oidc.Provider
	// endSession is the discovery document's end_session_endpoint, if any.
	endSession string
	retryAt    time.Time
	lastErr    error
}

func newOIDCClient(cfg config.OIDCConfig, publicURL string, client *http.Client, logger *slog.Logger) *oidcClient {
	if client == nil {
		// Requests go to the operator's identity provider only (auth.oidc.issuer and
		// the endpoints of its discovery document); redirects are not followed.
		client = &http.Client{
			Timeout:       oidcHTTPTimeout,
			CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		}
	}
	return &oidcClient{
		cfg:         cfg,
		redirectURL: strings.TrimRight(publicURL, "/") + CallbackPath,
		http:        client,
		logger:      logger,
	}
}

// get returns the provider, discovering it when needed.
func (o *oidcClient) get(ctx context.Context) (*oidc.Provider, error) {
	o.mu.Lock()
	defer o.mu.Unlock()
	if o.provider != nil {
		return o.provider, nil
	}
	if time.Now().Before(o.retryAt) {
		return nil, o.lastErr
	}
	dctx, cancel := context.WithTimeout(oidc.ClientContext(context.WithoutCancel(ctx), o.http), oidcHTTPTimeout)
	defer cancel()
	p, err := oidc.NewProvider(dctx, o.cfg.Issuer)
	if err != nil {
		o.retryAt, o.lastErr = time.Now().Add(oidcDiscoveryRetry), err
		o.logger.ErrorContext(ctx, "discovering the identity provider failed", slog.String("issuer", o.cfg.Issuer), slog.Any("error", err))
		return nil, err
	}
	var meta struct {
		EndSession string `json:"end_session_endpoint"`
	}
	if err := p.Claims(&meta); err == nil && validEndpoint(meta.EndSession, o.cfg.AllowHTTP) {
		o.endSession = meta.EndSession
	}
	o.provider = p
	return p, nil
}

// validEndpoint accepts absolute https URLs (http only with auth.oidc.allow_http).
func validEndpoint(s string, allowHTTP bool) bool {
	u, err := url.Parse(s)
	if err != nil || u.Host == "" {
		return false
	}
	return u.Scheme == "https" || (allowHTTP && u.Scheme == "http")
}

func (o *oidcClient) oauth2(p *oidc.Provider) *oauth2.Config {
	scopes := append([]string{oidc.ScopeOpenID}, o.cfg.Scopes...)
	return &oauth2.Config{
		ClientID:     o.cfg.ClientID,
		ClientSecret: o.cfg.ClientSecret,
		Endpoint:     p.Endpoint(),
		RedirectURL:  o.redirectURL,
		Scopes:       scopes,
	}
}

// SSOEnabled reports whether single sign-on is configured.
func (s *Service) SSOEnabled() bool { return s.oidc != nil }

// SSOIssuer is the configured issuer, or "" when single sign-on is off.
func (s *Service) SSOIssuer() string {
	if s.oidc == nil {
		return ""
	}
	return s.oidc.cfg.Issuer
}

// SSOButtonLabel is the text of the login button.
func (s *Service) SSOButtonLabel() string {
	if s.oidc == nil {
		return ""
	}
	return s.oidc.cfg.ButtonLabel
}

// SSOStart is a login through the identity provider in progress.
type SSOStart struct {
	// URL is where the browser goes: the identity provider's authorization endpoint.
	URL string
	// Token is the secret of the login cookie; ExpiresAt its end.
	Token     string
	ExpiresAt time.Time
}

// StartSSO begins a login through the identity provider (authorization code flow
// with PKCE). returnPath is where the browser goes after the login; anything but a
// local path becomes "/".
func (s *Service) StartSSO(ctx context.Context, returnPath string) (SSOStart, error) {
	if s.oidc == nil {
		return SSOStart{}, ErrSSODisabled
	}
	p, err := s.oidc.get(ctx)
	if err != nil {
		return SSOStart{}, &SSOError{Reason: SSOUnavailable, err: err}
	}
	token, id := newSessionToken()
	state, nonce, verifier := randomString(), randomString(), oauth2.GenerateVerifier()
	now := s.now()
	expires := now.Add(oidcLoginLifetime)
	err = db.New(s.db).CreateOIDCLogin(ctx, db.CreateOIDCLoginParams{
		ID: id, State: state, Nonce: nonce, CodeVerifier: verifier, ReturnPath: LocalPath(returnPath),
		CreatedAt: now, ExpiresAt: expires,
	})
	if err != nil {
		return SSOStart{}, fmt.Errorf("auth: storing an SSO login: %w", err)
	}
	opts := []oauth2.AuthCodeOption{oauth2.S256ChallengeOption(verifier), oidc.Nonce(nonce)}
	if s.oidc.cfg.RequiredACR != "" {
		opts = append(opts, oauth2.SetAuthURLParam("acr_values", s.oidc.cfg.RequiredACR))
	}
	return SSOStart{URL: s.oidc.oauth2(p).AuthCodeURL(state, opts...), Token: token, ExpiresAt: expires}, nil
}

// LocalPath returns p if it is a path of this site ("/findings?x=1"), otherwise
// "/": a login must not end on another site (open redirect).
func LocalPath(p string) string {
	if p == "" || len(p) > maxReturnPath || p[0] != '/' || strings.HasPrefix(p, "//") ||
		strings.ContainsAny(p, "\\\r\n\t") {
		return "/"
	}
	u, err := url.Parse(p)
	if err != nil || u.Scheme != "" || u.Host != "" || u.User != nil {
		return "/"
	}
	return p
}

// randomString returns 256 random bits, base64url-encoded.
func randomString() string {
	b := make([]byte, 32)
	_, _ = rand.Read(b) // never fails (crypto/rand, Go 1.24+)
	return base64.RawURLEncoding.EncodeToString(b)
}

// SSOCallback is what the identity provider sent back to the redirect URI.
type SSOCallback struct {
	// Token is the login cookie of StartSSO.
	Token string
	State string
	Code  string
	// Error is the identity provider's error code (e.g. access_denied), if any.
	Error string
}

// SSOResult is a finished SSO login.
type SSOResult struct {
	Session    Session
	ReturnPath string
}

// idClaims are the claims of an ID token that TriageX reads.
type idClaims struct {
	Subject           string          `json:"sub"`
	Email             string          `json:"email"`
	EmailVerified     json.RawMessage `json:"email_verified"`
	Name              string          `json:"name"`
	PreferredUsername string          `json:"preferred_username"`
	ACR               string          `json:"acr"`
}

// verifiedEmail reports whether email_verified is true (some identity providers
// send the string "true").
func (c idClaims) verifiedEmail() bool {
	v := strings.Trim(strings.TrimSpace(string(c.EmailVerified)), `"`)
	return v == "true"
}

// CompleteSSO finishes a login through the identity provider: it checks the state
// against the login cookie, exchanges the code with the PKCE verifier, verifies the
// ID token (signature, issuer, audience, expiry, nonce, required acr), finds or
// creates the account, synchronizes the roles of group mappings and starts a
// session. Every failure is an *SSOError and is audited.
func (s *Service) CompleteSSO(ctx context.Context, cb SSOCallback) (SSOResult, error) {
	if s.oidc == nil {
		return SSOResult{}, ErrSSODisabled
	}
	login, err := s.takeSSOLogin(ctx, cb)
	if err != nil {
		return SSOResult{}, s.ssoFailed(ctx, err, "")
	}
	if cb.Error != "" {
		return SSOResult{}, s.ssoFailed(ctx, &SSOError{Reason: SSODenied, err: fmt.Errorf("identity provider error %q", truncate(cb.Error, 64))}, "")
	}
	raw, claims, groups, err := s.exchange(ctx, cb.Code, login)
	if err != nil {
		return SSOResult{}, s.ssoFailed(ctx, err, "")
	}

	var sess Session
	err = database.InTx(ctx, s.db, func(tx *sql.Tx) error {
		acct, identityID, err := s.resolveIdentity(ctx, tx, claims)
		if err != nil {
			return err
		}
		// Still set on an account that resolveIdentity enabled again.
		reenabled := acct.Disabled
		acct.Disabled, acct.DisabledReason = false, ""
		now := s.now()
		q := db.New(tx)
		names, err := json.Marshal(groups)
		if err != nil {
			return err
		}
		if err := q.RecordIdentityLogin(ctx, db.RecordIdentityLoginParams{
			GroupNames: names, LastLoginAt: sql.NullTime{Time: now, Valid: true}, ID: identityID,
		}); err != nil {
			return fmt.Errorf("auth: recording an SSO login: %w", err)
		}
		if err := s.updateSSOProfile(ctx, tx, &acct, claims); err != nil {
			return err
		}
		if s.oidc.cfg.GroupsClaim != "" {
			if err := s.syncGroupRoles(ctx, tx, acct.User, groups); err != nil {
				return err
			}
		}
		if err := user.NewMySQLStore(tx).RecordSuccessfulLogin(ctx, acct.ID, now); err != nil {
			return err
		}
		if sess, err = s.createSessionWith(ctx, tx, acct.User, now, methodOIDC, raw); err != nil {
			return err
		}
		if reenabled {
			if err := s.audit.Record(ctx, tx, audit.Event{
				Action:      audit.ActionUserEnable,
				Outcome:     audit.OutcomeSuccess,
				ActorUserID: acct.ID,
				ActorName:   acct.Username,
				TargetType:  audit.TargetTypeUser,
				TargetID:    strconv.FormatInt(acct.ID, 10),
				Details:     map[string]any{"username": acct.Username, "reason": "sso_login", "disabled_reason": string(user.DisabledSSOInactive)},
			}); err != nil {
				return err
			}
		}
		return s.audit.Record(ctx, tx, audit.Event{
			Action:      audit.ActionLogin,
			Outcome:     audit.OutcomeSuccess,
			ActorUserID: acct.ID,
			ActorName:   acct.Username,
			Details:     map[string]any{"method": methodOIDC, "groups": len(groups)},
		})
	})
	if err != nil {
		var se *SSOError
		if errors.As(err, &se) {
			return SSOResult{}, s.ssoFailed(ctx, se, claims.Subject)
		}
		return SSOResult{}, err
	}
	return SSOResult{Session: sess, ReturnPath: login.ReturnPath}, nil
}

// takeSSOLogin uses up the login in progress of the cookie and checks the state.
func (s *Service) takeSSOLogin(ctx context.Context, cb SSOCallback) (db.GetOIDCLoginRow, error) {
	id, ok := sessionIDFromToken(cb.Token)
	if !ok {
		return db.GetOIDCLoginRow{}, &SSOError{Reason: SSOExpired, err: errors.New("no login cookie")}
	}
	q := db.New(s.db)
	login, err := q.GetOIDCLogin(ctx, id)
	if errors.Is(err, sql.ErrNoRows) {
		return login, &SSOError{Reason: SSOExpired, err: errors.New("unknown or used login")}
	}
	if err != nil {
		return login, fmt.Errorf("auth: reading an SSO login: %w", err)
	}
	// Only the caller that deletes the row may go on: a replayed callback fails.
	n, err := q.DeleteOIDCLogin(ctx, id)
	if err != nil {
		return login, fmt.Errorf("auth: using an SSO login: %w", err)
	}
	switch {
	case n != 1:
		return login, &SSOError{Reason: SSOExpired, err: errors.New("login used concurrently")}
	case !login.ExpiresAt.After(s.now()):
		return login, &SSOError{Reason: SSOExpired, err: errors.New("login expired")}
	case subtle.ConstantTimeCompare([]byte(cb.State), []byte(login.State)) != 1:
		return login, &SSOError{Reason: SSOFailed, err: errors.New("state does not match the login cookie")}
	}
	return login, nil
}

// exchange redeems the code and verifies the ID token. It returns the raw token,
// its claims and the bounded groups claim.
func (s *Service) exchange(ctx context.Context, code string, login db.GetOIDCLoginRow) (string, idClaims, []string, error) {
	var claims idClaims
	if code == "" {
		return "", claims, nil, &SSOError{Reason: SSOFailed, err: errors.New("no code")}
	}
	p, err := s.oidc.get(ctx)
	if err != nil {
		return "", claims, nil, &SSOError{Reason: SSOUnavailable, err: err}
	}
	hctx := context.WithValue(ctx, oauth2.HTTPClient, s.oidc.http)
	tok, err := s.oidc.oauth2(p).Exchange(hctx, code, oauth2.VerifierOption(login.CodeVerifier))
	if err != nil {
		reason := SSOFailed
		var re *oauth2.RetrieveError
		if errors.As(err, &re) {
			err = s.oidc.refusal(re, code, login.CodeVerifier)
		} else {
			reason = SSOUnavailable // no answer at all
		}
		return "", claims, nil, &SSOError{Reason: reason, err: fmt.Errorf("token request: %w", err)}
	}
	raw, _ := tok.Extra("id_token").(string)
	if raw == "" {
		return "", claims, nil, &SSOError{Reason: SSOFailed, err: errors.New("no ID token in the token response")}
	}
	idt, err := p.Verifier(&oidc.Config{ClientID: s.oidc.cfg.ClientID, Now: s.now}).Verify(oidc.ClientContext(ctx, s.oidc.http), raw)
	if err != nil {
		return "", claims, nil, &SSOError{Reason: SSOFailed, err: fmt.Errorf("ID token: %w", err)}
	}
	if subtle.ConstantTimeCompare([]byte(idt.Nonce), []byte(login.Nonce)) != 1 {
		return "", claims, nil, &SSOError{Reason: SSOFailed, err: errors.New("ID token: nonce does not match")}
	}
	if err := idt.Claims(&claims); err != nil {
		return "", claims, nil, &SSOError{Reason: SSOFailed, err: fmt.Errorf("ID token claims: %w", err)}
	}
	if claims.Subject == "" || len(claims.Subject) > maxIdentityLength {
		return "", claims, nil, &SSOError{Reason: SSOFailed, err: errors.New("ID token: missing or overlong subject")}
	}
	if acr := s.oidc.cfg.RequiredACR; acr != "" && claims.ACR != acr {
		return "", claims, nil, &SSOError{Reason: SSODenied, err: fmt.Errorf("ID token: acr %q, required %q", truncate(claims.ACR, 64), acr)}
	}
	groups, err := s.groupsOf(idt)
	if err != nil {
		return "", claims, nil, err
	}
	return raw, claims, groups, nil
}

// refusal describes a refused token request for the audit log and the server log: the
// status, the error code and the description, without the secrets of the request, which
// some servers repeat. An answer without an error code is not quoted at all.
func (o *oidcClient) refusal(re *oauth2.RetrieveError, code, verifier string) error {
	status := "no status"
	if re.Response != nil {
		status = re.Response.Status
	}
	if re.ErrorCode == "" {
		return fmt.Errorf("the identity provider answered %s without an error code", status)
	}
	id, secret := o.cfg.ClientID, o.cfg.ClientSecret
	text := func(s string) string {
		return redact.Text(s, code, verifier, secret,
			base64.StdEncoding.EncodeToString([]byte(url.QueryEscape(id)+":"+url.QueryEscape(secret))))
	}
	return fmt.Errorf("the identity provider answered %s: %q %q", status, text(re.ErrorCode), text(re.ErrorDescription))
}

// groupsOf reads the configured groups claim: an array of strings (a single string
// counts as one group). Entries that are too long are skipped; more than maxGroups
// fail the login, because dropping some could drop the one that matters.
func (s *Service) groupsOf(idt *oidc.IDToken) ([]string, error) {
	name := s.oidc.cfg.GroupsClaim
	if name == "" {
		return []string{}, nil
	}
	var all map[string]json.RawMessage
	if err := idt.Claims(&all); err != nil {
		return nil, &SSOError{Reason: SSOFailed, err: fmt.Errorf("ID token claims: %w", err)}
	}
	v, ok := all[name]
	if !ok || string(v) == "null" {
		return []string{}, nil
	}
	var list []string
	if err := json.Unmarshal(v, &list); err != nil {
		var one string
		if json.Unmarshal(v, &one) != nil {
			return nil, &SSOError{Reason: SSOFailed, err: fmt.Errorf("ID token: claim %q is not a list of strings", name)}
		}
		list = []string{one}
	}
	if len(list) > maxGroups {
		return nil, &SSOError{Reason: SSOFailed, err: fmt.Errorf("ID token: %d groups, at most %d", len(list), maxGroups)}
	}
	out := make([]string, 0, len(list))
	seen := make(map[string]bool, len(list))
	for _, g := range list {
		if g == "" || len(g) > maxGroupLength || seen[g] {
			continue
		}
		seen[g] = true
		out = append(out, g)
	}
	return out, nil
}

// resolveIdentity finds the account of the identity, links it to an existing
// account by verified e-mail when allowed, or creates an account.
func (s *Service) resolveIdentity(ctx context.Context, tx *sql.Tx, c idClaims) (user.Account, int64, error) {
	q := db.New(tx)
	users := user.NewMySQLStore(tx)
	issuer := s.oidc.cfg.Issuer
	ident, err := q.GetIdentity(ctx, db.GetIdentityParams{Issuer: issuer, Subject: c.Subject})
	switch {
	case err == nil:
		acct, err := users.GetByIDForUpdate(ctx, ident.UserID)
		if err != nil {
			return user.Account{}, 0, err
		}
		if acct.IsService() || (acct.Disabled && acct.DisabledReason != user.DisabledSSOInactive) {
			return user.Account{}, 0, &SSOError{Reason: SSOAccountDisabled, err: fmt.Errorf("account %d is disabled", acct.ID)}
		}
		if acct.Disabled {
			// Disabled for inactivity: the identity provider let the person in, so
			// they are entitled again. The caller audits it.
			n, err := q.EnableInactiveUser(ctx, acct.ID)
			if err != nil {
				return user.Account{}, 0, fmt.Errorf("auth: enabling an inactive account: %w", err)
			}
			if n != 1 {
				return user.Account{}, 0, &SSOError{Reason: SSOAccountDisabled, err: fmt.Errorf("account %d is disabled", acct.ID)}
			}
		}
		return acct, ident.ID, nil
	case !errors.Is(err, sql.ErrNoRows):
		return user.Account{}, 0, fmt.Errorf("auth: reading an identity: %w", err)
	}

	email, _ := user.NormalizeEmail(c.Email) // an invalid address is treated as none
	if email != "" {
		existing, err := q.GetUserIDByEmail(ctx, sql.NullString{String: email, Valid: true})
		switch {
		case err == nil:
			return s.linkByEmail(ctx, tx, existing.ID, user.Kind(existing.Kind), c)
		case !errors.Is(err, sql.ErrNoRows):
			return user.Account{}, 0, fmt.Errorf("auth: looking up an e-mail address: %w", err)
		}
	}
	if !s.oidc.cfg.CreateAccounts {
		return user.Account{}, 0, &SSOError{Reason: SSONotProvisioned, err: errors.New("unknown identity, accounts are not created at login")}
	}
	acct, err := s.createSSOAccount(ctx, tx, c, email)
	if err != nil {
		return user.Account{}, 0, err
	}
	id, err := q.CreateIdentity(ctx, db.CreateIdentityParams{
		UserID: acct.ID, Issuer: issuer, Subject: c.Subject, CreatedAt: s.now(),
	})
	if err != nil {
		return user.Account{}, 0, fmt.Errorf("auth: storing an identity: %w", err)
	}
	return acct, id, nil
}

// linkByEmail links the identity to the account with its e-mail address, if the
// configuration allows it, the identity provider verified the address, and the
// account is an enabled person without an identity of this issuer.
func (s *Service) linkByEmail(ctx context.Context, tx *sql.Tx, userID int64, kind user.Kind, c idClaims) (user.Account, int64, error) {
	refuse := func(why string) (user.Account, int64, error) {
		return user.Account{}, 0, &SSOError{Reason: SSOAccountExists, err: fmt.Errorf("account %d has the e-mail address: %s", userID, why)}
	}
	switch {
	case !s.oidc.cfg.LinkExistingByEmail:
		return refuse("linking by e-mail is off")
	case !c.verifiedEmail():
		return refuse("the identity provider did not verify the address")
	case kind != user.KindHuman:
		return refuse("not a person")
	}
	q := db.New(tx)
	issuer := s.oidc.cfg.Issuer
	linked, err := q.HasIdentity(ctx, db.HasIdentityParams{UserID: userID, Issuer: issuer})
	if err != nil {
		return user.Account{}, 0, fmt.Errorf("auth: reading identities: %w", err)
	}
	if linked {
		return refuse("linked to another identity")
	}
	acct, err := user.NewMySQLStore(tx).GetByIDForUpdate(ctx, userID)
	if err != nil {
		return user.Account{}, 0, err
	}
	if acct.Disabled {
		return user.Account{}, 0, &SSOError{Reason: SSOAccountDisabled, err: fmt.Errorf("account %d is disabled", acct.ID)}
	}
	id, err := q.CreateIdentity(ctx, db.CreateIdentityParams{UserID: acct.ID, Issuer: issuer, Subject: c.Subject, CreatedAt: s.now()})
	if err != nil {
		return user.Account{}, 0, fmt.Errorf("auth: storing an identity: %w", err)
	}
	err = s.audit.Record(ctx, tx, audit.Event{
		Action:      audit.ActionIdentityLink,
		Outcome:     audit.OutcomeSuccess,
		ActorUserID: acct.ID,
		ActorName:   acct.Username,
		TargetType:  audit.TargetTypeUser,
		TargetID:    strconv.FormatInt(acct.ID, 10),
		Details:     map[string]any{"issuer": issuer, "subject": c.Subject, "by": "email"},
	})
	return acct, id, err
}

// createSSOAccount creates a person without a password for a new identity.
func (s *Service) createSSOAccount(ctx context.Context, tx *sql.Tx, c idClaims, email string) (user.Account, error) {
	users := user.NewMySQLStore(tx)
	base := usernameCandidate(c.PreferredUsername, email)
	display, err := user.NormalizeDisplayName(firstNonEmpty(c.Name, c.PreferredUsername, base))
	if err != nil {
		display = base
	}
	for i := range 50 {
		name := base
		if i > 0 {
			name = base + "-" + strconv.Itoa(i+1)
		}
		if i == 49 {
			name = base + "-" + strings.ToLower(randomString()[:8])
		}
		id, err := users.Create(ctx, user.NewAccount{Username: name, Email: email, DisplayName: display, CreatedAt: s.now()})
		if errors.Is(err, user.ErrUsernameTaken) {
			continue
		}
		if err != nil {
			return user.Account{}, err
		}
		acct, err := users.GetByID(ctx, id)
		if err != nil {
			return user.Account{}, err
		}
		err = s.audit.Record(ctx, tx, audit.Event{
			Action:      audit.ActionUserCreate,
			Outcome:     audit.OutcomeSuccess,
			ActorUserID: acct.ID,
			ActorName:   acct.Username,
			TargetType:  audit.TargetTypeUser,
			TargetID:    strconv.FormatInt(acct.ID, 10),
			Details:     map[string]any{"username": name, "method": methodOIDC, "issuer": s.oidc.cfg.Issuer, "subject": c.Subject},
		})
		return acct, err
	}
	return user.Account{}, fmt.Errorf("auth: no free username for %q", base)
}

// usernameCandidate derives a valid username from the preferred username or the
// e-mail address: lowercase, the part before an "@", other characters replaced.
func usernameCandidate(preferred, email string) string {
	for _, src := range []string{preferred, email} {
		src = strings.ToLower(strings.TrimSpace(src))
		if at := strings.IndexByte(src, '@'); at >= 0 {
			src = src[:at]
		}
		var b strings.Builder
		for _, r := range src {
			switch {
			case r >= 'a' && r <= 'z', r >= '0' && r <= '9', r == '.', r == '_', r == '-':
				b.WriteRune(r)
			default:
				b.WriteByte('-')
			}
		}
		name := strings.TrimLeft(b.String(), "._-")
		if len(name) > 54 { // room for a suffix
			name = name[:54]
		}
		name = strings.TrimRight(name, "._-")
		if user.ValidateUsername(name) == nil {
			return name
		}
	}
	return "user"
}

func firstNonEmpty(vs ...string) string {
	for _, v := range vs {
		if strings.TrimSpace(v) != "" {
			return v
		}
	}
	return ""
}

// updateSSOProfile copies the e-mail address and display name of the identity
// provider into the account. An address that another account uses is not copied
// (logged); the account keeps its old one.
func (s *Service) updateSSOProfile(ctx context.Context, tx *sql.Tx, acct *user.Account, c idClaims) error {
	email, err := user.NormalizeEmail(c.Email)
	if err != nil || email == "" {
		email = acct.Email
	}
	display := acct.DisplayName
	if v := firstNonEmpty(c.Name, c.PreferredUsername); v != "" {
		if d, err := user.NormalizeDisplayName(v); err == nil {
			display = d
		}
	}
	if email == acct.Email && display == acct.DisplayName {
		return nil
	}
	q := db.New(tx)
	if email != acct.Email {
		other, err := q.GetUserIDByEmail(ctx, sql.NullString{String: email, Valid: true})
		switch {
		case err == nil && other.ID != acct.ID:
			s.logger.WarnContext(ctx, "the identity provider's e-mail address belongs to another account; not copied",
				slog.Int64("user_id", acct.ID), slog.Int64("other_user_id", other.ID))
			email = acct.Email
		case err != nil && !errors.Is(err, sql.ErrNoRows):
			return fmt.Errorf("auth: looking up an e-mail address: %w", err)
		}
	}
	err = q.UpdateSSOProfile(ctx, db.UpdateSSOProfileParams{
		Email: sql.NullString{String: email, Valid: email != ""}, DisplayName: display, ID: acct.ID,
	})
	if err != nil {
		return fmt.Errorf("auth: updating the profile of user %d: %w", acct.ID, err)
	}
	acct.Email, acct.DisplayName = email, display
	return nil
}

// roleKey identifies a role in a scope.
type roleKey struct {
	role, scopeType string
	team, product   int64
}

// syncGroupRoles makes the person's assignments with the source oidc match what
// their groups map to: it grants mapped roles they do not hold yet (by hand or
// otherwise) and revokes oidc assignments no group maps to any more. Manual
// assignments are never touched. Every change is audited.
func (s *Service) syncGroupRoles(ctx context.Context, tx *sql.Tx, u user.User, groups []string) error {
	q := db.New(tx)
	mapped, err := q.ListMappedRoles(ctx, groups)
	if err != nil {
		return fmt.Errorf("auth: reading group mappings: %w", err)
	}
	want := make(map[roleKey][]string, len(mapped))
	order := make([]roleKey, 0, len(mapped))
	for _, m := range mapped {
		k := roleKey{role: m.Role, scopeType: m.ScopeType, team: m.TeamID.Int64, product: m.ProductID.Int64}
		if _, ok := want[k]; !ok {
			order = append(order, k)
		}
		want[k] = append(want[k], m.GroupName)
	}
	current, err := q.ListSSOAssignments(ctx, u.ID)
	if err != nil {
		return fmt.Errorf("auth: reading role assignments: %w", err)
	}
	have := make(map[roleKey]bool, len(current))
	for _, a := range current {
		k := roleKey{role: a.Role, scopeType: a.ScopeType, team: a.TeamID.Int64, product: a.ProductID.Int64}
		if _, ok := want[k]; ok {
			have[k] = true
			continue
		}
		n, err := q.DeleteSSOAssignment(ctx, a.ID)
		if err != nil {
			return fmt.Errorf("auth: revoking role assignment %d: %w", a.ID, err)
		}
		if n == 1 {
			if err := s.recordRoleChange(ctx, tx, audit.ActionRoleRevoke, a.ID, u, k, nil); err != nil {
				return err
			}
		}
	}
	for _, k := range order {
		if have[k] {
			continue
		}
		id, err := q.CreateSSOAssignment(ctx, db.CreateSSOAssignmentParams{
			UserID: u.ID, Role: k.role, ScopeType: k.scopeType,
			TeamID: sql.NullInt64{Int64: k.team, Valid: k.team != 0}, ProductID: sql.NullInt64{Int64: k.product, Valid: k.product != 0},
		})
		if database.IsDuplicateKey(err) {
			continue // held already, by hand (a failed statement does not end the transaction)
		}
		if err != nil {
			return fmt.Errorf("auth: granting %s: %w", k.role, err)
		}
		if err := s.recordRoleChange(ctx, tx, audit.ActionRoleGrant, id, u, k, want[k]); err != nil {
			return err
		}
	}
	return nil
}

// recordRoleChange audits a grant or revocation by group mapping; the details match
// those of the access service, with the source and the groups.
func (s *Service) recordRoleChange(ctx context.Context, tx *sql.Tx, action string, id int64, u user.User, k roleKey, groups []string) error {
	d := map[string]any{"user_id": u.ID, "username": u.Username, "role": k.role, "scope_type": k.scopeType, "source": methodOIDC}
	if id := max(k.team, k.product); id != 0 {
		d["scope_id"] = id
	}
	if groups != nil {
		d["groups"] = groups
	}
	return s.audit.Record(ctx, tx, audit.Event{
		Action:      action,
		Outcome:     audit.OutcomeSuccess,
		ActorUserID: u.ID,
		ActorName:   u.Username,
		TargetType:  audit.TargetTypeRoleAssignment,
		TargetID:    strconv.FormatInt(id, 10),
		Details:     d,
	})
}

// ssoFailed audits a failed SSO login and returns err as an *SSOError.
func (s *Service) ssoFailed(ctx context.Context, err error, subject string) error {
	var se *SSOError
	if !errors.As(err, &se) {
		return err
	}
	d := map[string]any{"reason": se.Reason}
	if se.err != nil {
		d["error"] = truncate(se.err.Error(), 512)
	}
	if subject != "" {
		d["subject"] = truncate(subject, maxIdentityLength)
	}
	if aerr := s.audit.Record(ctx, s.db, audit.Event{
		Action:  audit.ActionSSOFailure,
		Outcome: audit.OutcomeFailure,
		Details: d,
	}); aerr != nil {
		return aerr
	}
	s.logger.WarnContext(ctx, "single sign-on failed", slog.String("reason", se.Reason), slog.Any("error", se.err))
	return se
}

// sealIDToken encrypts the ID token of a new SSO session for logout; a token that is
// too large, or a missing key ring, is not kept.
func (s *Service) sealIDToken(userID int64, raw string) (secrets.Sealed, bool) {
	if s.secrets == nil || raw == "" || len(raw) > maxIDTokenHint {
		return secrets.Sealed{}, false
	}
	sealed, err := s.secrets.Seal(secrets.PurposeIDToken, userID, []byte(raw))
	if err != nil {
		return secrets.Sealed{}, false
	}
	return sealed, true
}

// LogoutURL returns where the browser goes after the logout of an SSO session: the
// identity provider's end_session_endpoint with the ID token hint (or the client ID
// when the hint was not kept) and the login page as the place to come back to.
// It is empty for password sessions and identity providers without the endpoint.
func (s *Service) logoutURL(ctx context.Context, p Principal) string {
	if s.oidc == nil || !p.sso {
		return ""
	}
	if _, err := s.oidc.get(ctx); err != nil || s.oidc.endSession == "" {
		return ""
	}
	u, err := url.Parse(s.oidc.endSession)
	if err != nil {
		return ""
	}
	v := u.Query()
	row, err := db.New(s.db).GetSessionIDToken(ctx, p.sessionID)
	if err == nil && len(row.IDTokenCiphertext) > 0 && s.secrets != nil {
		if raw, err := s.secrets.Open(secrets.PurposeIDToken, p.UserID, secrets.Sealed{KeyID: row.IDTokenKeyID, Data: row.IDTokenCiphertext}); err == nil {
			v.Set("id_token_hint", string(raw))
		}
	}
	if !v.Has("id_token_hint") {
		v.Set("client_id", s.oidc.cfg.ClientID)
	}
	v.Set("post_logout_redirect_uri", strings.TrimSuffix(s.oidc.redirectURL, CallbackPath)+"/login")
	u.RawQuery = v.Encode()
	return u.String()
}
