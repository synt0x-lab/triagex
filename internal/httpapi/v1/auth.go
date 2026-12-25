package v1

import (
	"context"
	"errors"
	"net/http"
	"slices"
	"strconv"
	"time"

	"github.com/danielgtaylor/huma/v2"

	"github.com/synt0x-lab/triagex/internal/auth"
	"github.com/synt0x-lab/triagex/internal/authz"
)

// AuthService is the part of auth.Service used by the API.
type AuthService interface {
	Login(ctx context.Context, username, password string) (auth.LoginResult, error)
	CompleteMFA(ctx context.Context, challengeToken string, proof auth.Proof) (auth.Session, error)
	Logout(ctx context.Context, p auth.Principal) (string, error)
	ChangePassword(ctx context.Context, p auth.Principal, current, next string) error
	MFAService
	SSOService
}

// SSOService is the single sign-on part of auth.Service.
type SSOService interface {
	SSOEnabled() bool
	SSOButtonLabel() string
	LocalLoginSetting(ctx context.Context) (auth.LocalLogin, error)
	StartSSO(ctx context.Context, returnPath string) (auth.SSOStart, error)
	CompleteSSO(ctx context.Context, cb auth.SSOCallback) (auth.SSOResult, error)
}

// SessionCookie builds the session cookie.
//
// With Secure set (the default), the cookie uses the __Host- prefix, which browsers
// only accept for Secure cookies with Path=/ and no Domain: it cannot be set or
// overwritten by a subdomain or over plain HTTP.
type SessionCookie struct {
	Secure bool
}

// Name returns the cookie name.
func (c SessionCookie) Name() string {
	if c.Secure {
		return "__Host-triagex_session"
	}
	return "triagex_session"
}

// New returns a cookie carrying a session token. It is a session cookie in the
// browser sense (no Expires): closing the browser ends it, and the server enforces
// the idle and absolute timeouts independently.
func (c SessionCookie) New(token string) *http.Cookie {
	return c.build(c.Name(), token, 0)
}

// Clear returns a cookie that deletes the session cookie.
func (c SessionCookie) Clear() *http.Cookie {
	return c.build(c.Name(), "", -1)
}

// MFAName returns the name of the login challenge cookie, which carries
// the proof of a correct password between the two login steps.
func (c SessionCookie) MFAName() string {
	if c.Secure {
		return "__Host-triagex_mfa"
	}
	return "triagex_mfa"
}

// SSOName returns the name of the SSO login cookie, which binds the
// identity provider's callback to the browser that started the login.
func (c SessionCookie) SSOName() string {
	if c.Secure {
		return "__Host-triagex_oidc"
	}
	return "triagex_oidc"
}

// NewSSO returns an SSO login cookie that the browser keeps until expires.
func (c SessionCookie) NewSSO(token string, expires time.Time) *http.Cookie {
	return c.build(c.SSOName(), token, int(time.Until(expires).Round(time.Second)/time.Second))
}

// ClearSSO returns a cookie that deletes the SSO login cookie.
func (c SessionCookie) ClearSSO() *http.Cookie {
	return c.build(c.SSOName(), "", -1)
}

// NewMFA returns a challenge cookie that the browser keeps until expires.
func (c SessionCookie) NewMFA(token string, expires time.Time) *http.Cookie {
	ck := c.build(c.MFAName(), token, int(time.Until(expires).Round(time.Second)/time.Second))
	return ck
}

// ClearMFA returns a cookie that deletes the challenge cookie.
func (c SessionCookie) ClearMFA() *http.Cookie {
	return c.build(c.MFAName(), "", -1)
}

func (c SessionCookie) build(name, value string, maxAge int) *http.Cookie {
	ck := &http.Cookie{ //nolint:gosec // G124: Secure is on by default and only disabled by explicit configuration for plain-HTTP development.
		Name:     name,
		Value:    value,
		Path:     "/",
		MaxAge:   maxAge,
		Secure:   c.Secure,
		HttpOnly: true, // not readable by JavaScript, so XSS cannot steal it
		SameSite: http.SameSiteLaxMode,
	}
	if maxAge < 0 {
		ck.Expires = time.Unix(0, 0)
	}
	return ck
}

// Names of the security schemes in the OpenAPI description.
const (
	SessionScheme = "session"
	TokenScheme   = "token"
)

// Operation metadata evaluated by the httpapi package.
const (
	// metaPublic marks operations that can be called without authentication.
	// Everything else requires a session or an API token.
	metaPublic = "public"
	// metaSessionOnly marks operations that only make sense for a browser session
	// (logout, password change); API token callers get 403.
	metaSessionOnly = "session_only"
	// metaAllowRestricted lists the restrictions (auth.Restriction) under which a
	// session may still call the operation. Everything else answers 403
	// with the restriction's reason until the user changed the password or enrolled.
	metaAllowRestricted = "allow_restricted"
)

// IsPublic reports whether op may be called without authentication.
func IsPublic(op *huma.Operation) bool {
	public, _ := op.Metadata[metaPublic].(bool)
	return public
}

// AllowsRestriction reports whether a session restricted by r may call op.
func AllowsRestriction(op *huma.Operation, r auth.Restriction) bool {
	if r == auth.RestrictionNone {
		return true
	}
	allowed, _ := op.Metadata[metaAllowRestricted].([]auth.Restriction)
	return slices.Contains(allowed, r)
}

// Reasons of the 403 for restricted sessions; the web UI routes on them.
const (
	ReasonPasswordChangeRequired = "password_change_required"
	ReasonMFAEnrollmentRequired  = "mfa_enrollment_required"
)

// RestrictedProblem is the message and detail of the 403 for an operation that a
// session restricted by r may not call.
func RestrictedProblem(r auth.Restriction) (string, *huma.ErrorDetail) {
	reason, msg := ReasonMFAEnrollmentRequired, "Set up two-factor authentication first."
	if r == auth.RestrictionPasswordChange {
		reason, msg = ReasonPasswordChangeRequired, "Change your password first."
	}
	return msg, &huma.ErrorDetail{Message: reason, Value: map[string]any{"reason": reason}}
}

// Restriction sets of the operations open to restricted sessions.
var (
	// anyRestriction: the session, logout and the password change.
	anyRestriction = []auth.Restriction{auth.RestrictionPasswordChange, auth.RestrictionMFAEnrollment}
	// enrollmentRestriction: the own-factor operations, after the password change.
	enrollmentRestriction = []auth.Restriction{auth.RestrictionMFAEnrollment}
)

// IsSessionOnly reports whether op rejects API tokens.
func IsSessionOnly(op *huma.Operation) bool {
	only, _ := op.Metadata[metaSessionOnly].(bool)
	return only
}

// sessionOnly is the security requirement and metadata of session-only operations.
var (
	sessionOnlySecurity = []map[string][]string{{SessionScheme: {}}}
	sessionOnlyMetadata = map[string]any{metaSessionOnly: true}
)

// sessionOnlyAllowing is the metadata of a session-only operation that the given
// restricted sessions may call.
func sessionOnlyAllowing(rs []auth.Restriction) map[string]any {
	return map[string]any{metaSessionOnly: true, metaAllowRestricted: rs}
}

// authBodyLimit bounds the request bodies of the authentication operations.
const authBodyLimit = 8 * 1024

// GrantSource returns the permissions of the caller.
type GrantSource interface {
	Grants(ctx context.Context) ([]authz.Grant, error)
}

// CurrentUser describes the caller: the logged-in user or, with an API token, the
// service account.
type CurrentUser struct {
	ID             int64   `json:"id" doc:"User ID"`
	Username       string  `json:"username" example:"alice"`
	DisplayName    string  `json:"display_name" example:"Alice Smith"`
	ServiceAccount bool    `json:"service_account" doc:"The caller is a service account authenticated with an API token"`
	Permissions    []Grant `json:"permissions" nullable:"false" doc:"What the caller may do, derived from their role assignments when the session was read. Clients use it to offer only permitted actions; the server checks every request regardless."`
}

// Grant is a permission in a scope.
type Grant struct {
	Permission string `json:"permission" enum:"team.create,team.manage,catalog.view,catalog.manage,user.view,user.manage,role.view,role.assign.platform,role.assign.security,role.assign.team,service_account.manage,audit.view,scan.import,scan.view,scan.report.read,scan.report.read_sensitive,finding.view,finding.triage,finding.triage.approve,finding.triage.propose,finding.assign,finding.comment,triage_policy.manage,sla_policy.manage,saved_filter.publish,tag.manage,finding.export,settings.manage,integration.manage,finding.ticket,risk_policy.manage,finding.create,assessment.manage"`
	ScopeType  string `json:"scope_type" enum:"global,team,product"`
	ScopeID    int64  `json:"scope_id,omitempty" doc:"Team or product ID; absent for the global scope"`
}

// SessionInfo describes the current session.
type SessionInfo struct {
	User CurrentUser `json:"user"`
	// Restriction is empty for unrestricted sessions and API tokens.
	Restriction string      `json:"restriction,omitempty" enum:"password_change,mfa_enrollment" doc:"What the user must do before anything else: change the password set by an administrator, or set up two-factor authentication required by the instance setting. Until then every other operation answers 403 with the reason password_change_required or mfa_enrollment_required."`
	MFA         *SessionMFA `json:"mfa,omitempty" doc:"Two-factor authentication of the user; absent for API tokens"`
	SSO         bool        `json:"sso,omitempty" doc:"The session was created by single sign-on; the identity provider is responsible for the second factor"`
}

// SessionMFA describes the two-factor authentication of the session's user.
type SessionMFA struct {
	Enrolled bool `json:"enrolled" doc:"The user has a confirmed second factor"`
	Required bool `json:"required" doc:"The instance setting requires a second factor for the user"`
}

// LoginInput is the request of the login operation.
type LoginInput struct {
	Body struct {
		Username string `json:"username" minLength:"1" maxLength:"256"`
		Password string `json:"password" minLength:"1" maxLength:"1024"`
	}
}

// Login statuses.
const (
	LoginAuthenticated = "authenticated"
	LoginMFARequired   = "mfa_required"
)

// LoginResponse is the result of the login operations.
type LoginResponse struct {
	Status  string       `json:"status" enum:"authenticated,mfa_required" doc:"authenticated: the session cookie is set. mfa_required: the password was right and the user has a second factor; a challenge cookie is set, valid for five minutes, and the login is finished with login-mfa."`
	Session *SessionInfo `json:"session,omitempty" doc:"The new session; only when authenticated"`
}

// SessionOutput returns the result of a login step.
type SessionOutput struct {
	SetCookie []string `header:"Set-Cookie" doc:"Session cookie, or the login challenge cookie"`
	Body      LoginResponse
}

// LoginMFAInput is the request of the second login step.
type LoginMFAInput struct {
	Challenge string `cookie:"__Host-triagex_mfa" doc:"Login challenge cookie set by login"`
	// DevChallenge is the same cookie without the __Host- prefix, which browsers
	// only accept over HTTPS (auth.secure_cookie off, development only).
	DevChallenge string `cookie:"triagex_mfa" doc:"The login challenge cookie when auth.secure_cookie is off (development only)"`
	Body         ProofBody
}

// ProofBody is a second factor: exactly one of code and recovery_code.
type ProofBody struct {
	Code         string `json:"code,omitempty" maxLength:"16" doc:"Six-digit code of the authenticator app"`
	RecoveryCode string `json:"recovery_code,omitempty" maxLength:"64" doc:"One of the recovery codes (case, spaces and hyphens are ignored); each works once"`
}

func (b ProofBody) proof() auth.Proof {
	return auth.Proof{Code: b.Code, RecoveryCode: b.RecoveryCode}
}

// GetSessionOutput returns the current session.
type GetSessionOutput struct {
	Body SessionInfo
}

// LogoutOutput clears the session cookie.
type LogoutOutput struct {
	SetCookie string `header:"Set-Cookie" doc:"Session cookie"`
	Body      LogoutResult
}

// LogoutResult says where the browser goes after the logout.
type LogoutResult struct {
	LogoutURL string `json:"logout_url,omitempty" doc:"For a single sign-on session: the identity provider's logout address, which the browser should open to end the login there as well (RP-initiated logout). Absent for password sessions and identity providers without one."`
}

// ChangePasswordInput is the request of the change-password operation.
type ChangePasswordInput struct {
	Body struct {
		CurrentPassword string `json:"current_password" minLength:"1" maxLength:"1024"`
		NewPassword     string `json:"new_password" minLength:"1" maxLength:"1024"`
	}
}

func registerAuth(api huma.API, svc AuthService, grants GrantSource, privs PrivilegeSource, cookie SessionCookie) {
	huma.Register(api, huma.Operation{
		OperationID:  "login",
		Method:       http.MethodPost,
		Path:         "/auth/login",
		Summary:      "Log in with username and password",
		Description:  "Starts a session and sets the session cookie (status authenticated). For a user with a second factor it starts no session: it answers status mfa_required and sets a challenge cookie, and login-mfa finishes the login. Every failure returns the same 401 response, whatever the reason (unknown user, wrong password, locked or disabled account). A client address (IPv6: its /64) with too many failed attempts (auth.client_max_failures within auth.client_window) gets 429 with Retry-After, whatever the username.",
		Tags:         []string{"Authentication"},
		MaxBodyBytes: authBodyLimit,
		Security:     []map[string][]string{{}}, // no session required
		Metadata:     map[string]any{metaPublic: true},
		Errors:       []int{http.StatusUnauthorized, http.StatusTooManyRequests},
	}, func(ctx context.Context, in *LoginInput) (*SessionOutput, error) {
		res, err := svc.Login(ctx, in.Body.Username, in.Body.Password)
		if errors.Is(err, auth.ErrInvalidCredentials) {
			return nil, huma.Error401Unauthorized("Invalid username or password, or the account is temporarily locked.")
		}
		if err := throttled(err); err != nil {
			return nil, err
		}
		if err != nil {
			return nil, err
		}
		if res.MFARequired() {
			return &SessionOutput{
				SetCookie: []string{cookie.NewMFA(res.Challenge.Token, res.Challenge.ExpiresAt).String()},
				Body:      LoginResponse{Status: LoginMFARequired},
			}, nil
		}
		return loggedIn(ctx, grants, privs, cookie, res.Session)
	})

	huma.Register(api, huma.Operation{
		OperationID:  "login-mfa",
		Method:       http.MethodPost,
		Path:         "/auth/login/mfa",
		Summary:      "Finish a login with the second factor",
		Description:  "Takes a code of the authenticator app or a recovery code for the challenge cookie set by login, starts the session and clears the challenge cookie. Every failure returns the same 401 response (wrong, replayed or used code; expired or unknown challenge; locked or disabled account). Wrong codes count towards the account's lockout and the client's failure limit (429 with Retry-After) like wrong passwords; the fifth wrong code ends the challenge, and the login starts again with the password.",
		Tags:         []string{"Authentication"},
		MaxBodyBytes: authBodyLimit,
		Security:     []map[string][]string{{}}, // the challenge cookie identifies the user
		Metadata:     map[string]any{metaPublic: true},
		Errors:       []int{http.StatusUnauthorized, http.StatusTooManyRequests},
	}, func(ctx context.Context, in *LoginMFAInput) (*SessionOutput, error) {
		token := in.Challenge
		if !cookie.Secure {
			token = in.DevChallenge
		}
		sess, err := svc.CompleteMFA(ctx, token, in.Body.proof())
		if errors.Is(err, auth.ErrInvalidCredentials) {
			return nil, huma.Error401Unauthorized("The code is wrong or was used already, or the login expired. Log in again if this repeats.")
		}
		if err := throttled(err); err != nil {
			return nil, err
		}
		if err != nil {
			return nil, err
		}
		out, err := loggedIn(ctx, grants, privs, cookie, sess)
		if err != nil {
			return nil, err
		}
		out.SetCookie = append(out.SetCookie, cookie.ClearMFA().String())
		return out, nil
	})

	huma.Register(api, huma.Operation{
		OperationID: "get-session",
		Method:      http.MethodGet,
		Path:        "/auth/session",
		Summary:     "Get the current session",
		Description: "Returns the logged-in user, or 401 if there is no valid session. With an API token it returns the service account and its permissions. A restricted session (restriction) can still read it.",
		Tags:        []string{"Authentication"},
		Metadata:    map[string]any{metaAllowRestricted: anyRestriction},
		Errors:      []int{http.StatusUnauthorized},
	}, func(ctx context.Context, _ *struct{}) (*GetSessionOutput, error) {
		p, err := principal(ctx)
		if err != nil {
			return nil, err
		}
		info, err := sessionInfo(ctx, grants, p)
		if err != nil {
			return nil, err
		}
		return &GetSessionOutput{Body: info}, nil
	})

	huma.Register(api, huma.Operation{
		OperationID:   "logout",
		Method:        http.MethodPost,
		Path:          "/auth/logout",
		Summary:       "Log out",
		Description:   "Ends the current session and clears the session cookie. For a single sign-on session it returns the identity provider's logout address (logout_url). Not available with API tokens.",
		Tags:          []string{"Authentication"},
		DefaultStatus: http.StatusOK,
		Security:      sessionOnlySecurity,
		Metadata:      sessionOnlyAllowing(anyRestriction),
		Errors:        []int{http.StatusUnauthorized, http.StatusForbidden},
	}, func(ctx context.Context, _ *struct{}) (*LogoutOutput, error) {
		p, err := principal(ctx)
		if err != nil {
			return nil, err
		}
		next, err := svc.Logout(ctx, p)
		if err != nil {
			if errors.Is(err, auth.ErrNoSession) {
				return nil, huma.Error403Forbidden("This operation is not available with API tokens.")
			}
			return nil, err
		}
		return &LogoutOutput{SetCookie: cookie.Clear().String(), Body: LogoutResult{LogoutURL: next}}, nil
	})

	huma.Register(api, huma.Operation{
		OperationID:   "change-password",
		Method:        http.MethodPost,
		Path:          "/auth/password",
		Summary:       "Change the own password",
		Description:   "Requires the current password. All other sessions of the user are ended, and a password change required after an administrator's reset is done. A wrong current password counts towards the login lockout and the client's failure limit (429 with Retry-After). New passwords must meet the password policy, which rejects common and breached passwords (reason breached) and the current password (reason unchanged). Not available with API tokens.",
		Tags:          []string{"Authentication"},
		MaxBodyBytes:  authBodyLimit,
		DefaultStatus: http.StatusNoContent,
		Security:      sessionOnlySecurity,
		Metadata:      sessionOnlyAllowing(anyRestriction),
		Errors:        []int{http.StatusUnauthorized, http.StatusForbidden, http.StatusUnprocessableEntity, http.StatusTooManyRequests},
	}, func(ctx context.Context, in *ChangePasswordInput) (*struct{}, error) {
		p, err := principal(ctx)
		if err != nil {
			return nil, err
		}
		err = svc.ChangePassword(ctx, p, in.Body.CurrentPassword, in.Body.NewPassword)
		var policyErr *auth.PasswordPolicyError
		switch {
		case errors.Is(err, auth.ErrNoSession):
			return nil, huma.Error403Forbidden("This operation is not available with API tokens.")
		case errors.Is(err, auth.ErrInvalidCredentials):
			return nil, huma.Error422UnprocessableEntity("The current password is wrong.", &huma.ErrorDetail{
				Location: "body.current_password",
				Message:  "wrong password",
				Value:    map[string]any{"reason": "wrong_password"},
			})
		case errors.As(err, &policyErr):
			return nil, passwordRejected("body.new_password", policyErr)
		case errors.Is(err, auth.ErrThrottled):
			return nil, throttled(err)
		case err != nil:
			return nil, err
		}
		return nil, nil // 204 No Content
	})
}

// throttled turns a *auth.ThrottledError into 429 with Retry-After (whole seconds,
// rounded up); other errors give nil.
func throttled(err error) error {
	var te *auth.ThrottledError
	if !errors.As(err, &te) {
		return nil
	}
	secs := int64((te.RetryAfter + time.Second - 1) / time.Second)
	return huma.ErrorWithHeaders(
		huma.Error429TooManyRequests("Too many failed attempts from this address. Try again later."),
		http.Header{"Retry-After": []string{strconv.FormatInt(max(secs, 1), 10)}},
	)
}

// passwordRejected is the problem for a password that violates the password
// policy; the reason codes (too_short, ...) are part of the API contract.
func passwordRejected(location string, pe *auth.PasswordPolicyError) error {
	return huma.Error422UnprocessableEntity("The new password does not meet the password policy.", &huma.ErrorDetail{
		Location: location,
		Message:  pe.Error(),
		Value:    map[string]any{"reason": pe.Reason, "min_length": pe.MinLength},
	})
}

// principal returns the logged-in user. The authentication middleware has already
// rejected unauthenticated requests; the check guards against misconfiguration.
func principal(ctx context.Context) (auth.Principal, error) {
	p, ok := auth.PrincipalFrom(ctx)
	if !ok {
		return auth.Principal{}, huma.Error401Unauthorized("Authentication required.")
	}
	return p, nil
}

// sessionInfo describes the session of p; ctx must carry p as the caller.
func sessionInfo(ctx context.Context, grants GrantSource, p auth.Principal) (SessionInfo, error) {
	gs, err := grants.Grants(ctx)
	if err != nil {
		return SessionInfo{}, err
	}
	perms := make([]Grant, 0, len(gs))
	for _, g := range gs {
		perms = append(perms, Grant{Permission: string(g.Permission), ScopeType: string(g.Scope.Type), ScopeID: g.Scope.ID})
	}
	info := SessionInfo{User: CurrentUser{
		ID: p.UserID, Username: p.Username, DisplayName: p.DisplayName, ServiceAccount: p.ServiceAccount, Permissions: perms,
	}}
	if p.HasSession() {
		info.Restriction = string(p.Restriction())
		info.MFA = &SessionMFA{Enrolled: p.MFAEnrolled(), Required: p.MFARequired()}
		info.SSO = p.SSO()
	}
	return info, nil
}

// loggedIn answers a finished login: the session cookie and the session, described
// like get-session would, with its restriction.
func loggedIn(ctx context.Context, grants GrantSource, privs PrivilegeSource, cookie SessionCookie, sess auth.Session) (*SessionOutput, error) {
	ctx = auth.WithPrincipal(ctx, sess.Principal)
	p, err := ResolvePrincipal(ctx, privs, sess.Principal)
	if err != nil {
		return nil, err
	}
	info, err := sessionInfo(auth.WithPrincipal(ctx, p), grants, p)
	if err != nil {
		return nil, err
	}
	return &SessionOutput{
		SetCookie: []string{cookie.New(sess.Token).String()},
		Body:      LoginResponse{Status: LoginAuthenticated, Session: &info},
	}, nil
}
