package v1

import (
	"context"
	"errors"
	"net/http"
	"net/url"

	"github.com/danielgtaylor/huma/v2"

	"github.com/synt0x-lab/triagex/internal/auth"
)

// AuthConfigInfo describes how people log in; the login page reads it.
type AuthConfigInfo struct {
	SSO        SSOInfo `json:"sso"`
	LocalLogin string  `json:"local_login" enum:"everyone,instance_admins_only" doc:"Who may log in with a password: everyone, or only instance administrators (break glass) once single sign-on is rolled out. Always everyone without single sign-on."`
}

// SSOInfo describes single sign-on.
type SSOInfo struct {
	Enabled bool   `json:"enabled" doc:"Single sign-on through an OpenID Connect identity provider is configured (auth.oidc)"`
	Label   string `json:"label,omitempty" doc:"Text of the login button (auth.oidc.button_label)"`
}

// GetAuthConfigOutput returns the login configuration.
type GetAuthConfigOutput struct {
	Body AuthConfigInfo
}

// SSOStartInput is the request of sso-start.
type SSOStartInput struct {
	ReturnTo string `query:"return_to" maxLength:"512" doc:"Path of the web UI to open after the login, e.g. /findings?severity=critical. Anything but a local path is ignored."`
}

// RedirectOutput is a redirect of the browser, with cookies.
type RedirectOutput struct {
	Status    int
	Location  string   `header:"Location"`
	SetCookie []string `header:"Set-Cookie"`
}

// SSOCallbackInput is what the identity provider sends to the redirect URI.
type SSOCallbackInput struct {
	Code             string `query:"code" maxLength:"4096"`
	State            string `query:"state" maxLength:"256"`
	Error            string `query:"error" maxLength:"256" doc:"Error code of the identity provider (e.g. access_denied)"`
	ErrorDescription string `query:"error_description" maxLength:"1024" doc:"Ignored; the error code is recorded in the audit log"`
	Login            string `cookie:"__Host-triagex_oidc" doc:"SSO login cookie set by sso-start"`
	// DevLogin is the same cookie without the __Host- prefix (auth.secure_cookie off,
	// development only).
	DevLogin string `cookie:"triagex_oidc" doc:"The SSO login cookie when auth.secure_cookie is off (development only)"`
}

// loginPage is where failed SSO logins land; the reason is a query parameter.
const loginPage = "/login"

func registerSSO(api huma.API, svc AuthService, cookie SessionCookie) {
	huma.Register(api, huma.Operation{
		OperationID: "get-auth-config",
		Method:      http.MethodGet,
		Path:        "/auth/config",
		Summary:     "Get the login configuration",
		Description: "Tells the login page whether single sign-on is configured, the text of its button, and whether local login is limited to instance administrators. Public.",
		Tags:        []string{"Authentication"},
		Security:    []map[string][]string{{}},
		Metadata:    map[string]any{metaPublic: true},
	}, func(ctx context.Context, _ *struct{}) (*GetAuthConfigOutput, error) {
		out := AuthConfigInfo{LocalLogin: string(auth.LocalLoginEveryone)}
		if svc.SSOEnabled() {
			out.SSO = SSOInfo{Enabled: true, Label: svc.SSOButtonLabel()}
			l, err := svc.LocalLoginSetting(ctx)
			if err != nil {
				return nil, err
			}
			out.LocalLogin = string(l)
		}
		return &GetAuthConfigOutput{Body: out}, nil
	})

	huma.Register(api, huma.Operation{
		OperationID:   "sso-start",
		Method:        http.MethodGet,
		Path:          "/auth/oidc/start",
		Summary:       "Start a single sign-on login",
		Description:   "Redirects the browser to the identity provider (authorization code flow with PKCE) and sets a login cookie, valid for ten minutes, that binds the callback to this browser. When the identity provider cannot be reached, it redirects to the login page with sso_error=unavailable. 404 when single sign-on is not configured. Opened by the browser, not called by scripts.",
		Tags:          []string{"Authentication"},
		DefaultStatus: http.StatusFound,
		Security:      []map[string][]string{{}},
		Metadata:      map[string]any{metaPublic: true},
		Errors:        []int{http.StatusNotFound},
	}, func(ctx context.Context, in *SSOStartInput) (*RedirectOutput, error) {
		start, err := svc.StartSSO(ctx, in.ReturnTo)
		if errors.Is(err, auth.ErrSSODisabled) {
			return nil, huma.Error404NotFound("Single sign-on is not configured.")
		}
		var se *auth.SSOError
		if errors.As(err, &se) {
			return redirectToLogin(se.Reason, nil), nil
		}
		if err != nil {
			return nil, err
		}
		return &RedirectOutput{
			Status:    http.StatusFound,
			Location:  start.URL,
			SetCookie: []string{cookie.NewSSO(start.Token, start.ExpiresAt).String()},
		}, nil
	})

	huma.Register(api, huma.Operation{
		OperationID:   "sso-callback",
		Method:        http.MethodGet,
		Path:          "/auth/oidc/callback",
		Summary:       "Finish a single sign-on login",
		Description:   "The redirect URI registered at the identity provider. Checks the state against the login cookie, redeems the code, verifies the ID token, finds or creates the account, synchronizes the roles of group mappings, sets the session cookie and redirects to the page the login started from. A failure redirects to the login page with sso_error set to failed, unavailable, expired, denied, account_exists, not_provisioned or disabled; details are recorded in the audit log (auth.sso_failure). The login cookie is cleared either way. 404 when single sign-on is not configured.",
		Tags:          []string{"Authentication"},
		DefaultStatus: http.StatusFound,
		Security:      []map[string][]string{{}},
		Metadata:      map[string]any{metaPublic: true},
		Errors:        []int{http.StatusNotFound},
	}, func(ctx context.Context, in *SSOCallbackInput) (*RedirectOutput, error) {
		token := in.Login
		if !cookie.Secure {
			token = in.DevLogin
		}
		res, err := svc.CompleteSSO(ctx, auth.SSOCallback{Token: token, State: in.State, Code: in.Code, Error: in.Error})
		if errors.Is(err, auth.ErrSSODisabled) {
			return nil, huma.Error404NotFound("Single sign-on is not configured.")
		}
		clearLogin := cookie.ClearSSO().String()
		var se *auth.SSOError
		if errors.As(err, &se) {
			return redirectToLogin(se.Reason, []string{clearLogin}), nil
		}
		if err != nil {
			return nil, err
		}
		return &RedirectOutput{
			Status:    http.StatusFound,
			Location:  auth.LocalPath(res.ReturnPath),
			SetCookie: []string{cookie.New(res.Session.Token).String(), clearLogin},
		}, nil
	})
}

// redirectToLogin sends the browser to the login page with the reason of a failed
// SSO login.
func redirectToLogin(reason string, cookies []string) *RedirectOutput {
	return &RedirectOutput{
		Status:    http.StatusFound,
		Location:  loginPage + "?" + url.Values{"sso_error": {reason}}.Encode(),
		SetCookie: cookies,
	}
}
