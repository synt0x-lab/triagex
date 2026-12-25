package v1

import (
	"context"
	"errors"
	"net/http"
	"time"

	"github.com/danielgtaylor/huma/v2"

	"github.com/synt0x-lab/triagex/internal/access"
	"github.com/synt0x-lab/triagex/internal/auth"
)

// Multi-factor authentication: the user's own factor, the instance
// setting and the restriction of sessions that must enroll or change the password.

// MFAService is the part of auth.Service that manages the caller's own factor.
type MFAService interface {
	MFAStatus(ctx context.Context, p auth.Principal) (auth.MFAStatus, error)
	StartTOTP(ctx context.Context, p auth.Principal, password string, proof auth.Proof) (auth.Enrollment, error)
	ConfirmTOTP(ctx context.Context, p auth.Principal, code string) ([]string, error)
	RegenerateRecoveryCodes(ctx context.Context, p auth.Principal, password string, proof auth.Proof) ([]string, error)
	RemoveMFA(ctx context.Context, p auth.Principal, password string, proof auth.Proof) error
}

// PrivilegeSource tells whether the caller holds a privileged role (authz.RBAC).
type PrivilegeSource interface {
	Privileged(ctx context.Context) (bool, error)
}

// ResolvePrincipal decides whether the MFA setting requires a factor for p, loading
// the caller's roles only when the setting depends on them; ctx must carry p. A nil
// source counts nobody as privileged (setups without role-based access control).
func ResolvePrincipal(ctx context.Context, privs PrivilegeSource, p auth.Principal) (auth.Principal, error) {
	privileged := false
	if p.NeedsPrivilegeCheck() && privs != nil {
		var err error
		if privileged, err = privs.Privileged(ctx); err != nil {
			return auth.Principal{}, err
		}
	}
	return p.ResolveMFA(privileged), nil
}

// MFAStatusBody describes the caller's second factor.
type MFAStatusBody struct {
	Enrolled          bool       `json:"enrolled" doc:"The user has a confirmed second factor"`
	Required          bool       `json:"required" doc:"The instance setting requires a second factor for the user; it cannot be removed then"`
	Since             *time.Time `json:"since,omitempty" doc:"When the factor was set up"`
	LastUsedAt        *time.Time `json:"last_used_at,omitempty"`
	RecoveryCodesLeft int64      `json:"recovery_codes_left" doc:"Unused recovery codes; generate new ones when few are left"`
}

// MFAStatusOutput returns the caller's second factor.
type MFAStatusOutput struct {
	Body MFAStatusBody
}

// CredentialsBody is the current password and, when the user has a factor, a code.
type CredentialsBody struct {
	CurrentPassword string `json:"current_password" minLength:"1" maxLength:"1024"`
	ProofBody
}

// StartTOTPInput is the request of start-totp-enrollment.
type StartTOTPInput struct {
	Body CredentialsBody
}

// TOTPEnrollment is a started enrollment.
type TOTPEnrollment struct {
	Secret    string    `json:"secret" doc:"The key in base32, for entering it by hand; shown only now"`
	URI       string    `json:"uri" doc:"otpauth URI for the QR code; it contains the key"`
	ExpiresAt time.Time `json:"expires_at" doc:"Confirm before this time"`
}

// StartTOTPOutput returns a started enrollment.
type StartTOTPOutput struct {
	Body TOTPEnrollment
}

// ConfirmTOTPInput is the request of confirm-totp-enrollment.
type ConfirmTOTPInput struct {
	Body struct {
		Code string `json:"code" minLength:"1" maxLength:"16" doc:"A code that the authenticator app shows for the new key"`
	}
}

// RecoveryCodes are new recovery codes, shown once.
type RecoveryCodes struct {
	RecoveryCodes []string `json:"recovery_codes" nullable:"false" doc:"Single-use codes for logging in without the device; store them safely, they are shown only now"`
}

// RecoveryCodesOutput returns new recovery codes.
type RecoveryCodesOutput struct {
	Body RecoveryCodes
}

// CredentialsInput is a request with the current password and a code.
type CredentialsInput struct {
	Body CredentialsBody
}

// AuthSettingsBody are the instance's authentication settings.
type AuthSettingsBody struct {
	MFA             string `json:"mfa" enum:"optional,required_for_privileged,required_for_all" doc:"Who must use a second factor: nobody (optional), the instance administrators and the security lead, analyst and auditor roles in any scope (required_for_privileged, the default), or every person (required_for_all). Service accounts never; they use API tokens. Single sign-on logins are not asked: the identity provider is responsible for their second factor."`
	LocalLogin      string `json:"local_login,omitempty" enum:"everyone,instance_admins_only" doc:"Who may log in with a password: everyone (the default), or only instance administrators once single sign-on is rolled out (break glass). Can only be limited when single sign-on is configured (409 sso_disabled). Unchanged when absent."`
	SSOInactiveDays *int   `json:"sso_inactive_days,omitempty" minimum:"0" maximum:"3650" doc:"People with a single sign-on identity who are not instance administrators and have not logged in through it for this many days are disabled by a daily job; their next single sign-on login enables them again. 0 switches it off; 90 by default. Unchanged when absent."`
}

// AuthSettingsView are the authentication settings as read.
type AuthSettingsView struct {
	MFA             string `json:"mfa" enum:"optional,required_for_privileged,required_for_all"`
	LocalLogin      string `json:"local_login" enum:"everyone,instance_admins_only"`
	SSOInactiveDays int    `json:"sso_inactive_days" doc:"Days of single sign-on inactivity after which people are disabled; 0 never"`
	SSOEnabled      bool   `json:"sso_enabled" doc:"Single sign-on is configured (auth.oidc in the configuration file)"`
}

func authSettingsView(st access.AuthSettings) AuthSettingsView {
	v := AuthSettingsView{MFA: string(st.MFA), LocalLogin: string(st.LocalLogin), SSOEnabled: st.SSOEnabled}
	if st.SSOInactiveDays != nil {
		v.SSOInactiveDays = *st.SSOInactiveDays
	}
	return v
}

// AuthSettingsOutput returns the authentication settings.
type AuthSettingsOutput struct {
	Body AuthSettingsView
}

// UpdateAuthSettingsInput is the request of update-auth-settings.
type UpdateAuthSettingsInput struct {
	Body AuthSettingsBody
}

// mfaConflictMessages explain the conflict reasons of the own-factor operations.
var mfaConflictMessages = map[string]string{
	"not_enrolled":           "You have not set up two-factor authentication.",
	"no_pending_enrollment":  "Start the setup again: it was not started or has expired.",
	"mfa_required_by_policy": "The instance setting requires two-factor authentication for you; you can replace the device but not remove it.",
}

// mfaError translates errors of the own-factor operations into API problems.
func mfaError(err error) error {
	switch {
	case err == nil:
		return nil
	case errors.Is(err, auth.ErrNoSession):
		return huma.Error403Forbidden("This operation is not available with API tokens.")
	case errors.Is(err, auth.ErrInvalidCredentials):
		return huma.Error422UnprocessableEntity("The current password is wrong.", &huma.ErrorDetail{
			Location: "body.current_password", Message: "wrong password", Value: map[string]any{"reason": "wrong_password"},
		})
	case errors.Is(err, auth.ErrInvalidCode):
		return huma.Error422UnprocessableEntity("The code is wrong or was used already.", &huma.ErrorDetail{
			Location: "body.code", Message: "wrong code", Value: map[string]any{"reason": "wrong_code"},
		})
	case errors.Is(err, auth.ErrCodeRequired):
		return huma.Error422UnprocessableEntity("A code of your authenticator app or a recovery code is required.", &huma.ErrorDetail{
			Location: "body.code", Message: "code required", Value: map[string]any{"reason": "code_required"},
		})
	case errors.Is(err, auth.ErrNotEnrolled):
		return conflict(mfaConflictMessages, "not_enrolled", "")
	case errors.Is(err, auth.ErrNoPendingEnrollment):
		return conflict(mfaConflictMessages, "no_pending_enrollment", "")
	case errors.Is(err, auth.ErrMFARequiredByPolicy):
		return conflict(mfaConflictMessages, "mfa_required_by_policy", "")
	case errors.Is(err, auth.ErrThrottled):
		return throttled(err)
	}
	return err
}

func optionalTimePtr(t time.Time) *time.Time {
	if t.IsZero() {
		return nil
	}
	return &t
}

func registerMFA(api huma.API, svc MFAService) {
	tags := []string{"Authentication"}
	credentialErrors := []int{http.StatusForbidden, http.StatusConflict, http.StatusUnprocessableEntity, http.StatusTooManyRequests}

	huma.Register(api, huma.Operation{
		OperationID: "get-mfa",
		Method:      http.MethodGet,
		Path:        "/auth/mfa",
		Summary:     "Get the own two-factor authentication",
		Description: "Whether the caller has a second factor, since when, and how many recovery codes are left. Not available with API tokens.",
		Tags:        tags,
		Security:    sessionOnlySecurity,
		Metadata:    sessionOnlyAllowing(enrollmentRestriction),
		Errors:      []int{http.StatusForbidden},
	}, func(ctx context.Context, _ *struct{}) (*MFAStatusOutput, error) {
		p, err := principal(ctx)
		if err != nil {
			return nil, err
		}
		st, err := svc.MFAStatus(ctx, p)
		if err != nil {
			return nil, mfaError(err)
		}
		return &MFAStatusOutput{Body: MFAStatusBody{
			Enrolled: st.Enrolled, Required: p.MFARequired(), Since: optionalTimePtr(st.Since),
			LastUsedAt: optionalTimePtr(st.LastUsedAt), RecoveryCodesLeft: st.RecoveryCodesLeft,
		}}, nil
	})

	huma.Register(api, huma.Operation{
		OperationID:  "start-totp-enrollment",
		Method:       http.MethodPost,
		Path:         "/auth/mfa/totp",
		Summary:      "Start setting up an authenticator app",
		Description:  "Creates a new key and returns it with the otpauth URI for the QR code; confirm-totp-enrollment with a code of the app finishes the setup within ten minutes. Needs the current password, and to replace an existing factor also a code (or a recovery code). A wrong password or code counts towards the login lockout and the client's failure limit. A second call replaces an unfinished setup. Not available with API tokens.",
		Tags:         tags,
		MaxBodyBytes: authBodyLimit,
		Security:     sessionOnlySecurity,
		Metadata:     sessionOnlyAllowing(enrollmentRestriction),
		Errors:       credentialErrors,
	}, func(ctx context.Context, in *StartTOTPInput) (*StartTOTPOutput, error) {
		p, err := principal(ctx)
		if err != nil {
			return nil, err
		}
		e, err := svc.StartTOTP(ctx, p, in.Body.CurrentPassword, in.Body.proof())
		if err != nil {
			return nil, mfaError(err)
		}
		return &StartTOTPOutput{Body: TOTPEnrollment{Secret: e.Secret, URI: e.URI, ExpiresAt: e.ExpiresAt}}, nil
	})

	huma.Register(api, huma.Operation{
		OperationID:  "confirm-totp-enrollment",
		Method:       http.MethodPost,
		Path:         "/auth/mfa/totp/confirm",
		Summary:      "Finish setting up an authenticator app",
		Description:  "Takes a code of the app for the key of start-totp-enrollment. The new factor replaces an existing one, ten new recovery codes are returned (only now), and every other session of the user ends. 409 no_pending_enrollment when the setup was not started or has expired. Not available with API tokens.",
		Tags:         tags,
		MaxBodyBytes: authBodyLimit,
		Security:     sessionOnlySecurity,
		Metadata:     sessionOnlyAllowing(enrollmentRestriction),
		Errors:       []int{http.StatusForbidden, http.StatusConflict, http.StatusUnprocessableEntity},
	}, func(ctx context.Context, in *ConfirmTOTPInput) (*RecoveryCodesOutput, error) {
		p, err := principal(ctx)
		if err != nil {
			return nil, err
		}
		codes, err := svc.ConfirmTOTP(ctx, p, in.Body.Code)
		if err != nil {
			return nil, mfaError(err)
		}
		return &RecoveryCodesOutput{Body: RecoveryCodes{RecoveryCodes: codes}}, nil
	})

	huma.Register(api, huma.Operation{
		OperationID:  "regenerate-recovery-codes",
		Method:       http.MethodPost,
		Path:         "/auth/mfa/recovery-codes",
		Summary:      "Replace the own recovery codes",
		Description:  "Returns ten new recovery codes (only now); the old ones stop working. Needs the current password and a code (or a recovery code). Not available with API tokens.",
		Tags:         tags,
		MaxBodyBytes: authBodyLimit,
		Security:     sessionOnlySecurity,
		Metadata:     sessionOnlyMetadata,
		Errors:       credentialErrors,
	}, func(ctx context.Context, in *CredentialsInput) (*RecoveryCodesOutput, error) {
		p, err := principal(ctx)
		if err != nil {
			return nil, err
		}
		codes, err := svc.RegenerateRecoveryCodes(ctx, p, in.Body.CurrentPassword, in.Body.proof())
		if err != nil {
			return nil, mfaError(err)
		}
		return &RecoveryCodesOutput{Body: RecoveryCodes{RecoveryCodes: codes}}, nil
	})

	huma.Register(api, huma.Operation{
		OperationID:   "delete-mfa",
		Method:        http.MethodDelete,
		Path:          "/auth/mfa",
		Summary:       "Remove the own two-factor authentication",
		Description:   "Removes the factor and the recovery codes. Needs the current password and a code (or a recovery code). 409 mfa_required_by_policy while the instance setting requires a factor for the user. Not available with API tokens.",
		Tags:          tags,
		MaxBodyBytes:  authBodyLimit,
		DefaultStatus: http.StatusNoContent,
		Security:      sessionOnlySecurity,
		Metadata:      sessionOnlyMetadata,
		Errors:        credentialErrors,
	}, func(ctx context.Context, in *CredentialsInput) (*struct{}, error) {
		p, err := principal(ctx)
		if err != nil {
			return nil, err
		}
		return nil, mfaError(svc.RemoveMFA(ctx, p, in.Body.CurrentPassword, in.Body.proof()))
	})
}

func registerAuthSettings(api huma.API, svc *access.Service) {
	tags := []string{"Settings"}

	huma.Register(api, huma.Operation{
		OperationID: "get-auth-settings",
		Method:      http.MethodGet,
		Path:        "/settings/auth",
		Summary:     "Get the authentication settings",
		Description: "Requires user.manage in the global scope (instance administrators).",
		Tags:        tags,
		Errors:      []int{http.StatusForbidden},
	}, func(ctx context.Context, _ *struct{}) (*AuthSettingsOutput, error) {
		st, err := svc.GetAuthSettings(ctx)
		if err != nil {
			return nil, accessError(err)
		}
		return &AuthSettingsOutput{Body: authSettingsView(st)}, nil
	})

	huma.Register(api, huma.Operation{
		OperationID:  "update-auth-settings",
		Method:       http.MethodPut,
		Path:         "/settings/auth",
		Summary:      "Change the authentication settings",
		Description:  "Requires user.manage in the global scope (instance administrators); audited. Requiring a second factor restricts the sessions of the affected users without one, the caller's included, to setting it up from their next request on.",
		Tags:         tags,
		MaxBodyBytes: accessBodyLimit,
		Errors:       []int{http.StatusForbidden, http.StatusConflict, http.StatusUnprocessableEntity},
	}, func(ctx context.Context, in *UpdateAuthSettingsInput) (*AuthSettingsOutput, error) {
		st, err := svc.UpdateAuthSettings(ctx, access.AuthSettings{
			MFA: auth.MFAPolicy(in.Body.MFA), LocalLogin: auth.LocalLogin(in.Body.LocalLogin), SSOInactiveDays: in.Body.SSOInactiveDays,
		})
		if err != nil {
			return nil, accessError(err)
		}
		return &AuthSettingsOutput{Body: authSettingsView(st)}, nil
	})
}
