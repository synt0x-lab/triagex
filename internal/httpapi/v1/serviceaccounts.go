package v1

import (
	"context"
	"net/http"
	"time"

	"github.com/danielgtaylor/huma/v2"

	"github.com/synt0x-lab/triagex/internal/access"
)

// ServiceAccount is a non-human identity used by pipelines through API tokens.
type ServiceAccount struct {
	ID          int64        `json:"id"`
	Username    string       `json:"username" example:"payments-ci"`
	DisplayName string       `json:"display_name" example:"Payments CI pipeline"`
	Disabled    bool         `json:"disabled" doc:"The tokens of a disabled service account are rejected"`
	Team        *ScopeObject `json:"team,omitempty" doc:"The owning team; absent for instance-level service accounts"`
	CreatedAt   time.Time    `json:"created_at"`
}

func serviceAccountOut(sa access.ServiceAccount) ServiceAccount {
	return ServiceAccount{
		ID: sa.ID, Username: sa.Username, DisplayName: sa.DisplayName, Disabled: sa.Disabled,
		Team: scopeObject(sa.Team), CreatedAt: sa.CreatedAt,
	}
}

// ServiceAccountList is a page of service accounts.
type ServiceAccountList struct {
	Items      []ServiceAccount `json:"items" nullable:"false"`
	NextCursor string           `json:"next_cursor,omitempty" doc:"Cursor of the next page; absent on the last page"`
}

// ListServiceAccountsInput is the request of the list-service-accounts operation.
type ListServiceAccountsInput struct {
	Q               string `query:"q" maxLength:"128" doc:"Only service accounts whose username or name contains this text (case-insensitive)"`
	TeamID          int64  `query:"team_id" minimum:"0" doc:"Only service accounts of this team"`
	IncludeDisabled bool   `query:"include_disabled" doc:"Also list disabled service accounts"`
	Limit           int    `query:"limit" minimum:"1" maximum:"200" default:"50" doc:"Maximum number of items"`
	Cursor          string `query:"cursor" maxLength:"1024" doc:"next_cursor of the previous page"`
}

// ServiceAccountOutput returns a service account.
type ServiceAccountOutput struct {
	Body ServiceAccount
}

// ServiceAccountListOutput returns a page of service accounts.
type ServiceAccountListOutput struct {
	Body ServiceAccountList
}

// CreateServiceAccountInput is the request of the create-service-account operation.
type CreateServiceAccountInput struct {
	Body struct {
		Username    string `json:"username" minLength:"2" maxLength:"64" example:"payments-ci"`
		DisplayName string `json:"display_name" minLength:"1" maxLength:"128" example:"Payments CI pipeline"`
		TeamID      int64  `json:"team_id,omitempty" minimum:"0" doc:"Owning team; omit for an instance-level service account (requires service_account.manage in the global scope)"`
	}
}

// UpdateServiceAccountInput is the request of the update-service-account operation.
type UpdateServiceAccountInput struct {
	IDPath
	Body struct {
		DisplayName *string `json:"display_name,omitempty" minLength:"1" maxLength:"128"`
		Disabled    *bool   `json:"disabled,omitempty" doc:"Disable (true) or enable (false) the service account. Tokens are kept but rejected while it is disabled."`
	}
}

// APIToken describes an API token. The token itself is only returned once, when
// it is created.
type APIToken struct {
	ID         int64      `json:"id"`
	Name       string     `json:"name" example:"github-actions"`
	Hint       string     `json:"hint" example:"tgx_K3QZ" doc:"The beginning of the token, to recognize it"`
	CreatedAt  time.Time  `json:"created_at"`
	CreatedBy  *UserRef   `json:"created_by,omitempty" doc:"The user who created the token, if known"`
	ExpiresAt  time.Time  `json:"expires_at"`
	LastUsedAt *time.Time `json:"last_used_at,omitempty" doc:"Last use, recorded at most once per minute"`
	LastUsedIP string     `json:"last_used_ip,omitempty"`
}

func tokenOut(t access.Token) APIToken {
	out := APIToken{
		ID: t.ID, Name: t.Name, Hint: t.Hint, CreatedAt: t.CreatedAt, ExpiresAt: t.ExpiresAt,
		LastUsedAt: optionalTime(t.LastUsedAt), LastUsedIP: t.LastUsedIP,
	}
	if t.CreatedBy.ID != 0 {
		out.CreatedBy = &UserRef{ID: t.CreatedBy.ID, Username: t.CreatedBy.Username}
	}
	return out
}

// APITokenListOutput returns the tokens of a service account.
type APITokenListOutput struct {
	Body struct {
		Items []APIToken `json:"items" nullable:"false"`
	}
}

// ServiceAccountPath identifies a service account.
type ServiceAccountPath struct {
	ServiceAccountID int64 `path:"id" minimum:"1" doc:"Service account ID"`
}

// CreateAPITokenInput is the request of the create-api-token operation.
type CreateAPITokenInput struct {
	ServiceAccountPath
	Body struct {
		Name      string    `json:"name" minLength:"1" maxLength:"128" example:"github-actions" doc:"Unique per service account, e.g. the pipeline that uses the token"`
		ExpiresAt time.Time `json:"expires_at" doc:"Required; at least one hour and at most auth.api_token_max_lifetime (default 365 days) ahead"`
	}
}

// CreatedAPIToken is a new API token with its secret value.
type CreatedAPIToken struct {
	APIToken
	Token string `json:"token" example:"tgx_K3QZ..." doc:"The token. It is shown only once and cannot be retrieved again."`
}

// CreateAPITokenOutput returns a new API token.
type CreateAPITokenOutput struct {
	Body CreatedAPIToken
}

// DeleteAPITokenInput is the request of the delete-api-token operation.
type DeleteAPITokenInput struct {
	ServiceAccountPath
	TokenID int64 `path:"token_id" minimum:"1" doc:"Token ID"`
}

func registerServiceAccounts(api huma.API, svc *access.Service) {
	tags := []string{"Service accounts"}

	huma.Register(api, huma.Operation{
		OperationID: "list-service-accounts",
		Method:      http.MethodGet,
		Path:        "/service-accounts",
		Summary:     "List service accounts",
		Description: "Returns the service accounts the caller manages (service_account.manage on their team, or globally), ordered by username.",
		Tags:        tags,
		Errors:      []int{http.StatusUnprocessableEntity},
	}, func(ctx context.Context, in *ListServiceAccountsInput) (*ServiceAccountListOutput, error) {
		page, err := svc.ListServiceAccounts(ctx, access.ServiceAccountListOptions{
			Query: in.Q, TeamID: in.TeamID, IncludeDisabled: in.IncludeDisabled, Limit: in.Limit, Cursor: in.Cursor,
		})
		if err != nil {
			return nil, accessError(err)
		}
		out := &ServiceAccountListOutput{Body: ServiceAccountList{
			Items: make([]ServiceAccount, 0, len(page.Items)), NextCursor: page.NextCursor,
		}}
		for i := range page.Items {
			out.Body.Items = append(out.Body.Items, serviceAccountOut(page.Items[i]))
		}
		return out, nil
	})

	huma.Register(api, huma.Operation{
		OperationID:   "create-service-account",
		Method:        http.MethodPost,
		Path:          "/service-accounts",
		Summary:       "Create a service account",
		Description:   "Creates a service account owned by a team (service_account.manage on the team) or by the instance. It has no roles and no tokens until they are granted and created; it can only receive the machine roles (service_account, service_account_reader), and only within its team.",
		Tags:          tags,
		MaxBodyBytes:  accessBodyLimit,
		DefaultStatus: http.StatusCreated,
		Errors:        []int{http.StatusForbidden, http.StatusConflict, http.StatusUnprocessableEntity},
	}, func(ctx context.Context, in *CreateServiceAccountInput) (*ServiceAccountOutput, error) {
		b := in.Body
		sa, err := svc.CreateServiceAccount(ctx, access.ServiceAccountInput{
			Username: b.Username, DisplayName: b.DisplayName, TeamID: b.TeamID,
		})
		if err != nil {
			return nil, accessError(err)
		}
		return &ServiceAccountOutput{Body: serviceAccountOut(sa)}, nil
	})

	huma.Register(api, huma.Operation{
		OperationID: "get-service-account",
		Method:      http.MethodGet,
		Path:        "/service-accounts/{id}",
		Summary:     "Get a service account",
		Tags:        tags,
		Errors:      []int{http.StatusNotFound},
	}, func(ctx context.Context, in *IDPath) (*ServiceAccountOutput, error) {
		sa, err := svc.GetServiceAccount(ctx, in.ID)
		if err != nil {
			return nil, accessError(err)
		}
		return &ServiceAccountOutput{Body: serviceAccountOut(sa)}, nil
	})

	huma.Register(api, huma.Operation{
		OperationID:  "update-service-account",
		Method:       http.MethodPatch,
		Path:         "/service-accounts/{id}",
		Summary:      "Change, disable or enable a service account",
		Description:  "Only the given fields change. The owning team cannot be changed.",
		Tags:         tags,
		MaxBodyBytes: accessBodyLimit,
		Errors:       []int{http.StatusNotFound, http.StatusUnprocessableEntity},
	}, func(ctx context.Context, in *UpdateServiceAccountInput) (*ServiceAccountOutput, error) {
		sa, err := svc.UpdateServiceAccount(ctx, in.ID, access.ServiceAccountPatch{
			DisplayName: in.Body.DisplayName, Disabled: in.Body.Disabled,
		})
		if err != nil {
			return nil, accessError(err)
		}
		return &ServiceAccountOutput{Body: serviceAccountOut(sa)}, nil
	})

	huma.Register(api, huma.Operation{
		OperationID:   "delete-service-account",
		Method:        http.MethodDelete,
		Path:          "/service-accounts/{id}",
		Summary:       "Delete a service account",
		Description:   "Deletes the service account with its tokens and role assignments. The audit log keeps its history.",
		Tags:          tags,
		DefaultStatus: http.StatusNoContent,
		Errors:        []int{http.StatusNotFound},
	}, func(ctx context.Context, in *IDPath) (*struct{}, error) {
		return nil, accessError(svc.DeleteServiceAccount(ctx, in.ID))
	})

	huma.Register(api, huma.Operation{
		OperationID: "list-api-tokens",
		Method:      http.MethodGet,
		Path:        "/service-accounts/{id}/tokens",
		Summary:     "List the API tokens of a service account",
		Description: "Newest first, including expired tokens. The tokens themselves are never returned again.",
		Tags:        tags,
		Errors:      []int{http.StatusNotFound},
	}, func(ctx context.Context, in *ServiceAccountPath) (*APITokenListOutput, error) {
		tokens, err := svc.ListTokens(ctx, in.ServiceAccountID)
		if err != nil {
			return nil, accessError(err)
		}
		out := &APITokenListOutput{}
		out.Body.Items = make([]APIToken, 0, len(tokens))
		for i := range tokens {
			out.Body.Items = append(out.Body.Items, tokenOut(tokens[i]))
		}
		return out, nil
	})

	huma.Register(api, huma.Operation{
		OperationID:   "create-api-token",
		Method:        http.MethodPost,
		Path:          "/service-accounts/{id}/tokens",
		Summary:       "Create an API token",
		Description:   "Returns the token once; store it in the pipeline's secret store. Send it as `Authorization: Bearer <token>`.",
		Tags:          tags,
		MaxBodyBytes:  accessBodyLimit,
		DefaultStatus: http.StatusCreated,
		Errors:        []int{http.StatusNotFound, http.StatusConflict, http.StatusUnprocessableEntity},
	}, func(ctx context.Context, in *CreateAPITokenInput) (*CreateAPITokenOutput, error) {
		tok, err := svc.CreateToken(ctx, in.ServiceAccountID, access.TokenInput{Name: in.Body.Name, ExpiresAt: in.Body.ExpiresAt})
		if err != nil {
			return nil, accessError(err)
		}
		return &CreateAPITokenOutput{Body: CreatedAPIToken{APIToken: tokenOut(tok.Token), Token: tok.Secret}}, nil
	})

	huma.Register(api, huma.Operation{
		OperationID:   "delete-api-token",
		Method:        http.MethodDelete,
		Path:          "/service-accounts/{id}/tokens/{token_id}",
		Summary:       "Revoke an API token",
		Description:   "The token stops working immediately.",
		Tags:          tags,
		DefaultStatus: http.StatusNoContent,
		Errors:        []int{http.StatusNotFound},
	}, func(ctx context.Context, in *DeleteAPITokenInput) (*struct{}, error) {
		return nil, accessError(svc.RevokeToken(ctx, in.ServiceAccountID, in.TokenID))
	})
}
