package v1

import (
	"context"
	"net/http"
	"time"

	"github.com/danielgtaylor/huma/v2"

	"github.com/synt0x-lab/triagex/internal/access"
	"github.com/synt0x-lab/triagex/internal/authz"
)

// GroupMapping maps a group of the identity provider to a role in a scope.
type GroupMapping struct {
	ID        int64        `json:"id"`
	Group     string       `json:"group" example:"team-payments-dev" doc:"A value of the groups claim, compared exactly"`
	Role      string       `json:"role" enum:"security_lead,security_analyst,security_auditor,security_champion,security_tester,team_owner,team_member,team_viewer"`
	ScopeType string       `json:"scope_type" enum:"global,team,product"`
	Team      *ScopeObject `json:"team,omitempty" doc:"Set for team-scoped mappings"`
	Product   *ScopeObject `json:"product,omitempty" doc:"Set for product-scoped mappings"`
	CreatedAt time.Time    `json:"created_at"`
}

func groupMappingOut(m access.GroupMapping) GroupMapping {
	return GroupMapping{
		ID: m.ID, Group: m.Group, Role: string(m.Role), ScopeType: string(m.Scope.Type),
		Team: scopeObject(m.Team), Product: scopeObject(m.Product), CreatedAt: m.CreatedAt,
	}
}

// GroupMappingListOutput returns the group mappings.
type GroupMappingListOutput struct {
	Body struct {
		Items []GroupMapping `json:"items" nullable:"false"`
	}
}

// GroupMappingOutput returns a group mapping.
type GroupMappingOutput struct {
	Body GroupMapping
}

// CreateGroupMappingInput is the request of create-group-mapping.
type CreateGroupMappingInput struct {
	Body struct {
		Group     string `json:"group" minLength:"1" maxLength:"255"`
		Role      string `json:"role" enum:"security_lead,security_analyst,security_auditor,security_champion,security_tester,team_owner,team_member,team_viewer"`
		ScopeType string `json:"scope_type" enum:"global,team,product"`
		ScopeID   int64  `json:"scope_id,omitempty" doc:"Team or product ID; absent for the global scope"`
	}
}

// LinkIdentityInput is the request of link-user-identity.
type LinkIdentityInput struct {
	IDPath
	Body struct {
		Subject string `json:"subject" minLength:"1" maxLength:"255" doc:"The identity provider's ID of the person (the sub claim of their ID tokens)"`
	}
}

func registerGroupMappings(api huma.API, svc *access.Service) {
	tags := []string{"Settings"}

	huma.Register(api, huma.Operation{
		OperationID: "list-group-mappings",
		Method:      http.MethodGet,
		Path:        "/settings/group-mappings",
		Summary:     "List single sign-on group mappings",
		Description: "Groups of the identity provider mapped to roles. Requires user.manage in the global scope (instance administrators).",
		Tags:        tags,
		Errors:      []int{http.StatusForbidden},
	}, func(ctx context.Context, _ *struct{}) (*GroupMappingListOutput, error) {
		ms, err := svc.ListGroupMappings(ctx)
		if err != nil {
			return nil, accessError(err)
		}
		out := &GroupMappingListOutput{}
		out.Body.Items = make([]GroupMapping, 0, len(ms))
		for _, m := range ms {
			out.Body.Items = append(out.Body.Items, groupMappingOut(m))
		}
		return out, nil
	})

	huma.Register(api, huma.Operation{
		OperationID:   "create-group-mapping",
		Method:        http.MethodPost,
		Path:          "/settings/group-mappings",
		Summary:       "Map a single sign-on group to a role",
		Description:   "Every person whose ID token lists the group gets the role in the scope at their next single sign-on login, as an assignment with the source oidc. Instance administrator and machine roles cannot be mapped (422): administrators stay local accounts. Requires user.manage in the global scope; audited. 409 sso_disabled without single sign-on, 409 mapping_exists for a duplicate, 409 scope_archived for an archived team or product.",
		Tags:          tags,
		MaxBodyBytes:  accessBodyLimit,
		DefaultStatus: http.StatusCreated,
		Errors:        []int{http.StatusForbidden, http.StatusConflict, http.StatusUnprocessableEntity},
	}, func(ctx context.Context, in *CreateGroupMappingInput) (*GroupMappingOutput, error) {
		b := in.Body
		m, err := svc.CreateGroupMapping(ctx, access.GroupMappingInput{
			Group: b.Group, Role: authz.Role(b.Role), Scope: authz.Scope{Type: authz.ScopeType(b.ScopeType), ID: b.ScopeID},
		})
		if err != nil {
			return nil, accessError(err)
		}
		return &GroupMappingOutput{Body: groupMappingOut(m)}, nil
	})

	huma.Register(api, huma.Operation{
		OperationID:   "delete-group-mapping",
		Method:        http.MethodDelete,
		Path:          "/settings/group-mappings/{id}",
		Summary:       "Delete a single sign-on group mapping",
		Description:   "Removes the mapping and, at once, the assignments it gave that no other mapping justifies for the groups of their holder's last login. Requires user.manage in the global scope; audited.",
		Tags:          tags,
		DefaultStatus: http.StatusNoContent,
		Errors:        []int{http.StatusForbidden, http.StatusNotFound},
	}, func(ctx context.Context, in *IDPath) (*struct{}, error) {
		return nil, accessError(svc.DeleteGroupMapping(ctx, in.ID))
	})

	huma.Register(api, huma.Operation{
		OperationID:  "link-user-identity",
		Method:       http.MethodPut,
		Path:         "/users/{id}/identity",
		Summary:      "Link a user to a single sign-on identity",
		Description:  "Links an existing account to the person's identity at the configured identity provider, so that their first single sign-on login uses it (e.g. when moving to single sign-on). Requires user.manage; audited. 409 sso_disabled, identity_exists (unlink first) or identity_taken (another user has it).",
		Tags:         []string{"Users"},
		MaxBodyBytes: accessBodyLimit,
		Errors:       []int{http.StatusForbidden, http.StatusNotFound, http.StatusConflict, http.StatusUnprocessableEntity},
	}, func(ctx context.Context, in *LinkIdentityInput) (*UserOutput, error) {
		u, err := svc.LinkIdentity(ctx, in.ID, in.Body.Subject)
		if err != nil {
			return nil, accessError(err)
		}
		return &UserOutput{Body: userOut(u)}, nil
	})

	huma.Register(api, huma.Operation{
		OperationID: "unlink-user-identity",
		Method:      http.MethodDelete,
		Path:        "/users/{id}/identity",
		Summary:     "Unlink a user from their single sign-on identity",
		Description: "Removes the link. The user's sessions and their roles from group mappings end with it; the next single sign-on login with the identity follows the rules of a first login. Requires user.manage; audited. 409 sso_disabled, or self (administrators cannot unlink themselves).",
		Tags:        []string{"Users"},
		Errors:      []int{http.StatusForbidden, http.StatusNotFound, http.StatusConflict},
	}, func(ctx context.Context, in *IDPath) (*UserOutput, error) {
		u, err := svc.UnlinkIdentity(ctx, in.ID)
		if err != nil {
			return nil, accessError(err)
		}
		return &UserOutput{Body: userOut(u)}, nil
	})
}
