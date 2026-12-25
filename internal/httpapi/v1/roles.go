package v1

import (
	"context"
	"net/http"
	"time"

	"github.com/danielgtaylor/huma/v2"

	"github.com/synt0x-lab/triagex/internal/access"
	"github.com/synt0x-lab/triagex/internal/authz"
)

// The enum tags of roles, scope types and permissions repeat authz.Roles,
// authz.ScopeTypes and authz.Permissions (struct tags cannot refer to them);
// TestEnumTagsMatchAuthz keeps them in sync.

// RoleInfo describes a role.
type RoleInfo struct {
	Machine      bool     `json:"machine" doc:"Machine roles can only be granted to service accounts, all other roles only to people"`
	Role         string   `json:"role" enum:"instance_admin,security_lead,security_analyst,security_auditor,security_champion,security_tester,team_owner,team_member,team_viewer,service_account,service_account_reader"`
	Scopes       []string `json:"scopes" nullable:"false" enum:"global,team,product" doc:"Scope types the role can be assigned in"`
	Permissions  []string `json:"permissions" nullable:"false" enum:"team.create,team.manage,catalog.view,catalog.manage,user.view,user.manage,role.view,role.assign.platform,role.assign.security,role.assign.team,service_account.manage,audit.view,scan.import,scan.view,scan.report.read,scan.report.read_sensitive,finding.view,finding.triage,finding.triage.approve,finding.triage.propose,finding.assign,finding.comment,triage_policy.manage,sla_policy.manage,saved_filter.publish,tag.manage,finding.export,settings.manage,integration.manage,finding.ticket,risk_policy.manage,finding.create,assessment.manage" doc:"Permissions the role grants within its scope"`
	AssignedWith string   `json:"assigned_with" enum:"team.create,team.manage,catalog.view,catalog.manage,user.view,user.manage,role.view,role.assign.platform,role.assign.security,role.assign.team,service_account.manage,audit.view,scan.import,scan.view,scan.report.read,scan.report.read_sensitive,finding.view,finding.triage,finding.triage.approve,finding.triage.propose,finding.assign,finding.comment,triage_policy.manage,sla_policy.manage,saved_filter.publish,tag.manage,finding.export,settings.manage,integration.manage,finding.ticket,risk_policy.manage,finding.create,assessment.manage" doc:"Permission needed to grant or revoke the role"`
}

// RoleListOutput returns all roles.
type RoleListOutput struct {
	Body struct {
		Items []RoleInfo `json:"items" nullable:"false"`
	}
}

// UserRef is a short reference to a user or service account.
type UserRef struct {
	ID             int64  `json:"id"`
	Username       string `json:"username" example:"alice"`
	DisplayName    string `json:"display_name" example:"Alice Smith"`
	Disabled       bool   `json:"disabled"`
	ServiceAccount bool   `json:"service_account" doc:"The user is a service account (see list-service-accounts)"`
}

// ScopeObject is the team or product of a scoped role assignment.
type ScopeObject struct {
	ID     int64  `json:"id"`
	Slug   string `json:"slug"`
	Name   string `json:"name"`
	TeamID int64  `json:"team_id" doc:"The team itself or the team of the product"`
}

// RoleAssignment is a role granted to a user in a scope.
type RoleAssignment struct {
	ID        int64        `json:"id"`
	User      UserRef      `json:"user"`
	Role      string       `json:"role" enum:"instance_admin,security_lead,security_analyst,security_auditor,security_champion,security_tester,team_owner,team_member,team_viewer,service_account,service_account_reader"`
	ScopeType string       `json:"scope_type" enum:"global,team,product"`
	Team      *ScopeObject `json:"team,omitempty" doc:"Set for team-scoped assignments"`
	Product   *ScopeObject `json:"product,omitempty" doc:"Set for product-scoped assignments"`
	CreatedAt time.Time    `json:"created_at"`
	Source    string       `json:"source" enum:"manual,oidc" doc:"manual: granted in the UI, the API or the CLI. oidc: synchronized from single sign-on group mappings at every login of the person; revoking it lasts until their next login, so change the mapping or the person's groups instead."`
}

func scopeObject(r *access.ScopeRef) *ScopeObject {
	if r == nil {
		return nil
	}
	return &ScopeObject{ID: r.ID, Slug: r.Slug, Name: r.Name, TeamID: r.TeamID}
}

func assignmentOut(a access.Assignment) RoleAssignment {
	return RoleAssignment{
		ID: a.ID,
		User: UserRef{
			ID: a.User.ID, Username: a.User.Username, DisplayName: a.User.DisplayName, Disabled: a.User.Disabled,
			ServiceAccount: a.User.ServiceAccount,
		},
		Role:      string(a.Role),
		ScopeType: string(a.Scope.Type),
		Team:      scopeObject(a.Team),
		Product:   scopeObject(a.Product),
		CreatedAt: a.CreatedAt,
		Source:    a.Source,
	}
}

// RoleAssignmentList is a page of role assignments.
type RoleAssignmentList struct {
	Items      []RoleAssignment `json:"items" nullable:"false"`
	NextCursor string           `json:"next_cursor,omitempty" doc:"Cursor of the next page; absent on the last page"`
}

// ListRoleAssignmentsInput is the request of the list-role-assignments operation.
type ListRoleAssignmentsInput struct {
	UserID    int64  `query:"user_id" minimum:"0" doc:"Only assignments of this user"`
	TeamID    int64  `query:"team_id" minimum:"0" doc:"Only assignments on this team and its products"`
	ProductID int64  `query:"product_id" minimum:"0" doc:"Only assignments on this product"`
	Limit     int    `query:"limit" minimum:"1" maximum:"200" default:"50" doc:"Maximum number of items"`
	Cursor    string `query:"cursor" maxLength:"1024" doc:"next_cursor of the previous page"`
}

// RoleAssignmentOutput returns a role assignment.
type RoleAssignmentOutput struct {
	Body RoleAssignment
}

// RoleAssignmentListOutput returns a page of role assignments.
type RoleAssignmentListOutput struct {
	Body RoleAssignmentList
}

// CreateRoleAssignmentInput is the request of the create-role-assignment operation.
type CreateRoleAssignmentInput struct {
	Body struct {
		UserID    int64  `json:"user_id" minimum:"1"`
		Role      string `json:"role" enum:"instance_admin,security_lead,security_analyst,security_auditor,security_champion,security_tester,team_owner,team_member,team_viewer,service_account,service_account_reader"`
		ScopeType string `json:"scope_type" enum:"global,team,product"`
		ScopeID   int64  `json:"scope_id,omitempty" minimum:"0" doc:"Team or product ID; omitted for the global scope"`
	}
}

func registerRoles(api huma.API, svc *access.Service) {
	tags := []string{"Roles"}

	huma.Register(api, huma.Operation{
		OperationID: "list-roles",
		Method:      http.MethodGet,
		Path:        "/roles",
		Summary:     "List roles",
		Description: "Describes the roles that can be assigned, in which scopes and what they allow (see roles.md).",
		Tags:        tags,
	}, func(context.Context, *struct{}) (*RoleListOutput, error) {
		out := &RoleListOutput{}
		out.Body.Items = make([]RoleInfo, 0, len(authz.Roles))
		for _, r := range authz.Roles {
			info := RoleInfo{Role: string(r), AssignedWith: string(r.AssignPermission()), Machine: r.Machine()}
			for _, s := range r.Scopes() {
				info.Scopes = append(info.Scopes, string(s))
			}
			for _, p := range r.Permissions() {
				info.Permissions = append(info.Permissions, string(p))
			}
			out.Body.Items = append(out.Body.Items, info)
		}
		return out, nil
	})

	huma.Register(api, huma.Operation{
		OperationID: "list-role-assignments",
		Method:      http.MethodGet,
		Path:        "/role-assignments",
		Summary:     "List role assignments",
		Description: "Returns the visible role assignments, oldest first: your own ones and those in the scopes where you have role.view. Global assignments require role.view in the global scope.",
		Tags:        tags,
		Errors:      []int{http.StatusUnprocessableEntity},
	}, func(ctx context.Context, in *ListRoleAssignmentsInput) (*RoleAssignmentListOutput, error) {
		page, err := svc.ListAssignments(ctx, access.AssignmentListOptions{
			UserID: in.UserID, TeamID: in.TeamID, ProductID: in.ProductID, Limit: in.Limit, Cursor: in.Cursor,
		})
		if err != nil {
			return nil, accessError(err)
		}
		out := &RoleAssignmentListOutput{Body: RoleAssignmentList{
			Items: make([]RoleAssignment, 0, len(page.Items)), NextCursor: page.NextCursor,
		}}
		for i := range page.Items {
			out.Body.Items = append(out.Body.Items, assignmentOut(page.Items[i]))
		}
		return out, nil
	})

	huma.Register(api, huma.Operation{
		OperationID:   "create-role-assignment",
		Method:        http.MethodPost,
		Path:          "/role-assignments",
		Summary:       "Grant a role",
		Description:   "Assigns a role to a user in a scope. Requires the permission that assigns the role (see list-roles) in that scope. Granting a role to yourself is possible where permitted and always audited.",
		Tags:          tags,
		MaxBodyBytes:  accessBodyLimit,
		DefaultStatus: http.StatusCreated,
		Errors:        []int{http.StatusForbidden, http.StatusConflict, http.StatusUnprocessableEntity},
	}, func(ctx context.Context, in *CreateRoleAssignmentInput) (*RoleAssignmentOutput, error) {
		b := in.Body
		a, err := svc.Grant(ctx, access.AssignmentInput{
			UserID: b.UserID,
			Role:   authz.Role(b.Role),
			Scope:  authz.Scope{Type: authz.ScopeType(b.ScopeType), ID: b.ScopeID},
		})
		if err != nil {
			return nil, accessError(err)
		}
		return &RoleAssignmentOutput{Body: assignmentOut(a)}, nil
	})

	huma.Register(api, huma.Operation{
		OperationID:   "delete-role-assignment",
		Method:        http.MethodDelete,
		Path:          "/role-assignments/{id}",
		Summary:       "Revoke a role",
		Description:   "Removes a role assignment. Requires the permission that assigns the role in its scope. The last active instance administrator cannot lose the role (409 last_admin). Roles from group mappings (source oidc) follow the identity provider and cannot be revoked here (409 managed_by_sso).",
		Tags:          tags,
		DefaultStatus: http.StatusNoContent,
		Errors:        []int{http.StatusForbidden, http.StatusNotFound, http.StatusConflict},
	}, func(ctx context.Context, in *IDPath) (*struct{}, error) {
		return nil, accessError(svc.Revoke(ctx, in.ID))
	})
}
