// Package authz decides what the caller of a request may do.
//
// Domain services ask an Authorizer before every read or change: Authorize for a
// single object, Scope for lists, which are filtered in SQL. The services never
// look at roles themselves; the mapping from roles to permissions lives in this
// package (roles.go) and follows the permission matrix in roles.md.
//
// The production Authorizer is RBAC (policy.go): it loads the caller's role
// assignments and grants a permission if any assignment's role includes it and
// the assignment's scope covers the resource. See roles.md.
package authz

import (
	"context"
	"errors"
)

// Permission is an action on a kind of object. The names follow the rows of the
// permission matrix in roles.md.
type Permission string

// Permissions of the catalog (teams, products, assets, versions).
const (
	// TeamCreate allows creating teams (global only).
	TeamCreate Permission = "team.create"
	// TeamManage allows renaming, archiving and deleting a team.
	TeamManage Permission = "team.manage"
	// CatalogView allows seeing teams, products, assets and versions.
	CatalogView Permission = "catalog.view"
	// CatalogManage allows creating, changing and deleting products, assets and
	// versions. In team scope it includes creating products in the team.
	CatalogManage Permission = "catalog.manage"
)

// Permissions of user and access administration.
const (
	// UserView allows looking up user accounts, e.g. to pick a user for a role
	// assignment. It is not tied to a scope: users do not belong to teams.
	UserView Permission = "user.view"
	// UserManage allows creating and changing user accounts, disabling them and
	// resetting their passwords (global only).
	UserManage Permission = "user.manage"
	// RoleView allows seeing the role assignments of a scope, i.e. who has access.
	RoleView Permission = "role.view"
	// RoleAssignPlatform allows granting and revoking the platform and security
	// lead roles (instance_admin, security_lead).
	RoleAssignPlatform Permission = "role.assign.platform"
	// RoleAssignSecurity allows granting and revoking security_analyst,
	// security_auditor and security_champion.
	RoleAssignSecurity Permission = "role.assign.security"
	// RoleAssignTeam allows granting and revoking team_owner, team_member and team_viewer.
	RoleAssignTeam Permission = "role.assign.team"
	// ServiceAccountManage allows creating, changing, disabling and deleting the
	// service accounts of a scope (a team, or the instance in the global scope),
	// managing their API tokens and granting them machine roles in the scope.
	ServiceAccountManage Permission = "service_account.manage"
	// AuditView allows reading the audit log. Only global assignments grant it for
	// now: all recorded events concern the instance.
	AuditView Permission = "audit.view"
)

// Permissions of scan imports (Milestone 2).
const (
	// ScanImport allows uploading scan reports into a product.
	ScanImport Permission = "scan.import"
	// ScanView allows seeing scans: status, counts and processing errors.
	ScanView Permission = "scan.view"
	// ScanReportRead allows downloading the original report of a scan. Machine roles
	// do not get it: a leaked pipeline token should not expose every report in scope.
	ScanReportRead Permission = "scan.report.read"
	// ScanReportReadSensitive additionally allows downloading reports that contain
	// secrets, or whose content is not known yet. Only security
	// roles hold it.
	ScanReportReadSensitive Permission = "scan.report.read_sensitive"
)

// Permissions of findings (Milestone 2 part 3) and their triage
// (Milestone 3).
const (
	// FindingView allows seeing findings, their sources, occurrences, comments and history.
	FindingView Permission = "finding.view"
	// FindingTriage allows applying triage decisions and severity overrides directly,
	// whatever the approval policy says, and approving or rejecting any proposal.
	FindingTriage Permission = "finding.triage"
	// FindingTriageApprove allows applying, approving and rejecting the changes the
	// approval policy leaves to Security Champions.
	FindingTriageApprove Permission = "finding.triage.approve"
	// FindingTriagePropose allows proposing triage changes, and applying them where the
	// approval policy allows self-service.
	FindingTriagePropose Permission = "finding.triage.propose"
	// FindingAssign allows setting and clearing the assignee of findings.
	FindingAssign Permission = "finding.assign"
	// FindingComment allows commenting on findings (and editing or deleting one's own comments).
	FindingComment Permission = "finding.comment"
	// TriagePolicyManage allows changing the instance default and the product triage
	// approval policies, and applying risk acceptances beyond the policy's
	// limits.
	TriagePolicyManage Permission = "triage_policy.manage"
	// SLAPolicyManage allows changing the instance and the product SLA
	// policies.
	SLAPolicyManage Permission = "sla_policy.manage"
	// SavedFilterPublish allows creating, changing and deleting the shared saved
	// filters of a team, or of the instance in the global scope.
	SavedFilterPublish Permission = "saved_filter.publish"
	// TagManage allows creating, describing and deleting the tags of the instance's
	// tag catalog (global only). Applying tags to products and assets needs
	// catalog.manage on them.
	TagManage Permission = "tag.manage"
	// FindingExport allows exporting the findings list as a file (CSV or JSON).
	// Every role that holds it also holds finding.view in the same scope; the
	// export lists only findings of products where the caller holds it.
	FindingExport Permission = "finding.export"
	// SettingsManage allows changing the instance's system settings that are not
	// about people or security decisions, starting with automatic version archiving
	// (global only; roles.md "Configure ... system settings"). Products
	// override the archiving thresholds with catalog.manage.
	SettingsManage Permission = "settings.manage"
	// RiskPolicyManage allows changing the instance license policy and the risk weights:
	// global only, so that a team cannot change the policy that decides its own findings.
	RiskPolicyManage Permission = "risk_policy.manage"
)

// Permissions of manual findings and assessments (Milestone 9).
const (
	// FindingCreate allows entering manual findings in a product directly, and writing
	// drafts in the assessments where the person is a tester (or that they manage),
	// and changing the content of manual findings.
	FindingCreate Permission = "finding.create"
	// AssessmentManage allows creating and changing assessments of the products in
	// scope, and publishing their drafts as findings. An assessment of several
	// products is managed by whoever holds it on all of them.
	AssessmentManage Permission = "assessment.manage"
)

// Permissions of integrations (Milestone 7).
const (
	// IntegrationManage allows creating, changing, testing and deleting the
	// instance's Jira connections (global only; roles.md "Configure ...
	// integrations"). Connections hold credentials and decide where TriageX sends
	// requests, so they stay with the instance administrators.
	IntegrationManage Permission = "integration.manage"
	// FindingTicket allows creating Jira issues from findings and unlinking them
	// (roles.md "Create tickets from findings"). Mapping a product to a Jira project
	// is catalog configuration (catalog.manage).
	FindingTicket Permission = "finding.ticket"
)

// Permissions lists all permissions.
var Permissions = []Permission{
	TeamCreate, TeamManage, CatalogView, CatalogManage,
	UserView, UserManage, RoleView, RoleAssignPlatform, RoleAssignSecurity, RoleAssignTeam,
	ServiceAccountManage, AuditView,
	ScanImport, ScanView, ScanReportRead, ScanReportReadSensitive,
	FindingView, FindingTriage, FindingTriageApprove, FindingTriagePropose, FindingAssign, FindingComment,
	TriagePolicyManage, SLAPolicyManage, SavedFilterPublish, TagManage, FindingExport,
	SettingsManage, IntegrationManage, FindingTicket, RiskPolicyManage, FindingCreate, AssessmentManage,
}

// Errors returned by authorizers.
var (
	// ErrForbidden means the caller is known but lacks the permission.
	ErrForbidden = errors.New("authz: forbidden")
	// ErrUnauthenticated means there is no caller. The HTTP layer normally rejects
	// such requests before they reach a service; this guards against wiring mistakes.
	ErrUnauthenticated = errors.New("authz: not authenticated")
)

// Resource identifies the object an action applies to by its position in the
// ownership hierarchy. Zero fields widen the scope: an empty Resource is the whole
// instance, a Resource with only TeamID a team (and everything in it).
type Resource struct {
	TeamID    int64
	ProductID int64
}

// Global is the resource for instance-wide actions such as creating a team.
var Global = Resource{}

// Team returns the resource of a team.
func Team(id int64) Resource { return Resource{TeamID: id} }

// Product returns the resource of a product of the given team. Assets and versions
// are authorized as their product.
func Product(teamID, productID int64) Resource {
	return Resource{TeamID: teamID, ProductID: productID}
}

// Filter restricts a list to the objects the caller may see. The zero value
// matches nothing.
type Filter struct {
	// All lifts the restriction (global scope).
	All bool
	// TeamIDs are teams whose objects are all visible.
	TeamIDs []int64
	// ProductIDs are products (with their assets and versions) that are visible
	// even though their team is not in TeamIDs.
	ProductIDs []int64
}

// Empty reports whether the filter matches nothing, so that a list query can be skipped.
func (f Filter) Empty() bool {
	return !f.All && len(f.TeamIDs) == 0 && len(f.ProductIDs) == 0
}

// Authorizer decides about permissions of the caller identified by ctx.
type Authorizer interface {
	// Authorize returns nil if the caller has perm on res, ErrForbidden if not and
	// ErrUnauthenticated if there is no caller.
	Authorize(ctx context.Context, perm Permission, res Resource) error
	// Scope returns where the caller has perm, for filtering lists.
	Scope(ctx context.Context, perm Permission) (Filter, error)
}

// System authorizes everything, also without a caller. It is meant only for the
// command-line interface, which runs with direct database access and therefore
// with full control over the instance anyway (e.g. to grant the first
// instance_admin role). The server never uses it.
type System struct{}

var _ Authorizer = System{}

// Authorize allows everything.
func (System) Authorize(context.Context, Permission, Resource) error { return nil }

// Scope returns an unrestricted filter.
func (System) Scope(context.Context, Permission) (Filter, error) { return Filter{All: true}, nil }
