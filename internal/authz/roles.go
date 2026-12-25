package authz

import "slices"

// Role is a named set of permissions that is assigned to users in a scope.
// The roles and their permissions follow roles.md.
type Role string

// Roles. The pentester role of roles.md is the Security Tester.
const (
	RoleInstanceAdmin    Role = "instance_admin"
	RoleSecurityLead     Role = "security_lead"
	RoleSecurityAnalyst  Role = "security_analyst"
	RoleSecurityAuditor  Role = "security_auditor"
	RoleSecurityChampion Role = "security_champion"
	// RoleSecurityTester writes findings: drafts in the assessments where the person
	// is a tester, manual findings in scope; no triage.
	RoleSecurityTester Role = "security_tester"
	RoleTeamOwner      Role = "team_owner"
	RoleTeamMember     Role = "team_member"
	RoleTeamViewer     Role = "team_viewer"
	// RoleServiceAccount is the role of pipelines (service accounts).
	RoleServiceAccount Role = "service_account"
	// RoleServiceAccountReader adds read access to findings for quality gates
	// (roles.md note 3).
	RoleServiceAccountReader Role = "service_account_reader"
)

// Roles lists all roles: the human roles from the most to the least privileged,
// then the machine roles.
var Roles = []Role{
	RoleInstanceAdmin, RoleSecurityLead, RoleSecurityAnalyst, RoleSecurityAuditor,
	RoleSecurityChampion, RoleSecurityTester, RoleTeamOwner, RoleTeamMember, RoleTeamViewer,
	RoleServiceAccount, RoleServiceAccountReader,
}

// ScopeType is where a role assignment applies.
type ScopeType string

// Scope types.
const (
	// ScopeGlobal is the whole instance.
	ScopeGlobal ScopeType = "global"
	// ScopeTeam is a team and all of its products.
	ScopeTeam ScopeType = "team"
	// ScopeProduct is a single product with its assets and versions.
	ScopeProduct ScopeType = "product"
)

// ScopeTypes lists all scope types.
var ScopeTypes = []ScopeType{ScopeGlobal, ScopeTeam, ScopeProduct}

// Scope is the object a role assignment applies to.
type Scope struct {
	Type ScopeType
	// ID is the team or product ID; 0 for the global scope.
	ID int64
}

// GlobalScope is the scope of instance-wide assignments.
var GlobalScope = Scope{Type: ScopeGlobal}

// TeamScope returns the scope of a team.
func TeamScope(id int64) Scope { return Scope{Type: ScopeTeam, ID: id} }

// ProductScope returns the scope of a product.
func ProductScope(id int64) Scope { return Scope{Type: ScopeProduct, ID: id} }

// roleDefinition describes a role.
type roleDefinition struct {
	// scopes are the scope types the role can be assigned in.
	scopes []ScopeType
	// permissions are granted within the assignment's scope.
	permissions []Permission
	// assignedWith is the permission needed to grant or revoke the role.
	assignedWith Permission
	// machine roles can only be held by service accounts, all others only by people.
	machine bool
	// privileged roles see or change everything in their scope, including sensitive
	// reports and the audit log; the default MFA setting requires a second factor for
	// their holders. Every role states it explicitly (a test pins the list).
	privileged bool
}

// definitions maps roles to permissions (roles.md, permission matrix).
//
// Deliberate choices beyond the matrix:
//   - instance_admin sees the catalog (teams, products, assets, versions) because
//     it manages access to it; it does not get catalog.manage and, once findings
//     exist, no permission on findings.
//   - Team management (rename, archive, delete) belongs to the roles that can
//     create teams; team owners manage the content and the members of their team.
//   - Every role can see the role assignments in its scope ("who has access").
//   - Service accounts hold only machine roles, which never include permissions
//     to administer access.
//   - The instance administrator has no scan permissions: scan results are findings
//     data. Every role that sees findings can see scans; downloading the
//     original reports is limited to people who can change something in
//     the product, or audit it: Team Viewers do not download reports.
//   - Reports with secrets, or whose content is not known yet, are downloaded only by
//     the security roles (scan.report.read_sensitive): the parsers drop
//     secrets from findings, the original report keeps them.
//   - Service accounts see findings only with the explicitly granted reader role
//     (roles.md note 3), which pipeline quality gates need. Neither machine
//     role reads original reports.
//   - Triage: the security lead and analysts apply every change
//     directly; champions, team owners and members apply or propose as the product's
//     approval policy says. Auditors and team viewers neither triage, assign nor
//     comment; commenting viewers (roles.md note 4) need an instance setting that is
//     not implemented yet.
//   - Shared saved filters: the team's owners and champions and the
//     security roles publish them; the scope of the assignment decides where (a team
//     filter needs the team, an instance filter the global scope).
//   - Tags: the Security Lead keeps the instance's tag catalog; whoever
//     manages a product or asset (catalog.manage) applies tags to it.
//   - System settings: the Instance Admin configures the instance's
//     automatic version archiving; product overrides are catalog configuration.
//   - Export: the roles of roles.md's "Generate / export reports" export
//     the findings list; Team Members and Viewers, and the machine roles, read the
//     list page by page but do not take bulk copies.
//   - Jira: the Instance Admin keeps the connections (credentials and
//     the addresses TriageX requests); the roles of roles.md's "Create tickets from
//     findings" create issues where they see findings.
//   - Manual findings: the security roles that triage enter findings and
//     manage assessments; champions enter findings of their team directly; Security
//     Testers write findings (drafts in their assessments, published by a manager)
//     and comment, but neither triage, assign nor publish.
var definitions = map[Role]roleDefinition{
	RoleInstanceAdmin: {
		privileged: true,
		scopes:     []ScopeType{ScopeGlobal},
		permissions: []Permission{
			TeamCreate, TeamManage, CatalogView,
			UserView, UserManage, RoleView, RoleAssignPlatform, RoleAssignSecurity, RoleAssignTeam,
			ServiceAccountManage, AuditView, SettingsManage, IntegrationManage,
		},
		assignedWith: RoleAssignPlatform,
	},
	RoleSecurityLead: {
		privileged: true,
		scopes:     []ScopeType{ScopeGlobal},
		permissions: []Permission{
			TeamCreate, TeamManage, CatalogView, CatalogManage, UserView, RoleView, RoleAssignSecurity, AuditView,
			ScanImport, ScanView, ScanReportRead, ScanReportReadSensitive, FindingView, FindingTriage, FindingAssign,
			FindingComment, TriagePolicyManage, SLAPolicyManage, SavedFilterPublish, TagManage, FindingExport,
			FindingTicket, RiskPolicyManage, FindingCreate, AssessmentManage,
		},
		assignedWith: RoleAssignPlatform,
	},
	RoleSecurityAnalyst: {
		privileged: true,
		scopes:     []ScopeType{ScopeGlobal, ScopeTeam, ScopeProduct},
		permissions: []Permission{
			CatalogView, CatalogManage, RoleView, AuditView, ScanImport, ScanView, ScanReportRead,
			ScanReportReadSensitive, FindingView, FindingTriage, FindingAssign, FindingComment, SavedFilterPublish,
			FindingExport, FindingTicket, FindingCreate, AssessmentManage,
		},
		assignedWith: RoleAssignSecurity,
	},
	RoleSecurityAuditor: {
		privileged: true,
		scopes:     []ScopeType{ScopeGlobal, ScopeTeam, ScopeProduct},
		permissions: []Permission{
			CatalogView, RoleView, AuditView, ScanView, ScanReportRead, ScanReportReadSensitive, FindingView,
			FindingExport,
		},
		assignedWith: RoleAssignSecurity,
	},
	RoleSecurityChampion: {
		scopes: []ScopeType{ScopeTeam, ScopeProduct},
		permissions: []Permission{
			CatalogView, RoleView, ScanImport, ScanView, ScanReportRead, FindingView,
			FindingTriageApprove, FindingTriagePropose, FindingAssign, FindingComment, SavedFilterPublish,
			FindingExport, FindingTicket, FindingCreate,
		},
		assignedWith: RoleAssignSecurity,
	},
	RoleSecurityTester: {
		scopes:       []ScopeType{ScopeTeam, ScopeProduct},
		permissions:  []Permission{CatalogView, RoleView, ScanView, FindingView, FindingComment, FindingCreate},
		assignedWith: RoleAssignSecurity,
	},
	RoleTeamOwner: {
		scopes: []ScopeType{ScopeTeam},
		permissions: []Permission{
			CatalogView, CatalogManage, UserView, RoleView, RoleAssignTeam, ServiceAccountManage,
			ScanImport, ScanView, ScanReportRead, FindingView, FindingTriagePropose, FindingAssign, FindingComment,
			SavedFilterPublish, FindingExport, FindingTicket,
		},
		assignedWith: RoleAssignTeam,
	},
	RoleTeamMember: {
		scopes: []ScopeType{ScopeTeam, ScopeProduct},
		permissions: []Permission{
			CatalogView, RoleView, ScanImport, ScanView, ScanReportRead, FindingView, FindingTriagePropose,
			FindingAssign, FindingComment, FindingTicket,
		},
		assignedWith: RoleAssignTeam,
	},
	RoleTeamViewer: {
		scopes:       []ScopeType{ScopeTeam, ScopeProduct},
		permissions:  []Permission{CatalogView, RoleView, ScanView, FindingView},
		assignedWith: RoleAssignTeam,
	},
	// Pipelines upload scans and poll their status (triagexctl --wait).
	RoleServiceAccount: {
		scopes:       []ScopeType{ScopeGlobal, ScopeTeam, ScopeProduct},
		permissions:  []Permission{CatalogView, ScanImport, ScanView},
		assignedWith: ServiceAccountManage,
		machine:      true,
	},
	// Pipelines that also gate on findings (triagexctl --fail-on).
	RoleServiceAccountReader: {
		scopes:       []ScopeType{ScopeGlobal, ScopeTeam, ScopeProduct},
		permissions:  []Permission{CatalogView, ScanImport, ScanView, FindingView},
		assignedWith: ServiceAccountManage,
		machine:      true,
	},
}

// unscoped permissions are not tied to an object: an assignment in any scope
// grants them instance-wide.
var unscoped = map[Permission]bool{UserView: true}

// Valid reports whether r is a known role.
func (r Role) Valid() bool {
	_, ok := definitions[r]
	return ok
}

// Scopes returns the scope types r can be assigned in.
func (r Role) Scopes() []ScopeType {
	return slices.Clone(definitions[r].scopes)
}

// AllowsScope reports whether r can be assigned in scopes of type t.
func (r Role) AllowsScope(t ScopeType) bool {
	return slices.Contains(definitions[r].scopes, t)
}

// Permissions returns the permissions r grants within its scope.
func (r Role) Permissions() []Permission {
	return slices.Clone(definitions[r].permissions)
}

// Has reports whether r includes perm.
func (r Role) Has(perm Permission) bool {
	return slices.Contains(definitions[r].permissions, perm)
}

// AssignPermission returns the permission needed to grant or revoke r.
func (r Role) AssignPermission() Permission {
	return definitions[r].assignedWith
}

// Machine reports whether r is a role for service accounts (and only for them).
func (r Role) Machine() bool {
	return definitions[r].machine
}

// Privileged reports whether holders of r must use a second factor under the
// default MFA setting: the instance administrator and the security roles
// that read sensitive reports and the audit log, in any scope.
func (r Role) Privileged() bool {
	return definitions[r].privileged
}
