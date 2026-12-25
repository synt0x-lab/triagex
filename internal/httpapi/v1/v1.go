// Package v1 contains the operations of REST API version 1, grouped by resource.
//
// Handlers are thin: they translate between HTTP and domain services and contain
// no business logic.
//
// Every operation requires an authenticated session or API token unless it is
// explicitly marked public (see IsPublic); session-only operations reject API
// tokens (see IsSessionOnly). The httpapi package enforces this for all operations.
package v1

import (
	"context"

	"github.com/synt0x-lab/triagex/internal/assign"

	"github.com/danielgtaylor/huma/v2"

	"github.com/synt0x-lab/triagex/internal/access"
	"github.com/synt0x-lab/triagex/internal/assessment"
	"github.com/synt0x-lab/triagex/internal/attachment"
	"github.com/synt0x-lab/triagex/internal/auditlog"
	"github.com/synt0x-lab/triagex/internal/authz"
	"github.com/synt0x-lab/triagex/internal/catalog"
	"github.com/synt0x-lab/triagex/internal/component"
	"github.com/synt0x-lab/triagex/internal/finding"
	"github.com/synt0x-lab/triagex/internal/importer"
	"github.com/synt0x-lab/triagex/internal/intel"
	"github.com/synt0x-lab/triagex/internal/jira"
	"github.com/synt0x-lab/triagex/internal/license"
	"github.com/synt0x-lab/triagex/internal/manual"
	"github.com/synt0x-lab/triagex/internal/metrics"
	"github.com/synt0x-lab/triagex/internal/notify"
	"github.com/synt0x-lab/triagex/internal/risk"
)

// Deps are the services used by the v1 operations. They may be nil when the API is
// only built to render its OpenAPI description.
type Deps struct {
	Auth   AuthService
	Cookie SessionCookie
	// Privileges decides who counts as privileged for the MFA setting.
	Privileges PrivilegeSource
	Catalog    *catalog.Service
	Access     *access.Service
	AuditLog   *auditlog.Service
	Scans      *importer.Service
	Upload     UploadConfig
	// Export configures the export of the findings list.
	Export   ExportConfig
	Findings *finding.Service
	Metrics  *metrics.Service
	// Notifications reads and configures notifications.
	Notifications *notify.Service
	// Jira is the Jira integration.
	Jira *jira.Service
	// Assignment stores and applies assignment rules.
	Assignment *assign.Service
	// Components reads the components of versions.
	Components *component.Service
	// License reads and changes the license policy.
	License *license.Service
	// Intel loads and reports the vulnerability intelligence.
	Intel *intel.Service
	// Risk reads and changes the risk policy.
	Risk *risk.Service
	// Attachments keeps files on comments, decisions and proposals.
	Attachments      *attachment.Service
	AttachmentConfig AttachmentConfig
	// Manual enters, changes and retests manual findings; Assessments keeps
	// assessments and their drafts.
	Manual      *manual.Service
	Assessments *assessment.Service
}

// Register adds all v1 operations to api.
func Register(api huma.API, deps Deps) {
	var grants GrantSource = noGrants{}
	if deps.Access != nil {
		grants = deps.Access
	}
	registerSystem(api)
	registerAuth(api, deps.Auth, grants, deps.Privileges, deps.Cookie)
	registerSSO(api, deps.Auth, deps.Cookie)
	registerMFA(api, deps.Auth)
	registerAuthSettings(api, deps.Access)
	registerGroupMappings(api, deps.Access)
	registerCatalog(api, deps.Catalog)
	registerUsers(api, deps.Access)
	registerRoles(api, deps.Access)
	registerServiceAccounts(api, deps.Access)
	registerAudit(api, deps.AuditLog)
	registerScans(api, deps.Scans, deps.Upload)
	// Before /findings/{id}: routers that match in registration order (humatest's)
	// would read "export" as an ID.
	registerExport(api, deps.Findings, deps.Export)
	registerFindings(api, deps.Findings)
	registerAttachments(api, deps.Attachments, deps.AttachmentConfig)
	registerManual(api, deps.Manual)
	registerAssessments(api, deps.Assessments)
	registerHeld(api, deps.Scans, deps.Findings)
	registerDashboards(api, deps.Metrics)
	registerTrends(api, deps.Metrics)
	registerNotifications(api, deps.Notifications)
	registerJira(api, deps.Jira)
	registerAssignment(api, deps.Assignment)
	registerComponents(api, deps.Components)
	registerLicensePolicy(api, deps.License)
	registerIntel(api, deps.Intel)
	registerRiskPolicy(api, deps.Risk)
}

// noGrants reports no permissions; it stands in for the access service in setups
// without one (tests of authentication alone).
type noGrants struct{}

func (noGrants) Grants(context.Context) ([]authz.Grant, error) { return nil, nil }
