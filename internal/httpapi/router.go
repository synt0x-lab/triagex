// Package httpapi is the HTTP transport layer of TriageX.
//
// It wires middleware, infrastructure endpoints (health probes) and the
// versioned REST API. Handlers stay thin and delegate to domain services.
package httpapi

import (
	"context"
	"io/fs"
	"log/slog"
	"net/http"

	"github.com/synt0x-lab/triagex/internal/assign"

	"github.com/danielgtaylor/huma/v2"
	"github.com/danielgtaylor/huma/v2/adapters/humachi"
	"github.com/go-chi/chi/v5"

	"github.com/synt0x-lab/triagex/internal/access"
	"github.com/synt0x-lab/triagex/internal/assessment"
	"github.com/synt0x-lab/triagex/internal/attachment"
	"github.com/synt0x-lab/triagex/internal/auditlog"
	"github.com/synt0x-lab/triagex/internal/buildinfo"
	"github.com/synt0x-lab/triagex/internal/catalog"
	"github.com/synt0x-lab/triagex/internal/component"
	"github.com/synt0x-lab/triagex/internal/finding"
	"github.com/synt0x-lab/triagex/internal/httpapi/middleware"
	v1 "github.com/synt0x-lab/triagex/internal/httpapi/v1"
	"github.com/synt0x-lab/triagex/internal/importer"
	"github.com/synt0x-lab/triagex/internal/intel"
	"github.com/synt0x-lab/triagex/internal/jira"
	"github.com/synt0x-lab/triagex/internal/license"
	"github.com/synt0x-lab/triagex/internal/manual"
	"github.com/synt0x-lab/triagex/internal/metrics"
	"github.com/synt0x-lab/triagex/internal/notify"
	"github.com/synt0x-lab/triagex/internal/risk"
)

// APIPrefix is the base path of the versioned REST API.
const APIPrefix = "/api/v1"

// Pinger reports whether a dependency (e.g. the database) is reachable.
type Pinger interface {
	PingContext(ctx context.Context) error
}

// Options holds the dependencies of the HTTP layer.
type Options struct {
	Logger *slog.Logger
	// DB is used by the readiness probe. It may be nil when only the API
	// description is needed (e.g. `triagex openapi`).
	DB Pinger
	// UI is the built web UI (see package web). When nil, only the API and the
	// probes are served.
	UI fs.FS
	// Auth authenticates requests. It may be nil when only the API description is
	// needed; every non-public operation then answers 401.
	Auth AuthService
	// Cookie configures the session cookie.
	Cookie v1.SessionCookie
	// Catalog manages teams, products, assets and versions. It may be nil when only
	// the API description is needed.
	Catalog *catalog.Service
	// Access manages users, role assignments and service accounts. It may be nil
	// when only the API description is needed.
	Access *access.Service
	// AuditLog reads the audit log. It may be nil when only the API description is needed.
	AuditLog *auditlog.Service
	// Scans handles scan uploads. It may be nil when only the API description is needed.
	Scans *importer.Service
	// Upload configures the upload operation.
	Upload v1.UploadConfig
	// Export configures the export of the findings list.
	Export v1.ExportConfig
	// Findings reads findings. It may be nil when only the API description is needed.
	Findings *finding.Service
	// Metrics computes dashboards. It may be nil when only the API description is needed.
	Metrics *metrics.Service
	// Notifications reads notifications. It may be nil when only the API
	// description is needed.
	Notifications *notify.Service
	// Jira is the Jira integration. It may be nil when only the API
	// description is needed.
	Jira *jira.Service
	// Assignment stores and applies assignment rules. It may be nil when
	// only the API description is needed.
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
	AttachmentConfig v1.AttachmentConfig
	// Manual enters, changes and retests manual findings; Assessments keeps
	// assessments and their drafts.
	Manual      *manual.Service
	Assessments *assessment.Service
	// ClientIP resolves client addresses behind trusted reverse proxies; nil uses
	// the TCP peer.
	ClientIP *middleware.ClientIP
	// Privileges tells whether the caller holds a privileged role, for the MFA
	// setting. Nil counts nobody as privileged.
	Privileges v1.PrivilegeSource
}

// NewRouter builds the root HTTP handler and returns the registered API,
// which also serves as the source of the OpenAPI description.
func NewRouter(opts Options) (http.Handler, huma.API, error) {
	r := chi.NewRouter()

	// Order matters: request ID first so every log line carries it, recovery inside
	// the access log so recovered panics are logged with status 500.
	r.Use(
		middleware.RequestID,
		middleware.RequestMeta(opts.ClientIP),
		middleware.AccessLog(opts.Logger, livenessPath, readinessPath),
		middleware.Recover(opts.Logger),
		middleware.SecurityHeaders,
	)

	registerHealth(r, opts)

	var api huma.API
	r.Route(APIPrefix, func(r chi.Router) {
		r.Use(
			middleware.NoStore,
			middleware.Deadlines,
			csrfProtection,
			authenticate(opts.Auth, opts.Cookie, opts.Logger),
		)
		api = humachi.New(r, apiConfig(opts.Cookie))
		// Must be added before the operations are registered.
		api.UseMiddleware(requireAuth(api, opts.Privileges, opts.Logger))
		v1.Register(api, v1.Deps{
			Auth: opts.Auth, Cookie: opts.Cookie, Privileges: opts.Privileges,
			Catalog: opts.Catalog, Access: opts.Access, AuditLog: opts.AuditLog,
			Scans: opts.Scans, Upload: opts.Upload, Export: opts.Export, Findings: opts.Findings,
			Metrics: opts.Metrics, Notifications: opts.Notifications, Jira: opts.Jira,
			Assignment: opts.Assignment, Components: opts.Components,
			License: opts.License, Intel: opts.Intel, Risk: opts.Risk,
			Attachments: opts.Attachments, AttachmentConfig: opts.AttachmentConfig,
			Manual: opts.Manual, Assessments: opts.Assessments,
		})
	})

	if opts.UI != nil {
		spa, err := newSPAHandler(opts.UI)
		if err != nil {
			return nil, nil, err
		}
		// Explicit routes (probes, API) take precedence over the catch-all.
		r.Handle("/*", spa)
	}

	return r, api, nil
}

func apiConfig(cookie v1.SessionCookie) huma.Config {
	cfg := huma.DefaultConfig("TriageX API", buildinfo.Get().Version)
	cfg.Info.Description = "REST API of TriageX, the open-source vulnerability management and triage platform."
	cfg.Servers = []*huma.Server{{URL: APIPrefix}}
	cfg.Components.SecuritySchemes = map[string]*huma.SecurityScheme{
		v1.SessionScheme: {
			Type:        "apiKey",
			In:          "cookie",
			Name:        cookie.Name(),
			Description: "Session cookie set by the login operation.",
		},
		v1.TokenScheme: {
			Type:        "http",
			Scheme:      "bearer",
			Description: "API token of a service account (tgx_…). When present, the session cookie is ignored.",
		},
	}
	// Every operation requires a session or an API token unless it declares otherwise.
	cfg.Security = []map[string][]string{{v1.SessionScheme: {}}, {v1.TokenScheme: {}}}
	// The interactive docs UI loads assets from a third-party CDN, which conflicts
	// with the strict Content-Security-Policy. It will be served from embedded assets later.
	cfg.DocsPath = ""
	return cfg
}
