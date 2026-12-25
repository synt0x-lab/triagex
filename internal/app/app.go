// Package app is the composition root: it wires configuration, infrastructure,
// domain services and transports together and manages their lifecycle.
package app

import (
	"context"
	"database/sql"
	"fmt"
	"log/slog"
	"maps"
	"time"

	"github.com/synt0x-lab/triagex/internal/assign"

	"github.com/synt0x-lab/triagex/internal/access"
	"github.com/synt0x-lab/triagex/internal/assessment"
	"github.com/synt0x-lab/triagex/internal/attachment"
	"github.com/synt0x-lab/triagex/internal/audit"
	"github.com/synt0x-lab/triagex/internal/auditlog"
	"github.com/synt0x-lab/triagex/internal/auth"
	"github.com/synt0x-lab/triagex/internal/authz"
	"github.com/synt0x-lab/triagex/internal/buildinfo"
	"github.com/synt0x-lab/triagex/internal/catalog"
	"github.com/synt0x-lab/triagex/internal/component"
	"github.com/synt0x-lab/triagex/internal/config"
	"github.com/synt0x-lab/triagex/internal/finding"
	"github.com/synt0x-lab/triagex/internal/httpapi"
	"github.com/synt0x-lab/triagex/internal/httpapi/middleware"
	v1 "github.com/synt0x-lab/triagex/internal/httpapi/v1"
	"github.com/synt0x-lab/triagex/internal/importer"
	"github.com/synt0x-lab/triagex/internal/intel"
	"github.com/synt0x-lab/triagex/internal/jira"
	"github.com/synt0x-lab/triagex/internal/license"
	"github.com/synt0x-lab/triagex/internal/manual"
	"github.com/synt0x-lab/triagex/internal/metrics"
	"github.com/synt0x-lab/triagex/internal/notify"
	"github.com/synt0x-lab/triagex/internal/platform/database"
	"github.com/synt0x-lab/triagex/internal/platform/jobs"
	"github.com/synt0x-lab/triagex/internal/platform/outbound"
	"github.com/synt0x-lab/triagex/internal/platform/storage"
	"github.com/synt0x-lab/triagex/internal/risk"
	"github.com/synt0x-lab/triagex/internal/secrets"
	"github.com/synt0x-lab/triagex/web"
)

// sessionCleanupInterval is how often expired sessions are deleted.
const sessionCleanupInterval = 15 * time.Minute

// auditForwardInterval is how often new audit events are forwarded to the log.
const auditForwardInterval = 2 * time.Second

// Serve starts the TriageX server and blocks until ctx is canceled.
func Serve(ctx context.Context, cfg config.Config, logger *slog.Logger) error {
	bi := buildinfo.Get()
	logger.InfoContext(ctx, "starting triagex",
		slog.String("version", bi.Version),
		slog.String("commit", bi.Commit),
		slog.String("go", bi.GoVersion),
	)

	db, err := database.Open(ctx, cfg.Database)
	if err != nil {
		return err
	}
	defer func() {
		if err := db.Close(); err != nil {
			logger.Error("closing database", slog.Any("error", err))
		}
	}()

	if cfg.Database.AutoMigrate {
		if err := autoMigrate(ctx, cfg.Database, logger); err != nil {
			return fmt.Errorf("auto-migrate: %w", err)
		}
	} else {
		logger.InfoContext(ctx, "automatic migrations disabled; run `triagex migrate up` before upgrading")
	}
	checkGrants(ctx, db, logger)

	// The audit log is a hash chain sealed with the key ring: no key, no
	// audited actions, so the server does not start without one.
	if err := setUpAudit(ctx, cfg.Audit, db, logger); err != nil {
		return err
	}

	// Stored secrets such as TOTP keys are encrypted with the secrets key ring: no
	// ring, no second factors, so the server does not start without one.
	ring, err := loadSecrets(ctx, cfg.Secrets, logger)
	if err != nil {
		return err
	}

	ui := web.Dist()
	if ui == nil {
		logger.WarnContext(ctx, "web UI not included in this build, serving API only; build with `task build`")
	}
	if !cfg.Auth.SecureCookie {
		logger.WarnContext(ctx, "auth.secure_cookie is disabled: session cookies are sent over plain HTTP; use only for development")
	}

	authSvc := auth.NewService(auth.Options{DB: db, Config: cfg.Auth, Logger: logger, Secrets: ring, PublicURL: cfg.Server.PublicURL})
	go cleanupSessions(ctx, authSvc, logger)

	// Role-based access control: decisions read the caller's role
	// assignments, which the access service manages.
	authorizer := authz.NewRBAC(access.NewAssignmentSource(db))
	// Quotas: the catalog bounds its growth and reports each product's
	// report storage against its quota.
	catalogSvc := catalog.NewService(catalog.Options{DB: db, Authorizer: authorizer, Limits: catalog.Limits{
		ReportQuota:               int64(cfg.Import.ProductQuota),
		MaxAssetsPerProduct:       cfg.Catalog.MaxAssetsPerProduct,
		MaxActiveVersionsPerAsset: cfg.Catalog.MaxActiveVersionsPerAsset,
	}})
	accessSvc := access.NewService(access.Options{
		DB: db, Auth: authSvc, Authorizer: authorizer, TokenMaxLifetime: cfg.Auth.APITokenMaxLifetime,
	})

	// Uploaded reports.
	store, err := storage.OpenLocal(cfg.Storage.Path)
	if err != nil {
		return err
	}
	defer func() { _ = store.Close() }()
	logger.InfoContext(ctx, "report storage ready", slog.String("path", cfg.Storage.Path))

	// Findings are written by the import jobs, read and triaged
	// through the API; they can be assigned to the people who can see them.
	findingSvc := finding.NewService(finding.Options{
		DB: db, Authorizer: authorizer, People: assignees{people: access.NewPeople(db)},
		QueryTimeout: cfg.Database.QueryTimeout, ExportMaxRows: cfg.Export.MaxRows,
	})
	// Dashboards: summaries refreshed by a job, product dashboards live.
	// Its reads are bounded like the findings list; its jobs are not.
	metricsSvc := metrics.NewService(metrics.Options{
		DB: db, Authorizer: authorizer, QueryTimeout: cfg.Database.QueryTimeout,
	})
	queue := jobs.NewQueue(db)
	// Assignment rules: the product's rules and the CODEOWNERS files of its
	// assets assign new findings on import, and unassigned ones when applied.
	assignSvc := assign.NewService(assign.Options{
		DB: db, Authorizer: authorizer, People: assignees{people: access.NewPeople(db)},
		Findings: findingSvc, Queue: queue, Logger: logger,
	})
	scanSvc := importer.NewService(importer.Options{
		DB: db, Authorizer: authorizer, Store: store, Queue: queue, Logger: logger,
		Catalog: catalogSvc, Findings: findingSvc, Assigner: assignSvc,
		Limits: importer.Limits{
			MaxUploadSize:      int64(cfg.Import.MaxUploadSize),
			MaxReportSize:      int64(cfg.Import.MaxReportSize),
			MaxFindingsPerScan: cfg.Import.MaxFindingsPerScan,
			MaxTargetsPerScan:  cfg.Import.MaxTargetsPerScan,
			ReportRetention:    cfg.Import.ReportRetention,
			// Reports with secrets.
			SecretReportRetention: cfg.Import.SecretReportRetention,
			// Quotas.
			ProductQuota:         int64(cfg.Import.ProductQuota),
			MaxQueuedScans:       cfg.Import.MaxQueuedScans,
			MaxConcurrentUploads: cfg.Import.MaxConcurrentUploads,
			UploadTimeout:        cfg.Import.UploadTimeout,
		},
	})

	// Notifications: the dispatcher delivers the outbox of every change;
	// e-mail only when the operator configured a mail server.
	notifySvc, err := newNotifications(ctx, cfg, db, authorizer, queue, findingSvc, logger)
	if err != nil {
		return err
	}

	// Jira: every request to an address that an administrator typed goes
	// through the hardened outbound client.
	jiraSvc, err := newJira(ctx, cfg, db, authorizer, ring, queue, logger)
	if err != nil {
		return err
	}

	// Vulnerability intelligence: loaded files, and the optional daily
	// download from fixed addresses through the outbound client.
	intelSvc, err := newIntel(cfg, db, authorizer, queue, logger)
	if err != nil {
		return err
	}

	// The risk policy and the recompute of scores.
	riskSvc := risk.NewService(risk.Options{DB: db, Authorizer: authorizer, Queue: queue})

	// Manual findings and assessments: manual findings are written through
	// manual scans by the finding package's import engine.
	manualSvc := manual.NewService(manual.Options{DB: db, Authorizer: authorizer, Findings: findingSvc, Logger: logger})
	assessmentSvc := assessment.NewService(assessment.Options{DB: db, Authorizer: authorizer, Manual: manualSvc, Logger: logger})

	// Files on comments, decisions and proposals, in the report storage and
	// against the same quota per product; files of drafts and assessments are
	// authorized by the assessment service.
	attachmentSvc := attachment.NewService(attachment.Options{
		DB: db, Authorizer: authorizer, Store: store, MaxSize: int64(cfg.Attachments.MaxSize),
		ProductQuota: int64(cfg.Import.ProductQuota), Gate: assessmentSvc, Logger: logger,
	})

	// The server and the job runner stop together; serveCtx also ends the runner when
	// the server fails to start.
	serveCtx, cancel := context.WithCancel(ctx)
	defer cancel()
	handlers := scanSvc.JobHandlers()
	handlers[jobs.KindPrune] = queue.PruneHandler(cfg.Jobs.Retention, cfg.Jobs.DeadRetention, logger)
	maps.Copy(handlers, findingSvc.JobHandlers())
	maps.Copy(handlers, metricsSvc.JobHandlers())
	maps.Copy(handlers, audit.JobHandlers(db, nil))
	maps.Copy(handlers, authSvc.JobHandlers())
	maps.Copy(handlers, notifySvc.JobHandlers())
	maps.Copy(handlers, catalogSvc.JobHandlers(logger))
	maps.Copy(handlers, jiraSvc.JobHandlers())
	maps.Copy(handlers, assignSvc.JobHandlers())
	maps.Copy(handlers, intelSvc.JobHandlers())
	maps.Copy(handlers, riskSvc.JobHandlers())
	maps.Copy(handlers, attachmentSvc.JobHandlers())
	runner := jobs.NewRunner(queue, jobs.Config{
		Workers: cfg.Jobs.Workers, PollInterval: cfg.Jobs.PollInterval, Lease: cfg.Jobs.Lease, Logger: logger,
		// Daily cleanups; any instance may run them.
		Periodic: []jobs.Periodic{
			{Kind: jobs.KindPrune, Every: 24 * time.Hour},
			// Hourly since the end-of-M3 review: reports with secrets are kept for
			// days, not months, and a daily run would add up to a day to that.
			{Kind: importer.JobReportRetention, Every: time.Hour},
			// Expired risk acceptances.
			{Kind: finding.JobExpire, Every: time.Hour},
			// Due dates after SLA policy, criticality and version state changes; an
			// idle run reads one empty table.
			{Kind: finding.JobSLARecompute, Every: time.Minute},
			// License findings after license policy changes; an idle run
			// reads one row.
			{Kind: importer.JobLicenseReevaluate, Every: time.Minute},
			// Risk scores after policy, context and tag changes; changes of
			// the policy also enqueue it, catalog changes wait for this run. An idle run
			// reads one empty table.
			{Kind: risk.JobRecompute, Every: time.Minute},
			// Dashboard summaries of changed products, and of all once a day; an idle
			// run reads the change log and a few minutes of due dates.
			{Kind: metrics.JobRefresh, Every: 5 * time.Minute},
			// Trend snapshot of the previous day, live within its first hour;
			// an idle run reads one row.
			{Kind: metrics.JobSnapshot, Every: 10 * time.Minute},
			// Daily digests of the finding history; hourly, so that a day is
			// digested soon after it may be, also across restarts.
			{Kind: audit.JobDigestFindingEvents, Every: time.Hour},
			// Passed failure counters of the login limiter.
			{Kind: auth.JobCleanupThrottle, Every: time.Hour},
			// People with an SSO identity who stopped logging in through it;
			// does nothing without single sign-on.
			{Kind: auth.JobDisableInactive, Every: 24 * time.Hour},
			// Vulnerability intelligence: loads are applied when they are
			// staged; the periodic run catches a load staged while a run was ending.
			// An idle run reads two rows.
			{Kind: intel.JobApply, Every: 5 * time.Minute},
			// The daily download, when it is enabled (every 6 hours: EPSS publishes
			// daily, and a failed attempt is retried within the day).
			{Kind: intel.JobDownload, Every: 6 * time.Hour},
			// Stale data and failing downloads, and the rows of unused loads.
			{Kind: intel.JobCheck, Every: time.Hour},
			// Notifications: deadlines and the daily digest hourly (the
			// digest runs once its hour has passed), retention daily.
			{Kind: notify.JobDeadlines, Every: time.Hour},
			{Kind: notify.JobDigest, Every: time.Hour},
			{Kind: notify.JobCleanup, Every: 24 * time.Hour},
			// Automatic version archiving; a dry run until an Instance
			// Admin enables it.
			{Kind: catalog.JobArchiveVersions, Every: time.Hour},
			// Jira statuses and the comments on mitigated findings; an idle
			// run reads the enabled connections.
			{Kind: jira.JobSync, Every: 5 * time.Minute},
			// Pending attachments nobody bound within a day, and the files of removed
			// ones that are still in storage; an idle run reads two index
			// ranges.
			{Kind: attachment.JobCleanup, Every: 15 * time.Minute},
		},
	}, handlers)
	runner.Start(serveCtx)
	runnerStopped := make(chan struct{})
	go func() {
		defer close(runnerStopped)
		<-serveCtx.Done()
		// Running jobs get the same grace period as in-flight requests; the rest are
		// requeued and resumed by the next instance.
		stopCtx, stop := context.WithTimeout(context.WithoutCancel(serveCtx), cfg.Server.ShutdownTimeout)
		defer stop()
		if err := runner.Stop(stopCtx); err != nil {
			logger.Warn("job runner stopped with interrupted jobs", slog.Any("error", err))
		}
	}()
	defer func() {
		cancel()
		<-runnerStopped
	}()
	go notifySvc.Run(serveCtx)
	if cfg.Audit.Forward == config.AuditForwardLog {
		fwd := &audit.Forwarder{DB: db, Logger: logger, Interval: auditForwardInterval}
		go fwd.Run(serveCtx)
	}

	// Validated by config.Load.
	trusted, err := cfg.Server.TrustedProxyPrefixes()
	if err != nil {
		return err
	}
	if len(trusted) > 0 {
		logger.InfoContext(ctx, "client addresses taken from trusted proxies",
			slog.String("header", cfg.Server.ClientIPHeader), slog.Any("trusted_proxies", cfg.Server.TrustedProxies))
	}

	handler, _, err := httpapi.NewRouter(httpapi.Options{
		Logger:   logger,
		DB:       db,
		UI:       ui,
		Auth:     authSvc,
		Cookie:   v1.SessionCookie{Secure: cfg.Auth.SecureCookie},
		Catalog:  catalogSvc,
		Access:   accessSvc,
		AuditLog: auditlog.NewService(db, authorizer),
		Scans:    scanSvc,
		Findings: findingSvc,
		Metrics:  metricsSvc,
		// Notifications.
		Notifications: notifySvc,
		// Jira.
		Jira: jiraSvc,
		// Assignment rules.
		Assignment: assignSvc,
		// The components of versions, read within finding.view.
		Components: component.NewService(component.Options{
			DB: db, Authorizer: authorizer, Catalog: catalogSvc, QueryTimeout: cfg.Database.QueryTimeout,
		}),
		// The license policy.
		License: license.NewService(license.Options{DB: db, Authorizer: authorizer, Queue: queue}),
		// Vulnerability intelligence.
		Intel: intelSvc,
		// The risk policy.
		Risk:   riskSvc,
		Upload: v1.UploadConfig{Timeout: cfg.Import.UploadTimeout, MaxSize: int64(cfg.Import.MaxUploadSize)},
		// Attachments share the upload timeout of reports.
		Attachments:      attachmentSvc,
		Manual:           manualSvc,
		Assessments:      assessmentSvc,
		AttachmentConfig: v1.AttachmentConfig{Timeout: cfg.Import.UploadTimeout},
		// Exports link to findings at the public URL, when it is set.
		Export:   v1.ExportConfig{Timeout: cfg.Export.Timeout, PublicURL: cfg.Server.PublicURL},
		ClientIP: middleware.NewClientIP(trusted, cfg.Server.ClientIPHeader),
		// The MFA setting depends on the caller's roles.
		Privileges: authorizer,
	})
	if err != nil {
		return err
	}
	return httpapi.Serve(serveCtx, cfg.Server, handler, logger)
}

// cleanupSessions periodically deletes expired sessions, login challenges and
// unconfirmed MFA enrollments until ctx is canceled. Expired ones are already
// rejected on use; this only keeps the tables small.
func cleanupSessions(ctx context.Context, svc *auth.Service, logger *slog.Logger) {
	ticker := time.NewTicker(sessionCleanupInterval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			n, err := svc.DeleteExpiredSessions(ctx)
			if err != nil {
				logger.WarnContext(ctx, "deleting expired sessions failed", slog.Any("error", err))
				continue
			}
			if n > 0 {
				logger.DebugContext(ctx, "expired sessions deleted", slog.Int64("count", n))
			}
			if n, err := svc.DeleteExpiredMFA(ctx); err != nil {
				logger.WarnContext(ctx, "deleting expired login challenges failed", slog.Any("error", err))
			} else if n > 0 {
				logger.DebugContext(ctx, "expired login challenges and enrollments deleted", slog.Int64("count", n))
			}
		}
	}
}

// newNotifications returns the notification service, with an SMTP mailer
// when email.smtp.host is set.
func newNotifications(ctx context.Context, cfg config.Config, db *sql.DB, authorizer authz.Authorizer, queue *jobs.Queue, findings *finding.Service, logger *slog.Logger) (*notify.Service, error) {
	var mailer notify.Mailer
	if m := cfg.Email.SMTP; m.Host != "" {
		smtp, err := notify.NewSMTPMailer(notify.SMTPConfig{
			Host: m.Host, Port: m.Port, TLS: m.TLS, Username: m.Username, Password: m.Password,
			From: m.From, Timeout: m.Timeout,
		})
		if err != nil {
			return nil, err
		}
		mailer = smtp
		logger.InfoContext(ctx, "e-mail notifications enabled", slog.String("smtp_host", m.Host), slog.String("tls", m.TLS))
		if m.TLS == config.SMTPTLSNone {
			logger.WarnContext(ctx, "email.smtp.tls is none: e-mails and the SMTP password travel unencrypted; use only for a relay on the same host or network")
		}
	} else {
		logger.InfoContext(ctx, "e-mail notifications disabled (email.smtp.host not set); notifications are in-app only")
	}
	n := cfg.Notifications
	return notify.NewService(notify.Options{
		DB: db, Authorizer: authorizer, Assignments: access.NewAssignmentSource(db),
		Reviewers: findings, Queue: queue, Mailer: mailer, Logger: logger,
		Config: notify.Config{
			PublicURL: cfg.Server.PublicURL, MinimalEmail: n.EmailContent == config.EmailContentMinimal,
			EmailHourlyLimit: n.EmailHourlyLimit, DigestHour: n.DigestHour, DefaultLocale: n.DefaultLocale,
			Retention: n.Retention, DeliveryRetention: n.DeliveryRetention,
		},
	}), nil
}

// newJira returns the Jira integration with the outbound policy of the
// configuration.
func newJira(ctx context.Context, cfg config.Config, db *sql.DB, authorizer authz.Authorizer, ring *secrets.Ring,
	queue *jobs.Queue, logger *slog.Logger,
) (*jira.Service, error) {
	client, err := IntegrationsClient(ctx, cfg.Integrations, logger)
	if err != nil {
		return nil, err
	}
	return jira.NewService(jira.Options{
		DB: db, Authorizer: authorizer, Secrets: ring, Queue: queue, Logger: logger, PublicURL: cfg.Server.PublicURL,
		HTTP: client,
	}), nil
}

// newIntel returns the vulnerability intelligence. Its download client
// reaches only public addresses (the fixed ones of CISA and FIRST; no allowed
// internal networks, no plain HTTP), trusts integrations.ca_file like the
// integrations, and accepts files up to the parser's limit.
func newIntel(cfg config.Config, db *sql.DB, authorizer authz.Authorizer, queue *jobs.Queue, logger *slog.Logger,
) (*intel.Service, error) {
	oc := outbound.Config{Timeout: intel.DownloadTimeout, MaxResponse: intel.MaxDownload}
	if f := cfg.Integrations.CAFile; f != "" {
		roots, _, err := outbound.RootsWith(f)
		if err != nil {
			return nil, err
		}
		oc.RootCAs = roots
	}
	return intel.NewService(intel.Options{
		DB: db, Authorizer: authorizer, Queue: queue, HTTP: outbound.New(oc), Logger: logger,
	}), nil
}

// IntegrationsClient returns the hardened outbound client of the integrations
// configuration: the allowed internal networks, plain HTTP for test setups,
// the timeout and the additional certificate authorities of integrations.ca_file,
// which must be readable.
func IntegrationsClient(ctx context.Context, ic config.IntegrationsConfig, logger *slog.Logger) (*outbound.Client, error) {
	allowed, err := ic.AllowedNetworkPrefixes()
	if err != nil {
		return nil, err
	}
	if len(allowed) > 0 {
		logger.InfoContext(ctx, "integrations may reach internal networks", slog.Any("allowed_networks", ic.AllowedNetworks))
	}
	if ic.AllowHTTP {
		logger.WarnContext(ctx, "integrations.allow_http is enabled: Jira tokens may travel unencrypted; use only for test setups")
	}
	oc := outbound.Config{AllowedNetworks: allowed, AllowHTTP: ic.AllowHTTP, Timeout: ic.Timeout}
	if ic.CAFile != "" {
		roots, n, err := outbound.RootsWith(ic.CAFile)
		if err != nil {
			return nil, err
		}
		oc.RootCAs = roots
		logger.InfoContext(ctx, "integrations trust additional certificate authorities",
			slog.String("ca_file", ic.CAFile), slog.Int("certificates", n))
	}
	return outbound.New(oc), nil
}

// autoMigrate applies pending migrations with the migration account, over one
// connection that is closed before the server starts serving.
func autoMigrate(ctx context.Context, cfg config.DatabaseConfig, logger *slog.Logger) error {
	mdb, err := database.Open(ctx, cfg.Migration())
	if err != nil {
		return fmt.Errorf("connecting as the migration account: %w", err)
	}
	defer func() { _ = mdb.Close() }()
	return database.Migrate(ctx, mdb, logger)
}

// checkGrants warns when the application account can do more than read and write
// rows: then a stolen application password or an SQL injection could change the
// schema or drop the triggers that keep the audit log append-only.
func checkGrants(ctx context.Context, db *sql.DB, logger *slog.Logger) {
	excess, err := database.ExcessGrants(ctx, db)
	if err != nil {
		logger.WarnContext(ctx, "could not check the privileges of the database account", slog.Any("error", err))
		return
	}
	if len(excess) > 0 {
		logger.ErrorContext(ctx, "the database account has more than SELECT, INSERT, UPDATE and DELETE; "+
			"give the server a DML-only account and migrate with database.migrate_user (docs/guides/operations.md)",
			slog.Any("grants", excess))
	}
}

// setUpAudit installs the audit key ring.
func setUpAudit(ctx context.Context, cfg config.AuditConfig, db *sql.DB, logger *slog.Logger) error {
	if cfg.KeysFile == "" {
		return audit.ErrNoKeyRing
	}
	ring, err := audit.LoadKeyRing(cfg.KeysFile)
	if err != nil {
		return err
	}
	audit.InstallKeyRing(ring)
	head, err := audit.HeadOf(ctx, db)
	if err != nil {
		return err
	}
	logger.InfoContext(ctx, "audit chain ready", slog.String("key_id", ring.Current().ID), slog.String("head", head.String()))
	return nil
}

// loadSecrets reads the secrets key ring.
func loadSecrets(ctx context.Context, cfg config.SecretsConfig, logger *slog.Logger) (*secrets.Ring, error) {
	if cfg.KeysFile == "" {
		return nil, secrets.ErrNoKeyRing
	}
	ring, err := secrets.Load(cfg.KeysFile)
	if err != nil {
		return nil, err
	}
	logger.InfoContext(ctx, "secrets key ring ready", slog.String("key_id", ring.CurrentKeyID()))
	return ring, nil
}
