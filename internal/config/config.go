// Package config loads and validates the TriageX configuration.
//
// Configuration sources, in increasing order of precedence:
//
//  1. Built-in defaults (see Default).
//  2. An optional YAML file.
//  3. Environment variables prefixed with TRIAGEX_. Nested keys are separated
//     by a double underscore, e.g. TRIAGEX_DATABASE__HOST sets database.host.
//
// Secrets should be supplied through *_file settings (e.g. database.password_file)
// pointing to files such as Docker or Kubernetes secrets, rather than plain values.
package config

import (
	"errors"
	"fmt"
	"net"
	"net/mail"
	"net/netip"
	"net/url"
	"os"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"
)

// Config is the root configuration.
type Config struct {
	Server   ServerConfig   `koanf:"server"`
	Database DatabaseConfig `koanf:"database"`
	Auth     AuthConfig     `koanf:"auth"`
	Jobs     JobsConfig     `koanf:"jobs"`
	Storage  StorageConfig  `koanf:"storage"`
	Import   ImportConfig   `koanf:"import"`
	Catalog  CatalogConfig  `koanf:"catalog"`
	// Export bounds the export of the findings list.
	Export ExportConfig `koanf:"export"`
	// Attachments bounds files on comments and triage decisions.
	Attachments AttachmentsConfig `koanf:"attachments"`
	Audit       AuditConfig       `koanf:"audit"`
	Secrets     SecretsConfig     `koanf:"secrets"`
	Email       EmailConfig       `koanf:"email"`
	// Notifications configures in-app and e-mail notifications.
	Notifications NotificationsConfig `koanf:"notifications"`
	// Integrations configures requests to integrations such as Jira.
	Integrations IntegrationsConfig `koanf:"integrations"`
	Log          LogConfig          `koanf:"log"`
}

// EmailConfig configures outgoing e-mail.
type EmailConfig struct {
	SMTP SMTPConfig `koanf:"smtp"`
}

// SMTPConfig is the operator's mail server. Without Host, TriageX sends no e-mail
// and notifications are in-app only.
type SMTPConfig struct {
	Host string `koanf:"host"`
	Port int    `koanf:"port"`
	// TLS is "starttls" (default: the server must offer STARTTLS), "implicit" (TLS
	// from the first byte, usually port 465) or "none" (plain text; only for a relay
	// on the same host or network, logged as a warning).
	TLS      string `koanf:"tls"`
	Username string `koanf:"username"`
	// Prefer PasswordFile over Password.
	Password     string `koanf:"password"`
	PasswordFile string `koanf:"password_file"`
	// From is the sender, e.g. "TriageX <triagex@example.com>".
	From    string        `koanf:"from"`
	Timeout time.Duration `koanf:"timeout"`
}

// SMTP TLS modes.
const (
	SMTPTLSStartTLS = "starttls"
	SMTPTLSImplicit = "implicit"
	SMTPTLSNone     = "none"
)

// NotificationsConfig configures notifications.
type NotificationsConfig struct {
	// DigestHour is the hour of the day (UTC, 0-23) after which daily digests are sent.
	DigestHour int `koanf:"digest_hour"`
	// EmailContent is "full" (event, product, finding title and severity, actor and a
	// link) or "minimal" (the event and a link only).
	EmailContent string `koanf:"email_content"`
	// EmailHourlyLimit bounds the immediate e-mails per person and hour; further
	// e-mails wait for the digest. Account security e-mails are not limited.
	EmailHourlyLimit int `koanf:"email_hourly_limit"`
	// DefaultLocale is the language of e-mails to people who have not chosen one: en or de.
	DefaultLocale string `koanf:"default_locale"`
	// Retention of in-app notifications and of e-mail deliveries.
	Retention         time.Duration `koanf:"retention"`
	DeliveryRetention time.Duration `koanf:"delivery_retention"`
}

// E-mail content modes.
const (
	EmailContentFull    = "full"
	EmailContentMinimal = "minimal"
)

// SecretsConfig configures the encryption of stored secrets such as TOTP
// keys.
type SecretsConfig struct {
	// KeysFile is the secrets key ring: one "id:base64-key" per line, each key exactly
	// 32 bytes (AES-256); the last key encrypts, all keys decrypt. Required by the
	// server; create it with `triagex secrets keygen`. Keep it apart from the audit
	// key ring and back it up: without it, every TOTP factor must be re-enrolled.
	KeysFile string `koanf:"keys_file"`
}

// AuditConfig configures the tamper evidence of the audit log.
type AuditConfig struct {
	// KeysFile is the key ring that seals audit events: one "id:base64-key" per line,
	// each key at least 32 bytes; the last key seals, all keys verify. Required by
	// the server and by every command that writes audit events; create it with
	// `triagex audit keygen`.
	KeysFile string `koanf:"keys_file"`
	// Forward is "log" (write every committed audit event with its seq and hash to
	// the application log, the external anchor of the chain once the log is shipped
	// off the host) or "none".
	Forward string `koanf:"forward"`
}

// Audit forwarding modes.
const (
	AuditForwardLog  = "log"
	AuditForwardNone = "none"
)

// AuthConfig configures local authentication and browser sessions.
type AuthConfig struct {
	// SessionIdleTimeout ends a session after this period without requests.
	SessionIdleTimeout time.Duration `koanf:"session_idle_timeout"`
	// SessionMaxLifetime ends a session this long after login, regardless of activity.
	SessionMaxLifetime time.Duration `koanf:"session_max_lifetime"`
	// SecureCookie marks the session cookie Secure and uses the __Host- prefix.
	// Only disable it for plain-HTTP development setups.
	SecureCookie bool `koanf:"secure_cookie"`
	// PasswordMinLength is the minimum password length in characters (at least 8).
	PasswordMinLength int `koanf:"password_min_length"`
	// LoginMaxFailures is the number of consecutive failed logins after which an
	// account is temporarily locked.
	LoginMaxFailures int `koanf:"login_max_failures"`
	// LoginLockout is the first lockout period; it doubles with every further
	// failure, up to one hour.
	LoginLockout time.Duration `koanf:"login_lockout"`
	// ClientMaxFailures is the number of failed logins (and failed current-password
	// checks) from one client address, IPv6 per /64, after which further attempts
	// from it are refused with 429 until ClientWindow has passed since its first
	// failure. It protects against guessing across many accounts.
	ClientMaxFailures int `koanf:"client_max_failures"`
	// ClientWindow is the period over which ClientMaxFailures counts.
	ClientWindow time.Duration `koanf:"client_window"`
	// SprayAlertFailures is the number of failed logins of the whole instance within
	// ten minutes, against at least 20 different usernames, that is reported as
	// suspected password spraying (audit event and error log; nobody is locked out).
	SprayAlertFailures int `koanf:"spray_alert_failures"`
	// BreachedPasswordAPI also checks new passwords against the Have I Been Pwned
	// range API (k-anonymity: five hex characters of the SHA-1 leave the server).
	// Off by default: it needs outbound HTTPS. An unreachable API does not block
	// password changes. The embedded list of common passwords is always checked.
	BreachedPasswordAPI bool `koanf:"breached_password_api"`
	// APITokenMaxLifetime is the longest expiry that can be chosen for an API token.
	APITokenMaxLifetime time.Duration `koanf:"api_token_max_lifetime"`
	// TOTPIssuer names the installation in authenticator apps (the issuer of the
	// otpauth URI), so that several installations can be told apart.
	TOTPIssuer string `koanf:"totp_issuer"`
	// OIDC configures single sign-on through an identity provider.
	OIDC OIDCConfig `koanf:"oidc"`
}

// OIDCConfig configures login through an OpenID Connect identity provider. Without
// Issuer, single sign-on is off. Group mappings are data, managed in
// the web UI; everything that decides where logins go is configured here, by the
// operator.
type OIDCConfig struct {
	// Issuer is the identity provider's issuer URL, e.g.
	// "https://login.example.com/realms/acme". The discovery document is read from
	// it and every ID token must name it exactly.
	Issuer string `koanf:"issuer"`
	// ClientID and ClientSecret are the confidential client registered at the
	// identity provider. Prefer ClientSecretFile over ClientSecret.
	ClientID         string `koanf:"client_id"`
	ClientSecret     string `koanf:"client_secret"`
	ClientSecretFile string `koanf:"client_secret_file"`
	// Scopes requested besides "openid" (default: email, profile).
	Scopes []string `koanf:"scopes"`
	// GroupsClaim is the ID token claim that lists the person's groups (default
	// "groups"); empty disables group mappings.
	GroupsClaim string `koanf:"groups_claim"`
	// ButtonLabel is the text of the login button (default "Single sign-on").
	ButtonLabel string `koanf:"button_label"`
	// CreateAccounts creates an account at the first login of an unknown identity
	// (default true). Off, only identities linked by an administrator can log in.
	CreateAccounts bool `koanf:"create_accounts"`
	// LinkExistingByEmail links the first login of an identity to the local account
	// with the same e-mail address, when the identity provider marks the address as
	// verified. Off by default: whoever controls the e-mail claim at the identity
	// provider would take over the account.
	LinkExistingByEmail bool `koanf:"link_existing_by_email"`
	// RequiredACR, when set, is requested as acr_values and every ID token must carry
	// it in its acr claim (e.g. the identity provider's value for "with MFA").
	RequiredACR string `koanf:"required_acr"`
	// AllowHTTP accepts an http:// issuer. Only for test setups (Compose profile sso);
	// tokens and the client secret would cross the network in plain text.
	AllowHTTP bool `koanf:"allow_http"`
}

// Enabled reports whether single sign-on is configured.
func (c OIDCConfig) Enabled() bool { return c.Issuer != "" }

// ServerConfig configures the HTTP server.
type ServerConfig struct {
	// Addr is the listen address, e.g. ":8080" or "127.0.0.1:8080".
	Addr              string        `koanf:"addr"`
	ReadHeaderTimeout time.Duration `koanf:"read_header_timeout"`
	ReadTimeout       time.Duration `koanf:"read_timeout"`
	WriteTimeout      time.Duration `koanf:"write_timeout"`
	IdleTimeout       time.Duration `koanf:"idle_timeout"`
	ShutdownTimeout   time.Duration `koanf:"shutdown_timeout"`
	// TrustedProxies are the addresses or CIDR ranges of reverse proxies whose
	// ClientIPHeader is honored. Empty: the TCP peer is the client.
	TrustedProxies []string `koanf:"trusted_proxies"`
	// ClientIPHeader is the header trusted proxies put the client address in:
	// "X-Forwarded-For" (default) or "X-Real-IP".
	ClientIPHeader string `koanf:"client_ip_header"`
	// PublicURL is the address people open TriageX at, e.g.
	// "https://triagex.example.com"; the base of links in e-mails. Required when
	// e-mail is configured.
	PublicURL string `koanf:"public_url"`
}

// Client address headers supported in server.client_ip_header.
const (
	HeaderXForwardedFor = "X-Forwarded-For"
	HeaderXRealIP       = "X-Real-IP"
)

// TrustedProxyPrefixes parses TrustedProxies; single addresses become /32 or
// /128 prefixes. Validate reports invalid entries.
func (c ServerConfig) TrustedProxyPrefixes() ([]netip.Prefix, error) {
	return parsePrefixes("server.trusted_proxies", c.TrustedProxies)
}

// parsePrefixes parses a list of CIDR ranges and single addresses (as /32 or /128)
// of the setting key.
func parsePrefixes(key string, list []string) ([]netip.Prefix, error) {
	out := make([]netip.Prefix, 0, len(list))
	for _, s := range list {
		s = strings.TrimSpace(s)
		if s == "" {
			continue
		}
		if strings.Contains(s, "/") {
			p, err := netip.ParsePrefix(s)
			if err != nil {
				return nil, fmt.Errorf("%s: invalid CIDR range %q", key, s)
			}
			out = append(out, p.Masked())
			continue
		}
		a, err := netip.ParseAddr(s)
		if err != nil {
			return nil, fmt.Errorf("%s: invalid address %q", key, s)
		}
		a = a.Unmap()
		out = append(out, netip.PrefixFrom(a, a.BitLen()))
	}
	return out, nil
}

// DatabaseConfig configures the MySQL connection.
type DatabaseConfig struct {
	Host string `koanf:"host"`
	Port int    `koanf:"port"`
	Name string `koanf:"name"`
	// User is the application account: it needs SELECT, INSERT, UPDATE and DELETE on
	// the schema and nothing else; the server warns at startup otherwise.
	User         string `koanf:"user"`
	Password     string `koanf:"password"`
	PasswordFile string `koanf:"password_file"`
	// MigrateUser is the account that owns the schema and applies migrations
	// (`triagex migrate`, auto_migrate); the server never uses it otherwise.
	MigrateUser         string `koanf:"migrate_user"`
	MigratePassword     string `koanf:"migrate_password"`
	MigratePasswordFile string `koanf:"migrate_password_file"`
	// TLS is passed to the MySQL driver: "false", "true", "skip-verify" or "preferred".
	TLS             string        `koanf:"tls"`
	MaxOpenConns    int           `koanf:"max_open_conns"`
	MaxIdleConns    int           `koanf:"max_idle_conns"`
	ConnMaxLifetime time.Duration `koanf:"conn_max_lifetime"`
	ConnMaxIdleTime time.Duration `koanf:"conn_max_idle_time"`
	// ConnectTimeout bounds the initial connection attempt and each dial.
	ConnectTimeout time.Duration `koanf:"connect_timeout"`
	// AutoMigrate applies pending schema migrations on server start, with the
	// migration account (one connection, closed afterwards). It requires MigrateUser.
	AutoMigrate bool `koanf:"auto_migrate"`
	// QueryTimeout bounds the execution time of the dynamic list queries (the finding
	// list with its filters and search) and of every query of the dashboard
	// and trend reads with MySQL's MAX_EXECUTION_TIME; a query that runs
	// longer answers 503 query_timeout. The jobs are not bounded.
	QueryTimeout time.Duration `koanf:"query_timeout"`
}

// JobsConfig configures the background job queue.
type JobsConfig struct {
	// Workers is the number of jobs this instance runs concurrently.
	Workers int `koanf:"workers"`
	// PollInterval is how often idle workers look for due jobs. Jobs enqueued by
	// the same instance start immediately.
	PollInterval time.Duration `koanf:"poll_interval"`
	// Lease is how long a claimed job is reserved for its worker. Running jobs renew
	// it; a job whose lease expired (crashed instance) is retried.
	Lease time.Duration `koanf:"lease"`
	// Retention is how long succeeded jobs are kept before the daily cleanup deletes
	// them; DeadRetention the same for jobs that failed for good (kept longer, for
	// inspection). Both at least 24h.
	Retention     time.Duration `koanf:"retention"`
	DeadRetention time.Duration `koanf:"dead_retention"`
}

// StorageConfig configures where uploaded files are stored.
type StorageConfig struct {
	// Path is the directory for uploaded reports. It must be persistent and is
	// created (owner-only) if missing.
	Path string `koanf:"path"`
}

// ImportConfig configures scan imports.
type ImportConfig struct {
	// MaxUploadSize bounds an uploaded file as sent (compressed or not).
	MaxUploadSize ByteSize `koanf:"max_upload_size"`
	// MaxReportSize bounds a report after decompression (against gzip bombs).
	MaxReportSize ByteSize `koanf:"max_report_size"`
	// UploadTimeout is how long an upload may take; it replaces the server read and
	// write timeouts for authorized uploads.
	UploadTimeout time.Duration `koanf:"upload_timeout"`
	// MaxFindingsPerScan bounds the number of findings in one report.
	MaxFindingsPerScan int `koanf:"max_findings_per_scan"`
	// MaxTargetsPerScan bounds the scan targets (hosts, web applications) one report
	// is applied to.
	MaxTargetsPerScan int `koanf:"max_targets_per_scan"`
	// ReportRetention is how long uploaded reports are kept; the last applied report
	// of each scan scope is kept regardless. 0 keeps all reports; otherwise at least 24h.
	ReportRetention time.Duration `koanf:"report_retention"`
	// SecretReportRetention is how long reports that contain secrets are kept, the
	// last applied report of a scan scope included. At least 24h, and not
	// longer than ReportRetention unless that keeps all reports.
	SecretReportRetention time.Duration `koanf:"secret_report_retention"`
	// ProductQuota bounds the stored reports of a product (those retention has not
	// deleted yet); a product may override it. Uploads beyond it answer 409
	// quota_exceeded. At least MaxUploadSize.
	ProductQuota ByteSize `koanf:"product_quota"`
	// MaxQueuedScans bounds the queued and processing scans of a product; further
	// uploads answer 429 until the queue drains.
	MaxQueuedScans int `koanf:"max_queued_scans"`
	// MaxConcurrentUploads bounds the uploads one account (user or service account)
	// sends at the same time, across all instances; further uploads answer 429.
	MaxConcurrentUploads int `koanf:"max_concurrent_uploads"`
}

// CatalogConfig bounds the growth of the catalog. Creating an asset or
// version beyond a limit answers 409 limit_reached; an import that would do so fails
// with the error code limit_reached.
type CatalogConfig struct {
	// MaxAssetsPerProduct bounds the assets of a product, archived ones included.
	MaxAssetsPerProduct int `koanf:"max_assets_per_product"`
	// MaxActiveVersionsPerAsset bounds the versions of an asset that are not archived.
	MaxActiveVersionsPerAsset int `koanf:"max_active_versions_per_asset"`
}

// ExportConfig bounds the export of the findings list as a file. An
// export is streamed from one read view in batches, each under
// database.query_timeout.
type ExportConfig struct {
	// MaxRows bounds the rows of one export; a larger result answers 422
	// export_too_large before the first row, so that the filter can be narrowed.
	MaxRows int `koanf:"max_rows"`
	// Timeout bounds the time to send one export, from the request to the last row;
	// the server's write timeout is extended to it for the export only.
	Timeout time.Duration `koanf:"timeout"`
}

// AttachmentsConfig bounds the files attached to findings. They count
// against the product's storage quota (import.product_quota) with the reports.
type AttachmentsConfig struct {
	// MaxSize bounds one file (1 MiB to 512 MiB).
	MaxSize ByteSize `koanf:"max_size"`
}

// Bounds of attachments.max_size.
const (
	minAttachmentSize = 1 * MiB
	maxAttachmentSize = 512 * MiB
)

// IntegrationsConfig is the policy of requests to addresses that people configure,
// such as Jira connections. Only the operator widens it: no API does.
type IntegrationsConfig struct {
	// AllowedNetworks are CIDR ranges (or single addresses) that integrations may
	// reach although they are internal, e.g. the network of a Jira Data Center.
	// Loopback, private, link-local (cloud metadata) and other special networks are
	// refused otherwise.
	AllowedNetworks []string `koanf:"allowed_networks"`
	// AllowHTTP permits plain http URLs for integrations: only for test setups, the
	// credentials then travel unencrypted.
	AllowHTTP bool `koanf:"allow_http"`
	// Timeout bounds one request to an integration.
	Timeout time.Duration `koanf:"timeout"`
	// CAFile is a PEM file of certificate authorities that integrations trust in
	// addition to the system roots, e.g. the company CA of a Jira Data Center.
	// Read at startup; empty for the system roots only.
	CAFile string `koanf:"ca_file"`
}

// AllowedNetworkPrefixes parses AllowedNetworks; single addresses become /32 or
// /128 prefixes. Validate reports invalid entries.
func (c IntegrationsConfig) AllowedNetworkPrefixes() ([]netip.Prefix, error) {
	return parsePrefixes("integrations.allowed_networks", c.AllowedNetworks)
}

// maxExportRows is the highest export.max_rows (finding.MaxExportMaxRows): beyond a
// million rows a synchronous export holds a connection and a read view too long.
const maxExportRows = 1_000_000

// LogConfig configures structured logging.
type LogConfig struct {
	// Level is one of: debug, info, warn, error.
	Level string `koanf:"level"`
	// Format is one of: json, text.
	Format string `koanf:"format"`
}

// Default returns the built-in default configuration.
func Default() Config {
	return Config{
		Server: ServerConfig{
			Addr:              ":8080",
			ReadHeaderTimeout: 5 * time.Second,
			ReadTimeout:       30 * time.Second,
			WriteTimeout:      60 * time.Second,
			IdleTimeout:       120 * time.Second,
			ShutdownTimeout:   20 * time.Second,
			ClientIPHeader:    HeaderXForwardedFor,
		},
		Database: DatabaseConfig{
			Host:            "localhost",
			Port:            3306,
			Name:            "triagex",
			User:            "triagex",
			TLS:             "preferred",
			MaxOpenConns:    25,
			MaxIdleConns:    25,
			ConnMaxLifetime: 30 * time.Minute,
			ConnMaxIdleTime: 5 * time.Minute,
			ConnectTimeout:  10 * time.Second,
			QueryTimeout:    10 * time.Second,
		},
		Auth: AuthConfig{
			SessionIdleTimeout: 1 * time.Hour,
			SessionMaxLifetime: 12 * time.Hour,
			SecureCookie:       true,
			PasswordMinLength:  12,
			LoginMaxFailures:   5,
			LoginLockout:       1 * time.Minute,
			ClientMaxFailures:  20,
			ClientWindow:       10 * time.Minute,
			SprayAlertFailures: 100,
			// One year: long enough for pipelines, short enough that forgotten tokens die.
			APITokenMaxLifetime: 365 * 24 * time.Hour,
			TOTPIssuer:          "TriageX",
			OIDC: OIDCConfig{
				Scopes:         []string{"email", "profile"},
				GroupsClaim:    "groups",
				ButtonLabel:    "Single sign-on",
				CreateAccounts: true,
			},
		},
		Jobs: JobsConfig{
			Workers:       2,
			PollInterval:  1 * time.Second,
			Lease:         5 * time.Minute,
			Retention:     7 * 24 * time.Hour,
			DeadRetention: 30 * 24 * time.Hour,
		},
		Storage: StorageConfig{
			Path: "data",
		},
		Import: ImportConfig{
			MaxUploadSize:      256 * MiB,
			MaxReportSize:      1 * GiB,
			UploadTimeout:      10 * time.Minute,
			MaxFindingsPerScan: 200_000,
			MaxTargetsPerScan:  1000,
			ReportRetention:    90 * 24 * time.Hour,
			// A week: enough to debug an import, short for a credential to lie around.
			SecretReportRetention: 7 * 24 * time.Hour,
			// Quotas: generous for one product's pipelines, small for a disk.
			ProductQuota:         20 * GiB,
			MaxQueuedScans:       50,
			MaxConcurrentUploads: 4,
		},
		Catalog: CatalogConfig{
			MaxAssetsPerProduct:       1000,
			MaxActiveVersionsPerAsset: 1000,
		},
		Export: ExportConfig{
			MaxRows: 100_000,
			Timeout: 5 * time.Minute,
		},
		Attachments: AttachmentsConfig{MaxSize: 25 * MiB},
		Integrations: IntegrationsConfig{
			Timeout: 30 * time.Second,
		},
		Audit: AuditConfig{
			Forward: AuditForwardLog,
		},
		Email: EmailConfig{SMTP: SMTPConfig{
			Port:    587,
			TLS:     SMTPTLSStartTLS,
			Timeout: 30 * time.Second,
		}},
		Notifications: NotificationsConfig{
			DigestHour:        7,
			EmailContent:      EmailContentFull,
			EmailHourlyLimit:  20,
			DefaultLocale:     "en",
			Retention:         90 * 24 * time.Hour,
			DeliveryRetention: 30 * 24 * time.Hour,
		},
		Log: LogConfig{
			Level:  "info",
			Format: "json",
		},
	}
}

// Migration returns the connection settings of the migration account.
func (c DatabaseConfig) Migration() DatabaseConfig {
	m := c
	m.User, m.Password, m.PasswordFile = c.MigrateUser, c.MigratePassword, ""
	m.MaxOpenConns, m.MaxIdleConns = 1, 1
	return m
}

// resolveSecrets reads secrets from files where *_file settings are used.
func (c *Config) resolveSecrets() error {
	if err := readSecret("database.password", &c.Database.Password, c.Database.PasswordFile); err != nil {
		return err
	}
	if err := readSecret("database.migrate_password", &c.Database.MigratePassword, c.Database.MigratePasswordFile); err != nil {
		return err
	}
	if err := readSecret("auth.oidc.client_secret", &c.Auth.OIDC.ClientSecret, c.Auth.OIDC.ClientSecretFile); err != nil {
		return err
	}
	return readSecret("email.smtp.password", &c.Email.SMTP.Password, c.Email.SMTP.PasswordFile)
}

// readSecret sets *value from file when file is set.
func readSecret(name string, value *string, file string) error {
	if file == "" {
		return nil
	}
	if *value != "" {
		return fmt.Errorf("%s and %s_file are mutually exclusive", name, name)
	}
	b, err := os.ReadFile(file) //nolint:gosec // G304: the path is the operator's configuration.
	if err != nil {
		return fmt.Errorf("%s_file: %w", name, err)
	}
	*value = strings.TrimRight(string(b), "\r\n")
	return nil
}

// Validate checks the configuration for errors. All problems are reported at once.
func (c *Config) Validate() error {
	var errs []error

	if _, _, err := net.SplitHostPort(c.Server.Addr); err != nil {
		errs = append(errs, fmt.Errorf("server.addr: invalid listen address %q: %w", c.Server.Addr, err))
	}
	for name, d := range map[string]time.Duration{
		"server.read_header_timeout":  c.Server.ReadHeaderTimeout,
		"server.read_timeout":         c.Server.ReadTimeout,
		"server.write_timeout":        c.Server.WriteTimeout,
		"server.idle_timeout":         c.Server.IdleTimeout,
		"server.shutdown_timeout":     c.Server.ShutdownTimeout,
		"database.connect_timeout":    c.Database.ConnectTimeout,
		"auth.session_idle_timeout":   c.Auth.SessionIdleTimeout,
		"auth.session_max_lifetime":   c.Auth.SessionMaxLifetime,
		"auth.login_lockout":          c.Auth.LoginLockout,
		"auth.client_window":          c.Auth.ClientWindow,
		"auth.api_token_max_lifetime": c.Auth.APITokenMaxLifetime,
	} {
		if d <= 0 {
			errs = append(errs, fmt.Errorf("%s: must be positive", name))
		}
	}

	if _, err := c.Server.TrustedProxyPrefixes(); err != nil {
		errs = append(errs, err)
	}
	switch c.Server.ClientIPHeader {
	case HeaderXForwardedFor, HeaderXRealIP:
	default:
		errs = append(errs, fmt.Errorf("server.client_ip_header: unsupported value %q (use %s or %s)",
			c.Server.ClientIPHeader, HeaderXForwardedFor, HeaderXRealIP))
	}

	if c.Database.Host == "" {
		errs = append(errs, errors.New("database.host: required"))
	}
	if c.Database.Port < 1 || c.Database.Port > 65535 {
		errs = append(errs, fmt.Errorf("database.port: %d out of range", c.Database.Port))
	}
	if c.Database.Name == "" {
		errs = append(errs, errors.New("database.name: required"))
	}
	if c.Database.User == "" {
		errs = append(errs, errors.New("database.user: required"))
	}
	switch c.Database.TLS {
	case "false", "true", "skip-verify", "preferred":
	default:
		errs = append(errs, fmt.Errorf("database.tls: unsupported value %q (use true, false, preferred or skip-verify)", c.Database.TLS))
	}
	if c.Database.MaxOpenConns < 1 {
		errs = append(errs, errors.New("database.max_open_conns: must be at least 1"))
	}
	if c.Database.MaxIdleConns < 0 || c.Database.MaxIdleConns > c.Database.MaxOpenConns {
		errs = append(errs, errors.New("database.max_idle_conns: must be between 0 and max_open_conns"))
	}
	if c.Database.AutoMigrate && c.Database.MigrateUser == "" {
		errs = append(errs, errors.New("database.auto_migrate: needs the migration account (database.migrate_user); "+
			"the application account must not own the schema"))
	}
	if c.Database.MigrateUser != "" && c.Database.MigrateUser == c.Database.User {
		errs = append(errs, errors.New("database.migrate_user: must differ from database.user"))
	}

	switch c.Audit.Forward {
	case AuditForwardLog, AuditForwardNone:
	default:
		errs = append(errs, fmt.Errorf("audit.forward: unsupported value %q (use %s or %s)", c.Audit.Forward, AuditForwardLog, AuditForwardNone))
	}

	if c.Auth.SessionIdleTimeout > c.Auth.SessionMaxLifetime {
		errs = append(errs, errors.New("auth.session_idle_timeout: must not exceed auth.session_max_lifetime"))
	}
	// NIST SP 800-63B: at least 8 characters; above 64 the policy would reject
	// passphrases that the length limit (256) still allows.
	if err := validateTOTPIssuer(c.Auth.TOTPIssuer); err != nil {
		errs = append(errs, err)
	}
	if c.Auth.PasswordMinLength < 8 || c.Auth.PasswordMinLength > 64 {
		errs = append(errs, fmt.Errorf("auth.password_min_length: %d out of range 8-64", c.Auth.PasswordMinLength))
	}
	if c.Auth.ClientMaxFailures < c.Auth.LoginMaxFailures {
		// A lower limit would throttle a user who mistypes their own password before
		// the account lockout explains what happened.
		errs = append(errs, errors.New("auth.client_max_failures: must be at least auth.login_max_failures"))
	}
	if c.Auth.SprayAlertFailures < 20 {
		errs = append(errs, errors.New("auth.spray_alert_failures: must be at least 20 (the alert needs 20 different usernames)"))
	}
	if c.Auth.LoginMaxFailures < 1 {
		errs = append(errs, errors.New("auth.login_max_failures: must be at least 1"))
	}

	if c.Jobs.Workers < 1 || c.Jobs.Workers > 64 {
		errs = append(errs, fmt.Errorf("jobs.workers: %d out of range 1-64", c.Jobs.Workers))
	}
	if c.Jobs.Lease > 0 && c.Jobs.Lease < 30*time.Second {
		errs = append(errs, errors.New("jobs.lease: must be at least 30s"))
	}
	// Shorter than the daily cleanup interval would let a periodic job run twice a day.
	if c.Jobs.Retention < 24*time.Hour || c.Jobs.DeadRetention < 24*time.Hour {
		errs = append(errs, errors.New("jobs.retention, jobs.dead_retention: must be at least 24h"))
	}
	if c.Import.ReportRetention != 0 && c.Import.ReportRetention < 24*time.Hour {
		errs = append(errs, errors.New("import.report_retention: must be 0 (keep all) or at least 24h"))
	}
	switch r := c.Import.SecretReportRetention; {
	case r < 24*time.Hour:
		errs = append(errs, errors.New("import.secret_report_retention: must be at least 24h"))
	case c.Import.ReportRetention != 0 && r > c.Import.ReportRetention:
		errs = append(errs, errors.New("import.secret_report_retention: must not be longer than import.report_retention"))
	}
	if strings.TrimSpace(c.Storage.Path) == "" {
		errs = append(errs, errors.New("storage.path: required"))
	}
	if c.Import.MaxUploadSize < 1*MiB {
		errs = append(errs, errors.New("import.max_upload_size: must be at least 1MiB"))
	}
	if c.Import.MaxReportSize < c.Import.MaxUploadSize {
		errs = append(errs, errors.New("import.max_report_size: must not be smaller than import.max_upload_size"))
	}
	if c.Import.MaxFindingsPerScan < 1 {
		errs = append(errs, errors.New("import.max_findings_per_scan: must be at least 1"))
	}
	if c.Import.MaxTargetsPerScan < 1 || c.Import.MaxTargetsPerScan > 10_000 {
		errs = append(errs, errors.New("import.max_targets_per_scan: must be between 1 and 10000"))
	}
	if c.Import.ProductQuota < c.Import.MaxUploadSize {
		errs = append(errs, errors.New("import.product_quota: must not be smaller than import.max_upload_size"))
	}
	if c.Import.MaxQueuedScans < 1 {
		errs = append(errs, errors.New("import.max_queued_scans: must be at least 1"))
	}
	if c.Import.MaxConcurrentUploads < 1 {
		errs = append(errs, errors.New("import.max_concurrent_uploads: must be at least 1"))
	}
	if c.Catalog.MaxAssetsPerProduct < 1 {
		errs = append(errs, errors.New("catalog.max_assets_per_product: must be at least 1"))
	}
	if c.Catalog.MaxActiveVersionsPerAsset < 1 {
		errs = append(errs, errors.New("catalog.max_active_versions_per_asset: must be at least 1"))
	}
	if c.Export.MaxRows < 1 || c.Export.MaxRows > maxExportRows {
		errs = append(errs, fmt.Errorf("export.max_rows: must be between 1 and %d", maxExportRows))
	}
	if c.Export.Timeout < 10*time.Second || c.Export.Timeout > time.Hour {
		errs = append(errs, errors.New("export.timeout: must be between 10s and 1h"))
	}
	if c.Attachments.MaxSize < minAttachmentSize || c.Attachments.MaxSize > maxAttachmentSize {
		errs = append(errs, errors.New("attachments.max_size: must be between 1MiB and 512MiB"))
	}
	if _, err := c.Integrations.AllowedNetworkPrefixes(); err != nil {
		errs = append(errs, err)
	}
	if c.Integrations.Timeout < time.Second || c.Integrations.Timeout > 5*time.Minute {
		errs = append(errs, errors.New("integrations.timeout: must be between 1s and 5m"))
	}
	// Below a second, ordinary list queries on a busy server would fail; above ten
	// minutes the limit protects nothing.
	if c.Database.QueryTimeout < time.Second || c.Database.QueryTimeout > 10*time.Minute {
		errs = append(errs, errors.New("database.query_timeout: must be between 1s and 10m"))
	}

	errs = append(errs, c.validateNotifications()...)
	errs = append(errs, c.validateOIDC()...)

	switch strings.ToLower(c.Log.Level) {
	case "debug", "info", "warn", "error":
	default:
		errs = append(errs, fmt.Errorf("log.level: unsupported value %q", c.Log.Level))
	}
	switch strings.ToLower(c.Log.Format) {
	case "json", "text":
	default:
		errs = append(errs, fmt.Errorf("log.format: unsupported value %q", c.Log.Format))
	}

	return errors.Join(errs...)
}

// validateOIDC checks the single sign-on settings.
func (c *Config) validateOIDC() []error {
	o := c.Auth.OIDC
	if !o.Enabled() {
		return nil
	}
	var errs []error
	u, err := url.Parse(o.Issuer)
	switch {
	case err != nil || u.Host == "" || (u.Scheme != "https" && u.Scheme != "http"):
		errs = append(errs, errors.New("auth.oidc.issuer: must be an absolute https URL"))
	case u.Scheme == "http" && !o.AllowHTTP:
		errs = append(errs, errors.New("auth.oidc.issuer: must use https (auth.oidc.allow_http is for test setups only)"))
	case u.RawQuery != "" || u.Fragment != "" || u.User != nil:
		errs = append(errs, errors.New("auth.oidc.issuer: must not contain credentials, a query or a fragment"))
	}
	if o.ClientID == "" {
		errs = append(errs, errors.New("auth.oidc.client_id: required with auth.oidc.issuer"))
	}
	if o.ClientSecret == "" {
		errs = append(errs, errors.New("auth.oidc.client_secret: required with auth.oidc.issuer (prefer auth.oidc.client_secret_file)"))
	}
	if c.Server.PublicURL == "" {
		errs = append(errs, errors.New("server.public_url: required with auth.oidc.issuer: it is the base of the redirect URI"))
	}
	if l := utf8.RuneCountInString(o.ButtonLabel); l < 1 || l > 64 {
		errs = append(errs, errors.New("auth.oidc.button_label: must be 1-64 characters"))
	}
	if len(o.GroupsClaim) > 64 {
		errs = append(errs, errors.New("auth.oidc.groups_claim: at most 64 characters"))
	}
	for _, sc := range o.Scopes {
		if sc == "" || strings.ContainsAny(sc, " \t\r\n") {
			errs = append(errs, fmt.Errorf("auth.oidc.scopes: invalid scope %q", sc))
		}
	}
	if strings.ContainsAny(o.RequiredACR, " \t\r\n") {
		errs = append(errs, errors.New("auth.oidc.required_acr: must be a single value"))
	}
	return errs
}

// validateNotifications checks the e-mail and notification settings.
func (c *Config) validateNotifications() []error {
	var errs []error
	n := c.Notifications
	if n.DigestHour < 0 || n.DigestHour > 23 {
		errs = append(errs, errors.New("notifications.digest_hour: must be between 0 and 23"))
	}
	if n.EmailContent != EmailContentFull && n.EmailContent != EmailContentMinimal {
		errs = append(errs, fmt.Errorf("notifications.email_content: unsupported value %q (use %s or %s)", n.EmailContent, EmailContentFull, EmailContentMinimal))
	}
	if n.EmailHourlyLimit < 1 {
		errs = append(errs, errors.New("notifications.email_hourly_limit: must be at least 1"))
	}
	if n.DefaultLocale != "en" && n.DefaultLocale != "de" {
		errs = append(errs, fmt.Errorf("notifications.default_locale: unsupported value %q (use en or de)", n.DefaultLocale))
	}
	if n.Retention < 24*time.Hour || n.DeliveryRetention < 24*time.Hour {
		errs = append(errs, errors.New("notifications.retention and notifications.delivery_retention: must be at least 24h"))
	}
	if c.Server.PublicURL != "" {
		if err := validatePublicURL(c.Server.PublicURL); err != nil {
			errs = append(errs, err)
		}
	}
	m := c.Email.SMTP
	if m.Host == "" {
		return errs
	}
	if c.Server.PublicURL == "" {
		errs = append(errs, errors.New("server.public_url: required when e-mail is configured (email.smtp.host): e-mails link to TriageX"))
	}
	if m.Port < 1 || m.Port > 65535 {
		errs = append(errs, fmt.Errorf("email.smtp.port: %d out of range", m.Port))
	}
	switch m.TLS {
	case SMTPTLSStartTLS, SMTPTLSImplicit, SMTPTLSNone:
	default:
		errs = append(errs, fmt.Errorf("email.smtp.tls: unsupported value %q (use %s, %s or %s)", m.TLS, SMTPTLSStartTLS, SMTPTLSImplicit, SMTPTLSNone))
	}
	if from, err := mail.ParseAddress(m.From); err != nil || from.Address == "" {
		errs = append(errs, errors.New("email.smtp.from: required, an address such as \"TriageX <triagex@example.com>\""))
	}
	if m.Timeout <= 0 {
		errs = append(errs, errors.New("email.smtp.timeout: must be positive"))
	}
	if m.Password != "" && m.Username == "" {
		errs = append(errs, errors.New("email.smtp.password: needs email.smtp.username"))
	}
	return errs
}

// validatePublicURL checks server.public_url: an absolute http(s) URL without
// query or fragment, the base of links in e-mails.
func validatePublicURL(s string) error {
	u, err := url.Parse(s)
	switch {
	case err != nil:
		return fmt.Errorf("server.public_url: %w", err)
	case u.Scheme != "https" && u.Scheme != "http", u.Host == "":
		return errors.New("server.public_url: must be an absolute http or https URL")
	case u.RawQuery != "" || u.Fragment != "" || u.User != nil:
		return errors.New("server.public_url: must not contain credentials, a query or a fragment")
	}
	return nil
}

// validateTOTPIssuer checks auth.totp_issuer: it is shown in authenticator apps and
// is part of the otpauth label, where a colon would split it.
func validateTOTPIssuer(issuer string) error {
	switch {
	case strings.TrimSpace(issuer) == "" || utf8.RuneCountInString(issuer) > 64:
		return errors.New("auth.totp_issuer: must be 1-64 characters")
	case strings.ContainsRune(issuer, ':'):
		return errors.New("auth.totp_issuer: must not contain ':'")
	case strings.IndexFunc(issuer, unicode.IsControl) >= 0:
		return errors.New("auth.totp_issuer: must not contain control characters")
	}
	return nil
}
