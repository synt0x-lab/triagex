package config

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func environ(vars ...string) func() []string {
	return func() []string { return vars }
}

func TestLoadDefaults(t *testing.T) {
	t.Parallel()

	cfg, err := Load(LoadOptions{Environ: environ()})
	if err != nil {
		t.Fatalf("Load() error = %v", err)
	}
	if got, want := cfg.Server.Addr, ":8080"; got != want {
		t.Errorf("Server.Addr = %q, want %q", got, want)
	}
	// Migrations need the migration account, which has no default.
	if cfg.Database.AutoMigrate {
		t.Error("Database.AutoMigrate = true, want false")
	}
	if cfg.Audit.Forward != AuditForwardLog {
		t.Errorf("Audit.Forward = %q, want %q", cfg.Audit.Forward, AuditForwardLog)
	}
	// The quotas.
	if cfg.Import.ProductQuota != 20*GiB || cfg.Import.MaxQueuedScans != 50 || cfg.Import.MaxConcurrentUploads != 4 ||
		cfg.Catalog.MaxAssetsPerProduct != 1000 || cfg.Catalog.MaxActiveVersionsPerAsset != 1000 ||
		cfg.Database.QueryTimeout != 10*time.Second {
		t.Errorf("quota defaults = %+v, %+v, query timeout %v", cfg.Import, cfg.Catalog, cfg.Database.QueryTimeout)
	}
	// The export bounds.
	if cfg.Export.MaxRows != 100_000 || cfg.Export.Timeout != 5*time.Minute {
		t.Errorf("export defaults = %+v", cfg.Export)
	}
	// The strict outbound policy: no networks allowed, HTTPS only.
	if len(cfg.Integrations.AllowedNetworks) != 0 || cfg.Integrations.AllowHTTP || cfg.Integrations.Timeout != 30*time.Second {
		t.Errorf("integrations defaults = %+v", cfg.Integrations)
	}
}

func TestLoadQuotasFromEnv(t *testing.T) {
	t.Parallel()

	cfg, err := Load(LoadOptions{Environ: environ(
		"TRIAGEX_IMPORT__PRODUCT_QUOTA=50GiB",
		"TRIAGEX_CATALOG__MAX_ASSETS_PER_PRODUCT=5000",
		"TRIAGEX_DATABASE__QUERY_TIMEOUT=30s",
	)})
	if err != nil {
		t.Fatalf("Load() error = %v", err)
	}
	if cfg.Import.ProductQuota != 50*GiB || cfg.Catalog.MaxAssetsPerProduct != 5000 || cfg.Database.QueryTimeout != 30*time.Second {
		t.Errorf("quotas = %v, %d, %v", cfg.Import.ProductQuota, cfg.Catalog.MaxAssetsPerProduct, cfg.Database.QueryTimeout)
	}
}

func TestLoadEnvOverrides(t *testing.T) {
	t.Parallel()

	cfg, err := Load(LoadOptions{Environ: environ(
		"TRIAGEX_SERVER__ADDR=127.0.0.1:9090",
		"TRIAGEX_SERVER__READ_TIMEOUT=45s",
		"TRIAGEX_DATABASE__MAX_OPEN_CONNS=50",
		"TRIAGEX_DATABASE__AUTO_MIGRATE=true",
		"TRIAGEX_DATABASE__MIGRATE_USER=triagex_migrate",
		"TRIAGEX_CONFIG=/ignored.yaml",
		"UNRELATED=1",
	)})
	if err != nil {
		t.Fatalf("Load() error = %v", err)
	}
	if got, want := cfg.Server.Addr, "127.0.0.1:9090"; got != want {
		t.Errorf("Server.Addr = %q, want %q", got, want)
	}
	if got, want := cfg.Server.ReadTimeout, 45*time.Second; got != want {
		t.Errorf("Server.ReadTimeout = %v, want %v", got, want)
	}
	if got, want := cfg.Database.MaxOpenConns, 50; got != want {
		t.Errorf("Database.MaxOpenConns = %d, want %d", got, want)
	}
	if !cfg.Database.AutoMigrate {
		t.Error("Database.AutoMigrate = false, want true")
	}
	if m := cfg.Database.Migration(); m.User != "triagex_migrate" || m.MaxOpenConns != 1 {
		t.Errorf("Migration() = user %q, %d connections", m.User, m.MaxOpenConns)
	}
}

// TestDatabaseTLS: true and false work with and without quotes in the file, and nothing
// else turns into one of the modes.
func TestDatabaseTLS(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name, yaml, env string
		want            string // empty: refused
		refused         string // the value in the message
	}{
		{name: "true", yaml: `true`, want: "true"},
		{name: "false", yaml: `false`, want: "false"},
		{name: "quoted true", yaml: `"true"`, want: "true"},
		{name: "quoted false", yaml: `"false"`, want: "false"},
		{name: "preferred", yaml: `preferred`, want: "preferred"},
		{name: "skip-verify", yaml: `skip-verify`, want: "skip-verify"},
		{name: "not in the file", want: "preferred"},
		{name: "environment", env: "true", want: "true"},
		{name: "environment over the file", yaml: `false`, env: "true", want: "true"},
		{name: "wrong word", yaml: `verify`, refused: "verify"},
		{name: "yes", yaml: `yes`, refused: "yes"},
		{name: "on", yaml: `on`, refused: "on"},
		{name: "number 1", yaml: `1`, refused: "1"},
		{name: "number 0", yaml: `0`, refused: "0"},
		{name: "environment 1", env: "1", refused: "1"},
		{name: "wrong environment over the file", yaml: `true`, env: "yes", refused: "yes"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			content := "database:\n  host: db.example.com\n"
			if tt.yaml != "" {
				content += "  tls: " + tt.yaml + "\n"
			}
			path := filepath.Join(t.TempDir(), "triagex.yaml")
			if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
				t.Fatal(err)
			}
			var vars []string
			if tt.env != "" {
				vars = append(vars, "TRIAGEX_DATABASE__TLS="+tt.env)
			}
			cfg, err := Load(LoadOptions{File: path, Environ: environ(vars...)})
			if tt.want == "" {
				want := fmt.Sprintf("database.tls: unsupported value %q (use true, false, preferred or skip-verify)", tt.refused)
				if err == nil || !strings.Contains(err.Error(), want) {
					t.Fatalf("Load() error = %v, want %s", err, want)
				}
				return
			}
			if err != nil {
				t.Fatalf("Load() error = %v", err)
			}
			if cfg.Database.TLS != tt.want || cfg.Database.Migration().TLS != tt.want {
				t.Errorf("TLS = %q, migration account %q, want %q", cfg.Database.TLS, cfg.Database.Migration().TLS, tt.want)
			}
		})
	}
}

// TestAutoMigrateNeedsMigrationAccount: the application account must not own the
// schema, so migrating at startup needs a separate account.
func TestAutoMigrateNeedsMigrationAccount(t *testing.T) {
	t.Parallel()

	for _, env := range [][]string{
		{"TRIAGEX_DATABASE__AUTO_MIGRATE=true"},
		{"TRIAGEX_DATABASE__AUTO_MIGRATE=true", "TRIAGEX_DATABASE__MIGRATE_USER=triagex"},
	} {
		if _, err := Load(LoadOptions{Environ: environ(env...)}); err == nil || !strings.Contains(err.Error(), "migrate_user") {
			t.Errorf("Load(%v) error = %v, want a migrate_user error", env, err)
		}
	}
}

func TestLoadMigratePasswordFile(t *testing.T) {
	t.Parallel()

	path := filepath.Join(t.TempDir(), "migrate_password")
	if err := os.WriteFile(path, []byte("m1gr4te\r\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err := Load(LoadOptions{Environ: environ("TRIAGEX_DATABASE__MIGRATE_PASSWORD_FILE=" + path)})
	if err != nil {
		t.Fatalf("Load() error = %v", err)
	}
	if got, want := cfg.Database.MigratePassword, "m1gr4te"; got != want {
		t.Errorf("Database.MigratePassword = %q, want %q", got, want)
	}
	if got := cfg.Database.Migration().Password; got != "m1gr4te" {
		t.Errorf("Migration().Password = %q", got)
	}
}

func TestTrustedProxies(t *testing.T) {
	t.Parallel()

	path := filepath.Join(t.TempDir(), "triagex.yaml")
	content := "server:\n  trusted_proxies:\n    - 10.1.2.3/8\n    - 192.0.2.7\n    - \"::ffff:198.51.100.1\"\n"
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err := Load(LoadOptions{File: path, Environ: environ()})
	if err != nil {
		t.Fatalf("Load() error = %v", err)
	}
	prefixes, err := cfg.Server.TrustedProxyPrefixes()
	if err != nil {
		t.Fatal(err)
	}
	got := make([]string, len(prefixes))
	for i, p := range prefixes {
		got[i] = p.String()
	}
	if want := "10.0.0.0/8 192.0.2.7/32 198.51.100.1/32"; strings.Join(got, " ") != want {
		t.Errorf("prefixes = %v, want %s", got, want)
	}

	// The environment takes a comma-separated list.
	cfg, err = Load(LoadOptions{Environ: environ("TRIAGEX_SERVER__TRUSTED_PROXIES= 10.0.0.0/8, ,fd00::/8 ")})
	if err != nil {
		t.Fatalf("Load() error = %v", err)
	}
	if got := strings.Join(cfg.Server.TrustedProxies, " "); got != "10.0.0.0/8 fd00::/8" {
		t.Errorf("TrustedProxies = %q", got)
	}
	if cfg.Server.ClientIPHeader != HeaderXForwardedFor {
		t.Errorf("ClientIPHeader = %q", cfg.Server.ClientIPHeader)
	}
}

func TestLoadFileThenEnvPrecedence(t *testing.T) {
	t.Parallel()

	path := filepath.Join(t.TempDir(), "triagex.yaml")
	content := "server:\n  addr: \":7000\"\nlog:\n  level: debug\n"
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}

	cfg, err := Load(LoadOptions{File: path, Environ: environ("TRIAGEX_SERVER__ADDR=:7001")})
	if err != nil {
		t.Fatalf("Load() error = %v", err)
	}
	if got, want := cfg.Server.Addr, ":7001"; got != want {
		t.Errorf("Server.Addr = %q, want %q (env must override file)", got, want)
	}
	if got, want := cfg.Log.Level, "debug"; got != want {
		t.Errorf("Log.Level = %q, want %q", got, want)
	}
}

func TestLoadPasswordFile(t *testing.T) {
	t.Parallel()

	path := filepath.Join(t.TempDir(), "db_password")
	if err := os.WriteFile(path, []byte("s3cret\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	cfg, err := Load(LoadOptions{Environ: environ("TRIAGEX_DATABASE__PASSWORD_FILE=" + path)})
	if err != nil {
		t.Fatalf("Load() error = %v", err)
	}
	if got, want := cfg.Database.Password, "s3cret"; got != want {
		t.Errorf("Database.Password = %q, want %q", got, want)
	}
}

func TestLoadPasswordAndPasswordFileConflict(t *testing.T) {
	t.Parallel()

	_, err := Load(LoadOptions{Environ: environ(
		"TRIAGEX_DATABASE__PASSWORD=a",
		"TRIAGEX_DATABASE__PASSWORD_FILE=/run/secrets/db",
	)})
	if err == nil || !strings.Contains(err.Error(), "mutually exclusive") {
		t.Fatalf("Load() error = %v, want mutually exclusive error", err)
	}
}

func TestValidateReportsAllErrors(t *testing.T) {
	t.Parallel()

	cfg := Default()
	cfg.Server.Addr = "not-an-address"
	cfg.Database.Port = 0
	cfg.Database.TLS = "maybe"
	cfg.Log.Level = "verbose"
	cfg.Auth.SessionIdleTimeout = 24 * time.Hour // longer than the 12h max lifetime
	cfg.Auth.PasswordMinLength = 6
	cfg.Auth.LoginMaxFailures = 0
	cfg.Auth.APITokenMaxLifetime = 0
	cfg.Server.TrustedProxies = []string{"10.0.0.0/33"}
	cfg.Server.ClientIPHeader = "Forwarded"
	cfg.Jobs.Workers = 0
	cfg.Storage.Path = " "
	cfg.Import.MaxReportSize = 1 * MiB
	cfg.Import.MaxFindingsPerScan = 0
	cfg.Import.ReportRetention = time.Hour
	cfg.Jobs.DeadRetention = time.Hour
	cfg.Import.ProductQuota = 1 * MiB // smaller than the 256 MiB uploads
	cfg.Import.MaxQueuedScans = 0
	cfg.Import.MaxConcurrentUploads = 0
	cfg.Catalog.MaxAssetsPerProduct = 0
	cfg.Catalog.MaxActiveVersionsPerAsset = 0
	cfg.Database.QueryTimeout = 100 * time.Millisecond
	cfg.Export.MaxRows = 2_000_000
	cfg.Export.Timeout = time.Second
	cfg.Integrations.AllowedNetworks = []string{"10.0.0.0/33"}
	cfg.Integrations.Timeout = 0

	err := cfg.Validate()
	if err == nil {
		t.Fatal("Validate() error = nil, want errors")
	}
	for _, want := range []string{
		"server.addr", "database.port", "database.tls", "log.level",
		"auth.session_idle_timeout", "auth.password_min_length", "auth.login_max_failures",
		"auth.api_token_max_lifetime", "server.trusted_proxies", "server.client_ip_header",
		"jobs.workers", "storage.path", "import.max_report_size", "import.max_findings_per_scan",
		"import.report_retention", "jobs.dead_retention",
		"import.secret_report_retention", // 7 days, longer than the 1h report retention
		"import.product_quota", "import.max_queued_scans", "import.max_concurrent_uploads",
		"catalog.max_assets_per_product", "catalog.max_active_versions_per_asset", "database.query_timeout",
		"export.max_rows", "export.timeout", "integrations.allowed_networks", "integrations.timeout",
	} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("Validate() error does not mention %q: %v", want, err)
		}
	}
}

func TestValidateSecretReportRetention(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name            string
		report, secrets time.Duration
		ok              bool
	}{
		{"defaults", 90 * 24 * time.Hour, 7 * 24 * time.Hour, true},
		{"one day", 90 * 24 * time.Hour, 24 * time.Hour, true},
		{"reports kept forever", 0, 30 * 24 * time.Hour, true},
		{"as long as other reports", 7 * 24 * time.Hour, 7 * 24 * time.Hour, true},
		{"shorter than a day", 90 * 24 * time.Hour, 23 * time.Hour, false},
		{"zero is not keep-all", 90 * 24 * time.Hour, 0, false},
		{"longer than other reports", 7 * 24 * time.Hour, 8 * 24 * time.Hour, false},
	}
	for _, tt := range tests {
		cfg := Default()
		cfg.Import.ReportRetention, cfg.Import.SecretReportRetention = tt.report, tt.secrets
		err := cfg.Validate()
		if got := err == nil || !strings.Contains(err.Error(), "import.secret_report_retention"); got != tt.ok {
			t.Errorf("%s: Validate() = %v", tt.name, err)
		}
	}
}

func TestValidateNotifications(t *testing.T) {
	t.Parallel()
	mail := func(c *Config) {
		c.Server.PublicURL = "https://triagex.example.com"
		c.Email.SMTP.Host = "smtp.example.com"
		c.Email.SMTP.From = "TriageX <triagex@example.com>"
	}
	tests := []struct {
		name   string
		change func(*Config)
		want   string // "" = valid
	}{
		{"defaults: in-app only", func(*Config) {}, ""},
		{"e-mail configured", mail, ""},
		{"e-mail without public URL", func(c *Config) { mail(c); c.Server.PublicURL = "" }, "server.public_url"},
		{"public URL with a query", func(c *Config) { c.Server.PublicURL = "https://x.example/?a=1" }, "server.public_url"},
		{"public URL with credentials", func(c *Config) { c.Server.PublicURL = "https://u:p@x.example" }, "server.public_url"},
		{"relative public URL", func(c *Config) { c.Server.PublicURL = "/triagex" }, "server.public_url"},
		{"no sender", func(c *Config) { mail(c); c.Email.SMTP.From = "" }, "email.smtp.from"},
		{"unknown TLS mode", func(c *Config) { mail(c); c.Email.SMTP.TLS = "ssl" }, "email.smtp.tls"},
		{"port out of range", func(c *Config) { mail(c); c.Email.SMTP.Port = 70000 }, "email.smtp.port"},
		{"password without user", func(c *Config) { mail(c); c.Email.SMTP.Password = "x" }, "email.smtp.password"},
		{"digest hour", func(c *Config) { c.Notifications.DigestHour = 24 }, "notifications.digest_hour"},
		{"content mode", func(c *Config) { c.Notifications.EmailContent = "html" }, "notifications.email_content"},
		{"hourly limit", func(c *Config) { c.Notifications.EmailHourlyLimit = 0 }, "notifications.email_hourly_limit"},
		{"locale", func(c *Config) { c.Notifications.DefaultLocale = "hu" }, "notifications.default_locale"},
		{"retention", func(c *Config) { c.Notifications.Retention = time.Hour }, "notifications.retention"},
	}
	for _, tt := range tests {
		cfg := Default()
		tt.change(&cfg)
		err := cfg.Validate()
		switch {
		case tt.want == "" && err != nil:
			t.Errorf("%s: Validate() = %v", tt.name, err)
		case tt.want != "" && (err == nil || !strings.Contains(err.Error(), tt.want)):
			t.Errorf("%s: Validate() = %v, want an error about %s", tt.name, err, tt.want)
		}
	}
}

// TestLoadComposeEmailDefaults: the compose stack sets the e-mail variables even
// when e-mail is off (an empty host).
func TestLoadComposeEmailDefaults(t *testing.T) {
	t.Parallel()
	for host, enabled := range map[string]bool{"": false, "mailpit": true} {
		cfg, err := Load(LoadOptions{Environ: environ(
			"TRIAGEX_SERVER__PUBLIC_URL=http://localhost:8080",
			"TRIAGEX_EMAIL__SMTP__HOST="+host,
			"TRIAGEX_EMAIL__SMTP__PORT=1025",
			"TRIAGEX_EMAIL__SMTP__TLS=none",
			"TRIAGEX_EMAIL__SMTP__FROM=TriageX <triagex@localhost>",
		)})
		if err != nil {
			t.Fatalf("host %q: Load() error = %v", host, err)
		}
		if (cfg.Email.SMTP.Host != "") != enabled || cfg.Email.SMTP.Port != 1025 {
			t.Errorf("host %q: SMTP = %+v", host, cfg.Email.SMTP)
		}
	}
}
