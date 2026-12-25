//go:build integration

// Package dbtest provides isolated MySQL databases for integration tests.
//
// One MySQL container is started per test binary (i.e. per package) on first use,
// and every test gets its own freshly created database in it, dropped when the
// test ends. Tests are therefore isolated and can run in parallel, without paying
// for a container start each. Main, called by the TestMain of every package that uses
// dbtest, removes the container when the tests of the package have run: the
// testcontainers reaper (Ryuk) serves a whole `go test` run and removes nothing before
// the last package has finished, so that every server would stay in memory until then.
// Ryuk remains the safety net for a test binary that panics, times out or is killed.
//
// Connections are opened with database.Open, so tests run with the same session
// settings (strict SQL mode, UTC, utf8mb4) as the server. Requires a Docker daemon.
//
// OpenMigrated sets a test up like a production installation: the schema
// is migrated by a migration account that owns the database but has no global
// privileges, and the test gets a pool of a DML-only application account. Root is
// available to tests that tamper with the database (Root). The audit key ring of
// the tests (KeyRing) is installed, so that services can record audit events.
package dbtest

import (
	"context"
	"database/sql"
	"fmt"
	"io"
	"log/slog"
	"net"
	"os"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/testcontainers/testcontainers-go"
	tcmysql "github.com/testcontainers/testcontainers-go/modules/mysql"

	"github.com/synt0x-lab/triagex/internal/audit"
	"github.com/synt0x-lab/triagex/internal/config"
	"github.com/synt0x-lab/triagex/internal/platform/database"
	"github.com/synt0x-lab/triagex/internal/secrets"
)

// Image must match the minimum supported MySQL version (8.4 LTS).
// It is pinned by version and digest like every other image; Renovate
// updates it through the custom manager in renovate.json.
const Image = "mysql:8.4.13.1@sha256:40cbe63f35f4ebcf8261d4bf3eceabce8a7d0043fef38b36315206a0c91a60ea"

const startTimeout = 5 * time.Minute

// shared is the MySQL server used by all tests of the current test binary.
var shared struct {
	once sync.Once
	cfg  config.DatabaseConfig
	err  error
	// container is set once the container exists, also when starting it failed later.
	container *tcmysql.MySQLContainer
}

// Main runs the tests of a package that uses dbtest and removes its MySQL container.
// Every such package calls it from a TestMain (TestEveryPackageStopsItsServer checks it):
//
//	func TestMain(m *testing.M) { dbtest.Main(m) }
//
// The test binary exits with the result of the tests once TestMain returns.
func Main(m *testing.M) {
	m.Run()
	// The data is thrown away, so the server is killed rather than shut down.
	if err := testcontainers.TerminateContainer(shared.container, testcontainers.StopTimeout(0)); err != nil {
		fmt.Fprintf(os.Stderr, "dbtest: removing the MySQL container (Ryuk will after the run): %v\n", err)
	}
}

var dbCounter atomic.Int64

// server starts the shared MySQL container on first use.
func server() (config.DatabaseConfig, error) {
	shared.once.Do(func() {
		ctx, cancel := context.WithTimeout(context.Background(), startTimeout)
		defer cancel()

		cfg := config.Default().Database
		cfg.User = "root" // needed to create a database per test
		cfg.Password = "triagex"
		cfg.TLS = "false"

		container, err := tcmysql.Run(ctx, Image,
			tcmysql.WithUsername(cfg.User),
			tcmysql.WithPassword(cfg.Password),
			// For tests only: the data of a throw-away server need not survive a
			// crash, so it lives in memory and nothing is flushed at commit. The
			// runs were bound by fsync (under 10 % CPU), and every test migrates a
			// schema of its own. Binary logging stays on, so creating triggers is
			// checked as on a production server. Native AIO buys nothing in memory,
			// and every server would take thousands of the host's AIO events
			// (fs.aio-max-nr): with several servers at once, some failed to start with
			// EAGAIN.
			testcontainers.WithTmpfs(map[string]string{"/var/lib/mysql": "rw"}),
			testcontainers.WithCmdArgs(
				"--innodb-flush-log-at-trx-commit=0",
				"--sync-binlog=0",
				"--innodb-doublewrite=OFF",
				"--innodb-use-native-aio=OFF",
				// Nothing in the tests reads it, and its tables take about 230 MB per server.
				"--performance-schema=OFF",
			),
		)
		shared.container = container
		if err != nil {
			shared.err = fmt.Errorf("dbtest: starting MySQL container: %w", err)
			return
		}
		endpoint, err := container.PortEndpoint(ctx, "3306/tcp", "")
		if err != nil {
			shared.err = fmt.Errorf("dbtest: resolving MySQL endpoint: %w", err)
			return
		}
		host, port, err := net.SplitHostPort(endpoint)
		if err != nil {
			shared.err = fmt.Errorf("dbtest: parsing MySQL endpoint %q: %w", endpoint, err)
			return
		}
		cfg.Host = host
		if cfg.Port, err = strconv.Atoi(port); err != nil {
			shared.err = fmt.Errorf("dbtest: parsing MySQL port %q: %w", port, err)
			return
		}
		// Like a managed database: the migration account has no SUPER, so creating
		// triggers with the binary log on needs this (docs/guides/operations.md).
		admin, err := database.Open(ctx, withName(cfg, "mysql"))
		if err != nil {
			shared.err = fmt.Errorf("dbtest: %w", err)
			return
		}
		defer func() { _ = admin.Close() }()
		if _, err := admin.ExecContext(ctx, "SET GLOBAL log_bin_trust_function_creators = ON"); err != nil {
			shared.err = fmt.Errorf("dbtest: %w", err)
			return
		}
		shared.cfg = cfg
	})
	return shared.cfg, shared.err
}

func withName(cfg config.DatabaseConfig, name string) config.DatabaseConfig {
	cfg.Name = name
	return cfg
}

// testKeys is the audit key ring of the tests; KeyRing parses it.
const testKeys = "test1:dHJpYWdleC10ZXN0LWF1ZGl0LWtleS0xLTAxMjM0NTY3ODk=\n" +
	"test2:dHJpYWdleC10ZXN0LWF1ZGl0LWtleS0yLTAxMjM0NTY3ODk=\n"

// KeyRing returns the audit key ring installed by OpenMigrated: two keys, the
// second seals.
func KeyRing() *audit.KeyRing {
	ring, err := audit.ParseKeyRing(strings.NewReader(testKeys))
	if err != nil {
		panic(err)
	}
	return ring
}

// testSecrets is the secrets key ring of the tests; Secrets parses it.
//
//nolint:gosec // G101: a fixed key that only encrypts test data.
const testSecrets = "test1:dHJpYWdleC10ZXN0LXNlY3JldHMta2V5LTEtMDEyMzQ=\n"

// Secrets returns the secrets key ring of the tests, which encrypts TOTP keys.
func Secrets() *secrets.Ring {
	ring, err := secrets.Parse(strings.NewReader(testSecrets))
	if err != nil {
		panic(err)
	}
	return ring
}

var installKeys sync.Once

// roots maps the pools of OpenMigrated to the configuration of their database as root.
var roots sync.Map

// Open creates an empty database for the calling test and returns a connection
// pool to it. The database is dropped when the test finishes.
func Open(t testing.TB) *sql.DB {
	t.Helper()
	installKeys.Do(func() { audit.InstallKeyRing(KeyRing()) })

	cfg, err := server()
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()

	// The "mysql" system schema always exists; use it for the administrative connection.
	adminCfg := cfg
	adminCfg.Name = "mysql"
	admin, err := database.Open(ctx, adminCfg)
	if err != nil {
		t.Fatalf("dbtest: %v", err)
	}
	defer admin.Close()

	name := fmt.Sprintf("test_%d_%d", time.Now().UnixNano(), dbCounter.Add(1))
	if _, err := admin.ExecContext(ctx, "CREATE DATABASE "+name); err != nil {
		t.Fatalf("dbtest: creating database: %v", err)
	}
	t.Cleanup(func() {
		admin, err := database.Open(context.Background(), adminCfg)
		if err != nil {
			t.Logf("dbtest: dropping database %s: %v", name, err)
			return
		}
		defer admin.Close()
		if _, err := admin.ExecContext(context.Background(), "DROP DATABASE "+name); err != nil {
			t.Logf("dbtest: dropping database %s: %v", name, err)
		}
	})

	cfg.Name = name
	db, err := database.Open(ctx, cfg)
	if err != nil {
		t.Fatalf("dbtest: %v", err)
	}
	t.Cleanup(func() { _ = db.Close() })
	return db
}

// OpenMigrated creates a database for the calling test, migrates it as a migration
// account and returns a pool of a DML-only application account (see the package
// documentation).
func OpenMigrated(t testing.TB) *sql.DB {
	t.Helper()

	root := Open(t)
	ctx := context.Background()
	var name string
	if err := root.QueryRowContext(ctx, "SELECT DATABASE()").Scan(&name); err != nil {
		t.Fatalf("dbtest: %v", err)
	}
	n := dbCounter.Add(1)
	migrator := createAccount(t, root, fmt.Sprintf("mig_%d", n), "triagex", "ALL PRIVILEGES ON "+name+".*")
	app := createAccount(t, root, fmt.Sprintf("app_%d", n), "triagex", "SELECT, INSERT, UPDATE, DELETE ON "+name+".*")

	cfg, _ := server()
	mdb, err := database.Open(ctx, withName(migrator, name))
	if err != nil {
		t.Fatalf("dbtest: %v", err)
	}
	defer func() { _ = mdb.Close() }()
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	if err := database.Migrate(ctx, mdb, logger); err != nil {
		t.Fatalf("dbtest: %v", err)
	}

	db, err := database.Open(ctx, withName(app, name))
	if err != nil {
		t.Fatalf("dbtest: %v", err)
	}
	t.Cleanup(func() { _ = db.Close() })
	roots.Store(db, withName(cfg, name))
	t.Cleanup(func() { roots.Delete(db) })
	return db
}

// Account creates an account with a password of the test's own and the given
// privileges on the database of a pool returned by OpenMigrated, dropped when the test
// ends, and returns its connection settings.
func Account(t testing.TB, db *sql.DB, password, privileges string) config.DatabaseConfig {
	t.Helper()
	root := Root(t, db)
	var name string
	if err := root.QueryRowContext(context.Background(), "SELECT DATABASE()").Scan(&name); err != nil {
		t.Fatalf("dbtest: %v", err)
	}
	user := fmt.Sprintf("own_%d", dbCounter.Add(1))
	return withName(createAccount(t, root, user, password, privileges+" ON "+name+".*"), name)
}

// createAccount creates an account with the given grant, dropped when the test ends,
// and returns its connection settings. The password must not need quoting.
func createAccount(t testing.TB, root *sql.DB, user, password, grant string) config.DatabaseConfig {
	t.Helper()
	ctx := context.Background()
	for _, stmt := range []string{
		"CREATE USER `" + user + "`@`%` IDENTIFIED BY '" + password + "'",
		"GRANT " + grant + " TO `" + user + "`@`%`",
	} {
		if _, err := root.ExecContext(ctx, stmt); err != nil {
			t.Fatalf("dbtest: creating account %s: %v", user, err)
		}
	}
	cfg, _ := server()
	t.Cleanup(func() {
		admin, err := database.Open(context.Background(), withName(cfg, "mysql"))
		if err != nil {
			return
		}
		defer func() { _ = admin.Close() }()
		_, _ = admin.ExecContext(context.Background(), "DROP USER IF EXISTS `"+user+"`@`%`")
	})
	cfg.User, cfg.Password = user, password
	return cfg
}

// Root returns a root pool to the database of a pool returned by OpenMigrated, for
// tests that tamper with the database the way an attacker with root could.
func Root(t testing.TB, db *sql.DB) *sql.DB {
	t.Helper()
	cfg, ok := roots.Load(db)
	if !ok {
		t.Fatal("dbtest: Root needs a pool returned by OpenMigrated")
	}
	root, err := database.Open(context.Background(), cfg.(config.DatabaseConfig))
	if err != nil {
		t.Fatalf("dbtest: %v", err)
	}
	t.Cleanup(func() { _ = root.Close() })
	return root
}
