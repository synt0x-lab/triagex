// Package compose holds checks of the Docker Compose stack. Trivy has no
// misconfiguration checks for Compose files (it scans the Dockerfiles), so the
// hardening the threat model relies on is asserted here.
package compose

import (
	"os"
	"slices"
	"strings"
	"testing"

	"go.yaml.in/yaml/v3"
)

type composeFile struct {
	Services map[string]service `yaml:"services"`
}

type service struct {
	Image       string            `yaml:"image"`
	Build       any               `yaml:"build"`
	Ports       []string          `yaml:"ports"`
	ReadOnly    bool              `yaml:"read_only"`
	Privileged  bool              `yaml:"privileged"`
	CapDrop     []string          `yaml:"cap_drop"`
	CapAdd      []string          `yaml:"cap_add"`
	SecurityOpt []string          `yaml:"security_opt"`
	NetworkMode string            `yaml:"network_mode"`
	Environment map[string]string `yaml:"environment"`
	Command     []string          `yaml:"command"`
	DependsOn   map[string]any    `yaml:"depends_on"`
}

// builtImages are the images the stack builds from this repository.
func builtImages(f composeFile) []string {
	var out []string
	for name := range f.Services {
		if f.Services[name].Build != nil {
			out = append(out, f.Services[name].Image)
		}
	}
	return out
}

func load(t *testing.T) composeFile {
	t.Helper()
	b, err := os.ReadFile("docker-compose.yml")
	if err != nil {
		t.Fatal(err)
	}
	var f composeFile
	if err := yaml.Unmarshal(b, &f); err != nil {
		t.Fatal(err)
	}
	if len(f.Services) == 0 {
		t.Fatal("no services found; did the file layout change?")
	}
	return f
}

// TestPortsAreLoopbackOnly: nothing of the stack is reachable from other hosts unless
// the operator puts a reverse proxy in front of it.
func TestPortsAreLoopbackOnly(t *testing.T) {
	t.Parallel()
	for name, s := range load(t).Services {
		if s.NetworkMode == "host" {
			t.Errorf("%s: network_mode host bypasses the port bindings", name)
		}
		for _, p := range s.Ports {
			if !strings.HasPrefix(p, "127.0.0.1:") {
				t.Errorf("%s: port %q is not bound to 127.0.0.1", name, p)
			}
		}
	}
}

// TestImagesArePinned: every image that is pulled is pinned by digest; images built
// from this repository pin their bases in the Dockerfiles.
func TestImagesArePinned(t *testing.T) {
	t.Parallel()
	f := load(t)
	for name, s := range f.Services {
		if s.Build != nil || slices.Contains(builtImages(f), s.Image) {
			continue
		}
		if !strings.Contains(s.Image, "@sha256:") {
			t.Errorf("%s: image %q is not pinned by digest", name, s.Image)
		}
	}
}

// TestTriageXContainerIsHardened: every container of the TriageX image (the server
// and its one-shot services) runs with a read-only root file system, without
// capabilities and without privilege escalation.
func TestTriageXContainerIsHardened(t *testing.T) {
	t.Parallel()
	f := load(t)
	if _, ok := f.Services["triagex"]; !ok {
		t.Fatal("service triagex not found")
	}
	for name, s := range f.Services {
		if !slices.Contains(builtImages(f), s.Image) {
			continue
		}
		if !s.ReadOnly {
			t.Errorf("%s: read_only must be true", name)
		}
		if s.Privileged {
			t.Errorf("%s: privileged must not be set", name)
		}
		if !slices.Contains(s.CapDrop, "ALL") {
			t.Errorf("%s: cap_drop = %v, want ALL", name, s.CapDrop)
		}
		if len(s.CapAdd) > 0 {
			t.Errorf("%s: cap_add = %v, want none", name, s.CapAdd)
		}
		if !slices.Contains(s.SecurityOpt, "no-new-privileges:true") {
			t.Errorf("%s: security_opt = %v, want no-new-privileges:true", name, s.SecurityOpt)
		}
	}
}

// TestDatabaseAccountsAreSeparate: the server runs as the DML-only application
// account and never gets the migration account's credentials; only the one-shot
// migration service does.
func TestDatabaseAccountsAreSeparate(t *testing.T) {
	t.Parallel()
	f := load(t)
	server, migrate, mysql := f.Services["triagex"], f.Services["triagex-migrate"], f.Services["mysql"]
	for key := range server.Environment {
		if strings.Contains(key, "MIGRATE") {
			t.Errorf("triagex: %s is set; the server must not hold the migration account", key)
		}
	}
	if server.Environment["TRIAGEX_DATABASE__USER"] == "" ||
		server.Environment["TRIAGEX_DATABASE__USER"] == migrate.Environment["TRIAGEX_DATABASE__MIGRATE_USER"] {
		t.Error("triagex: TRIAGEX_DATABASE__USER must be the application account, not the migration account")
	}
	if mysql.Environment["MYSQL_USER"] != migrate.Environment["TRIAGEX_DATABASE__MIGRATE_USER"] {
		t.Error("MYSQL_USER (all privileges on the schema) must be the migration account")
	}
	if !slices.Contains(mysql.Command, "--log-bin-trust-function-creators=ON") {
		t.Error("mysql: --log-bin-trust-function-creators=ON is needed to create the audit triggers")
	}
	if server.Environment["TRIAGEX_AUDIT__KEYS_FILE"] == "" {
		t.Error("triagex: TRIAGEX_AUDIT__KEYS_FILE must be set; the server does not start without it")
	}
	if server.Environment["TRIAGEX_SECRETS__KEYS_FILE"] == "" {
		t.Error("triagex: TRIAGEX_SECRETS__KEYS_FILE must be set; the server does not start without it")
	}
	if _, ok := server.DependsOn["triagex-secrets-keys"]; !ok {
		t.Error("triagex: must wait for triagex-secrets-keys, which creates the secrets key ring")
	}
}

// TestMySQLRootPasswordIsRandom: the stack never ships a known root password.
func TestMySQLRootPasswordIsRandom(t *testing.T) {
	t.Parallel()
	s, ok := load(t).Services["mysql"]
	if !ok {
		t.Fatal("service mysql not found")
	}
	if s.Environment["MYSQL_RANDOM_ROOT_PASSWORD"] != "yes" {
		t.Error("MYSQL_RANDOM_ROOT_PASSWORD must be \"yes\"")
	}
	if _, set := s.Environment["MYSQL_ROOT_PASSWORD"]; set {
		t.Error("MYSQL_ROOT_PASSWORD must not be set")
	}
}
