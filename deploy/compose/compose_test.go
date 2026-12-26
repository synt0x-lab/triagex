// Package compose holds checks of the two Docker Compose files: docker-compose.yml
// builds from source and has test services, docker-compose.release.yml runs the released
// image. Trivy has no misconfiguration checks for Compose files (it scans the
// Dockerfiles), so the hardening the threat model relies on is asserted here.
package compose

import (
	"os"
	"reflect"
	"regexp"
	"slices"
	"strings"
	"testing"

	"go.yaml.in/yaml/v3"
)

const (
	sourceFile  = "docker-compose.yml"
	releaseFile = "docker-compose.release.yml"
	// releasedImage is the image of docker-compose.release.yml, without its version.
	releasedImage = "ghcr.io/synt0x-lab/triagex:"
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

// ownImage reports whether image is built from this repository, by the stack or by a
// release.
func ownImage(f composeFile, image string) bool {
	if strings.HasPrefix(image, releasedImage) {
		return true
	}
	for name := range f.Services {
		if f.Services[name].Build != nil && f.Services[name].Image == image {
			return true
		}
	}
	return false
}

func read(t *testing.T, file string, into any) {
	t.Helper()
	b, err := os.ReadFile(file)
	if err != nil {
		t.Fatal(err)
	}
	if err := yaml.Unmarshal(b, into); err != nil {
		t.Fatal(err)
	}
}

// eachFile runs the test on both files.
func eachFile(t *testing.T, test func(*testing.T, composeFile)) {
	t.Helper()
	for _, file := range []string{sourceFile, releaseFile} {
		t.Run(file, func(t *testing.T) {
			t.Parallel()
			var f composeFile
			read(t, file, &f)
			if len(f.Services) == 0 {
				t.Fatal("no services found; did the file layout change?")
			}
			test(t, f)
		})
	}
}

// TestPortsAreLoopbackOnly: nothing of the stack is reachable from other hosts unless
// the operator puts a reverse proxy in front of it.
func TestPortsAreLoopbackOnly(t *testing.T) {
	t.Parallel()
	eachFile(t, func(t *testing.T, f composeFile) {
		for name, s := range f.Services {
			if s.NetworkMode == "host" {
				t.Errorf("%s: network_mode host bypasses the port bindings", name)
			}
			for _, p := range s.Ports {
				if !strings.HasPrefix(p, "127.0.0.1:") {
					t.Errorf("%s: port %q is not bound to 127.0.0.1", name, p)
				}
			}
		}
	})
}

// TestImagesArePinned: every image of others is pinned by digest; images built from this
// repository pin their bases in the Dockerfiles, and the operator chooses the version of
// the released image.
func TestImagesArePinned(t *testing.T) {
	t.Parallel()
	eachFile(t, func(t *testing.T, f composeFile) {
		for name, s := range f.Services {
			if ownImage(f, s.Image) {
				continue
			}
			if !strings.Contains(s.Image, "@sha256:") {
				t.Errorf("%s: image %q is not pinned by digest", name, s.Image)
			}
		}
	})
}

// TestTriageXContainerIsHardened: every container of the TriageX image (the server
// and its one-shot services) runs with a read-only root file system, without
// capabilities and without privilege escalation.
func TestTriageXContainerIsHardened(t *testing.T) {
	t.Parallel()
	eachFile(t, func(t *testing.T, f composeFile) {
		if _, ok := f.Services["triagex"]; !ok {
			t.Fatal("service triagex not found")
		}
		for name, s := range f.Services {
			if !ownImage(f, s.Image) {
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
	})
}

// TestDatabaseAccountsAreSeparate: the server runs as the DML-only application
// account and never gets the migration account's credentials; only the one-shot
// migration service does.
func TestDatabaseAccountsAreSeparate(t *testing.T) {
	t.Parallel()
	eachFile(t, func(t *testing.T, f composeFile) {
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
	})
}

// TestMySQLRootPasswordIsRandom: the stack never ships a known root password.
func TestMySQLRootPasswordIsRandom(t *testing.T) {
	t.Parallel()
	eachFile(t, func(t *testing.T, f composeFile) {
		s, ok := f.Services["mysql"]
		if !ok {
			t.Fatal("service mysql not found")
		}
		if s.Environment["MYSQL_RANDOM_ROOT_PASSWORD"] != "yes" {
			t.Error("MYSQL_RANDOM_ROOT_PASSWORD must be \"yes\"")
		}
		if _, set := s.Environment["MYSQL_ROOT_PASSWORD"]; set {
			t.Error("MYSQL_ROOT_PASSWORD must not be set")
		}
	})
}

// TestReleaseFile: the stack of a release builds nothing, runs only TriageX and MySQL,
// publishes only the server's port, and starts neither with a password nor with a version
// that the operator did not set.
func TestReleaseFile(t *testing.T) {
	t.Parallel()
	var f composeFile
	read(t, releaseFile, &f)
	var names []string
	for name, s := range f.Services {
		names = append(names, name)
		if s.Build != nil {
			t.Errorf("%s: builds an image", name)
		}
		if name != "triagex" && (len(s.Ports) > 0 || s.NetworkMode != "") {
			t.Errorf("%s: ports %v, network_mode %q: only the server may be reachable from the host", name, s.Ports, s.NetworkMode)
		}
		if name != "mysql" && !strings.HasPrefix(s.Image, releasedImage+"${TRIAGEX_VERSION:?") {
			t.Errorf("%s: image %q, want %s with a required TRIAGEX_VERSION", name, s.Image, releasedImage)
		}
		for key, value := range s.Environment {
			if strings.Contains(key, "PASSWORD") && key != "MYSQL_RANDOM_ROOT_PASSWORD" && !requiredVariable.MatchString(value) {
				t.Errorf("%s: %s = %q, want a required variable without a default", name, key, value)
			}
		}
	}
	slices.Sort(names)
	want := []string{"mysql", "triagex", "triagex-keys", "triagex-migrate", "triagex-secrets-keys"}
	if !slices.Equal(names, want) {
		t.Errorf("services = %v, want %v", names, want)
	}
}

// requiredVariable is a variable that Compose refuses to start without, with a message.
var requiredVariable = regexp.MustCompile(`^\$\{[A-Z_]+:\?[^}]+\}$`)

// variable is a variable with a default, or one that is required.
var variable = regexp.MustCompile(`\$\{([A-Z_]+):[-?][^}]*\}`)

// TestFilesAreAlike: what the release's stack runs is configured as in the stack that the
// end-to-end tests run, apart from the differences listed here.
func TestFilesAreAlike(t *testing.T) {
	t.Parallel()
	type raw = map[string]any
	var source, release struct {
		Name     string         `yaml:"name"`
		Services map[string]raw `yaml:"services"`
		Configs  raw            `yaml:"configs"`
	}
	read(t, sourceFile, &source)
	read(t, releaseFile, &release)

	// With one name, both stacks would use the same volumes.
	if source.Name == "" || release.Name == "" || source.Name == release.Name {
		t.Errorf("names %q and %q, want two different ones", source.Name, release.Name)
	}
	if !reflect.DeepEqual(source.Configs["app-account"], release.Configs["app-account"]) {
		t.Error("the script that creates the application account differs")
	}

	// Only in docker-compose.yml: the build, the database port for development, and what
	// the test services need.
	delete(source.Services["mysql"], "ports")
	server := source.Services["triagex"]
	delete(server["depends_on"].(raw), "fakejira")
	delete(server, "networks")
	server["volumes"] = slices.DeleteFunc(server["volumes"].([]any), func(v any) bool { return v == "fakejira-ca:/var/lib/fakejira:ro" })
	for key := range server["environment"].(raw) {
		for _, prefix := range []string{"TRIAGEX_AUTH__", "TRIAGEX_EMAIL__", "TRIAGEX_INTEGRATIONS__"} {
			if strings.HasPrefix(key, prefix) {
				delete(server["environment"].(raw), key)
			}
		}
	}
	// Only in docker-compose.release.yml: the file with the other settings, and the
	// variable for the server's port.
	delete(release.Services["triagex"], "env_file")
	if ports := release.Services["triagex"]["ports"].([]any); len(ports) == 1 && ports[0] == "127.0.0.1:${TRIAGEX_HTTP_PORT:-8080}:8080" {
		ports[0] = "127.0.0.1:8080:8080"
	}

	for name, got := range release.Services {
		want := source.Services[name]
		for _, s := range []raw{got, want} {
			if name != "mysql" {
				delete(s, "image")
			}
			delete(s, "build")
			delete(s, "pull_policy")
			// The default of a variable may differ, the variable may not.
			if env, ok := s["environment"].(raw); ok {
				for key, value := range env {
					env[key] = variable.ReplaceAllString(value.(string), "$$$1")
				}
			}
		}
		for key := range want {
			if _, ok := got[key]; !ok {
				t.Errorf("%s: %s is missing in %s", name, key, releaseFile)
			}
		}
		for key := range got {
			if !reflect.DeepEqual(got[key], want[key]) {
				t.Errorf("%s: %s differs:\n%s: %v\n%s: %v", name, key, releaseFile, got[key], sourceFile, want[key])
			}
		}
	}
}
