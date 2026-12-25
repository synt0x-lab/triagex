package main

import (
	"os"
	"os/exec"
	"strings"
	"testing"
)

// module is the import path prefix of this repository's packages.
const module = "github.com/synt0x-lab/triagex/"

// apacheDirs are the packages licensed under Apache-2.0. triagexctl is
// published under that license, so it must not contain any other package of this
// repository: everything else is AGPL-3.0-only.
var apacheDirs = map[string]bool{
	module + "cmd/triagexctl":     true,
	module + "internal/ctl":       true,
	module + "internal/buildinfo": true,
}

// TestClientContainsOnlyApacheLicensedPackages lists the packages linked into
// triagexctl for every published operating system and fails when one of them belongs
// to the AGPL-licensed part of the repository.
func TestClientContainsOnlyApacheLicensedPackages(t *testing.T) {
	if testing.Short() {
		t.Skip("runs go list")
	}
	t.Parallel()

	for _, goos := range []string{"linux", "darwin", "windows"} {
		t.Run(goos, func(t *testing.T) {
			t.Parallel()

			cmd := exec.CommandContext(t.Context(), "go", "list", "-deps", "-f", "{{.ImportPath}}", ".")
			cmd.Env = append(os.Environ(), "GOOS="+goos, "GOARCH=amd64", "CGO_ENABLED=0")
			out, err := cmd.Output()
			if err != nil {
				t.Fatalf("go list: %v", err)
			}

			var own int
			for _, pkg := range strings.Fields(string(out)) {
				if !strings.HasPrefix(pkg, module) {
					continue
				}
				own++
				if !apacheDirs[pkg] {
					t.Errorf("triagexctl (Apache-2.0) imports %s, which is AGPL-3.0-only", pkg)
				}
			}
			// Sanity check: the listing must have found the client itself.
			if own < len(apacheDirs) {
				t.Errorf("found %d packages of this module, want at least %d", own, len(apacheDirs))
			}
		})
	}
}
