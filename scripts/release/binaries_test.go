package main

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"errors"
	"io"
	"maps"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// fakeGo stands in for the go command: it writes the build target into the output file,
// and the license tool it "builds" does the same.
const fakeGo = `#!/bin/sh
while [ "$#" -gt 0 ]; do
	[ "$1" = -o ] && out=$2
	shift
done
case $out in
*/licenses)
	printf '#!/bin/sh\nwhile [ "$#" -gt 0 ]; do [ "$1" = -o ] && out=$2; shift; done\necho licenses >"$out"\n' >"$out"
	chmod 755 "$out"
	;;
*) echo "binary for $GOOS/$GOARCH" >"$out" ;;
esac
`

// The archives must not depend on where, when and with which umask they are built. The
// binaries themselves are the business of the Go toolchain, so a fake one makes them.
func TestBinariesAreReproducible(t *testing.T) {
	t.Parallel()
	for _, tool := range []string{"bash", "tar", "gzip", "zip"} {
		if _, err := exec.LookPath(tool); err != nil {
			t.Skipf("%s is not installed", tool)
		}
	}
	script, err := filepath.Abs("binaries.sh")
	if err != nil {
		t.Fatal(err)
	}

	build := func(umask, tz string) map[string][]byte {
		dir := t.TempDir()
		for name, content := range map[string]string{
			"bin/go":                               fakeGo,
			"tmp/.keep":                            "",
			"repo/web/dist/index.html":             "<html>",
			"repo/web/build/bundled-packages.json": "[]",
			"repo/LICENSE":                         "server license",
			"repo/README.md":                       "readme",
			"repo/triagex.example.yaml":            "server: {}",
			"repo/cmd/triagexctl/LICENSE":          "client license",
		} {
			path := filepath.Join(dir, name)
			if err := os.MkdirAll(filepath.Dir(path), 0o750); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(path, []byte(content), 0o700); err != nil {
				t.Fatal(err)
			}
		}
		cmd := exec.CommandContext(t.Context(), "bash", "-c", "umask "+umask+` && exec bash "$0"`, script)
		cmd.Dir = filepath.Join(dir, "repo")
		cmd.Env = append(os.Environ(), "PATH="+filepath.Join(dir, "bin")+":"+os.Getenv("PATH"), "TMPDIR="+filepath.Join(dir, "tmp"),
			"TZ="+tz, "OUT="+filepath.Join(dir, "dist"), "VERSION=1.2.3", "TAG=v1.2.3", "COMMIT=abc",
			"DATE=2027-01-01T00:00:00Z", "EPOCH=1798761600")
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("binaries.sh: %v\n%s", err, out)
		}
		files, err := filepath.Glob(filepath.Join(dir, "dist", "*"))
		if err != nil {
			t.Fatal(err)
		}
		archives := map[string][]byte{}
		for _, f := range files {
			if archives[filepath.Base(f)], err = os.ReadFile(f); err != nil {
				t.Fatal(err)
			}
		}
		return archives
	}

	first, second := build("022", "UTC"), build("077", "Asia/Tokyo")
	if len(first) != 8 || len(second) != 8 {
		t.Fatalf("got %d and %d archives, want 8", len(first), len(second))
	}
	for name, content := range first {
		if !bytes.Equal(content, second[name]) {
			t.Errorf("%s differs between two builds", name)
		}
	}

	for _, name := range []string{"triagex_1.2.3_linux_amd64", "triagex_1.2.3_linux_arm64", "triagexctl_1.2.3_linux_amd64", "triagexctl_1.2.3_darwin_arm64"} {
		exe, _, _ := strings.Cut(name, "_")
		want := map[string]int64{
			"/": 0o755, "/" + exe: 0o755, "/LICENSE": 0o644, "/README.md": 0o644, "/THIRD_PARTY_LICENSES": 0o644,
		}
		if exe == "triagex" {
			want["/triagex.example.yaml"] = 0o644
		}
		if got := modesInTar(t, first[name+".tar.gz"], name); !maps.Equal(got, want) {
			t.Errorf("%s holds %v, want %v", name, got, want)
		}
	}
}

// modesInTar returns the paths below dir in a .tar.gz file with their modes.
func modesInTar(t *testing.T, content []byte, dir string) map[string]int64 {
	t.Helper()
	gz, err := gzip.NewReader(bytes.NewReader(content))
	if err != nil {
		t.Fatal(err)
	}
	modes := map[string]int64{}
	for r := tar.NewReader(gz); ; {
		h, err := r.Next()
		if errors.Is(err, io.EOF) {
			return modes
		}
		if err != nil {
			t.Fatal(err)
		}
		modes[strings.TrimPrefix(h.Name, dir)] = h.Mode
	}
}
