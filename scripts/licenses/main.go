// Command licenses writes the third-party license notices of a release artifact
// (THIRD_PARTY_LICENSES) and fails when a component's license is not
// recognized or not allowed.
//
// It lists the Go modules linked into the given packages for every target platform
// (go list -deps), adds the Go standard library and, with -npm, the npm packages of the
// web UI bundle recorded by web/bundled-packages.ts, and classifies every license file
// with the rules in classify.go:
//
//	go run ./scripts/licenses -title triagex -npm web/build/bundled-packages.json \
//	  -o bin/THIRD_PARTY_LICENSES ./cmd/triagex
//
// The module cache must hold the dependencies (go mod download).
package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"maps"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
)

// defaultTargets are the platforms of the published artifacts. The union of
// their dependencies is listed, so that one notice file fits every archive.
const defaultTargets = "linux/amd64,linux/arm64,darwin/amd64,darwin/arm64,windows/amd64,windows/arm64"

// licenseFileName matches license and notice files at the root of a module or package.
var licenseFileName = regexp.MustCompile(`(?i)^(licen[cs]e|copying|notice)([-._].*)?$`)

// noticeFileName matches notice files: they are reproduced but carry no license text.
var noticeFileName = regexp.MustCompile(`(?i)^notice([-._].*)?$`)

// ported is third-party code ported into TriageX's own packages: its license applies to
// every artifact that links the package.
var ported = []struct {
	pkg, name, version, license string
}{
	// The CVSS 4.0 scoring tables.
	{"github.com/synt0x-lab/triagex/internal/severity", "FIRST CVSS v4.0 calculator (cvss-v4-calculator)", "c5b0d409ae9f", "internal/severity/LICENSE.cvss40"},
}

type file struct {
	Name string `json:"name"`
	Text string `json:"text"`
}

type component struct {
	Kind     string // "Go module", "Go", "npm package", "ported code"
	Name     string
	Version  string
	Declared string // npm: the package.json license field
	Files    []file
	Licenses []string
}

func main() {
	if err := run(os.Args[1:], os.Stderr); err != nil {
		fmt.Fprintln(os.Stderr, "licenses:", err)
		os.Exit(1)
	}
}

func run(args []string, stderr io.Writer) error {
	fs := flag.NewFlagSet("licenses", flag.ContinueOnError)
	fs.SetOutput(stderr)
	out := fs.String("o", "", "output file (required)")
	title := fs.String("title", "", "name of the artifact, for the header (required)")
	npm := fs.String("npm", "", "bundled npm packages (JSON written by web/bundled-packages.ts)")
	targets := fs.String("targets", defaultTargets, "comma-separated GOOS/GOARCH pairs")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *out == "" || *title == "" || fs.NArg() == 0 {
		fs.Usage()
		return errors.New("-o, -title and at least one package are required")
	}

	comps, err := goComponents(context.Background(), fs.Args(), strings.Split(*targets, ","))
	if err != nil {
		return err
	}
	if *npm != "" {
		n, err := npmComponents(*npm)
		if err != nil {
			return err
		}
		comps = append(comps, n...)
	}

	var problems []string
	for i := range comps {
		problems = append(problems, check(&comps[i])...)
	}
	if len(problems) > 0 {
		return fmt.Errorf("%d license problem(s); review them and extend allowed or overrides:\n  %s",
			len(problems), strings.Join(problems, "\n  "))
	}

	if err := os.MkdirAll(filepath.Dir(*out), 0o755); err != nil { //nolint:gosec // A public output directory.
		return err
	}
	return os.WriteFile(*out, render(*title, comps), 0o644) //nolint:gosec // A public notice file.
}

// goComponents returns the Go standard library and every module linked into the
// packages on any of the targets.
func goComponents(ctx context.Context, pkgs, targets []string) ([]component, error) {
	type module struct {
		Path    string
		Version string
		Dir     string
		Main    bool
		Replace *module
	}
	modules := map[string]module{}
	linked := map[string]bool{}

	for _, target := range targets {
		goos, goarch, ok := strings.Cut(strings.TrimSpace(target), "/")
		if !ok {
			return nil, fmt.Errorf("target %q: want GOOS/GOARCH", target)
		}
		args := append([]string{"list", "-deps", "-json=ImportPath,Standard,Module"}, pkgs...)
		cmd := exec.CommandContext(ctx, "go", args...) //nolint:gosec // go with the caller's package patterns.
		cmd.Env = append(os.Environ(), "GOOS="+goos, "GOARCH="+goarch, "CGO_ENABLED=0")
		cmd.Stderr = os.Stderr
		raw, err := cmd.Output()
		if err != nil {
			return nil, fmt.Errorf("go list for %s: %w", target, err)
		}
		dec := json.NewDecoder(bytes.NewReader(raw))
		for dec.More() {
			var p struct {
				ImportPath string
				Standard   bool
				Module     *module
			}
			if err := dec.Decode(&p); err != nil {
				return nil, fmt.Errorf("go list output: %w", err)
			}
			linked[p.ImportPath] = true
			if p.Standard || p.Module == nil || p.Module.Main {
				continue
			}
			m := *p.Module
			if m.Replace != nil {
				m = *m.Replace
			}
			modules[m.Path+"@"+m.Version] = m
		}
	}

	std, err := goStd(ctx)
	if err != nil {
		return nil, err
	}
	comps := []component{std}
	for _, key := range slices.Sorted(maps.Keys(modules)) {
		m := modules[key]
		if m.Dir == "" {
			return nil, fmt.Errorf("module %s %s is not in the module cache (run go mod download)", m.Path, m.Version)
		}
		files, err := readLicenseFiles(m.Dir)
		if err != nil {
			return nil, err
		}
		comps = append(comps, component{Kind: "Go module", Name: m.Path, Version: m.Version, Files: files})
	}
	for _, p := range ported {
		if !linked[p.pkg] {
			continue
		}
		text, err := os.ReadFile(p.license)
		if err != nil {
			return nil, fmt.Errorf("license of ported code in %s (run from the repository root): %w", p.pkg, err)
		}
		comps = append(comps, component{
			Kind: "ported code", Name: p.name, Version: p.version,
			Files: []file{{Name: filepath.Base(p.license), Text: string(text)}},
		})
	}
	return comps, nil
}

// goStd describes the Go standard library and runtime, which every Go binary contains.
func goStd(ctx context.Context) (component, error) {
	raw, err := exec.CommandContext(ctx, "go", "env", "GOROOT", "GOVERSION").Output()
	if err != nil {
		return component{}, fmt.Errorf("go env: %w", err)
	}
	lines := strings.Fields(string(raw))
	if len(lines) != 2 {
		return component{}, fmt.Errorf("go env: unexpected output %q", raw)
	}
	text, err := os.ReadFile(filepath.Join(lines[0], "LICENSE"))
	if err != nil {
		return component{}, fmt.Errorf("license of the Go distribution: %w", err)
	}
	return component{
		Kind: "Go", Name: "Go standard library and runtime", Version: lines[1],
		Files: []file{{Name: "LICENSE", Text: string(text)}},
	}, nil
}

func npmComponents(path string) ([]component, error) {
	raw, err := os.ReadFile(path) //nolint:gosec // A build input named by the caller.
	if err != nil {
		return nil, err
	}
	var pkgs []struct {
		Name    string `json:"name"`
		Version string `json:"version"`
		License string `json:"license"`
		Files   []file `json:"files"`
	}
	if err := json.Unmarshal(raw, &pkgs); err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	if len(pkgs) == 0 {
		// The web UI always bundles React; an empty list means the recording failed.
		return nil, fmt.Errorf("%s lists no packages", path)
	}
	comps := make([]component, 0, len(pkgs))
	for _, p := range pkgs {
		comps = append(comps, component{Kind: "npm package", Name: p.Name, Version: p.Version, Declared: p.License, Files: p.Files})
	}
	return comps, nil
}

func readLicenseFiles(dir string) ([]file, error) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil, err
	}
	var files []file
	for _, e := range entries {
		if !e.Type().IsRegular() || !licenseFileName.MatchString(e.Name()) {
			continue
		}
		text, err := os.ReadFile(filepath.Join(dir, e.Name())) //nolint:gosec // A file of the module cache.
		if err != nil {
			return nil, err
		}
		files = append(files, file{Name: e.Name(), Text: string(text)})
	}
	return files, nil
}

// check classifies the component's license files and returns what is wrong: no license
// file, an unrecognized one, or a license that is not allowed. A reviewed override
// replaces the classification.
func check(c *component) []string {
	label := c.Name + " " + c.Version
	if o, ok := overrides[c.Name]; ok {
		c.Licenses = []string{o.license}
		if !allowed[o.license] {
			return []string{fmt.Sprintf("%s: override names %s, which is not allowed", label, o.license)}
		}
		if len(c.Files) == 0 {
			return []string{label + ": no license file to reproduce"}
		}
		return nil
	}

	var problems []string
	var licenses []string
	for _, f := range c.Files {
		if noticeFileName.MatchString(f.Name) {
			continue
		}
		ids := classify(f.Text)
		if len(ids) == 0 {
			problems = append(problems, fmt.Sprintf("%s: %s not recognized", label, f.Name))
		}
		for _, id := range ids {
			if !slices.Contains(licenses, id) {
				licenses = append(licenses, id)
			}
		}
	}
	slices.Sort(licenses)
	c.Licenses = licenses
	if len(licenses) == 0 && len(problems) == 0 {
		problems = append(problems, fmt.Sprintf("%s: no license file (declared: %q)", label, c.Declared))
	}
	for _, id := range licenses {
		if !allowed[id] {
			problems = append(problems, fmt.Sprintf("%s: %s is not allowed", label, id))
		}
	}
	return problems
}

func render(title string, comps []component) []byte {
	var b bytes.Buffer
	rule := strings.Repeat("=", 80)
	fmt.Fprintf(&b, "Third-party software in %s\n\n", title)
	b.WriteString("This file lists the third-party components contained in this artifact and\n")
	b.WriteString("reproduces their license and notice files. It is generated at build time by\n")
	b.WriteString("scripts/licenses; do not edit it.\n\n")
	for _, c := range comps {
		fmt.Fprintf(&b, "  %s %s (%s): %s\n", c.Name, c.Version, c.Kind, strings.Join(c.Licenses, ", "))
	}
	for _, c := range comps {
		fmt.Fprintf(&b, "\n%s\n%s %s (%s)\nLicense: %s\n", rule, c.Name, c.Version, c.Kind, strings.Join(c.Licenses, ", "))
		for _, f := range c.Files {
			text := strings.TrimRight(strings.ReplaceAll(f.Text, "\r\n", "\n"), "\n")
			fmt.Fprintf(&b, "\n--- %s ---\n\n%s\n", f.Name, text)
		}
	}
	return b.Bytes()
}
