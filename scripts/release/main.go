// Command release prepares a run of the release workflow: it validates the
// version tag, extracts the release notes from CHANGELOG.md (one line per paragraph, as
// GitHub keeps line breaks) and prints the values the
// later jobs need as KEY=VALUE lines for $GITHUB_OUTPUT.
//
//	go run ./scripts/release -ref-type tag -ref-name v0.1.0 -sha <commit> \
//	  -changelog CHANGELOG.md -notes notes.md >> "$GITHUB_OUTPUT"
//
// A tag publishes; any other ref (a manual run) is a dry run with a development
// version and the notes of the Unreleased section.
package main

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"regexp"
	"strings"
	"time"
)

// semverTag is a SemVer 2.0 version with a "v" prefix, without build metadata (image
// tags cannot hold "+").
var semverTag = regexp.MustCompile(`^v(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)(-(?:0|[1-9][0-9]*|[0-9]*[A-Za-z-][0-9A-Za-z-]*)(?:\.(?:0|[1-9][0-9]*|[0-9]*[A-Za-z-][0-9A-Za-z-]*))*)?$`)

// release describes one run of the workflow.
type release struct {
	Tag        string // v0.1.0
	Version    string // 0.1.0
	Prerelease bool
	Publish    bool
	ImageTags  []string
	Notes      string
}

func main() {
	if err := run(os.Args[1:], os.Stdout, os.Stderr); err != nil {
		fmt.Fprintln(os.Stderr, "release:", err)
		os.Exit(1)
	}
}

func run(args []string, stdout, stderr io.Writer) error {
	fs := flag.NewFlagSet("release", flag.ContinueOnError)
	fs.SetOutput(stderr)
	refType := fs.String("ref-type", "", "github.ref_type: tag or branch (required)")
	refName := fs.String("ref-name", "", "github.ref_name (required)")
	sha := fs.String("sha", "", "the commit being released (required)")
	changelog := fs.String("changelog", "CHANGELOG.md", "the changelog")
	notes := fs.String("notes", "", "file to write the release notes to (required)")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *refType == "" || *refName == "" || *sha == "" || *notes == "" {
		fs.Usage()
		return errors.New("-ref-type, -ref-name, -sha and -notes are required")
	}

	text, err := os.ReadFile(*changelog)
	if err != nil {
		return err
	}
	r, err := prepare(*refType, *refName, *sha, string(text))
	if err != nil {
		return err
	}
	if err := os.WriteFile(*notes, []byte(r.Notes), 0o600); err != nil {
		return err
	}
	fmt.Fprintf(stdout, "tag=%s\nversion=%s\nprerelease=%t\npublish=%t\nimage_tags=%s\n",
		r.Tag, r.Version, r.Prerelease, r.Publish, strings.Join(r.ImageTags, " "))
	return nil
}

func prepare(refType, refName, sha, changelog string) (release, error) {
	if refType != "tag" {
		if len(sha) < 12 {
			return release{}, fmt.Errorf("commit %q too short", sha)
		}
		// A dry run: a SemVer prerelease that sorts before every real release.
		version := "0.0.0-dev." + sha[:12]
		notes, err := section(changelog, "Unreleased")
		if err != nil {
			return release{}, err
		}
		notes = unwrap(notes)
		return release{Tag: "v" + version, Version: version, Prerelease: true, ImageTags: []string{version}, Notes: notes}, nil
	}

	m := semverTag.FindStringSubmatch(refName)
	if m == nil {
		return release{}, fmt.Errorf("tag %q is not a version (vMAJOR.MINOR.PATCH[-PRERELEASE])", refName)
	}
	version := strings.TrimPrefix(refName, "v")
	r := release{Tag: refName, Version: version, Prerelease: m[4] != "", Publish: true}

	notes, err := section(changelog, version)
	if err != nil {
		return release{}, err
	}
	if strings.TrimSpace(notes) == "" {
		return release{}, fmt.Errorf("CHANGELOG.md: the section of %s is empty", version)
	}
	r.Notes = unwrap(notes)

	// A prerelease gets only its own tag; a release moves MAJOR.MINOR and latest.
	r.ImageTags = []string{version}
	if !r.Prerelease {
		r.ImageTags = append(r.ImageTags, m[1]+"."+m[2], "latest")
	}
	return r, nil
}

// heading matches a version heading of Keep a Changelog: "## [0.1.0] - 2026-12-01" or
// "## [Unreleased]".
var heading = regexp.MustCompile(`^## \[([^\]]+)\](?: - (\S+))?\s*$`)

// section returns the body of the changelog section of the version, without its
// heading and trailing link references. A release section must carry a valid date.
func section(changelog, version string) (string, error) {
	lines := strings.Split(strings.ReplaceAll(changelog, "\r\n", "\n"), "\n")
	start := -1
	for i, line := range lines {
		m := heading.FindStringSubmatch(line)
		if m == nil {
			continue
		}
		if start >= 0 {
			return strings.TrimSpace(strings.Join(lines[start:i], "\n")) + "\n", nil
		}
		if m[1] != version {
			continue
		}
		if version != "Unreleased" {
			if _, err := time.Parse(time.DateOnly, m[2]); err != nil {
				return "", fmt.Errorf("CHANGELOG.md: the heading of %s needs a release date (## [%s] - YYYY-MM-DD)", version, version)
			}
		}
		start = i + 1
	}
	if start < 0 {
		return "", fmt.Errorf("CHANGELOG.md has no section ## [%s]", version)
	}
	// The last section ends at the link references ("[0.1.0]: https://…") or the end.
	end := len(lines)
	for i := start; i < len(lines); i++ {
		if strings.HasPrefix(lines[i], "[") && strings.Contains(lines[i], "]: ") {
			end = i
			break
		}
	}
	return strings.TrimSpace(strings.Join(lines[start:end], "\n")) + "\n", nil
}

// ownLine matches a line of Markdown that does not continue the paragraph or list item
// before it: a heading, a list item, a quote, a table row or a code fence.
var ownLine = regexp.MustCompile("^\\s*(#{1,6} |[-*+] |\\d+[.)] |>|\\||```)")

// unwrap joins the lines of each paragraph and list item. CHANGELOG.md is wrapped at a
// fixed width, but GitHub shows every line break of release notes as a break in the text.
func unwrap(notes string) string {
	var out []string
	fenced, open := false, false // inside a code block; the last line can be continued
	for line := range strings.Lines(notes) {
		line = strings.TrimSuffix(line, "\n")
		text := strings.TrimSpace(line)
		switch {
		case strings.HasPrefix(text, "```"):
			fenced, open = !fenced, false
		case fenced || text == "":
			open = false
		case open && !ownLine.MatchString(line):
			out[len(out)-1] += " " + text
			continue
		default:
			open = !strings.HasPrefix(text, "#") && !strings.HasPrefix(text, "|") && !strings.HasPrefix(text, ">")
		}
		out = append(out, line)
	}
	return strings.Join(out, "\n") + "\n"
}
