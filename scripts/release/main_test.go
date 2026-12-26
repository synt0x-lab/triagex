package main

import (
	"os"
	"regexp"
	"slices"
	"strings"
	"testing"
)

const changelog = `# Changelog

## [Unreleased]

### Fixed

- Something after the release.

## [1.2.0] - 2027-03-01

### Added

- Feature.

## [1.2.0-rc.1] - 2027-02-20

- Candidate.

## [1.1.0]

- Undated.

## [1.0.0] - 2027-01-10

- First.

[1.0.0]: https://example.com/releases/v1.0.0
`

func TestPrepare(t *testing.T) {
	t.Parallel()

	const sha = "0123456789abcdef0123456789abcdef01234567"
	tests := []struct {
		name    string
		refType string
		refName string
		want    release
		wantErr string
	}{
		{
			name: "release", refType: "tag", refName: "v1.2.0",
			want: release{Tag: "v1.2.0", Version: "1.2.0", Publish: true, ImageTags: []string{"1.2.0", "1.2", "latest"}, Notes: "### Added\n\n- Feature.\n"},
		},
		{
			name: "prerelease", refType: "tag", refName: "v1.2.0-rc.1",
			want: release{Tag: "v1.2.0-rc.1", Version: "1.2.0-rc.1", Prerelease: true, Publish: true, ImageTags: []string{"1.2.0-rc.1"}, Notes: "- Candidate.\n"},
		},
		{
			name: "last section ends at the link references", refType: "tag", refName: "v1.0.0",
			want: release{Tag: "v1.0.0", Version: "1.0.0", Publish: true, ImageTags: []string{"1.0.0", "1.0", "latest"}, Notes: "- First.\n"},
		},
		{
			name: "dry run", refType: "branch", refName: "main",
			want: release{Tag: "v0.0.0-dev.0123456789ab", Version: "0.0.0-dev.0123456789ab", Prerelease: true, ImageTags: []string{"0.0.0-dev.0123456789ab"}, Notes: "### Fixed\n\n- Something after the release.\n"},
		},
		{name: "missing section", refType: "tag", refName: "v9.9.9", wantErr: "no section ## [9.9.9]"},
		{name: "undated section", refType: "tag", refName: "v1.1.0", wantErr: "needs a release date"},
		{name: "no v prefix", refType: "tag", refName: "1.2.0", wantErr: "not a version"},
		{name: "leading zero", refType: "tag", refName: "v01.2.0", wantErr: "not a version"},
		{name: "build metadata", refType: "tag", refName: "v1.2.0+build.5", wantErr: "not a version"},
		{name: "two components", refType: "tag", refName: "v1.2", wantErr: "not a version"},
		{name: "shell characters", refType: "tag", refName: "v1.2.0-$(id)", wantErr: "not a version"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			got, err := prepare(tt.refType, tt.refName, sha, changelog)
			if tt.wantErr != "" {
				if err == nil || !strings.Contains(err.Error(), tt.wantErr) {
					t.Fatalf("prepare() error = %v, want %q", err, tt.wantErr)
				}
				return
			}
			if err != nil {
				t.Fatalf("prepare() error = %v", err)
			}
			if got.Tag != tt.want.Tag || got.Version != tt.want.Version || got.Prerelease != tt.want.Prerelease ||
				got.Publish != tt.want.Publish || !slices.Equal(got.ImageTags, tt.want.ImageTags) || got.Notes != tt.want.Notes {
				t.Errorf("prepare() = %+v, want %+v", got, tt.want)
			}
		})
	}
}

func TestEmptyReleaseSection(t *testing.T) {
	t.Parallel()
	_, err := prepare("tag", "v2.0.0", "0123456789abcdef", "## [2.0.0] - 2027-05-01\n\n## [1.0.0] - 2027-01-01\n- x\n")
	if err == nil || !strings.Contains(err.Error(), "is empty") {
		t.Fatalf("prepare() error = %v, want an empty-section error", err)
	}
}

func TestUnwrap(t *testing.T) {
	t.Parallel()
	const in = `A paragraph that is
wrapped twice
here.

### Heading
Text after it.

- An item that
  goes on ([link](https://example.com/a)).
- A second one
  - nested and
    wrapped
1. Numbered
   too

> A quote
> of two lines

| a | b |
|---|---|
| 1 | 2 |

` + "```sh\nfirst\nsecond\n```\nafter the block\n"
	const want = `A paragraph that is wrapped twice here.

### Heading
Text after it.

- An item that goes on ([link](https://example.com/a)).
- A second one
  - nested and wrapped
1. Numbered too

> A quote
> of two lines

| a | b |
|---|---|
| 1 | 2 |

` + "```sh\nfirst\nsecond\n```\nafter the block\n"
	if got := unwrap(in); got != want {
		t.Errorf("unwrap() =\n%s\nwant\n%s", got, want)
	}
}

// A manual run after a release finds an empty Unreleased section, which is no error.
func TestEmptyUnreleasedSection(t *testing.T) {
	t.Parallel()
	r, err := prepare("branch", "main", "0123456789abcdef", "## [Unreleased]\n\n## [1.0.0] - 2027-01-01\n\n- x\n")
	if err != nil {
		t.Fatal(err)
	}
	if strings.TrimSpace(r.Notes) != "" || r.Publish {
		t.Errorf("prepare() = %+v, want empty notes and no publishing", r)
	}
}

// The notes of every section of the real changelog have no line that continues the one
// before it, and lose no word. Only the Unreleased section may be empty.
func TestNotesOfTheChangelog(t *testing.T) {
	t.Parallel()
	raw, err := os.ReadFile("../../CHANGELOG.md")
	if err != nil {
		t.Fatal(err)
	}
	wrapped := regexp.MustCompile(`(?m)^.*[^\n]\n[ \t]*[^\s#|>*+0-9-].*$`)
	releases := 0
	for line := range strings.Lines(string(raw)) {
		m := heading.FindStringSubmatch(strings.TrimSuffix(line, "\n"))
		if m == nil {
			continue
		}
		name, refType, refName := m[1], "branch", "main"
		if name != "Unreleased" {
			refType, refName = "tag", "v"+name
			releases++
		}
		r, err := prepare(refType, refName, "0123456789abcdef", string(raw))
		if err != nil {
			t.Errorf("%s: %v", name, err)
			continue
		}
		if m := wrapped.FindString(r.Notes); m != "" {
			t.Errorf("the notes of %s have a wrapped line:\n%s", name, m)
		}
		section, err := section(string(raw), name)
		if err != nil {
			t.Fatal(err)
		}
		if !slices.Equal(strings.Fields(r.Notes), strings.Fields(section)) {
			t.Errorf("the notes of %s do not have the words of the changelog section", name)
		}
	}
	if releases == 0 {
		t.Error("CHANGELOG.md has no release")
	}
}
