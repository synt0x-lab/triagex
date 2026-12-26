// Package buildinfo exposes version information injected at build time.
//
// Values are set via -ldflags, for example:
//
//	go build -ldflags "-X github.com/synt0x-lab/triagex/internal/buildinfo.version=v0.1.0"
package buildinfo

import (
	"fmt"
	"regexp"
	"runtime"
	"runtime/debug"
	"strings"
	"time"
)

// development is the version of every build that is not a release.
const development = "dev"

// Set via -ldflags at build time.
var (
	version = ""
	commit  = ""
	date    = ""
)

// Info describes the running binary.
type Info struct {
	Version   string `json:"version"`
	Commit    string `json:"commit"`
	Date      string `json:"date"`
	GoVersion string `json:"goVersion"`
}

// Get returns build information. What was not injected via ldflags comes from the
// information that the Go toolchain embeds: the module version for
// `go install <package>@<version>`, the commit for a build from a checkout.
func Get() Info {
	info := Info{Version: version, Commit: commit, Date: date, GoVersion: runtime.Version()}
	if bi, ok := debug.ReadBuildInfo(); ok {
		info.complete(bi)
	} else {
		info.complete(&debug.BuildInfo{})
	}
	return info
}

var (
	// release matches the versions of releases: vX.Y.Z and vX.Y.Z-rc.N.
	release = regexp.MustCompile(`^v\d+\.\d+\.\d+(-rc\.\d+)?$`)
	// pseudo matches the versions that Go gives to a commit without a tag; they end with
	// the time and the first 12 digits of the commit.
	pseudo = regexp.MustCompile(`[.-](\d{14})-([0-9a-f]{12})$`)
)

// complete fills in the empty fields of i from bi.
func (i *Info) complete(bi *debug.BuildInfo) {
	var revision, revisionTime string
	for _, s := range bi.Settings {
		switch s.Key {
		case "vcs.revision":
			revision = s.Value
		case "vcs.time":
			revisionTime = s.Value
		}
	}

	// A build from a checkout has a revision. It is never a release, although Go gives it
	// the version of the tag when the tagged commit is checked out.
	if revision == "" {
		if i.Version == "" && release.MatchString(bi.Main.Version) {
			i.Version = bi.Main.Version
		}
		if m := pseudo.FindStringSubmatch(bi.Main.Version); m != nil {
			revision = m[2]
			if t, err := time.Parse("20060102150405", m[1]); err == nil {
				revisionTime = t.Format(time.RFC3339)
			}
		}
	}

	if i.Version == "" {
		i.Version = development
	}
	if i.Commit == "" {
		i.Commit = revision
		if i.Date == "" {
			i.Date = revisionTime
		}
	}
}

// String returns a human-readable, single-line representation. It leaves out what is
// not known: `go install` of a release records neither the commit nor the date.
func (i Info) String() string {
	var details []string
	if c := i.Commit; c != "" {
		details = append(details, "commit "+c[:min(len(c), 12)])
	}
	if i.Date != "" {
		details = append(details, "built "+i.Date)
	}
	details = append(details, i.GoVersion)
	return fmt.Sprintf("triagex %s (%s)", i.Version, strings.Join(details, ", "))
}
