package buildinfo

import (
	"runtime/debug"
	"testing"
)

func TestInfo(t *testing.T) {
	t.Parallel()

	const (
		sha  = "0123456789abcdef0123456789abcdef01234567"
		when = "2027-01-15T10:20:30Z"
	)
	checkout := []debug.BuildSetting{{Key: "vcs.revision", Value: sha}, {Key: "vcs.time", Value: when}, {Key: "vcs.modified", Value: "false"}}

	tests := []struct {
		name     string
		injected Info
		module   string
		settings []debug.BuildSetting
		want     string
	}{
		{"injected", Info{Version: "v0.1.0", Commit: sha, Date: when}, "(devel)", nil, "triagex v0.1.0 (commit 0123456789ab, built 2027-01-15T10:20:30Z, go)"},
		{"injected wins over the module version", Info{Version: "v0.1.0"}, "v0.2.0", nil, "triagex v0.1.0 (go)"},
		{"injected wins over the checkout", Info{Version: "v0.1.0", Commit: "abc", Date: when}, "v0.2.0", checkout, "triagex v0.1.0 (commit abc, built 2027-01-15T10:20:30Z, go)"},
		{"go install of a release", Info{}, "v0.1.0", nil, "triagex v0.1.0 (go)"},
		{"go install of a prerelease", Info{}, "v0.1.0-rc.1", nil, "triagex v0.1.0-rc.1 (go)"},
		{"go install of a commit", Info{}, "v0.1.1-0.20270115102030-0123456789ab", nil, "triagex dev (commit 0123456789ab, built 2027-01-15T10:20:30Z, go)"},
		{"go install of a commit before the first tag", Info{}, "v0.0.0-20270115102030-0123456789ab", nil, "triagex dev (commit 0123456789ab, built 2027-01-15T10:20:30Z, go)"},
		{"checkout", Info{}, "v0.1.1-0.20270115102030-0123456789ab", checkout, "triagex dev (commit 0123456789ab, built 2027-01-15T10:20:30Z, go)"},
		{"checkout with changes", Info{}, "v0.1.1-0.20270115102030-0123456789ab+dirty", checkout, "triagex dev (commit 0123456789ab, built 2027-01-15T10:20:30Z, go)"},
		{"checkout of a tag", Info{}, "v0.1.0", checkout, "triagex dev (commit 0123456789ab, built 2027-01-15T10:20:30Z, go)"},
		{"checkout of a tag with changes", Info{}, "v0.1.0+dirty", checkout, "triagex dev (commit 0123456789ab, built 2027-01-15T10:20:30Z, go)"},
		{"no version control", Info{}, "(devel)", nil, "triagex dev (go)"},
		{"no module information", Info{}, "", nil, "triagex dev (go)"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			info := tt.injected
			info.GoVersion = "go"
			info.complete(&debug.BuildInfo{Main: debug.Module{Version: tt.module}, Settings: tt.settings})
			if got := info.String(); got != tt.want {
				t.Errorf("got  %s\nwant %s", got, tt.want)
			}
		})
	}
}

// A build without version information, as this test binary is one, says "dev".
func TestGetWithoutVersion(t *testing.T) {
	t.Parallel()
	if got := Get().Version; got != "dev" {
		t.Errorf("version = %q, want dev", got)
	}
}
