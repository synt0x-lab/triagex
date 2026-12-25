package ctl

import "strings"

// ciTarget is the repository and version of the current CI job.
type ciTarget struct {
	System      string
	Repository  string
	Version     string
	VersionKind string // "branch" or "release"
}

// detectCI reads the repository and the branch or tag of the running CI job from
// the environment of GitHub Actions and GitLab CI. Pull and merge requests are
// attributed to their source branch, not to the synthetic merge ref.
func detectCI(getenv func(string) string) (ciTarget, bool) {
	switch {
	case getenv("GITHUB_ACTIONS") == "true":
		t := ciTarget{System: "GitHub Actions"}
		if server, repo := getenv("GITHUB_SERVER_URL"), getenv("GITHUB_REPOSITORY"); server != "" && repo != "" {
			t.Repository = strings.TrimRight(server, "/") + "/" + repo
		}
		switch {
		case getenv("GITHUB_HEAD_REF") != "":
			t.Version, t.VersionKind = getenv("GITHUB_HEAD_REF"), "branch"
		case getenv("GITHUB_REF_TYPE") == "tag":
			t.Version, t.VersionKind = getenv("GITHUB_REF_NAME"), "release"
		default:
			t.Version, t.VersionKind = getenv("GITHUB_REF_NAME"), "branch"
		}
		return t, true
	case getenv("GITLAB_CI") == "true":
		t := ciTarget{System: "GitLab CI", Repository: getenv("CI_PROJECT_URL")}
		switch {
		case getenv("CI_COMMIT_TAG") != "":
			t.Version, t.VersionKind = getenv("CI_COMMIT_TAG"), "release"
		case getenv("CI_MERGE_REQUEST_SOURCE_BRANCH_NAME") != "":
			t.Version, t.VersionKind = getenv("CI_MERGE_REQUEST_SOURCE_BRANCH_NAME"), "branch"
		default:
			t.Version, t.VersionKind = getenv("CI_COMMIT_BRANCH"), "branch"
		}
		return t, true
	}
	return ciTarget{}, false
}
