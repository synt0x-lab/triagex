package catalog

import (
	"net"
	"net/netip"
	"net/url"
	"regexp"
	"strings"
	"unicode"
	"unicode/utf8"
)

// NormalizeIdentity returns the identity key of a scan target of type t, as given by a
// user, a CI pipeline or a scan report. Different spellings of the same target map to the
// same key, so that imports from different tools land on the same asset:
//
//   - repository: host and path, lowercase, without scheme, credentials, port and
//     ".git" ("https://github.com/Acme/Pay.git", "git@github.com:acme/pay" →
//     "github.com/acme/pay"). The major Git hosts treat paths case-insensitively.
//   - container_image: registry and repository without tag or digest, with Docker
//     Hub defaults made explicit ("nginx:1.27" → "docker.io/library/nginx").
//   - web_application: the origin ("HTTPS://Pay.Acme.com:443/login" →
//     "https://pay.acme.com"). Paths are locations inside the asset, not assets.
//   - host: lowercase FQDN without trailing dot, or the canonical IP address.
//   - cloud_account: "provider:account", lowercase ("AWS:123456789012").
//   - kubernetes_cluster: the API server origin if a URL is given, otherwise the
//     lowercase cluster name.
//   - package: the package URL without version, qualifiers and subpath
//     ("pkg:npm/%40acme/utils@1.2.3" → "pkg:npm/%40acme/utils").
//   - other: the trimmed, lowercase name.
//
// Credentials in URLs are always dropped, so they never reach the database.
func NormalizeIdentity(t AssetType, raw string) (string, error) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return "", identityError("must not be empty")
	}
	if !utf8.ValidString(s) || strings.IndexFunc(s, unicode.IsControl) >= 0 {
		return "", identityError("must not contain control characters")
	}

	var (
		key string
		err error
	)
	switch t {
	case AssetRepository:
		key, err = normalizeRepository(s)
	case AssetContainerImage:
		key, err = normalizeImage(s)
	case AssetWebApplication:
		key, err = normalizeOrigin(s, true)
	case AssetHost:
		key, err = normalizeHost(s)
	case AssetCloudAccount:
		key, err = normalizeCloudAccount(s)
	case AssetKubernetesCluster:
		if strings.Contains(s, "://") {
			key, err = normalizeOrigin(s, false)
		} else {
			key = normalizeOther(s)
		}
	case AssetPackage:
		key, err = normalizePackage(s)
	case AssetOther:
		key = normalizeOther(s)
	default:
		return "", &ValidationError{Field: "type", Reason: "unknown value " + quote(string(t))}
	}
	if err != nil {
		return "", err
	}
	if utf8.RuneCountInString(key) > maxIdentityLength {
		return "", identityError("is too long")
	}
	return key, nil
}

func identityError(reason string) error {
	return &ValidationError{Field: "identifier", Reason: reason}
}

// scpLikeURL matches the SSH shorthand used by Git: [user@]host:path.
var scpLikeURL = regexp.MustCompile(`^(?:[^@/]+@)?([^:/]+):(.+)$`)

// repoPath is a repository path of non-empty segments. Characters outside the set
// (e.g. spaces in Azure DevOps project names) must be percent-encoded, as in a URL.
var repoPath = regexp.MustCompile(`^[a-z0-9._~%+@-]+(?:/[a-z0-9._~%+@-]+)*$`)

// portThenPath distinguishes "host:8443/path" (a port) from "host:path" (SSH shorthand).
var portThenPath = regexp.MustCompile(`^\d+(?:/|$)`)

func normalizeRepository(s string) (string, error) {
	var host, path string
	if strings.Contains(s, "://") {
		u, err := url.Parse(s)
		if err != nil || u.Hostname() == "" {
			return "", identityError("must be a repository URL such as https://github.com/acme/payments")
		}
		host, path = u.Hostname(), u.Path
	} else if m := scpLikeURL.FindStringSubmatch(s); len(m) == 3 && !portThenPath.MatchString(m[2]) {
		// git@github.com:acme/payments.git
		host, path = m[1], m[2]
	} else {
		// github.com/acme/payments or git.example.com:8443/acme/payments
		host, path, _ = strings.Cut(s, "/")
		if h, _, err := net.SplitHostPort(host); err == nil {
			host = h
		}
	}

	host = strings.TrimSuffix(strings.ToLower(host), ".")
	path = strings.ToLower(strings.Trim(path, "/"))
	path = strings.TrimSuffix(path, ".git")
	// IPv6 literals are not supported: the key would be ambiguous with the SSH shorthand.
	if !validHostname(host) || strings.Contains(host, ":") || !repoPath.MatchString(path) {
		return "", identityError("must be a repository URL such as https://github.com/acme/payments")
	}
	return host + "/" + path, nil
}

// imageComponent is one path component of an OCI repository name.
var imageComponent = regexp.MustCompile(`^[a-z0-9]+(?:(?:[._]|__|-+)[a-z0-9]+)*$`)

func normalizeImage(s string) (string, error) {
	const invalid = "must be an image reference such as ghcr.io/acme/payments:1.2.3"
	s = strings.TrimPrefix(strings.ToLower(s), "docker://")

	// Digest, then tag (a colon after the last slash; a colon before it is a registry port).
	if i := strings.IndexByte(s, '@'); i >= 0 {
		s = s[:i]
	}
	if i := strings.LastIndexByte(s, ':'); i > strings.LastIndexByte(s, '/') {
		s = s[:i]
	}

	parts := strings.Split(s, "/")
	registry := "docker.io"
	if len(parts) > 1 && (strings.ContainsAny(parts[0], ".:") || parts[0] == "localhost") {
		registry, parts = parts[0], parts[1:]
	}
	switch registry {
	case "index.docker.io", "registry-1.docker.io", "registry.hub.docker.com":
		registry = "docker.io"
	}
	if registry == "docker.io" && len(parts) == 1 {
		parts = []string{"library", parts[0]}
	}

	host := registry
	if h, _, err := net.SplitHostPort(registry); err == nil {
		host = h
	}
	if !validHostname(host) {
		return "", identityError(invalid)
	}
	for _, p := range parts {
		if !imageComponent.MatchString(p) {
			return "", identityError(invalid)
		}
	}
	return registry + "/" + strings.Join(parts, "/"), nil
}

// normalizeOrigin returns scheme://host[:port] of a URL. Without a scheme, https
// is assumed if assumeHTTPS is set.
func normalizeOrigin(s string, assumeHTTPS bool) (string, error) {
	const invalid = "must be an http(s) URL such as https://app.example.com"
	if !strings.Contains(s, "://") && assumeHTTPS {
		s = "https://" + s
	}
	u, err := url.Parse(s)
	if err != nil {
		return "", identityError(invalid)
	}
	scheme := strings.ToLower(u.Scheme)
	if scheme != "http" && scheme != "https" {
		return "", identityError(invalid)
	}
	host, err := canonicalHost(u.Hostname())
	if err != nil {
		return "", identityError(invalid)
	}
	port := u.Port()
	if (scheme == "https" && port == "443") || (scheme == "http" && port == "80") {
		port = ""
	}
	if port != "" {
		return scheme + "://" + net.JoinHostPort(host, port), nil
	}
	if strings.Contains(host, ":") { // IPv6
		host = "[" + host + "]"
	}
	return scheme + "://" + host, nil
}

func normalizeHost(s string) (string, error) {
	host, err := canonicalHost(strings.Trim(s, "[]"))
	if err != nil {
		return "", identityError("must be a host name or IP address")
	}
	return host, nil
}

// canonicalHost returns a lowercase host name without trailing dot, or the
// canonical form of an IP address.
func canonicalHost(h string) (string, error) {
	h = strings.TrimSuffix(strings.ToLower(h), ".")
	if ip, err := netip.ParseAddr(h); err == nil {
		return ip.WithZone("").String(), nil
	}
	if !validHostname(h) {
		return "", identityError("must be a host name or IP address")
	}
	return h, nil
}

// hostLabel is a DNS label; underscores are tolerated because internal host names
// sometimes contain them.
var hostLabel = regexp.MustCompile(`^[a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9_])?$`)

func validHostname(h string) bool {
	if h == "" || len(h) > 253 {
		return false
	}
	if _, err := netip.ParseAddr(h); err == nil {
		return true
	}
	for label := range strings.SplitSeq(h, ".") {
		if !hostLabel.MatchString(label) {
			return false
		}
	}
	return true
}

var (
	cloudProvider = regexp.MustCompile(`^[a-z][a-z0-9-]{1,31}$`)
	cloudAccount  = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]*$`)
)

func normalizeCloudAccount(s string) (string, error) {
	provider, account, ok := strings.Cut(strings.ToLower(s), ":")
	provider, account = strings.TrimSpace(provider), strings.TrimSpace(account)
	if !ok || !cloudProvider.MatchString(provider) || !cloudAccount.MatchString(account) {
		return "", identityError("must be provider:account, such as aws:123456789012")
	}
	return provider + ":" + account, nil
}

// purlType is the type component of a package URL.
var purlType = regexp.MustCompile(`^[a-z][a-z0-9.+-]*$`)

func normalizePackage(s string) (string, error) {
	const invalid = "must be a package URL such as pkg:npm/%40acme/utils"
	scheme, rest, ok := strings.Cut(s, ":")
	if !ok || !strings.EqualFold(scheme, "pkg") {
		return "", identityError(invalid)
	}
	// Subpath, qualifiers, then version (an "@" after the last slash).
	if i := strings.IndexByte(rest, '#'); i >= 0 {
		rest = rest[:i]
	}
	if i := strings.IndexByte(rest, '?'); i >= 0 {
		rest = rest[:i]
	}
	rest = strings.Trim(rest, "/")
	if i := strings.LastIndexByte(rest, '@'); i > strings.LastIndexByte(rest, '/') {
		rest = rest[:i]
	}

	typ, name, ok := strings.Cut(rest, "/")
	typ = strings.ToLower(typ)
	if !ok || !purlType.MatchString(typ) || !purlName.MatchString(name) {
		return "", identityError(invalid)
	}
	return "pkg:" + typ + "/" + name, nil
}

// purlName is namespace segments and a name: non-empty, no whitespace, and no "@"
// in the name (it would start a version; scopes such as "@acme" are namespaces).
var purlName = regexp.MustCompile(`^(?:[^/\s]+/)*[^/\s@]+$`)

func normalizeOther(s string) string {
	return strings.ToLower(collapseSpaces(s))
}
