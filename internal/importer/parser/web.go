package parser

import (
	"html"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
)

// WebURL splits a URL from a DAST report into the origin, which names the web
// application asset ("https://shop.example.com:8443"), and the location used for
// identity and display: the path with the sorted, unique names of its query
// parameters ("/search?category&q"). Parameter values, the fragment and user
// information are dropped (values differ between scans and may hold tokens), and so
// is the scheme's default port. ok is false for URLs without scheme and host.
func WebURL(raw string) (origin, location string, ok bool) {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || u.Scheme == "" || u.Host == "" {
		return "", "", false
	}
	scheme, host := strings.ToLower(u.Scheme), strings.ToLower(u.Host)
	// The default port is implied: "https://a:443" and "https://a" are one asset.
	if port := u.Port(); (scheme == "http" && port == "80") || (scheme == "https" && port == "443") {
		host = strings.TrimSuffix(host, ":"+port)
	}
	origin = scheme + "://" + host
	path := u.EscapedPath()
	if path == "" {
		path = "/"
	}
	return origin, path + queryNames(u.RawQuery), true
}

// WebPath normalizes a path with an optional query ("/a/b?x=1&y=2") like WebURL.
func WebPath(raw string) string {
	raw = strings.TrimSpace(raw)
	p, query, _ := strings.Cut(raw, "?")
	p, _, _ = strings.Cut(p, "#")
	query, _, _ = strings.Cut(query, "#")
	if p == "" {
		p = "/"
	}
	return p + queryNames(query)
}

// queryNames returns "?a&b" for the sorted, unique parameter names of a raw query.
func queryNames(rawQuery string) string {
	var names []string
	for pair := range strings.SplitSeq(rawQuery, "&") {
		name, _, _ := strings.Cut(pair, "=")
		if n, err := url.QueryUnescape(name); err == nil {
			name = n
		}
		if name != "" && !slices.Contains(names, name) {
			names = append(names, name)
		}
	}
	if len(names) == 0 {
		return ""
	}
	slices.Sort(names)
	return "?" + strings.Join(names, "&")
}

// WebComponents returns the identity components of a web finding.
func WebComponents(method, location, parameter string) []string {
	return []string{"method:" + strings.ToUpper(strings.TrimSpace(method)), "url:" + location, "param:" + parameter}
}

// NetworkComponents returns the identity components of a host finding.
func NetworkComponents(port int, protocol string) []string {
	return []string{"port:" + strconv.Itoa(port), "protocol:" + strings.ToLower(strings.TrimSpace(protocol))}
}

var (
	// htmlBreak matches tags that end a line of text; list items start one instead
	// (htmlItem), so that items are not separated by blank lines.
	htmlBreak = regexp.MustCompile(`(?i)<\s*(?:br\s*/?|/tr)\s*>`)
	// htmlBlock matches tags that end a paragraph.
	htmlBlock = regexp.MustCompile(`(?i)<\s*(?:/p|/div|/h[1-6]|/ul|/ol|/table|/pre)\s*>`)
	// htmlItem matches the start of a list item.
	htmlItem = regexp.MustCompile(`(?i)<\s*li(?:\s[^>]*)?>`)
	// htmlTag matches any other tag or comment.
	htmlTag = regexp.MustCompile(`(?s)<!--.*?-->|<[^>]*>`)
	// blankLines matches runs of empty lines.
	blankLines = regexp.MustCompile(`\n[ \t]*\n(?:[ \t]*\n)+`)
)

// HTMLText turns the HTML fragments that DAST tools write into descriptions into
// plain text: paragraphs, breaks and list items become lines, other tags are
// removed and character references decoded. The result is text, never markup; the
// UI shows report content as text only.
func HTMLText(s string) string {
	s = htmlBlock.ReplaceAllString(s, "\n\n")
	s = htmlBreak.ReplaceAllString(s, "\n")
	s = htmlItem.ReplaceAllString(s, "\n- ")
	s = htmlTag.ReplaceAllString(s, "")
	s = html.UnescapeString(s)
	lines := strings.Split(strings.ReplaceAll(s, "\r\n", "\n"), "\n")
	for i, l := range lines {
		lines[i] = strings.TrimRight(l, " \t")
	}
	s = blankLines.ReplaceAllString(strings.Join(lines, "\n"), "\n\n")
	return strings.TrimSpace(s)
}

// credentialHeader matches HTTP headers that carry credentials, up to the end of the
// line.
var credentialHeader = regexp.MustCompile(`(?im)\b((?:proxy-)?authorization|(?:set-)?cookie)(\s*:\s*)[^\r\n]*`)

// RedactCredentials replaces the values of Cookie, Set-Cookie, Authorization and
// Proxy-Authorization headers in evidence text with "[redacted]".
func RedactCredentials(s string) string {
	return credentialHeader.ReplaceAllString(s, "${1}${2}[redacted]")
}
