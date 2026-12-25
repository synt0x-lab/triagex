// Package redact removes secrets that TriageX sent to another system from the texts
// that the system answers with, before they are stored or logged: some servers and
// proxies repeat the request in their error message.
package redact

import (
	"encoding/json"
	"net/url"
	"slices"
	"strconv"
	"strings"
)

// Mark stands in place of a removed secret.
const Mark = "[redacted]"

// Text returns s without the secrets, plain or escaped as in a URL, in JSON or in a Go
// string. Give an encoding that was sent, such as the base64 of Basic authentication,
// as a secret of its own.
func Text(s string, secrets ...string) string {
	var forms []string
	for _, secret := range secrets {
		if secret == "" {
			continue
		}
		forms = append(forms, secret, url.QueryEscape(secret), url.PathEscape(secret), strings.Trim(strconv.Quote(secret), `"`))
		if quoted, err := json.Marshal(secret); err == nil {
			forms = append(forms, strings.Trim(string(quoted), `"`))
		}
	}
	// The longest first: a form may be a part of another.
	slices.SortFunc(forms, func(a, b string) int { return len(b) - len(a) })
	for _, f := range forms {
		s = strings.ReplaceAll(s, f, Mark)
	}
	return s
}
