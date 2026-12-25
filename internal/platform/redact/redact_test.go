package redact

import (
	"encoding/json"
	"net/url"
	"strconv"
	"testing"
)

func TestText(t *testing.T) {
	t.Parallel()
	const secret = `p"ä <&+/\`
	quoted, err := json.Marshal(secret)
	if err != nil {
		t.Fatal(err)
	}
	for name, tt := range map[string]struct {
		text    string
		secrets []string
		want    string
	}{
		"plain":           {"refused " + secret + "!", []string{secret}, "refused [redacted]!"},
		"every one":       {"a-1 b-2 a-1", []string{"a-1", "b-2"}, "[redacted] [redacted] [redacted]"},
		"query":           {"code=" + url.QueryEscape(secret) + "&x=1", []string{secret}, "code=[redacted]&x=1"},
		"path":            {"/" + url.PathEscape(secret) + "/", []string{secret}, "/[redacted]/"},
		"JSON":            {string(quoted), []string{secret}, `"[redacted]"`},
		"quoted":          {strconv.Quote(secret), []string{secret}, `"[redacted]"`},
		"part of another": {"abcdef", []string{"abc", "abcdef"}, "[redacted]"},
		"no secret":       {"535 not accepted", []string{"", "other"}, "535 not accepted"},
	} {
		if got := Text(tt.text, tt.secrets...); got != tt.want {
			t.Errorf("%s: %q, want %q", name, got, tt.want)
		}
	}
}
