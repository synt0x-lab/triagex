package parser

import (
	"slices"
	"testing"
)

func TestWebURL(t *testing.T) {
	for _, tt := range []struct {
		in, origin, location string
		ok                   bool
	}{
		{"https://Shop.Example.com:443/a/b?x=1&token=s3cr3t&x=2#frag", "https://shop.example.com", "/a/b?token&x", true},
		{"http://user:pw@host:8080", "http://host:8080", "/", true},
		{"http://host:80/p%20q?", "http://host", "/p%20q", true},
		{"/relative?a=1", "", "", false},
		{"not a url", "", "", false},
	} {
		origin, location, ok := WebURL(tt.in)
		if origin != tt.origin || location != tt.location || ok != tt.ok {
			t.Errorf("WebURL(%q) = %q, %q, %v; want %q, %q, %v", tt.in, origin, location, ok, tt.origin, tt.location, tt.ok)
		}
	}
	if got := WebPath(" /search?q=x&cat=1&q=y#top "); got != "/search?cat&q" {
		t.Errorf("WebPath = %q", got)
	}
	if got := WebPath(""); got != "/" {
		t.Errorf("WebPath(empty) = %q", got)
	}
}

func TestComponents(t *testing.T) {
	if got := WebComponents(" post ", "/a?x", "id"); !slices.Equal(got, []string{"method:POST", "url:/a?x", "param:id"}) {
		t.Errorf("WebComponents = %v", got)
	}
	if got := NetworkComponents(443, " TCP "); !slices.Equal(got, []string{"port:443", "protocol:tcp"}) {
		t.Errorf("NetworkComponents = %v", got)
	}
}

func TestHTMLText(t *testing.T) {
	in := "<p>Intro &amp; more.</p>\n<ul>\n<li>One</li><li>Two <b>bold</b></li></ul><p>Line<br/>break<!-- <p>hidden</p> --></p><script>alert(1)</script>"
	want := "Intro & more.\n\n- One\n- Two bold\n\nLine\nbreak\n\nalert(1)"
	if got := HTMLText(in); got != want {
		t.Errorf("HTMLText =\n%q\nwant\n%q", got, want)
	}
	// Escaped markup stays text.
	if got := HTMLText("&lt;img src=x onerror=alert(1)&gt;"); got != "<img src=x onerror=alert(1)>" {
		t.Errorf("HTMLText(escaped) = %q", got)
	}
}

func TestRedactCredentials(t *testing.T) {
	in := "HTTP/1.1 200 OK\r\nSet-Cookie: session=abc; HttpOnly\r\nauthorization : Bearer xyz\nProxy-Authorization: Basic Zm9v\nCookie:a=b\nX-Cookie-Policy: keep"
	want := "HTTP/1.1 200 OK\r\nSet-Cookie: [redacted]\r\nauthorization : [redacted]\nProxy-Authorization: [redacted]\nCookie:[redacted]\nX-Cookie-Policy: keep"
	if got := RedactCredentials(in); got != want {
		t.Errorf("RedactCredentials =\n%q\nwant\n%q", got, want)
	}
}
