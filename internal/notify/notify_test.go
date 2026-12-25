package notify

import (
	"bufio"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"fmt"
	"math/big"
	"net"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestMentionedUsernames(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		body string
		want []string
	}{
		{"@alice please check", []string{"alice"}},
		{"ask @alice.", []string{"alice"}},
		{"ask @alice, @bob-smith and @carol_x!", []string{"alice", "bob-smith", "carol_x"}},
		{"(@alice) @alice again", []string{"alice"}},
		{"mail bob@example.com or x@alice", nil},
		{"@a is too short, @Alice is not a username", nil},
		{"first.last@corp and @first.last", []string{"first.last"}},
		{"line\n@dave", []string{"dave"}},
	} {
		if got := mentionedUsernames(tc.body, 20); !slices.Equal(got, tc.want) {
			t.Errorf("mentionedUsernames(%q) = %q, want %q", tc.body, got, tc.want)
		}
	}
	var b strings.Builder
	for i := range 30 {
		b.WriteString(" @user" + strconv.Itoa(i))
	}
	if got := mentionedUsernames(b.String(), 20); len(got) != 20 {
		t.Errorf("mentions above the limit: %d", len(got))
	}
}

func TestClean(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		in   string
		max  int
		want string
	}{
		{"plain", 10, "plain"},
		{"line\r\nbreak\ttab", 50, "line break tab"},
		{"  many   spaces  ", 50, "many spaces"},
		{"bidi\u202Etxt.exe\u2066", 50, "biditxt.exe"},
		{"bell\x07nul\x00", 50, "bellnul"},
		{"ünïcödé text", 7, "ünïcöd…"},
	} {
		if got := clean(tc.in, tc.max); got != tc.want {
			t.Errorf("clean(%q, %d) = %q, want %q", tc.in, tc.max, got, tc.want)
		}
	}
}

// TestCatalogsAreComplete checks that every kind has texts in every language and
// that rendering produces no formatting errors.
func TestCatalogsAreComplete(t *testing.T) {
	t.Parallel()
	due := time.Date(2026, 6, 1, 0, 0, 0, 0, time.UTC)
	r := renderer{publicURL: "https://triagex.example.com"}
	for _, locale := range Locales {
		c := catalogs[locale]
		for _, k := range Kinds {
			// Notifications without a product are never collected into a digest.
			noDigest := k == KindAccountSecurity || k == KindAccountsDisabled || k == KindIntelProblem
			if c.subjects[k] == "" || c.lines[k] == "" || (c.digestItem[k] == "" && !noDigest) {
				t.Errorf("%s: texts of %s missing", locale, k)
			}
			for _, count := range []int{1, 3} {
				_, body := r.render(&message{
					Kind: k, Locale: locale, Count: count, FindingID: 7, ProductID: 2,
					Params: Params{
						Title: "SQL injection", Severity: "high", Product: "Payments", Actor: "Alice", Outcome: "approved",
						Held: 4, Version: "1.x", Asset: "repo", Action: "user.mfa_reset", DueAt: &due,
						Intel: "epss", Problem: "stale", Days: 9,
					},
				}, "Bob")
				if strings.Contains(body, "%!") {
					t.Errorf("%s %s: formatting error in %q", locale, k, body)
				}
			}
		}
		for _, o := range []string{"approved", "rejected", "superseded"} {
			if c.outcomes[o] == "" {
				t.Errorf("%s: outcome %s missing", locale, o)
			}
		}
	}
}

func TestRender(t *testing.T) {
	t.Parallel()
	m := &message{
		Kind: KindMention, Locale: LocaleGerman, Count: 1, FindingID: 42, ProductID: 3,
		Params: Params{Title: "Vulnerable lodash", Severity: "critical", Product: "Shop", Actor: "Alice"},
	}
	subject, body := renderer{publicURL: "https://t.example"}.render(m, "Bob")
	if !strings.HasPrefix(subject, "[TriageX] ") || !strings.Contains(body, "Hallo Bob,") ||
		!strings.Contains(body, "Vulnerable lodash") || !strings.Contains(body, "https://t.example/findings/42") ||
		!strings.Contains(body, "https://t.example/account") {
		t.Errorf("German mention:\n%s\n%s", subject, body)
	}

	// Minimal: no finding details, only the link.
	_, body = renderer{publicURL: "https://t.example", minimal: true}.render(m, "Bob")
	if strings.Contains(body, "lodash") || strings.Contains(body, "Shop") || !strings.Contains(body, "https://t.example/findings/42") {
		t.Errorf("minimal body:\n%s", body)
	}
	// Account security keeps its text in minimal mode.
	_, body = renderer{publicURL: "https://t.example", minimal: true}.render(&message{
		Kind: KindAccountSecurity, Locale: LocaleEnglish, Params: Params{Action: "user.mfa_reset", Actor: "Admin"},
	}, "Bob")
	if !strings.Contains(body, catalogs[LocaleEnglish].actions["user.mfa_reset"]) || !strings.Contains(body, "https://t.example/account") {
		t.Errorf("minimal account security body:\n%s", body)
	}

	// Digest: one block per product, kinds in catalog order.
	_, body = renderer{publicURL: "https://t.example"}.render(&message{
		Kind: KindDigest, Locale: LocaleEnglish, Digest: []digestProduct{
			{ProductID: 3, Product: "Shop", Items: map[Kind]int{KindSLAOverdue: 2, KindAssigned: 1}},
		},
	}, "Bob")
	shop, assigned, overdue := strings.Index(body, "Shop"), strings.Index(body, fmt.Sprintf(catalogs[LocaleEnglish].digestItem[KindAssigned], 1)),
		strings.Index(body, fmt.Sprintf(catalogs[LocaleEnglish].digestItem[KindSLAOverdue], 2))
	if shop < 0 || assigned < shop || overdue < assigned || !strings.Contains(body, "https://t.example/findings?product=3") {
		t.Errorf("digest body:\n%s", body)
	}

	// Several assigned findings link to the list.
	if got := (renderer{publicURL: "https://t.example"}).eventLink(&message{Kind: KindAssigned, Count: 2, FindingID: 9}); got != "https://t.example/findings?assignee=me" {
		t.Errorf("link of grouped assignments = %q", got)
	}
}

func TestDefaultPreferences(t *testing.T) {
	t.Parallel()
	for k, want := range map[Kind]Delivery{
		KindMention: DeliveryImmediate, KindAssigned: DeliveryImmediate, KindProposalWaiting: DeliveryAuto,
		KindHeldWaiting: DeliveryAuto, KindSLAOverdue: DeliveryDigest, KindRiskExpiring: DeliveryDigest,
		KindAccountSecurity: DeliveryImmediate,
	} {
		if got := DefaultPreference(k); got.Delivery != want || !got.Email || !got.Default {
			t.Errorf("DefaultPreference(%s) = %+v, want %s with e-mail", k, got, want)
		}
	}
	if KindAccountSecurity.Configurable() || !KindMention.Configurable() || Kind("bogus").Configurable() {
		t.Error("Configurable is wrong")
	}
}

// fakeSMTP is a minimal SMTP server for one session; with tlsConfig it offers
// STARTTLS and records whether the session was upgraded.
type fakeSMTP struct {
	ln        net.Listener
	tlsConfig *tls.Config
	upgraded  bool
	mu        sync.Mutex
	auth      string
	from, to  string
	data      string
	done      chan struct{}
}

func newFakeSMTP(t *testing.T, tlsConfig ...*tls.Config) *fakeSMTP {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	s := &fakeSMTP{ln: ln, done: make(chan struct{})}
	if len(tlsConfig) > 0 {
		s.tlsConfig = tlsConfig[0]
	}
	t.Cleanup(func() { _ = ln.Close() })
	go s.serve()
	return s
}

func (s *fakeSMTP) port() int { return s.ln.Addr().(*net.TCPAddr).Port }

func (s *fakeSMTP) serve() {
	defer close(s.done)
	conn, err := s.ln.Accept()
	if err != nil {
		return
	}
	defer func() { _ = conn.Close() }()
	r := bufio.NewReader(conn)
	reply := func(l string) { _, _ = conn.Write([]byte(l + "\r\n")) }
	reply("220 fake ESMTP")
	for {
		line, err := r.ReadString('\n')
		if err != nil {
			return
		}
		line = strings.TrimRight(line, "\r\n")
		cmd := strings.ToUpper(strings.SplitN(line, " ", 2)[0])
		s.mu.Lock()
		switch cmd {
		case "EHLO":
			reply("250-fake")
			if s.tlsConfig != nil && !s.upgraded {
				reply("250-STARTTLS")
			}
			reply("250 AUTH PLAIN")
		case "STARTTLS":
			reply("220 go ahead")
			tc := tls.Server(conn, s.tlsConfig)
			if err := tc.Handshake(); err != nil {
				s.mu.Unlock()
				return
			}
			conn, r, s.upgraded = tc, bufio.NewReader(tc), true
		case "AUTH":
			parts := strings.Fields(line)
			if len(parts) == 3 {
				b, _ := base64.StdEncoding.DecodeString(parts[2])
				s.auth = string(b)
			}
			reply("235 ok")
		case "MAIL":
			s.from = line
			reply("250 ok")
		case "RCPT":
			s.to = line
			reply("250 ok")
		case "DATA":
			reply("354 go on")
			var b strings.Builder
			for {
				l, err := r.ReadString('\n')
				if err != nil {
					s.mu.Unlock()
					return
				}
				if l == ".\r\n" {
					break
				}
				b.WriteString(l)
			}
			s.data = b.String()
			reply("250 queued")
		case "QUIT":
			reply("221 bye")
			s.mu.Unlock()
			return
		default:
			reply("502 unknown")
		}
		s.mu.Unlock()
	}
}

func TestSMTPMailer(t *testing.T) {
	t.Parallel()
	srv := newFakeSMTP(t)
	m, err := NewSMTPMailer(SMTPConfig{
		Host: "localhost", Port: srv.port(), TLS: TLSNone, Username: "triagex", Password: "secret",
		From: "TriageX <triagex@example.com>", Timeout: 5 * time.Second,
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := m.Send(context.Background(), "bob@example.com", "[TriageX] Grüße", "Hello Bob,\n\n.leading dot\nend"); err != nil {
		t.Fatal(err)
	}
	<-srv.done
	srv.mu.Lock()
	defer srv.mu.Unlock()
	if srv.auth != "\x00triagex\x00secret" {
		t.Errorf("auth = %q", srv.auth)
	}
	if srv.from != "MAIL FROM:<triagex@example.com>" || !strings.HasPrefix(srv.to, "RCPT TO:<bob@example.com>") {
		t.Errorf("envelope = %q, %q", srv.from, srv.to)
	}
	for _, want := range []string{
		"From: \"TriageX\" <triagex@example.com>\r\n", "To: <bob@example.com>\r\n",
		"Subject: =?utf-8?q?[TriageX]_Gr=C3=BC=C3=9Fe?=\r\n", "Auto-Submitted: auto-generated\r\n",
		"Content-Type: text/plain; charset=utf-8\r\n", "\r\nHello Bob,\r\n\r\n..leading dot\r\nend\r\n",
	} {
		if !strings.Contains(srv.data, want) {
			t.Errorf("message lacks %q:\n%s", want, srv.data)
		}
	}
}

func TestSMTPMailerSTARTTLS(t *testing.T) {
	t.Parallel()
	cert, pool := selfSigned(t)
	srv := newFakeSMTP(t, &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS12})
	m, err := NewSMTPMailer(SMTPConfig{
		Host: "localhost", Port: srv.port(), TLS: TLSStartTLS, Username: "triagex", Password: "secret",
		From: "triagex@example.com", Timeout: 5 * time.Second,
		TLSConfig: &tls.Config{RootCAs: pool, ServerName: "localhost", MinVersion: tls.VersionTLS12},
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := m.Send(context.Background(), "bob@example.com", "s", "b"); err != nil {
		t.Fatal(err)
	}
	<-srv.done
	srv.mu.Lock()
	defer srv.mu.Unlock()
	if !srv.upgraded || srv.auth != "\x00triagex\x00secret" || !strings.Contains(srv.data, "\r\nb\r\n") {
		t.Errorf("upgraded %v, auth %q, data %q", srv.upgraded, srv.auth, srv.data)
	}
}

func TestSMTPMailerVerifiesTheCertificate(t *testing.T) {
	t.Parallel()
	cert, _ := selfSigned(t)
	srv := newFakeSMTP(t, &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS12})
	// The system roots do not trust the test certificate.
	m, err := NewSMTPMailer(SMTPConfig{Host: "localhost", Port: srv.port(), TLS: TLSStartTLS, From: "triagex@example.com", Timeout: 5 * time.Second})
	if err != nil {
		t.Fatal(err)
	}
	if err := m.Send(context.Background(), "bob@example.com", "s", "b"); err == nil || !strings.Contains(err.Error(), "STARTTLS") {
		t.Errorf("Send to an untrusted server: %v", err)
	}
}

// selfSigned returns a certificate for localhost and a pool that trusts it.
func selfSigned(t *testing.T) (tls.Certificate, *x509.CertPool) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "localhost"}, DNSNames: []string{"localhost"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	leaf, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	pool := x509.NewCertPool()
	pool.AddCert(leaf)
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key, Leaf: leaf}, pool
}

func TestSMTPMailerRefusesWithoutSTARTTLS(t *testing.T) {
	t.Parallel()
	srv := newFakeSMTP(t)
	m, err := NewSMTPMailer(SMTPConfig{Host: "localhost", Port: srv.port(), TLS: TLSStartTLS, From: "triagex@example.com", Timeout: 5 * time.Second})
	if err != nil {
		t.Fatal(err)
	}
	if err := m.Send(context.Background(), "bob@example.com", "s", "b"); err == nil || !strings.Contains(err.Error(), "STARTTLS") {
		t.Errorf("Send without STARTTLS: %v", err)
	}
}

func TestSMTPMailerRejectsBadInput(t *testing.T) {
	t.Parallel()
	if _, err := NewSMTPMailer(SMTPConfig{From: "not an address", TLS: TLSNone}); err == nil {
		t.Error("bad from accepted")
	}
	if _, err := NewSMTPMailer(SMTPConfig{From: "a@b.example", TLS: "ssl"}); err == nil {
		t.Error("bad TLS mode accepted")
	}
	m, err := NewSMTPMailer(SMTPConfig{From: "a@b.example", TLS: TLSNone})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := m.compose(nil, "a\r\nBcc: x@y", "b"); err == nil {
		t.Error("subject with a line break accepted")
	}
	if err := m.Send(context.Background(), "bob@example.com\r\nBcc: eve@example.com", "s", "b"); err == nil {
		t.Error("recipient with a line break accepted")
	}
}

// TestIntelTexts checks that every intelligence problem has a text in every language
// that names the age in days.
func TestIntelTexts(t *testing.T) {
	t.Parallel()
	r := renderer{publicURL: "https://triagex.example.com"}
	for _, locale := range Locales {
		for _, kind := range []string{"kev", "epss"} {
			for _, problem := range []string{"stale", "download_failing"} {
				if catalogs[locale].intel[kind+"."+problem] == "" {
					t.Errorf("%s: text of %s.%s missing", locale, kind, problem)
				}
				_, body := r.render(&message{
					Kind: KindIntelProblem, Locale: locale, Count: 1,
					Params: Params{Intel: kind, Problem: problem, Days: 17},
				}, "Bob")
				if !strings.Contains(body, "17") || strings.Contains(body, "%!") ||
					!strings.Contains(body, "https://triagex.example.com/vulnerability-intelligence") {
					t.Errorf("%s %s.%s: unexpected body %q", locale, kind, problem, body)
				}
			}
		}
	}
}
