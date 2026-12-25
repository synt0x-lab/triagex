// Package oidctest is a small OpenID Connect identity provider for tests:
// discovery, keys, an authorization endpoint that logs in a chosen person at once,
// and a token endpoint that checks the client secret, the redirect URI and the PKCE
// verifier. Tests can change the next ID token (claims, signing key) to exercise
// every check of the relying party. It is not an identity provider for anything but
// tests.
package oidctest

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	jose "github.com/go-jose/go-jose/v4"
)

// Client credentials of the test client.
const (
	ClientID     = "triagex"
	ClientSecret = "test-client-secret"
)

// Provider is a running test identity provider.
type Provider struct {
	// URL is the issuer.
	URL string
	// Now is the clock of issued tokens; nil means time.Now.
	Now func() time.Time

	key   *rsa.PrivateKey
	other *rsa.PrivateKey
	srv   *httptest.Server

	mu sync.Mutex
	// next are the claims of the person the authorization endpoint logs in.
	next map[string]any
	// mutate changes the claims of the next ID token; signOther signs it with a key
	// that is not published.
	mutate    func(map[string]any)
	signOther bool
	codes     map[string]grant
	// clientSecret is the secret of the test client.
	clientSecret string
	// tokenRequests counts the requests to the token endpoint.
	tokenRequests int
	// echo makes token requests fail with an answer that repeats them.
	echo bool
	// secrets are the secrets the token endpoint received and issued.
	secrets []string
}

type grant struct {
	claims      map[string]any
	nonce       string
	challenge   string
	redirectURI string
	used        bool
}

// New starts a provider for the duration of the test.
func New(t testing.TB) *Provider {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	other, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	p := &Provider{clientSecret: ClientSecret, key: key, other: other, codes: map[string]grant{}}
	mux := http.NewServeMux()
	mux.HandleFunc("GET /.well-known/openid-configuration", p.discovery)
	mux.HandleFunc("GET /keys", p.keys)
	mux.HandleFunc("GET /authorize", p.authorize)
	mux.HandleFunc("POST /token", p.token)
	p.srv = httptest.NewServer(mux)
	p.URL = p.srv.URL
	t.Cleanup(p.srv.Close)
	return p
}

func (p *Provider) now() time.Time {
	if p.Now != nil {
		return p.Now()
	}
	return time.Now()
}

// LoginAs sets the person the authorization endpoint logs in: the subject and
// further claims (email, email_verified, name, preferred_username, groups, acr).
func (p *Provider) LoginAs(sub string, claims map[string]any) {
	p.mu.Lock()
	defer p.mu.Unlock()
	c := map[string]any{"sub": sub}
	for k, v := range claims {
		c[k] = v
	}
	p.next = c
}

// MutateNextToken changes the claims of the next ID token issued (once).
func (p *Provider) MutateNextToken(f func(claims map[string]any)) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.mutate = f
}

// SignNextTokenWithUnknownKey signs the next ID token with a key that the keys
// endpoint does not publish (once).
func (p *Provider) SignNextTokenWithUnknownKey() {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.signOther = true
}

// SetClientSecret changes the secret of the test client (ClientSecret until then).
func (p *Provider) SetClientSecret(secret string) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.clientSecret = secret
}

// EchoTokenRequests makes the token endpoint refuse requests, while on is true, with an
// error description that repeats the request: the code, the PKCE verifier and the
// client's credentials.
func (p *Provider) EchoTokenRequests(on bool) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.echo = on
}

// Secrets returns the secrets that passed the token endpoint so far: codes, PKCE
// verifiers, access tokens and ID tokens.
func (p *Provider) Secrets() []string {
	p.mu.Lock()
	defer p.mu.Unlock()
	return slices.Clone(p.secrets)
}

// TokenRequests returns how many requests reached the token endpoint.
func (p *Provider) TokenRequests() int {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.tokenRequests
}

// Authorize plays the browser at the authorization endpoint: it opens authURL (from
// the relying party's start of the login) for the person of LoginAs and returns the
// code and state of the redirect back.
func (p *Provider) Authorize(t testing.TB, authURL string) (code, state string) {
	t.Helper()
	client := &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	resp, err := client.Get(authURL) //nolint:noctx // test helper
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusFound {
		t.Fatalf("authorize: status %d", resp.StatusCode)
	}
	loc, err := url.Parse(resp.Header.Get("Location"))
	if err != nil {
		t.Fatal(err)
	}
	return loc.Query().Get("code"), loc.Query().Get("state")
}

func (p *Provider) discovery(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, map[string]any{
		"issuer":                                p.URL,
		"authorization_endpoint":                p.URL + "/authorize",
		"token_endpoint":                        p.URL + "/token",
		"jwks_uri":                              p.URL + "/keys",
		"end_session_endpoint":                  p.URL + "/logout",
		"id_token_signing_alg_values_supported": []string{"RS256"},
		"response_types_supported":              []string{"code"},
		"subject_types_supported":               []string{"public"},
		"code_challenge_methods_supported":      []string{"S256"},
	})
}

func (p *Provider) keys(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, jose.JSONWebKeySet{Keys: []jose.JSONWebKey{{Key: &p.key.PublicKey, KeyID: "k1", Algorithm: "RS256", Use: "sig"}}})
}

func (p *Provider) authorize(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	if q.Get("client_id") != ClientID || q.Get("response_type") != "code" || q.Get("code_challenge_method") != "S256" ||
		q.Get("code_challenge") == "" || q.Get("state") == "" || !strings.Contains(" "+q.Get("scope")+" ", " openid ") {
		http.Error(w, "bad authorization request", http.StatusBadRequest)
		return
	}
	p.mu.Lock()
	claims := map[string]any{}
	for k, v := range p.next {
		claims[k] = v
	}
	if acr := q.Get("acr_values"); acr != "" {
		if _, set := claims["acr"]; !set {
			claims["acr"] = acr
		}
	}
	code := randomString()
	p.codes[code] = grant{claims: claims, nonce: q.Get("nonce"), challenge: q.Get("code_challenge"), redirectURI: q.Get("redirect_uri")}
	p.mu.Unlock()
	back, err := url.Parse(q.Get("redirect_uri"))
	if err != nil {
		http.Error(w, "bad redirect_uri", http.StatusBadRequest)
		return
	}
	v := back.Query()
	v.Set("code", code)
	v.Set("state", q.Get("state"))
	back.RawQuery = v.Encode()
	// A real identity provider only redirects to registered URIs; the token endpoint
	// checks that the code is redeemed with the same URI.
	http.Redirect(w, r, back.String(), http.StatusFound) //nolint:gosec // test identity provider (see above)
}

func (p *Provider) token(w http.ResponseWriter, r *http.Request) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.tokenRequests++
	if err := r.ParseForm(); err != nil {
		tokenError(w, http.StatusBadRequest, "invalid_request")
		return
	}
	id, secret, ok := r.BasicAuth()
	if !ok {
		id, secret = r.PostForm.Get("client_id"), r.PostForm.Get("client_secret")
	}
	p.secrets = append(p.secrets, r.PostForm.Get("code"), r.PostForm.Get("code_verifier"))
	if p.echo {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusBadRequest)
		writeJSON(w, map[string]string{
			"error": "invalid_grant", "error_description": "refused " + r.PostForm.Encode() + " of " + id + ":" + secret,
		})
		return
	}
	if id != ClientID || secret != p.clientSecret {
		tokenError(w, http.StatusUnauthorized, "invalid_client")
		return
	}
	g, found := p.codes[r.PostForm.Get("code")]
	if r.PostForm.Get("grant_type") != "authorization_code" || !found || g.used ||
		r.PostForm.Get("redirect_uri") != g.redirectURI {
		tokenError(w, http.StatusBadRequest, "invalid_grant")
		return
	}
	sum := sha256.Sum256([]byte(r.PostForm.Get("code_verifier")))
	if base64.RawURLEncoding.EncodeToString(sum[:]) != g.challenge {
		tokenError(w, http.StatusBadRequest, "invalid_grant")
		return
	}
	g.used = true
	p.codes[r.PostForm.Get("code")] = g

	now := p.now()
	claims := map[string]any{
		"iss": p.URL, "aud": ClientID, "iat": now.Unix(), "exp": now.Add(5 * time.Minute).Unix(),
	}
	if g.nonce != "" {
		claims["nonce"] = g.nonce
	}
	for k, v := range g.claims {
		claims[k] = v
	}
	if p.mutate != nil {
		p.mutate(claims)
		p.mutate = nil
	}
	key := p.key
	if p.signOther {
		key, p.signOther = p.other, false
	}
	signer, err := jose.NewSigner(jose.SigningKey{Algorithm: jose.RS256, Key: key}, (&jose.SignerOptions{}).WithHeader("kid", "k1"))
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	payload, err := json.Marshal(claims)
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	jws, err := signer.Sign(payload)
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	raw, _ := jws.CompactSerialize()
	accessToken := randomString()
	p.secrets = append(p.secrets, accessToken, raw)
	writeJSON(w, map[string]any{"access_token": accessToken, "token_type": "Bearer", "expires_in": 300, "id_token": raw})
}

func tokenError(w http.ResponseWriter, status int, code string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	writeJSON(w, map[string]string{"error": code})
}

func writeJSON(w http.ResponseWriter, v any) {
	b, err := json.Marshal(v)
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	if w.Header().Get("Content-Type") == "" {
		w.Header().Set("Content-Type", "application/json")
	}
	_, _ = w.Write(b)
}

func randomString() string {
	b := make([]byte, 24)
	_, _ = rand.Read(b)
	return base64.RawURLEncoding.EncodeToString(b)
}
