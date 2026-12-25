package auth

import (
	"bufio"
	"context"
	"crypto/sha1" //nolint:gosec // G505: the range API is keyed by SHA-1; it is not used for security here.
	"encoding/hex"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"
)

// BreachChecker reports whether a password is known from data breaches.
type BreachChecker interface {
	Breached(ctx context.Context, password string) (bool, error)
}

// hibpTimeout bounds a range request: a password change must not wait for long.
const hibpTimeout = 2 * time.Second

// HIBPDefaultURL is the Have I Been Pwned Pwned Passwords range API.
const HIBPDefaultURL = "https://api.pwnedpasswords.com/range/"

// HIBP checks passwords against the Pwned Passwords range API with k-anonymity: only
// the first five hex characters of the password's SHA-1 are sent, and the API
// answers with the suffixes of all breached passwords sharing them (padded, so that
// the response size does not reveal the prefix's count either).
type HIBP struct {
	// URL is the range endpoint; the prefix is appended. Tests use a local server.
	URL    string
	Client *http.Client
}

// NewHIBP returns a checker for the public API.
func NewHIBP() *HIBP {
	return &HIBP{URL: HIBPDefaultURL, Client: &http.Client{Timeout: hibpTimeout}}
}

// Breached implements BreachChecker.
func (h *HIBP) Breached(ctx context.Context, password string) (bool, error) {
	// The corpus holds passwords as typed, so the password is not normalized here.
	sum := sha1.Sum([]byte(password)) //nolint:gosec // G401: see the import.
	digest := strings.ToUpper(hex.EncodeToString(sum[:]))
	prefix, suffix := digest[:5], digest[5:]

	ctx, cancel := context.WithTimeout(ctx, hibpTimeout)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, h.URL+prefix, http.NoBody)
	if err != nil {
		return false, err
	}
	req.Header.Set("Add-Padding", "true")
	req.Header.Set("User-Agent", "TriageX")
	resp, err := h.Client.Do(req)
	if err != nil {
		return false, fmt.Errorf("auth: breached password API: %w", err)
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return false, fmt.Errorf("auth: breached password API: status %d", resp.StatusCode)
	}
	// A range answer is about 30 KiB with padding; more is not a range answer.
	sc := bufio.NewScanner(io.LimitReader(resp.Body, 1<<20))
	for sc.Scan() {
		s, count, ok := strings.Cut(strings.TrimSpace(sc.Text()), ":")
		// Padding entries have the count 0.
		if ok && strings.EqualFold(s, suffix) && count != "0" {
			return true, nil
		}
	}
	if err := sc.Err(); err != nil {
		return false, fmt.Errorf("auth: breached password API: %w", err)
	}
	return false, nil
}
