package ctl

import (
	"bufio"
	"compress/gzip"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"mime/multipart"
	"net/http"
	"net/url"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/synt0x-lab/triagex/internal/buildinfo"
)

// Scan is the part of the API's scan resource that the CLI uses.
type Scan struct {
	ID      int64 `json:"id"`
	Product struct {
		Slug string `json:"slug"`
		Name string `json:"name"`
	} `json:"product"`
	Asset *struct {
		Type string `json:"type"`
		Name string `json:"name"`
	} `json:"asset,omitempty"`
	Version *struct {
		Name string `json:"name"`
	} `json:"version,omitempty"`
	// TargetCount and Targets: a Nessus, ZAP or Burp report can cover several hosts
	// or web applications, each imported into its own asset.
	TargetCount int `json:"target_count"`
	// CloseMissing is false for scans uploaded as partial.
	CloseMissing bool         `json:"close_missing"`
	Targets      []ScanTarget `json:"targets,omitempty"`
	Format       string       `json:"format"`
	Status       string       `json:"status"`
	Error        *struct {
		Code    string `json:"code"`
		Message string `json:"message"`
	} `json:"error,omitempty"`
	Stats *scanStats `json:"stats,omitempty"`
	// Held is set when the scan's mitigations were held as unusual.
	Held *ScanHeld `json:"held,omitempty"`
	// Raw is the complete response, printed with --output json.
	Raw json.RawMessage `json:"-"`
}

// scanStats are the processing results of a scan.
type scanStats struct {
	Findings   int            `json:"findings"`
	BySeverity map[string]int `json:"by_severity"`
	Changes    *struct {
		New        int `json:"new"`
		Unchanged  int `json:"unchanged"`
		Reopened   int `json:"reopened"`
		Mitigated  int `json:"mitigated"`
		Held       int `json:"held"`
		Duplicates int `json:"duplicates"`
		Assigned   int `json:"assigned"`
	} `json:"changes,omitempty"`
	// Assignment says what assignment rules skipped.
	Assignment *struct {
		SkippedOwners          map[string]int `json:"skipped_owners"`
		UnresolvedOwners       []string       `json:"unresolved_owners"`
		CodeownersInvalidLines int            `json:"codeowners_invalid_lines"`
	} `json:"assignment,omitempty"`
	AssetCreated   bool          `json:"asset_created"`
	VersionCreated bool          `json:"version_created"`
	Warnings       []ScanWarning `json:"warnings"`
	// UnknownTargets counts the skipped targets whose assets do not exist; Warnings
	// names at most 20 of them.
	UnknownTargets int `json:"unknown_targets"`
}

// ScanTarget is an asset and version a scan was applied to.
type ScanTarget struct {
	Asset    AssetRef   `json:"asset"`
	Version  VersionRef `json:"version"`
	Status   string     `json:"status"`
	Findings int        `json:"findings"`
	// Partial: nothing was mitigated for the target.
	Partial bool `json:"partial"`
}

// AssetRef names an asset.
type AssetRef struct {
	ID   int64  `json:"id"`
	Type string `json:"type"`
	Name string `json:"name"`
}

// ScanWarning is a problem of a scan that its report reveals, such as failed
// credentialed checks of a host.
type ScanWarning struct {
	Code      string `json:"code"`
	AssetType string `json:"asset_type"`
	Asset     string `json:"asset"`
}

// Scan statuses.
const (
	statusSucceeded  = "succeeded"
	statusFailed     = "failed"
	statusSuperseded = "superseded"
)

// finished reports whether the scan reached a final status.
func (s *Scan) finished() bool {
	return s.Status == statusSucceeded || s.Status == statusFailed || s.Status == statusSuperseded
}

// APIError is an error response of the server (RFC 9457 problem details).
type APIError struct {
	Status int
	Title  string `json:"title"`
	Detail string `json:"detail"`
	Errors []struct {
		Message  string `json:"message"`
		Location string `json:"location"`
		Value    struct {
			Reason string `json:"reason"`
		} `json:"value"`
	} `json:"errors"`
	// hint explains a 403 answer.
	hint string
	// retryAfter is the server's Retry-After (e.g. of 429 queue_full); 0 if absent.
	retryAfter time.Duration
}

func (e *APIError) Error() string {
	var b strings.Builder
	fmt.Fprintf(&b, "server answered %d", e.Status)
	if e.Title != "" {
		b.WriteString(" " + e.Title)
	}
	if e.Detail != "" && e.Detail != e.Title {
		b.WriteString(": " + e.Detail)
	}
	for _, d := range e.Errors {
		b.WriteString("\n  - ")
		if d.Location != "" {
			b.WriteString(strings.TrimPrefix(d.Location, "body.") + ": ")
		}
		b.WriteString(d.Message)
	}
	switch e.Status {
	case http.StatusUnauthorized:
		b.WriteString("\n  (check TRIAGEX_TOKEN: the token may be wrong, expired or revoked)")
	case http.StatusForbidden:
		if e.hint != "" {
			b.WriteString("\n  (" + e.hint + ")")
		}
	}
	return b.String()
}

// retryable reports whether a request that failed with this status may be repeated.
func (e *APIError) retryable() bool {
	switch e.Status {
	case http.StatusTooManyRequests, http.StatusBadGateway, http.StatusServiceUnavailable, http.StatusGatewayTimeout:
		return true
	}
	return false
}

// Client calls the TriageX API with an API token.
type Client struct {
	base  *url.URL
	token string
	http  *http.Client
	// backoff is the delay before retry n (1-based).
	backoff func(n int) time.Duration
}

// NewClient returns a client for the server at baseURL (e.g. https://triagex.example.com).
func NewClient(baseURL, token string) (*Client, error) {
	u, err := url.Parse(strings.TrimRight(strings.TrimSpace(baseURL), "/"))
	if err != nil || (u.Scheme != "https" && u.Scheme != "http") || u.Host == "" {
		return nil, usageError("the server URL must be an absolute http(s) URL, e.g. https://triagex.example.com")
	}
	if u.Scheme == "http" && !isLoopback(u.Hostname()) {
		return nil, usageError("refusing to send the API token over plain http to " + u.Host + "; use https")
	}
	if token == "" {
		return nil, usageError("no API token: set TRIAGEX_TOKEN or use --token-file")
	}
	return &Client{
		base:  u,
		token: token,
		// No overall timeout: uploads of large reports may take minutes. Connections
		// that stall are bounded by the transport timeouts.
		http: &http.Client{Transport: &http.Transport{
			Proxy:                 http.ProxyFromEnvironment,
			TLSHandshakeTimeout:   30 * time.Second,
			ResponseHeaderTimeout: 10 * time.Minute, // the server stores the whole file first
			IdleConnTimeout:       90 * time.Second,
			ForceAttemptHTTP2:     true,
		}},
		backoff: retryBackoff,
	}, nil
}

func isLoopback(host string) bool {
	return host == "localhost" || host == "127.0.0.1" || host == "::1"
}

// maxRetryAfter bounds how long a server's Retry-After keeps the CLI waiting.
const maxRetryAfter = 2 * time.Minute

// parseRetryAfter reads a Retry-After header in seconds (dates are not used by
// TriageX); invalid values are ignored.
func parseRetryAfter(v string) time.Duration {
	s, err := strconv.Atoi(strings.TrimSpace(v))
	if err != nil || s <= 0 {
		return 0
	}
	return min(time.Duration(s)*time.Second, maxRetryAfter)
}

// retryDelay is the wait before retry n after err: the backoff, or longer when the
// server asked for it (e.g. 429 queue_full).
func (c *Client) retryDelay(n int, err error) time.Duration {
	d := c.backoff(n)
	var apiErr *APIError
	if errors.As(err, &apiErr) {
		d = max(d, apiErr.retryAfter)
	}
	return d
}

// ScanURL is the address of the scan in the web UI.
func (c *Client) ScanURL(id int64) string {
	return c.base.String() + "/scans/" + strconv.FormatInt(id, 10)
}

// UploadRequest describes a report to upload.
type UploadRequest struct {
	Product      string
	Format       string
	AssetType    string
	Asset        string
	Version      string
	VersionKind  string
	CloseMissing bool
	// Codeowners is an optional CODEOWNERS file sent with the report.
	Codeowners []byte
	// Path is the report file; "-" reads standard input (not retried).
	Path string
}

// retryBackoff is the delay before retry n of an upload: 2s, 8s.
var retryBackoff = func(n int) time.Duration { return time.Duration(n*n) * 2 * time.Second }

// uploadAttempts is the number of tries for uploads that fail with a network error or
// a retryable status. A retry after a lost response can create a second scan of the
// same report, which is harmless: it changes nothing but the last-seen times.
const uploadAttempts = 3

// Upload sends a report and returns the queued scan. Reports that are not gzip-
// compressed yet are compressed on the fly (unless compress is false).
func (c *Client) Upload(ctx context.Context, req UploadRequest, compress bool) (*Scan, error) {
	attempts := uploadAttempts
	if req.Path == "-" {
		attempts = 1
	}
	var err error
	for n := 1; ; n++ {
		var scan *Scan
		scan, err = c.upload(ctx, req, compress)
		if err == nil {
			return scan, nil
		}
		var apiErr *APIError
		var fileErr *fileError
		switch {
		case n == attempts, ctx.Err() != nil, errors.As(err, &fileErr):
			return nil, err
		case errors.As(err, &apiErr) && !apiErr.retryable():
			return nil, err
		}
		select {
		case <-ctx.Done():
			return nil, err
		case <-time.After(c.retryDelay(n, err)):
		}
	}
}

// fileError is a problem with the local report file; it is never retried.
type fileError struct{ err error }

func (e *fileError) Error() string { return e.err.Error() }
func (e *fileError) Unwrap() error { return e.err }

func (c *Client) upload(ctx context.Context, req UploadRequest, compress bool) (*Scan, error) {
	var in io.ReadCloser = os.Stdin
	if req.Path != "-" {
		f, err := os.Open(req.Path)
		if err != nil {
			return nil, &fileError{fmt.Errorf("opening the report: %w", err)}
		}
		in = f
	}
	defer in.Close()
	report := bufio.NewReaderSize(in, 64*1024)
	gzipped := false
	if magic, err := report.Peek(2); err == nil && magic[0] == 0x1f && magic[1] == 0x8b {
		gzipped = true
	}

	// The multipart body is produced while it is sent: the report is never held in
	// memory. The file is the last part (the server authorizes the request from the
	// fields before it reads the file).
	pr, pw := io.Pipe()
	mw := multipart.NewWriter(pw)
	go func() {
		pw.CloseWithError(writeForm(mw, req, report, compress && !gzipped))
	}()

	httpReq, err := http.NewRequestWithContext(ctx, http.MethodPost, c.base.String()+"/api/v1/scans", pr)
	if err != nil {
		_ = pr.Close()
		return nil, err
	}
	httpReq.Header.Set("Content-Type", mw.FormDataContentType())
	var scan Scan
	raw, err := c.do(httpReq, &scan, hintImport)
	if err != nil {
		_ = pr.CloseWithError(err)
		return nil, err
	}
	scan.Raw = raw
	return &scan, nil
}

func writeForm(mw *multipart.Writer, req UploadRequest, report io.Reader, compress bool) error {
	fields := [][2]string{
		{"product", req.Product},
		{"format", req.Format},
		{"asset_type", req.AssetType},
		{"asset", req.Asset},
		{"version", req.Version},
		{"version_kind", req.VersionKind},
		{"close_missing", strconv.FormatBool(req.CloseMissing)},
	}
	for _, f := range fields {
		if f[1] == "" {
			continue
		}
		if err := mw.WriteField(f[0], f[1]); err != nil {
			return err
		}
	}
	if req.Codeowners != nil {
		part, err := mw.CreateFormFile("codeowners", "CODEOWNERS")
		if err != nil {
			return err
		}
		if _, err := part.Write(req.Codeowners); err != nil {
			return err
		}
	}
	name := "report"
	if compress {
		name += ".gz"
	}
	part, err := mw.CreateFormFile("file", name)
	if err != nil {
		return err
	}
	if compress {
		zw := gzip.NewWriter(part)
		if _, err := io.Copy(zw, report); err != nil {
			return &fileError{fmt.Errorf("reading the report: %w", err)}
		}
		if err := zw.Close(); err != nil {
			return err
		}
	} else if _, err := io.Copy(part, report); err != nil {
		return &fileError{fmt.Errorf("reading the report: %w", err)}
	}
	return mw.Close()
}

// GetScan returns a scan.
func (c *Client) GetScan(ctx context.Context, id int64) (*Scan, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.base.String()+"/api/v1/scans/"+strconv.FormatInt(id, 10), http.NoBody)
	if err != nil {
		return nil, err
	}
	var scan Scan
	raw, err := c.do(req, &scan, hintImport)
	if err != nil {
		return nil, err
	}
	scan.Raw = raw
	return &scan, nil
}

// maxResponse bounds the responses the CLI reads.
const maxResponse = 4 << 20

// Hints for 403 answers, by what the request needs.
const (
	hintImport = "the service account needs the service_account or service_account_reader role (scan.import) on the product"
	hintGate   = "the service account needs the service_account_reader role (finding.view) on the product"
)

// do sends an API request and decodes the JSON response into out; it returns the
// raw response. hint explains a 403 answer.
func (c *Client) do(req *http.Request, out any, hint string) ([]byte, error) {
	req.Header.Set("Authorization", "Bearer "+c.token)
	req.Header.Set("Accept", "application/json")
	req.Header.Set("User-Agent", "triagexctl/"+buildinfo.Get().Version)
	resp, err := c.http.Do(req)
	if err != nil {
		var fileErr *fileError
		if errors.As(err, &fileErr) {
			return nil, fileErr
		}
		return nil, fmt.Errorf("calling %s: %w", c.base.Host, err)
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxResponse))
	if err != nil {
		return nil, fmt.Errorf("reading the response: %w", err)
	}
	if resp.StatusCode >= 300 {
		apiErr := &APIError{Status: resp.StatusCode, hint: hint, retryAfter: parseRetryAfter(resp.Header.Get("Retry-After"))}
		if err := json.Unmarshal(body, apiErr); err != nil || apiErr.Title == "" {
			apiErr.Title = http.StatusText(resp.StatusCode)
		}
		return nil, apiErr
	}
	if err := json.Unmarshal(body, out); err != nil {
		return nil, fmt.Errorf("unexpected response from %s (is the URL a TriageX server?): %w", c.base.Host, err)
	}
	return body, nil
}

// GateResult is the part of the API's gate result that the CLI uses.
type GateResult struct {
	ScanID  int64            `json:"scan_id"`
	Version VersionRef       `json:"version"`
	Passed  bool             `json:"passed"`
	Rules   []GateRuleResult `json:"rules"`
	// Held is set when the scan's mitigations were held; held and discarded fail
	// the gate whatever the rules say.
	Held *ScanHeld `json:"held,omitempty"`
	// Baseline is set when an introduced rule was evaluated and the scan
	// has a single target.
	Baseline *GateBaseline `json:"baseline,omitempty"`
	// Targets are the versions the scan was applied to; Version is empty when there
	// are several.
	Targets []GateTarget `json:"targets"`
	// Raw is the complete response, printed with --output json.
	Raw json.RawMessage `json:"-"`
}

// GateTarget is a version a gated scan was applied to.
type GateTarget struct {
	Asset      AssetRef      `json:"asset"`
	Version    VersionRef    `json:"version"`
	Superseded bool          `json:"superseded"`
	Baseline   *GateBaseline `json:"baseline,omitempty"`
}

// VersionRef names a version.
type VersionRef struct {
	ID   int64  `json:"id"`
	Name string `json:"name"`
}

// GateBaseline is the version introduced rules compared with.
type GateBaseline struct {
	Version     VersionRef `json:"version"`
	Default     bool       `json:"default"`
	SameVersion bool       `json:"same_version"`
	Scanned     bool       `json:"scanned"`
	// UnscannedTools are the tools of the scan that never scanned the baseline.
	UnscannedTools []GateTool `json:"unscanned_tools"`
}

// GateTool is a tool of a report.
type GateTool struct {
	Format string `json:"format"`
	Tool   string `json:"tool"`
}

// ScanHeld is the hold of a scan's unusual mitigations.
type ScanHeld struct {
	Status string `json:"status"`
	Count  int    `json:"count"`
}

// Hold statuses that fail the quality gate.
const (
	heldPending   = "held"
	heldDiscarded = "discarded"
)

// GateRuleResult is the evaluation of one quality gate rule.
type GateRuleResult struct {
	Rule     string        `json:"rule"`
	Passed   bool          `json:"passed"`
	Count    int           `json:"count"`
	Findings []GateFinding `json:"findings"`
	// Intel is the KEV or EPSS data a kev or epss>= rule read.
	Intel *GateIntel `json:"intel,omitempty"`
	// RiskPending: some counted findings may still carry scores of before a change.
	RiskPending bool `json:"risk_pending"`
	// Strict: the rule passed on the server but fails by --strict for its warnings.
	Strict bool `json:"-"`
}

// GateIntel is the KEV or EPSS data a rule read.
type GateIntel struct {
	Kind     string `json:"kind"`
	Loaded   bool   `json:"loaded"`
	FileDate string `json:"file_date"`
	Stale    bool   `json:"stale"`
}

// noIntel reports whether the rule failed for want of KEV or EPSS data.
func (r *GateRuleResult) noIntel() bool { return r.Intel != nil && !r.Intel.Loaded }

// warnings returns what the rule's result rests on that may be wrong.
func (r *GateRuleResult) warnings() []string {
	var out []string
	if r.Intel != nil && r.Intel.Loaded && r.Intel.Stale {
		out = append(out, fmt.Sprintf("the %s data of %s is stale; the rule used it", intelName(r.Intel.Kind), dateOf(r.Intel.FileDate)))
	}
	if r.RiskPending {
		out = append(out, "the product's risk scores are being recomputed after a change; some findings may still carry earlier scores")
	}
	return out
}

// intelName names the data of a kind.
func intelName(kind string) string {
	if kind == "kev" {
		return "KEV"
	}
	return "EPSS"
}

// dateOf returns the date of an RFC 3339 time; anything else is not printed, because
// the text also goes into the Markdown job summary.
func dateOf(t string) string {
	if d, err := time.Parse(time.RFC3339, t); err == nil {
		return d.UTC().Format(time.DateOnly)
	}
	return "an unknown date"
}

// applyStrict fails the rules that passed with warnings (--strict).
func (res *GateResult) applyStrict() {
	for i := range res.Rules {
		r := &res.Rules[i]
		if r.Passed && len(r.warnings()) > 0 {
			r.Passed, r.Strict, res.Passed = false, true, false
		}
	}
}

// GateFinding is a finding that makes a rule fail.
type GateFinding struct {
	ID              int64  `json:"id"`
	Title           string `json:"title"`
	Severity        string `json:"severity"`
	VulnerabilityID string `json:"vulnerability_id"`
	Package         string `json:"package"`
}

// gateAttempts is the number of tries of a gate or remediation request that fails
// with a network error or a retryable status (they only read).
const gateAttempts = 3

// Gate evaluates quality gate rules against a processed scan.
func (c *Client) Gate(ctx context.Context, scanID int64, g gateRequest) (*GateResult, error) {
	q := url.Values{"rule": g.rules}
	if g.baseline != "" {
		q.Set("baseline", g.baseline)
	}
	var res GateResult
	raw, err := c.read(ctx, "/api/v1/scans/"+strconv.FormatInt(scanID, 10)+"/gate?"+q.Encode(), &res, hintGate)
	if err != nil {
		return nil, err
	}
	res.Raw = raw
	return &res, nil
}

// Remediation is the part of the API's remediation view that the CLI uses.
type Remediation struct {
	Groups []struct {
		Package          string         `json:"package"`
		InstalledVersion string         `json:"installed_version"`
		FixedVersions    []string       `json:"fixed_versions"`
		Findings         int            `json:"findings"`
		BySeverity       map[string]int `json:"by_severity"`
	} `json:"groups"`
}

// Remediation returns the remediation view of a version.
func (c *Client) Remediation(ctx context.Context, versionID int64) (*Remediation, error) {
	var res Remediation
	if _, err := c.read(ctx, "/api/v1/versions/"+strconv.FormatInt(versionID, 10)+"/remediation", &res, hintGate); err != nil {
		return nil, err
	}
	return &res, nil
}

// read sends a GET request to path (with its query) and decodes the answer into out;
// network errors and retryable statuses are retried (the request only reads).
func (c *Client) read(ctx context.Context, path string, out any, hint string) ([]byte, error) {
	for n := 1; ; n++ {
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.base.String()+path, http.NoBody)
		if err != nil {
			return nil, err
		}
		raw, err := c.do(req, out, hint)
		if err == nil {
			return raw, nil
		}
		var apiErr *APIError
		if n == gateAttempts || ctx.Err() != nil || (errors.As(err, &apiErr) && !apiErr.retryable()) {
			return nil, err
		}
		select {
		case <-ctx.Done():
			return nil, err
		case <-time.After(c.retryDelay(n, err)):
		}
	}
}

// FindingURL is the address of a finding in the web UI.
func (c *Client) FindingURL(id int64) string {
	return c.base.String() + "/findings/" + strconv.FormatInt(id, 10)
}
