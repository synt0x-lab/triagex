// Package intel keeps vulnerability intelligence: the CISA Known Exploited
// Vulnerabilities catalog (KEV) and the FIRST Exploit Prediction Scoring System
// (EPSS) scores. An Instance Admin or the operator loads the files; when enabled, a
// daily job downloads them from their fixed official addresses. Findings carry
// whether their CVE is in KEV and their EPSS band, so that the findings list filters
// and sorts by them; gate rules and dashboards use them too.
package intel

import (
	"bufio"
	"bytes"
	"compress/gzip"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"regexp"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"
)

// Kind is a kind of intelligence.
type Kind string

// Kinds.
const (
	KindKEV  Kind = "kev"
	KindEPSS Kind = "epss"
)

// Kinds lists the kinds.
var Kinds = []Kind{KindKEV, KindEPSS}

// Limits of the files. The real files are far below them (KEV: about 1,800 entries
// in 2 MB; EPSS: about 420,000 rows, 3 MB compressed and 17 MB plain, in 2026).
const (
	// MaxFileSize bounds a file as loaded (compressed or not).
	MaxFileSize = 64 << 20
	// maxPlainSize bounds a decompressed EPSS file.
	maxPlainSize = 256 << 20
	// MaxKEVEntries and MaxEPSSRows bound the entries of a file.
	MaxKEVEntries = 50_000
	MaxEPSSRows   = 2_000_000
)

// cvePattern is the KEV schema's pattern of a CVE ID.
var cvePattern = regexp.MustCompile(`^CVE-\d{4}-\d{4,19}$`)

// ValidCVE reports whether s is a CVE ID.
func ValidCVE(s string) bool { return cvePattern.MatchString(s) }

// FileError means a file is not what it claims to be; Line is 0 when the error is
// not about one line.
type FileError struct {
	Kind   Kind
	Line   int
	Reason string
}

func (e *FileError) Error() string {
	if e.Line > 0 {
		return fmt.Sprintf("intel: %s file, line %d: %s", e.Kind, e.Line, e.Reason)
	}
	return fmt.Sprintf("intel: %s file: %s", e.Kind, e.Reason)
}

// KEVEntry is a CVE in the KEV catalog.
type KEVEntry struct {
	CVE            string
	DateAdded      time.Time
	DueDate        time.Time // zero when the catalog has none
	Ransomware     bool
	Vendor         string
	Product        string
	Name           string
	RequiredAction string
}

// KEVFile is a parsed KEV catalog.
type KEVFile struct {
	Version  string    // catalogVersion
	Released time.Time // dateReleased
	Entries  []KEVEntry
}

// Column sizes of kev_entries.
const (
	kevTextSize   = 255
	kevActionSize = 1024
)

// ParseKEV parses the CISA KEV catalog in its JSON form
// (known_exploited_vulnerabilities.json): the four top-level fields are required,
// count must match the entries, every entry needs a valid CVE ID and date added, and
// no CVE may appear twice. Texts are cut to their columns.
func ParseKEV(data []byte) (*KEVFile, error) {
	fail := func(format string, args ...any) error {
		return &FileError{Kind: KindKEV, Reason: fmt.Sprintf(format, args...)}
	}
	if len(data) > MaxFileSize {
		return nil, fail("larger than %d MiB", MaxFileSize>>20)
	}
	var doc struct {
		CatalogVersion  *string `json:"catalogVersion"`
		DateReleased    *string `json:"dateReleased"`
		Count           *int    `json:"count"`
		Vulnerabilities []struct {
			CVEID                      string `json:"cveID"`
			VendorProject              string `json:"vendorProject"`
			Product                    string `json:"product"`
			VulnerabilityName          string `json:"vulnerabilityName"`
			DateAdded                  string `json:"dateAdded"`
			RequiredAction             string `json:"requiredAction"`
			DueDate                    string `json:"dueDate"`
			KnownRansomwareCampaignUse string `json:"knownRansomwareCampaignUse"`
		} `json:"vulnerabilities"`
	}
	if err := json.Unmarshal(data, &doc); err != nil {
		return nil, fail("not a KEV catalog in JSON: %s", jsonReason(err))
	}
	if doc.CatalogVersion == nil || doc.DateReleased == nil || doc.Count == nil || doc.Vulnerabilities == nil {
		return nil, fail("catalogVersion, dateReleased, count and vulnerabilities are required")
	}
	released, err := time.Parse(time.RFC3339Nano, *doc.DateReleased)
	if err != nil {
		return nil, fail("dateReleased %q is not a date and time", cut(*doc.DateReleased, 40))
	}
	if *doc.Count != len(doc.Vulnerabilities) {
		return nil, fail("count is %d but the catalog lists %d vulnerabilities: the file is incomplete", *doc.Count, len(doc.Vulnerabilities))
	}
	if len(doc.Vulnerabilities) == 0 || len(doc.Vulnerabilities) > MaxKEVEntries {
		return nil, fail("must list 1 to %d vulnerabilities", MaxKEVEntries)
	}
	out := &KEVFile{Version: cut(*doc.CatalogVersion, 64), Released: released.UTC(), Entries: make([]KEVEntry, 0, len(doc.Vulnerabilities))}
	seen := make(map[string]bool, len(doc.Vulnerabilities))
	for i := range doc.Vulnerabilities {
		v := &doc.Vulnerabilities[i]
		if !ValidCVE(v.CVEID) {
			return nil, fail("vulnerability %d: %q is not a CVE ID", i+1, cut(v.CVEID, 40))
		}
		if seen[v.CVEID] {
			return nil, fail("%s is listed twice", v.CVEID)
		}
		seen[v.CVEID] = true
		added, err := time.Parse(time.DateOnly, v.DateAdded)
		if err != nil {
			return nil, fail("%s: dateAdded %q is not a date", v.CVEID, cut(v.DateAdded, 40))
		}
		var due time.Time
		if v.DueDate != "" {
			if due, err = time.Parse(time.DateOnly, v.DueDate); err != nil {
				return nil, fail("%s: dueDate %q is not a date", v.CVEID, cut(v.DueDate, 40))
			}
		}
		out.Entries = append(out.Entries, KEVEntry{
			CVE: v.CVEID, DateAdded: added, DueDate: due,
			// The schema describes "Known" and "Unknown"; anything else is not known.
			Ransomware: strings.EqualFold(v.KnownRansomwareCampaignUse, "Known"),
			Vendor:     cut(v.VendorProject, kevTextSize), Product: cut(v.Product, kevTextSize),
			Name: cut(v.VulnerabilityName, kevTextSize), RequiredAction: cut(v.RequiredAction, kevActionSize),
		})
	}
	return out, nil
}

// jsonReason describes a JSON error without quoting the input.
func jsonReason(err error) string {
	var syntax *json.SyntaxError
	var typ *json.UnmarshalTypeError
	switch {
	case errors.As(err, &syntax):
		return fmt.Sprintf("invalid JSON at byte %d", syntax.Offset)
	case errors.As(err, &typ):
		return typ.Field + " has the wrong type"
	default:
		return "invalid JSON"
	}
}

// cut returns s as valid UTF-8 of at most n characters, without control characters.
func cut(s string, n int) string {
	s = strings.ToValidUTF8(s, "�")
	s = strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f {
			return ' '
		}
		return r
	}, s)
	s = strings.TrimSpace(s)
	if utf8.RuneCountInString(s) <= n {
		return s
	}
	return string([]rune(s)[:n])
}

// EPSSScore is the score of a CVE, in hundred-thousandths (the file has five
// decimals): 4753 is 0.04753.
type EPSSScore struct {
	CVE        string
	EPSS       int32
	Percentile int32
}

// EPSSFile is a parsed EPSS file.
type EPSSFile struct {
	Model     string    // model_version
	ScoreDate time.Time // score_date
	Scores    []EPSSScore
}

// EPSSScale is the denominator of EPSSScore values.
const EPSSScale = 100_000

// Band returns the EPSS band of a score, in hundredths: the score floored to 0.01
// below 0.1 and to 0.05 from 0.1 (0.04753 → 4, 0.27858 → 25). Findings are sorted
// and filtered by it, so that a daily file rewrites only the findings whose band
// changed.
func Band(epss int32) int32 {
	if epss < EPSSScale/10 {
		return epss / (EPSSScale / 100)
	}
	return epss / (EPSSScale / 20) * 5
}

// Bands are the bands, in hundredths: 0 to 10, then 15 to 100 by 5. A filter or
// gate rule names one of them: "EPSS at least 0.25" is exact on banded findings.
var Bands = func() []int32 {
	var out []int32
	for b := range int32(11) {
		out = append(out, b)
	}
	for b := int32(15); b <= 100; b += 5 {
		out = append(out, b)
	}
	return out
}()

// ParseBand parses a band such as "0.25" or "0.05"; it must be one of Bands.
func ParseBand(s string) (int32, bool) {
	// Plain decimals only: ParseFloat would also take "5e-1", "0x1p-1" and "NaN".
	if !bandPattern.MatchString(s) {
		return 0, false
	}
	f, err := strconv.ParseFloat(s, 64)
	if err != nil || f < 0 || f > 1 {
		return 0, false
	}
	b := int32(math.Round(f * 100))
	if math.Abs(f*100-float64(b)) > 1e-9 {
		return 0, false
	}
	for _, v := range Bands {
		if v == b {
			return b, true
		}
	}
	return 0, false
}

// bandPattern is the syntax of a band: 0 or 1 with up to two decimals.
var bandPattern = regexp.MustCompile(`^[01](\.\d{1,2})?$`)

// FormatBand formats a band in hundredths as a decimal ("0.25").
func FormatBand(b int32) string {
	return fmt.Sprintf("%d.%02d", b/100, b%100)
}

// FormatScore formats a score in hundred-thousandths as a decimal ("0.04753").
func FormatScore(v int32) string {
	return fmt.Sprintf("%d.%05d", v/EPSSScale, v%EPSSScale)
}

// gzipMagic starts a gzip stream.
var gzipMagic = []byte{0x1f, 0x8b}

// ParseEPSS parses an EPSS file as FIRST publishes it (epss_scores-YYYY-MM-DD.csv.gz),
// compressed or not: a comment line "#model_version:...,score_date:...", the header
// "cve,epss,percentile", and one row per CVE with scores from 0 to 1.
func ParseEPSS(data []byte) (*EPSSFile, error) {
	fail := func(line int, format string, args ...any) error {
		return &FileError{Kind: KindEPSS, Line: line, Reason: fmt.Sprintf(format, args...)}
	}
	if len(data) > MaxFileSize {
		return nil, fail(0, "larger than %d MiB", MaxFileSize>>20)
	}
	var r io.Reader = bytes.NewReader(data)
	if bytes.HasPrefix(data, gzipMagic) {
		zr, err := gzip.NewReader(r)
		if err != nil {
			return nil, fail(0, "not a valid gzip file")
		}
		defer func() { _ = zr.Close() }()
		r = io.LimitReader(zr, maxPlainSize+1)
	}
	counted := &countingReader{r: r}
	sc := bufio.NewScanner(counted)
	sc.Buffer(make([]byte, 0, 4096), 4096)
	out := &EPSSFile{}
	line := 0
	next := func() bool {
		line++
		return sc.Scan()
	}
	if !next() {
		return nil, epssReadError(sc.Err(), counted, fail(0, "empty file"))
	}
	first := strings.TrimPrefix(sc.Text(), "\ufeff")
	if !strings.HasPrefix(first, "#") {
		return nil, fail(1, "the first line must be the comment with model_version and score_date")
	}
	for field := range strings.SplitSeq(strings.TrimPrefix(first, "#"), ",") {
		k, v, _ := strings.Cut(field, ":")
		switch strings.TrimSpace(k) {
		case "model_version":
			out.Model = cut(v, 64)
		case "score_date":
			d, err := parseScoreDate(strings.TrimSpace(v))
			if err != nil {
				return nil, fail(1, "score_date %q is not a date", cut(v, 40))
			}
			out.ScoreDate = d
		}
	}
	if out.ScoreDate.IsZero() {
		return nil, fail(1, "the comment line has no score_date")
	}
	if !next() {
		return nil, epssReadError(sc.Err(), counted, fail(2, "the header line is missing"))
	}
	if h := strings.TrimSpace(sc.Text()); h != "cve,epss,percentile" {
		return nil, fail(2, "the header must be cve,epss,percentile")
	}
	seen := make(map[string]struct{}, 1<<19)
	for next() {
		text := strings.TrimSpace(sc.Text())
		if text == "" {
			continue
		}
		cve, rest, ok1 := strings.Cut(text, ",")
		e, p, ok2 := strings.Cut(rest, ",")
		if !ok1 || !ok2 {
			return nil, fail(line, "expected cve,epss,percentile")
		}
		if !ValidCVE(cve) {
			return nil, fail(line, "%q is not a CVE ID", cut(cve, 40))
		}
		if _, dup := seen[cve]; dup {
			return nil, fail(line, "%s is listed twice", cve)
		}
		seen[cve] = struct{}{}
		epss, ok := parseProbability(e)
		if !ok {
			return nil, fail(line, "epss %q is not a number from 0 to 1", cut(e, 20))
		}
		pct, ok := parseProbability(p)
		if !ok {
			return nil, fail(line, "percentile %q is not a number from 0 to 1", cut(p, 20))
		}
		if len(out.Scores) == MaxEPSSRows {
			return nil, fail(line, "more than %d rows", MaxEPSSRows)
		}
		out.Scores = append(out.Scores, EPSSScore{CVE: cve, EPSS: epss, Percentile: pct})
	}
	if err := epssReadError(sc.Err(), counted, nil); err != nil {
		return nil, err
	}
	if len(out.Scores) == 0 {
		return nil, fail(0, "no scores")
	}
	return out, nil
}

// epssReadError turns a read error into a FileError; without one it returns def.
func epssReadError(err error, counted *countingReader, def error) error {
	switch {
	case err == nil:
		return def
	case errors.Is(err, bufio.ErrTooLong):
		return &FileError{Kind: KindEPSS, Reason: "a line is longer than 4 KiB"}
	case counted.n > maxPlainSize:
		return &FileError{Kind: KindEPSS, Reason: fmt.Sprintf("larger than %d MiB uncompressed", maxPlainSize>>20)}
	default:
		return &FileError{Kind: KindEPSS, Reason: "the file cannot be read (truncated or corrupt)"}
	}
}

// countingReader counts the bytes read, to tell an oversized file from a corrupt one.
type countingReader struct {
	r io.Reader
	n int64
}

func (c *countingReader) Read(p []byte) (int, error) {
	n, err := c.r.Read(p)
	c.n += int64(n)
	if c.n > maxPlainSize {
		return n, errors.New("too large")
	}
	return n, err
}

// parseScoreDate accepts the forms FIRST has used: a time with zone
// ("2026-12-08T12:00:19Z", "2025-03-15T00:00:00+0000") or a date.
func parseScoreDate(s string) (time.Time, error) {
	for _, layout := range []string{time.RFC3339Nano, "2006-01-02T15:04:05-0700", time.DateOnly} {
		if t, err := time.Parse(layout, s); err == nil {
			return t.UTC(), nil
		}
	}
	return time.Time{}, errors.New("not a date")
}

// parseProbability parses a decimal from 0 to 1 in hundred-thousandths (the file has
// five decimals; more are rounded). Real files write the smallest scores with an
// exponent ("4e-05"); hexadecimal, infinities and NaN are refused.
func parseProbability(s string) (int32, bool) {
	s = strings.TrimSpace(s)
	if s == "" || len(s) > 20 || strings.Trim(s, "0123456789.eE+-") != "" {
		return 0, false
	}
	f, err := strconv.ParseFloat(s, 64)
	if err != nil || math.IsNaN(f) || f < 0 || f > 1 {
		return 0, false
	}
	return int32(math.Round(f * EPSSScale)), true
}
