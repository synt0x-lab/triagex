package finding

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/synt0x-lab/triagex/internal/finding/db"
	"github.com/synt0x-lab/triagex/internal/importer/parser"
	"github.com/synt0x-lab/triagex/internal/risk"
	"github.com/synt0x-lab/triagex/internal/severity"
)

// Limits of the content of manual findings and drafts.
const (
	// MaxManualTitle bounds the title (characters, as findings.title).
	MaxManualTitle = 512
	// MaxMarkdown bounds the description and the remediation (bytes of UTF-8).
	MaxMarkdown = 64 << 10
	// MaxReferences bounds the references; MaxReferenceLength one reference (bytes).
	MaxReferences      = 20
	MaxReferenceLength = 2048
	// MaxCWEs bounds the CWE numbers.
	MaxCWEs = 20
	// maxCWE is above every CWE number assigned so far (about 1,500).
	maxCWE = 99_999
)

// Event types of manual findings.
const (
	// EventManualEdited: the content of a manual finding was changed; details list
	// the changed fields and the previous title and severity.
	EventManualEdited EventType = "manual_edited"
	// EventRetested: a retest of a manual finding in a version; details carry the
	// version, the result and the note. The mitigation or reopening it caused is an
	// occurrence event of its manual scan.
	EventRetested EventType = "retested"
)

// ManualKinds are the kinds a manual finding can have: license findings come from
// the license policy only.
var ManualKinds = []parser.Kind{
	parser.KindVulnerability, parser.KindWeakness, parser.KindMisconfiguration, parser.KindSecret,
}

// ManualSeverities are the severities a person chooses for a manual finding without
// a CVSS vector: unknown is what scanners say when they do not rate.
var ManualSeverities = []severity.Level{
	severity.Critical, severity.High, severity.Medium, severity.Low, severity.Info,
}

// ManualContent is what a person writes about a manual finding or a draft.
type ManualContent struct {
	Kind        parser.Kind
	Title       string
	Description string
	Remediation string
	References  []string
	CWEs        []int
	// CVSSVector is scored by the server (severity.ScoreVector); without it,
	// Severity is required.
	CVSSVector string
	Severity   severity.Level
}

// Rated is validated content with its severity: from the CVSS score when there is a
// vector, else the one chosen.
type Rated struct {
	ManualContent
	// CVSS is nil without a vector; its vector is canonical.
	CVSS           *severity.CVSS
	SeveritySource severity.Source
}

// Validate normalizes and checks the content (ValidationError with the API's field
// names). Text is trimmed, references and CWEs are deduplicated and sorted.
func (c ManualContent) Validate() (Rated, error) {
	r := Rated{ManualContent: c}
	if !slices.Contains(ManualKinds, c.Kind) {
		return Rated{}, &ValidationError{Field: "kind", Reason: "must be vulnerability, weakness, misconfiguration or secret"}
	}
	r.Title = strings.TrimSpace(c.Title)
	switch {
	case r.Title == "":
		return Rated{}, &ValidationError{Field: "title", Reason: "is required"}
	case !utf8.ValidString(r.Title) || strings.ContainsFunc(r.Title, unicode.IsControl):
		return Rated{}, &ValidationError{Field: "title", Reason: "must be text on one line"}
	case utf8.RuneCountInString(r.Title) > MaxManualTitle:
		return Rated{}, &ValidationError{Field: "title", Reason: fmt.Sprintf("must have at most %d characters", MaxManualTitle)}
	}
	var err error
	if r.Description, err = Markdown("description", c.Description); err != nil {
		return Rated{}, err
	}
	if r.Remediation, err = Markdown("remediation", c.Remediation); err != nil {
		return Rated{}, err
	}
	if r.References, err = references(c.References); err != nil {
		return Rated{}, err
	}
	if r.CWEs, err = cwes(c.CWEs); err != nil {
		return Rated{}, err
	}
	r.CVSSVector = strings.TrimSpace(c.CVSSVector)
	if r.CVSSVector == "" {
		if !slices.Contains(ManualSeverities, c.Severity) {
			return Rated{}, &ValidationError{Field: "severity", Reason: "must be critical, high, medium, low or info without a CVSS vector"}
		}
		r.SeveritySource = severity.SourceParser
		return r, nil
	}
	score, err := severity.ScoreVector(r.CVSSVector)
	if err != nil {
		var ve *severity.VectorError
		if errors.As(err, &ve) {
			return Rated{}, &ValidationError{Field: "cvss_vector", Reason: ve.Reason}
		}
		return Rated{}, err
	}
	level, _ := severity.FromCVSS(score.Score)
	if c.Severity != "" && c.Severity != level {
		return Rated{}, &ValidationError{Field: "severity", Reason: "follows the CVSS score (" + string(level) + "); leave it empty"}
	}
	r.CVSS, r.CVSSVector, r.Severity, r.SeveritySource = &score, score.Vector, level, severity.SourceCVSS
	return r, nil
}

// Markdown checks a Markdown text of field: UTF-8 without NUL, at most MaxMarkdown
// bytes. Line endings are normalized to LF and the text is trimmed; it is otherwise
// kept as written (clients render it without raw HTML).
func Markdown(field, s string) (string, error) {
	s = strings.TrimSpace(strings.ReplaceAll(s, "\r\n", "\n"))
	switch {
	case !utf8.ValidString(s) || strings.ContainsRune(s, 0):
		return "", &ValidationError{Field: field, Reason: "must be UTF-8 text"}
	case len(s) > MaxMarkdown:
		return "", &ValidationError{Field: field, Reason: fmt.Sprintf("must have at most %d bytes", MaxMarkdown)}
	}
	return s, nil
}

// references checks the references: absolute http(s) URLs with a host.
func references(in []string) ([]string, error) {
	out := make([]string, 0, len(in))
	for _, ref := range in {
		ref = strings.TrimSpace(ref)
		if ref == "" {
			continue
		}
		u, err := url.Parse(ref)
		switch {
		case len(ref) > MaxReferenceLength:
			return nil, &ValidationError{Field: "references", Reason: fmt.Sprintf("must have at most %d bytes each", MaxReferenceLength)}
		case err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" || u.User != nil ||
			strings.ContainsFunc(ref, unicode.IsSpace):
			return nil, &ValidationError{Field: "references", Reason: "must be http or https URLs"}
		}
		out = append(out, ref)
	}
	slices.Sort(out)
	out = slices.Compact(out)
	if len(out) > MaxReferences {
		return nil, &ValidationError{Field: "references", Reason: fmt.Sprintf("must have at most %d references", MaxReferences)}
	}
	return out, nil
}

func cwes(in []int) ([]int, error) {
	out := slices.Clone(in)
	slices.Sort(out)
	out = slices.Compact(out)
	if len(out) > MaxCWEs {
		return nil, &ValidationError{Field: "cwes", Reason: fmt.Sprintf("must have at most %d CWEs", MaxCWEs)}
	}
	if len(out) > 0 && (out[0] < 1 || out[len(out)-1] > maxCWE) {
		return nil, &ValidationError{Field: "cwes", Reason: "must be CWE numbers"}
	}
	if out == nil {
		out = []int{}
	}
	return out, nil
}

// ManualFinding is the finding a manual scan reports for validated content: tool
// "manual", the finding's identity as its tool fingerprint (random, kept in
// manual_findings), so that a retest reports the same source again.
func ManualFinding(r *Rated, identity string) parser.Finding {
	return parser.Finding{
		Tool: parser.ToolManual, Kind: r.Kind, Title: r.Title,
		Description: r.Description, Remediation: r.Remediation, References: r.References, CWEs: r.CWEs,
		CVSS: r.CVSS, Severity: r.Severity, SeveritySource: r.SeveritySource,
		Identity: parser.Identity{ToolFingerprint: identity},
	}
}

// ManualSource is the current source of a manual finding, locked for a change.
type ManualSource struct {
	ID        int64
	ProductID int64
	AssetID   int64
	Content   Rated
}

// Finding is the finding a retest reports again: the source unchanged.
func (m *ManualSource) Finding(identity string) parser.Finding {
	return ManualFinding(&m.Content, identity)
}

// LockManual locks a manual finding (its findings row first, the lock order of
// triage) and reads its source in tx. It is ErrNotFound for other findings.
// The caller has authorized the change.
func LockManual(ctx context.Context, tx *sql.Tx, findingID int64) (ManualSource, error) {
	q := db.New(tx)
	locked, err := q.LockFindings(ctx, []int64{findingID})
	if err != nil {
		return ManualSource{}, fmt.Errorf("finding: locking finding %d: %w", findingID, err)
	}
	if len(locked) == 0 {
		return ManualSource{}, ErrNotFound
	}
	row, err := q.GetManualSource(ctx, findingID)
	if errors.Is(err, sql.ErrNoRows) {
		return ManualSource{}, ErrNotFound
	}
	if err != nil {
		return ManualSource{}, fmt.Errorf("finding: reading the source of finding %d: %w", findingID, err)
	}
	var d Details
	if err := json.Unmarshal(row.Details, &d); err != nil {
		return ManualSource{}, fmt.Errorf("finding: decoding the source of finding %d: %w", findingID, err)
	}
	m := ManualSource{ID: row.ID, ProductID: row.ProductID, AssetID: row.AssetID, Content: Rated{
		ManualContent: ManualContent{
			Kind: parser.Kind(row.Kind), Title: row.Title, Description: d.Description, Remediation: d.Remediation,
			References: d.References, CWEs: d.CWEs, CVSSVector: row.CvssVector, Severity: severity.Level(row.Severity),
		},
		SeveritySource: severity.Source(row.SeveritySource),
	}}
	if row.CvssVector != "" {
		score, err := strconv.ParseFloat(row.CvssScore.String, 64)
		if err != nil {
			return ManualSource{}, fmt.Errorf("finding: reading the CVSS score of finding %d: %w", findingID, err)
		}
		m.Content.CVSS = &severity.CVSS{Version: row.CvssVersion, Vector: row.CvssVector, Score: score}
	}
	return m, nil
}

// EditManual changes the content of a manual finding locked with LockManual, in tx:
// its source and the finding's title and severity, then its SLA and risk score,
// and records EventManualEdited by actorID. The kind is part of
// the finding's identity and does not change (ValidationError). It returns the
// changed fields, none when nothing changed (no event is recorded then).
func (s *Service) EditManual(ctx context.Context, tx *sql.Tx, findingID int64, m *ManualSource, next *Rated, actorID int64) ([]string, error) {
	prev := &m.Content
	if next.Kind != prev.Kind {
		return nil, &ValidationError{Field: "kind", Reason: "cannot change after publication"}
	}
	var changed []string
	add := func(field string, differs bool) {
		if differs {
			changed = append(changed, field)
		}
	}
	add("title", next.Title != prev.Title)
	add("description", next.Description != prev.Description)
	add("remediation", next.Remediation != prev.Remediation)
	add("references", !slices.Equal(next.References, prev.References))
	add("cwes", !slices.Equal(next.CWEs, prev.CWEs))
	add("cvss_vector", next.CVSSVector != prev.CVSSVector)
	add("severity", next.Severity != prev.Severity)
	if len(changed) == 0 {
		return nil, nil
	}
	details, err := json.Marshal(Details{
		Description: next.Description, Remediation: next.Remediation, References: next.References, CWEs: next.CWEs,
	})
	if err != nil {
		return nil, fmt.Errorf("finding: encoding details: %w", err)
	}
	var cvssVersion string
	var cvssScore sql.NullString // DECIMAL(3, 1)
	if next.CVSS != nil {
		cvssVersion = next.CVSS.Version
		cvssScore = sql.NullString{String: strconv.FormatFloat(next.CVSS.Score, 'f', 1, 64), Valid: true}
	}
	q := db.New(tx)
	if _, err := q.UpdateManualSourceContent(ctx, db.UpdateManualSourceContentParams{
		Kind: string(next.Kind), Title: next.Title, Severity: string(next.Severity), SeveritySource: string(next.SeveritySource),
		CvssVersion: cvssVersion, CvssVector: next.CVSSVector, CvssScore: cvssScore, Details: details, ID: m.ID,
	}); err != nil {
		return nil, fmt.Errorf("finding: changing the source of finding %d: %w", findingID, err)
	}
	if _, err := q.UpdateManualFindingContent(ctx, db.UpdateManualFindingContentParams{
		Kind: string(next.Kind), Title: next.Title, Severity: string(next.Severity), SeveritySource: string(next.SeveritySource),
		ID: findingID,
	}); err != nil {
		return nil, fmt.Errorf("finding: changing finding %d: %w", findingID, err)
	}
	if next.Severity != prev.Severity {
		policy, err := slaPolicyOf(ctx, q, m.ProductID)
		if err != nil {
			return nil, err
		}
		if err := setSLADays(ctx, q, m.ProductID, &policy, []int64{findingID}); err != nil {
			return nil, err
		}
		if err := risk.Rescore(ctx, tx, []int64{findingID}); err != nil {
			return nil, err
		}
	}
	event := map[string]any{"fields": changed}
	if next.Title != prev.Title {
		event["previous_title"] = prev.Title
	}
	if next.Severity != prev.Severity {
		event["previous_severity"], event["severity"] = prev.Severity, next.Severity
	}
	if err := insertEvent(ctx, q, findingID, actorID, EventManualEdited, event, s.now()); err != nil {
		return nil, err
	}
	m.Content = *next
	return changed, recordChange(ctx, q, m.ProductID)
}

// RecordRetest records EventRetested of a manual finding in tx.
func (s *Service) RecordRetest(ctx context.Context, tx *sql.Tx, findingID, versionID, actorID int64, result, note string, at time.Time) error {
	details := map[string]any{"version_id": versionID, "result": result}
	if note != "" {
		details["note"] = note
	}
	return insertEvent(ctx, db.New(tx), findingID, actorID, EventRetested, details, at)
}
