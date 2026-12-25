package v1

import (
	"bufio"
	"context"
	"encoding/csv"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"mime"
	"net/http"
	"reflect"
	"strconv"
	"strings"
	"time"

	"github.com/danielgtaylor/huma/v2"

	"github.com/synt0x-lab/triagex/internal/finding"
	"github.com/synt0x-lab/triagex/internal/httpapi/middleware"
)

// ExportConfig configures the export of the findings list.
type ExportConfig struct {
	// Timeout bounds one export from the request to the last row (export.timeout);
	// the write deadline is extended to it. 0 means five minutes.
	Timeout time.Duration
	// PublicURL is the base of the links to findings (server.public_url); without it
	// the link column stays empty.
	PublicURL string
}

// ExportFindingsInput is the request of the export-findings operation.
type ExportFindingsInput struct {
	FindingFilters
	// Not "format": that is the filter by report format.
	Output string `query:"output" required:"true" enum:"csv,json" doc:"File format: csv (RFC 4180, UTF-8 with a byte order mark) or json (an array of findings)"`
	Sort   string `query:"sort" enum:"risk,-risk,severity,-severity,first_seen,-first_seen,last_seen,-last_seen,id,-id,due,-due,epss,-epss" doc:"As for the list. Default: -risk"`
}

// ExportedFinding is a finding of a JSON export: the list's item with the columns of
// the detail page an export needs.
type ExportedFinding struct {
	Finding
	Link              string           `json:"link,omitempty" doc:"The finding in the web UI; absent when server.public_url is not set"`
	Version           *ExportedVersion `json:"version,omitempty" doc:"The listed version (version_id filter)"`
	Tools             []string         `json:"tools" nullable:"false" doc:"Tools that report the finding (at most 20)"`
	InstalledVersions []string         `json:"installed_versions" nullable:"false" doc:"Installed versions named by the sources that still report the finding, in the listed version or in any version (at most 20)"`
	MitigatedAt       *time.Time       `json:"mitigated_at,omitempty" doc:"When the finding was last mitigated, while open nowhere; with version_id, when it was mitigated in the version"`
}

// ExportedVersion is the version a JSON export lists.
type ExportedVersion struct {
	ID   int64  `json:"id"`
	Name string `json:"name" example:"main"`
}

// exportColumns are the columns of a CSV export, in order.
var exportColumns = []string{
	"id", "link", "title", "severity", "kind", "triage_state", "status", "sla_status", "sla_due_at", "fix_state",
	"product", "asset", "version", "tools", "rule_id", "vulnerability_id", "package", "installed_versions",
	"first_seen_at", "last_seen_at", "mitigated_at", "assignee",
	// Vulnerability intelligence, after the columns of earlier versions.
	"kev", "epss", "epss_percentile",
	// Risk score.
	"risk", "priority",
}

// defaultExportTimeout applies when ExportConfig.Timeout is 0 (tests).
const defaultExportTimeout = 5 * time.Minute

func registerExport(api huma.API, svc *finding.Service, cfg ExportConfig) {
	if cfg.Timeout <= 0 {
		cfg.Timeout = defaultExportTimeout
	}
	base := strings.TrimRight(cfg.PublicURL, "/")
	items := &huma.Schema{
		Type:  huma.TypeArray,
		Items: api.OpenAPI().Components.Schemas.Schema(reflect.TypeFor[ExportedFinding](), true, ""),
	}

	huma.Register(api, huma.Operation{
		OperationID: "export-findings",
		Method:      http.MethodGet,
		Path:        "/findings/export",
		Summary:     "Export findings",
		Description: "Returns the findings that match the list's filters as a file, in the list's sort: only findings of products where the caller holds finding.export (403 without it anywhere). The rows are counted first: more than export.max_rows answer 422 with reason export_too_large. One export per person and three per server run at once (429 export_busy with Retry-After). Every export is audited (finding.export) with its format, filters and number of rows before the first row is sent. CSV cells that a spreadsheet would read as a formula start with an apostrophe. An error while sending aborts the response, so a file is never silently cut short.",
		Tags:        []string{"Findings"},
		Errors:      []int{http.StatusForbidden, http.StatusUnprocessableEntity, http.StatusTooManyRequests, http.StatusServiceUnavailable},
		Responses: map[string]*huma.Response{
			"200": {
				Description: "The export file (Content-Disposition: attachment)",
				Content: map[string]*huma.MediaType{
					"text/csv":         {Schema: &huma.Schema{Type: huma.TypeString, Format: "binary"}},
					"application/json": {Schema: items},
				},
			},
		},
	}, func(ctx context.Context, in *ExportFindingsInput) (*huma.StreamResponse, error) {
		sort, err := finding.ParseSort(in.Sort)
		if err != nil {
			return nil, exportError(err)
		}
		opts := finding.ExportOptions{ListOptions: in.options(), Format: finding.ExportFormat(in.Output)}
		opts.Sort = sort
		exp, err := svc.Export(ctx, opts)
		if err != nil {
			return nil, exportError(err)
		}
		return &huma.StreamResponse{Body: func(hctx huma.Context) {
			defer exp.Close()
			ctx, cancel := context.WithTimeout(ctx, cfg.Timeout)
			defer cancel()
			if err := middleware.ExtendDeadlines(ctx, cfg.Timeout); err != nil {
				slog.WarnContext(ctx, "extending export deadline failed", "error", err)
			}
			name := "triagex-findings-" + time.Now().UTC().Format("20060102T150405Z") + "." + in.Output
			contentType := "application/json"
			if opts.Format == finding.ExportCSV {
				contentType = "text/csv; charset=utf-8"
			}
			hctx.SetHeader("Content-Type", contentType)
			hctx.SetHeader("Content-Disposition", mime.FormatMediaType("attachment", map[string]string{"filename": name}))
			hctx.SetStatus(http.StatusOK)

			w := newExportWriter(hctx.BodyWriter(), opts.Format, base)
			if err := streamExport(ctx, exp, w); err != nil {
				// The status is sent: abort the response, so that the client sees a failed
				// download rather than a file that ends early.
				slog.ErrorContext(ctx, "export failed", "rows", exp.Rows(), "error", err)
				panic(http.ErrAbortHandler)
			}
		}}, nil
	})
}

// exportError maps an error of starting an export.
func exportError(err error) error {
	var tl *finding.ExportTooLargeError
	switch {
	case errors.As(err, &tl):
		return huma.Error422UnprocessableEntity(
			"The export has more than "+strconv.Itoa(tl.MaxRows)+" findings; narrow the filters.",
			&huma.ErrorDetail{Message: finding.ReasonExportTooLarge, Location: "query", Value: map[string]any{
				"reason": finding.ReasonExportTooLarge, "max_rows": tl.MaxRows,
			}},
		)
	case errors.Is(err, finding.ErrExportBusy):
		return tooManyRequests("An export of yours is still running, or the server runs as many as it allows; try again in a moment.",
			finding.ReasonExportBusy, 5*time.Second)
	default:
		return findingError(err)
	}
}

// streamExport writes every batch of exp to w.
func streamExport(ctx context.Context, exp *finding.Export, w *exportWriter) error {
	if err := w.begin(); err != nil {
		return err
	}
	for {
		batch, err := exp.Next(ctx)
		if err != nil {
			return err
		}
		if len(batch) == 0 {
			return w.end()
		}
		for i := range batch {
			if err := w.row(&batch[i]); err != nil {
				return err
			}
		}
		if err := w.flush(); err != nil {
			return err
		}
	}
}

// exportWriter writes the rows of an export as CSV or as a JSON array, buffered and
// flushed to the client after every batch.
type exportWriter struct {
	format finding.ExportFormat
	base   string
	out    io.Writer
	buf    *bufio.Writer
	csv    *csv.Writer
	rows   int
	record []string
}

func newExportWriter(out io.Writer, format finding.ExportFormat, base string) *exportWriter {
	w := &exportWriter{format: format, base: base, out: out, buf: bufio.NewWriterSize(out, 64<<10)}
	if format == finding.ExportCSV {
		w.csv = csv.NewWriter(w.buf)
		w.record = make([]string, len(exportColumns))
	}
	return w
}

// utf8BOM lets spreadsheet programs read a CSV file as UTF-8.
const utf8BOM = "\ufeff"

func (w *exportWriter) begin() error {
	if w.format == finding.ExportJSON {
		_, err := w.buf.WriteString("[")
		return err
	}
	if _, err := w.buf.WriteString(utf8BOM); err != nil {
		return err
	}
	return w.csv.Write(exportColumns)
}

func (w *exportWriter) end() error {
	if w.format == finding.ExportJSON {
		if _, err := w.buf.WriteString("]\n"); err != nil {
			return err
		}
	}
	return w.flush()
}

func (w *exportWriter) row(r *finding.ExportRow) error {
	w.rows++
	if w.format == finding.ExportJSON {
		b, err := json.Marshal(exportedFindingOut(r, w.base))
		if err != nil {
			return err
		}
		if w.rows > 1 {
			if err := w.buf.WriteByte(','); err != nil {
				return err
			}
		}
		_, err = w.buf.Write(b)
		return err
	}
	f := &r.Finding
	assignee := ""
	if f.Assignee != nil {
		assignee = f.Assignee.Username
	}
	slaDue := ""
	if !f.SLA.DueAt.IsZero() {
		slaDue = csvTime(f.SLA.DueAt)
	}
	mitigated := ""
	if !r.MitigatedAt.IsZero() {
		mitigated = csvTime(r.MitigatedAt)
	}
	epss, percentile := "", ""
	if f.EPSS != nil {
		epss, percentile = f.EPSS.Score, f.EPSS.Percentile
	}
	score, priority := "", ""
	if f.Risk != nil {
		score, priority = strconv.Itoa(f.Risk.Score), f.Risk.Priority.String()
	}
	values := []string{
		strconv.FormatInt(f.ID, 10), findingLink(w.base, f.ID), f.Title, string(f.Severity), string(f.Kind),
		string(f.TriageState), string(f.Status), string(f.SLA.Status), slaDue, string(f.FixState),
		f.Product.Name, f.Asset.Name, r.Version.Name, strings.Join(r.Tools, ", "), f.RuleID, f.VulnerabilityID,
		f.Package, strings.Join(r.InstalledVersions, ", "), csvTime(f.FirstSeenAt), csvTime(f.LastSeenAt),
		mitigated, assignee, strconv.FormatBool(f.KEV), epss, percentile, score, priority,
	}
	for i, v := range values {
		w.record[i] = csvCell(v)
	}
	return w.csv.Write(w.record)
}

// flush sends the buffered rows to the client.
func (w *exportWriter) flush() error {
	if w.csv != nil {
		w.csv.Flush()
		if err := w.csv.Error(); err != nil {
			return err
		}
	}
	if err := w.buf.Flush(); err != nil {
		return err
	}
	// Through wrapping middleware writers; writers without flushing (tests) send at the end.
	if rw, ok := w.out.(http.ResponseWriter); ok {
		if err := http.NewResponseController(rw).Flush(); err != nil && !errors.Is(err, http.ErrNotSupported) {
			return err
		}
	}
	return nil
}

// csvCell neutralizes a cell that a spreadsheet would evaluate as a formula (OWASP
// CSV injection): it starts with an apostrophe, which the spreadsheet shows as text.
func csvCell(v string) string {
	if v != "" && strings.ContainsRune("=+-@\t\r", rune(v[0])) {
		return "'" + v
	}
	return v
}

func csvTime(t time.Time) string {
	return t.UTC().Format(time.RFC3339)
}

// findingLink is the finding's page in the web UI, or "" without a public URL.
func findingLink(base string, id int64) string {
	if base == "" {
		return ""
	}
	return base + "/findings/" + strconv.FormatInt(id, 10)
}

func exportedFindingOut(r *finding.ExportRow, base string) ExportedFinding {
	out := ExportedFinding{
		Finding: findingOut(&r.Finding), Link: findingLink(base, r.ID),
		Tools: r.Tools, InstalledVersions: r.InstalledVersions,
	}
	if out.Tools == nil {
		out.Tools = []string{}
	}
	if out.InstalledVersions == nil {
		out.InstalledVersions = []string{}
	}
	if r.Version.ID != 0 {
		out.Version = &ExportedVersion{ID: r.Version.ID, Name: r.Version.Name}
	}
	if !r.MitigatedAt.IsZero() {
		t := r.MitigatedAt
		out.MitigatedAt = &t
	}
	return out
}
