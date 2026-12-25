package v1

import (
	"bytes"
	"encoding/csv"
	"encoding/json"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/synt0x-lab/triagex/internal/finding"
	"github.com/synt0x-lab/triagex/internal/importer/parser"
	"github.com/synt0x-lab/triagex/internal/severity"
	"github.com/synt0x-lab/triagex/internal/sla"
)

func TestCSVCell(t *testing.T) {
	t.Parallel()
	tests := map[string]string{
		"":                        "",
		"SQL injection":           "SQL injection",
		"=HYPERLINK(\"x\",\"y\")": "'=HYPERLINK(\"x\",\"y\")",
		"+1":                      "'+1",
		"-2+3":                    "'-2+3",
		"@SUM(A1)":                "'@SUM(A1)",
		"\tcmd":                   "'\tcmd",
		"\rcmd":                   "'\rcmd",
		"a=b":                     "a=b",
		"pkg:npm/lodash":          "pkg:npm/lodash",
	}
	for in, want := range tests {
		if got := csvCell(in); got != want {
			t.Errorf("csvCell(%q) = %q, want %q", in, got, want)
		}
	}
}

// TestExportInputMatchesList keeps the export's filters those of the list: an export
// of what the list shows must accept every filter the list does.
func TestExportInputMatchesList(t *testing.T) {
	t.Parallel()
	params := func(typ reflect.Type) map[string]string {
		out := map[string]string{}
		for _, f := range reflect.VisibleFields(typ) {
			if q := f.Tag.Get("query"); q != "" {
				name, _, _ := strings.Cut(q, ",")
				out[name] = f.Tag.Get("enum") + "|" + f.Tag.Get("maxItems")
			}
		}
		return out
	}
	list, export := params(reflect.TypeFor[ListFindingsInput]()), params(reflect.TypeFor[ExportFindingsInput]())
	delete(list, "limit")
	delete(list, "cursor")
	if export["output"] == "" {
		t.Error("the export has no output parameter")
	}
	delete(export, "output")
	if !reflect.DeepEqual(list, export) {
		t.Errorf("export parameters differ from the list's:\nlist   %v\nexport %v", list, export)
	}
}

func exportRow() finding.ExportRow {
	due := time.Date(2026, 12, 20, 0, 0, 0, 0, time.UTC)
	return finding.ExportRow{
		Finding: finding.Finding{
			ID: 42, Title: "=cmd|' /C calc'!A0", Severity: severity.High, Kind: parser.KindVulnerability,
			TriageState: finding.TriageConfirmed, Status: finding.StatusOpen, FixState: parser.FixAvailable,
			KEV: true, EPSS: &finding.EPSS{Score: "0.94358", Percentile: "0.99962"},
			Risk:    &finding.Risk{Score: 87, Priority: 1},
			Product: finding.ProductRef{ID: 1, Name: "Shop, \"web\""}, Asset: finding.AssetRef{ID: 2, Name: "api"},
			RuleID: "CVE-2024-1", VulnerabilityID: "CVE-2024-1", Package: "pkg:npm/lodash",
			FirstSeenAt: time.Date(2026, 12, 1, 8, 0, 0, 0, time.UTC), LastSeenAt: time.Date(2026, 12, 5, 8, 0, 0, 0, time.UTC),
			SLA:      finding.SLA{Status: sla.StatusOnTrack, DueAt: due, Days: 30},
			Assignee: &finding.UserRef{ID: 7, Username: "alice"},
		},
		Version:           finding.VersionRef{ID: 3, Name: "main"},
		Tools:             []string{"Grype", "Trivy"},
		InstalledVersions: []string{"4.17.15"},
	}
}

func TestExportWriterCSV(t *testing.T) {
	t.Parallel()
	var out bytes.Buffer
	w := newExportWriter(&out, finding.ExportCSV, "https://triagex.example.com")
	r := exportRow()
	if err := w.begin(); err != nil {
		t.Fatal(err)
	}
	if err := w.row(&r); err != nil {
		t.Fatal(err)
	}
	if err := w.end(); err != nil {
		t.Fatal(err)
	}
	body, ok := strings.CutPrefix(out.String(), "\ufeff")
	if !ok {
		t.Fatalf("no byte order mark: %q", out.String())
	}
	records, err := csv.NewReader(strings.NewReader(body)).ReadAll()
	if err != nil {
		t.Fatalf("not RFC 4180: %v\n%s", err, body)
	}
	if len(records) != 2 || !reflect.DeepEqual(records[0], exportColumns) {
		t.Fatalf("records = %q", records)
	}
	got := map[string]string{}
	for i, c := range exportColumns {
		got[c] = records[1][i]
	}
	want := map[string]string{
		"id": "42", "link": "https://triagex.example.com/findings/42", "title": "'=cmd|' /C calc'!A0",
		"severity": "high", "kind": "vulnerability", "triage_state": "confirmed", "status": "open",
		"sla_status": "on_track", "sla_due_at": "2026-12-20T00:00:00Z", "fix_state": "available",
		"product": "Shop, \"web\"", "asset": "api", "version": "main", "tools": "Grype, Trivy",
		"rule_id": "CVE-2024-1", "vulnerability_id": "CVE-2024-1", "package": "pkg:npm/lodash",
		"installed_versions": "4.17.15", "first_seen_at": "2026-12-01T08:00:00Z",
		"last_seen_at": "2026-12-05T08:00:00Z", "mitigated_at": "", "assignee": "alice",
		"kev": "true", "epss": "0.94358", "epss_percentile": "0.99962", "risk": "87", "priority": "p1",
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("row =\n%v\nwant\n%v", got, want)
	}
	if !strings.HasSuffix(body, "\r\n") && !strings.HasSuffix(body, "\n") {
		t.Errorf("the file does not end with a line break: %q", body)
	}
}

func TestExportWriterJSON(t *testing.T) {
	t.Parallel()
	for _, n := range []int{0, 1, 3} {
		var out bytes.Buffer
		w := newExportWriter(&out, finding.ExportJSON, "")
		if err := w.begin(); err != nil {
			t.Fatal(err)
		}
		for i := range n {
			r := exportRow()
			r.ID = int64(i + 1)
			if i == 1 {
				r.Tools, r.InstalledVersions, r.Version = nil, nil, finding.VersionRef{}
				r.MitigatedAt = time.Date(2026, 12, 4, 0, 0, 0, 0, time.UTC)
			}
			if err := w.row(&r); err != nil {
				t.Fatal(err)
			}
		}
		if err := w.end(); err != nil {
			t.Fatal(err)
		}
		var items []map[string]any
		if err := json.Unmarshal(out.Bytes(), &items); err != nil {
			t.Fatalf("%d rows: not a JSON array: %v\n%s", n, err, out.String())
		}
		if len(items) != n {
			t.Fatalf("%d rows: got %d items", n, len(items))
		}
		if n < 3 {
			continue
		}
		// The list's item schema, plus the export's columns.
		first, second := items[0], items[1]
		if first["title"] != "=cmd|' /C calc'!A0" {
			t.Errorf("JSON changed the title: %v", first["title"])
		}
		if _, ok := first["link"]; ok {
			t.Error("a link without a public URL")
		}
		if v, _ := first["version"].(map[string]any); v["name"] != "main" {
			t.Errorf("version = %v", first["version"])
		}
		if tools, _ := second["tools"].([]any); tools == nil || len(tools) != 0 {
			t.Errorf("tools without tools = %#v, want []", second["tools"])
		}
		if second["mitigated_at"] != "2026-12-04T00:00:00Z" || second["version"] != nil {
			t.Errorf("second item = %v", second)
		}
		if deadline, _ := first["sla"].(map[string]any); deadline["status"] != "on_track" {
			t.Errorf("sla = %v", first["sla"])
		}
	}
}
