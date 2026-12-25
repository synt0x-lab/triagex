package v1

import (
	"encoding/json"
	"net/http"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/danielgtaylor/huma/v2/humatest"

	"github.com/synt0x-lab/triagex/internal/assessment"
	"github.com/synt0x-lab/triagex/internal/finding"
	"github.com/synt0x-lab/triagex/internal/manual"
	"github.com/synt0x-lab/triagex/internal/severity"
)

// TestManualEnumTags checks that the enums of manual findings and assessments
// match the values of the services.
func TestManualEnumTags(t *testing.T) {
	kinds := names(finding.ManualKinds)
	severities := names(finding.ManualSeverities)
	results := []string{manual.ResultFixed, manual.ResultPresent}
	tests := []struct {
		typ   any
		field string
		want  []string
	}{
		{ManualContent{}, "Kind", kinds},
		{ManualContent{}, "Severity", severities},
		{RatedContent{}, "Kind", kinds},
		{RatedContent{}, "Severity", severities},
		{RatedContent{}, "SeveritySource", []string{string(severity.SourceParser), string(severity.SourceCVSS)}},
		{Retest{}, "Result", results},
		{bodyOf(RetestInput{}), "Result", results},
		{Assessment{}, "Type", names(assessment.Types)},
		{Assessment{}, "Status", names(assessment.Statuses)},
		{AssessmentBody{}, "Type", names(assessment.Types)},
		{AssessmentBody{}, "Status", names(assessment.Statuses)},
		{AssessmentSummary{}, "Status", names(assessment.Statuses)},
		{ListAssessmentsInput{}, "Status", names(assessment.Statuses)},
		{AssessmentFinding{}, "Kind", kinds},
		{DraftSummary{}, "Kind", kinds},
		{DraftSummary{}, "Severity", severities},
	}
	for _, tt := range tests {
		typ, ok := tt.typ.(reflect.Type)
		if !ok {
			typ = reflect.TypeOf(tt.typ)
		}
		f, ok := typ.FieldByName(tt.field)
		if !ok {
			t.Fatalf("%s has no field %s", typ, tt.field)
		}
		if got := strings.Split(f.Tag.Get("enum"), ","); !slices.Equal(got, tt.want) {
			t.Errorf("%s.%s enum = %v, want %v", typ, tt.field, got, tt.want)
		}
	}
}

// bodyOf returns the type of an input's anonymous Body.
func bodyOf(input any) reflect.Type {
	f, _ := reflect.TypeOf(input).FieldByName("Body")
	return f.Type
}

// TestScoreCVSS checks the scoring endpoint and its target: less than
// 5 ms per request.
func TestScoreCVSS(t *testing.T) {
	// The requests are not logged: the timing loop sends hundreds.
	_, api := humatest.New(quiet{t})
	registerManual(api, nil)
	tests := []struct {
		vector string
		score  float64
		level  string
	}{
		{"CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", 9.8, "critical"},
		{"CVSS:3.1/AV:L/AC:H/PR:H/UI:R/S:U/C:L/I:N/A:N", 1.8, "low"},
		{"CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N", 9.3, "critical"},
	}
	for _, tt := range tests {
		resp := api.Post("/cvss/score", map[string]string{"vector": tt.vector})
		if resp.Code != http.StatusOK {
			t.Fatalf("%s: %d %s", tt.vector, resp.Code, resp.Body)
		}
		var out struct {
			Score    float64 `json:"score"`
			Severity string  `json:"severity"`
		}
		if err := json.Unmarshal(resp.Body.Bytes(), &out); err != nil {
			t.Fatal(err)
		}
		if out.Score != tt.score || out.Severity != tt.level {
			t.Errorf("%s: %v %s, want %v %s", tt.vector, out.Score, out.Severity, tt.score, tt.level)
		}
	}
	if resp := api.Post("/cvss/score", map[string]string{"vector": "CVSS:3.1/AV:N/E:P"}); resp.Code != http.StatusUnprocessableEntity {
		t.Errorf("invalid vector: %d", resp.Code)
	}

	const n = 200
	start := time.Now()
	for i := range n {
		if resp := api.Post("/cvss/score", map[string]string{"vector": tests[i%len(tests)].vector}); resp.Code != http.StatusOK {
			t.Fatalf("%d", resp.Code)
		}
	}
	per := time.Since(start) / n
	t.Logf("%v per request", per)
	if per > 5*time.Millisecond {
		t.Errorf("scoring took %v per request, want < 5ms", per)
	}
}

// quiet is a test that does not log the requests of humatest.
type quiet struct{ *testing.T }

func (quiet) Log(...any)          {}
func (quiet) Logf(string, ...any) {}
