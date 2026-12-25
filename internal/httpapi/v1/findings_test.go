package v1

import (
	"maps"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/synt0x-lab/triagex/internal/catalog"
	"github.com/synt0x-lab/triagex/internal/finding"
	"github.com/synt0x-lab/triagex/internal/importer"
	"github.com/synt0x-lab/triagex/internal/importer/parser"
	"github.com/synt0x-lab/triagex/internal/severity"
	"github.com/synt0x-lab/triagex/internal/sla"
)

// TestSavedFilterParams keeps the parameters that saved filters accept in sync with
// the filters of the list operation and their bounds.
func TestSavedFilterParams(t *testing.T) {
	t.Parallel()
	want := map[string]int{}
	for _, f := range reflect.VisibleFields(reflect.TypeFor[ListFindingsInput]()) {
		name, _, _ := strings.Cut(f.Tag.Get("query"), ",")
		if name == "" || name == "limit" || name == "cursor" {
			continue
		}
		want[name] = 1
		if m := f.Tag.Get("maxItems"); m != "" {
			n, err := strconv.Atoi(m)
			if err != nil {
				t.Fatalf("%s: maxItems %q", name, m)
			}
			want[name] = n
		}
	}
	if got := finding.ListQueryParams(); !maps.Equal(got, want) {
		t.Errorf("saved filter parameters = %v, want %v", got, want)
	}
}

// TestFindingEnumTags keeps the enum tags of the finding types in sync with the
// domain packages.
func TestFindingEnumTags(t *testing.T) {
	t.Parallel()
	levels := names(severity.Levels)
	kinds := names(parser.Kinds)
	statuses := names(finding.Statuses)
	formats := names(importer.ScanFormats())
	sources := names(severity.Sources)
	triage := names(finding.TriageStates)
	decided := slices.DeleteFunc(slices.Clone(triage), func(s string) bool { return s == string(finding.TriageNew) })
	body := func(v any) any { return reflect.New(reflect.TypeOf(v).Elem()).Elem().FieldByName("Body").Interface() }
	var sorts []string
	for _, k := range finding.SortKeys {
		sorts = append(sorts, string(k), "-"+string(k))
	}
	tests := []struct {
		typ   any
		field string
		want  []string
	}{
		{Finding{}, "Kind", kinds},
		{Finding{}, "Severity", levels},
		{Finding{}, "Status", statuses},
		{Finding{}, "SeveritySource", append(slices.Clone(sources), string(finding.SeveritySourceOverride))},
		{Finding{}, "TriageState", triage},
		{FindingDetail{}, "ResolvedSeverity", levels},
		{FindingDetail{}, "ResolvedSeveritySource", sources},
		{FindingDetail{}, "AllowedActions", names(finding.Actions)},
		{FindingSeverityOverride{}, "Severity", levels},
		{FindingDecision{}, "State", decided},
		{FindingDecision{}, "VersionScope", names(finding.VersionScopes)},
		{FindingOccurrence{}, "TriageState", triage},
		{FindingEvent{}, "Type", names(finding.EventTypes)},
		{ListFindingsInput{}, "Triage", append(slices.Clone(triage), "active")},
		{body(&DecideInput{}), "State", decided},
		{body(&DecideInput{}), "VersionScope", names(finding.VersionScopes)},
		{body(&SeverityOverrideInput{}), "Severity", levels},
		{FindingSource{}, "Kind", kinds},
		{FindingSource{}, "Severity", levels},
		{FindingSource{}, "Format", formats},
		{FindingScan{}, "Format", formats},
		{FindingScan{}, "Status", names(importer.Statuses)},
		{FindingOccurrence{}, "Status", statuses},
		{FindingVersion{}, "State", names(catalog.VersionStates)},
		{ListFindingsInput{}, "Status", statuses},
		{ListFindingsInput{}, "Severities", levels},
		{ListFindingsInput{}, "Kinds", kinds},
		{ListFindingsInput{}, "Formats", formats},
		{ListFindingsInput{}, "Sort", sorts},
		{ListFindingsInput{}, "SLA", names(sla.Statuses)},
		{FindingSLA{}, "Status", names(sla.Statuses)},
		{FindingGroup{}, "Kind", kinds},
		{FindingGroup{}, "Severity", levels},
	}
	for _, tt := range tests {
		typ := reflect.TypeOf(tt.typ)
		f, ok := typ.FieldByName(tt.field)
		if !ok {
			t.Fatalf("%s has no field %s", typ, tt.field)
		}
		got := strings.Split(f.Tag.Get("enum"), ",")
		slices.Sort(got)
		want := slices.Sorted(slices.Values(tt.want))
		if !slices.Equal(got, want) {
			t.Errorf("%s.%s enum = %v, want %v", typ, tt.field, got, want)
		}
	}
}
