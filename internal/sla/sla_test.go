package sla_test

import (
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/synt0x-lab/triagex/internal/severity"
	"github.com/synt0x-lab/triagex/internal/sla"
)

func TestDefaultIsValid(t *testing.T) {
	p := sla.Default()
	if err := p.Validate(); err != nil {
		t.Fatal(err)
	}
	// The document round-trips through Parse (the migration seeds the same JSON).
	raw, err := json.Marshal(p)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := sla.Parse(raw); err != nil {
		t.Fatalf("Parse(%s): %v", raw, err)
	}
}

func TestDaysFor(t *testing.T) {
	p := sla.Default()
	for _, tc := range []struct {
		level severity.Level
		crit  sla.Criticality
		want  int
		ok    bool
	}{
		{severity.Critical, sla.CriticalityCritical, 7, true},
		{severity.High, sla.CriticalityHigh, 30, true},
		{severity.Medium, sla.CriticalityLow, 180, true},
		{severity.Low, sla.CriticalityLow, 365, true},
		{severity.Info, sla.CriticalityCritical, 0, false},
		// Unknown severities get the assessment period, whatever the criticality.
		{severity.Unknown, sla.CriticalityLow, 7, true},
	} {
		got, ok := p.DaysFor(tc.level, tc.crit)
		if got != tc.want || ok != tc.ok {
			t.Errorf("DaysFor(%s, %s) = %d, %v; want %d, %v", tc.level, tc.crit, got, ok, tc.want, tc.ok)
		}
	}
}

func TestMatrix(t *testing.T) {
	var m map[string]int
	p := sla.Default()
	if err := json.Unmarshal(p.Matrix(), &m); err != nil {
		t.Fatal(err)
	}
	// 4 rated severities and unknown with 4 criticalities; info has no SLA.
	if len(m) != 20 {
		t.Errorf("matrix has %d cells, want 20: %v", len(m), m)
	}
	if m["critical/high"] != 15 || m["unknown/medium"] != 7 {
		t.Errorf("matrix = %v", m)
	}
	if _, ok := m["info/critical"]; ok {
		t.Error("info has a cell")
	}
}

func TestValidate(t *testing.T) {
	for name, tc := range map[string]struct {
		edit  func(p *sla.Policy)
		field string
	}{
		"schema":         {func(p *sla.Policy) { p.SchemaVersion = 2 }, "document.schema_version"},
		"missing row":    {func(p *sla.Policy) { delete(p.Days, severity.Low) }, "document.days.low"},
		"missing cell":   {func(p *sla.Policy) { delete(p.Days[severity.High], sla.CriticalityMedium) }, "document.days.high.medium"},
		"zero days":      {func(p *sla.Policy) { zero := 0; p.Days[severity.High][sla.CriticalityHigh] = &zero }, "document.days.high.high"},
		"too many days":  {func(p *sla.Policy) { d := 3651; p.Days[severity.Low][sla.CriticalityLow] = &d }, "document.days.low.low"},
		"unknown row":    {func(p *sla.Policy) { p.Days[severity.Unknown] = p.Days[severity.High] }, "document.days"},
		"unknown column": {func(p *sla.Policy) { d := 1; p.Days[severity.High]["inherit"] = &d }, "document.days.high"},
		"assessment":     {func(p *sla.Policy) { p.AssessmentDays = 0 }, "document.assessment_days"},
		"negative grace": {func(p *sla.Policy) { p.GraceDays = -1 }, "document.grace_days"},
		"long warning":   {func(p *sla.Policy) { p.WarningDays = 91 }, "document.warning_days"},
	} {
		t.Run(name, func(t *testing.T) {
			p := sla.Default()
			tc.edit(&p)
			var ve *sla.ValidationError
			if err := p.Validate(); !errors.As(err, &ve) || ve.Field != tc.field {
				t.Errorf("Validate() = %v, want an error on %s", err, tc.field)
			}
		})
	}
	// Bounds are allowed.
	p := sla.Default()
	one, most := 1, sla.MaxDays
	p.Days[severity.Critical][sla.CriticalityCritical] = &one
	p.Days[severity.Info][sla.CriticalityLow] = &most
	p.GraceDays, p.WarningDays, p.AssessmentDays = 0, 0, sla.MaxAssessmentDays
	if err := p.Validate(); err != nil {
		t.Error(err)
	}
}

func TestParseRejectsUnknownFields(t *testing.T) {
	raw, err := json.Marshal(sla.Default())
	if err != nil {
		t.Fatal(err)
	}
	withExtra := strings.Replace(string(raw), `"grace_days"`, `"grace_period":1,"grace_days"`, 1)
	if _, err := sla.Parse([]byte(withExtra)); err == nil {
		t.Error("unknown field accepted")
	}
	if _, err := sla.Parse(append(raw, []byte(" {}")...)); err == nil {
		t.Error("trailing data accepted")
	}
}

func TestDueAndGrace(t *testing.T) {
	first := time.Date(2026, 1, 10, 12, 0, 0, 0, time.UTC)
	if got := sla.Due(first, 30, nil); !got.Equal(first.AddDate(0, 0, 30)) {
		t.Errorf("Due = %v", got)
	}
	// A grace period ending before the regular due date does not move it.
	early := first.AddDate(0, 0, 10)
	if got := sla.Due(first, 30, &early); !got.Equal(first.AddDate(0, 0, 30)) {
		t.Errorf("Due with an early grace = %v", got)
	}
	// One ending later does.
	late := first.AddDate(0, 0, 100)
	if got := sla.Due(first, 30, &late); !got.Equal(late) {
		t.Errorf("Due with a late grace = %v", got)
	}

	end := first.AddDate(0, 0, 50)
	if got := sla.GraceUntil(nil, end, 7); !got.Equal(end.AddDate(0, 0, 7)) {
		t.Errorf("GraceUntil = %v", got)
	}
	// A longer grace period that is still running is kept.
	longer := end.AddDate(0, 0, 20)
	if got := sla.GraceUntil(&longer, end, 7); !got.Equal(longer) {
		t.Errorf("GraceUntil keeping a longer one = %v", got)
	}
}

func TestStatusAt(t *testing.T) {
	now := time.Date(2026, 11, 30, 12, 0, 0, 0, time.UTC)
	at := func(d time.Duration) *time.Time { t := now.Add(d); return &t }
	day := 24 * time.Hour
	for _, tc := range []struct {
		name    string
		due     *time.Time
		counted bool
		want    sla.Status
	}{
		{"no SLA", nil, true, sla.StatusNone},
		{"not counted", at(-day), false, sla.StatusNone},
		{"past", at(-day), true, sla.StatusOverdue},
		{"due now", at(0), true, sla.StatusOverdue},
		{"within the warning period", at(6 * day), true, sla.StatusDueSoon},
		{"at the end of the warning period", at(7 * day), true, sla.StatusOnTrack},
		{"later", at(30 * day), true, sla.StatusOnTrack},
	} {
		if got := sla.StatusAt(tc.due, 7, tc.counted, now); got != tc.want {
			t.Errorf("%s: StatusAt = %s, want %s", tc.name, got, tc.want)
		}
	}
	// Without a warning period nothing is due soon.
	if got := sla.StatusAt(at(time.Hour), 0, true, now); got != sla.StatusOnTrack {
		t.Errorf("without warning period: %s", got)
	}
}
