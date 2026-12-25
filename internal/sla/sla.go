// Package sla holds the rules of SLA policies and due dates: the policy
// document and its validation, the days of the SLA of a finding and its SLA status.
// It has no storage; the finding package stores policies and due dates.
package sla

import (
	"bytes"
	"encoding/json"
	"fmt"
	"slices"
	"time"

	"github.com/synt0x-lab/triagex/internal/severity"
)

// SchemaVersion is the version of the policy document this package understands.
const SchemaVersion = 1

// Criticality is the business criticality of an asset (its own, or its product's when
// it inherits).
type Criticality string

// Criticalities.
const (
	CriticalityCritical Criticality = "critical"
	CriticalityHigh     Criticality = "high"
	CriticalityMedium   Criticality = "medium"
	CriticalityLow      Criticality = "low"
)

// Criticalities lists the criticalities, the columns of the matrix.
var Criticalities = []Criticality{CriticalityCritical, CriticalityHigh, CriticalityMedium, CriticalityLow}

// Levels are the rows of the matrix: the rated severities. Unknown severities get the
// assessment period instead.
var Levels = []severity.Level{severity.Critical, severity.High, severity.Medium, severity.Low, severity.Info}

// Bounds of the policy values.
const (
	MaxDays           = 3650
	MaxAssessmentDays = 365
	MaxGraceDays      = 365
	MaxWarningDays    = 90
)

// Policy is an SLA policy. A product policy replaces the instance policy as a whole.
type Policy struct {
	SchemaVersion int `json:"schema_version"`
	// Days per effective severity and criticality; nil: no SLA.
	Days map[severity.Level]map[Criticality]*int `json:"days"`
	// AssessmentDays is the SLA of findings of unknown severity: the time to
	// rate them. The regular SLA then counts from first seen, not from the rating.
	AssessmentDays int `json:"assessment_days"`
	// GraceDays follow the end of a risk acceptance.
	GraceDays int `json:"grace_days"`
	// WarningDays before the due date, a finding is due soon.
	WarningDays int `json:"warning_days"`
}

// Default returns the instance policy seeded by the migrations.
func Default() Policy {
	row := func(c, h, m, l int) map[Criticality]*int {
		return map[Criticality]*int{
			CriticalityCritical: &c, CriticalityHigh: &h, CriticalityMedium: &m, CriticalityLow: &l,
		}
	}
	return Policy{
		SchemaVersion: SchemaVersion,
		Days: map[severity.Level]map[Criticality]*int{
			severity.Critical: row(7, 15, 30, 30),
			severity.High:     row(15, 30, 60, 90),
			severity.Medium:   row(30, 90, 90, 180),
			severity.Low:      row(90, 180, 180, 365),
			severity.Info: {
				CriticalityCritical: nil, CriticalityHigh: nil, CriticalityMedium: nil, CriticalityLow: nil,
			},
		},
		AssessmentDays: 7,
		GraceDays:      7,
		WarningDays:    7,
	}
}

// ValidationError reports an invalid policy; Field is the path below the document.
type ValidationError struct {
	Field  string
	Reason string
}

func (e *ValidationError) Error() string { return "sla: " + e.Field + " " + e.Reason }

// Parse decodes and validates a policy document. Unknown fields are errors.
func Parse(raw []byte) (Policy, error) {
	var p Policy
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&p); err != nil {
		return Policy{}, &ValidationError{Field: "document", Reason: "is not an SLA policy document: " + err.Error()}
	}
	if dec.More() {
		return Policy{}, &ValidationError{Field: "document", Reason: "has trailing data"}
	}
	if err := p.Validate(); err != nil {
		return Policy{}, err
	}
	return p, nil
}

// Validate checks a policy; every cell of the matrix must be present (a number or
// null), so that a forgotten cell is not silently "no SLA".
func (p *Policy) Validate() error {
	invalid := func(field, reason string) error {
		return &ValidationError{Field: "document." + field, Reason: reason}
	}
	if p.SchemaVersion != SchemaVersion {
		return invalid("schema_version", fmt.Sprintf("must be %d", SchemaVersion))
	}
	for l, row := range p.Days {
		if !slices.Contains(Levels, l) {
			return invalid("days", fmt.Sprintf("has an unknown severity %q", l))
		}
		for c := range row {
			if !slices.Contains(Criticalities, c) {
				return invalid("days."+string(l), fmt.Sprintf("has an unknown criticality %q", c))
			}
		}
	}
	for _, l := range Levels {
		row, ok := p.Days[l]
		if !ok {
			return invalid("days."+string(l), "is required")
		}
		for _, c := range Criticalities {
			d, ok := row[c]
			field := "days." + string(l) + "." + string(c)
			switch {
			case !ok:
				return invalid(field, "is required: a number of days or null (no SLA)")
			case d != nil && (*d < 1 || *d > MaxDays):
				return invalid(field, fmt.Sprintf("must be 1 to %d days or null", MaxDays))
			}
		}
	}
	switch {
	case p.AssessmentDays < 1 || p.AssessmentDays > MaxAssessmentDays:
		return invalid("assessment_days", fmt.Sprintf("must be 1 to %d", MaxAssessmentDays))
	case p.GraceDays < 0 || p.GraceDays > MaxGraceDays:
		return invalid("grace_days", fmt.Sprintf("must be 0 to %d", MaxGraceDays))
	case p.WarningDays < 0 || p.WarningDays > MaxWarningDays:
		return invalid("warning_days", fmt.Sprintf("must be 0 to %d", MaxWarningDays))
	}
	return nil
}

// DaysFor returns the days of the SLA of a finding with the effective severity and
// criticality; false: no SLA.
func (p *Policy) DaysFor(level severity.Level, c Criticality) (int, bool) {
	if level == severity.Unknown {
		return p.AssessmentDays, true
	}
	d := p.Days[level][c]
	if d == nil {
		return 0, false
	}
	return *d, true
}

// Matrix returns the days of every severity (unknown included) and criticality as a
// JSON object keyed "<severity>/<criticality>", without the cells that have no SLA.
// SQL statements look the days of findings up in it (JSON_EXTRACT), so that one
// statement sets the days of findings of different severities and assets.
func (p *Policy) Matrix() []byte {
	m := make(map[string]int, (len(Levels)+1)*len(Criticalities))
	for _, l := range append(slices.Clone(Levels), severity.Unknown) {
		for _, c := range Criticalities {
			if d, ok := p.DaysFor(l, c); ok {
				m[string(l)+"/"+string(c)] = d
			}
		}
	}
	out, err := json.Marshal(m)
	if err != nil { // a map of strings to ints always encodes
		panic(err)
	}
	return out
}

// GraceUntil returns the end of the grace period after a risk acceptance ended at
// end: the later of the current grace end and end + graceDays.
func GraceUntil(current *time.Time, end time.Time, graceDays int) time.Time {
	until := end.AddDate(0, 0, graceDays)
	if current != nil && current.After(until) {
		return *current
	}
	return until
}

// Due returns the due date of a finding first seen at firstSeen with an SLA of days
// and an optional grace period end. It matches the generated column
// findings.sla_due_at.
func Due(firstSeen time.Time, days int, graceUntil *time.Time) time.Time {
	due := firstSeen.AddDate(0, 0, days)
	if graceUntil != nil && graceUntil.After(due) {
		return *graceUntil
	}
	return due
}

// Status is the SLA status of a finding at a point in time.
type Status string

// Statuses.
const (
	// StatusOverdue: active and the due date has passed.
	StatusOverdue Status = "overdue"
	// StatusDueSoon: active and due within the warning period.
	StatusDueSoon Status = "due_soon"
	// StatusOnTrack: active and due later.
	StatusOnTrack Status = "on_track"
	// StatusNone: not active on a counted version, or no SLA.
	StatusNone Status = "none"
)

// Statuses lists all statuses.
var Statuses = []Status{StatusOverdue, StatusDueSoon, StatusOnTrack, StatusNone}

// Valid reports whether s is a known status.
func (s Status) Valid() bool { return slices.Contains(Statuses, s) }

// StatusAt returns the SLA status of a finding with the due date (nil: no SLA) and
// warning days, active on counted versions or not, at now. A finding is overdue from
// its due date on.
func StatusAt(due *time.Time, warningDays int, counted bool, now time.Time) Status {
	switch {
	case due == nil || !counted:
		return StatusNone
	case !now.Before(*due):
		return StatusOverdue
	case now.AddDate(0, 0, warningDays).After(*due):
		return StatusDueSoon
	default:
		return StatusOnTrack
	}
}
