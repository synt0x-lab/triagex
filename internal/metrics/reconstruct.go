package metrics

import (
	"slices"
	"time"
)

// Reconstruction of past days ("Reconstruction and the backfill"). States
// at the end of a day (active, overdue) come from the open periods of the occurrences
// that would make a finding counted active while open: triage new or confirmed on a
// version that counts (nothing above it archived), both as of today. Flows come from the times on the findings.

const day = 24 * time.Hour

// dayRange is a run of consecutive UTC days, [From, From + N days).
type dayRange struct {
	From time.Time
	N    int
}

// end returns the end of the range: the start of the day after the last.
func (r dayRange) end() time.Time { return r.From.Add(time.Duration(r.N) * day) }

// index returns the day of t, or -1 outside the range.
func (r dayRange) index(t time.Time) int {
	if t.Before(r.From) || !t.Before(r.end()) {
		return -1
	}
	return int(t.Sub(r.From) / day)
}

// firstEndAfter returns the first day whose end (the next midnight) is after t,
// clamped to [0, N]. The state at the end of a day is the state just before the next
// midnight: what happens at midnight belongs to the next day.
func (r dayRange) firstEndAfter(t time.Time) int {
	d := t.Sub(r.From)
	k := d / day
	if d < 0 && d%day != 0 {
		k-- // floor
	}
	return int(min(max(k, 0), time.Duration(r.N)))
}

// dayCounts are the numbers of one day per effective severity.
type dayCounts struct {
	Active, Overdue, New, Mitigated, Remediated, RemediatedLate Counts
	// TTR holds the remediation histograms, per severity index.
	TTR [len(Counts{})]Histogram
}

// occurrenceSpan is an occurrence whose open periods count its finding as active.
type occurrenceSpan struct {
	FindingID, VersionID int64
	FirstSeen            time.Time
	// Mitigated is the current detection status; MitigatedAt its time.
	Mitigated   bool
	MitigatedAt time.Time
	// Severity is the finding's effective severity index in Counts; Due its due date
	// (zero: none).
	Severity int
	Due      time.Time
}

// occurrenceEvent is a mitigation or reopening of an occurrence.
type occurrenceEvent struct {
	FindingID, VersionID int64
	Reopened             bool
	At                   time.Time
}

// interval is [From, To); a zero To is open-ended.
type interval struct {
	From, To time.Time
}

// openIntervals returns the periods in which an occurrence was open: from first seen,
// closed by each mitigation and opened again by each reopening (events in order).
// Occurrences without events (scripts/seed writes none) close at their
// mitigation time.
func openIntervals(o *occurrenceSpan, events []occurrenceEvent) []interval {
	var out []interval
	start, open := o.FirstSeen, true
	for _, e := range events {
		switch {
		case !e.Reopened && open:
			if e.At.After(start) {
				out = append(out, interval{From: start, To: e.At})
			}
			open = false
		case e.Reopened && !open:
			start, open = e.At, true
		}
	}
	if open {
		if o.Mitigated {
			// Mitigated without a recorded event: close at the stored time.
			if o.MitigatedAt.After(start) {
				out = append(out, interval{From: start, To: o.MitigatedAt})
			}
		} else {
			out = append(out, interval{From: start})
		}
	}
	return out
}

// merge returns the union of intervals, sorted.
func merge(in []interval) []interval {
	slices.SortFunc(in, func(a, b interval) int { return a.From.Compare(b.From) })
	var out []interval
	for _, iv := range in {
		if n := len(out); n > 0 {
			last := &out[n-1]
			if last.To.IsZero() || !iv.From.After(last.To) {
				if !last.To.IsZero() && (iv.To.IsZero() || iv.To.After(last.To)) {
					last.To = iv.To
				}
				continue
			}
		}
		out = append(out, iv)
	}
	return out
}

// states counts, for every day of r, the findings active at the end of the day and,
// of those, the ones overdue then (due before the next midnight). spans must be ordered by finding and version, events
// by finding, version and time.
func states(r dayRange, spans []occurrenceSpan, events []occurrenceEvent) (active, overdue []Counts) {
	activeDiff := make([]Counts, r.N+1)
	overdueDiff := make([]Counts, r.N+1)
	// An interval counts on the days whose end lies in (From, To]: opened at
	// midnight, it counts from that day on; closed at midnight, still on the day before.
	mark := func(diff []Counts, sev int, iv interval) {
		from := r.firstEndAfter(iv.From)
		to := r.N
		if !iv.To.IsZero() {
			to = r.firstEndAfter(iv.To)
		}
		if from < to {
			diff[from][sev]++
			diff[to][sev]--
		}
	}

	ev := 0
	for i := 0; i < len(spans); {
		// The occurrences of one finding.
		j := i
		var ivs []interval
		for ; j < len(spans) && spans[j].FindingID == spans[i].FindingID; j++ {
			o := &spans[j]
			// Skip events of earlier occurrences that are not counted (not in spans).
			for ev < len(events) && (events[ev].FindingID < o.FindingID ||
				events[ev].FindingID == o.FindingID && events[ev].VersionID < o.VersionID) {
				ev++
			}
			k := ev
			for k < len(events) && events[k].FindingID == o.FindingID && events[k].VersionID == o.VersionID {
				k++
			}
			ivs = append(ivs, openIntervals(o, events[ev:k])...)
			ev = k
		}
		f := &spans[i]
		for _, iv := range merge(ivs) {
			mark(activeDiff, f.Severity, iv)
			if !f.Due.IsZero() {
				if iv.From.Before(f.Due) {
					iv.From = f.Due
				}
				if iv.To.IsZero() || iv.From.Before(iv.To) {
					mark(overdueDiff, f.Severity, iv)
				}
			}
		}
		i = j
	}

	active = make([]Counts, r.N)
	overdue = make([]Counts, r.N)
	var a, o Counts
	for k := range r.N {
		a.add(&activeDiff[k])
		o.add(&overdueDiff[k])
		active[k], overdue[k] = a, o
	}
	return active, overdue
}

// mitigation is a finding whose last open occurrence was mitigated.
type mitigation struct {
	Severity    int
	FirstSeen   time.Time
	MitigatedAt time.Time
	// Due is the due date (zero: none); InScope is false for false positives, not
	// applicable findings and duplicates.
	Due     time.Time
	InScope bool
}

// addMitigation counts a mitigation into its day: every mitigation as mitigated,
// those in SLA scope (a due date, not closed by triage) as remediated with their time
// to remediate, late ones also as remediated late.
func addMitigation(days []dayCounts, r dayRange, m *mitigation) {
	k := r.index(m.MitigatedAt)
	if k < 0 {
		return
	}
	d := &days[k]
	d.Mitigated[m.Severity]++
	if !m.InScope || m.Due.IsZero() {
		return
	}
	d.Remediated[m.Severity]++
	if m.MitigatedAt.After(m.Due) {
		d.RemediatedLate[m.Severity]++
	}
	d.TTR[m.Severity][bucketOf(m.MitigatedAt.Sub(m.FirstSeen))]++
}
