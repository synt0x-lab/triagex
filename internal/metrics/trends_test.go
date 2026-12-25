package metrics

import (
	"testing"
	"time"
)

func TestBucketOf(t *testing.T) {
	t.Parallel()
	tests := []struct {
		d    time.Duration
		want int
	}{
		{-time.Hour, 0},
		{0, 0},
		{23 * time.Hour, 0},
		{day, 1},                     // [1, 2)
		{7*day - time.Nanosecond, 4}, // [5, 7)
		{7 * day, 5},                 // [7, 10): exactly the SLA of a critical finding is the next bucket
		{30 * day, 9},
		{729 * day, 17},
		{730 * day, 18},
		{5000 * day, 18},
	}
	for _, tt := range tests {
		if got := bucketOf(tt.d); got != tt.want {
			t.Errorf("bucketOf(%v) = %d, want %d", tt.d, got, tt.want)
		}
	}
	r := BucketRanges()
	if len(r) != Buckets || r[0] != (BucketRange{0, 1}) || r[5] != (BucketRange{7, 10}) || r[Buckets-1] != (BucketRange{From: 730}) {
		t.Errorf("BucketRanges() = %v", r)
	}
}

func TestPercentile(t *testing.T) {
	t.Parallel()
	var h Histogram
	if _, ok := h.Percentile(0.5); ok {
		t.Error("empty histogram has a median")
	}
	// Ten findings: 4 in bucket 2, 5 in bucket 6, 1 in bucket 12.
	h[2], h[6], h[12] = 4, 5, 1
	for _, tt := range []struct {
		p    float64
		want int
	}{{0.4, 2}, {0.41, 6}, {0.5, 6}, {0.9, 6}, {0.91, 12}, {1, 12}} {
		if got, _ := h.Percentile(tt.p); got != tt.want {
			t.Errorf("Percentile(%v) = %d, want %d", tt.p, got, tt.want)
		}
	}
	var one Histogram
	one[3] = 1
	if got, _ := one.Percentile(0.9); got != 3 {
		t.Errorf("single finding: p90 in bucket %d", got)
	}
}

var day0 = time.Date(2026, 3, 1, 0, 0, 0, 0, time.UTC)

func at(days float64) time.Time { return day0.Add(time.Duration(days * float64(day))) }

func TestOpenIntervals(t *testing.T) {
	t.Parallel()
	o := occurrenceSpan{FirstSeen: at(1)}
	// Open, without events.
	if got := openIntervals(&o, nil); len(got) != 1 || !got[0].From.Equal(at(1)) || !got[0].To.IsZero() {
		t.Errorf("open: %v", got)
	}
	// Mitigated before events were recorded: closes at the stored time.
	m := o
	m.Mitigated, m.MitigatedAt = true, at(3)
	if got := openIntervals(&m, nil); len(got) != 1 || !got[0].To.Equal(at(3)) {
		t.Errorf("mitigated without events: %v", got)
	}
	// Mitigated, reopened, mitigated again; repeated events are ignored.
	events := []occurrenceEvent{
		{At: at(2)},
		{At: at(2.5)},
		{Reopened: true, At: at(4)},
		{Reopened: true, At: at(4.5)},
		{At: at(6)},
	}
	m.MitigatedAt = at(6)
	got := openIntervals(&m, events)
	if len(got) != 2 || !got[0].To.Equal(at(2)) || !got[1].From.Equal(at(4)) || !got[1].To.Equal(at(6)) {
		t.Errorf("mitigated and reopened: %v", got)
	}
	// Reopened and still open.
	if got := openIntervals(&o, events[:3]); len(got) != 2 || !got[1].To.IsZero() {
		t.Errorf("reopened: %v", got)
	}
}

func TestMerge(t *testing.T) {
	t.Parallel()
	got := merge([]interval{{at(5), at(7)}, {at(1), at(3)}, {at(2), at(4)}, {at(6), time.Time{}}, {at(9), at(10)}})
	if len(got) != 2 || !got[0].From.Equal(at(1)) || !got[0].To.Equal(at(4)) ||
		!got[1].From.Equal(at(5)) || !got[1].To.IsZero() {
		t.Errorf("merge = %v", got)
	}
}

func TestStates(t *testing.T) {
	t.Parallel()
	r := dayRange{From: day0, N: 10} // day k ends at at(k+1)
	high := levelIndex["high"]
	spans := []occurrenceSpan{
		// Finding 1 on two versions: open in [1.5, 3.5) and [3, 6.5); due at 5.
		{FindingID: 1, VersionID: 1, FirstSeen: at(1.5), Severity: high, Due: at(5)},
		{FindingID: 1, VersionID: 2, FirstSeen: at(3), Severity: high, Due: at(5)},
		// Finding 2, mitigated exactly at a day end; finding 3 first seen at one.
		{FindingID: 2, VersionID: 1, FirstSeen: at(0), Mitigated: true, MitigatedAt: at(2), Severity: high},
		{FindingID: 3, VersionID: 1, FirstSeen: at(8), Severity: high},
	}
	events := []occurrenceEvent{
		{FindingID: 1, VersionID: 1, At: at(3.5)},
		{FindingID: 1, VersionID: 2, At: at(6.5)},
		// An event of an occurrence that is not counted (not in spans) is skipped.
		{FindingID: 1, VersionID: 3, Reopened: true, At: at(4)},
	}
	active, overdue := states(r, spans, events)
	// Day ends: 1, 2, …, 10.
	// Finding 1 is open in (1.5, 6.5] and overdue in (5, 6.5]; finding 2 in (0, 2]
	// (mitigated at midnight: still open at the end of day 1); finding 3 from 8 on
	// (first seen at midnight: not yet at the end of day 7).
	wantActive := []int{1, 2, 1, 1, 1, 1, 0, 0, 1, 1}
	wantOverdue := []int{0, 0, 0, 0, 0, 1, 0, 0, 0, 0}
	for k := range r.N {
		if active[k][high] != wantActive[k] || overdue[k][high] != wantOverdue[k] {
			t.Errorf("day %d: active %d overdue %d, want %d %d", k, active[k][high], overdue[k][high], wantActive[k], wantOverdue[k])
		}
	}
}

func TestAddMitigation(t *testing.T) {
	t.Parallel()
	r := dayRange{From: day0, N: 3}
	days := make([]dayCounts, r.N)
	crit := levelIndex["critical"]
	addMitigation(days, r, &mitigation{Severity: crit, FirstSeen: at(-10), MitigatedAt: at(1.5), Due: at(-3), InScope: true})
	addMitigation(days, r, &mitigation{Severity: crit, FirstSeen: at(1), MitigatedAt: at(1.2), Due: at(8), InScope: true})
	addMitigation(days, r, &mitigation{Severity: crit, FirstSeen: at(1), MitigatedAt: at(1.3), Due: at(8), InScope: false})
	addMitigation(days, r, &mitigation{Severity: crit, FirstSeen: at(1), MitigatedAt: at(1.4)}) // no due date
	addMitigation(days, r, &mitigation{Severity: crit, FirstSeen: at(1), MitigatedAt: at(5), Due: at(8), InScope: true})
	d := days[1]
	if d.Mitigated[crit] != 4 || d.Remediated[crit] != 2 || d.RemediatedLate[crit] != 1 {
		t.Errorf("day 1: mitigated %d remediated %d late %d", d.Mitigated[crit], d.Remediated[crit], d.RemediatedLate[crit])
	}
	if d.TTR[crit][bucketOf(at(1.5).Sub(at(-10)))] != 1 || d.TTR[crit][0] != 1 || d.TTR[crit].Total() != 2 {
		t.Errorf("day 1 histogram: %v", d.TTR[crit])
	}
}

func TestBucketPoints(t *testing.T) {
	t.Parallel()
	// 2026-01-30 … 2026-03-02: a clipped January, February, a clipped March.
	from := time.Date(2026, 1, 30, 0, 0, 0, 0, time.UTC)
	r := dayRange{From: from, N: 32}
	days := make([]dayCounts, r.N)
	written := make([]bool, r.N)
	reconstructed := make([]bool, r.N)
	for k := range r.N {
		days[k].Active[0] = k
		days[k].New[0] = 1
		written[k] = k != 31 // the last day has no data
	}
	reconstructed[5] = true
	pts := bucketPoints(r, IntervalMonth, days, written, reconstructed)
	if len(pts) != 3 {
		t.Fatalf("%d points", len(pts))
	}
	jan, feb, mar := pts[0], pts[1], pts[2]
	if !jan.To.Equal(time.Date(2026, 1, 31, 0, 0, 0, 0, time.UTC)) || jan.Days != 2 || jan.Active[0] != 1 || jan.New[0] != 2 || jan.Reconstructed {
		t.Errorf("january: %+v", jan)
	}
	if feb.Days != 28 || feb.Active[0] != 29 || feb.New[0] != 28 || !feb.Reconstructed {
		t.Errorf("february: %+v", feb)
	}
	// State of the last day with data; a day without data adds nothing.
	if mar.Days != 1 || mar.Active[0] != 30 || mar.New[0] != 1 {
		t.Errorf("march: %+v", mar)
	}
	if got := bucketPoints(r, IntervalDay, days, written, reconstructed); len(got) != 32 || got[31].Days != 0 {
		t.Errorf("daily points: %d, last %+v", len(got), got[31])
	}
}
