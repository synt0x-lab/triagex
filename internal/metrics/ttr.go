package metrics

import (
	"slices"
	"time"
)

// bucketBounds are the exclusive upper bounds, in days, of the time-to-remediate
// histogram; a last bucket holds everything longer. They include the SLA
// lengths of the default policy, so "within the SLA" ends on a bound. The
// migration's CHECK constraints allow buckets 0..len(bucketBounds).
var bucketBounds = [...]int{1, 2, 3, 5, 7, 10, 15, 21, 30, 45, 60, 90, 120, 180, 270, 365, 540, 730}

// Buckets is the number of histogram buckets.
const Buckets = len(bucketBounds) + 1

// Histogram counts remediated findings per bucket of time to remediate.
type Histogram [Buckets]int

// BucketRange is the range of a histogram bucket in days: [From, To), To is 0 for
// the last, unbounded bucket.
type BucketRange struct {
	From, To int
}

// BucketRanges returns the ranges of all buckets in order.
func BucketRanges() []BucketRange {
	out := make([]BucketRange, Buckets)
	from := 0
	for i, to := range bucketBounds {
		out[i] = BucketRange{From: from, To: to}
		from = to
	}
	out[Buckets-1] = BucketRange{From: from}
	return out
}

// bucketOf returns the bucket of a time to remediate. Negative durations (a first-seen
// time moved after the fix by clock skew between scanners) count as the first bucket.
func bucketOf(d time.Duration) int {
	days := d.Hours() / 24
	i, _ := slices.BinarySearchFunc(bucketBounds[:], days, func(bound int, v float64) int {
		if float64(bound) <= v {
			return -1
		}
		return 1
	})
	return i
}

func (h *Histogram) add(o *Histogram) {
	for i := range h {
		h[i] += o[i]
	}
}

// Total is the number of findings counted.
func (h *Histogram) Total() int {
	n := 0
	for _, v := range h {
		n += v
	}
	return n
}

// Percentile returns the bucket holding the p-th percentile (0 < p ≤ 1) of the counted
// findings: the bucket of the ceil(p·n)-th smallest value. ok is false for an empty
// histogram.
func (h *Histogram) Percentile(p float64) (bucket int, ok bool) {
	n := h.Total()
	if n == 0 {
		return 0, false
	}
	rank := int(p * float64(n))
	if float64(rank) < p*float64(n) {
		rank++
	}
	rank = max(rank, 1)
	seen := 0
	for i, v := range h {
		seen += v
		if seen >= rank {
			return i, true
		}
	}
	return Buckets - 1, true
}
