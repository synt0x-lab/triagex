// Package limit bounds how much of a report a decoder may read without producing a
// token: encoding/xml and encoding/json read a text element or a string as
// one token, so a single huge value would otherwise be buffered whole.
package limit

import (
	"errors"
	"io"
)

// ErrTooLarge is returned by Reader when the budget is exhausted.
var ErrTooLarge = errors.New("limit: element too large")

// DefaultBudget is the largest single value the parsers read: 16 MiB.
const DefaultBudget = 16 << 20

// Reader counts the bytes read since the last Mark and fails with ErrTooLarge once
// they exceed the budget. Decoders buffer a little ahead, so the bound is the budget
// plus their buffer size.
type Reader struct {
	r      io.Reader
	budget int64
	read   int64
	mark   int64
}

// NewReader returns a Reader with the given budget in bytes.
func NewReader(r io.Reader, budget int64) *Reader {
	return &Reader{r: r, budget: budget}
}

// Read implements io.Reader.
func (l *Reader) Read(p []byte) (int, error) {
	left := l.budget - (l.read - l.mark)
	if left <= 0 {
		return 0, ErrTooLarge
	}
	if int64(len(p)) > left {
		p = p[:left]
	}
	n, err := l.r.Read(p)
	l.read += int64(n)
	return n, err
}

// Mark starts a new budget: the decoder returned a token.
func (l *Reader) Mark() { l.mark = l.read }
