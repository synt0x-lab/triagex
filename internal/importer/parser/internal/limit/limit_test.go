package limit

import (
	"errors"
	"io"
	"strings"
	"testing"
)

func TestReader(t *testing.T) {
	r := NewReader(strings.NewReader(strings.Repeat("x", 100)), 10)
	buf := make([]byte, 64)
	n, err := r.Read(buf)
	if n != 10 || err != nil {
		t.Fatalf("first read = %d, %v", n, err)
	}
	if _, err := r.Read(buf); !errors.Is(err, ErrTooLarge) {
		t.Fatalf("second read error = %v, want ErrTooLarge", err)
	}
	r.Mark()
	if n, err := r.Read(buf); n != 10 || err != nil {
		t.Fatalf("read after Mark = %d, %v", n, err)
	}
	r.Mark()
	rest, err := io.ReadAll(NewReader(strings.NewReader("abc"), 10))
	if string(rest) != "abc" || err != nil {
		t.Fatalf("small input = %q, %v", rest, err)
	}
}
