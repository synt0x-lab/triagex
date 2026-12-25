package audit

import "testing"

func TestTruncate(t *testing.T) {
	t.Parallel()

	tests := []struct {
		in   string
		n    int
		want string
	}{
		{in: "", n: 3, want: ""},
		{in: "abc", n: 3, want: "abc"},
		{in: "abcd", n: 3, want: "abc"},
		// Counts runes, never splits a multi-byte character.
		{in: "äöüß", n: 2, want: "äö"},
	}
	for _, tt := range tests {
		if got := truncate(tt.in, tt.n); got != tt.want {
			t.Errorf("truncate(%q, %d) = %q, want %q", tt.in, tt.n, got, tt.want)
		}
	}
}
