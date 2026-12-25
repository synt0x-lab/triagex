package user

import (
	"errors"
	"strings"
	"testing"
)

func TestValidateUsername(t *testing.T) {
	t.Parallel()

	valid := []string{"al", "alice", "alice.smith", "a_b-c", "0day", strings.Repeat("a", 64)}
	invalid := []string{
		"", "a", strings.Repeat("a", 65),
		"Alice",         // must be normalized first
		".alice", "-a1", // must start with a letter or digit
		"alice smith", "alice@example", "аlice", // Cyrillic "а"
	}

	for _, u := range valid {
		if err := ValidateUsername(u); err != nil {
			t.Errorf("ValidateUsername(%q) error = %v, want nil", u, err)
		}
	}
	for _, u := range invalid {
		var ve *ValidationError
		if err := ValidateUsername(u); !errors.As(err, &ve) || ve.Field != "username" {
			t.Errorf("ValidateUsername(%q) error = %v, want ValidationError for username", u, err)
		}
	}
}

func TestNormalizeUsername(t *testing.T) {
	t.Parallel()

	if got := NormalizeUsername("  Alice.Smith "); got != "alice.smith" {
		t.Errorf("NormalizeUsername() = %q, want %q", got, "alice.smith")
	}
}

func TestNormalizeEmail(t *testing.T) {
	t.Parallel()

	tests := []struct {
		in      string
		want    string
		wantErr bool
	}{
		{in: "", want: ""},
		{in: "  Alice@Example.COM ", want: "alice@example.com"},
		{in: "not-an-address", wantErr: true},
		{in: "Alice <alice@example.com>", wantErr: true},
		{in: strings.Repeat("a", 250) + "@example.com", wantErr: true},
	}
	for _, tt := range tests {
		got, err := NormalizeEmail(tt.in)
		if (err != nil) != tt.wantErr || got != tt.want {
			t.Errorf("NormalizeEmail(%q) = %q, %v; want %q, error %v", tt.in, got, err, tt.want, tt.wantErr)
		}
	}
}

func TestNormalizeDisplayName(t *testing.T) {
	t.Parallel()

	if got, err := NormalizeDisplayName("  Jürgen Müller "); err != nil || got != "Jürgen Müller" {
		t.Errorf("NormalizeDisplayName() = %q, %v", got, err)
	}
	for _, in := range []string{"", "   ", strings.Repeat("x", 129), "evil\nname"} {
		if _, err := NormalizeDisplayName(in); err == nil {
			t.Errorf("NormalizeDisplayName(%q) error = nil, want error", in)
		}
	}
}
