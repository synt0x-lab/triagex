package cli

import (
	"strings"
	"testing"
)

func TestReadPasswordLine(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name    string
		in      string
		want    string
		wantErr bool
	}{
		{name: "LF", in: "correct horse\n", want: "correct horse"},
		{name: "CRLF", in: "correct horse\r\n", want: "correct horse"},
		{name: "no newline", in: "correct horse", want: "correct horse"},
		{name: "only first line", in: "first\nsecond\n", want: "first"},
		// Windows PowerShell prepends a UTF-8 BOM when piping to native programs.
		{name: "PowerShell BOM", in: "\xef\xbb\xbfcorrect horse\r\n", want: "correct horse"},
		{name: "keeps inner and leading spaces", in: "  spaced  out \n", want: "  spaced  out "},
		{name: "empty", in: "\n", wantErr: true},
		{name: "nothing", in: "", wantErr: true},
	}
	for _, tt := range tests {
		got, err := readPasswordLine(strings.NewReader(tt.in))
		if (err != nil) != tt.wantErr || got != tt.want {
			t.Errorf("%s: readPasswordLine() = %q, %v; want %q, error %v", tt.name, got, err, tt.want, tt.wantErr)
		}
	}
}

func TestUserCreateRequiresTerminalOrStdinFlag(t *testing.T) {
	t.Parallel()

	// Without --password-stdin and without a terminal, the command must refuse
	// instead of reading a password from a non-interactive input.
	var out strings.Builder
	cmd := newRootCommand(&out, &out)
	cmd.SetIn(strings.NewReader("piped password\n"))
	cmd.SetArgs([]string{"user", "create", "--username", "alice", "--display-name", "Alice"})
	err := cmd.ExecuteContext(t.Context())
	if err == nil || !strings.Contains(err.Error(), "--password-stdin") {
		t.Errorf("error = %v, want hint to --password-stdin", err)
	}
}
