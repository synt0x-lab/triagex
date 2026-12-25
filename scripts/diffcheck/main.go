// Command diffcheck exits non-zero if two files differ. It is a portable
// replacement for `diff` used by tasks that detect stale generated files.
//
// Usage: go run ./scripts/diffcheck <committed-file> <freshly-generated-file>
package main

import (
	"bytes"
	"fmt"
	"os"
)

func main() {
	if len(os.Args) != 3 {
		fmt.Fprintln(os.Stderr, "usage: diffcheck <committed> <generated>")
		os.Exit(2)
	}

	// Paths come from the developer's own Taskfile invocation, not from untrusted input.
	committed, err := os.ReadFile(os.Args[1]) //nolint:gosec // G703: trusted CLI argument.
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(2)
	}
	generated, err := os.ReadFile(os.Args[2]) //nolint:gosec // G703: trusted CLI argument.
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(2)
	}

	normalize := func(b []byte) []byte { return bytes.ReplaceAll(b, []byte("\r\n"), []byte("\n")) }
	if !bytes.Equal(normalize(committed), normalize(generated)) {
		fmt.Fprintf(os.Stderr, "%s is out of date; run `task openapi` and commit the result\n", os.Args[1])
		os.Exit(1)
	}
}
