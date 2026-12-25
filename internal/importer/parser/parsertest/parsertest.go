// Package parsertest is the test harness shared by all parsers:
//
//   - Golden runs a parser on every sample report in testdata/reports and compares
//     the normalized output with testdata/golden; "go test -update" rewrites the
//     golden files, and the diff shows what changed.
//   - Fuzz seeds a fuzz test with the sample reports and fails on parser bugs:
//     panics and findings that violate the model.
//   - AssertStreaming parses a generated large report and checks that memory stays
//     bounded.
package parsertest

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/synt0x-lab/triagex/internal/importer/parser"
)

var update = flag.Bool("update", false, "rewrite the golden files of parser tests")

// Output is what a golden file contains.
type Output struct {
	Report   parser.Report    `json:"report"`
	Findings []parser.Finding `json:"findings"`
	// Components of inventories; absent for other formats.
	Components []parser.Component `json:"components,omitempty"`
}

// Parse runs p on data with parser.RunInventory and collects the findings and, for
// inventories, the components.
func Parse(t testing.TB, p parser.Parser, data []byte) (Output, error) {
	t.Helper()
	var out Output
	rep, err := parser.RunInventory(context.Background(), p, bytes.NewReader(data), func(f parser.Finding) error {
		out.Findings = append(out.Findings, f)
		return nil
	}, func(c parser.Component) error {
		out.Components = append(out.Components, c)
		return nil
	})
	out.Report = rep
	return out, err
}

// MustParse is Parse that fails the test on errors.
func MustParse(t testing.TB, p parser.Parser, data []byte) Output {
	t.Helper()
	out, err := Parse(t, p, data)
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	return out
}

// Samples returns the paths of the sample reports in testdata/reports, sorted.
func Samples(t testing.TB) []string {
	t.Helper()
	return SamplesMatching(t, "*")
}

// SamplesMatching returns the sample reports whose file names match the
// filepath.Match pattern, for packages with parsers of several formats.
func SamplesMatching(t testing.TB, pattern string) []string {
	t.Helper()
	entries, err := os.ReadDir(filepath.Join("testdata", "reports"))
	if err != nil {
		t.Fatalf("read samples: %v", err)
	}
	var out []string
	for _, e := range entries {
		if ok, _ := filepath.Match(pattern, e.Name()); ok && !e.IsDir() && !strings.HasSuffix(e.Name(), ".md") {
			out = append(out, filepath.Join("testdata", "reports", e.Name()))
		}
	}
	slices.Sort(out)
	if len(out) == 0 {
		t.Fatal("no sample reports in testdata/reports")
	}
	return out
}

// Golden compares the output of p for every sample with its golden file
// (testdata/golden/<sample name>.json).
func Golden(t *testing.T, p parser.Parser) {
	t.Helper()
	GoldenMatching(t, p, "*")
}

// GoldenMatching is Golden for the samples matching pattern (see SamplesMatching).
func GoldenMatching(t *testing.T, p parser.Parser, pattern string) {
	t.Helper()
	for _, sample := range SamplesMatching(t, pattern) {
		name := filepath.Base(sample)
		t.Run(name, func(t *testing.T) {
			data, err := os.ReadFile(sample) //nolint:gosec // G304: test fixture path from os.ReadDir.
			if err != nil {
				t.Fatal(err)
			}
			got, err := json.MarshalIndent(MustParse(t, p, data), "", "  ")
			if err != nil {
				t.Fatal(err)
			}
			got = append(got, '\n')
			golden := filepath.Join("testdata", "golden", name+".json")
			if *update {
				if err := os.MkdirAll(filepath.Dir(golden), 0o750); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(golden, got, 0o600); err != nil { //nolint:gosec // G703: path built from os.ReadDir of testdata.
					t.Fatal(err)
				}
				return
			}
			want, err := os.ReadFile(golden) //nolint:gosec // G304: test fixture path.
			if err != nil {
				t.Fatalf("%v (run go test -update to create it)", err)
			}
			if !bytes.Equal(got, bytes.ReplaceAll(want, []byte("\r\n"), []byte("\n"))) {
				t.Errorf("output differs from %s (run go test -update and review the diff)\n%s", golden, firstDiff(want, got))
			}
		})
	}
}

// firstDiff shows the first differing line, to make failures readable.
func firstDiff(want, got []byte) string {
	wl, gl := strings.Split(string(want), "\n"), strings.Split(string(got), "\n")
	for i := range max(len(wl), len(gl)) {
		var w, g string
		if i < len(wl) {
			w = wl[i]
		}
		if i < len(gl) {
			g = gl[i]
		}
		if w != g {
			return "line " + strconv.Itoa(i+1) + ":\n  want: " + w + "\n  got:  " + g
		}
	}
	return ""
}

// Fuzz seeds f with the sample reports and checks that p never panics and only
// emits valid findings, whatever the input. Errors about the input are fine.
func Fuzz(f *testing.F, p parser.Parser) {
	FuzzMatching(f, p, "*")
}

// FuzzMatching is Fuzz seeded with the samples matching pattern.
func FuzzMatching(f *testing.F, p parser.Parser, pattern string) {
	for _, sample := range SamplesMatching(f, pattern) {
		data, err := os.ReadFile(sample) //nolint:gosec // G304: test fixture path.
		if err != nil {
			f.Fatal(err)
		}
		f.Add(data)
	}
	f.Fuzz(func(t *testing.T, data []byte) {
		_, err := Parse(t, p, data)
		var pe *parser.Error
		if errors.As(err, &pe) && pe.Code == parser.CodeParserFailure {
			t.Fatalf("parser bug: %v", err)
		}
	})
}

// AssertStreaming parses the report written by generate (in a goroutine, through
// a pipe, so that it never exists in memory as a whole) and fails if the heap grows
// beyond maxHeap bytes above its starting point. It returns the number of findings.
func AssertStreaming(t *testing.T, p parser.Parser, generate func(w io.Writer) error, maxHeap uint64) int {
	t.Helper()
	if testing.Short() {
		t.Skip("large report test skipped in short mode")
	}
	runtime.GC()
	var ms runtime.MemStats
	runtime.ReadMemStats(&ms)
	base := ms.HeapAlloc

	pr, pw := io.Pipe()
	go func() { pw.CloseWithError(generate(pw)) }()

	var peak uint64
	n := 0
	_, err := parser.Run(context.Background(), p, pr, func(parser.Finding) error {
		n++
		if n%5000 == 0 {
			runtime.ReadMemStats(&ms)
			peak = max(peak, ms.HeapAlloc)
		}
		return nil
	})
	if err != nil {
		t.Fatalf("parse generated report: %v", err)
	}
	if peak > base && peak-base > maxHeap {
		t.Errorf("heap grew by %d MiB while parsing %d findings; want at most %d MiB", (peak-base)>>20, n, maxHeap>>20)
	}
	return n
}
