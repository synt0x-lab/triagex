// Package ctl implements triagexctl, the command-line client of TriageX for CI/CD
// pipelines. It talks to the REST API with an API token and shares no code with the
// server beyond build information, so that the binary stays small and has no database or
// web dependencies.
package ctl

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/spf13/cobra"

	"github.com/synt0x-lab/triagex/internal/buildinfo"
)

// Exit codes.
const (
	ExitOK          = 0
	ExitError       = 1 // network, server or authorization error
	ExitUsage       = 2 // invalid flags or arguments
	ExitScanFailed  = 3 // the scan was processed and failed
	ExitWaitTimeout = 4 // --wait gave up before the scan finished
	ExitGateFailed  = 5 // a quality gate rule (--fail-on) failed
)

// exitError carries an exit code.
type exitError struct {
	code int
	err  error
}

func (e *exitError) Error() string { return e.err.Error() }
func (e *exitError) Unwrap() error { return e.err }

func usageError(msg string) error { return &exitError{code: ExitUsage, err: errors.New(msg)} }

// ExitCode returns the process exit code for an error of Execute.
func ExitCode(err error) int {
	var e *exitError
	switch {
	case err == nil:
		return ExitOK
	case errors.As(err, &e):
		return e.code
	default:
		return ExitError
	}
}

// Env provides the environment, so that tests do not depend on the real one.
type Env struct {
	Stdout io.Writer
	Stderr io.Writer
	Getenv func(string) string
}

// Execute runs triagexctl with the given arguments.
func Execute(ctx context.Context, args []string, env Env) error {
	cmd := newRoot(env)
	cmd.SetArgs(args)
	err := cmd.ExecuteContext(ctx)
	var e *exitError
	if err != nil && !errors.As(err, &e) && isFlagError(err) {
		return &exitError{code: ExitUsage, err: err}
	}
	return err
}

// isFlagError recognizes cobra's errors for unknown flags and wrong arguments.
func isFlagError(err error) bool {
	msg := err.Error()
	for _, s := range []string{"unknown flag", "unknown shorthand", "flag needs an argument", "invalid argument", "required flag", "accepts ", "unknown command"} {
		if strings.Contains(msg, s) {
			return true
		}
	}
	return false
}

// globals are the connection settings shared by all commands.
type globals struct {
	url       string
	tokenFile string
	output    string
}

func newRoot(env Env) *cobra.Command {
	g := &globals{}
	root := &cobra.Command{
		Use:   "triagexctl",
		Short: "Upload scan reports to TriageX from CI/CD pipelines",
		Long: `triagexctl uploads scan reports to a TriageX server and reports the result.

The server and the API token of a service account are taken from the environment:
  TRIAGEX_URL         server address, e.g. https://triagex.example.com
  TRIAGEX_TOKEN       API token (tgx_…); or TRIAGEX_TOKEN_FILE / --token-file
The token is never accepted as a command-line flag, where it would show up in
process lists and CI logs.

Exit codes: 0 success, 1 error, 2 invalid usage, 3 scan failed, 4 --wait timed out,
5 quality gate failed (--fail-on).`,
		SilenceUsage:  true,
		SilenceErrors: true,
	}
	root.SetOut(env.Stdout)
	root.SetErr(env.Stderr)
	root.PersistentFlags().StringVar(&g.url, "url", env.Getenv("TRIAGEX_URL"), "TriageX server address (env: TRIAGEX_URL)")
	root.PersistentFlags().StringVar(&g.tokenFile, "token-file", env.Getenv("TRIAGEX_TOKEN_FILE"), "file containing the API token (env: TRIAGEX_TOKEN_FILE)")
	root.PersistentFlags().StringVarP(&g.output, "output", "o", "text", "output format: text or json")

	scan := &cobra.Command{Use: "scan", Short: "Upload and inspect scans"}
	scan.AddCommand(newUploadCommand(g, env), newGetCommand(g, env), newGateCommand(g, env))
	root.AddCommand(scan, &cobra.Command{
		Use:   "version",
		Short: "Print the version",
		Args:  cobra.NoArgs,
		Run: func(cmd *cobra.Command, _ []string) {
			fmt.Fprintln(cmd.OutOrStdout(), "triagexctl"+strings.TrimPrefix(buildinfo.Get().String(), "triagex"))
		},
	})
	return root
}

// client builds the API client from the global settings.
func (g *globals) client(env Env) (*Client, error) {
	if g.output != "text" && g.output != "json" {
		return nil, usageError("--output must be text or json")
	}
	if g.url == "" {
		return nil, usageError("no server address: set TRIAGEX_URL or use --url")
	}
	token := strings.TrimSpace(env.Getenv("TRIAGEX_TOKEN"))
	if g.tokenFile != "" {
		if token != "" {
			return nil, usageError("TRIAGEX_TOKEN and a token file are mutually exclusive")
		}
		b, err := os.ReadFile(g.tokenFile)
		if err != nil {
			return nil, usageError("reading the token file: " + err.Error())
		}
		token = strings.TrimSpace(string(b))
	}
	return NewClient(g.url, token)
}

// waitOptions configure waiting for a scan to finish.
type waitOptions struct {
	enabled bool
	timeout time.Duration
}

func (w *waitOptions) flags(cmd *cobra.Command, def bool) {
	cmd.Flags().BoolVar(&w.enabled, "wait", def, "wait until the scan is processed")
	cmd.Flags().DurationVar(&w.timeout, "wait-timeout", 30*time.Minute, "how long --wait waits")
}

// pollInterval is the delay between status requests; it grows to pollMax.
var (
	pollStart = 2 * time.Second
	pollMax   = 15 * time.Second
)

// wait polls the scan until it finishes or the timeout ends.
func wait(ctx context.Context, c *Client, scan *Scan, timeout time.Duration, progress io.Writer) (*Scan, error) {
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	delay := pollStart
	last := scan.Status
	for !scan.finished() {
		select {
		case <-ctx.Done():
			if errors.Is(ctx.Err(), context.DeadlineExceeded) {
				return scan, &exitError{code: ExitWaitTimeout, err: fmt.Errorf("scan %d is still %s after %s", scan.ID, scan.Status, timeout)}
			}
			return scan, ctx.Err()
		case <-time.After(delay):
		}
		delay = min(delay*3/2, pollMax)
		next, err := c.GetScan(ctx, scan.ID)
		if err != nil {
			var apiErr *APIError
			if errors.As(err, &apiErr) && !apiErr.retryable() {
				return scan, err
			}
			continue // transient: keep polling until the timeout
		}
		scan = next
		if scan.Status != last {
			fmt.Fprintf(progress, "scan %d: %s\n", scan.ID, scan.Status)
			last = scan.Status
		}
	}
	return scan, nil
}

// report prints the scan and returns the error for a failed scan.
func report(w io.Writer, c *Client, scan *Scan, output string) error {
	if output == "json" {
		if err := printJSON(w, scan.Raw); err != nil {
			return err
		}
	} else {
		fmt.Fprintln(w, summary(scan))
		fmt.Fprintln(w, c.ScanURL(scan.ID))
	}
	return scanFailure(scan)
}

// scanFailure returns the error for a failed scan.
func scanFailure(scan *Scan) error {
	if scan.Status != statusFailed {
		return nil
	}
	msg := "scan failed"
	if scan.Error != nil {
		msg = "scan failed: " + scan.Error.Code
	}
	return &exitError{code: ExitScanFailed, err: errors.New(msg)}
}

// printJSON prints a JSON document (a server response, or an object of several
// responses) indented.
func printJSON(w io.Writer, doc any) error {
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(doc)
}

// summary describes a scan in one or two lines.
func summary(s *Scan) string {
	var b strings.Builder
	fmt.Fprintf(&b, "Scan %d (%s, product %s): %s", s.ID, s.Format, s.Product.Slug, s.Status)
	switch {
	case s.Asset != nil:
		fmt.Fprintf(&b, " – %s %s", s.Asset.Type, s.Asset.Name)
		if s.Version != nil {
			fmt.Fprintf(&b, " @ %s", s.Version.Name)
		}
	case s.TargetCount > 1:
		fmt.Fprintf(&b, " – %s", plural(s.TargetCount, "target"))
	case s.TargetCount == 0 && s.Status == statusSucceeded:
		b.WriteString(" – no target imported")
	}
	switch {
	case s.Status == statusFailed && s.Error != nil:
		fmt.Fprintf(&b, "\n  %s: %s", s.Error.Code, s.Error.Message)
	case s.Stats != nil:
		fmt.Fprintf(&b, "\n  %s", plural(s.Stats.Findings, "finding"))
		if sev := severities(s.Stats.BySeverity); sev != "" {
			b.WriteString(" (" + sev + ")")
		}
		if c := s.Stats.Changes; c != nil {
			fmt.Fprintf(&b, "; %d new, %d unchanged, %d reopened, %d mitigated", c.New, c.Unchanged, c.Reopened, c.Mitigated)
			if c.Held > 0 {
				fmt.Fprintf(&b, ", %d held", c.Held)
			}
			if c.Assigned > 0 {
				fmt.Fprintf(&b, "; %d assigned by rules", c.Assigned)
			}
		}
		if a := s.Stats.Assignment; a != nil {
			if n := sumCounts(a.SkippedOwners); n > 0 {
				fmt.Fprintf(&b, "\n  %s skipped", plural(n, "owner"))
				if len(a.UnresolvedOwners) > 0 {
					fmt.Fprintf(&b, ": %s", strings.Join(a.UnresolvedOwners, ", "))
				}
			}
			if a.CodeownersInvalidLines > 0 {
				fmt.Fprintf(&b, "\n  CODEOWNERS: %s skipped as invalid", plural(a.CodeownersInvalidLines, "line"))
			}
		}
		if s.Stats.AssetCreated {
			b.WriteString("; asset created")
		} else if s.Stats.VersionCreated {
			b.WriteString("; version created")
		}
		if s.Held != nil && s.Held.Status == heldPending {
			fmt.Fprintf(&b, "\n  %s held: unusually many at once, they stay open until a second person confirms them on the scan's page",
				plural(s.Held.Count, "mitigation"))
		}
		if s.Status == statusSuperseded {
			b.WriteString("\n  a newer upload of the same tool and version was applied first; this scan changed nothing")
		}
		if s.TargetCount > 1 {
			for i, t := range s.Targets {
				if i == maxListedTargets {
					fmt.Fprintf(&b, "\n  … and %d more targets", len(s.Targets)-i)
					break
				}
				fmt.Fprintf(&b, "\n  %s %s @ %s: %s", t.Asset.Type, t.Asset.Name, t.Version.Name, plural(t.Findings, "finding"))
				if t.Status == targetSuperseded {
					b.WriteString(" (superseded: a newer upload was applied first)")
				} else if t.Partial && s.CloseMissing {
					b.WriteString(" (partial: nothing mitigated)")
				}
			}
		}
		for _, w := range s.Stats.Warnings {
			fmt.Fprintf(&b, "\n  WARN  %s", warningText(w))
		}
		if more := moreUnknownTargets(s.Stats); more > 0 {
			fmt.Fprintf(&b, "\n  WARN  … and %s", plural(more, "more unknown target"))
		}
	}
	return b.String()
}

// moreUnknownTargets returns the unknown targets that the warnings do not name.
func moreUnknownTargets(st *scanStats) int {
	listed := 0
	for _, w := range st.Warnings {
		if w.Code == "unknown_target" {
			listed++
		}
	}
	return max(st.UnknownTargets-listed, 0)
}

// maxListedTargets bounds the targets that the text output lists.
const maxListedTargets = 20

// targetSuperseded is the status of a target left unchanged.
const targetSuperseded = "superseded"

// warningText describes a scan warning in a sentence.
func warningText(w ScanWarning) string {
	switch w.Code {
	case "credentialed_checks_failed":
		return fmt.Sprintf("credentialed checks failed on %s %s: local checks did not run, so nothing was mitigated there", w.AssetType, w.Asset)
	case "unknown_target":
		return fmt.Sprintf("unknown target %s %s: not an asset of the product, its findings were skipped; name the asset on upload or add it", w.AssetType, w.Asset)
	default:
		return fmt.Sprintf("%s on %s %s", w.Code, w.AssetType, w.Asset)
	}
}

var severityOrder = map[string]int{"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4, "unknown": 5}

func severities(m map[string]int) string {
	keys := make([]string, 0, len(m))
	for k, n := range m {
		if n > 0 {
			keys = append(keys, k)
		}
	}
	sort.Slice(keys, func(i, j int) bool { return severityOrder[keys[i]] < severityOrder[keys[j]] })
	parts := make([]string, len(keys))
	for i, k := range keys {
		parts[i] = strconv.Itoa(m[k]) + " " + k
	}
	return strings.Join(parts, ", ")
}

func plural(n int, noun string) string {
	if n == 1 {
		return "1 " + noun
	}
	return strconv.Itoa(n) + " " + noun + "s"
}

// sumCounts adds the counts of a map.
func sumCounts(m map[string]int) int {
	n := 0
	for _, v := range m {
		n += v
	}
	return n
}
