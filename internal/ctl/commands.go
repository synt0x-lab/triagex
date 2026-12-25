package ctl

import (
	"fmt"
	"io"
	"os"
	"strconv"

	"github.com/spf13/cobra"
)

func newUploadCommand(g *globals, env Env) *cobra.Command {
	var (
		req      UploadRequest
		partial  bool
		fromCI   bool
		noGzip   bool
		waitOpts waitOptions
		gate     gateRequest
		sumOpts  summaryOptions
		owners   string
	)
	cmd := &cobra.Command{
		Use:   "upload REPORT",
		Short: "Upload a scan report (use - for standard input)",
		Long: `Upload a scan report and, with --wait, wait for the import result.

The asset and version are taken from the report when it names them (Trivy images and
repositories, SARIF files with version control information). Name them with
--asset-type/--asset and --version otherwise, or use --from-ci to take the repository
and branch (or tag) of the current GitHub Actions or GitLab CI job. --from-ci only
fills what is not given; do not use it for scans of other assets, such as container
images built by the job.

Reports are gzip-compressed on the fly unless they already are.

--fail-on evaluates quality gate rules once the scan is processed (it implies --wait)
and exits with code 5 when a rule fails. Gating needs the service_account_reader role.
introduced:SEVERITY rules fail only on findings that are not open in the baseline
version: the asset's default version, or --baseline.

Once the scan is processed, a Markdown summary is appended to the GitHub Actions job
summary, or to --summary-file.

--codeowners sends the repository's CODEOWNERS file with the report. When the scan is
processed, it becomes the file of the scanned asset and assigns new findings without
an assignee to their owners, after the product's assignment rules. Owners are matched
to TriageX people by username (@handle) or e-mail address; team handles are skipped.`,
		Example: `  triagexctl scan upload --product checkout --format sarif --from-ci --wait results.sarif
  trivy image -f json ghcr.io/acme/api:1.4 | triagexctl scan upload --product checkout --format trivy --wait -
  triagexctl scan upload -p checkout -f trivy --fail-on new:high --fail-on active:critical trivy.json
  triagexctl scan upload -p checkout -f sarif --from-ci --fail-on introduced:high --fail-on active:critical results.sarif
  triagexctl scan upload -p checkout -f sarif --from-ci --codeowners .github/CODEOWNERS results.sarif`,
		Args: cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			c, err := g.client(env)
			if err != nil {
				return err
			}
			if req.Product == "" || req.Format == "" {
				return usageError("--product and --format are required")
			}
			if (req.AssetType == "") != (req.Asset == "") {
				return usageError("--asset-type and --asset go together")
			}
			if fromCI {
				if err := applyCI(&req, env, cmd); err != nil {
					return err
				}
			}
			req.Path, req.CloseMissing = args[0], !partial
			if owners != "" {
				if req.Codeowners, err = readCodeowners(owners); err != nil {
					return err
				}
			}
			if err := gate.validate(); err != nil {
				return err
			}
			if gate.enabled() {
				waitOpts.enabled = true
			}

			scan, err := c.Upload(cmd.Context(), req, !noGzip)
			if err != nil {
				return err
			}
			if !waitOpts.enabled {
				return report(cmd.OutOrStdout(), c, scan, g.output)
			}
			fmt.Fprintf(cmd.ErrOrStderr(), "scan %d: %s\n", scan.ID, scan.Status)
			scan, err = wait(cmd.Context(), c, scan, waitOpts.timeout, cmd.ErrOrStderr())
			if err != nil {
				return err
			}
			sum := sumOpts.summarizer(env, cmd.ErrOrStderr())
			if gate.enabled() {
				return gateAfterUpload(cmd.Context(), cmd.OutOrStdout(), c, scan, gate, g.output, sum)
			}
			sum.write(cmd.Context(), c, scan, nil)
			return report(cmd.OutOrStdout(), c, scan, g.output)
		},
	}
	f := cmd.Flags()
	f.StringVarP(&req.Product, "product", "p", env.Getenv("TRIAGEX_PRODUCT"), "product slug or ID (env: TRIAGEX_PRODUCT)")
	f.StringVarP(&req.Format, "format", "f", "", "report format: sarif, trivy, zap-json, zap-xml, burp-xml, nessus, cyclonedx or spdx")
	f.StringVar(&req.AssetType, "asset-type", "", "type of the scanned asset, e.g. repository or container_image")
	f.StringVar(&req.Asset, "asset", "", "identifier of the scanned asset, e.g. a repository URL or image reference")
	f.StringVar(&req.Version, "version", "", "version of the asset, e.g. the branch or release")
	f.StringVar(&req.VersionKind, "version-kind", "", "kind of a new version: branch or release")
	f.BoolVar(&partial, "partial", false, "partial scan: add and update findings, mitigate nothing")
	f.BoolVar(&fromCI, "from-ci", false, "take the repository and branch or tag from the CI environment")
	f.BoolVar(&noGzip, "no-compress", false, "send the report as it is")
	f.StringVar(&owners, "codeowners", "", "CODEOWNERS file of the repository, for assigning new findings (at most 64 KiB)")
	gate.flags(cmd, " (implies --wait)")
	waitOpts.flags(cmd, false)
	sumOpts.flags(cmd)
	return cmd
}

// applyCI fills the asset and version of req from the CI environment.
func applyCI(req *UploadRequest, env Env, cmd *cobra.Command) error {
	ci, ok := detectCI(env.Getenv)
	if !ok {
		return usageError("--from-ci: no supported CI environment detected (GitHub Actions, GitLab CI)")
	}
	if req.Asset == "" && ci.Repository != "" {
		req.AssetType, req.Asset = "repository", ci.Repository
	}
	if req.Version == "" && ci.Version != "" && req.AssetType == "repository" {
		req.Version = ci.Version
		if req.VersionKind == "" {
			req.VersionKind = ci.VersionKind
		}
	}
	fmt.Fprintf(cmd.ErrOrStderr(), "%s: asset %s %s, version %s\n", ci.System, req.AssetType, req.Asset, orDash(req.Version))
	return nil
}

func orDash(s string) string {
	if s == "" {
		return "-"
	}
	return s
}

func newGetCommand(g *globals, env Env) *cobra.Command {
	var waitOpts waitOptions
	cmd := &cobra.Command{
		Use:   "get SCAN_ID",
		Short: "Show a scan, optionally waiting until it is processed",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			id, err := strconv.ParseInt(args[0], 10, 64)
			if err != nil || id < 1 {
				return usageError("SCAN_ID must be a positive number")
			}
			c, err := g.client(env)
			if err != nil {
				return err
			}
			scan, err := c.GetScan(cmd.Context(), id)
			if err != nil {
				return err
			}
			if waitOpts.enabled {
				if scan, err = wait(cmd.Context(), c, scan, waitOpts.timeout, cmd.ErrOrStderr()); err != nil {
					return err
				}
			}
			return report(cmd.OutOrStdout(), c, scan, g.output)
		},
	}
	waitOpts.flags(cmd, false)
	return cmd
}

// maxCodeowners is the server's limit of a CODEOWNERS file.
const maxCodeowners = 64 * 1024

// readCodeowners reads a CODEOWNERS file, which is sent as it is.
func readCodeowners(path string) ([]byte, error) {
	f, err := os.Open(path) //nolint:gosec // G304: the file the user names on the command line
	if err != nil {
		return nil, usageError(fmt.Sprintf("--codeowners: %v", err))
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, maxCodeowners+1))
	switch {
	case err != nil:
		return nil, usageError(fmt.Sprintf("--codeowners: %v", err))
	case len(data) > maxCodeowners:
		return nil, usageError("--codeowners: the file is larger than 64 KiB")
	case len(data) == 0:
		return nil, usageError("--codeowners: the file is empty")
	}
	return data, nil
}
