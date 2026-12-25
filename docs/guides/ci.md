# Uploading scans from CI/CD

TriageX imports scan reports that CI/CD pipelines upload with **triagexctl**, its
command-line client, and can
fail a pipeline on what it knows about the findings with quality gates.
This guide sets
up a service account, installs the client and shows pipelines for GitHub Actions and
GitLab CI.

Supported formats: **SARIF 2.1.0** (`--format sarif`: CodeQL, Semgrep, golangci-lint,
govulncheck, OSV-Scanner, Trivy and many more), **Trivy JSON** (`--format trivy`), the
DAST and network scanners below, and **SBOMs** in CycloneDX and SPDX JSON (see
[SBOMs](#sboms)).

## 1. Service account and token

1. In the web UI, open **Service accounts → New service account** and choose the team
   that owns the products the pipeline scans. A team owner or an instance administrator
   can do this.
2. On the service account page, grant the **Service account** role on the team, or only
   on the product, to keep the token's reach small. It can upload scans and read their
   status, but cannot download reports or read findings. For [quality gates](#quality-gates),
   grant the **Service account (reader)** role instead: it can also read the findings in
   its scope.
3. Create an **API token** with a name that says where it is used (`github-actions`) and
   an expiry. Copy it: it is shown only once.
4. Store it as a secret of the CI system (see below), never in the repository.

Rotate tokens before they expire: create a new one, update the secret, revoke the old
one. Every upload is in the audit log with the token that made it.

## 2. Install triagexctl

- **Container image** (linux/amd64, linux/arm64): `ghcr.io/synt0x-lab/triagexctl:<version>`,
  non-root, with a busybox shell for CI job scripts.
- **Binary** for Linux, macOS and Windows (amd64, arm64): the
  `triagexctl_<version>_<os>_<arch>` archives of a
  [release](https://github.com/synt0x-lab/triagex/releases).
- **Go toolchain** (any platform):
  `go install github.com/synt0x-lab/triagex/cmd/triagexctl@v<version>`
- **From source**: `task build:ctl` builds `bin/triagexctl`; `task docker:build:ctl`
  builds the container image.

Pin a version, better the image digest, so that pipelines do not change under you, and
verify what you pin ([verifying releases](verifying-releases.md)). triagexctl is licensed
under the Apache License 2.0, unlike the AGPL-licensed server, so that it can be baked
into any CI image.

## 3. Configuration

| Setting | Source |
|---|---|
| Server | `TRIAGEX_URL` or `--url`, e.g. `https://triagex.example.com`. `http://` is accepted only for `localhost`. |
| Token | `TRIAGEX_TOKEN`, or a file with the token: `TRIAGEX_TOKEN_FILE` / `--token-file`. There is no token flag, on purpose. |
| Product | `--product` / `-p` or `TRIAGEX_PRODUCT`: the product's slug (shown on the product page) or ID. |

### Which asset and version?

Every import updates the findings of one **asset** (repository, container image, …) and
one **version** (branch, tag, release) of it. Findings missing from a new report of the
same tool are mitigated, so the version matters: scans of `main` and of a feature branch
must not overwrite each other.

- **Trivy image and repository reports** name their asset; the image tag becomes the
  version.
- **SARIF reports** name their repository only if the tool records version control
  information. Use `--from-ci`: it takes the repository URL and the branch (or the tag,
  as a release) of the current GitHub Actions or GitLab CI job. Pull and merge requests
  count for their source branch. `--from-ci` only fills what is not given and only for
  repositories.
- Otherwise, name them: `--asset-type repository --asset https://github.com/acme/checkout
  --version main`.

Assets that do not exist yet are created by the import, unless the product turns
**Imports may create assets** off.

### Formats

| `--format` | Tool and file |
|---|---|
| `sarif` | Any SARIF 2.1.0 report (CodeQL, Semgrep, gosec, golangci-lint, OSV-Scanner, gitleaks, …) |
| `trivy` | Trivy JSON (`trivy … -f json`) |
| `zap-json`, `zap-xml` | OWASP ZAP traditional JSON or XML report (`zap-baseline.py -J report.json`, `-x report.xml`); upload one of them per site, since the same findings uploaded in both formats are kept apart as two tools' findings |
| `burp-xml` | Burp Suite: select the issues, **Report selected issues** → XML |
| `nessus` | Nessus: export the scan as `.nessus` |
| `cyclonedx` | CycloneDX 1.4–1.7 JSON SBOM (`syft … -o cyclonedx-json`, `trivy … --format cyclonedx`, cdxgen, Dependency-Track) |
| `spdx` | SPDX 2.2 or 2.3 JSON SBOM (`syft … -o spdx-json`, `trivy … --format spdx-json`, Microsoft's sbom-tool, GitHub's dependency graph export) |

**DAST reports** (ZAP, Burp) name their sites; each site (origin) is one
`web_application` asset, and a finding is one rule at one method, URL and parameter.
The requests and responses in a report are never imported, but they make the report
sensitive like a report with secrets (see below). Burp's export can leave them out
(**Include request** / **Include response** off), which keeps the report readable for
team roles.

**Nessus** reports name their hosts; each host is one `host` asset, by the name Nessus
scanned it as. Scan by host name rather than IP address where addresses change.
Informational results are skipped. When Nessus could not log in to a host, the scan
shows a warning: local checks did not run, and the host looks cleaner than it is. Such
a host is imported as **partial**: new findings are added, but nothing is mitigated
there, since a finding that a local check no longer reports was not checked. Configure
credentialed scans for hosts you gate on, and add `--fail-on warnings` to stop the
pipeline when a login fails.

### SBOMs

An SBOM lists the packages of what was scanned.
TriageX keeps them as the **components** of the version, per tool: the next full SBOM
of the same tool replaces that tool's list, so a Syft SBOM and a cdxgen SBOM of one
version are kept side by side. A partial upload (`--partial`) adds and updates
components and removes none. The **Components** page answers "which versions of my
products contain this package"; containing a package does not mean being affected by
its vulnerabilities, which only findings say.

```sh
syft ghcr.io/acme/shop:1.4.0 -o cyclonedx-json=sbom.cdx.json
triagexctl scan upload --format cyclonedx --product shop sbom.cdx.json
```

- The asset and version come from the SBOM (the image of an OCI package URL, or the
  repository of the described package) or, as for every format, from `--asset` and
  `--version`. Name them when the SBOM describes a directory or a file.
- **Vulnerabilities** in a CycloneDX SBOM (Trivy, Grype and Dependency-Track write
  them) become findings like those of any scanner, one per affected component. The VEX
  analysis of a vulnerability (`not_affected`, …) is shown in the finding's description
  and **not** applied: triage the finding in TriageX.
- An SBOM holds at most 100,000 components (`too_many_components` otherwise). Groupings
  without a package URL (applications, files, containers) are not components; the scan
  counts them as skipped (`not_a_package`).
- Direct and transitive dependencies are taken from the SBOM's dependency graph where it
  has one; components it does not place are `unknown`.
- **Trivy JSON reports** are read the same way: their packages are the components of
  the version in Trivy's scope, next to its findings.

#### Licenses

The licenses of components are checked against the instance's **license policy**,
which the Security Leads keep on the
License policy page. A denied license gives a finding of kind `license` with severity
high, a license to review one with severity medium, in the same scope as the
component: the next full SBOM of the tool mitigates the findings of packages it no
longer lists. Like other findings, they count in quality gates and SLAs, and a gate
`new:high` fails on a newly added GPL package under the default policy:

```sh
triagexctl scan gate "$scan" --fail-on new:high
```

- Licenses are read as SPDX expressions in any case; deprecated IDs and common names
  ("Apache License 2.0") are understood. A license the policy cannot place is
  "unrecognized" (`review` by default); a package without license data is `allowed`
  by default, since many generators report none.
- Packages of operating system distributions (Debian, Alpine, RPM) are not checked
  unless the policy says so: an image ships them as its distribution built them.
- An exception for one package is a triage decision on its finding (risk accepted,
  with the approval policy and an expiry), not a change of the policy.
- Generators differ: by default Syft reports no licenses for the Go modules of a
  binary, and Trivy none for language packages whose license it cannot find in the
  scanned tree. Where licenses matter, let the generator look them up (for Syft,
  `SYFT_GOLANG_SEARCH_REMOTE_LICENSES=true`) or use one that reads package metadata.

### Reports with several targets

A Nessus scan of a network, or a ZAP scan that followed links to another site, covers
several assets. Without `--asset`, every target is imported into its own asset and
version, in one transaction; the scan lists them, and gates count findings over all of
them:

```
Scan 131 (nessus, product infra): succeeded – 3 targets
  41 findings (2 critical, 9 high, 30 medium); 5 new, 36 unchanged, 0 reopened, 2 mitigated
  host db1.example.internal @ current: 17 findings
  host db2.example.internal @ current: 12 findings
  host web1.example.internal @ current: 12 findings
  WARN  credentialed checks failed on host web1.example.internal: local checks did not run, so nothing was mitigated there
```

Which targets become assets:

- A target **with findings** of a Nessus report creates its asset, like the single
  target of any report.
- A target **without findings** (a clean host or site) only closes the findings of an
  asset that already exists; it never creates one. A host or site you fixed completely
  is closed; a clean host that was never imported is ignored.
- A **DAST report** (ZAP, Burp) with several sites creates **no assets**: a ZAP scan
  reports passive alerts on every origin the spider touched, CDNs and analytics
  included. Only sites that already exist as assets of the product are imported; the
  others are skipped (`other_target`) with the warning `unknown_target`, which names up
  to 20 of them. Name the site with `--asset` on the first upload (or add it to the
  product); archive an asset to stop importing a third-party origin. A report with a
  single site creates its asset as before.
- A scan none of whose targets is an asset succeeds with no target and changes
  nothing; finding rules pass on it.

Burp Suite exports list issues only: a host without issues is not in the report, so
its findings stay open. To close the findings of a host, upload its report with
`--asset`.

With `--asset-type` and `--asset`, only that target is imported and the others are
skipped (`other_target`); the scan fails with `target_not_in_report` when the report
does not contain it. A report may have at most `import.max_targets_per_scan` targets
(default 1000). Hosts and web applications have a single version (`current`), so
`--version` and `--baseline` do not apply to them; gate with `new` and `active` rules.

### Secret scanners

Results of secret scanners (Trivy's secret scanning; in SARIF: gitleaks, TruffleHog,
detect-secrets, ggshield, Nosey Parker, Kingfisher, or any result tagged `secret` or with
CWE-798/259) become findings of kind `secret` that keep the file and line, never the
matched value. The uploaded report still contains it, so:

- only the security roles (Security Lead, Analyst, Auditor) can download such a report;
  team roles see "contains secrets" on the scan page;
- it is deleted after `import.secret_report_retention` (default 7 days), even when it is
  the latest report of its tool and version. The findings stay.

gitleaks has no `secret` tag in its SARIF output and is recognized by its tool name, so
keep the name when wrapping it. Rotate a leaked credential; deleting it from the code
does not make it secret again.

### Waiting for the result

Without `--wait`, triagexctl returns as soon as the report is stored (202). With
`--wait`, it waits until the report is processed (`--wait-timeout`, default 30 min) and
prints the counts and the changes:

```
Scan 128 (sarif, product checkout): succeeded – repository github.com/acme/checkout @ main
  12 findings (1 high, 11 medium); 2 new, 10 unchanged, 0 reopened, 3 mitigated
https://triagex.example.com/scans/128
```

`-o json` prints the scan as the API returns it, for further processing with jq.

### Exit codes

| Code | Meaning |
|---|---|
| 0 | Uploaded (and with `--wait`: processed, or `superseded` by a newer upload of the same tool and version) |
| 1 | Error: network, server, authentication or authorization |
| 2 | Invalid usage: flags, arguments, configuration |
| 3 | The scan was processed and failed, e.g. an invalid report (the error code is printed) |
| 4 | `--wait` gave up; the scan is still processed and can be followed with `triagexctl scan get ID --wait` |
| 5 | A quality gate rule (`--fail-on`) failed |

Without `--fail-on`, triagexctl does not fail a pipeline because of findings. Whether an
unreachable TriageX should fail the pipeline is your choice: see `continue-on-error` and
`allow_failure` below.

### Quality gates

`--fail-on RULE` (repeatable, up to 10) fails the job with exit code 5 when a rule
matches. It implies `--wait`. Rules count findings that are open and **new or confirmed**
at or above a severity (critical, high, medium, low or info; the effective severity after
an override, and an unknown severity counts as critical):

| Rule | Fails when |
|---|---|
| `new:SEVERITY` | this scan detected such a finding first, or found it again after it was mitigated, in the scanned version |
| `active:SEVERITY` | the scanned version has such a finding, whichever scan found it |
| `overdue:SEVERITY` | the scanned version has such a finding past its SLA due date (only on versions in state active or maintained; see the SLA policy in TriageX) |
| `introduced:SEVERITY` | the scanned version has such a finding and it is **not open in the baseline** version: the branch introduces it, or brings it back after the baseline fixed it (see [branch gates](#branch-gates)) |
| `warnings` | the scan has a warning: credentialed checks of a host failed, or a target is unknown (no severity; see [reports with several targets](#reports-with-several-targets)) |

Instead of a severity, the part after the colon can select findings by
[vulnerability intelligence](operations.md#vulnerability-intelligence),
whatever their severity:

| Selector | Counts findings whose CVE |
|---|---|
| `kev` | is in the CISA Known Exploited Vulnerabilities catalog: `new:kev`, `active:kev`, `introduced:kev` |
| `epss>=X` | has an EPSS score of at least X, X being 0 to 0.10 in steps of 0.01 or 0.15 to 1 in steps of 0.05: `new:epss>=0.5`, `active:epss>=0.1` |

These rules use the data loaded in TriageX at the time of the request: a new KEV
catalog can make a rerun fail that passed before. **Without loaded data they fail**:
counting no matches in data that is not there would pass them on nothing,
so load the files or switch on the download before using them. Stale data (KEV older
than 14 days, EPSS older than 7) is used, and printed as a warning.

The selector can also be the [risk score](operations.md#risk-score):

| Selector | Counts findings whose risk score |
|---|---|
| `risk>=N` | is at least N, 0 to 100: `active:risk>=80`, `new:risk>=60` |
| `p1`, `p2`, `p3` | is in that priority band or a higher one, with the thresholds of the risk policy: `introduced:p1`, `active:p2` |

Like the intelligence rules, they use the scores and thresholds at the time of the
request: a new risk policy can change the result of a rerun. After a change of the
risk policy or of the product's context, the product's findings are scored again in
the background (a few minutes for millions of findings); meanwhile `active`,
`overdue` and `introduced` rules may count findings with their earlier scores, and the
result says so with a warning. `new` rules are not affected: an upload scores its own
findings.

Warnings do not change the result. With `--strict`, a rule that passes with a warning
fails instead (exit 5), for pipelines that must not pass on stale data:

```sh
triagexctl scan upload --format trivy --fail-on active:kev --fail-on active:p1 --strict report.json
```

```sh
triagexctl scan upload --format sarif --from-ci --fail-on new:high --fail-on active:critical results.sarif
```

```
Scan 129 (sarif, product checkout): succeeded – repository github.com/acme/checkout @ main
  13 findings (1 critical, 1 high, 11 medium); 1 new, 12 unchanged, 0 reopened, 0 mitigated
https://triagex.example.com/scans/129
Quality gate FAILED (scan 129, version main)
  FAIL  new:high: 1 finding
        critical CVE-2026-1234 pkg:golang/example.com/lib – Remote code execution in lib
                 https://triagex.example.com/findings/4711
  pass  active:critical
```

The gate is evaluated **at the time of the request** with the current triage state. Once
the security team decides the failing findings (false positive, accepted risk, not
applicable), rerunning the job passes, without changing the pipeline. A pending proposal
does not count as a decision. `triagexctl scan gate SCAN_ID --fail-on RULE` gates an
existing scan again, e.g. in a separate job. With `-o json`, triagexctl prints
`{"scan": …, "gate": …}`.

The token needs the **Service account (reader)** role: gates list the failing findings,
which needs read access to them. A scan that was superseded by a newer upload changed
nothing, so its `new` rules pass and `active` rules evaluate the version.

### Branch gates

On a feature branch, `active:high` fails on every high finding of the branch, including
those that were already open on `main` before the branch existed, and `new:high` fails
on all of them in the first scan of the branch. `introduced:SEVERITY` fails only on what
the branch adds compared with a **baseline** version:

- The baseline is the asset's **default version** (usually `main`), or the version named
  by `--baseline NAME` (exact name, a version of the same asset; anything else is an
  error, there is no fallback). `--baseline` without an `introduced` rule is an error.
- A finding counts when its occurrence in the baseline is missing or **mitigated**: a
  branch that brings back a fixed vulnerability fails.
- Findings are compared by identity, not by tool: Trivy on `main` and Grype on the
  branch see the same CVE in the same package as one finding.
- On the baseline itself, `introduced` behaves like `new`, so one rule set fits every
  branch and `main`.

```sh
triagexctl scan upload --format sarif --from-ci   --fail-on introduced:high --fail-on active:critical results.sarif
```

```
Quality gate FAILED (scan 131, version feature/login)
  baseline: main (default version)
  WARN  Grype (sarif) never scanned main: all its findings count as introduced
  FAIL  introduced:high: 1 finding
        high     CVE-2026-2345 pkg:npm/jsonwebtoken – Signature bypass in jsonwebtoken
                 https://triagex.example.com/findings/4712
  pass  active:critical
```

The comparison is only as good as the baseline's scans: **scan the baseline with the
same tools**, on every push to it. A tool that never scanned the baseline makes all its
findings "introduced"; the result names such tools (and says when the baseline was never
scanned at all).

Recommended rules: `introduced:high` together with `active:critical`. A finding that is
open on the baseline passes `introduced` rules on every branch until it is fixed there;
`active:critical` keeps the most severe ones failing everywhere, and the findings of the
baseline are visible on its version page.

### Job summary and merge request comments

Once a scan is processed (`--wait` or `--fail-on`), and for `scan gate`, triagexctl
writes a Markdown summary: the scan and its changes, findings by severity, the baseline,
each rule's result, up to 20 failing findings with links to TriageX, and, with a gate,
the five upgrades that fix the most findings
(remediation view).

- In **GitHub Actions** it is appended to the job summary automatically
  (`$GITHUB_STEP_SUMMARY`); `--no-step-summary` turns that off.
- `--summary-file PATH` appends it to a file (created with mode 0600), for GitLab or for
  a comment step.
- A summary that cannot be written, or a remediation view that cannot be read, is a
  warning; the exit code stays that of the upload and the gate.

Titles, package names and other report text are written as literal code, so a report
cannot add links, images, HTML or `@mentions` to the summary or the comment.

triagexctl does not post comments itself; that is a step of the pipeline with the token
it already has. GitHub (the job needs `pull-requests: write`):

```yaml
      - name: Upload to TriageX
        id: triagex
        run: triagexctl scan upload --format sarif --from-ci --summary-file triagex.md \
               --fail-on introduced:high --fail-on active:critical results.sarif
      - name: Comment on the pull request
        if: always() && github.event_name == 'pull_request' && hashFiles('triagex.md') != ''
        env:
          GH_TOKEN: ${{ github.token }}
        run: gh pr comment ${{ github.event.pull_request.number }} --body-file triagex.md
```

GitLab (a project or group access token with the `api` scope and the Reporter role, as
a masked variable `GITLAB_COMMENT_TOKEN`):

```yaml
  script:
    - triagexctl scan upload --format sarif --from-ci --summary-file triagex.md
        --fail-on introduced:high --fail-on active:critical semgrep.sarif
  after_script:
    - |
      if [ -n "$CI_MERGE_REQUEST_IID" ] && [ -s triagex.md ]; then
        curl --fail --silent --show-error --request POST \
          --header "PRIVATE-TOKEN: $GITLAB_COMMENT_TOKEN" \
          --data-urlencode "body@triagex.md" \
          "$CI_API_V4_URL/projects/$CI_PROJECT_ID/merge_requests/$CI_MERGE_REQUEST_IID/notes"
      fi
```

The `triagexctl` image has no `curl`; run the comment step in an image that has it, or
use the GitLab CLI (`glab mr note`).

### Partial scans

Scans that cover only part of an asset (one module of a monorepo, an incremental scan)
must not mitigate findings of the rest: upload them with `--partial`.

Uploads with a token are full scans by default. Uploads in the web UI (and API requests
with a session) are partial unless "Full scan" is chosen, which needs the permission to
triage findings.

### Held mitigations

A full scan that would mitigate **unusually many** of the open findings of its tool and
version at once (by default at least half and at least 10; the triage policy's
`mitigation_hold`) does not mitigate them. A broken or forged report, such as an empty
one, then cannot close the findings and pass the gate:

- The findings stay open and the scan's quality gate **fails**, whatever the rules say.
- A second person who triages findings (Security Analyst or Lead, Security Champion)
  checks the scan's held findings on its page or in the "Held scans" tab of the
  proposal inbox, and confirms or discards them. The uploader, here the service account,
  never can.
- The next scan of the same tool and version decides again: if the findings really are
  fixed, a confirmation of the newer scan is needed; if they are reported again, nothing
  is held.

```
Scan 130 (sarif, product checkout): succeeded – repository github.com/acme/checkout @ main
  0 findings; 0 new, 0 unchanged, 0 reopened, 0 mitigated, 13 held
  13 mitigations held: unusually many at once, they stay open until a second person confirms them on the scan's page
https://triagex.example.com/scans/130
Quality gate FAILED (scan 130, version main)
  FAIL  13 mitigations held as unusual: a second person confirms them on the scan's page
  pass  new:high
```

## 4. GitHub Actions

Tool and image versions in the examples are illustrations: use current releases.

Store the token as a repository or organization secret `TRIAGEX_TOKEN`. Secrets are not
passed to workflows of pull requests from forks, so uploads from forks fail with exit
code 2 (no token). Run the upload only for pushes, or for pull requests from the same
repository.

```yaml
name: Security scans

on:
  push:
    branches: [main]
    tags: ["v*"]
  pull_request:

permissions:
  contents: read

jobs:
  scan:
    runs-on: ubuntu-latest
    env:
      TRIAGEX_URL: https://triagex.example.com
      TRIAGEX_TOKEN: ${{ secrets.TRIAGEX_TOKEN }}
      TRIAGEX_PRODUCT: checkout
    steps:
      - uses: actions/checkout@v4
      - uses: actions/setup-go@v5
        with:
          go-version-file: go.mod

      - name: Install tools
        run: |
          go install golang.org/x/vuln/cmd/govulncheck@v1.1.4
          go install github.com/synt0x-lab/triagex/cmd/triagexctl@v0.1.0

      - name: govulncheck
        run: govulncheck -format sarif ./... > govulncheck.sarif

      - name: Upload to TriageX
        if: github.event_name == 'push' || github.event.pull_request.head.repo.full_name == github.repository
        # Do not fail the build when TriageX is unreachable; drop this to enforce uploads.
        continue-on-error: true
        run: triagexctl scan upload --format sarif --from-ci --wait govulncheck.sarif
```

Container images:

```yaml
      - name: Trivy
        run: |
          docker run --rm -v /var/run/docker.sock:/var/run/docker.sock \
            aquasec/trivy:0.76.2 image --format json ghcr.io/acme/checkout:1.4.2 > image.trivy.json
      - name: Upload to TriageX
        run: triagexctl scan upload --format trivy --wait image.trivy.json
```

The image reference names the asset (`ghcr.io/acme/checkout`) and the tag the version
(`1.4.2`). Scanning an image tagged with the commit SHA creates a version per commit;
scan a stable tag instead, or name the version with `--version`.

Pin third-party actions to commit SHAs in production workflows.

## 5. GitLab CI

Store the token as a **masked** CI/CD variable `TRIAGEX_TOKEN` (protect it if only
protected branches and tags should upload), or as a variable of type **File** named
`TRIAGEX_TOKEN_FILE`: GitLab then puts the token into a file and the variable holds its
path.

```yaml
stages: [test, report]

variables:
  TRIAGEX_URL: https://triagex.example.com
  TRIAGEX_PRODUCT: checkout

semgrep:
  stage: test
  image: semgrep/semgrep:1.140.0
  script:
    - semgrep scan --config auto --sarif --output semgrep.sarif
  artifacts:
    paths: [semgrep.sarif]

triagex:
  stage: report
  needs: [semgrep]
  image:
    name: ghcr.io/synt0x-lab/triagexctl:0.1.0
    # The image's entrypoint is triagexctl; GitLab needs a shell to run the script.
    entrypoint: [""]
  # Do not fail the pipeline when TriageX is unreachable; drop this to enforce uploads.
  allow_failure:
    exit_codes: [1, 4]
  script:
    - triagexctl scan upload --format sarif --from-ci --wait semgrep.sarif
```


## 6. Other CI systems

triagexctl works anywhere it can reach the server. Without `--from-ci`, name the asset
and version explicitly from the CI system's variables, for example in Jenkins:

```sh
triagexctl scan upload --format sarif --wait \
  --asset-type repository --asset "$GIT_URL" --version "$BRANCH_NAME" results.sarif
```

Reports can also be piped: `trivy image -f json … | triagexctl scan upload --format trivy -`
(standard input is not retried on network errors).

## 7. Troubleshooting

| Message | Cause |
|---|---|
| `no API token: set TRIAGEX_TOKEN …` (exit 2) | The secret is not available to this job, e.g. a pull request from a fork. |
| `server answered 401 …` | The token is wrong, expired or revoked: check the secret and the token on the service account page. |
| `server answered 403 …` | The service account has no `service_account` (or `service_account_reader`) role on the product or its team; for quality gates it needs `service_account_reader`. The hint names the role. |
| `server answered 404 …` | The product does not exist or is outside the service account's scope. |
| `server answered 409 …` | The asset does not exist and the product does not let imports create assets (create the asset first, or allow it), or the product, its team or the asset is archived. The message says which. |
| `server answered 413 …` | The report is larger than `import.max_upload_size` even compressed. |
| `scan failed: no_asset` (exit 3) | Neither the upload nor the report names the asset: use `--from-ci` or `--asset-type`/`--asset`. |
| `scan failed: invalid_json`, `invalid_xml`, `invalid_report` (exit 3) | The file is not a report of the given `--format`. |
| `scan failed: element_too_large` (exit 3) | An element of the report is larger than 16 MiB, usually a huge response in a DAST report: export without requests and responses. |
| `scan failed: target_not_in_report` (exit 3) | The report has several targets and none is the `--asset` given: drop `--asset` to import all, or name one of the report's hosts or sites. |
| `scan failed: too_many_targets` (exit 3) | The report covers more hosts or sites than `import.max_targets_per_scan`: split the scan. |
| `scan failed: not_versioned` (exit 3) | `--version` was given for hosts or web applications, which have one version: drop it. |
| `quality gate failed: new:high` (exit 5) | The listed findings need work: fix them, or have them triaged in TriageX and rerun the job. |
| `FAIL  active:kev: no KEV data applied to the findings yet` (exit 5) | No KEV catalog (or no EPSS file, for `epss>=` rules) was loaded, or the first one is still being applied: load it or switch on the download (see [vulnerability intelligence](operations.md#vulnerability-intelligence)). |
| `WARN  active:kev: the KEV data of … is stale` | The data is older than 14 days (KEV) or 7 days (EPSS); the rule used it. Update it; with `--strict` the rule fails. |
| `WARN  active:p1: the product's risk scores are being recomputed …` | A change of the risk policy or of the product's context is being applied; rerun in a few minutes. With `--strict` the rule fails. |
| `quality gate failed: warnings` (exit 5) | The scan output lists the warnings: fix the scanner's credentials, or name the unknown site with `--asset` or add it to the product. |
| `WARN  unknown target web_application https://…` | A DAST report with several sites names a site that is not an asset of the product: nothing of it was imported. See [reports with several targets](#reports-with-several-targets). |
| `… – no target imported` | None of the report's targets is an asset of the product (first upload of a multi-site DAST report): name the site with `--asset`. |
| `--fail-on …: use new:SEVERITY, active:SEVERITY, overdue:SEVERITY or introduced:SEVERITY …, kev, epss>=X, risk>=N or p1 to p3, or warnings` (exit 2) | A rule is misspelled, an EPSS threshold is not one of the allowed values (`epss>=0.12`), or a risk selector is out of range (`risk>=101`, `p4`); nothing was uploaded. |
| `--baseline is only used by introduced:SEVERITY rules` (exit 2) | Add an `introduced` rule or drop `--baseline`; nothing was uploaded. |
| `server answered 422 … baseline: "…" is not a version of the scanned asset` | The baseline name is misspelled (names are case-sensitive) or belongs to another asset. |
| `WARN  … never scanned main` | Every finding of that tool counts as introduced: scan the baseline with the same tool. |
| `warning: summary: …` | The Markdown summary could not be written or completed; the job's result is unaffected. |

The scan page in the web UI (the link triagexctl prints) shows every scan's status,
error, counts and changes.
