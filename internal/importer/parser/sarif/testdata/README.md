# SARIF test data

`reports/` holds real reports produced by running the tools; `golden/` holds the
normalized parser output for each of them (`go test -update` rewrites it, review the
diff). `fuzz/` holds fuzz inputs that once failed and now serve as regression tests.

| Report | Tool and version | Command | Scanned project | Generated |
|---|---|---|---|---|
| `osv-scanner-2.7.1.sarif` | OSV-Scanner 2.7.1 | `go tool -modfile=tools/go.mod osv-scanner scan source --format sarif --no-call-analysis go --recursive .` | This repository (without `osv-scanner.toml`, so accepted advisories appear) | 2026-11-14 |
| `govulncheck-1.9.0.sarif` | govulncheck v1.9.0 | `go tool -modfile=tools/go.mod govulncheck -format sarif ./...` | This repository | 2026-11-14 |
| `golangci-lint-2.15.0-gosec.sarif` | golangci-lint 2.15.0 (gosec only) | `golangci-lint run --output.sarif.path=gosec.sarif ./...` with a config enabling only `gosec` | `demo/main.go.txt`, a deliberately insecure demo program (rename to `main.go` with a `go.mod` to rerun) | 2026-11-14 |
| `gitleaks-8.30.1.sarif` | gitleaks 8.30.1 (the pinned `GITLEAKS_IMAGE` of `Taskfile.yml`; the report says `v8.0.0`, a constant in gitleaks) | `gitleaks git /tmp/repo --report-format sarif --report-path gitleaks.sarif --exit-code 0` | [trufflesecurity/test_keys](https://github.com/trufflesecurity/test_keys) at `0416560b1330d8ac42045813251d85c688717eaf`, a public repository of deliberately leaked test keys; **redacted**: every snippet replaced by `REDACTED-SECRET-n`, author e-mail addresses by `redacted@example.com` | 2026-11-23 |

What the samples cover, besides the happy path:

- OSV-Scanner reports absolute `file:///C:/...` URIs without `originalUriBaseIds`, uses
  `-1` for unset indexes, puts the aliases in the non-standard rule property
  `deprecatedIds` and a `security-severity` on most rules.
- govulncheck uses `note` for vulnerabilities whose vulnerable symbols are not
  called, `%SRCROOT%` without declaring it, and `semanticVersion` instead of `version`.
- golangci-lint reports the linter (`gosec`) as the rule ID for every result and puts
  the real rule (`G304`, ...) only in the message; there are no rules, fingerprints or
  snippets, so identity falls back to path and line.
- gitleaks tags nothing, puts the raw secret into `region.snippet` and commit metadata
  (SHA, author, e-mail, date, message) into `partialFingerprints`. It is recognized by
  its driver name; before the end-of-M3 review its results were weaknesses that kept the secret as
  their snippet, and all results of a rule by one author shared the fingerprint
  `author:...` (`TestGitleaksSample`). The redaction keeps the report's structure; a
  real secret must never be committed here (the repository's own gitleaks scan has no
  allowlist for this file).

Edge cases that no sample covers (results before the tool, extensions, suppressions,
message strings, base URIs, ...) are tested with inline reports in `sarif_test.go`.
