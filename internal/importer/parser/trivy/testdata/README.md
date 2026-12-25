# Trivy test data

`reports/` holds real reports produced by running Trivy; `golden/` holds the
normalized parser output for each of them (`go test -update` rewrites it, review the
diff). `fuzz/` holds fuzz inputs that once failed and now serve as regression tests.

All reports were generated on 2026-11-14 with the official image (`aquasec/trivy`,
Trivy 0.76.2) and a persistent cache volume:

| Report | Command | Scanned target |
|---|---|---|
| `trivy-0.76.2-image-alpine.json` | `trivy image --format json --list-all-pkgs alpine:3.10` | The public `alpine:3.10` image (end of life; one vulnerability left in the database). `--list-all-pkgs` asks for the `Packages` arrays, which the parser reads as the version's components with their licenses; Trivy 0.76.2 writes them for the other scans too. |
| `trivy-0.76.2-fs-demo.json` | `trivy fs --format json --scanners vuln,misconfig,secret /src` | A small demo directory: `go.mod` requiring `golang.org/x/text v0.3.5`, an npm `package-lock.json` with `lodash 4.17.15` and `minimist 1.2.5`, a `Dockerfile` based on `alpine:3.10` using `ADD` with a URL, a Kubernetes Deployment with a privileged container, and an `.env` file with a randomly generated, never valid GitHub token (masked by Trivy). |
| `trivy-0.76.2-repo.json` | `trivy repo --format json https://github.com/knqyf263/trivy-ci-test` | Trivy's public CI test repository (Rust and Python lock files). The commit `Author` and `Committer` fields were replaced with `redacted <redacted@example.com>`; the parser does not read them. |

What the samples cover, besides the happy path: `UNKNOWN`-free but mixed severities,
CVSS from several vendors (2.0, 3.1 and 4.0 vectors), advisory IDs that are not CVEs
(`NSWG-ECO-516`), `VendorIDs` with GHSA and GO aliases, a file system scan without a
Git remote (no target identity), a remote repository with branch metadata,
misconfigurations without a resource (identity by snippet), and a masked secret.

Edge cases that no sample covers (images from tar files, items before `Target`,
Kubernetes reports, exceptions, ...) are tested with inline reports in `trivy_test.go`.
