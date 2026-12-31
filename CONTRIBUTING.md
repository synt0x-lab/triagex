# Contributing to TriageX

Thank you for your interest in contributing! This document describes how to set up a
development environment and the conventions the project follows.

## License and contributor license agreement

TriageX is licensed under the [GNU AGPL-3.0-only](LICENSE); the CI client
(`cmd/triagexctl`, `internal/ctl`, `internal/buildinfo`) is licensed under the
[Apache License 2.0](cmd/triagexctl/LICENSE).

Contributions need the [Individual Contributor License Agreement](CLA.md): you keep
your copyright and grant the project a license that includes the right to relicense.
Agree to it with the statement in the pull request template. Issues are welcome too.

Keep the license split intact: triagexctl may only import packages of the three Apache
directories (`cmd/triagexctl/license_test.go`), and every dependency that ends up in a
binary or image needs an allowed license (`scripts/licenses`, checked by every image
build).

## Development setup

| Tool | Purpose |
|---|---|
| Go (version in `go.mod`) | Backend |
| [Task](https://taskfile.dev) | Cross-platform task runner (`task` lists all tasks) |
| Docker | Local MySQL, integration tests, container builds |
| [golangci-lint](https://golangci-lint.run) v2 | Linting and formatting |
| Node.js LTS (version in `web/.node-version`) | Web UI build |

```sh
task dev:db     # MySQL 8.4 on 127.0.0.1:3306
task run        # build the web UI and the server, run the server
task web:dev    # web UI with hot reload on :5173, API proxied to `task run`
task check      # everything CI runs: lint, tests, vulnerability scan, generated-file drift
task user:create -- --username admin --display-name "Administrator"   # first login
task role:grant -- --username admin --role instance_admin             # and its role
```

To check query plans and timings against realistic volumes, fill an empty development
database with generated data. Run `task dev:seed`, which by default creates 1M findings
over 500 products (about a third of them triaged, some assigned to a seeded team member),
then `task dev:seed -- -measure`, which times the findings list. The generator only
connects to a loopback database. It refuses to run if findings already exist. Reference
numbers at 1M findings (default 128 MB buffer pool): a page of the list with structured
filters takes 4–20 ms, the largest version about 90 ms, a title search 1.2–2.6 s (a
known limitation of InnoDB FULLTEXT).

Backend-only work does not need Node.js: `go build ./...`, `go test ./...` and
`task build:api-only` produce a binary that serves the API without the web UI.

## Project layout

See [docs/project-structure.md](docs/project-structure.md). In short:
executables in `cmd/`, application code in `internal/`, organized **by domain feature**
(e.g. `internal/finding`), infrastructure in `internal/platform/`.

## Conventions

### Code

- All code, comments, documentation and commit messages are written in **English**.
- Format with `task fmt`; `task lint` must pass without new `//nolint` directives
  unless justified in the directive itself.
- Errors are wrapped with context (`fmt.Errorf("doing x: %w", err)`); never discarded silently.
- Every function performing I/O accepts a `context.Context` as its first parameter.
- Use `log/slog` with structured attributes; never log secrets, tokens or finding contents.

### Tests

- New behaviour comes with tests. Prefer table-driven tests and `t.Parallel()`.
- Tests that need external services use the `integration` build tag and
  [testcontainers-go](https://golang.testcontainers.org/) (`task test:integration`).
  A package that uses `dbtest` has a `TestMain` that calls `dbtest.Main(m)`, which removes
  its MySQL server when its tests have run.
- Parsers must include real-world sample reports under `testdata/`
  (sanitized: no real hostnames, secrets or customer data).

### Database migrations

- Migrations live in `internal/platform/database/migrations/` and are append-only:
  never edit a migration that has been released.
- Each migration has a working `-- +goose Down` section.
- Use `utf8mb4` / `utf8mb4_0900_ai_ci` and `DATETIME(6)` in UTC.

### Database queries

- Static queries are written in SQL in the owning domain package's `queries.sql` and
  compiled to type-safe Go code with [sqlc](https://sqlc.dev) into its `db/` directory
  (see `sqlc.yaml`, which has one entry per package). Never edit generated code.
- After changing a migration or a `queries.sql`, run `task sqlc` and commit the result;
  CI fails if the generated code is out of date (`task sqlc:check`).
- Domain packages wrap the generated code in a small store (e.g. `internal/settings`)
  so the rest of the code never depends on `db/` types directly.
- Integration tests get a migrated MySQL 8.4 with `dbtest.OpenMigrated(t)`: a pool of a
  DML-only application account, like the server's, with the audit key ring of the tests
  installed. Tests that tamper with the database as an attacker would use `dbtest.Root`.

### Dependencies

- Keep the dependency tree small: prefer the standard library where it is sufficient, and
  justify every new dependency in the pull request.
- Use the latest stable Go release, the latest Node.js LTS and the latest stable version
  of a library.
- No abandoned libraries: a dependency has active maintainers and a release or a
  meaningful commit within the last 12 months.
- Dependabot proposes the updates of Go modules, npm packages, GitHub Actions and the images
  in the Dockerfiles and Compose files, 14 days after a release at the earliest. Images that
  are not from Docker Hub do not wait.
- Update these by hand: the images in `.github/workflows/`, `Taskfile.yml` and
  `internal/platform/database/dbtest/dbtest.go`, and the Go and Node.js versions in `go.mod`,
  `tools/go.mod` and `web/.node-version`. Keep those two in sync with the Dockerfiles.

### Dependency vulnerabilities

- `task vuln` (govulncheck, reachability-aware, main module) and `task osv`
  (OSV-Scanner, all lockfiles including `tools/` and dev npm packages) both run in CI.
- Upgrade instead of ignoring whenever a fix exists. An ignore goes into
  `osv-scanner.toml` with a verifiable reason and an `effectiveUntil` date.

### API

- The API is code-first (huma). After changing the API, run `task openapi` and commit
  `api/openapi.yaml` and `web/src/api/schema.ts`; CI fails if either is out of date.
- Every operation requires an authenticated session by default. Making an operation
  public (`Metadata: {"public": true}`) requires updating the allowlist in
  `internal/httpapi/auth_test.go`, which makes the decision visible in review.
- A new route outside the API (not a huma operation) needs an entry in
  `internal/httpapi/attacks_integration_test.go`: either a rule in `attackSpec` that says who
  may use it, or a line in `leftOut` with the reason why it is not attacked. Without one,
  `TestAttacks` fails with `GHX-RULE-01`.
- Security-relevant changes (logins, permission or configuration changes) are recorded
  with `audit.Recorder` in the same transaction as the change. Audit details must never
  contain secrets.

### Web UI

- Lives in `web/`; `task web:lint`,
  `task web:test` and `task web:fmt` mirror the Go tasks.
- Every user-visible string goes through i18next (`t('…')`) and is added to **all**
  files in `web/src/locales/`; a test fails on missing keys.
- The UI must work under the strict Content-Security-Policy: no inline `<script>` or
  `<style>`, no `style="…"` markup, no third-party origins (CDNs, fonts, analytics).
  Setting styles from React (`style={…}`) is fine.
- Dependencies are installed with `npm ci` and pinned exactly; install scripts are
  disabled (`web/.npmrc`). Justify every new dependency in the pull request.

### Commits and pull requests

- Use [Conventional Commits](https://www.conventionalcommits.org/)
  (`feat:`, `fix:`, `docs:`, `refactor:`, `test:`, `chore:`, `build:`, `ci:`).
- Keep pull requests focused; describe *why*, not only *what*.
- Explain significant design decisions in the pull request: the reason and the alternatives
  you rejected. Record security-relevant ones in the
  [threat model](docs/security/THREAT_MODEL.md) as well.


## Reporting security issues

Do **not** open public issues for vulnerabilities. See [SECURITY.md](SECURITY.md).
