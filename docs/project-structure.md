# Project structure

## 1. Principles

- Follow the official Go guidance ([Organizing a Go module](https://go.dev/doc/modules/layout)):
  executables under `cmd/`, application code under `internal/`.
  `golang-standards/project-layout` is **not** an official standard.
- **Single repository** (monorepo) for backend, frontend, deployment and docs.
- **Package by feature (domain), not by layer**: `internal/finding`, not `internal/services`.
  Each domain package owns its types, business logic and storage queries.
- Technical infrastructure (database, jobs, storage, outbound HTTP) lives in
  `internal/platform/`.
- HTTP transport is a thin layer that calls domain services.
- No `pkg/`: nothing in the repository is a public Go API.
- Cross-platform tooling: **Taskfile** (go-task) instead of Make, so Windows,
  macOS and Linux contributors share the same commands.

## 2. Layout

The package comment of each Go package says what it does and how; this tree only shows
where things are.

```
triagex/
├── cmd/
│   ├── triagex/                 # Server binary: `triagex serve`, `triagex migrate`, `triagex user`, ...
│   └── triagexctl/              # CLI for CI/CD: uploads scans, evaluates quality gates.
│                                # Depends only on internal/ctl and internal/buildinfo (Apache-2.0)
│
├── internal/
│   ├── app/                     # Composition root: wires config, stores, services, HTTP server, workers
│   ├── buildinfo/               # Version information injected at build time
│   ├── cli/                     # `triagex` commands (cobra)
│   ├── config/                  # Configuration loading and validation (koanf)
│   ├── ctl/                     # triagexctl: REST client, streaming upload, CI detection, exit codes
│   │
│   ├── httpapi/                 # HTTP transport (huma + chi)
│   │   ├── middleware/          # Middleware shared by all endpoints
│   │   ├── v1/                  # API v1 operations, grouped by resource
│   │   ├── router.go, server.go
│   │   └── spa.go               # Serves the embedded web UI
│   │
│   ├── auth/                    # Login, sessions, second factor, single sign-on (OIDC), API tokens
│   ├── authz/                   # Roles, scopes, permission checks and list scopes (roles.md)
│   ├── access/                  # Role assignments, user and service account administration
│   ├── user/                    # User accounts: identity data, password hash, throttling state
│   ├── secrets/                 # Encryption of stored secrets with the secrets key ring
│   ├── audit/                   # Append-only, tamper-evident audit log: recording
│   ├── auditlog/                # Authorized reading of the audit log (separate from audit to
│   │                            # avoid an import cycle with authz)
│   ├── settings/                # Instance-wide settings
│   │
│   ├── catalog/                 # Teams, products, assets, versions, tags, identity normalization
│   ├── importer/                # Import pipeline: upload → parse → resolve asset → deduplicate → persist
│   │   └── parser/              # Parser interface, registry, normalized finding model
│   │       ├── internal/        # Shared streaming JSON and XML readers, limits, HTTP message filter
│   │       ├── parsertest/      # Harness: golden files, fuzzing, bounded-memory check
│   │       └── sarif/, trivy/, zap/, burp/, nessus/, cyclonedx/, spdx/
│   │                            # One package per tool or format; its package comment is the mapping
│   │                            # reference, testdata/ holds sample reports, golden files, fuzz corpora
│   ├── finding/                 # Findings, sources, occurrences; fingerprints and correlation;
│   │                            # triage decisions, proposals, approval policy; quality gates
│   ├── severity/                # Severity and confidence levels, CVSS scores
│   ├── sla/                     # SLA policies, due dates, SLA status
│   ├── component/               # Components of versions from SBOMs
│   ├── license/                 # SPDX license normalization, license policy
│   ├── intel/                   # Vulnerability intelligence: CISA KEV and EPSS
│   ├── risk/                    # Risk score and risk policy
│   ├── manual/                  # Manual findings and retests
│   ├── assessment/              # Penetration tests and other assessments, drafts
│   ├── attachment/              # Files on findings and assessments
│   ├── assign/                  # Assignment rules and CODEOWNERS
│   ├── jira/                    # Jira connections, issues, synchronization
│   ├── notify/                  # In-app notifications, digests, e-mails; outbox/ records the events
│   ├── metrics/                 # Dashboards and trends
│   │
│   └── platform/                # Technical infrastructure, no business logic
│       ├── database/            # Connection pool, transactions, named locks, append-only triggers
│       │   ├── migrations/      # goose SQL migrations (embedded); also the sqlc schema
│       │   └── dbtest/          # Throwaway MySQL containers for integration tests
│       ├── jobs/                # MySQL-backed job queue, workers and periodic jobs
│       ├── keyring/             # Key ring files of the audit log and of stored secrets
│       ├── logging/             # Structured logger
│       ├── outbound/            # HTTP client for requests to other systems
│       ├── pagination/          # Keyset pagination: opaque cursors
│       ├── requestmeta/         # Request ID and client address in the context (for the audit log)
│       └── storage/             # Reports and attachments on the local disk
│
├── web/                         # Frontend (React + TypeScript + Vite)
│   ├── src/
│   │   ├── api/                 # Typed API client; schema.ts is generated from api/openapi.yaml
│   │   ├── components/          # Shared UI components, charts/ included
│   │   ├── features/            # Feature folders mirroring the backend domains
│   │   ├── i18n/                # i18next setup, typed resources
│   │   ├── lib/                 # Hooks and helpers without UI
│   │   ├── locales/             # en/, de/ translation files
│   │   ├── test/                # Vitest setup and helpers
│   │   ├── router.tsx           # Route tree (TanStack Router)
│   │   └── main.tsx
│   ├── dist/                    # Build output (ignored, except the .gitkeep placeholder)
│   └── embed.go                 # //go:embed all:dist → served by the Go binary
│
├── api/
│   └── openapi.yaml             # Generated from code, committed to make API changes visible in PRs
│
├── deploy/
│   ├── docker/                  # Dockerfile (server), Dockerfile.triagexctl (CI client),
│   │                            # Dockerfile.fakejira (tests)
│   └── compose/                 # docker-compose.yml (from source, for trying and development),
│                                # docker-compose.release.yml (the released image)
│
├── docs/
│   ├── guides/                  # CI/CD uploads, how TriageX decides, operation, verifying releases
│   ├── security/                # Threat model
│   └── project-structure.md
│
├── scripts/                     # Helper programs used by Taskfile and CI, mostly Go: seed/ (test data),
│                                # licenses/, release/, ...; e2e-import.sh and e2e-sso.sh are the
│                                # end-to-end tests against the Compose stack
│
├── tools/                       # Separate Go module pinning developer tools, which keeps them out of
│                                # the application's dependency graph
│
├── .github/                     # Workflows (ci.yml, release.yml), issue and pull request templates
├── sqlc.yaml                    # sqlc code generation, one entry per domain package with tables
├── Taskfile.yml                 # All developer commands (`task --list`)
├── triagex.example.yaml         # Documented example configuration
└── roles.md                     # Roles and permission matrix
```

Tests are next to the code. Integration tests carry the build tag `integration`
(`*_integration_test.go`) and start their own MySQL containers.

## 3. Domain package convention

A domain package that owns tables looks like this:

```
internal/finding/
├── finding.go          # Package comment, types and domain rules
├── service.go          # Use cases (called by httpapi, importer, jobs)
├── apply.go, ...       # Further files by topic
├── queries.sql         # sqlc input
├── db/                 # sqlc output (generated, do not edit)
└── *_test.go
```

Queries that sqlc cannot express, such as lists with optional filters, are built in the
package with bound parameters only.

Dependency rules, checked in review:

- `httpapi` → domain packages → `platform`, never the reverse.
- Domain packages use each other through their Go API, not through each other's `db/`
  package. The one exception is `importer`, which reads the license policy with
  `license/db`.
- `platform` has no knowledge of the business domain; of the other packages it imports
  only `config`.
- `triagexctl` imports only the three Apache-licensed directories; a test
  (`cmd/triagexctl/license_test.go`) enforces this.

## 4. Release artifacts

Built by `.github/workflows/release.yml` from a version tag, without a release tool:

- `triagex` server binaries for Linux (amd64, arm64); `triagexctl` binaries for Linux,
  macOS, Windows (amd64, arm64); `scripts/release/binaries.sh`
- Multi-arch images (`ghcr.io/synt0x-lab/triagex`, `ghcr.io/synt0x-lab/triagexctl`) from
  the Dockerfiles in `deploy/docker`
- Checksums, cosign keyless signatures, SLSA provenance and CycloneDX SBOM attestations
- `LICENSE` and `THIRD_PARTY_LICENSES` (`scripts/licenses`) in every image and archive;
  `triagex.example.yaml` in the server archives
- Release notes from the dated `CHANGELOG.md` section of the version
