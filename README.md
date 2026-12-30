# TriageX

TriageX is a self-hosted server that collects the findings of security scanners in one
place. It merges duplicates, keeps triage decisions across scans, and shows what is open,
how severe it is and when it is due.

It is made for organizations with several development teams and a security team. Teams work
on the findings of their own products; the security team sets the policies and approves
decisions. TriageX does not scan anything itself: it imports the reports of other tools. It is
one program with the web UI (English and German) built in, and needs MySQL 8.4.

> **Status:** v0.1.0 is the first release. Versions before 1.0 may contain breaking changes.

## What it does

**Import**

- Report formats: SARIF 2.1.0, Trivy JSON, OWASP ZAP (JSON and XML), Burp Suite XML, Nessus
  (`.nessus`), CycloneDX JSON and SPDX JSON.
- Uploads through the web UI, the REST API or the command-line client `triagexctl`.
- Deduplication within a tool by fingerprint, and across tools for vulnerabilities in packages.
- A new full scan marks missing findings as mitigated and reopens those that come back. Triage
  decisions stay.

**Triage**

- States: confirmed, false positive, risk accepted (with an expiry date), not applicable and
  duplicate. Bulk actions, comments, assignment, saved filters, CSV and JSON export.
- An approval policy per product: who may decide directly, who must propose, and up to which
  severity. Nobody approves their own proposal.
- Assignment rules by path or package, and `CODEOWNERS` files.
- Manual findings with retests, assessments (such as penetration tests), and attachments.

**Priorities and deadlines**

- SLA policies with due dates, for the instance or a product.
- A risk score from 0 to 100, from severity, the CISA KEV catalog, EPSS and the context of
  the asset. The security team can change the weights.
- Dashboards and trends for the instance, a team or a product.
- Components from SBOMs: which versions contain a package. Their licenses are checked against
  a license policy.

**Integration**

- Quality gates: `triagexctl` fails a pipeline on new, active, overdue or newly introduced
  findings ([CI guide](docs/guides/ci.md)).
- Jira Cloud and Data Center: issues from findings, their status, a comment when fixed.
- Notifications in the web UI and by e-mail. REST API: [OpenAPI description](api/openapi.yaml).

**Access and audit**

- Roles for the whole instance, a team or a product ([roles.md](roles.md)).
- Local accounts with TOTP as second factor, OpenID Connect, and API tokens for pipelines.
- An audit log in a hash chain, checked with `triagex audit verify`.

## What it does not do yet

- Several server instances: some limits are counted per process, and uploaded files are on a
  local disk. There is no Helm chart and no metrics endpoint for monitoring.
- PDF or Word reports, remediation campaigns and security scorecards.
- Notifications to chat tools or webhooks, and tickets outside Jira.
- VEX documents, and matching stored SBOMs against a vulnerability database.

## Try it

You need Docker with Compose. In a clone of this repository, build and start TriageX and
MySQL, then create the first user (the command asks for a password) and give them two roles:

```sh
docker compose -f deploy/compose/docker-compose.yml up -d --build --wait
docker compose -f deploy/compose/docker-compose.yml exec -it triagex \
  triagex user create --username admin --display-name "Administrator"
docker compose -f deploy/compose/docker-compose.yml exec triagex \
  triagex role grant --username admin --role instance_admin
docker compose -f deploy/compose/docker-compose.yml exec triagex \
  triagex role grant --username admin --role security_lead
```

`instance_admin` manages users and settings, but cannot see findings. `security_lead` can
create products, upload reports and triage findings.

1. Open <http://localhost:8080> and log in. These roles need a second factor, so have an
   authenticator app ready.
2. Create a team (**Teams → New team**) and a product (**Products → New product**).
3. On the product page, choose **Upload report**. For a first try, upload the sample report
   `internal/importer/parser/trivy/testdata/reports/trivy-0.76.2-repo.json` with the format
   Trivy. It names the scanned repository, so TriageX creates the asset.
4. When the scan is processed, its findings are on the **Findings** page.

The stack listens on 127.0.0.1 only, on the ports 8080 and 3306. If 3306 is in use, set
`TRIAGEX_DB_HOST_PORT` to another port. To stop it, run
`docker compose -f deploy/compose/docker-compose.yml down` (add `-v` to delete the data too).

**This stack is not a production setup.** It uses default passwords and no TLS. Read the
[operations guide](docs/guides/operations.md) before you run TriageX for real use.

## Install a release

The [releases page](https://github.com/synt0x-lab/triagex/releases) lists the versions that
are out. Every release has these files and images:

| Artifact | Name |
|---|---|
| Server image (linux/amd64, linux/arm64) | `ghcr.io/synt0x-lab/triagex:<version>` |
| CI client image (linux/amd64, linux/arm64) | `ghcr.io/synt0x-lab/triagexctl:<version>` |
| Server | `triagex_<version>_linux_<arch>.tar.gz` |
| CI client | `triagexctl_<version>_<os>_<arch>`, for Linux, macOS and Windows |

`X.Y.Z` always names the same version. `X.Y` and `latest` move with every release, so use them
only to try TriageX. A prerelease is tagged `vX.Y.Z-rc.N` and moves neither. Files of a
published release are never replaced: a broken release gets a new version.

To install one, [verify it](docs/guides/verifying-releases.md), then follow the
[operations guide](docs/guides/operations.md#installation). It uses
[docker-compose.release.yml](deploy/compose/docker-compose.release.yml), which runs the released
image with MySQL and has no default passwords. The guide also covers TLS, backup and upgrades.
Settings come from a YAML file and `TRIAGEX_*` environment variables, see
[triagex.example.yaml](triagex.example.yaml), which is in the server archive too.

## Development

You need Go, Node.js, Docker and [Task](https://taskfile.dev);
[CONTRIBUTING.md](CONTRIBUTING.md#development-setup) has the details.

```sh
task dev:db   # MySQL on 127.0.0.1:3306
task run      # build and run the server on http://127.0.0.1:8080
task check    # linters, tests, vulnerability scan, generated files
```

Two [integration tests](internal/httpapi/attacks_integration_test.go) attack some of the routes of
TriageX and the time limits of its server with [GoHardenX](https://github.com/synt0x-lab/gohardenx).
A green run does not prove that TriageX is secure.

## Documentation

[How TriageX decides](docs/guides/how-triagex-decides.md): deduplication, severity, deadlines, risk
score and more. [Guides](docs/guides/) for CI/CD, operation and verifying releases, [roles](roles.md),
[threat model](docs/security/THREAT_MODEL.md), [project structure](docs/project-structure.md).

## Contributing and security

Issues are welcome. Read [CONTRIBUTING.md](CONTRIBUTING.md) before you send
code.

Report vulnerabilities privately ([SECURITY.md](SECURITY.md)), never in public issues.

## License

TriageX is free software, licensed under the
[GNU Affero General Public License, version 3 only](LICENSE) (`AGPL-3.0-only`).
If you run a **modified** version as a network service, the AGPL requires you to offer
its source code to the users of your instance (section 13); running the unmodified
release needs nothing beyond this repository.

The CI client `triagexctl` (`cmd/triagexctl`, `internal/ctl`, `internal/buildinfo`) is
licensed under the [Apache License 2.0](cmd/triagexctl/LICENSE), so that it can run in
any pipeline. The license of a file is given by the nearest `LICENSE` file above it.
Third-party licenses are listed in `THIRD_PARTY_LICENSES` in every image and archive.
Contributions need the [contributor license agreement](CLA.md).

