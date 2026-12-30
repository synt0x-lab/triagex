# Changelog

All notable changes to this project are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Added

- Integration tests that attack some of the routes, the login, the end of a session and the time
  limits of the server with [GoHardenX](https://github.com/synt0x-lab/gohardenx). They are not
  part of the server or of `triagexctl`.
- Tests that every API operation with a body has a size limit, that uploads of attachments stop
  at theirs, that a failed login looks the same whether or not the account exists, and that each
  login gives a new session ID.

### Changed

- Six API operations with small requests, such as saving a filter, now accept at most 8 or 16 KiB
  instead of 1 MiB. Valid requests are smaller than that.

## [0.1.0] - 2026-12-26

The first release. TriageX is a self-hosted server that collects the findings of security
scanners, merges duplicates, keeps triage decisions across scans, and shows what is open, how
severe it is and when it is due.

Versions before 1.0 may contain breaking changes.

### Import

- Report formats: SARIF 2.1.0, Trivy JSON, OWASP ZAP (JSON and XML), Burp Suite XML, Nessus
  (`.nessus`), CycloneDX JSON (1.4 to 1.7) and SPDX JSON (2.2 and 2.3).
- Uploads through the web UI, the REST API and the command-line client `triagexctl`. Reports
  are processed in the background and may be gzip-compressed.
- Reports with several targets, such as Nessus hosts or ZAP sites, are imported into one asset
  per target.
- Deduplication within a tool by fingerprint, and across tools for vulnerabilities in packages.
- A full scan marks missing findings as mitigated and reopens those that come back. When a scan
  would mitigate unusually many findings, a second person must confirm it.
- Secrets that a scanner found are not stored in findings. Reports with secrets can be
  downloaded only by security roles, and are deleted after 7 days by default.

### Findings and triage

- States: confirmed, false positive, risk accepted with an expiry date, not applicable and
  duplicate. Every decision is in the history of the finding.
- An approval policy, for the instance or a product: who decides directly, who proposes, up to
  which severity, and how long a risk acceptance may last. Nobody approves their own proposal. By
  default, teams propose and Security Champions decide up to high.
- A duplicate points to an active finding of the same product, chosen from a list.
- Bulk actions for up to 500 findings, comments with mentions, assignment, attachments and
  keyboard shortcuts.
- Personal and shared saved filters, and CSV and JSON export.
- Assignment rules by path or package, and `CODEOWNERS` files sent with a scan.
- Manual findings with CVSS 3.1 and 4.0 vectors and retests.
- Assessments, such as penetration tests: testers write drafts, a manager publishes them.

### Priorities and deadlines

- SLA policies, for the instance or a product: due dates from the severity and the criticality
  of the asset.
- A risk score from 0 to 100 and the priorities P1 to P4, from the severity, the CISA KEV
  catalog, EPSS and the context of the asset. The security team can change the weights.
- KEV and EPSS data from files, or from a daily download that is off by default.
- Dashboards and trends for the instance, a team or a product: active and overdue findings, new
  and mitigated ones, SLA compliance and time to remediate.
- A remediation view: which package upgrades fix the most severe findings.

### Components and licenses

- Components from SBOMs and Trivy reports: which versions contain a package, with CSV export.
- A license policy: components with a denied license, or one to review, become findings.

### CI/CD

- Quality gates on new, active, overdue or newly introduced findings, by severity, KEV, EPSS or
  risk score. `triagexctl` fails the pipeline when a gate fails.
- A branch can be compared with a baseline version, so that only findings it introduces count.
- A Markdown summary for GitHub Actions and merge requests, and a
  [guide](https://github.com/synt0x-lab/triagex/blob/main/docs/guides/ci.md) for GitHub Actions and GitLab CI.
- Service accounts with API tokens that always expire.

### Integrations and notifications

- Jira Cloud and Jira Data Center: issues from findings, their status in TriageX, and a comment
  when the findings are mitigated or come back.
- Notifications in the web UI and by e-mail, at once or in a daily digest: assignments, mentions,
  proposals, due dates, expiring risk acceptances, archived assets and more.
- A REST API with an [OpenAPI 3.1 description](https://github.com/synt0x-lab/triagex/blob/main/api/openapi.yaml).

### Access

- Eleven roles, two of them for machines, for the whole instance, a team or a product
  ([roles.md](https://github.com/synt0x-lab/triagex/blob/main/roles.md)).
- Local accounts with TOTP as second factor and recovery codes. By default, administrators and
  security roles must use a second factor.
- Single sign-on with OpenID Connect, with roles from groups. People who have not logged in
  through it for 90 days are disabled, except instance administrators.
- Limits on failed logins per account and per client address, and a check of new passwords
  against a list of common ones.

### Catalog

- Teams, products, assets and versions, with criticality, environment, exposure and tags. Imports
  can create assets and versions.
- Versions that had no scan for some time can be archived automatically. This is a dry run until
  an administrator switches it on.
- Findings of an archived asset, product or team stay readable but no longer count in dashboards and
  deadlines. The Security Leads are notified, and restoring brings the findings back with their old
  due dates.

### Operation

- One program with the web UI in English and German built in. It needs MySQL 8.4.
- Two database accounts: the server's account can neither change the schema nor rewrite the audit
  log.
- An audit log in a hash chain: `triagex audit verify` finds changed, deleted and inserted
  events. By default, every event is also written to the server log.
- Quotas for stored files, waiting scans, uploads, assets and versions.
- Guides for [installation, backup and operation](https://github.com/synt0x-lab/triagex/blob/main/docs/guides/operations.md).

### Releases

- Images for linux/amd64 and linux/arm64, a server archive for Linux, and `triagexctl` for Linux,
  macOS and Windows. A Compose file for the released image is in the repository.
- The images and the checksums of the archives are signed, with SLSA provenance and SBOMs
  ([verifying releases](https://github.com/synt0x-lab/triagex/blob/main/docs/guides/verifying-releases.md)).
- License: AGPL-3.0-only for TriageX, Apache-2.0 for `triagexctl`.

[Unreleased]: https://github.com/synt0x-lab/triagex/compare/v0.1.0...HEAD
[0.1.0]: https://github.com/synt0x-lab/triagex/releases/tag/v0.1.0
