# TriageX Roles and Permissions

> Status: **draft**. This document is the single source of truth for roles and
> permissions in TriageX. Changes to the authorization model must be reflected here.

## Core concepts

### Role assignment = role + scope

Every role assignment consists of:

- **Role** – what the user can do.
- **Scope** – where the user can do it:
  - `global` – the whole instance,
  - `teams` – one or more teams (and all their products),
  - `products` – one or more specific products,
  - `assessments` – one or more pentest assessments *(later phase)*.

A user may hold **multiple role assignments**. Effective permissions are the **union**
of all assignments (e.g. a developer can be *Team Member* in team A and
*Security Champion* in team B).

### Sources of role assignments

- Manual assignment in the UI / API.
- **OIDC group mapping** – IdP groups mapped to role + scope
  (e.g. `sec-team` → Security Analyst, global; `team-payments-dev` → Team Member, team "Payments").
  Synchronized at every single sign-on login: the person gets the roles their groups
  map to and loses those no group gives any more. Such assignments have the source
  `oidc`, are marked "SSO" and cannot be revoked by hand; manual assignments are never
  touched. Instance Admin cannot be mapped: the platform's administrators stay local
  accounts (break glass). Mappings are managed with `user.manage` (global).

### Separation of duties

- **Four-eyes principle**: nobody can approve their own triage proposal.
- **Instance Admin ≠ security access**: the Instance Admin manages the platform but
  does not see findings unless they also hold a security or team role.
  Granting oneself a role is possible but always recorded in the audit log.
- Every permission-relevant action is recorded in the **audit log**.

### Triage approval policy

What a role may decide directly versus only propose depends on the
**triage approval policy** of the product (configured by the Security Lead):

| Mode | Effect |
|---|---|
| `approval_required` | Team members propose; Security Champion / Analyst / Lead approve |
| `self_service` | Team members apply the decision directly (audited) |
| `security_only` | Only security roles may make this decision; team members cannot propose |

The policy is set **per decision type** (False Positive, Risk Accepted, Not Applicable, ...),
can have a **severity threshold** (e.g. self-service up to Medium) and a
**maximum risk acceptance duration** per severity.

---

## Roles

### Platform roles

#### Instance Admin

Technical administrator of the TriageX installation.

- Configure SSO / OIDC, OIDC group mappings, SMTP, integrations (Jira, Slack, ...).
- Manage users, service accounts and role assignments.
- Create teams.
- View system health, background jobs, instance-level audit log.
- **Cannot** see or triage findings by default.

#### Service Account

Non-human identity used by CI/CD pipelines and automation via API tokens.

- Import scan results into the products in its scope.
- Optionally read findings (for pipeline quality gates, e.g. "fail build on new Critical").
- **Cannot** triage, approve or change configuration.

### Security roles

#### Security Lead

Owner of the security program and its policies.

- Everything a Security Analyst can do, globally.
- Define **SLA policies**, **triage approval policies**, **risk acceptance limits**.
- Manage **auto-triage rules** and global suppression rules.
- Approve any proposal, including those exceeding the limits of other approvers.
- Assign Security Analyst / Security Champion / Security Auditor / Security Tester roles.

#### Security Analyst

Member of the security team performing day-to-day triage. Scope may be global or
limited to specific teams (e.g. one business unit).

- View all findings in scope.
- Triage directly: confirm, False Positive, Risk Accepted, Not Applicable, Duplicate.
- Approve or reject proposals from team members.
- Adjust severity, edit finding details, merge / split duplicates.
- Import scans, enter manual findings, manage assessments and publish their drafts.
- Assign findings to users.
- Generate reports, view audit log in scope.

#### Security Auditor

Read-only access for compliance, management (e.g. CISO) and external auditors.

- View dashboards, findings, triage history and audit log in scope.
- Generate and export reports.
- **Cannot** change anything.

#### Security Tester

Pentesters, code reviewers and bug bounty triagers, internal or external with a TriageX
account (local or SSO). Scope: a team or a product.

- View the findings, scans and catalog in scope, and comment.
- Write **drafts** in the assessments that list them as a tester; a manager of the
  product publishes them.
- Enter manual findings directly on products in scope (published at once, like a
  Security Champion's) and edit them.
- **Cannot** triage, record retests, publish drafts, manage assessments or download
  reports.

### Team roles

#### Security Champion

Developer with security responsibility inside their own team. Acts as a first-level
approver to relieve the security team.

- Everything a Team Member can do.
- Approve or reject proposals within the team **up to the limits defined by the
  approval policy** (e.g. up to High severity; Critical always goes to security).
- Triage directly where the policy allows it for champions.
- Cannot approve their own proposals.

#### Team Owner

Lead of a development team (e.g. tech lead, engineering manager).

- Everything a Team Member can do.
- Manage team members (within team roles: Owner, Member, Viewer).
- Create and manage products, assets and versions of the team.
- Create service accounts / API tokens scoped to the team's products.
- **Cannot** change security policies (SLA, approval policy) — those belong to the Security Lead.

#### Team Member

Developer working on the team's products.

- View findings of the team's products.
- **Propose** triage decisions (or apply them directly in `self_service` mode).
- Mark findings as fixed / request re-verification.
- Comment, get assigned, assign findings within the team.
- Import scans into the team's products.
- Create tickets (Jira / GitHub / GitLab) from findings.

#### Team Viewer

Read-only access to the team's products (e.g. product managers, QA).

- View findings and dashboards of the team's products.
- Comment *(configurable)*.

---

## Permission matrix

Legend:
**Y** = allowed · **S** = allowed within scope · **P** = depends on triage approval policy ·
**—** = not allowed

| Permission | Instance Admin | Service Account | Security Lead | Security Analyst | Security Auditor | Security Champion | Security Tester | Team Owner | Team Member | Team Viewer |
|---|---|---|---|---|---|---|---|---|---|---|
| Configure SSO, integrations, system settings | Y | — | — | — | — | — | — | — | — | — |
| Manage users and role assignments | Y | — | S¹ | — | — | — | — | S² | — | — |
| Create teams | Y | — | Y | — | — | — | — | — | — | — |
| Manage products, assets, versions | — | — | Y | S | — | — | — | S | — | — |
| Define SLA / approval / auto-triage policies | — | — | Y | — | — | — | — | — | — | — |
| Import scans | — | S | Y | S | — | S | — | S | S | — |
| View findings and dashboards | — | S³ | Y | S | S | S | S | S | S | S |
| Propose triage decision | — | — | Y | S | — | S | — | S | S | — |
| Apply triage decision directly | — | — | Y | S | — | P | — | P | P | — |
| Approve / reject proposals | — | — | Y | S | — | P | — | — | — | — |
| Adjust severity | — | — | Y | S | — | P | — | — | — | — |
| Create manual findings | — | — | Y | S | — | S | S⁷ | — | — | — |
| Manage assessments, publish drafts | — | — | Y | S | — | — | — | — | — | — |
| Assign findings | — | — | Y | S | — | S | — | S | S | — |
| Comment | — | — | Y | S | — | S | S | S | S | S⁴ |
| Create tickets from findings | — | — | Y | S | — | S | — | S | S | — |
| Generate / export reports | — | — | Y | S | S | S | — | S | — | — |
| Publish shared saved filters | — | — | Y | S⁶ | — | S | — | S | — | — |
| Manage the tag catalog | — | — | Y | — | — | — | — | — | — | — |
| View audit log | Y⁵ | — | Y | S | S | — | — | — | — | — |

Notes:

1. Security Lead can assign security roles (Analyst, Auditor, Champion).
2. Team Owner can assign team roles (Owner, Member, Viewer) within their team.
3. Read access only if granted to the service account: the Service Account (reader) machine role, e.g. for pipeline quality gates.
4. Configurable per instance.
5. Instance-level events only (logins, configuration and role changes), not finding history.
6. Team filters need the permission on the whole team, instance filters in the global
   scope.
7. Security Testers write drafts only in assessments that list them; their direct
   entries are published at once.

## Implementation status

Role assignments with `global`, team and product scopes are enforced since Milestone 1
part 3; service accounts and audit log access were added in part 4, scan imports in
Milestone 2, triage in Milestone 3 part 2, the triage approval policy in part 3 and read
access for service accounts in part 4; reports with secrets became security-only in the
end-of-M3 review; shared saved filters were added in Milestone 6 part 2, the tag catalog
in part 3, exports in part 4 and the system setting of automatic version archiving in
part 5; manual findings, assessments and the Security Tester role in Milestone 9 part 2.
The roles map to these

implemented permissions (definitions in `internal/authz/roles.go`, published by
`GET /api/v1/roles`):

| Role | Scopes | Permissions | Assigned with |
|---|---|---|---|
| Instance Admin | global | `team.create`, `team.manage`, `catalog.view`, `user.view`, `user.manage`, `role.view`, `role.assign.*`, `service_account.manage`, `audit.view`, `settings.manage`, `integration.manage` | `role.assign.platform` |
| Security Lead | global | `team.create`, `team.manage`, `catalog.view`, `catalog.manage`, `user.view`, `role.view`, `role.assign.security`, `audit.view`, `scan.*`, `scan.report.read_sensitive`, `finding.view`, `finding.triage`, `finding.assign`, `finding.comment`, `triage_policy.manage`, `sla_policy.manage`, `saved_filter.publish`, `tag.manage`, `finding.export`, `finding.ticket`, `risk_policy.manage`, `finding.create`, `assessment.manage` | `role.assign.platform` |
| Security Analyst | global, team, product | `catalog.view`, `catalog.manage`, `role.view`, `audit.view`, `scan.*`, `scan.report.read_sensitive`, `finding.view`, `finding.triage`, `finding.assign`, `finding.comment`, `saved_filter.publish`, `finding.export`, `finding.ticket`, `finding.create`, `assessment.manage` | `role.assign.security` |
| Security Auditor | global, team, product | `catalog.view`, `role.view`, `audit.view`, `scan.view`, `scan.report.read`, `scan.report.read_sensitive`, `finding.view`, `finding.export` | `role.assign.security` |
| Security Champion | team, product | `catalog.view`, `role.view`, `scan.*`, `finding.view`, `finding.triage.approve`, `finding.triage.propose`, `finding.assign`, `finding.comment`, `saved_filter.publish`, `finding.export`, `finding.ticket`, `finding.create` | `role.assign.security` |
| Security Tester | team, product | `catalog.view`, `role.view`, `scan.view`, `finding.view`, `finding.comment`, `finding.create` | `role.assign.security` |
| Team Owner | team | `catalog.view`, `catalog.manage`, `user.view`, `role.view`, `role.assign.team`, `service_account.manage`, `scan.*`, `finding.view`, `finding.triage.propose`, `finding.assign`, `finding.comment`, `saved_filter.publish`, `finding.export`, `finding.ticket` | `role.assign.team` |
| Team Member | team, product | `catalog.view`, `role.view`, `scan.*`, `finding.view`, `finding.triage.propose`, `finding.assign`, `finding.comment`, `finding.ticket` | `role.assign.team` |
| Team Viewer | team, product | `catalog.view`, `role.view`, `scan.view`, `finding.view` | `role.assign.team` |
| Service Account *(machine role)* | global, team, product | `catalog.view`, `scan.import`, `scan.view` | `service_account.manage` |
| Service Account (reader) *(machine role)* | global, team, product | `catalog.view`, `scan.import`, `scan.view`, `finding.view` | `service_account.manage` |

`scan.*` stands for `scan.import` (upload reports), `scan.view` (see scans, their status
and counts) and `scan.report.read` (download the original reports without secrets).
`scan.report.read_sensitive` also downloads reports that contain secrets, or whose content
is not known yet (not processed, or processing failed early). `finding.view` allows
reading findings with their sources, occurrences and history. `finding.triage` applies
triage decisions and severity overrides directly in every policy mode and approves any
proposal, `finding.triage.approve` applies and approves up to the policy's champion
limit, `finding.triage.propose` proposes (and applies directly in `self_service` mode up
to its threshold), and `triage_policy.manage` changes the instance default and product
policies and may exceed the risk-acceptance limits. Confirming a finding needs no
approval. `finding.assign` sets the assignee (an active person who can see the finding)
and `finding.comment` adds comments; authors edit and delete only their own comments.
Attachments are uploaded by whoever may comment, triage, approve or propose on
the finding and are seen with `finding.view`; the uploader deletes their pending files
and their comments' files, files of decisions and proposals stay, and holders of
`finding.triage` in the global scope purge any file with a reason.

Notes on the current implementation:

- The Instance Admin sees the catalog (to assign team roles) but cannot change it.
- Team Owners manage their team's products, assets and versions but cannot rename,
  archive or delete the team itself, nor change a product's report quota or lower the
  (effective) criticality of an existing product or asset: those need `catalog.manage`
  in the global scope (Security Lead, globally assigned Security Analyst), so that a
  team can neither raise its own quota nor lengthen its own deadlines.
  Raising a criticality, and setting it at creation, stays with the team.
- `user.view` applies everywhere once held in any scope (a Team Owner can look up users
  to add them to the team).
- Service accounts are accounts without a password that authenticate with API tokens.
  They belong to a team (managed by its Team Owners, roles only within that team) or to
  the instance (managed by Instance Admins). The two machine roles (Service Account and
  Service Account (reader)) are the only roles they can hold, and people cannot hold them.
- `audit.view` only takes effect in the global scope: the audit log is instance-wide
  and not yet filtered by scope, so a Security Analyst or Auditor with a team or
  product scope cannot open it.
- The Instance Admin has no scan or finding permissions (no access to findings data).
  Service accounts upload scans and poll their status but cannot download the reports.
  They read findings only with the reader role, which teams grant per service account
  for quality gates; without it a leaked pipeline token does not expose the results of
  its scope.
- `scan.import` also creates assets and versions through imports (unless the product
  turns `auto_create_assets` off), without `catalog.manage`.
- Nobody approves or rejects their own proposal, whatever their roles (four-eyes).
- Held mitigations: holders of `finding.triage` or `finding.triage.approve`
  confirm or discard them; the uploader of the scan never can, whatever their roles
  (four-eyes). People upload partial scans; a full scan with a session needs
  `finding.triage`, pipelines upload full scans with their tokens.
- `triage_policy.manage` only takes effect in the global scope, so only the Security
  Lead holds it.
- `sla_policy.manage` changes the instance SLA policy and the product SLA
  policies; only the Security Lead holds it, so a team cannot lengthen its own deadlines.
  Everybody with `finding.view` on a product reads the SLA policy in force for it.
- `risk_policy.manage` changes the instance license policy and the
  risk policy (the weights of the risk score, tag modifiers and priority bands); only
  the Security Lead holds it, so a team can neither allow the licenses of its own
  packages nor lower the scores of its own findings. Everybody with `finding.view`
  somewhere reads both policies, so that teams know why a license finding exists and how
  a score comes about; exceptions for single packages are triage decisions on the
  finding.
- The Security Auditor and the Team Viewer neither triage, assign nor comment;
  commenting viewers (note 4) need an instance setting that is not implemented yet.
- Reports with secrets: the parsers drop secrets from findings, but the original
  report keeps them, so only the security roles download such reports, and they are
  deleted after `import.secret_report_retention` (7 days). The Team Viewer downloads no
  reports at all; the other team roles download reports without secrets.
- `saved_filter.publish` creates, changes and deletes the shared saved
  filters of a team (held on the whole team: product-scoped Champions and Analysts
  only use them) or of the instance (held in the global scope: the Security Lead and
  globally assigned Security Analysts). Shared filters belong to their scope, not to
  their author; everybody who sees the team, or every person for instance filters,
  uses them, and they never show more than the user's own roles allow.
- `tag.manage` creates tags in the instance's tag catalog, changes their
  descriptions and deletes them; only the Security Lead holds it, so the vocabulary
  stays free of near-duplicates. Applying catalog tags to products and assets is part
  of managing them (`catalog.manage` on the subject: Team Owners on their team).
  Everybody who sees part of the catalog reads the tag names; how many products and
  assets carry a tag (across all teams) only holders of `tag.manage`.
- `finding.export` exports the findings list as a CSV or JSON file: the
  roles of "Generate / export reports" above, each in its scope, together with
  `finding.view`. An export holds only findings of products where the person holds
  `finding.export`, so someone who is a Team Member of one team and a Team Owner of
  another exports only the second. Every export is audited with its filters and number
  of rows. Team Members and Team Viewers read the list page by page but take no bulk
  copies; service accounts use the list API.
- `settings.manage` (global only) is the Instance Admin's "system settings"
  permission, starting with automatic version archiving: its mode (a dry run until
  the Instance Admin enables it) and the instance's thresholds. A product's own
  thresholds are catalog configuration (`catalog.manage` on the product), since a team
  may archive its versions by hand anyway. The MFA setting stays with
  `user.manage`.
  It also covers vulnerability intelligence: loading the CISA KEV catalog
  and EPSS scores and switching their daily download. Everybody with `finding.view`
  anywhere sees how fresh the data is.
- `finding.ticket` creates Jira issues from findings and unlinks them: the
  roles of "Create tickets from findings" above, each in its scope, together with
  `finding.view`. Jira's status is shown to everybody who sees the finding.
- `finding.create` enters manual findings on an asset of the product and
  edits them, and writes drafts in assessments where the person manages the product or
  is a listed tester. Recording retests needs `finding.triage`.
- `assessment.manage` creates assessments of products where the person
  holds it, changes and deletes assessments when it holds on every product of the
  assessment, and publishes the drafts of those products. Assessments are visible with
  `finding.view` on one of their products and to their listed testers; drafts only to
  the people who may write them.
- `integration.manage` (global only) is the Instance Admin's permission for
  integrations, starting with Jira connections (address, technical account, token).
  Mapping a product to a Jira project is catalog configuration (`catalog.manage` on
  the product); the internal networks that integrations may reach are set by the
  operator in the configuration file, not in the UI.
- Assignment rules and `CODEOWNERS` files are catalog configuration:
  `catalog.manage` on the product edits the rules, applies them to unassigned findings,
  tests them and forgets a file; `catalog.view` shows them. A `CODEOWNERS` file comes
  with a scan upload and needs only `scan.import`. Rules assign only people who could
  be assigned by hand (active, `finding.view` on the product), so they grant nothing.
- Not implemented yet: Pentester.
