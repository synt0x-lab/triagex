# Roles and permissions

What each role of TriageX may do. The definitions are in `internal/authz/roles.go`; a change
there must be described here too. The server publishes them with `GET /api/v1/roles`.

## Core concepts

### Role assignment = role + scope

Every role assignment consists of:

- **Role**: what the person can do.
- **Scope**: where they can do it:
  - `global`: the whole instance,
  - `team`: one team and all its products,
  - `product`: one product with its assets and versions.

A person may hold **several role assignments**. What they may do is the **union** of all
of them. For example, a developer can be Team Member in team A and Security Champion in
team B.

### Sources of role assignments

- **By hand**, in the web UI, through the API or with `triagex role grant`.
- **OIDC group mappings**: a group of the identity provider is mapped to a role and a scope
  (`sec-team` → Security Analyst, global; `payments-dev` → Team Member, team Payments).
  They are applied at every single sign-on login: the person gets the roles their groups
  map to and loses those no group gives any more. Such assignments have the source
  `oidc`, are marked "SSO" and cannot be revoked by hand; assignments made by hand are never
  touched. Instance Admin cannot be mapped: the platform's administrators stay local
  accounts (break glass). Mappings are managed with `user.manage` (global).

### Separation of duties

- **Four-eyes principle**: nobody can approve their own triage proposal.
- **Instance Admin ≠ security access**: the Instance Admin manages the platform but
  does not see findings unless they also hold a security or team role.
  Granting oneself a role is possible but always recorded in the audit log.
- Role changes, policy changes and other administration are recorded in the **audit log**.
  Triage is recorded in the history of the finding.

### Triage approval policy

What a role may decide directly, and what it may only propose, depends on the
**triage approval policy** of the product. The Security Lead sets it:

| Mode | Effect |
|---|---|
| `approval_required` | Team roles propose; Security Champion (up to a limit), Analyst or Lead approve |
| `self_service` | Team roles apply the decision directly up to a severity, and propose above it |
| `security_only` | Only the Security Analyst and the Security Lead make this decision; nobody else can propose it |

The policy is set **per decision type** (false positive, not applicable, risk accepted,
duplicate, severity change). By default, all of them need approval, and the limit of the
Security Champion is high. The policy also limits **how long a risk acceptance may last**,
per severity.

---

## Roles

### Platform roles

#### Instance Admin

Technical administrator of the TriageX installation.

- Manages users, service accounts and all role assignments, OIDC group mappings and the
  authentication settings.
- Creates teams.
- Manages Jira connections, automatic version archiving and the vulnerability intelligence
  data (KEV, EPSS).
- Sees the audit log and the e-mail deliveries.
- **Cannot** see or triage findings.

The mail server, the identity provider and other settings of the installation are in the
configuration file, not in the web UI.

#### Service Account

Used by CI/CD pipelines and automation, with API tokens.

- Imports scan results into the products in its scope.
- Reads findings only with the second machine role, Service Account (reader), which quality
  gates need ("fail the build on a new critical finding").
- **Cannot** triage, approve or change anything else.

### Security roles

#### Security Lead

Owner of the security program and its policies.

- Everything a Security Analyst can do, in the whole instance.
- Creates teams.
- Sets the **SLA policies**, **triage approval policies**, the **license policy** and the
  **risk policy**, and keeps the tag catalog.
- Approves any proposal, and may exceed the time limits of risk acceptances.
- Assigns the roles Security Analyst, Security Auditor, Security Champion and Security Tester.

#### Security Analyst

Member of the security team who triages. The scope may be the whole instance, or single
teams or products.

- Sees all findings in scope.
- Triages directly: confirmed, false positive, risk accepted, not applicable, duplicate.
- Approves or rejects proposals.
- Changes severities.
- Imports scans, enters manual findings, manages assessments and publishes their drafts.
- Assigns findings.
- Manages products, assets and versions.
- Exports findings.

#### Security Auditor

Read-only access for compliance, management (such as a CISO) and external auditors.

- Sees dashboards, findings and their history in scope, and downloads reports.
- Exports findings.
- Sees the audit log, with the role in the global scope.
- **Cannot** change anything.

#### Security Tester

Pentesters, code reviewers and bug bounty triagers, internal or external, with a TriageX
account (local or SSO).

- Sees the findings, scans and catalog in scope, and comments.
- Writes **drafts** in the assessments that list them as a tester; a manager of the
  product publishes them.
- Enters manual findings directly on products in scope (published at once, like a
  Security Champion's) and edits them.
- **Cannot** triage, record retests, publish drafts, manage assessments or download
  reports.

### Team roles

#### Security Champion

Developer who is responsible for security in their own team. Approves first, to relieve
the security team.

- Everything a Team Member can do.
- Applies decisions, and approves or rejects proposals of the team, **up to the limit in the
  approval policy** (for example up to high; critical goes to the security team).
- Enters manual findings.
- Exports findings.
- Cannot approve their own proposals.

#### Team Owner

Lead of a development team (such as a tech lead or engineering manager).

- Everything a Team Member can do.
- Manages the team's members (roles Team Owner, Team Member and Team Viewer).
- Creates and manages products, assets and versions of the team. Archiving one takes its
  findings out of dashboards and deadlines; the Security Leads are notified of it.
- Creates service accounts and API tokens of the team.
- Exports findings.
- **Cannot** change policies: they belong to the Security Lead.

#### Team Member

Developer who works on the team's products.

- Sees the findings of the team's products.
- **Proposes** triage decisions (or applies them directly in `self_service` mode).
- Comments, and assigns findings.
- Imports scans into the team's products.
- Creates Jira issues from findings.

#### Team Viewer

Read-only access to the team's products (such as product managers or QA).

- Sees the findings and dashboards of the team's products.

---

## Permission matrix

Legend:
**Y** = in the whole instance · **S** = in the scope of the role · **P** = as the triage
approval policy says · **—** = no

| Permission | Instance Admin | Service Account | Security Lead | Security Analyst | Security Auditor | Security Champion | Security Tester | Team Owner | Team Member | Team Viewer |
|---|---|---|---|---|---|---|---|---|---|---|
| Configure integrations and system settings | Y | — | — | — | — | — | — | — | — | — |
| Manage users, group mappings and authentication settings | Y | — | — | — | — | — | — | — | — | — |
| Assign roles | Y | — | Y¹ | — | — | — | — | S² | — | — |
| Manage service accounts | Y | — | — | — | — | — | — | S | — | — |
| Create and manage teams | Y | — | Y | — | — | — | — | — | — | — |
| Manage products, assets, versions | — | — | Y | S | — | — | — | S | — | — |
| Define SLA, approval, license and risk policies | — | — | Y | — | — | — | — | — | — | — |
| Import scans | — | S | Y | S | — | S | — | S | S | — |
| Download original reports | — | — | Y | S | S | S⁴ | — | S⁴ | S⁴ | — |
| View findings and dashboards | — | S³ | Y | S | S | S | S | S | S | S |
| Propose triage decisions | — | — | Y | S | — | P | — | P | P | — |
| Apply triage decisions and severity changes directly | — | — | Y | S | — | P | — | P | P | — |
| Approve and reject proposals | — | — | Y | S | — | P | — | — | — | — |
| Create manual findings | — | — | Y | S | — | S | S⁷ | — | — | — |
| Manage assessments, publish drafts | — | — | Y | S | — | — | — | — | — | — |
| Assign findings | — | — | Y | S | — | S | — | S | S | — |
| Comment | — | — | Y | S | — | S | S | S | S | — |
| Create Jira issues from findings | — | — | Y | S | — | S | — | S | S | — |
| Export findings | — | — | Y | S | S | S | — | S | — | — |
| Publish shared saved filters | — | — | Y | S⁶ | — | S⁶ | — | S | — | — |
| Manage the tag catalog | — | — | Y | — | — | — | — | — | — | — |
| View the audit log | Y | — | Y | S⁵ | S⁵ | — | — | — | — | — |

Notes:

1. The Security Lead assigns the roles Security Analyst, Auditor, Champion and Tester.
2. A Team Owner assigns the roles Team Owner, Member and Viewer in their team.
3. Only with the machine role Service Account (reader).
4. Not the reports that contain secrets.
5. The audit log covers the whole instance, so only an assignment in the global scope opens
   it. It does not hold the history of findings, which is on the page of each finding.
6. Team filters need the permission on the whole team, instance filters in the global
   scope.
7. Security Testers write drafts only in assessments that list them; their direct
   entries are published at once.

## Permissions of the roles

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

Details:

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
- `audit.view` only takes effect in the global scope: the audit log covers the whole
  instance and is not filtered by scope, so a Security Analyst or Auditor with a team or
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
- The Security Auditor and the Team Viewer neither triage, assign nor comment.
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
  roles of "Export findings" above, each in its scope, together with
  `finding.view`. An export holds only findings of products where the person holds
  `finding.export`, so someone who is a Team Member of one team and a Team Owner of
  another exports only the second. Every export is audited with its filters and number
  of rows. Team Members and Team Viewers read the list page by page but take no bulk
  copies; service accounts use the list API.
- `settings.manage` (global only) is the Instance Admin's "system settings"
  permission. It covers automatic version archiving: its mode (a dry run until
  the Instance Admin enables it) and the instance's thresholds. A product's own
  thresholds are catalog configuration (`catalog.manage` on the product), since a team
  may archive its versions by hand anyway. The MFA setting stays with
  `user.manage`.
  It also covers vulnerability intelligence: loading the CISA KEV catalog
  and EPSS scores and switching their daily download. Everybody with `finding.view`
  anywhere sees how fresh the data is.
- `finding.ticket` creates Jira issues from findings and unlinks them: the
  roles of "Create Jira issues from findings" above, each in its scope, together with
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
  integrations: Jira connections (address, technical account, token).
  Mapping a product to a Jira project is catalog configuration (`catalog.manage` on
  the product); the internal networks that integrations may reach are set by the
  operator in the configuration file, not in the UI.
- Assignment rules and `CODEOWNERS` files are catalog configuration:
  `catalog.manage` on the product edits the rules, applies them to unassigned findings,
  tests them and forgets a file; `catalog.view` shows them. A `CODEOWNERS` file comes
  with a scan upload and needs only `scan.import`. Rules assign only people who could
  be assigned by hand (active, `finding.view` on the product), so they grant nothing.
