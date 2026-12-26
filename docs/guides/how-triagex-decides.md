# How TriageX decides

This guide explains the rules behind a finding: when two results are the same finding, when
it closes, how severe it is, when it is due, and who hears about it. The numbers are the
defaults of a new installation.

- [The same finding](#the-same-finding) · [Mitigated and reopened](#mitigated-and-reopened)
- [Severity](#severity) · [Triage](#triage) · [Deadlines](#deadlines) · [Risk score](#risk-score)
- [Assets and versions](#assets-and-versions) · [Licenses](#licenses)
- [Notifications](#notifications) · [Attachments](#attachments) · [Trends](#trends)

## The same finding

A finding belongs to one asset. Two results of the **same tool in the same format** are one
finding when they agree in kind, rule and place:

| Kind of result | What identifies it, besides the rule |
|---|---|
| Vulnerability in a package | The package without its version, and the file that names it, if any. An upgrade that is still vulnerable stays the same finding. |
| Vulnerability (SARIF) | The tool's own fingerprint; without one, the file |
| Code weakness or misconfiguration (SARIF) | The tool's own fingerprint; without one, the file and a hash of the code; without code, the file and line |
| Misconfiguration (Trivy) | The file and the resource; without a resource, the file and the code or line |
| Secret | The file and line (SARIF), or the file and the masked text around the secret (Trivy) |
| Web finding (ZAP, Burp Suite) | Method, URL and parameter. Of the query, only the parameter names count, not the values. |
| Host finding (Nessus) | Port and protocol |
| License | The package without its version |
| Manual finding | Always a finding of its own |

A result that a report contains twice counts once.

**Across tools and files**, only these are merged into one finding per asset, which then lists
each of them as a source:

- vulnerabilities with the same ID in the same package. If a result names several IDs, the CVE
  counts;
- licenses: the same license of the same package.

Everything else stays separate, because tools have no reliable common key. Two cases to know:

- A tool that names only the advisory (GHSA) and one that names only the CVE give two findings.
  So do a tool that writes a package URL and one that writes only a name.
- Many SARIF tools name the package only in the text. Their vulnerabilities are not merged with
  those of other tools.

*Example.* Trivy and Grype both report the same CVE in the npm package `lodash` of one image, Grype
through a CycloneDX SBOM. That is one finding with two sources. In another image, it is another
finding.

## Mitigated and reopened

Whether a finding is open is decided by scans, never by hand, and for each version of the asset
separately.

- Every tool, format and version form a **scope**. A full scan speaks for its own scope only: a
  Trivy scan of `main` closes nothing that Semgrep reported or that was found on `develop`.
- When a full scan no longer reports a finding, its source is gone. The finding is **mitigated**
  in that version when no source reports it there any more.
- When a scan reports it again, it is **reopened**. Its triage decision, assignee and first-seen
  date stay.
- A finding counts as mitigated as a whole when no version has it open.

Nothing is closed by:

- a **partial** scan, and a Nessus scan that could not log in to the host;
- an older report that arrives after a newer one of the same scope (`superseded`);
- a scan that would close unusually many findings: by default at least 50 % and at least 10 of
  the open findings of its scope. They stay open until a second person confirms
  ([held mitigations](ci.md#held-mitigations)). The Security Lead changes the limits on the
  Triage policy page.

Manual findings are closed and reopened by a retest.

## Severity

Each source has a severity: critical, high, medium, low, info or unknown.

| Report | Severity |
|---|---|
| SARIF | The `security-severity` score, in the bands below; without one, the level: error → high, warning → medium, note → low, none → info |
| Trivy | Trivy's own rating. CVSS scores are only shown, because Trivy already picks the most fitting rating, such as the distribution's. |
| CycloneDX | The rating of the source that the entry names, then NVD's, then any other; if there are only scores, the highest one in the bands below |
| OWASP ZAP | Risk 3 → high, 2 → medium, 1 → low, 0 → info. ZAP has no critical. |
| Burp Suite | High, medium, low; information → info |
| Nessus | 4 → critical, 3 → high, 2 → medium, 1 → low. Informational results are not imported. |
| Manual finding | The score of the CVSS vector in the bands below, or the severity a person chose |

| CVSS score | Severity |
|---|---|
| 9.0 to 10.0 | Critical |
| 7.0 to 8.9 | High |
| 4.0 to 6.9 | Medium |
| 0.1 to 3.9 | Low |
| 0.0 | Info |

**When sources disagree**, a severity that comes from a CVSS score wins if exactly one source has
one, even if it is lower than the others. Otherwise the highest severity wins. A source that no
longer reports the finding still counts.

**Overrides.** People can set another severity, with a reason. It applies until it is removed, and
later scans do not change it. The finding shows both severities.

**Unknown** means that nobody rated the finding. TriageX does not guess, but it is careful:

- approval policy and quality gates treat it as critical;
- the risk score gives it the points of high;
- its deadline is the time to rate it (7 days);
- in a list sorted by severity it comes last, so use the severity filter to find it.

## Triage

Triage says what people think of a finding. It is separate from open and mitigated: scans never
change it.

| State | Meaning | Active | Needs |
|---|---|---|---|
| New | Nobody has decided yet | yes | |
| Confirmed | Real, to be fixed | yes | |
| False positive | The tool is wrong | no | a reason |
| Not applicable | Real, but not a problem here | no | a reason |
| Risk accepted | Real, and stays for a limited time | no | a reason and an expiry date |
| Duplicate | Another finding of the same product covers it | no | the other finding |

A finding is **active** when it is open and new or confirmed in the same version.

- A decision applies to all versions, also to those scanned later, or only to the versions you
  choose. A version added later is not covered by a choice of versions.
- An expired risk acceptance ends within the hour, and the finding becomes confirmed.
- The original of a duplicate must be active in a version that
  [counts](#assets-and-versions), when the duplicate is proposed, decided and approved. This applies
  to everyone.
- What happens to the original later changes nothing. If it is mitigated or becomes a false positive,
  the duplicate stays closed.

### Who decides

Security Analysts and Security Leads decide everything alone. For the other roles, the approval
policy says what they may decide and what they propose. By default:

| Change | Team Member, Team Owner | Security Champion |
|---|---|---|
| False positive | proposes | decides and approves up to high |
| Not applicable | proposes | decides and approves up to high |
| Risk accepted | proposes | decides and approves up to high |
| Duplicate | proposes | decides and approves up to high |
| Severity change | proposes | decides and approves up to high |

A Security Champion proposes above the limit. A severity change is judged by the higher of the old and
the new severity. Confirming needs no approval.

- Nobody approves their own proposal.
- A finding has at most one waiting proposal. A direct decision replaces it.
- An approval is checked against the policy and the severity at that moment, not at the time of the
  proposal.

Longest risk acceptance:

| Severity | Days |
|---|---|
| Critical | 30 |
| High | 90 |
| Medium | 180 |
| Low | 365 |
| Info | 365 |

A Security Lead may go beyond it, up to three years. The Security Lead changes all of this on the
Triage policy page, for the instance or for one product. A product's policy replaces the whole
instance policy. Who has which role is in [roles.md](../../roles.md).

## Deadlines

The deadline (SLA) of a finding depends on its severity and on the criticality of its asset. An
asset without its own criticality has that of its product. Days to fix:

| Severity | Critical asset | High | Medium | Low |
|---|---|---|---|---|
| Critical | 7 | 15 | 30 | 30 |
| High | 15 | 30 | 60 | 90 |
| Medium | 30 | 90 | 90 | 180 |
| Low | 90 | 180 | 180 | 365 |
| Info | none | none | none | none |

- **The clock starts** when the finding was first seen in any version of the asset, and never
  starts again. A finding that was fixed and comes back a year later is overdue at once. The same
  is true for an old finding in a new branch.
- **A new severity** changes the number of days, not the start.
- **Unknown severity** has 7 days, on every asset. After the rating, the normal days count from
  first seen.
- **Due soon** starts 7 days before the due date. **Overdue** starts at the due date.
- **While a risk is accepted**, the finding is not overdue, but the clock runs on. When the
  acceptance ends, by expiry or by a new decision, the finding is due after 7 more days at the
  earliest.
- **A fixed finding** keeps the deadline it had. Later changes of the policy do not touch it.

Only findings that are active in an active or maintained version have a deadline status, and none if
their asset, product or team is archived ([below](#assets-and-versions)).

*Example.* A high finding on a critical asset was first seen on 1 March. It is due on 16 March. On
10 March it is rated medium: it is now due on 31 March.

The Security Lead changes the days on the SLA policy page, for the instance or for one product.
Open findings get the new days within minutes.

## Risk score

Every finding has a score from 0 to 100, which sorts the list by default:

```
score = (severity + threat) × criticality × exposure × environment + tags
```

It is rounded to a whole number and kept between 0 and 100.

| Severity | Points |
|---|---|
| Critical | 70 |
| High | 50 |
| Medium | 30 |
| Low | 10 |
| Info | 0 |
| Unknown | 50 |

**Threat** is 30 points if the CVE is in the CISA KEV catalog. Otherwise EPSS gives up to 25 points:
all of them from a score of 0.5, and proportionally less below. The two are not added.

| Asset | Multiplier |
|---|---|
| Criticality | critical 1.25 · high 1.1 · medium 1 · low 0.8 |
| Exposure | internet-facing 1.25 · internal 1 · isolated 0.7 · unknown 1 |
| Environment | production 1 · staging 0.9 · development 0.7 · test 0.7 · none 1 |

**Tags** count only when the policy lists them: each adds or subtracts up to 20 points, and all tags
of an asset together at most 20.

| Priority | Score |
|---|---|
| P1 | 80 to 100 |
| P2 | 60 to 79 |
| P3 | 35 to 59 |
| P4 | 0 to 34 |

*Example.* A high finding with an EPSS score of 0.2, on an internal staging asset of high
criticality: (50 + 10) × 1.1 × 1 × 0.9 = 59.4, so the score is 59 and the priority P3. If the CVE
enters the KEV catalog, it is (50 + 30) × 1.1 × 1 × 0.9 = 79.2: 79, P2.

The finding page shows the calculation. The Security Lead changes the weights on the Risk policy
page, for the whole instance ([operation](operations.md#risk-score)).

## Assets and versions

Repositories, container images, packages and assets of type "other" have versions: branches, tags or
releases. Web applications, hosts, cloud accounts and Kubernetes clusters have a single version,
`current`.

| State of a version | Findings count in dashboards and deadlines | A new scan |
|---|---|---|
| Active | yes | updates it |
| Maintained | yes | updates it |
| End of life | no | updates it, the state stays |
| Archived | no | makes it active again |

- A finding that is open in several versions counts once.
- The default version is the one the asset page shows first. It must stay active or maintained.
- Branches without a scan for 30 days can be archived automatically, releases never by default. This
  is a dry run until an Instance Admin switches it on
  ([version archiving](operations.md#version-archiving)).

**Archiving an asset, a product or a team** makes it read-only and stops imports. Its findings are
treated like those of an archived version:

- They no longer count in dashboards, deadlines and new trend days, a few minutes later at most.
- They stay readable with their history. Their triage state does not change, and they are not
  mitigated.
- If any of them counted, the Security Leads are notified at once, with the number of findings and of
  overdue ones.
- After restoring, they count again, with the old clock. An asset that is archived itself stays
  archived when its product or team is restored.
- An accepted risk still ends on its date, and the notice before it is still sent.

## Licenses

The license policy puts every license into one of three categories:

| Category | Finding | By default |
|---|---|---|
| Allowed | none | Permissive licenses such as MIT, Apache-2.0 and BSD-3-Clause; packages without license data |
| Review | medium | Weak copyleft such as MPL-2.0 and LGPL-3.0-only; licenses the policy does not list or recognize |
| Denied | high | GPL, AGPL, SSPL-1.0 and OSL-3.0; Creative Commons licenses for non-commercial use |

- With a choice (`MIT OR GPL-3.0-only`), the least strict license counts. If all apply
  (`MIT AND GPL-3.0-only`), the strictest one does.
- An exception (`GPL-2.0-only WITH Classpath-exception-2.0`) does not change the category.
- Packages of an operating system (Debian, Alpine, RPM and others) are not checked.

This is a starting point, not legal advice. The Security Lead changes it on the License policy page,
for the whole instance. How licenses get into a scan is in the [CI guide](ci.md#licenses).

## Notifications

People hear only about products they can see. Everyone can change the delivery of each event, except
for account security.

| Event | Who | Default |
|---|---|---|
| Mentioned in a comment | The person | at once |
| Finding assigned | The new assignee | at once |
| Proposal decided or replaced | The person who proposed | at once |
| Proposal waiting | Everyone who may approve it | at once or digest¹ |
| Mitigations held | Everyone who may confirm them, except the uploader | at once or digest¹ |
| Finding due soon | The assignee² | digest |
| Finding overdue | The assignee² | digest |
| Risk acceptance ends within 7 days | Who decided, who approved, and the Team Owners | digest |
| Version set to end of life | Security Leads | at once |
| Asset, product or team archived with findings that counted | Security Leads, except who archived it | at once |
| Versions with open findings archived automatically | Security Leads | digest |
| Accounts disabled after inactivity | Security Leads and Instance Admins | at once |
| KEV or EPSS data old, or its download failing | Instance Admins | at once |
| Second factor, recovery codes or password changed | The person | at once, cannot be changed |

1. At once with a role in the product or its team, in the digest with a role in the whole instance.
2. Without an assignee who can see the finding: the Team Owners and Security Champions.

The digest comes once a day. E-mail needs a mail server
([e-mail notifications](operations.md#e-mail-notifications)).

## Attachments

Comments, decisions and proposals can have files. The content must match the extension.

| Type | Extensions |
|---|---|
| Images | `.png`, `.jpg`, `.jpeg`, `.gif`, `.webp` |
| PDF | `.pdf` |
| Text (UTF-8) | `.txt`, `.log`, `.md`, `.json`, `.xml`, `.csv`, `.har`, `.yaml`, `.yml`, `.http` |
| Archives | `.zip`, `.gz`, `.tgz`, `.7z` |

HTML, SVG and office documents are refused; put them into an archive. A comment, decision or proposal
takes up to 10 files, a finding up to 200. The size limit of a file is 25 MiB
(`attachments.max_size`, [operation](operations.md#attachments)).

## Trends

Days are UTC days. All numbers are split by severity.

| Number | What it counts |
|---|---|
| Active, overdue | Findings in this state at the end of the day, in active and maintained versions of assets that are not archived |
| New | Findings first seen on that day |
| Mitigated | Findings whose last open version was mitigated on that day, whatever their triage state |
| Time to remediate | From first seen to mitigated. Only findings with a deadline that are not a false positive, not applicable or a duplicate. Shown as a range of days for the median and for 90 % of the findings. |
| SLA compliance | The same kinds of findings by the month they were due: fixed in time, fixed late, or still open. An overdue finding that is no longer active, for example because the risk is accepted, or that no longer counts because its version or asset is archived, is left out while it is open. |

- Time to remediate includes the time in which a risk was accepted.
- Each day is written shortly after midnight, and stays as it was. Days that TriageX missed are
  reconstructed from the history, with today's severities, triage states and archived assets
  ([dashboard trends](operations.md#dashboard-trends)).
- SLA compliance is not kept by day: it always follows the present state of the findings.
