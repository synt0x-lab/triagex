# Security Policy

TriageX stores highly sensitive data — an organization's known vulnerabilities.
We take the security of the project seriously and appreciate responsible disclosure.

## Reporting a vulnerability

**Please do not report security vulnerabilities through public GitHub issues,
discussions or pull requests.**

Report them privately via
[GitHub Security Advisories](https://github.com/synt0x-lab/triagex/security/advisories/new).

Please include:

- affected version or commit,
- a description of the issue and its impact,
- steps to reproduce or a proof of concept,
- any suggested mitigation.

## What to expect

- Acknowledgement of your report within **5 business days**.
- An initial assessment and planned next steps within **14 days**.
- Coordinated disclosure: we agree on a disclosure date with you once a fix is available,
  and credit you in the advisory unless you prefer to remain anonymous.

## Supported versions

TriageX is in early development. Until 1.0, security fixes are applied to the latest
release only.

## Verifying releases

Images and archives are signed with cosign (keyless, GitHub OIDC) and carry SLSA
provenance; see [verifying releases](docs/guides/verifying-releases.md). Report an
artifact that fails verification like a vulnerability.

## Threat model

What TriageX protects, against whom, and which risks are accepted is documented in the
[threat model](docs/security/THREAT_MODEL.md).

## Scope

In scope: the TriageX server, CLI, container images and official deployment manifests.

Out of scope: vulnerabilities in third-party dependencies without a demonstrated impact on
TriageX (please report those upstream), and findings that require a compromised host or
administrator account.
