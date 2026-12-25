# Burp Suite test data

`reports/` holds real Burp Suite XML exports; `golden/` holds the normalized parser
output for each of them (`go test -update` rewrites it, review the diff). `fuzz/`
holds fuzz inputs that once failed and now serve as regression tests.

The project has no Burp Suite licence, so the samples come from the
[DefectDojo](https://github.com/DefectDojo/django-DefectDojo) test corpus at commit
`e124099062ddb7fc91d2121071cac15875eace69`, unchanged (BSD-3-Clause, see `DEFECTDOJO-LICENSE.md`; decided by the
project owner on 2026-12-04). They are real tool output of public test
targets.

| Report | Burp version | DefectDojo path | Target |
|---|---|---|---|
| `burp-1.6.05-bodgeit-defectdojo.xml` | 1.6.05 | `unittests/scans/burp/seven_findings.xml` | The BodgeIt Store, a deliberately vulnerable shop |
| `burp-cwe-defectdojo.xml` | 2020.12.1 | `unittests/scans/burp/one_finding_with_cwe.xml` | `example.com` (anonymized by DefectDojo) |
| `burp-vulnweb-defectdojo.xml` | 2021.4.2 | `unittests/scans/burp/issue4399.xml` | Acunetix's public test site `testphp.vulnweb.com` |

What the samples cover:

- An inline `DOCTYPE` with an internal subset (every Burp export has one), CDATA
  sections with HTML, and base64-encoded requests and responses, which the parser
  drops before decoding (1,209 in the largest sample).
- Parameters in the location (`[q parameter]`, `[b_id cookie]`, `[name XML
  attribute within the name parameter]`) and paths that contain brackets and XML in
  attack payloads, so the parameter is only read after the path.
- `vulnerabilityClassifications` with CWE links, `references`, `issueDetailItems`,
  Collaborator interactions (ignored) and all severities except "False positive".

Inline reports in `burp_test.go` cover false positives, entity declarations (never
expanded) and 20,000 issues with about 1 GB of responses in bounded memory.
