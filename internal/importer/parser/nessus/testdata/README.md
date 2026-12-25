# Nessus test data

`reports/` holds real `.nessus` reports; `golden/` holds the normalized parser output
for each of them (`go test -update` rewrites it, review the diff). `fuzz/` holds fuzz
inputs that once failed and now serve as regression tests.

The project has no Nessus licence, so the samples come from the
[DefectDojo](https://github.com/DefectDojo/django-DefectDojo) test corpus at commit
`e124099062ddb7fc91d2121071cac15875eace69`, unchanged (BSD-3-Clause, see `DEFECTDOJO-LICENSE.md`; decided by the
project owner on 2026-12-04).

| Report | Nessus version | DefectDojo path | Content |
|---|---|---|---|
| `nessus-5.2.1-informational-defectdojo.nessus` | 5.2.1 | `unittests/scans/tenable/nessus/nessus_many_vuln.xml` | One host, seven informational items only: no findings, the credentialed-checks warning |
| `nessus-10.1.1-vulnweb-defectdojo.nessus` | 10.1.1 | `unittests/scans/tenable/nessus/nessus_with_cvssv3.nessus` | Basic network scan of Acunetix's public test site `testphp.vulnweb.com`: 49 items of all severities, 138 CVEs, CVSS v2 and v3 |

What the samples cover:

- The policy with its plugin preferences (skipped), host properties (skipped),
  pretty-printed text with indentation, `see_also` lists, CWE elements, CVSS v3
  where Tenable has one and v2 otherwise.
- Plugin 19506 "Nessus Scan Information" with `Credentialed checks : no` (the
  warning) and the Nessus version (the tool version).
- The same plugin twice on one port (58987, two PHP installations): one identity,
  merged by the import.

Inline reports in `nessus_test.go` cover host name case, CVE cleaning, CVSS
precedence, `n/a` solutions and credential redaction in plugin output.
