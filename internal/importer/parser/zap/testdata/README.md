# ZAP test data

`reports/` holds real reports; `golden/` holds the normalized parser output for each
of them (`go test -update` rewrites it, review the diff). `fuzz/` holds fuzz inputs
that once failed and now serve as regression tests. File names ending in `.json` are
read by the JSON parser, `.xml` by the XML parser.

| Report | Tool and version | Source | Generated |
|---|---|---|---|
| `zap-2.17.1-baseline-dvwa.json`, `zap-2.17.1-baseline-dvwa.xml` | ZAP 2.17.1 (`ghcr.io/zaproxy/zaproxy@sha256:d0fa70b1d435b883ed66ab97f8b50a5406dc75e9fbaeef80a8884293c8f9437c`) | Passive baseline scan of a local [DVWA](https://github.com/digininja/DVWA) container (`vulnerables/web-dvwa@sha256:dae203fe11646a86937bf04db0079adef295f426da68a92b40e3b181f337daa7`) on an isolated Docker network, reachable as `http://triagex-zap-target`: `zap-baseline.py -t http://triagex-zap-target/ -J zap-baseline.json -x zap-baseline.xml -I`. One scan, both formats. | 2026-12-04 |
| `zap-2.17.1-two-sites-one-clean.json`, `zap-2.17.1-two-sites-one-clean.xml` | ZAP 2.17.1 (same image) | Two DVWA containers (same image) on an isolated Docker network, `http://triagex-zap-target` and `http://triagex-zap-clean`, with the automation framework: spider and passive scan of the first, then `passiveScan-config` with `disableAllRules: true`, spider of the second, reports `traditional-json` and `traditional-xml`. One scan, both formats. | 2026-12-04 |
| `zap-2.16.1-plus-defectdojo.xml` | ZAP 2.16.1, "Traditional XML Plus" (with requests and responses) | [DefectDojo](https://github.com/DefectDojo/django-DefectDojo) test corpus, `unittests/scans/zap/zap_2.16.1_with_req_resp.xml` at commit `e124099062ddb7fc91d2121071cac15875eace69`, unchanged; BSD-3-Clause, see `DEFECTDOJO-LICENSE.md` | 2026-12-04 (copied) |

What the samples cover:

- The baseline scan: 21 passive alerts, informational to high, with `alertRef`
  variants (`10049-1` … `-3`), `cweid` `-1` (none), HTML in `desc`, `solution`
  and `reference`, query strings, and the same alert on many URLs. JSON and XML give
  the same findings (`TestFormatsAgree` checks the same on an inline report).
- The two-site report: ZAP lists every site of the session, also one without alerts
  (`"alerts": []`, an empty `<alerts>`), and its XML has `<site>` elements inside
  `<insights>` that are not sites. Both sites are targets.
- The "Plus" report: request and response headers and bodies, which the parser drops
  before decoding (34 non-empty messages, so the report is sensitive), parameters
  with query values that must not reach the location (`?otuToken=otuToken`), and the
  `tags` element.

Inline reports in `zap_test.go` cover confidence 0 (false positive), numbers where
ZAP usually writes strings, invalid documents and a 100,000-instance report with
large response bodies in bounded memory.
