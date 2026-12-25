# SPDX license list

`licenses.tsv` (ID, `deprecated` or empty, name) and `exceptions.tsv` (ID, name) are
derived from the SPDX License List **3.29.0** (2026-09-16), `json/licenses.json` and
`json/exceptions.json` of <https://github.com/spdx/license-list-data> at tag `v3.29.0`
(CC0-1.0). Deprecated exceptions are left out.

```sh
jq -r '.licenses | sort_by(.licenseId)[] | [.licenseId, (if .isDeprecatedLicenseId then "deprecated" else "" end), .name] | @tsv' licenses.json > licenses.tsv
jq -r '.exceptions | sort_by(.licenseExceptionId)[] | select(.isDeprecatedLicenseId|not) | [.licenseExceptionId, .name] | @tsv' exceptions.json > exceptions.tsv
```

When updating: change `ListVersion` and increment `NormalizerVersion` in `spdx.go`
(stored evaluations are then redone), check `successors` against the list's
deprecations, and run the tests.
