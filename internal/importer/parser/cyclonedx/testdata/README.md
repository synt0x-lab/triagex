# CycloneDX test data

`reports/` holds real SBOMs; `golden/` holds the normalized parser output for each of
them (`go test -update` rewrites it, review the diff).

| Report | Origin | What it covers |
|---|---|---|
| `trivy-0.76.2-image-triagexctl.cdx.json` | The SBOM of the `triagexctl` container image that TriageX's own release workflow writes with Trivy 0.76.2 (`trivy image --format cyclonedx`), copied unchanged. | CycloneDX 1.7, `metadata.tools` in the object form, an OCI package URL of the image (target: container image), the operating system as a component that holds the Debian packages, the Go modules of the binary under a versionless main module (all direct), a component without a package URL that is not a package (skipped), no vulnerabilities. |
| `licensegen-modernc-sqlite-1.60.1.cdx.json` | `sbom.cdx.json` of the Go module `modernc.org/sqlite` v1.60.1 (BSD-3-Clause, © The Sqlite Authors), as published in the module, unchanged. | CycloneDX 1.6 written by another generator: licenses by ID, `scope`, `pedigree` and `properties` (ignored), a repository as the target, direct, transitive and unknown dependencies, components without package URLs. |

Vulnerabilities (ratings of several sources, CVSS v2 to v4, VEX analysis), the array
form of `metadata.tools`, nested components, groupings without package URLs and
invalid documents are tested with inline documents in `cyclonedx_test.go`, shaped
like the output of Trivy and Syft.
