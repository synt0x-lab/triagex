# SPDX test data

`reports/` holds real SBOMs; `golden/` holds the normalized parser output for each of
them (`go test -update` rewrites it, review the diff).

| Report | Origin | What it covers |
|---|---|---|
| `syft-1.57.2-image-triagex.spdx.json` | Syft 1.57.2 (`anchore/syft@sha256:e97e20b6…`) on the locally built `triagex:dev` image of this repository (`syft triagex:dev -o spdx-json`), unchanged. | SPDX 2.3 from Syft: the image (purpose `CONTAINER`, an OCI package URL with digest and tag) holds every package (`CONTAINS`); no other purposes; the Go modules as `DEPENDENCY_OF` the main module, whose version is `UNKNOWN`; one dependency between Debian packages; files, `OTHER` (evident-by) relationships and CPE references. 38 components: all direct except `tzdata` (transitive). |
| `trivy-0.76.2-image-triagex.spdx.json` | Trivy 0.76.2 (the image pinned in CI) on the same image (`trivy image --format spdx-json triagex:dev`), unchanged. | SPDX 2.3 from Trivy: the image holds the operating system, which holds the Debian packages, and the binary (purpose `APPLICATION`, skipped), which holds the versionless main module that depends on the Go modules; the OCI package URL has a digest but no tag. 39 components, all direct, and the same target (`triagex:dev`) as Syft's. |
| `trivy-0.76.2-fs-triagex.spdx.json` | Trivy 0.76.2 on this repository's `go.mod`, `go.sum`, `web/package.json` and `web/package-lock.json`, copied to `/triagex` (`trivy fs --format spdx-json /triagex`), unchanged. | A directory (purpose `SOURCE`) that holds two lock file groupings: `package-lock.json` holds the direct npm dependencies, which depend on the transitive ones; `go.mod` holds the main module, which depends on every module (direct and indirect alike). 106 components: 91 direct, 15 transitive, the same as Trivy's CycloneDX of the same files. No target (a local path). |
| `licensegen-modernc-sqlite-1.60.1.spdx.json` | `sbom.spdx.json` of the Go module `modernc.org/sqlite` v1.60.1 (BSD-3-Clause, © The Sqlite Authors), as published in the module, unchanged. | SPDX 2.3 with `documentDescribes`, `DEPENDS_ON`, `CONTAINS` and the `*_DEPENDENCY_OF` relationships, `NOASSERTION` versions and licenses, package URLs in `externalRefs`, a repository as the target. |

The image SBOMs list the dependencies of TriageX itself at the time they were made;
they are test data, not the project's SBOM (the release workflow publishes that).
Repository targets of Trivy (SPDX 2.2 without purposes) and documents without tool,
with `DESCRIBED_BY` or `CONTAINED_BY`, are tested with inline documents in
`spdx_test.go`.
