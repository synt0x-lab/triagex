# Verifying releases

Every TriageX release is built by the release workflow of
`github.com/synt0x-lab/triagex` from a tagged commit on `main`.
Before you run a release, you can check
that an image or archive was built by that workflow, from which commit, and that it was
not changed afterwards. You do not need to trust the registry or the download location.

| What | Signed with | Verify with |
|---|---|---|
| Images `ghcr.io/synt0x-lab/triagex`, `ghcr.io/synt0x-lab/triagexctl` | cosign keyless signature, SLSA provenance and CycloneDX SBOM attestations | `cosign verify`, `gh attestation verify` |
| Archives (`.tar.gz`, `.zip`) and SBOMs | SHA-256 in `triagex_X.Y.Z_checksums.txt`, signed with cosign (bundle `.sigstore.json`); SLSA provenance per archive | `cosign verify-blob`, `sha256sum -c`, `gh attestation verify` |

Signatures are keyless: the signing certificate is issued by Sigstore's Fulcio for the
workflow's GitHub identity and recorded in the public Rekor transparency log. The
identity to expect is always:

```sh
VERSION=0.1.0
IDENTITY="https://github.com/synt0x-lab/triagex/.github/workflows/release.yml@refs/tags/v$VERSION"
ISSUER="https://token.actions.githubusercontent.com"
```

Tools: [cosign](https://docs.sigstore.dev/cosign/system_config/installation/) 2.4 or
newer and/or the [GitHub CLI](https://cli.github.com/) 2.50 or newer.

## Versions and tags

| Name | Meaning |
|---|---|
| `X.Y.Z`, for example `0.1.0` | One release. It always names the same version. |
| `X.Y` and `latest` | The last published release of `X.Y`, and the last published release. They move. |
| `X.Y.Z-rc.N` | A prerelease, from the Git tag `vX.Y.Z-rc.N`. It moves neither `X.Y` nor `latest`. |

The files and images of a published release are not replaced. If a release is broken, it gets
a new version. This is a rule of the project, not a technical guarantee: a registry lets its
owner move a tag. The digest is the guarantee.

## Images

Resolve the tag to its digest first, verify the digest, and deploy by that digest, so
that you run exactly what you verified even if a tag moves:

```sh
IMAGE=ghcr.io/synt0x-lab/triagex
DIGEST=$(docker buildx imagetools inspect "$IMAGE:$VERSION" --format '{{.Manifest.Digest}}')

cosign verify --certificate-identity "$IDENTITY" --certificate-oidc-issuer "$ISSUER" \
  "$IMAGE@$DIGEST"

gh attestation verify "oci://$IMAGE@$DIGEST" \
  --repo synt0x-lab/triagex \
  --signer-workflow synt0x-lab/triagex/.github/workflows/release.yml \
  --source-ref "refs/tags/v$VERSION"

echo "image: $IMAGE:$VERSION@$DIGEST"   # for your Compose file or manifest
```

The same for `ghcr.io/synt0x-lab/triagexctl`.

The SBOM attestation lists the image's components:

```sh
gh attestation verify "oci://$IMAGE@$DIGEST" --repo synt0x-lab/triagex \
  --predicate-type https://cyclonedx.org/bom --format json | jq '.[0].verificationResult.statement.predicate'
```

## Archives

Download the archive, `triagex_${VERSION}_checksums.txt` and
`triagex_${VERSION}_checksums.txt.sigstore.json` from the release, then:

```sh
cosign verify-blob --bundle triagex_${VERSION}_checksums.txt.sigstore.json \
  --certificate-identity "$IDENTITY" --certificate-oidc-issuer "$ISSUER" \
  triagex_${VERSION}_checksums.txt

sha256sum --ignore-missing -c triagex_${VERSION}_checksums.txt
```

Or, with the GitHub CLI, the provenance of a single archive:

```sh
gh attestation verify triagexctl_${VERSION}_linux_amd64.tar.gz --repo synt0x-lab/triagex \
  --signer-workflow synt0x-lab/triagex/.github/workflows/release.yml \
  --source-ref refs/tags/v$VERSION
```

On macOS use `shasum -a 256 -c`; on Windows compare
`(Get-FileHash <file>).Hash` with the line in the checksums file.

## What verification proves, and what it does not

- **Proves:** the artifact was built by the release workflow of this repository for that
  tag, and was not changed since (registry, mirror and download included). The
  provenance names the commit, the workflow run and the build inputs.
- **Does not prove:** that the source code is free of vulnerabilities, or that the
  GitHub-hosted build environment was not compromised (SLSA Build Level 2). Each release
  passed the full CI of its commit, including vulnerability scans of both images; the
  SBOM lets you re-scan it with your own tools.
- **Reproducibility:** archives embed the commit time and use fixed owners, order and
  timestamps, so a rebuild of the tag with `scripts/release/binaries.sh` and the same Go
  version should give the same checksums. This is not yet verified by the project.

If a verification fails, do not run the artifact and report it as described in
[SECURITY.md](../../SECURITY.md).
