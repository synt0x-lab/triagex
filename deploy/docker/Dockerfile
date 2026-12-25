# syntax=docker/dockerfile:1

# Build:  docker build -f deploy/docker/Dockerfile -t triagex .
# Base images are pinned by version and digest; Renovate proposes updates
# after a minimum release age of 14 days. Keep the Go and Node.js versions in sync with
# go.mod and web/.node-version.

# --- Web UI build stage --------------------------------------------------------
# The output is platform-independent, so it is built once on the build platform.
FROM --platform=$BUILDPLATFORM node:26.15.1-slim@sha256:a74d637856659a6f5bb7e8e815a0c9c0be1901711ae0d0279c1e8a53e8d0c27e AS web

WORKDIR /src/web

COPY web/package.json web/package-lock.json web/.npmrc ./
RUN --mount=type=cache,target=/root/.npm \
    npm ci

COPY web/ ./
RUN npm run build

# --- Build stage ---------------------------------------------------------------
FROM --platform=$BUILDPLATFORM golang:1.27.5@sha256:3e9fdd830830e9c6005d172aefd8a14aa1fd193c9975c6cb244b7810173f6d1a AS build

WORKDIR /src

# Download dependencies first to maximise layer caching.
COPY go.mod go.sum ./
RUN --mount=type=cache,target=/go/pkg/mod \
    go mod download

COPY cmd ./cmd
COPY internal ./internal
COPY scripts/licenses ./scripts/licenses
COPY web/embed.go ./web/
COPY --from=web /src/web/dist ./web/dist
COPY --from=web /src/web/build/bundled-packages.json ./web/build/

ARG TARGETOS
ARG TARGETARCH
ARG VERSION=dev
ARG COMMIT=""
ARG DATE=""

# License texts of every third-party component in the binary (Go modules of the
# target platform, the Go standard library, the npm packages of the web UI); fails on
# a license that is not allowed.
RUN --mount=type=cache,target=/go/pkg/mod \
    --mount=type=cache,target=/root/.cache/go-build \
    go run ./scripts/licenses -title "triagex ${VERSION}" -targets "${TARGETOS}/${TARGETARCH}" \
      -npm web/build/bundled-packages.json -o /out/THIRD_PARTY_LICENSES ./cmd/triagex

RUN --mount=type=cache,target=/go/pkg/mod \
    --mount=type=cache,target=/root/.cache/go-build \
    CGO_ENABLED=0 GOOS=${TARGETOS} GOARCH=${TARGETARCH} \
    go build -trimpath \
      -ldflags "-s -w \
        -X github.com/synt0x-lab/triagex/internal/buildinfo.version=${VERSION} \
        -X github.com/synt0x-lab/triagex/internal/buildinfo.commit=${COMMIT} \
        -X github.com/synt0x-lab/triagex/internal/buildinfo.date=${DATE}" \
      -o /out/triagex ./cmd/triagex

# The data directory (uploaded reports) and the directory of the audit key ring must
# exist and belong to the runtime user; the distroless image has no shell to create them.
RUN mkdir -p /out/data /out/audit /out/secrets && chmod 0700 /out/data /out/audit /out/secrets

# --- Runtime stage -------------------------------------------------------------
# Distroless: no shell, no package manager, runs as non-root (UID 65532).
FROM gcr.io/distroless/static-debian13:nonroot@sha256:8ce6dd87e9823c5b48dcfb2c8604714ccb351ce59607327bcc4957448da279b5

ARG VERSION=dev
ARG COMMIT=""
ARG DATE=""
LABEL org.opencontainers.image.title="TriageX" \
      org.opencontainers.image.description="Open-source vulnerability management and triage platform" \
      org.opencontainers.image.source="https://github.com/synt0x-lab/triagex" \
      org.opencontainers.image.licenses="AGPL-3.0-only" \
      org.opencontainers.image.version="${VERSION}" \
      org.opencontainers.image.revision="${COMMIT}" \
      org.opencontainers.image.created="${DATE}"

COPY --from=build /out/triagex /usr/local/bin/triagex
COPY --chmod=0644 LICENSE /usr/share/doc/triagex/LICENSE
COPY --from=build /out/THIRD_PARTY_LICENSES /usr/share/doc/triagex/THIRD_PARTY_LICENSES
# Mount a persistent volume here: it holds the uploaded scan reports. A new named
# volume takes over the directory's owner (nonroot, 65532) from the image.
COPY --from=build --chown=65532:65532 /out/data /var/lib/triagex
ENV TRIAGEX_STORAGE__PATH=/var/lib/triagex
# Mount a volume here for the audit key ring (audit.keys_file; `triagex audit keygen`),
# unless it is supplied as a secret file elsewhere.
COPY --from=build --chown=65532:65532 /out/audit /var/lib/triagex-audit
# Likewise for the secrets key ring (secrets.keys_file; `triagex secrets keygen`), which
# encrypts the TOTP keys.
COPY --from=build --chown=65532:65532 /out/secrets /var/lib/triagex-secrets

USER nonroot:nonroot
EXPOSE 8080

HEALTHCHECK --interval=30s --timeout=5s --start-period=30s --retries=3 \
  CMD ["/usr/local/bin/triagex", "healthcheck"]

ENTRYPOINT ["/usr/local/bin/triagex"]
CMD ["serve"]
