# No `# syntax=` pragma: the BuildKit frontend bundled with the Docker Engine
# that runs this already supports RUN --mount cache mounts, and resolving
# `docker/dockerfile:1` from Docker Hub was an anonymous-token network
# dependency this build doesn't need (Issue #4212).
#
# Multi-platform index digests are pinned so a mutable registry tag cannot alter
# a release build. Dependabot (or an explicit release change) must update both
# the human-readable tag and digest together.
FROM ghcr.io/cfg-is/ci-mirror/golang:1.27.5-alpine3.24@sha256:b06f2e2c1335c73a9a528db388690cf5190e2d93d1352bfe962ddd2cfc21b968 AS builder

# Install build dependencies
# Retry: one transient error from the public Alpine mirror must not fail the build.
RUN for i in 1 2 3 4 5; do \
      apk add --no-cache git ca-certificates && break; \
      if [ "$i" = 5 ]; then exit 1; fi; \
      echo "apk add failed (try $i of 5), retrying in 5s" >&2; sleep 5; \
    done

# Set working directory
WORKDIR /src

# Copy go mod files
COPY go.mod go.sum ./

# Download dependencies
RUN --mount=type=cache,target=/go/pkg/mod go mod download

# Copy source code
COPY . .

# Optional build tags. Empty by default so a production image can never contain
# tag-gated code: the integration-test administration endpoints live behind
# `cfgms_test_endpoints` and are not compiled into the binary unless a test
# compose service asks for them (they also require CFGMS_ENABLE_TEST_ENDPOINTS at
# runtime). Only docker-compose.test.yml sets this.
ARG GO_BUILD_TAGS=""

# Build controller (GOCACHE + module cache mounts warm across builds; CGO_ENABLED=0
# already yields a static binary, so -a/-installsuffix are unneeded and only force
# cold recompiles)
RUN --mount=type=cache,target=/root/.cache/go-build --mount=type=cache,target=/go/pkg/mod \
    CGO_ENABLED=0 GOOS=linux go build -trimpath -buildvcs=false \
    -tags "${GO_BUILD_TAGS}" \
    -ldflags="-s -w" -o controller ./cmd/controller

# Final stage
FROM ghcr.io/cfg-is/ci-mirror/alpine:3.24@sha256:f59abe656b692d901e184be3445e084786602108599d2a51d229c0f5a48c71bf

# Apply pending Alpine security updates, then install the runtime trust store and
# the full wget client used by the verified-TLS healthcheck below (Alpine's
# BusyBox wget does not support --ca-certificate).
#
# The upgrade is required, not belt-and-braces. Pinning the base digest bounds
# what the build starts from, but it cannot deliver a fix that upstream has not
# rebuilt the image with: this Alpine 3.24 digest (Alpine 3.24.1) ships
# libssl3/libcrypto3 3.5.7-r0, which carries CVE-2026-14456 (HIGH), fixed in
# 3.5.8-r0. There is no newer Alpine 3.24 digest to move to — the tag still
# resolves to this digest, and the base-family bump alone did not clear the
# finding since the fix has not been rebuilt into this release line's base
# image yet. Only `apk upgrade` closes it, which is why cmd/steward/Dockerfile
# has always done this and its image scan passes while the controller's did
# not.
#
# This does not trade away reproducibility that the pin was otherwise providing:
# the `apk add` in the retry loop below already resolves whatever package
# versions the alpine 3.24 repository serves at build time, so the runtime layer
# was never byte-reproducible from the digest alone. The digest pin still does
# its real job — a mutable tag cannot swap the base image out from under a
# release build.
#
# Retry: one transient error from the public Alpine mirror must not fail the build.
RUN for i in 1 2 3 4 5; do \
      apk --no-cache upgrade && apk add --no-cache ca-certificates wget && break; \
      if [ "$i" = 5 ]; then exit 1; fi; \
      echo "apk upgrade/add failed (try $i of 5), retrying in 5s" >&2; sleep 5; \
    done

# Create non-root user
RUN addgroup -g 1001 cfgms && \
    adduser -D -u 1001 -G cfgms cfgms

WORKDIR /app

COPY --from=builder --chown=cfgms:cfgms /src/controller /app/controller
RUN mkdir -p /var/lib/cfgms /var/log/cfgms && \
    chown cfgms:cfgms /var/lib/cfgms /var/log/cfgms && \
    chmod 0750 /var/lib/cfgms /var/log/cfgms

USER 1001:1001

# Only the public product interfaces are image metadata. The dedicated metrics
# listener is configured and host-loopback-published explicitly by Compose;
# omitting it here prevents `docker run -P` from publishing it accidentally.
EXPOSE 9080/tcp 4433/udp

# Verify application readiness with the generated CA and hostname instead of
# merely checking that PID 1 still exists.
HEALTHCHECK --interval=30s --timeout=5s --start-period=30s --retries=3 \
    CMD wget --quiet --output-document=/dev/null \
    --ca-certificate=/var/lib/cfgms/certs/ca/ca.crt \
    https://localhost:9080/api/v1/health || exit 1

# Initialization is deliberately a separate, fail-closed job. The runtime
# container never swallows initialization errors or generates credentials as a
# side effect of a restart.
ENTRYPOINT ["/app/controller"]
CMD ["--config", "/etc/cfgms/controller.cfg"]
