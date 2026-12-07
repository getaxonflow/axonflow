# Multi-stage build for AxonFlow Agent
FROM public.ecr.aws/docker/library/golang:1.26.11-alpine@sha256:ecb67f987aa1a57794c91d19ade7ae0209f2f0f5496aaef9e6ae85ddf92d02ab AS builder

# Build argument for edition (community or enterprise)
# Default to community - enterprise builds must explicitly set EDITION=enterprise
ARG EDITION=community

# EXTRA_GO_TAGS: empty for every shipped image. The one accepted value,
# transcribe_testtranscriber, links the deterministic test transcriber
# (cmd/agent/imports_testtranscriber.go) into a runtime suite's image
# (ADR-077 T4, runtime-e2e/4957_voice_intake_route). Any other value refuses the
# build. No release or deploy path sets it, and the CI-down release builder
# refuses it (tests/regression-test-required/
# orchestrator_test_transcriber_never_ships_test.sh).
ARG EXTRA_GO_TAGS=

# Platform version, baked into the binary via -X ldflags (#2662) so /health
# reports the true shipped version and cannot be spoofed by a runtime env var.
# Fed by build.yml's AXONFLOW_VERSION build-arg (read from the repo VERSION file)
# — the SAME source as the org.opencontainers.image.version label below, so the
# baked binary version and the image label never drift. Re-declared here in the
# builder stage (ARG scope is per-stage); the final stage declares it again.
ARG AXONFLOW_VERSION=11.10.0

# Install git for go modules
RUN apk add --no-cache git ca-certificates tzdata

# Set working directory to match module path (axonflow/platform)
WORKDIR /go/src/axonflow/platform

# Copy go.mod and go.sum from platform root (build context is repo root)
COPY platform/go.mod platform/go.sum* ./
# platform/go.mod carries `replace axonflow/platform/decision => ./decision`,
# and `go mod download` resolves the whole module graph including local
# replacements - so the replaced module's manifest must exist at THIS layer,
# before any source is copied. Without it the build fails with
# "reading decision/go.mod: no such file or directory".
COPY platform/decision/go.mod platform/decision/go.sum* ./decision/

# THE REPLACED MODULE'S MANIFEST, BEFORE `go mod download` (#3564).
#
# platform/go.mod carries `replace axonflow/platform/decision => ./decision`,
# and a filesystem replace is resolved by READING THAT PATH - so `go mod
# download` fails outright without it:
#
#   go: axonflow/platform/decision@v0.0.0-... (replaced by ./decision):
#       reading decision/go.mod: no such file or directory
#
# Only the two manifests are copied here, not the source. That keeps the
# dependency layer cached on the same key it has always had - it invalidates
# when a manifest changes, not when a decision-module .go file does - and the
# source arrives with the `COPY platform/ .` below like every other package.
COPY platform/decision/go.mod platform/decision/go.sum* ./decision/

# Download dependencies
RUN go mod download

# Copy all source code from platform directory (Community core code)
COPY platform/ .

# For enterprise builds from enterprise repo, copy ee/ code to overlay Community stubs
# ADR-012: Enterprise repo always has ee/, Community repo doesn't have ee/
# IMPORTANT: Only copy EE code for EDITION=enterprise to avoid dependency issues
# The EE code has dependencies (AWS SDK) not in platform/go.mod
#
# NOT OVERLAID, DELIBERATELY: agent/rbi, agent/circuitbreaker and
# agent/connectors. #3725 deleted those ee copies because they were the platform
# files with the `//go:build enterprise` constraint removed, and this build sets
# that tag - so the platform copies compile into the image unchanged and the
# binary is byte-identical. Their `if [ -d ... ]` branches were removed with
# them rather than left to read as live. platform/shared/edition/twin_census.tsv
# records every pair and its disposition; re-adding one of those ee directories
# fails TestTwinCensusMatchesTree, which is the intended way to notice.
RUN --mount=type=bind,source=.,target=/src \
    if [ "$EDITION" = "enterprise" ] && [ -d "/src/ee/platform/agent/license" ]; then \
      echo "=== Enterprise build: copying EE agent code ===" && \
      cp -r /src/ee/platform/agent/license/* ./agent/license/ && \
      cp -r /src/ee/platform/agent/marketplace/* ./agent/marketplace/ && \
      cp -r /src/ee/platform/agent/node_enforcement/* ./agent/node_enforcement/ && \
      if [ -d "/src/ee/platform/agent/indonesia" ]; then \
        mkdir -p ./agent/indonesia && \
        cp -r /src/ee/platform/agent/indonesia/* ./agent/indonesia/ && \
        echo "  Copied enterprise Indonesia PII module (OJK/BI/UU PDP)"; \
      fi && \
      if [ -d "/src/ee/platform/agent/hitl" ]; then \
        mkdir -p ./agent/hitl && \
        cp -r /src/ee/platform/agent/hitl/* ./agent/hitl/ && \
        echo "  Copied enterprise HITL module (EU AI Act Article 14)"; \
      fi && \
      if [ -d "/src/ee/platform/actiongateway" ] && [ -f "/src/ee/platform/agent/action_gateway_hosted_enterprise.go" ]; then \
        mkdir -p ./actiongateway && \
        cp -r /src/ee/platform/actiongateway/* ./actiongateway/ && \
        cp /src/ee/platform/agent/action_gateway_hosted_enterprise.go ./agent/action_gateway_hosted_enterprise.go && \
        echo "  Copied enterprise Hosted Square Sandbox action gateway and Agent composition"; \
      else \
        echo "ERROR: Enterprise Hosted action-gateway overlay is incomplete" && exit 1; \
      fi && \
      if [ -d "/src/ee/platform/agent/sqli" ]; then \
        mkdir -p /go/src/axonflow/ee/platform/agent/sqli && \
        cp -r /src/ee/platform/agent/sqli/* /go/src/axonflow/ee/platform/agent/sqli/ && \
        echo "module axonflow/ee/platform" > /go/src/axonflow/ee/platform/go.mod && \
        echo "" >> /go/src/axonflow/ee/platform/go.mod && \
        echo "go 1.24.0" >> /go/src/axonflow/ee/platform/go.mod && \
        echo "" >> /go/src/axonflow/ee/platform/go.mod && \
        echo "require axonflow/platform v0.0.0" >> /go/src/axonflow/ee/platform/go.mod && \
        echo "" >> /go/src/axonflow/ee/platform/go.mod && \
        echo "replace axonflow/platform => /go/src/axonflow/platform" >> /go/src/axonflow/ee/platform/go.mod && \
        go mod edit -require axonflow/ee/platform@v0.0.0 && \
        go mod edit -replace axonflow/ee/platform=/go/src/axonflow/ee/platform && \
        echo "  Copied enterprise SQLi scanner (ML-based) and configured modules"; \
      fi && \
      echo "Enterprise agent code copied successfully" && \
      echo "=== Enterprise build: copying EE connectors ===" && \
      for connector in amadeus salesforce slack snowflake hubspot jira servicenow; do \
        if [ -d "/src/ee/platform/connectors/$connector" ]; then \
          cp -r /src/ee/platform/connectors/$connector/* ./connectors/$connector/ && \
          echo "  Copied enterprise connector: $connector"; \
        fi; \
      done && \
      echo "Enterprise connectors copied successfully" && \
      echo "=== Downloading enterprise dependencies ===" && \
      go get github.com/aws/aws-sdk-go-v2/service/marketplacemetering@v1.40.1 && \
      go get github.com/snowflakedb/gosnowflake@v1.19.1 && \
      go get github.com/andybalholm/brotli@v1.2.7 && \
      go get github.com/apache/thrift@v0.25.0 && \
      echo "Enterprise dependencies downloaded"; \
    elif [ "$EDITION" = "enterprise" ]; then \
      echo "ERROR: Enterprise build requested but ee/ directory not found" && exit 1; \
    else \
      echo "=== Community build: using stub implementations ==="; \
    fi

# Build the agent binary from cmd/agent entry point
# For enterprise builds, include the enterprise tag
# For Community builds, no tag is needed (uses Community stubs)
RUN case "$EXTRA_GO_TAGS" in \
      ""|transcribe_testtranscriber) ;; \
      *) echo "EXTRA_GO_TAGS=$EXTRA_GO_TAGS: only transcribe_testtranscriber (a runtime suite's image) is accepted" >&2; exit 1 ;; \
    esac && \
    TAGS="$(if [ "$EDITION" = "enterprise" ]; then echo enterprise,enterprise_image_overlay; fi)" && \
    if [ -n "$EXTRA_GO_TAGS" ]; then TAGS="${TAGS:+$TAGS,}$EXTRA_GO_TAGS"; fi && \
    CGO_ENABLED=0 GOOS=linux go build -a -installsuffix cgo \
    -trimpath -ldflags="-s -w -X axonflow/platform/shared/version.Version=${AXONFLOW_VERSION}" \
    ${TAGS:+-tags "$TAGS"} \
    -o /app/agent ./cmd/agent

# The add-on policy packs an Enterprise image carries (PRD v11 §1.9, #4126): each
# pack's source and compiled document, which AXONFLOW_POLICY_PACKS installs at
# boot (platform/agent/policy_packs.go). Staged here, where the build context is
# mounted, and ALWAYS created so a Community image copies an empty directory and
# carries no pack - a Community process refuses the variable anyway.
RUN --mount=type=bind,source=.,target=/src \
    mkdir -p /policy-packs && \
    if [ "$EDITION" = "enterprise" ] && [ -d /src/ee/policy-packs ]; then \
      for pack in /src/ee/policy-packs/*/; do \
        name=$(basename "$pack"); \
        if [ -f "$pack/pack.json" ] && [ -f "$pack/document.json" ]; then \
          mkdir -p "/policy-packs/$name" && \
          cp "$pack/pack.json" "$pack/document.json" "/policy-packs/$name/" && \
          echo "  Staged policy pack: $name"; \
        fi; \
      done; \
    fi

# AWS Marketplace module bootstrap (ADR-076 revision 7, §9a). An Enterprise
# image carries the one-off bootstrap binary the Marketplace stack runs, and the
# release's signed module bundle WHEN the release step produced one
# (ee/platform/hostedmoduleauthority/cmd/acceptance-authority/release-bundle.sh
# writes ee/module-bundle before this build). The bundle is OPTIONAL: without it
# the image builds unchanged and the bootstrap refuses with "no signed module
# bundle for <version>". A Community image gets two empty directories.
# Its -tags is the one literal `enterprise`, never $EXTRA_GO_TAGS: the
# transcriber guard (orchestrator_test_transcriber_never_ships_test.sh) admits
# exactly that line besides the agent's own build.
FROM public.ecr.aws/docker/library/golang:1.26.11-alpine@sha256:ecb67f987aa1a57794c91d19ade7ae0209f2f0f5496aaef9e6ae85ddf92d02ab AS module-bootstrap
ARG EDITION=community
ARG AXONFLOW_VERSION=11.10.0
RUN --mount=type=bind,source=.,target=/ctx \
    mkdir -p /out/bin /out/module-bundle && \
    if [ "$EDITION" = "enterprise" ] && [ -d /ctx/ee/platform/hostedmoduleauthority/cmd/marketplace-bootstrap ]; then \
      mkdir -p /build && \
      tar -C /ctx --exclude='node_modules' --exclude='.git' --exclude='ee/module-bundle' -cf - platform ee | tar -C /build -xf - && \
      cd /build/ee && \
      CGO_ENABLED=0 GOOS=linux go build -trimpath \
        -ldflags="-s -w -X axonflow/platform/shared/version.Version=${AXONFLOW_VERSION}" \
        -tags enterprise -o /out/bin/marketplace-module-bootstrap \
        ./platform/hostedmoduleauthority/cmd/marketplace-bootstrap && \
      if [ -f /ctx/ee/module-bundle/bundle.json ]; then \
        cp -R /ctx/ee/module-bundle/. /out/module-bundle/ && \
        echo "  Staged the signed module bundle"; \
      else \
        echo "  No signed module bundle in this build (modules refuse on Marketplace until a release carries one)"; \
      fi; \
    fi

# Migration preparation stage (ADR-011: Multi-Edition Migration Architecture)
# Directory structure: migrations/core/, migrations/enterprise/, migrations/industry/
#
# Build simplicity: Each repo only contains its own migrations
# - OSS repo: Only has migrations/core/
# - Enterprise repo: Has migrations/core/, migrations/enterprise/, migrations/industry/
# Just copy what exists - no conditional logic needed
FROM public.ecr.aws/docker/library/alpine:3.24 AS migrations-prep

# Copy migrations directory as-is from the repo
COPY migrations/ /migrations/

# Log migration counts for build visibility
RUN set -e && \
    echo "=== Migration files included in build ===" && \
    for dir in core enterprise; do \
      if [ -d "/migrations/$dir" ]; then \
        count=$(find /migrations/$dir -name '*.sql' ! -name '*_down.sql' 2>/dev/null | wc -l); \
        echo "$dir: $count files"; \
      fi; \
    done && \
    if [ -d "/migrations/industry" ]; then \
      for ind in healthcare banking; do \
        if [ -d "/migrations/industry/$ind" ]; then \
          count=$(find /migrations/industry/$ind -name '*.sql' ! -name '*_down.sql' 2>/dev/null | wc -l); \
          echo "industry/$ind: $count files"; \
        fi; \
      done; \
    fi && \
    total=$(find /migrations -name '*.sql' ! -name '*_down.sql' 2>/dev/null | wc -l) && \
    echo "Total: $total migration files"

# Final stage - minimal runtime image
FROM public.ecr.aws/docker/library/alpine:3.24

# CVE-2026-124709: the alpine 3.24 image ships libssl3/libcrypto3 3.5.9-r0/-r1; the
# fixed 3.5.9-r2 (or later) is in alpine v3.24/main. Upgrade only these two packages until the
# base image carries the fix (then this line is a no-op and can go).
RUN apk upgrade --no-cache libssl3 libcrypto3 zlib busybox busybox-binsh ssl_client

ARG AXONFLOW_VERSION=11.10.0
ENV AXONFLOW_VERSION=${AXONFLOW_VERSION}

# AWS Marketplace metadata
LABEL name="AxonFlow Agent" \
      vendor="AxonFlow, Inc." \
      version="${AXONFLOW_VERSION}" \
      release="1" \
      summary="AxonFlow AI Control Plane - Agent Component" \
      description="Sub-10ms policy enforcement engine for AI governance. Evaluates policies, routes requests to orchestrator, and provides audit trail." \
      maintainer="AxonFlow, Inc. <support@getaxonflow.com>" \
      url="https://getaxonflow.com" \
      documentation="https://docs.getaxonflow.com" \
      license="Commercial" \
      io.k8s.description="AxonFlow Agent - AI governance and policy enforcement" \
      io.k8s.display-name="AxonFlow Agent" \
      org.opencontainers.image.title="AxonFlow Agent" \
      org.opencontainers.image.description="Sub-10ms policy enforcement for AI systems" \
      org.opencontainers.image.vendor="AxonFlow, Inc." \
      org.opencontainers.image.licenses="Commercial" \
      org.opencontainers.image.url="https://getaxonflow.com" \
      org.opencontainers.image.documentation="https://docs.getaxonflow.com"

# Install runtime deps and upgrade libssl3/libcrypto3 to pick up the
# CVE-2026-45447 patch (OpenSSL 3.5.6-r0 -> >= 3.5.7-r0). The upgrade pulls
# the latest patched build from the alpine 3.24 repo at build time.
RUN apk --no-cache add ca-certificates curl tzdata && \
    apk --no-cache upgrade libssl3 libcrypto3

# Create non-root user
RUN addgroup -g 1001 -S axonflow && \
    adduser -S -D -H -u 1001 -h /app -s /sbin/nologin -G axonflow -g axonflow axonflow

WORKDIR /app

# Copy binary from builder
COPY --from=builder /app/agent .

# Copy migrations from the prep stage (includes EE migrations for enterprise builds)
# Migration files are sorted alphabetically (001_, 002_, etc.) and executed in order
# For enterprise: OSS + EE migrations merged; For OSS: only OSS migrations
COPY --from=migrations-prep /migrations/ /app/migrations/

# The add-on policy packs (empty on a Community image), where
# platform/agent/policy_packs.go reads them.
COPY --from=builder /policy-packs/ /opt/axonflow/policy-packs/

# The Marketplace module bootstrap and the release's signed module bundle
# (both empty on a Community image; the bundle is empty on a release built
# without module signing).
COPY --from=module-bootstrap /out/bin/ /app/bin/
COPY --from=module-bootstrap /out/module-bundle/ /app/module-bundle/

# Create audit fallback directory (used by AuditQueue for persistent fallback)
RUN mkdir -p /var/lib/axonflow/audit

# Change ownership
RUN chown -R axonflow:axonflow /app /var/lib/axonflow

# Switch to non-root user
USER axonflow

# Set default port
ENV PORT=8080

# Health check
HEALTHCHECK --interval=30s --timeout=3s --start-period=5s --retries=3 \
  CMD curl -f http://localhost:${PORT}/health || exit 1

# Expose port
EXPOSE ${PORT}

# Run the agent
CMD ["./agent"]

# Release provenance (#5069). Every release image carries the OCI keys a
# reader of the image alone needs to tie it to its source: the FULL commit,
# the AxonFlow version and the build time, passed by the release builders
# (build.yml and infrastructure/ci-down-release/run-native-phase.sh) for every
# image in .github/scripts/release-build-plan.py. Kept last so the ARGs bust no
# layer cache. Guard: tests/regression-test-required/release_image_oci_provenance_test.sh
ARG AXONFLOW_VERSION
ARG GIT_COMMIT=unknown
ARG BUILD_DATE=unknown
LABEL org.opencontainers.image.revision="${GIT_COMMIT}" \
      org.opencontainers.image.version="${AXONFLOW_VERSION}" \
      org.opencontainers.image.created="${BUILD_DATE}" \
      org.opencontainers.image.source="https://github.com/getaxonflow/axonflow-enterprise"
