#!/usr/bin/env bash
# ee/platform/customer-portal-ui/Dockerfile (the `customer-portal-ui` release
# image) keeps BOTH stages on the digest-pinned node:22-alpine3.24 base
# (#5145). The floating node:22-alpine moved to alpine 3.25, whose busybox
# 1.38.0-r9 carries three HIGH CVEs with no fix (CVE-2026-38753, -38754,
# -38755) on busybox, busybox-binsh and ssl_client, which fail the Marketplace
# scan floor. A floating tag brings them back without any diff touching
# busybox, so each FROM is pinned here exactly; the builder shares the base so
# the musl native modules it installs match the runtime. Mutations of a copy
# must fail this contract.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd -P)"
DOCKERFILE="${PORTAL_UI_DOCKERFILE:-$ROOT/ee/platform/customer-portal-ui/Dockerfile}"
BASE='public.ecr.aws/docker/library/node:22-alpine3.24@sha256:1314fb30ec37592d5845e5a160d522c0e680972aa534549940b8d73bde88481a'

fail() {
  echo "FAIL: $*" >&2
  exit 1
}

test -f "$DOCKERFILE" || fail "the customer-portal-ui Dockerfile is missing"
# BuildKit parses instructions case-insensitively and allows indentation, so
# read every FROM in any case and indent, after joining continuations.
joined="$(grep -Ev '^[[:space:]]*#' "$DOCKERFILE" | sed -e ':a' -e '/\\$/N; s/\\\n//; ta' | tr -s ' ' | sed 's/^[[:space:]]*//')"
froms="$(grep -Ei '^FROM[[:space:]]' <<<"$joined" || true)"
expected="FROM ${BASE} AS builder
FROM ${BASE} AS runner"
test "$froms" = "$expected" \
  || fail "the stages must be exactly the digest-pinned node:22-alpine3.24 builder and runner, got: $(tr '\n' '|' <<<"$froms")"
# The runtime must not copy a filesystem in from an unpinned image either.
if grep -Ei '^COPY[[:space:]]+--from=' <<<"$joined" | grep -Ev '^COPY --from=builder ' | grep -q .; then
  fail "a COPY --from names a stage other than the builder"
fi

if [ -z "${PORTAL_UI_CONTRACT_NO_MUTATE:-}" ]; then
  work="$(mktemp -d "${TMPDIR:-/tmp}/portal-ui-contract.XXXXXX")"
  trap 'rm -rf "$work"' EXIT
  mutations=0
  expect_mutant_fails() {
    local name="$1" expected_reason="$2" mutant="$work/$1.Dockerfile" out
    cmp -s "$DOCKERFILE" "$mutant" && fail "mutation '$name' did not change the copy"
    if out="$(PORTAL_UI_CONTRACT_NO_MUTATE=1 PORTAL_UI_DOCKERFILE="$mutant" bash "${BASH_SOURCE[0]}" 2>&1)"; then
      fail "mutation '$name' was NOT caught"
    fi
    [[ "$out" == *"$expected_reason"* ]] || fail "mutation '$name' failed for the wrong reason: $out"
    mutations=$((mutations + 1))
  }
  # 1. the runner back on the floating tag (alpine 3.25, busybox 1.38.0)
  sed 's|^FROM public.ecr.aws/docker/library/node:22-alpine3.24@sha256:[0-9a-f]* AS runner$|FROM public.ecr.aws/docker/library/node:22-alpine AS runner|' "$DOCKERFILE" > "$work/floating-runner.Dockerfile"
  expect_mutant_fails floating-runner "digest-pinned node:22-alpine3.24"
  # 2. the builder floating
  sed 's|^FROM public.ecr.aws/docker/library/node:22-alpine3.24@sha256:[0-9a-f]* AS builder$|FROM public.ecr.aws/docker/library/node:22-alpine AS builder|' "$DOCKERFILE" > "$work/floating-builder.Dockerfile"
  expect_mutant_fails floating-builder "digest-pinned node:22-alpine3.24"
  # 3. the right tag without its digest
  sed 's|^\(FROM public.ecr.aws/docker/library/node:22-alpine3.24\)@sha256:[0-9a-f]* AS runner$|\1 AS runner|' "$DOCKERFILE" > "$work/no-digest.Dockerfile"
  expect_mutant_fails no-digest "digest-pinned node:22-alpine3.24"
  # 4. a different digest under the same tag
  sed 's|^\(FROM public.ecr.aws/docker/library/node:22-alpine3.24@sha256:\)[0-9a-f]* AS runner$|\10000000000000000000000000000000000000000000000000000000000000000 AS runner|' "$DOCKERFILE" > "$work/other-digest.Dockerfile"
  expect_mutant_fails other-digest "digest-pinned node:22-alpine3.24"
  # 5. a third stage appended that becomes the shipped one
  { cat "$DOCKERFILE"; echo 'from node:22-alpine'; } > "$work/extra-stage.Dockerfile"
  expect_mutant_fails extra-stage "digest-pinned node:22-alpine3.24"
  # 6. a filesystem copied from an outside image
  awk '{ print } /^COPY --from=builder/ && !d { print "COPY --from=node:22-alpine /bin/busybox /bin/busybox"; d = 1 }' "$DOCKERFILE" > "$work/copy-outside.Dockerfile"
  expect_mutant_fails copy-outside "COPY --from names a stage"
  echo "PASS: customer-portal-ui builds and ships on the digest-pinned node:22-alpine3.24 base; ${mutations} mutations caught"
else
  echo "PASS (mutant run)"
fi
