#!/usr/bin/env bash
# ee/platform/performance-testing/Dockerfile (the `performance-testing` release
# image, which in-VPC and Marketplace installs run every 5 minutes as the
# heartbeat) keeps its runtime stage on the digest-pinned distroless static
# base and its Go entrypoint (#5145). The alpine bases before it shipped curl
# 8.14.1 (3.22: 9 CRITICAL and 26 HIGH CVEs, #5136) and then busybox 1.38.0
# (3.25: 3 HIGH with no fix), so the image ships no shell or OS packages at
# all. A floating tag, another base, or a shell entrypoint brings an OS
# package set back without any diff touching it, so the runtime FROM and the
# ENTRYPOINT are pinned here exactly. Mutations of a copy must fail this
# contract.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd -P)"
DOCKERFILE="${PERF_TESTING_DOCKERFILE:-$ROOT/ee/platform/performance-testing/Dockerfile}"
RUNTIME_FROM='FROM gcr.io/distroless/static-debian12:nonroot@sha256:afa5c872c891853ca7fcf1f12c3edb23f7eeef36189728842dd51042ff57f7ab'
ENTRYPOINT_LINE='ENTRYPOINT ["/app/runner"]'

fail() {
  echo "FAIL: $*" >&2
  exit 1
}

test -f "$DOCKERFILE" || fail "the performance-testing Dockerfile is missing"
# BuildKit parses instructions case-insensitively and allows indentation, so
# read every FROM in any case and indent, after joining continuations.
joined="$(grep -Ev '^[[:space:]]*#' "$DOCKERFILE" | sed -e ':a' -e '/\\$/N; s/\\\n//; ta' | tr -s ' ' | sed 's/^[[:space:]]*//')"
froms="$(grep -Ei '^FROM[[:space:]]' <<<"$joined" || true)"
test "$(grep -c . <<<"$froms")" = 2 \
  || fail "expected exactly two stages (Go builder, runtime), got: $(tr '\n' '|' <<<"$froms")"
# The last FROM is the stage that ships.
runtime="$(tail -n 1 <<<"$froms")"
test "$runtime" = "$RUNTIME_FROM" \
  || fail "the runtime stage is not the digest-pinned distroless static base, got: ${runtime}"
# The shipped entrypoint is the static Go runner in exec form: a shell form or
# a script would need /bin/sh, which the base does not have.
entrypoints="$(grep -Ei '^ENTRYPOINT[[:space:]]' <<<"$joined" || true)"
test "$entrypoints" = "$ENTRYPOINT_LINE" \
  || fail "the ENTRYPOINT must be exactly ${ENTRYPOINT_LINE}, got: $(tr '\n' '|' <<<"$entrypoints")"
# Nothing may run inside the runtime stage (there is no shell to run it).
runtime_body="$(awk 'BEGIN{IGNORECASE=1} /^FROM[[:space:]]/{n++} n==2' <<<"$joined")"
if grep -Eiq '^(RUN|HEALTHCHECK|CMD|SHELL)[[:space:]]' <<<"$runtime_body"; then
  fail "the runtime stage has a RUN, HEALTHCHECK, CMD or SHELL instruction, which needs a shell the base does not ship"
fi
# The runtime must not copy a filesystem in from an unpinned image either.
if grep -Ei '^COPY[[:space:]]+--from=' <<<"$joined" | grep -Ev '^COPY --from=builder ' | grep -q .; then
  fail "a COPY --from names a stage other than the builder"
fi

if [ -z "${PERF_TESTING_CONTRACT_NO_MUTATE:-}" ]; then
  work="$(mktemp -d "${TMPDIR:-/tmp}/perf-testing-contract.XXXXXX")"
  trap 'rm -rf "$work"' EXIT
  mutations=0
  expect_mutant_fails() {
    local name="$1" expected_reason="$2" mutant="$work/$1.Dockerfile" out
    cmp -s "$DOCKERFILE" "$mutant" && fail "mutation '$name' did not change the copy"
    if out="$(PERF_TESTING_CONTRACT_NO_MUTATE=1 PERF_TESTING_DOCKERFILE="$mutant" bash "${BASH_SOURCE[0]}" 2>&1)"; then
      fail "mutation '$name' was NOT caught"
    fi
    [[ "$out" == *"$expected_reason"* ]] || fail "mutation '$name' failed for the wrong reason: $out"
    mutations=$((mutations + 1))
  }
  BASE_RE='^FROM gcr.io/distroless/static-debian12:nonroot@sha256:[0-9a-f]*$'
  # 1. back to the previous alpine base (busybox 1.38.0)
  sed "s|${BASE_RE}|FROM public.ecr.aws/docker/library/alpine:3.25@sha256:69447917796609cfd4bc55d0e4989e311549510ca3c5ee4eb768e25dce5f78bc|" "$DOCKERFILE" > "$work/old-alpine.Dockerfile"
  expect_mutant_fails old-alpine "not the digest-pinned distroless static"
  # 2. the right base, floating
  sed 's|^\(FROM gcr.io/distroless/static-debian12:nonroot\)@sha256:[0-9a-f]*$|\1|' "$DOCKERFILE" > "$work/floating.Dockerfile"
  expect_mutant_fails floating "not the digest-pinned distroless static"
  # 3. a different digest under the same tag
  sed 's|^\(FROM gcr.io/distroless/static-debian12:nonroot@sha256:\)[0-9a-f]*$|\10000000000000000000000000000000000000000000000000000000000000000|' "$DOCKERFILE" > "$work/other-digest.Dockerfile"
  expect_mutant_fails other-digest "not the digest-pinned distroless static"
  # 4. a third stage appended that becomes the shipped one
  { cat "$DOCKERFILE"; echo 'from alpine:3.22'; } > "$work/extra-stage.Dockerfile"
  expect_mutant_fails extra-stage "exactly two stages"
  # 5. a FROM split across a continuation
  sed "s|${BASE_RE}|FROM public.ecr.aws/docker/library/\\\\\nalpine:3.22|" "$DOCKERFILE" > "$work/split-from.Dockerfile"
  expect_mutant_fails split-from "not the digest-pinned distroless static"
  # 6. a filesystem copied from an outside image
  awk '{ print } /^COPY --from=builder/ && !d { print "COPY --from=alpine:3.22 /bin/busybox /bin/sh"; d = 1 }' "$DOCKERFILE" > "$work/copy-outside.Dockerfile"
  expect_mutant_fails copy-outside "COPY --from names a stage"
  # 7. a shell entrypoint script again
  sed 's|^ENTRYPOINT \["/app/runner"\]$|ENTRYPOINT ["/app/docker-entrypoint.sh"]|' "$DOCKERFILE" > "$work/script-entrypoint.Dockerfile"
  expect_mutant_fails script-entrypoint "ENTRYPOINT must be exactly"
  # 8. a shell-form healthcheck in the runtime stage
  { cat "$DOCKERFILE"; echo 'HEALTHCHECK CMD echo ok'; } > "$work/shell-healthcheck.Dockerfile"
  expect_mutant_fails shell-healthcheck "needs a shell"
  # 9. a RUN in the runtime stage
  sed 's|^USER nonroot:nonroot$|RUN apk add --no-cache curl\nUSER nonroot:nonroot|' "$DOCKERFILE" > "$work/runtime-run.Dockerfile"
  expect_mutant_fails runtime-run "needs a shell"
  echo "PASS: performance-testing ships on the digest-pinned distroless static base with the Go runner; ${mutations} mutations caught"
else
  echo "PASS (mutant run)"
fi
