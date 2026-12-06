#!/usr/bin/env bash
# ee/platform/performance-testing/Dockerfile (the `performance-testing` release
# image, which in-VPC and Marketplace installs run every 5 minutes as the
# heartbeat) keeps its runtime stage on the digest-pinned alpine 3.25 base.
# Its previous floating alpine:3.22 shipped curl 8.14.1-r4 (9 CRITICAL and 26
# HIGH CVEs in grype), fixed by curl 8.23.0-r0 on 3.25 (#5136). A floating tag
# or an older release brings the vulnerable curl back without any diff
# touching curl, so the runtime FROM is pinned here exactly. Mutations of a
# copy must fail this contract.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd -P)"
DOCKERFILE="${PERF_TESTING_DOCKERFILE:-$ROOT/ee/platform/performance-testing/Dockerfile}"
RUNTIME_FROM='FROM public.ecr.aws/docker/library/alpine:3.25@sha256:69447917796609cfd4bc55d0e4989e311549510ca3c5ee4eb768e25dce5f78bc'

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
  || fail "the runtime stage is not the digest-pinned alpine 3.25 base, got: ${runtime}"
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
  # 1. back to the vulnerable floating tag
  sed 's|^FROM public.ecr.aws/docker/library/alpine:3.25@sha256:[0-9a-f]*$|FROM public.ecr.aws/docker/library/alpine:3.22|' "$DOCKERFILE" > "$work/old-floating.Dockerfile"
  expect_mutant_fails old-floating "not the digest-pinned alpine 3.25"
  # 2. the right release, floating
  sed 's|^\(FROM public.ecr.aws/docker/library/alpine:3.25\)@sha256:[0-9a-f]*$|\1|' "$DOCKERFILE" > "$work/floating.Dockerfile"
  expect_mutant_fails floating "not the digest-pinned alpine 3.25"
  # 3. a different digest under the same tag
  sed 's|^\(FROM public.ecr.aws/docker/library/alpine:3.25@sha256:\)[0-9a-f]*$|\10000000000000000000000000000000000000000000000000000000000000000|' "$DOCKERFILE" > "$work/other-digest.Dockerfile"
  expect_mutant_fails other-digest "not the digest-pinned alpine 3.25"
  # 4. a third stage appended that becomes the shipped one
  { cat "$DOCKERFILE"; echo 'from alpine:3.22'; } > "$work/extra-stage.Dockerfile"
  expect_mutant_fails extra-stage "exactly two stages"
  # 5. a FROM split across a continuation
  sed 's|^FROM public.ecr.aws/docker/library/alpine:3.25@sha256:[0-9a-f]*$|FROM public.ecr.aws/docker/library/\\\nalpine:3.22|' "$DOCKERFILE" > "$work/split-from.Dockerfile"
  expect_mutant_fails split-from "not the digest-pinned alpine 3.25"
  # 6. a filesystem copied from an outside image
  awk '{ print } /^COPY --from=builder/ && !d { print "COPY --from=alpine:3.22 /usr/bin/curl /usr/bin/curl"; d = 1 }' "$DOCKERFILE" > "$work/copy-outside.Dockerfile"
  expect_mutant_fails copy-outside "COPY --from names a stage"
  echo "PASS: performance-testing ships on the digest-pinned alpine 3.25 runtime base; ${mutations} mutations caught"
else
  echo "PASS (mutant run)"
fi
