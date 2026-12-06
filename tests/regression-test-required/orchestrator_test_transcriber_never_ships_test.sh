#!/usr/bin/env bash
# shellcheck disable=SC2016,SC1003 # literal Dockerfile and awk text, quoted as written
# Regression guard (ADR-077 T3a-3 and T4, #4976): THE TEST TRANSCRIBER NEVER
# SHIPS.
#
# The orchestrator's and the agent's Dockerfiles' EXTRA_GO_TAGS link the
# deterministic test transcriber (platform/cmd/{orchestrator,agent}/
# imports_testtranscriber.go, build tag transcribe_testtranscriber) into ONE
# image each: runtime-e2e/4976_process_audio's orchestrator and
# runtime-e2e/4957_voice_intake_route's agent. A shipped image built with it would
# carry a transcriber that answers from an environment variable, so:
#
#   1. Each Dockerfile declares EXTRA_GO_TAGS exactly once and empty; no ENV
#      names it and nothing sets GOFLAGS; the tag appears only in the case
#      that accepts it and refuses every other value; and -tags is built only
#      from the edition's own tags and $EXTRA_GO_TAGS. The Dockerfiles are on
#      the name scan's allowlist, so this structural check is what covers
#      them.
#   2. No file outside the allowlist below names EXTRA_GO_TAGS or the tag. The
#      release and deploy paths (workflows, scripts/deployment, the marketplace
#      builders, infrastructure/, compose files) are all outside it, so none of
#      them can set it.
#   3. The CI-down release builder refuses the build arg itself
#      (infrastructure/ci-down-release/run-native-phase.sh); that refusal and
#      its plants live in .github/scripts/test_ci_down_provider_infrastructure.py.
#
# Each check is planted against a copy of its input before it is trusted.
set -uo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "$ROOT" || exit 2

# Each Dockerfile and the tags its enterprise build always carries.
DOCKERFILES=(platform/orchestrator/Dockerfile platform/agent/Dockerfile)
base_tags() {
  case "$1" in
    platform/agent/Dockerfile) echo enterprise,enterprise_image_overlay ;;
    *) echo enterprise ;;
  esac
}
TAG=transcribe_testtranscriber
# Where the tag and the arg may be named: the Dockerfile that declares the arg,
# the tagged link file, the test transcriber, the one suite that builds with it,
# the CI-down refusal and its test, this guard, and the ADR.
ALLOW_RE='^(platform/orchestrator/Dockerfile|platform/agent/Dockerfile|platform/cmd/orchestrator/imports_testtranscriber\.go|platform/cmd/agent/imports_testtranscriber\.go|platform/shared/transcribe/.*|runtime-e2e/4976_process_audio/.*|runtime-e2e/4957_voice_intake_route/.*|infrastructure/ci-down-release/run-native-phase\.sh|\.github/scripts/test_ci_down_provider_infrastructure\.py|tests/regression-test-required/orchestrator_test_transcriber_never_ships_test\.sh|technical-docs/architecture-decisions/ADR-077-.*)$'

PASSED=0
FAILED=0
ok() { PASSED=$((PASSED + 1)); echo "  ok: $1"; }
bad() { FAILED=$((FAILED + 1)); echo "  FAIL: $1"; }

# check_dockerfile <file>: 0 when the arg is declared once and empty, nothing
# else can set it or the build tags, and the tag appears only in the case that
# accepts and refuses it (#5052 R3 F1). Dockerfile instructions are matched
# case-insensitively and with whitespace collapsed; comment lines are ignored.
# The expected lines are literal Dockerfile text, quoted as written.
DF_CASE_OPEN='RUN case "$EXTRA_GO_TAGS" in \'
DF_ACCEPT='""|transcribe_testtranscriber) ;; \'
DF_REFUSE='*) echo "EXTRA_GO_TAGS=$EXTRA_GO_TAGS: only transcribe_testtranscriber (a runtime suite'"'"'s image) is accepted" >&2; exit 1 ;; \'
df_tags_base() { printf 'TAGS="$(if [ "$EDITION" = "enterprise" ]; then echo %s; fi)" && \\' "$1"; }
DF_TAGS_EXTRA='if [ -n "$EXTRA_GO_TAGS" ]; then TAGS="${TAGS:+$TAGS,}$EXTRA_GO_TAGS"; fi && \'
DF_TAGS_FLAG='${TAGS:+-tags "$TAGS"} \'
# The agent image's second build, the AWS Marketplace module bootstrap (ADR-076
# rev 7 §9a): one fixed literal tag, never a variable, so it can carry neither
# $EXTRA_GO_TAGS nor the test transcriber. Admitted in the agent Dockerfile only.
DF_BOOTSTRAP_FLAG='-tags enterprise -o /out/bin/marketplace-module-bootstrap \'
check_dockerfile() { # check_dockerfile <file> <the edition's base tags>
  local body got DF_TAGS_BASE
  DF_TAGS_BASE="$(df_tags_base "$2")"
  body="$(grep -vE '^[[:space:]]*#' "$1" | sed -E 's/[[:space:]]+/ /g; s/^ //; s/ $//')"
  # 1. Declared exactly once, empty: no default value in any stage.
  got="$(grep -iE '^arg .*extra_go_tags' <<<"$body")"
  [ "$got" = "ARG EXTRA_GO_TAGS=" ] || { echo "EXTRA_GO_TAGS must be declared exactly once as 'ARG EXTRA_GO_TAGS=' (found: ${got:-none})"; return 1; }
  # 2. Nothing else sets it, or the build tags: no ENV naming it, no GOFLAGS.
  if grep -iqE '^env .*extra_go_tags|goflags' <<<"$body"; then
    echo "an ENV names EXTRA_GO_TAGS, or GOFLAGS is set"; return 1
  fi
  # 3. The tag name only on the case's two lines: the one accepted value and
  #    the refusal of every other.
  grep -qxF "$DF_CASE_OPEN" <<<"$body" || { echo "the build does not open the case over EXTRA_GO_TAGS"; return 1; }
  got="$(grep -iF "$TAG" <<<"$body")"
  [ "$got" = "$DF_ACCEPT"$'\n'"$DF_REFUSE" ] || { echo "${TAG} appears outside the case that accepts and refuses it: $(tr '\n' '|' <<<"$got")"; return 1; }
  # 4. -tags is built only from enterprise and $EXTRA_GO_TAGS.
  got="$(grep -E '(^|[^A-Za-z_])TAGS=' <<<"$body")"
  [ "$got" = "$DF_TAGS_BASE"$'\n'"$DF_TAGS_EXTRA" ] || { echo "TAGS is assembled from something other than enterprise and \$EXTRA_GO_TAGS: $(tr '\n' '|' <<<"$got")"; return 1; }
  got="$(grep -iE -- '-tags' <<<"$body")"
  if [ "$1" = platform/agent/Dockerfile ] || [ "${3:-}" = agent ]; then
    # Exactly one bootstrap line is admitted, removed once before comparing.
    got="$(awk -v admit="$DF_BOOTSTRAP_FLAG" '$0 == admit && !seen { seen = 1; next } { print }' <<<"$got")"
  fi
  [ "$got" = "$DF_TAGS_FLAG" ] || { echo "-tags is passed other than as \${TAGS:+-tags \"\$TAGS\"}: $(tr '\n' '|' <<<"$got")"; return 1; }
  return 0
}

# offenders <file list on stdin>: the files outside the allowlist naming the arg or the tag.
offenders() {
  local f
  while IFS= read -r f; do
    [ -f "$f" ] || continue
    grep -qE "EXTRA_GO_TAGS|${TAG}" "$f" 2>/dev/null || continue
    printf '%s\n' "$f" | grep -qE "$ALLOW_RE" || printf '%s\n' "$f"
  done
}

echo "== 1. each Dockerfile declares EXTRA_GO_TAGS empty and accepts only ${TAG}"
WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT
for DOCKERFILE in "${DOCKERFILES[@]}"; do
BASE="$(base_tags "$DOCKERFILE")"
if why="$(check_dockerfile "$DOCKERFILE" "$BASE")"; then ok "$DOCKERFILE"; else bad "$DOCKERFILE: $why"; fi
plant() { # plant <name> <awk program>: the check must refuse the planted copy
  awk "$2" "$DOCKERFILE" > "$WORK/Dockerfile"
  if cmp -s "$WORK/Dockerfile" "$DOCKERFILE"; then bad "$DOCKERFILE: plant '$1' changed nothing"; return; fi
  local role=""
  [ "$DOCKERFILE" = platform/agent/Dockerfile ] && role=agent
  if check_dockerfile "$WORK/Dockerfile" "$BASE" "$role" >/dev/null; then bad "$DOCKERFILE: plant '$1' passed the Dockerfile check"; else ok "$DOCKERFILE: plant '$1' is refused"; fi
}
plant "a default tag" '/^ARG EXTRA_GO_TAGS=$/ { print "ARG EXTRA_GO_TAGS=transcribe_testtranscriber"; next } { print }'
plant "a default with extra whitespace" '/^ARG EXTRA_GO_TAGS=$/ { print "ARG  EXTRA_GO_TAGS=x"; next } { print }'
plant "a second, lower-case declaration" '{ print } /^ARG EXTRA_GO_TAGS=$/ { print "arg extra_go_tags=transcribe_testtranscriber" }'
plant "an ENV after the ARG" '{ print } /^ARG EXTRA_GO_TAGS=$/ { print "ENV EXTRA_GO_TAGS=transcribe_testtranscriber" }'
plant "GOFLAGS carrying the tag" '{ print } /^ARG EXTRA_GO_TAGS=$/ { print "ENV GOFLAGS=-tags=transcribe_testtranscriber" }'
plant "any value accepted" 'index($0, "*) echo \"EXTRA_GO_TAGS=") { print "      *) ;; \\"; next } { print }'
plant "another tag accepted" '{ sub(/""\|transcribe_testtranscriber\) ;;/, "\"\"|transcribe_testtranscriber|other) ;;"); print }'
plant "the tag in the base TAGS" '{ sub(/; then echo enterprise/, "; then echo enterprise,transcribe_testtranscriber"); print }'
# These two never name the tag, so only rule 4 can refuse them.
plant "another tag in the base TAGS" '{ sub(/; then echo enterprise/, "; then echo enterprise,othertag"); print }'
plant "another source for -tags" '{ sub(/\$\{TAGS:\+-tags "\$TAGS"\}/, "-tags \"$TAGS,othertag\""); print }'
if [ "$DOCKERFILE" = platform/agent/Dockerfile ]; then
  plant "another tag on the bootstrap build" '{ sub(/-tags enterprise -o \/out\/bin\/marketplace-module-bootstrap/, "-tags enterprise,othertag -o /out/bin/marketplace-module-bootstrap"); print }'
  plant "the bootstrap's tags from a variable" '{ sub(/-tags enterprise -o \/out\/bin\/marketplace-module-bootstrap/, "-tags \"$EXTRA\" -o /out/bin/marketplace-module-bootstrap"); print }'
  plant "a second bootstrap build line" '{ print } /-tags enterprise -o \/out\/bin\/marketplace-module-bootstrap/ { print }'
fi
done

echo "== 2. nothing outside the allowlist names EXTRA_GO_TAGS or ${TAG}"
FOUND="$(git ls-files | offenders)"
if [ -z "$FOUND" ]; then ok "no release, deploy or build path names them"; else
  while IFS= read -r f; do bad "$f names EXTRA_GO_TAGS or ${TAG}; only the suite's image is built with it"; done <<<"$FOUND"
fi
# Positive controls: the allowlisted files do name it (the scan sees them), and
# a release path that set it would be found.
# Collected first: under pipefail a `grep -q` at the end of the loop's pipe
# closes it early, and the loop's broken pipe would read as "none seen".
NAMING="$(git ls-files | while IFS= read -r f; do grep -lE "EXTRA_GO_TAGS|${TAG}" "$f" 2>/dev/null; done)"
if grep -qE "$ALLOW_RE" <<<"$NAMING"; then
  ok "positive control: the scan sees the allowlisted files"
else
  bad "positive control: the scan saw none of the allowlisted files"
fi
mkdir -p "$WORK/scripts/deployment/lib"
printf 'docker build --build-arg EXTRA_GO_TAGS=%s .\n' "$TAG" > "$WORK/scripts/deployment/lib/build.sh"
if [ "$( (cd "$WORK" && echo scripts/deployment/lib/build.sh | offenders) )" = scripts/deployment/lib/build.sh ]; then
  ok "plant: a deploy script setting EXTRA_GO_TAGS is found"
else
  bad "plant: a deploy script setting EXTRA_GO_TAGS was not found"
fi

echo "== 3. the CI-down release builder refuses the build arg"
if grep -qF '*EXTRA_GO_TAGS*|*transcribe_testtranscriber*)' infrastructure/ci-down-release/run-native-phase.sh; then
  ok "run-native-phase.sh refuses it (validated and planted in test_ci_down_provider_infrastructure.py)"
else
  bad "run-native-phase.sh does not refuse EXTRA_GO_TAGS / ${TAG}"
fi

echo
echo "orchestrator_test_transcriber_never_ships: ${PASSED} passed, ${FAILED} failed"
[ "$FAILED" -eq 0 ]
