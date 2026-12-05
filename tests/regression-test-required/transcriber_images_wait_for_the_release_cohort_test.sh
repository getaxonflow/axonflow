#!/usr/bin/env bash
# Regression guard (ADR-077 section 13, Q9, #4976): THE TRANSCRIBER IMAGES ARE
# REFERENCED BY NOTHING THAT DEPLOYS UNTIL THEY ARE IN THE RELEASE COHORT.
#
# axonflow-transcriber-base and axonflow-transcriber-small are built from
# ee/platform/transcriber/Dockerfile. A template or compose file that named
# them before they are in the release build plan, the CI-down release builder,
# the Trivy and grype gates and the Marketplace copy list would deploy an
# image no release gate has scanned or copied. So, until that change lands:
#
#   1. No tracked file outside the allowlist names either image. Templates,
#      compose files, workflows, deploy and release scripts are all outside it.
#   2. The transcriber client (platform/shared/transcribe/httptranscriber) is
#      imported by no package outside its tests, in any module, with ONE
#      exception: the ADR-077 section 10 evaluation harness
#      (ee/platform/transcriber/eval, its own module), which is tooling run
#      against a throwaway database and a loopback sidecar and deploys
#      nothing. Any other importer turns this red: the wiring stays off.
#
# The change that puts the images in the cohort edits or deletes this guard in
# the same PR, which is the reviewable act Q9 asks for.
set -uo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "$ROOT" || exit 2

# Any form of the image name: the bare name, the -base/-small images, and a
# name assembled from a variable (axonflow-transcriber-${MODEL}).
NAMES='axonflow-transcriber|transcriber-(base|small)'
# The sidecar's own tree, the ADRs that decide it, and this guard.
ALLOW_RE='^(ee/platform/transcriber/.*|technical-docs/architecture-decisions/ADR-077-.*|tests/regression-test-required/transcriber_images_wait_for_the_release_cohort_test\.sh)$'
CLIENT=axonflow/platform/shared/transcribe/httptranscriber
# The only tree allowed to import the client outside its tests (rule 2).
EVAL_DIR=ee/platform/transcriber/eval
EVAL_MODULE=axonflow/ee/transcriber/eval
# A Go import is always a literal string, so a scan of every tracked non-test
# .go file finds an importer in any module (132 of them; most cannot even
# resolve axonflow/platform). Any module path ending in the client's path
# counts, so a mirror's rewritten path is found too.
IMPORT_RE='"[^"]*/platform/shared/transcribe/httptranscriber"'

PASSED=0
FAILED=0
ok() { PASSED=$((PASSED + 1)); echo "  ok: $1"; }
bad() { FAILED=$((FAILED + 1)); echo "  FAIL: $1"; }

# offenders <file list on stdin>: the files outside the allowlist naming an image.
offenders() {
  local f
  while IFS= read -r f; do
    [ -f "$f" ] || continue
    grep -qE "$NAMES" "$f" 2>/dev/null || continue
    printf '%s\n' "$f" | grep -qE "$ALLOW_RE" || printf '%s\n' "$f"
  done
}

echo "== 1. nothing outside the allowlist names the transcriber images"
FOUND="$(git ls-files | offenders)"
if [ -z "$FOUND" ]; then ok "no template, compose file, workflow or script names them"; else
  while IFS= read -r f; do bad "$f names a transcriber image before the images are in the release cohort (ADR-077 Q9)"; done <<<"$FOUND"
fi
# Positive controls: the Dockerfile names them (the scan sees it), and a
# template naming one would be found.
NAMING="$(git ls-files | while IFS= read -r f; do grep -lE "$NAMES" "$f" 2>/dev/null; done)"
if grep -qx ee/platform/transcriber/Dockerfile <<<"$NAMING"; then ok "positive control: the scan sees the Dockerfile"; else bad "positive control: the scan did not see the Dockerfile"; fi
WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT
mkdir -p "$WORK/infrastructure/cloudformation"
# shellcheck disable=SC2016 # literal template text
printf 'Image: !Sub "${Registry}/axonflow-transcriber-small@${Digest}"\n' > "$WORK/infrastructure/cloudformation/app.yaml"
if [ "$( (cd "$WORK" && echo infrastructure/cloudformation/app.yaml | offenders) )" = infrastructure/cloudformation/app.yaml ]; then
  ok "plant: a template naming the image is found"
else bad "plant: a template naming the image was not found"; fi
# shellcheck disable=SC2016 # literal compose text
for form in 'image: axonflow-transcriber' 'image: ${REGISTRY}/axonflow-transcriber-${MODEL}:${TAG}' 'image: transcriber-base'; do
  printf '%s\n' "$form" > "$WORK/docker-compose.yml"
  if [ "$( (cd "$WORK" && echo docker-compose.yml | offenders) )" = docker-compose.yml ]; then
    ok "plant: a compose file naming '$form' is found"
  else bad "plant: a compose file naming '$form' was not found"; fi
done

# source_importers <file list on stdin>: non-test .go files outside the client
# itself and the evaluation harness whose source imports the client.
source_importers() {
  local f
  while IFS= read -r f; do
    case "$f" in *.go) ;; *) continue ;; esac
    case "$f" in *_test.go | platform/shared/transcribe/httptranscriber/* | "$EVAL_DIR"/*) continue ;; esac
    [ -f "$f" ] || continue
    grep -qE "$IMPORT_RE" "$f" 2>/dev/null && printf '%s\n' "$f"
  done
}

# harness_importers <file list on stdin>: the harness's non-test .go files
# that import the client (the scan's positive control).
harness_importers() {
  local f
  while IFS= read -r f; do
    case "$f" in *_test.go) continue ;; *.go) ;; *) continue ;; esac
    grep -qE "$IMPORT_RE" "$f" 2>/dev/null && printf '%s\n' "$f"
  done
}

echo "== 2. no package outside the evaluation harness imports the transcriber client"
FOUND="$(git ls-files | source_importers)"
if [ -z "$FOUND" ]; then ok "no tracked non-test Go file in any module imports it but the evaluation harness"; else
  while IFS= read -r f; do bad "$f imports the transcriber client before the images are in the release cohort (ADR-077 Q9); only $EVAL_DIR may"; done <<<"$FOUND"
fi
# Positive control: the scan sees the harness's own import (with the
# exemption lifted, it would be reported).
if [ -n "$(git ls-files "$EVAL_DIR" | harness_importers)" ]; then
  ok "positive control: the scan sees the evaluation harness's import"
else bad "positive control: the scan does not see $EVAL_DIR importing the client"; fi
mkdir -p "$WORK/platform/agent" "$WORK/ee/platform/checkpoint-service" "$WORK/$EVAL_DIR/cmd/x"
printf 'package main\n\nimport _ "%s"\n' "$CLIENT" > "$WORK/platform/agent/wire.go"
printf 'package main\n\nimport (\n\ttr "github.com/getaxonflow/axonflow/platform/shared/transcribe/httptranscriber"\n)\n' > "$WORK/ee/platform/checkpoint-service/wire.go"
printf 'package x\n\nimport _ "%s"\n' "$CLIENT" > "$WORK/platform/agent/wire_test.go"
printf 'package main\n\nimport _ "%s"\n' "$CLIENT" > "$WORK/$EVAL_DIR/cmd/x/main.go"
GOT="$( (cd "$WORK" && printf '%s\n' platform/agent/wire.go ee/platform/checkpoint-service/wire.go platform/agent/wire_test.go "$EVAL_DIR/cmd/x/main.go" | source_importers) )"
if [ "$GOT" = "platform/agent/wire.go
ee/platform/checkpoint-service/wire.go" ]; then
  ok "plant: an importer in the platform module and one in another module (a mirror path, aliased) are found; a test file and the harness are not"
else bad "plant: the source scan reported '$(tr '\n' ' ' <<<"$GOT")'"; fi

echo "== 2b. the platform module's import graph agrees"
if ! command -v go >/dev/null; then
  bad "go is not on PATH; the import check cannot run"
else
  GRAPH="$(cd platform && go list -e -tags enterprise -f '{{.ImportPath}} {{join .Imports " "}}' ./... 2>/dev/null)"
  if grep -q "^$CLIENT " <<<"$GRAPH"; then ok "premise: go list sees the client package"; else bad "premise: go list does not list $CLIENT"; fi
  IMPORTERS="$(awk -v c="$CLIENT" '{for (i = 2; i <= NF; i++) if ($i == c) print $1}' <<<"$GRAPH")"
  if [ -z "$IMPORTERS" ]; then ok "no platform package imports it (the wiring is off)"; else
    while IFS= read -r p; do bad "$p imports $CLIENT before the images are in the release cohort (ADR-077 Q9)"; done <<<"$IMPORTERS"
  fi
  if [ -n "$(awk -v c="$CLIENT" '{for (i = 2; i <= NF; i++) if ($i == c) print $1}' <<<"$GRAPH
axonflow/platform/agent fmt $CLIENT")" ]; then ok "plant: an importer is found"; else bad "plant: an importer was not found"; fi
  # The harness's own graph: its command imports the client, and nothing in
  # it is a package another module could import by accident (it is its own
  # module, named here).
  EGRAPH="$(cd "$EVAL_DIR" && go list -e -tags enterprise -f '{{.ImportPath}} {{join .Imports " "}}' ./... 2>/dev/null)"
  EIMP="$(awk -v c="$CLIENT" '{for (i = 2; i <= NF; i++) if ($i == c) print $1}' <<<"$EGRAPH")"
  if [ -n "$EIMP" ] && ! grep -qv "^$EVAL_MODULE\(/\|$\)" <<<"$EIMP"; then
    ok "premise: the evaluation harness module ($EVAL_MODULE) is the client's importer there"
  else bad "premise: go list in $EVAL_DIR reports importers '$(tr '\n' ' ' <<<"$EIMP")'"; fi
fi

echo
echo "transcriber_images_wait_for_the_release_cohort: ${PASSED} passed, ${FAILED} failed"
[ "$FAILED" -eq 0 ]
