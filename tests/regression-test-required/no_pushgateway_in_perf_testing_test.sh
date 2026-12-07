#!/usr/bin/env bash
# The performance-testing heartbeat must not push to a Prometheus Pushgateway
# (#5154). No stack ever ran one: PUSHGATEWAY_URL pointed at <ALB>:9091, where
# nothing listened. Every push failed silently, and the dashboard it fed was
# always empty. #5158 removed the push path end to end. This ratchet fails if
# any piece of it comes back in code, as opposed to a comment:
#   * a PUSHGATEWAY_URL env (or any :9091 URL) in the CloudFormation template,
#     canonical or partner copy;
#   * an ENV/ARG naming a Pushgateway in the performance-testing Dockerfile;
#   * a -pushgateway flag in sustained_load.go, or the runner reading
#     PUSHGATEWAY_URL;
#   * a -pushgateway argument passed to sustained_load by a script;
#   * (#5159) the internal dashboard reading a Pushgateway: every Go file of its
#     backend and its docker-compose.yml (the read side; the address it named
#     never existed). The backend's known files must exist while the dashboard
#     does; only the whole dashboard's removal is a pass by absence.
# Comments may still mention the Pushgateway; they explain why it is gone.
# Every run then plants each defect in a copy of the files and requires a FAIL
# (and requires that a comment mentioning the Pushgateway still passes).
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd -P)"
TEMPLATE="${PG_TEMPLATE:-$ROOT/ee/platform/aws-marketplace/cloudformation-ecs-fargate.yaml}"
DOCKERFILE="${PG_DOCKERFILE:-$ROOT/ee/platform/performance-testing/Dockerfile}"
SUSTAINED="${PG_SUSTAINED:-$ROOT/ee/platform/load-testing/sustained_load.go}"
RUNNER="${PG_RUNNER:-$ROOT/ee/platform/performance-testing/runner/main.go}"
DASH_DIR="${PG_DASH_DIR:-$ROOT/ee/platform/internal-dashboard}"
DASH_EXPECTED="production-main.go main.go collectors.go"
SCRIPTS="${PG_SCRIPTS:-$ROOT/ee/platform/load-testing/run_load_test.sh $ROOT/scripts/utilities/e2e-zero-downtime-verification.sh}"

# Code lines only: drop whole-line comments and trailing comments that follow
# whitespace (so "http://" in a Go string is kept).
code_hash()  { grep -Ev '^[[:space:]]*#' "$1" | sed -E 's/[[:space:]]#.*$//' || true; }
code_slash() { grep -Ev '^[[:space:]]*//' "$1" | sed -E 's#[[:space:]]//.*$##' || true; }

check() {
  local bad=0 f hits
  for f in "$TEMPLATE" "$DOCKERFILE" "$SUSTAINED" "$RUNNER"; do
    test -s "$f" || { echo "FAIL: $f is missing" >&2; return 1; }
  done
  hits="$(code_hash "$TEMPLATE" | grep -Ein 'pushgateway|:9091' || true)"
  [ -z "$hits" ] || { echo "FAIL: the template sets a Pushgateway again: $hits" >&2; bad=1; }
  # Join Dockerfile continuations so `ENV A=1 \` + `PUSHGATEWAY_URL=...` is seen.
  hits="$(code_hash "$DOCKERFILE" | sed -e ':a' -e '/\\$/N; s/\\\n//; ta' | grep -Ein 'pushgateway|:9091' || true)"
  [ -z "$hits" ] || { echo "FAIL: the performance-testing Dockerfile names a Pushgateway again: $hits" >&2; bad=1; }
  hits="$(code_slash "$SUSTAINED" | grep -in 'pushgateway' || true)"
  [ -z "$hits" ] || { echo "FAIL: sustained_load.go has Pushgateway code again: $hits" >&2; bad=1; }
  hits="$(code_slash "$RUNNER" | grep -in 'pushgateway' || true)"
  [ -z "$hits" ] || { echo "FAIL: the runner reads or passes a Pushgateway again: $hits" >&2; bad=1; }
  # #5159: the dashboard is the read side. Every backend Go file is read, and
  # a missing known file is a FAIL: only the whole dashboard's absence (its
  # retirement is proposed) passes by absence.
  if [ -d "$DASH_DIR" ]; then
    for f in $DASH_EXPECTED; do
      [ -f "$DASH_DIR/backend/$f" ] || { echo "FAIL: the internal dashboard is present but backend/$f is missing (renamed? update DASH_EXPECTED)" >&2; bad=1; }
    done
    # Every Go file under backend/, subdirectories included.
    while IFS= read -r f; do
      hits="$(code_slash "$f" | grep -Ein 'pushgateway|:9091' || true)"
      [ -z "$hits" ] || { echo "FAIL: the internal dashboard reads a Pushgateway again ($f): $hits" >&2; bad=1; }
    done < <(find "$DASH_DIR/backend" -type f -name '*.go' 2>/dev/null | sort)
    if [ -f "$DASH_DIR/docker-compose.yml" ]; then
      hits="$(code_hash "$DASH_DIR/docker-compose.yml" | grep -Ein 'pushgateway|:9091' || true)"
      [ -z "$hits" ] || { echo "FAIL: the internal dashboard's compose file sets a Pushgateway again: $hits" >&2; bad=1; }
    fi
  fi
  for f in $SCRIPTS; do
    [ -f "$f" ] || continue
    hits="$(code_hash "$f" | grep -n -- '-pushgateway' || true)"
    [ -z "$hits" ] || { echo "FAIL: $f passes -pushgateway again: $hits" >&2; bad=1; }
  done
  return $bad
}

check || exit 1

if [ -z "${PG_NO_SELFTEST:-}" ]; then
  tmp="$(mktemp -d)"; trap 'rm -rf "$tmp"' EXIT
  cp "$TEMPLATE" "$tmp/t.yaml"; cp "$DOCKERFILE" "$tmp/Dockerfile"
  cp "$SUSTAINED" "$tmp/s.go"; cp "$RUNNER" "$tmp/r.go"
  mkdir -p "$tmp/dash/backend"
  for f in $DASH_EXPECTED; do : > "$tmp/dash/backend/$f"; done
  if [ -d "$DASH_DIR/backend" ]; then (cd "$DASH_DIR/backend" && find . -type f -name '*.go' -exec sh -c 'mkdir -p "$0/$(dirname "$1")" && cp "$1" "$0/$1"' "$tmp/dash/backend" {} \;); fi
  if [ -f "$DASH_DIR/docker-compose.yml" ]; then cp "$DASH_DIR/docker-compose.yml" "$tmp/dash/docker-compose.yml"; else : > "$tmp/dash/docker-compose.yml"; fi
  printf '#!/bin/sh\n' > "$tmp/run.sh"
  base() { PG_NO_SELFTEST=1 PG_TEMPLATE="$tmp/t.yaml" PG_DOCKERFILE="$tmp/Dockerfile" PG_SUSTAINED="$tmp/s.go" PG_RUNNER="$tmp/r.go" PG_SCRIPTS="$tmp/run.sh" PG_DASH_DIR="$tmp/dash" "$@"; }
  base bash "$0" >/dev/null 2>&1 || { echo "FAIL: self-test baseline (the real files) does not pass" >&2; exit 1; }
  # Positive control: comments may mention the Pushgateway.
  printf '# PUSHGATEWAY_URL was removed (#5154)\n' >> "$tmp/Dockerfile"
  printf '// pushgateway: removed\n' >> "$tmp/s.go"
  printf '\t// #5159: the Pushgateway read was removed\n' >> "$tmp/dash/backend/production-main.go"
  base bash "$0" >/dev/null 2>&1 || { echo "FAIL: a comment mentioning the Pushgateway was flagged" >&2; exit 1; }
  n=0
  mutate() {  # file content-to-append description
    local f="$tmp/$1" keep; keep="$(cat "$f")"
    printf '%b\n' "$2" >> "$f"
    if base bash "$0" >/dev/null 2>&1; then echo "FAIL: self-test mutation not caught: $3" >&2; exit 1; fi
    printf '%s\n' "$keep" > "$f"; n=$((n + 1))
  }
  mutate t.yaml "            - Name: PUSHGATEWAY_URL\n              Value: !Sub 'http://\${AxonFlowALB.DNSName}:9091'" "template PUSHGATEWAY_URL env"
  mutate t.yaml "            - Name: METRICS_PUSH\n              Value: http://prometheus:9091  # metrics" "template :9091 URL under another name"
  mutate Dockerfile "ENV PUSHGATEWAY_URL=http://prometheus:9091" "Dockerfile ENV"
  mutate Dockerfile "  env pushgateway_url=x" "Dockerfile lowercase indented env"
  mutate Dockerfile "ENV A=1 \\\\\n    PUSHGATEWAY_URL=x" "Dockerfile ENV continued onto a second line"
  mutate Dockerfile "ARG PUSHGATEWAY_URL" "Dockerfile ARG"
  mutate s.go "var x = flag.String(\"pushgateway\", \"\", \"\")" "sustained_load -pushgateway flag"
  mutate s.go "func pushMetricsToPushgateway() {}" "sustained_load push function"
  mutate r.go "var pg = os.Getenv(\"PUSHGATEWAY_URL\")" "runner reads PUSHGATEWAY_URL"
  mutate dash/backend/production-main.go "\tpushgatewayURL := getEnv(\"PUSHGATEWAY_URL\", \"http://10.0.2.67:9091\")" "dashboard backend reads PUSHGATEWAY_URL (#5159)"
  mutate dash/backend/collectors.go "\tresp, err := http.Get(\"http://prom:9091/metrics\")" "dashboard backend reads a :9091 URL under another name (#5159)"
  mutate dash/docker-compose.yml "      - PUSHGATEWAY_URL=http://10.0.2.67:9091" "dashboard compose PUSHGATEWAY_URL (#5159)"
  : > "$tmp/dash/backend/new_collector.go"
  mutate dash/backend/new_collector.go "\tu := \"http://prom:9091/metrics\"" "a NEW dashboard backend file reads a :9091 URL (#5159 R3: the list was fixed)"
  rm -f "$tmp/dash/backend/new_collector.go"
  mkdir -p "$tmp/dash/backend/internal/metrics"; : > "$tmp/dash/backend/internal/metrics/push.go"
  mutate dash/backend/internal/metrics/push.go "\tconst gw = \"PUSHGATEWAY_URL\"" "a dashboard backend file in a SUBDIRECTORY names the Pushgateway (#5166 R3)"
  rm -rf "$tmp/dash/backend/internal"
  for f in $DASH_EXPECTED; do
    mv "$tmp/dash/backend/$f" "$tmp/$f.away"
    if base bash "$0" >/dev/null 2>&1; then echo "FAIL: self-test mutation not caught: dashboard backend/$f missing while the dashboard exists" >&2; exit 1; fi
    mv "$tmp/$f.away" "$tmp/dash/backend/$f"; n=$((n + 1))
  done
  # The whole dashboard gone (its retirement) passes by absence.
  mv "$tmp/dash" "$tmp/dash.away"
  base bash "$0" >/dev/null 2>&1 || { echo "FAIL: the whole dashboard's absence was flagged" >&2; exit 1; }
  mv "$tmp/dash.away" "$tmp/dash"
  mutate run.sh "./sustained_load -pushgateway http://10.0.2.67:9091" "a script passes -pushgateway"
  echo "PASS: no Pushgateway in the performance-testing template env, Dockerfile, sustained_load, runner or scripts (#5154), nor in the internal dashboard (#5159); $n planted mutations caught, comments allowed"
fi
