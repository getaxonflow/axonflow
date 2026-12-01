#!/usr/bin/env bash
# actions_storage_test.sh - #4782
#
# Actions storage filled every billing cycle. On 2026-11-28 the repository held
# 6,566 artifacts, 6,294 of them Docker build records: docker/build-push-action
# (v6 and later) and docker/bake-action upload one for every build by default,
# and nothing reads them. Upload steps without retention-days kept everything
# for the repository default.
#
# The rules, checked by lib/actions_storage_census.py over every workflow and
# composite action with a YAML parser:
#   1. a step using docker/build-push-action or docker/bake-action runs with
#      DOCKER_BUILD_RECORD_UPLOAD: false in its step, job or workflow env;
#   2. a step using actions/upload-artifact sets retention-days to a literal
#      1..7, or to more with a `# retention: <reason>` comment beside it.
#
# The census runs on this tree, then on planted fixtures so a census that has
# stopped seeing a defect is red here rather than quietly green.
#
# SYNCS TO THE MIRROR and holds there: the mirrored workflows (build-community.yml,
# test-community.yml and the rest) carry the same settings, and build-community.yml
# uses docker/build-push-action, so the census has a subject on both trees.
set -uo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")/../.." || exit 1

CENSUS=tests/regression-test-required/lib/actions_storage_census.py
rc=0

echo "--- this tree"
python3 "$CENSUS" . || rc=1

tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT

# fixture <name> <expected rc> ; workflow body on stdin
fixture() {
  local name="$1" want="$2" dir="$tmp/$1" got out
  mkdir -p "$dir/.github/workflows"
  cat >"$dir/.github/workflows/w.yml"
  # Every fixture carries one clean docker step and one clean upload step so the
  # anti-vacuity floor never decides a control; the planted step decides it.
  cat >"$dir/.github/workflows/base.yml" <<'YML'
on: push
env:
  DOCKER_BUILD_RECORD_UPLOAD: false
jobs:
  b:
    runs-on: ubuntu-latest
    steps:
      - uses: docker/build-push-action@v6
      - uses: actions/upload-artifact@v7
        with:
          name: x
          path: x
          retention-days: 7
YML
  out="$(python3 "$CENSUS" "$dir" 2>&1)"; got=$?
  if [ "$got" -ne "$want" ]; then
    echo "FAIL: control '$name' exited $got, expected $want"
    echo "$out" | sed 's/^/    /'
    rc=1
  else
    echo "ok: control '$name' exited $want"
  fi
}

fixture docker-without-env 1 <<'YML'
on: push
jobs:
  j:
    runs-on: ubuntu-latest
    steps:
      - uses: docker/build-push-action@v6
YML

fixture bake-without-env 1 <<'YML'
on: push
jobs:
  j:
    runs-on: ubuntu-latest
    steps:
      - uses: docker/bake-action@v5
YML

fixture docker-env-true 1 <<'YML'
on: push
env:
  DOCKER_BUILD_RECORD_UPLOAD: true
jobs:
  j:
    runs-on: ubuntu-latest
    steps:
      - uses: docker/build-push-action@v6
YML

fixture docker-step-overrides-workflow-to-true 1 <<'YML'
on: push
env:
  DOCKER_BUILD_RECORD_UPLOAD: false
jobs:
  j:
    runs-on: ubuntu-latest
    steps:
      - uses: docker/build-push-action@v6
        env:
          DOCKER_BUILD_RECORD_UPLOAD: "true"
YML

fixture docker-env-on-job 0 <<'YML'
on: push
jobs:
  j:
    runs-on: ubuntu-latest
    env:
      DOCKER_BUILD_RECORD_UPLOAD: "false"
    steps:
      - uses: docker/build-push-action@v6
YML

fixture upload-without-retention 1 <<'YML'
on: push
jobs:
  j:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/upload-artifact@v4
        with:
          name: r
          path: r
YML

fixture upload-retention-30-no-reason 1 <<'YML'
on: push
jobs:
  j:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/upload-artifact@v7
        with:
          name: r
          path: r
          retention-days: 30
YML

fixture upload-retention-30-with-reason 0 <<'YML'
on: push
jobs:
  j:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/upload-artifact@v7
        with:
          name: r
          path: r
          # retention: the quarterly audit reads this export
          retention-days: 30
YML

fixture upload-retention-expression 1 <<'YML'
on: push
jobs:
  j:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/upload-artifact@v7
        with:
          name: r
          path: r
          retention-days: ${{ inputs.days }}
YML

# A composite action is a step list too.
mkdir -p "$tmp/composite/.github/actions/a"
cat >"$tmp/composite/.github/actions/a/action.yml" <<'YML'
name: a
runs:
  using: composite
  steps:
    - uses: actions/upload-artifact@v7
      with:
        name: r
        path: r
YML
# `fixture` reuses that directory, so the action is read beside an empty w.yml.
fixture composite 1 </dev/null

# An empty tree has no subject and must not pass.
mkdir -p "$tmp/empty/.github/workflows"
if python3 "$CENSUS" "$tmp/empty" >/dev/null 2>&1; then
  echo "FAIL: control 'empty tree' passed; the census can vacuously pass"
  rc=1
else
  echo "ok: control 'empty tree' exited 1"
fi

if [ "$rc" -eq 0 ]; then
  echo "PASS: no Docker build record is uploaded and every artifact upload is bounded (#4782)"
fi
exit "$rc"
