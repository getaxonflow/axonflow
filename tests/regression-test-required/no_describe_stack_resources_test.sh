#!/usr/bin/env bash
# `aws cloudformation describe-stack-resources` returns at most 100 resources and
# never says it truncated (#5074). Hosted is 112, so a lookup through it can
# silently miss a resource (it hid PrometheusService from the v11.8.1 deploy
# kit). Use `list-stack-resources` (the CLI paginates it; StackResourceSummaries)
# or `describe-stack-resource --logical-resource-id` for one known resource.
#
# Fails on any tracked line that is not a comment and
#  - INVOKES describe-stack-resources; or
#  - reads `StackResources` (only describe-stack-resources returns that key, so a
#    jq or --query over saved list-stack-resources output that names it comes
#    out empty); or
#  - takes length(StackResourceSummaries) in a --query: with --output text the
#    CLI runs the query once per page, so 112 resources print "100" and "12".
#    Count ids (wc -w) or use jq over --output json.
# CHANGELOG.md is history and is exempt.
# Positive controls: planted invocations must fail, a planted comment must pass.
set -uo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd -P)"
SELF="tests/regression-test-required/$(basename "${BASH_SOURCE[0]}")"

# offenders <dir> : prints file:line:text of every invoking line
offenders() {
  (cd "$1" && git grep -n -I -E -e 'describe-stack-resources' -e 'StackResources([^S]|$)' \
      -e 'length\(StackResourceSummaries' -- . ":!CHANGELOG.md" ":!$SELF" 2>/dev/null) \
    | awk -F: '{ text=$0; sub(/^[^:]*:[^:]*:/, "", text); t=text; sub(/^[ \t]*/, "", t);
                 if (t ~ /^#/) next;                       # a comment line
                 pre=text; sub(/(describe-stack-resources|StackResources([^S]|$)|length\(StackResourceSummaries).*/, "", pre);
                 if (pre ~ /#/) next;                      # mentioned after a # on the line
                 print }'
}

found="$(offenders "$ROOT")"
if [ -n "$found" ]; then
  echo "FAIL: describe-stack-resources is invoked or its StackResources key is read (it caps at 100 resources;"
  echo "      use list-stack-resources), or length(StackResourceSummaries) is taken per page:"
  echo "$found"
  exit 1
fi

# Positive controls in a throwaway repository.
tmp="$(mktemp -d)"; trap 'rm -rf "$tmp"' EXIT
git -C "$tmp" init -q
mkdir -p "$tmp/.github/workflows" "$tmp/scripts" "$tmp/tests/regression-test-required"
probe() { # <expect: hit|clean> <file> <text>
  rm -f "$tmp/.github/workflows/w.yml" "$tmp/scripts/s.sh"
  printf '%s\n' "$3" > "$tmp/$2"
  git -C "$tmp" add -A >/dev/null
  local got; got="$(offenders "$tmp")"
  if [ "$1" = hit ] && [ -z "$got" ]; then echo "FAIL: planted invocation in $2 was not caught"; exit 1; fi
  if [ "$1" = clean ] && [ -n "$got" ]; then echo "FAIL: a comment in $2 was reported: $got"; exit 1; fi
  echo "ok: control ($1) $2"
}
probe hit   .github/workflows/w.yml '          CLUSTER=$(aws cloudformation describe-stack-resources \'
probe hit   scripts/s.sh 'aws --region us-east-1 cloudformation describe-stack-resources --stack-name x'
probe clean scripts/s.sh '# describe-stack-resources caps at 100; we use list-stack-resources'
probe hit   scripts/s.sh "CLUSTER=\$(jq -r '.StackResources[] | select(.LogicalResourceId == \"C\")' f.json)"
probe hit   .github/workflows/w.yml "            --query 'length(StackResourceSummaries)' \\"
probe clean scripts/s.sh "jq -r '.StackResourceSummaries[] | .LogicalResourceId' f.json"
probe clean scripts/s.sh 'aws cloudformation list-stack-resources --stack-name x  # not describe-stack-resources'
echo "PASS: no tracked script or workflow invokes describe-stack-resources"
