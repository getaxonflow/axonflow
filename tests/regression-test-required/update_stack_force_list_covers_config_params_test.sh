#!/usr/bin/env bash
# #4766 (master R3 on #4877): update-stack.yml builds CONFIG_PARAMS from the
# environment yaml, then emits it through two paths: a loop over the stack's
# CURRENT parameters, and a force-explicit list for parameters the stack does
# not have yet. A CONFIG_PARAMS key missing from the force list is silently
# dropped on the first update that introduces it (the connector and meter-key
# parameters were). Every job's force list must name every key that job sets.
set -uo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
WORKFLOW="${1:-$ROOT/.github/workflows/update-stack.yml}"
python3 - "$WORKFLOW" <<'PY'
import re, sys
lines = open(sys.argv[1]).read().split("\n")
force = [i for i, l in enumerate(lines) if re.search(r"^\s*for PARAM in EnabledLLMProviders\b", l)]
if len(force) != 2:
    print(f"FAIL: expected the force-explicit loop in both jobs, found {len(force)}")
    sys.exit(1)
bad, prev = 0, 0
for fi in force:
    seg = "\n".join(lines[prev:fi]); prev = fi + 1
    keys = set(re.findall(r"CONFIG_PARAMS\[([A-Za-z0-9]+)\]", seg)) | set(re.findall(r'"([A-Z][A-Za-z0-9]+):\.[a-z_]+\.', seg))
    listed = set(re.search(r"for PARAM in (.*?); do", lines[fi]).group(1).split())
    if len(keys) < 40:
        print(f"FAIL: line {fi+1}: only {len(keys)} CONFIG_PARAMS keys found; the extraction no longer reads this workflow")
        bad += 1
    for k in sorted(keys - listed):
        print(f"FAIL: line {fi+1}: CONFIG_PARAMS[{k}] is set but not in the force-explicit list, so a stack without {k} never receives it")
        bad += 1
    print(f"line {fi+1}: {len(keys)} CONFIG_PARAMS keys, all listed" if not keys - listed else "")
sys.exit(1 if bad else 0)
PY
rc=$?
[ $rc -eq 0 ] && echo "PASS: every CONFIG_PARAMS key reaches CloudFormation through the force-explicit list in both jobs"
exit $rc
