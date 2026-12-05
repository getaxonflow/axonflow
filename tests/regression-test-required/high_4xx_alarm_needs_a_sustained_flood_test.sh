#!/usr/bin/env bash
# High4XXErrorAlarm (canonical in-VPC / Marketplace template, the Production US
# stack) alarms on a SUSTAINED 4XX flood, not on an internet scanner's burst.
# The old form (count > 50 in 2 consecutive 5-minute periods) fired on every
# scanner sweep of /.env and /phpinfo.
#
# This test reads the alarm from the template and replays its rule (the
# expression's two thresholds, Period, EvaluationPeriods, DatapointsToAlarm)
# over synthetic 5-minute series:
#   - a 15-minute scanner burst at 100% 4XX (570 per window) must NOT alarm;
#   - a 30-minute flood (120 4XX of 200 requests per window) MUST alarm;
#   - a busy deployment with a steady 1% client-error background (100 4XX of
#     10,000 requests per window, all day) must NOT alarm.
# Then planted regressions of the template must each turn it red.
set -uo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd -P)"
TEMPLATE="$ROOT/ee/platform/aws-marketplace/cloudformation-ecs-fargate.yaml"

check() { # <template>
  python3 - "$1" <<'PY'
import re, sys, yaml
class L(yaml.SafeLoader): pass
def opaque(loader, suffix, node):
    if isinstance(node, yaml.ScalarNode): return {suffix: loader.construct_scalar(node)}
    if isinstance(node, yaml.SequenceNode): return {suffix: loader.construct_sequence(node, deep=True)}
    return {suffix: loader.construct_mapping(node, deep=True)}
L.add_multi_constructor("!", opaque)
a = yaml.load(open(sys.argv[1]), Loader=L)["Resources"]["High4XXErrorAlarm"]["Properties"]
bad = []
metrics = {m["Id"]: m for m in a.get("Metrics", [])}
if not metrics:
    print("  the alarm is not a metric-math alarm"); sys.exit(1)
names = {i: m["MetricStat"]["Metric"]["MetricName"] for i, m in metrics.items() if "MetricStat" in m}
periods = {m["MetricStat"]["Period"] for m in metrics.values() if "MetricStat" in m}
expr_m = [m for m in metrics.values() if m.get("ReturnData") and "Expression" in m]
if sorted(names.values()) != ["HTTPCode_Target_4XX_Count", "RequestCount"]:
    bad.append(f"inputs are {sorted(names.values())}, expected the target 4XX count and RequestCount")
if len(expr_m) != 1:
    bad.append("exactly one returned expression expected")
    print("\n".join("  " + b for b in bad)); sys.exit(1)
expr = expr_m[0]["Expression"]
inv = {v: k for k, v in names.items()}
x4, rq = inv.get("HTTPCode_Target_4XX_Count"), inv.get("RequestCount")
m = re.fullmatch(rf"IF\(FILL\({x4}, 0\) > (\d+) AND FILL\({x4}, 0\) > ([0-9.]+) \* FILL\({rq}, 0\), 1, 0\)", expr)
if not m:
    bad.append(f"unexpected expression shape: {expr}")
    print("\n".join("  " + b for b in bad)); sys.exit(1)
floor, rate = int(m.group(1)), float(m.group(2))
n, k = int(a["EvaluationPeriods"]), int(a.get("DatapointsToAlarm", a["EvaluationPeriods"]))
if periods != {300}: bad.append(f"period {periods}, expected 300")
if not (a["ComparisonOperator"] == "GreaterThanOrEqualToThreshold" and float(a["Threshold"]) == 1):
    bad.append("the alarm must fire on the expression's 1")
if a.get("TreatMissingData") != "notBreaching": bad.append("TreatMissingData must stay notBreaching")

def alarms(series):  # series: list of (4xx, requests) per 5-minute window
    w = [1 if (x > floor and x > rate * r) else 0 for x, r in series]
    return any(sum(w[i:i + n]) >= k for i in range(max(1, len(w) - n + 1)))
quiet = [(1, 4)] * 24
cases = {
    "15-minute scanner burst at 100% 4XX": (quiet + [(570, 570)] * 3 + quiet, False),
    "30-minute flood, 120 4XX of 200 requests": (quiet + [(120, 200)] * 6 + quiet, True),
    "busy deployment, 1% client errors all day": ([(100, 10000)] * 288, False),
}
for name, (series, want) in cases.items():
    if alarms(series) != want:
        bad.append(f"{name}: alarm={not want}, expected {want}")
for b in bad: print("  " + b)
sys.exit(1 if bad else 0)
PY
}

if ! check "$TEMPLATE"; then echo "FAIL: High4XXErrorAlarm in $TEMPLATE"; exit 1; fi
echo "ok: the template's alarm ignores bursts and catches a sustained flood"

tmp="$(mktemp -d)"; trap 'rm -rf "$tmp"' EXIT
plant() { # <name> <old> <new>
  python3 - "$TEMPLATE" "$tmp/t.yaml" "$2" "$3" <<'PY' || { echo "FAIL: plant $1 anchor missing"; exit 1; }
import sys; t = open(sys.argv[1]).read()
if t.count(sys.argv[3]) != 1: sys.exit(1)
open(sys.argv[2], "w").write(t.replace(sys.argv[3], sys.argv[4]))
PY
  if check "$tmp/t.yaml" >/dev/null; then echo "FAIL: planted '$1' was not caught"; exit 1; fi
  echo "ok: control '$1' caught"
}
plant two-of-two "      EvaluationPeriods: 6
      DatapointsToAlarm: 4
      Threshold: 1" "      EvaluationPeriods: 2
      DatapointsToAlarm: 2
      Threshold: 1"
plant no-rate-gate "> 50 AND FILL(target4xx, 0) > 0.05 * FILL(requests, 0), 1, 0)" "> 50 AND FILL(target4xx, 0) > 0 * FILL(requests, 0), 1, 0)"
plant one-of-six "      DatapointsToAlarm: 4
      Threshold: 1" "      DatapointsToAlarm: 1
      Threshold: 1"
plant unreachable-floor "IF(FILL(target4xx, 0) > 50 AND" "IF(FILL(target4xx, 0) > 5000 AND"
echo "PASS: High4XXErrorAlarm needs a sustained 4XX flood"
