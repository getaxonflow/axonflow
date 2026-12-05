#!/usr/bin/env bash
# The canonical Marketplace/partner template keeps two buyer-facing fixes (#5073):
#  1. AxonFlowCluster DependsOn the EcsServiceLinkedRole custom resource, so a
#     first launch in an account that never used ECS does not roll back on the
#     service-linked role race. There is no AWS::IAM::ServiceLinkedRole (it
#     fails where the role exists, deletes it on stack delete). The function
#     answers on every path: no IAM client at import, short boto timeouts, and
#     ServiceTimeout caps CloudFormation's wait.
#  2. RDS DeletionProtection reads DBDeletionProtection (default 'true'), so a
#     buyer can delete the stack after a stack update.
# The function's behaviour is tested against a stubbed IAM client in
# axonflow-install (.github/scripts/test_ecs_service_linked_role.py); this pins
# the canonical copy so a re-sync in either direction cannot drop the fix.
# Positive controls: each planted regression must fail.
set -uo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd -P)"
TEMPLATE="$ROOT/ee/platform/aws-marketplace/cloudformation-ecs-fargate.yaml"

check() { # <template>: prints failures, exit 1 on any
  python3 - "$1" <<'PY'
import sys, yaml
class L(yaml.SafeLoader): pass
def opaque(loader, suffix, node):
    if isinstance(node, yaml.ScalarNode): return {suffix: loader.construct_scalar(node)}
    if isinstance(node, yaml.SequenceNode): return {suffix: loader.construct_sequence(node, deep=True)}
    return {suffix: loader.construct_mapping(node, deep=True)}
L.add_multi_constructor("!", opaque)
d = yaml.load(open(sys.argv[1]), Loader=L)
r, p = d["Resources"], d["Parameters"]
bad = []
if r["AxonFlowCluster"].get("DependsOn") not in ("EcsServiceLinkedRole", ["EcsServiceLinkedRole"]):
    bad.append("AxonFlowCluster does not DependsOn EcsServiceLinkedRole")
slr = r.get("EcsServiceLinkedRole", {})
if slr.get("Type") != "Custom::EcsServiceLinkedRole":
    bad.append("EcsServiceLinkedRole custom resource missing")
if str(slr.get("Properties", {}).get("ServiceTimeout")) != "300":
    bad.append("EcsServiceLinkedRole ServiceTimeout is not 300")
if any(v.get("Type") == "AWS::IAM::ServiceLinkedRole" for v in r.values()):
    bad.append("AWS::IAM::ServiceLinkedRole present")
code = r.get("EcsServiceLinkedRoleFunction", {}).get("Properties", {}).get("Code", {}).get("ZipFile", "")
top = [ln for ln in code.splitlines() if ln and not ln[0].isspace()]
if any("boto3.client(" in ln for ln in top):
    bad.append("the function makes its IAM client at import (outside the handler's try)")
if "connect_timeout=" not in code or "read_timeout=" not in code:
    bad.append("the function's IAM client has no short timeouts")
if "ensure_role(make_client())" not in code:
    bad.append("the handler does not make its client inside the try")
dp = p.get("DBDeletionProtection", {})
if dp.get("Default") != "true" or dp.get("AllowedValues") != ["true", "false"]:
    bad.append("DBDeletionProtection missing or not default 'true'")
if r["AxonFlowDatabase"]["Properties"].get("DeletionProtection") != {"Ref": "DBDeletionProtection"}:
    bad.append("AxonFlowDatabase DeletionProtection does not read DBDeletionProtection")
for b in bad: print("  " + b)
sys.exit(1 if bad else 0)
PY
}

if ! check "$TEMPLATE"; then echo "FAIL: $TEMPLATE"; exit 1; fi
echo "ok: canonical template"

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
plant no-dependson "    DependsOn: EcsServiceLinkedRole"$'\n' ""
plant no-servicetimeout "      ServiceTimeout: 300"$'\n' ""
plant client-at-import "          def make_client():" "          CLIENT = boto3.client(\"iam\")"$'\n\n'"          def make_client():"
plant no-timeouts "Config(connect_timeout=5, read_timeout=10, " "Config("
plant hardcoded-protection "      DeletionProtection: !Ref DBDeletionProtection" "      DeletionProtection: true"
plant default-false "    Default: 'true'"$'\n'"    AllowedValues:"$'\n'"      - 'true'"$'\n'"      - 'false'"$'\n'"    Description: |"$'\n'"      RDS deletion protection" "    Default: 'false'"$'\n'"    AllowedValues:"$'\n'"      - 'true'"$'\n'"      - 'false'"$'\n'"    Description: |"$'\n'"      RDS deletion protection"
echo "PASS: marketplace template keeps the ECS service-linked role and DBDeletionProtection"
