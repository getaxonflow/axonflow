#!/usr/bin/env bash
# Every release image carries its commit provenance under the OCI keys (#5069).
#
# For every image in .github/scripts/release-build-plan.py:
#   - the plan passes the version args (GIT_COMMIT, BUILD_DATE, AXONFLOW_VERSION);
#   - the Dockerfile's FINAL stage declares ARG GIT_COMMIT, ARG BUILD_DATE and
#     ARG AXONFLOW_VERSION (BuildKit drops a --build-arg no stage declares, which
#     is how GIT_COMMIT was silently lost before);
#   - each of org.opencontainers.image.{revision,version,created,source} is set
#     exactly ONCE in the file, to the expected value, and in the final stage;
#   - the misspelled prefix io.opencontainer. (which OCI tooling never reads) is
#     gone.
# And both release builders pass the FULL commit as GIT_COMMIT: build.yml from
# the plan's source_commit output, and the CI-down native builder from the
# plan's source_commit.
#
# Positive controls: the same checks run against planted copies, and each plant
# must fail. A guard that cannot fail proves nothing.
set -uo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd -P)"

check() {
python3 - "$1" <<'PY'
import importlib.util, pathlib, re, sys

root = pathlib.Path(sys.argv[1])
errors = []

spec = importlib.util.spec_from_file_location("plan", root / ".github/scripts/release-build-plan.py")
plan = importlib.util.module_from_spec(spec)
spec.loader.exec_module(plan)

WANT = {
    "revision": '"${GIT_COMMIT}"',
    "version": '"${AXONFLOW_VERSION}"',
    "created": '"${BUILD_DATE}"',
    "source": '"https://github.com/getaxonflow/axonflow-enterprise"',
}

def instructions(text):
    """Comment-free instructions with backslash continuations joined."""
    lines = [l for l in text.splitlines() if not l.lstrip().startswith("#")]
    joined = re.sub(r"\\\n", " ", "\n".join(lines))
    return [re.sub(r"\s+", " ", l).strip() for l in joined.splitlines() if l.strip()]

if not plan.IMAGES:
    errors.append("the release build plan lists no images")
for image in plan.IMAGES:
    name, df = image["name"], root / image["dockerfile"].lstrip("./")
    if image.get("version_args") is not True:
        errors.append(f"{name}: version_args is not true, so the builders pass no GIT_COMMIT")
    if not df.is_file():
        errors.append(f"{name}: {df} is missing")
        continue
    text = df.read_text()
    if "io.opencontainer." in text:
        errors.append(f"{name}: the misspelled io.opencontainer. prefix is still present")
    ins = instructions(text)
    froms = [i for i, l in enumerate(ins) if re.match(r"FROM ", l, re.I)]
    final = ins[froms[-1]:] if froms else []
    for arg in ("GIT_COMMIT", "BUILD_DATE", "AXONFLOW_VERSION"):
        if not any(re.fullmatch(rf"ARG {arg}(=.*)?", l) for l in final):
            errors.append(f"{name}: the final stage does not declare ARG {arg}")
    # Ordering: a LABEL that reads one of these ARGs before the final stage
    # declares it renders the value EMPTY (BuildKit expands an undeclared ARG
    # to ""), so every such ARG must be declared earlier in the final stage.
    for i, l in enumerate(final):
        if not re.match(r"LABEL ", l, re.I):
            continue
        for arg in ("GIT_COMMIT", "BUILD_DATE", "AXONFLOW_VERSION"):
            if not re.search(rf"\$(\{{{arg}\}}|{arg}\b)", l):
                continue
            if not any(re.fullmatch(rf"ARG {arg}(=.*)?", d) for d in final[:i]):
                errors.append(f"{name}: a final-stage LABEL reads ${{{arg}}} before the final stage declares ARG {arg}, so it renders empty")
    for key, value in WANT.items():
        pat = re.compile(rf"org\.opencontainers\.image\.{key}=(\"[^\"]*\"|\S+)")
        everywhere = [m.group(1) for l in ins for m in pat.finditer(l)]
        in_final = [m.group(1) for l in final for m in pat.finditer(l)]
        if everywhere != [value] or in_final != [value]:
            errors.append(f"{name}: org.opencontainers.image.{key} must be set exactly once, in the final stage, to {value}; found {everywhere}")

build = (root / ".github/workflows/build.yml").read_text()
if 'echo "GIT_COMMIT=${{ needs.plan.outputs.source_commit }}"' not in build:
    errors.append("build.yml does not pass the plan's full source_commit as GIT_COMMIT")
if "source_commit: ${{ steps.meta.outputs.source_commit }}" not in build:
    errors.append("build.yml's plan job does not expose source_commit as an output")
if "GIT_COMMIT=${{ needs.plan.outputs.short_sha }}" in build:
    errors.append("build.yml still passes the short sha as GIT_COMMIT")
native = (root / "infrastructure/ci-down-release/run-native-phase.sh").read_text()
if 'source_commit="$(jq -er .source_commit "$plan")"' not in native or '--build-arg "GIT_COMMIT=$source_commit"' not in native:
    errors.append("run-native-phase.sh does not pass the plan's full source_commit as GIT_COMMIT")

for e in errors:
    print("FAIL:", e)
sys.exit(1 if errors else 0)
PY
}

# 1. The tree passes.
check "$ROOT" || { echo "FAIL: the tree does not carry release image provenance (above)"; exit 1; }

# 2. Positive controls: each plant must fail.
tmp="$(mktemp -d)"; trap 'rm -rf "$tmp"' EXIT
copy() {
  rm -rf "$tmp/r"; mkdir -p "$tmp/r"
  (cd "$ROOT" && git ls-files -z -- .github/scripts/release-build-plan.py .github/workflows/build.yml \
     infrastructure/ci-down-release/run-native-phase.sh '*Dockerfile' | xargs -0 -I{} sh -c 'mkdir -p "$1/$(dirname "$2")" && cp "$2" "$1/$2"' _ "$tmp/r" {})
}
plant() { # <description> <file> <python replace expression on s>
  copy
  python3 - "$tmp/r/$2" "$3" <<'PY' || { echo "FAIL: plant '$1' could not be applied"; exit 1; }
import sys
p, expr = sys.argv[1], sys.argv[2]
s = open(p).read()
t = eval(expr)
if t == s:
    sys.exit(1)
open(p, "w").write(t)
PY
  if check "$tmp/r" >/dev/null; then echo "FAIL: plant '$1' was not caught"; exit 1; fi
  echo "ok: plant '$1' caught"
}
plant "ARG GIT_COMMIT dropped" platform/agent/Dockerfile 's.replace("ARG GIT_COMMIT=unknown\n", "")'
plant "revision label removed" ee/platform/customer-portal/Dockerfile 's.replace("org.opencontainers.image.revision=", "com.example.removed=")'
plant "misspelled prefix back" platform/orchestrator/Dockerfile 's.replace("org.opencontainers.image.title", "io.opencontainer.image.title")'
plant "upstream revision restored" platform/monitoring/Dockerfile 's.replace("com.getaxonflow.upstream.revision", "org.opencontainers.image.revision")'
plant "LABEL before its ARGs in the final stage" grafana/Dockerfile 's.replace("ARG AXONFLOW_VERSION\nARG GIT_COMMIT=unknown\nARG BUILD_DATE=unknown\n" + s[s.index("LABEL org.opencontainers.image.revision="):], s[s.index("LABEL org.opencontainers.image.revision="):] + "ARG AXONFLOW_VERSION\nARG GIT_COMMIT=unknown\nARG BUILD_DATE=unknown\n")'
plant "version_args off" .github/scripts/release-build-plan.py 's.replace("\"version_args\": True", "\"version_args\": False", 1)'
plant "short sha in build.yml" .github/workflows/build.yml 's.replace("GIT_COMMIT=${{ needs.plan.outputs.source_commit }}", "GIT_COMMIT=${{ needs.plan.outputs.short_sha }}")'
plant "short sha in native builder" infrastructure/ci-down-release/run-native-phase.sh 's.replace("GIT_COMMIT=$source_commit", "GIT_COMMIT=$short_sha")'
echo "PASS: every release image carries org.opencontainers.image provenance, and both builders pass the full commit"
