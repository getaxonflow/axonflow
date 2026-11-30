#!/usr/bin/env bash
# Regression test (#4789): NO runtime-e2e SUITE RUNS A COMPOSE PROJECT WHOSE NAME
# ANOTHER RUN CAN SHARE, UNLESS IT CLAIMS THE NAME FIRST.
#
# Two runs that use one compose project name share one project: the second
# run's `up` adopts the first run's containers and its `down -v` deletes them.
# A script under runtime-e2e/<suite>/ that names its project with a literal, or
# a literal default (`PROJECT="${PROJECT:-wt3329fc}"`, `-p wt3329fc`), must
# source runtime-e2e/lib/compose_project.sh and call `e2e_claim` on that name
# BEFORE its first compose command, so a second run refuses instead.
#
# A project derived per RUN ($$, a command substitution) needs no claim. One
# derived per WORKTREE with $(e2e_project ...) does: two runs from one worktree
# share it.
#
# NAMES ARE RESOLVED, NOT MATCHED LINE BY LINE (#4810 R3 F3). A project is
# named by any of:
#   - a literal, or a literal default (`${P:-x}`, `${P:=x}`);
#   - a variable assigned one and used later (`P=x` ... `-p "$P"`), through
#     any chain of aliases;
#   - an inline `COMPOSE_PROJECT_NAME=x docker compose`;
#   - a literal handed to a function that runs compose on its positional
#     argument (`run_arm A s11-3618a ...`);
#   - a loop over literals;
#   - a per-worktree name (e2e_project);
#   - a literal in a Python helper of the suite.
# Every one must be a name the script CLAIMS before its first compose use. A
# trap that tears a project down, directly or through a function, is a use.
set -uo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "$ROOT" || exit 2
[ -d runtime-e2e ] || { echo "  FAIL: runtime-e2e/ not found - this guard cannot vacuously pass"; echo "  passed: 0   failed: 1"; exit 1; }

python3 - "$ROOT" "${GUARD_FLOOR:-57}" <<'PY'
import os, re, shlex, sys
root, floor = sys.argv[1], int(sys.argv[2])

PROJECT_VARS = {"PROJECT", "PROJECT_NAME", "COMPOSE_PROJECT_NAME", "COMPOSE_PROJECT", "STACK_PREFIX", "STACK_PROJECT", "STACK_NAME"}
LIT = re.compile(r'^[A-Za-z0-9][A-Za-z0-9_.-]*$')
VARREF = re.compile(r'^\$\{?([A-Za-z_][A-Za-z0-9_]*|[0-9])\}?$')
ASSIGN = re.compile(r'^\s*(?:export\s+|readonly\s+|local\s+|declare\s+(?:-\w+\s+)*)?([A-Za-z_][A-Za-z0-9_]*)=(\S+)\s*$')
COLON_ASSIGN = re.compile(r'\$\{([A-Za-z_][A-Za-z0-9_]*):=([^}]+)\}')
FOR_LIT = re.compile(r'^\s*for\s+([A-Za-z_][A-Za-z0-9_]*)\s+in\s+([^;]+);\s*do\b')
COMPOSE = r'(?:docker[ -]compose|"?\$\{[A-Z_]*COMPOSE[A-Z_]*\[@\]\}"?)'
PFLAG = re.compile(COMPOSE + r'[^#]*?\s(?:-p|--project-name)[ =](\S+)')
ENV_PREFIX = re.compile(r'(?:^|[\s;(&|])COMPOSE_PROJECT_NAME=(\S+)\s+(?:[A-Za-z_]\w*=\S+\s+)*docker[ -]compose\b')
COMPOSE_CMD = re.compile(r'(?:^|[\s;(&|\'"])' + COMPOSE + r'\s')
CLAIM = re.compile(r'\be2e_claim\s+([^\s;)]+)')
SOURCE = re.compile(r'^(?:\.|source)\s+.*compose_project\.sh["\']?\s*$')
FUNC = re.compile(r'^\s*(?:function\s+)?([A-Za-z_][A-Za-z0-9_]*)\s*\(\)\s*\{')
TRAP = re.compile(r'^\s*trap\s+(.+?)\s+(?:EXIT|INT|TERM|HUP|ERR)\b')
NOT_A_COMMAND = re.compile(r'^(echo|printf|log|say|note|ok|bad|skip)\b')
PY_PROJECT = re.compile(r'(?:-p|--project-name)["\']?\s*[, =]\s*["\']([a-z0-9][a-z0-9_.-]*)["\']')
PER_WORKTREE = "e2e_project (per worktree)"

def unquote(v):
    v = v.strip()
    if len(v) >= 2 and v[0] == v[-1] and v[0] in "\"'":
        v = v[1:-1]
    return v

def classify(v):
    """One assigned value: ('lit', x), ('alias', VAR), ('wt',) or ('dyn',)."""
    v = unquote(v)
    if "e2e_project" in v:
        return ("wt",)
    m = VARREF.match(v)
    if m and not m.group(1).isdigit():
        return ("alias", m.group(1))
    m = re.match(r'^\$\{[A-Za-z_][A-Za-z0-9_]*:[-=](.*)\}$', v)
    if m:
        return classify(m.group(1))
    if LIT.match(v):
        return ("lit", v)
    return ("dyn",)

def resolve(var, vals, seen=None):
    """The fixed names a variable can hold: literals, and ('wt', VAR) for the
    variable that holds a per-worktree name. A run-unique value is none."""
    seen = set() if seen is None else seen
    if var in seen:
        return set()
    seen.add(var)
    out = set()
    for kind in vals.get(var, []):
        if kind[0] == "lit":
            out.add(kind[1])
        elif kind[0] == "alias":
            out |= resolve(kind[1], vals, seen)
        elif kind[0] == "wt":
            out.add(("wt", var))
    return out

def names_of(arg, vals):
    arg = unquote(arg)
    if LIT.match(arg):
        return {arg}
    m = VARREF.match(arg)
    if not m or m.group(1).isdigit():
        return set()
    return resolve(m.group(1), vals)

def functions(lines):
    out = {}
    for i, raw in enumerate(lines):
        f = FUNC.match(raw)
        if not f:
            continue
        depth, j = 0, i
        for j in range(i, len(lines)):
            depth += lines[j].count("{") - lines[j].count("}")
            if depth <= 0:
                break
        out[f.group(1)] = (i, j)
    return out

def scan(lines):
    vals = {}
    for raw in lines:
        if raw.strip().startswith("#"):
            continue
        m = ASSIGN.match(raw)
        if m:
            vals.setdefault(m.group(1), []).append(classify(m.group(2)))
        for cm in COLON_ASSIGN.finditer(raw):
            vals.setdefault(cm.group(1), []).append(classify(cm.group(2)))
        fm = FOR_LIT.match(raw)
        if fm:
            for tok in fm.group(2).split():
                vals.setdefault(fm.group(1), []).append(classify(tok))
    funcs = functions(lines)
    # Which positional argument of each function a compose -p acts on: read
    # directly ($N) or through a local (`local p="$1"; shift`, shifts counted),
    # and through calls of other such functions, to a fixpoint.
    compose_funcs, pos_funcs, locals_of = set(), {}, {}
    for fname, (a, b) in funcs.items():
        local_pos, shifted = {}, 0
        for raw in lines[a:b + 1]:
            if raw.strip().startswith("#"):
                continue
            for stmt in raw.split(";"):
                m = re.match(r'^\s*(?:local\s+)?([A-Za-z_][A-Za-z0-9_]*)="?\$\{?([0-9])\}?"?\s*$', stmt)
                if m:
                    local_pos[m.group(1)] = int(m.group(2)) + shifted
                sm = re.match(r'^\s*shift(?:\s+([0-9]+))?\s*$', stmt)
                if sm:
                    shifted += int(sm.group(1) or 1)
            if COMPOSE_CMD.search(" " + raw.strip()):
                compose_funcs.add(fname)
            for pm in PFLAG.finditer(raw):
                mm = VARREF.match(unquote(pm.group(1)))
                if mm:
                    v = mm.group(1)
                    if v.isdigit():
                        pos_funcs[fname] = int(v) + shifted
                    elif v in local_pos:
                        pos_funcs[fname] = local_pos[v]
        locals_of[fname] = local_pos
    changed = True
    while changed:
        changed = False
        for fname, (a, b) in funcs.items():
            if fname in pos_funcs:
                continue
            for raw in lines[a + 1:b + 1]:
                try:
                    words = shlex.split(raw.strip(), comments=True)
                except ValueError:
                    words = raw.split()
                while words and words[0] in ("if", "!", "then", "do", "&&", "||", "else"):
                    words = words[1:]
                if words and words[0] in pos_funcs and words[0] != fname:
                    n = pos_funcs[words[0]]
                    mm = VARREF.match(words[n]) if len(words) > n else None
                    if mm:
                        v = mm.group(1)
                        k = int(v) if v.isdigit() else locals_of[fname].get(v)
                        if k is not None:
                            pos_funcs[fname] = k
                            compose_funcs.add(fname)
                            changed = True
                            break
    named, claims = [], []
    first_compose, sourced = None, False
    for i, raw in enumerate(lines, 1):
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        if SOURCE.search(line):
            sourced = True
        if NOT_A_COMMAND.match(line):
            continue
        cm = CLAIM.search(line)
        if cm and not FUNC.match(raw):
            claims.append((i, names_of(cm.group(1), vals)))
        m = ASSIGN.match(raw)
        if m and m.group(1) in PROJECT_VARS:
            for n in resolve(m.group(1), vals):
                named.append((i, n))
        for pm in PFLAG.finditer(line):
            for n in names_of(pm.group(1), vals):
                named.append((i, n))
        for em in ENV_PREFIX.finditer(" " + line):
            for n in names_of(em.group(1), vals):
                named.append((i, n))
        uses = bool(COMPOSE_CMD.search(" " + line))
        tm = TRAP.match(raw)
        if tm:
            body = unquote(tm.group(1))
            if COMPOSE_CMD.search(" " + body) or any(re.search(r'(?:^|[\s;&|])' + re.escape(f) + r'\b', body) for f in compose_funcs):
                uses = True
        if not FUNC.match(raw):
            try:
                words = shlex.split(line, comments=True)
            except ValueError:
                words = line.split()
            while words and words[0] in ("if", "!", "then", "do", "&&", "||", "else"):
                words = words[1:]
            if words and words[0] in pos_funcs:
                n = pos_funcs[words[0]]
                if len(words) > n and LIT.match(words[n]):
                    named.append((i, words[n]))
                uses = True
        if uses and first_compose is None:
            first_compose = i
    if first_compose is not None and not any(isinstance(n, tuple) for _, n in named):
        for i, l in enumerate(lines, 1):
            if "e2e_project" in l and not l.lstrip().startswith("#"):
                named.append((i, PER_WORKTREE))
                break
    return named, first_compose, claims, sourced

def show(n):
    return f"per-worktree ${n[1]}" if isinstance(n, tuple) else n

offenders, claimed, scripts = [], 0, 0
py_named, sh_claims, helpers = {}, {}, set()
HELPER_REF = re.compile(r'(?<![A-Za-z0-9_.-])(scripts/[A-Za-z0-9_./-]+\.sh)\b')

def check(path, relp):
    """Check one shell script; True when it names a fixed project."""
    global claimed
    named, first_compose, claims, sourced = scan(open(path, errors="replace").read().splitlines())
    if not named or first_compose is None:
        return False
    before = set()
    for ln, ns in claims:
        if ln < first_compose:
            before |= ns
    sh_claims.setdefault(os.path.dirname(path), set()).update(n for _, ns in claims for n in ns)
    any_before = any(ln < first_compose for ln, _ in claims)
    unclaimed = [(ln, n) for ln, n in named if (not any_before if n == PER_WORKTREE else n not in before)]
    if sourced and not unclaimed:
        claimed += 1
        return True
    ln, n = (unclaimed or named)[0]
    if not sourced:
        why = "does not source runtime-e2e/lib/compose_project.sh"
    elif not claims:
        why = "never calls e2e_claim"
    elif not any_before:
        why = f"calls e2e_claim at line {claims[0][0]}, after its first compose use at line {first_compose}"
    else:
        why = f"does not claim it before its first compose use at line {first_compose} (claimed: {', '.join(sorted(show(x) for x in before)) or 'nothing'})"
    offenders.append(f"{relp}:{ln}: names compose project '{show(n)}' and {why}")
    return True


for dirpath, _, files in os.walk(os.path.join(root, "runtime-e2e")):
    rel = os.path.relpath(dirpath, root)
    if rel.split(os.sep)[:2] == ["runtime-e2e", "lib"]:
        continue
    for f in sorted(files):
        path = os.path.join(dirpath, f)
        relp = os.path.relpath(path, root)
        if f.endswith(".py"):
            for i, l in enumerate(open(path, errors="replace").read().splitlines(), 1):
                if "compose" in l and not l.lstrip().startswith("#"):
                    for m in PY_PROJECT.finditer(l):
                        py_named.setdefault(dirpath, []).append((relp, i, m.group(1)))
            continue
        if not f.endswith((".sh", ".bash")):
            continue
        for ref in HELPER_REF.findall(open(path, errors="replace").read()):
            helpers.add(ref)
        if check(path, relp):
            scripts += 1

# A HELPER A SUITE RUNS (scripts/*.sh) is checked like a suite (#4810 R3 round
# 2): it can name and tear down a fixed project from its own process.
for ref in sorted(helpers):
    path = os.path.join(root, ref)
    if os.path.isfile(path) and check(path, ref):
        scripts += 1

# A Python helper cannot claim (the claim is the shell's): a literal project it
# runs compose on must be one a shell script of its suite claims.
for d, items in py_named.items():
    for relp, ln, n in items:
        scripts += 1
        if n in sh_claims.get(d, set()):
            claimed += 1
        else:
            offenders.append(f"{relp}:{ln}: runs compose on project '{n}', which no shell script of its suite claims")

print(f"  scripts naming a fixed compose project: {scripts}; claimed before use: {claimed}")
ok = True
if scripts < floor:
    print(f"  FAIL: found only {scripts} script(s) naming a fixed project; the floor is {floor}. The scan has stopped seeing them, which is not the same as there being none.")
    ok = False
for o in offenders:
    print(f"  FAIL: {o}")
if offenders:
    ok = False
    print(f"\n  {len(offenders)} script(s) can share a compose project with another run. Source runtime-e2e/lib/compose_project.sh and call\n"
          f"  e2e_claim on every name its compose commands use, before anything is written, started or trapped (#4789).")
else:
    print("  PASS: every script that names a fixed compose project claims it before its first compose use")
print(f"\n  passed: {0 if offenders or not ok else 1}   failed: {len(offenders) + (0 if scripts >= floor else 1)}")
sys.exit(0 if ok else 1)
PY
