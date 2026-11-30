#!/usr/bin/env python3
"""Census of what a workflow leaves in Actions storage (#4782).

Two rules, read from every workflow and composite action with a YAML parser:

  1. Every step that uses docker/build-push-action or docker/bake-action runs
     with DOCKER_BUILD_RECORD_UPLOAD set to false, from the step's own env, its
     job's env or the workflow's env (for a composite action: the step's env or
     the action file's own top-level env is not a thing, so the step's env).
     Those actions upload a build-record artifact for every build by default,
     and nothing reads them: on 2026-11-28 they were 6,294 of 6,566 stored
     artifacts on this repository.

  2. Every step that uses actions/upload-artifact sets `with.retention-days` to
     a literal integer from 1 to 7, or to a larger literal with a reason written
     in a `# retention:` comment on the same line or the line above it.

A missing parser, an unreadable file or a tree with no subject fails: a census
that read nothing has verified nothing.

Usage: actions_storage_census.py <repo-root>
Exit 0 clean, 1 with one line per offence.
"""
import os
import re
import sys

try:
    import yaml
except ImportError:  # pragma: no cover - the guard must not pass without a parser
    print("FAIL: PyYAML is not installed; the census cannot read a workflow")
    sys.exit(1)

DOCKER_ACTIONS = ("docker/build-push-action", "docker/bake-action")
UPLOAD_ACTION = "actions/upload-artifact"
MAX_DEFAULT_RETENTION = 7


def action_name(uses):
    if not isinstance(uses, str):
        return ""
    return uses.split("@", 1)[0].strip()


def is_false(value):
    if value is False:
        return True
    return isinstance(value, str) and value.strip().lower() == "false"


def env_of(node):
    env = node.get("env") if isinstance(node, dict) else None
    return env if isinstance(env, dict) else {}


def find_line(lines, start, pattern):
    """First line index at or after `start` matching `pattern`, or -1."""
    rx = re.compile(pattern)
    for i in range(max(start, 0), len(lines)):
        if rx.search(lines[i]):
            return i
    return -1


def retention_reason(lines, step_line):
    """A `# retention:` comment on the retention-days line or the line above."""
    idx = find_line(lines, step_line, r"^\s*retention-days\s*:")
    if idx < 0:
        return False
    for j in (idx, idx - 1):
        if j >= 0 and re.search(r"#\s*retention\s*:\s*\S", lines[j]):
            return True
    return False


def steps_with_lines(doc_steps, lines, cursor):
    """Yield (step, line_index) pairs; the line is where the step's uses: sits."""
    for step in doc_steps or []:
        if not isinstance(step, dict):
            continue
        uses = step.get("uses")
        line = -1
        if isinstance(uses, str):
            line = find_line(lines, cursor, r"uses\s*:\s*['\"]?" + re.escape(uses))
            if line >= 0:
                cursor = line + 1
        yield step, line


def check_file(path, rel, offences, counts):
    try:
        with open(path, encoding="utf-8") as fh:
            text = fh.read()
        doc = yaml.safe_load(text)
    except Exception as exc:  # noqa: BLE001 - any read failure is a red census
        offences.append(f"{rel}: cannot be read as YAML ({exc})")
        return
    if not isinstance(doc, dict):
        return
    lines = text.splitlines()
    counts["files"] += 1

    jobs = []
    if isinstance(doc.get("jobs"), dict):
        wf_env = env_of(doc)
        for job_id, job in doc["jobs"].items():
            if isinstance(job, dict):
                jobs.append((str(job_id), job.get("steps"), [env_of(job), wf_env]))
    runs = doc.get("runs")
    if isinstance(runs, dict) and isinstance(runs.get("steps"), list):
        jobs.append(("(composite)", runs.get("steps"), []))

    cursor = 0
    for job_id, steps, outer_envs in jobs:
        if not isinstance(steps, list):
            continue
        for step, line in steps_with_lines(steps, lines, cursor):
            if line >= 0:
                cursor = line + 1
            name = action_name(step.get("uses"))
            where = f"{rel}:{line + 1 if line >= 0 else '?'} (job {job_id})"
            if name in DOCKER_ACTIONS:
                counts["docker_steps"] += 1
                scopes = [env_of(step)] + outer_envs
                value = None
                for env in scopes:
                    if "DOCKER_BUILD_RECORD_UPLOAD" in env:
                        value = env["DOCKER_BUILD_RECORD_UPLOAD"]
                        break
                if not is_false(value):
                    offences.append(
                        f"{where}: {name} runs without DOCKER_BUILD_RECORD_UPLOAD: false "
                        f"in its step, job or workflow env (found {value!r})"
                    )
            elif name == UPLOAD_ACTION:
                counts["upload_steps"] += 1
                with_ = step.get("with") if isinstance(step.get("with"), dict) else {}
                days = with_.get("retention-days")
                if days is None:
                    offences.append(f"{where}: {UPLOAD_ACTION} has no retention-days")
                    continue
                try:
                    n = int(str(days).strip())
                except ValueError:
                    offences.append(
                        f"{where}: {UPLOAD_ACTION} retention-days {days!r} is not a literal integer"
                    )
                    continue
                if n < 1:
                    offences.append(f"{where}: {UPLOAD_ACTION} retention-days {n} is below 1")
                elif n > MAX_DEFAULT_RETENTION and not retention_reason(lines, line):
                    offences.append(
                        f"{where}: {UPLOAD_ACTION} retention-days {n} exceeds "
                        f"{MAX_DEFAULT_RETENTION} with no '# retention: <reason>' comment"
                    )


def main(argv):
    if len(argv) != 2:
        print("usage: actions_storage_census.py <repo-root>")
        return 2
    root = argv[1]
    offences, counts = [], {"files": 0, "docker_steps": 0, "upload_steps": 0}
    targets = []
    wf_dir = os.path.join(root, ".github", "workflows")
    if os.path.isdir(wf_dir):
        for fn in sorted(os.listdir(wf_dir)):
            if fn.endswith((".yml", ".yaml")):
                targets.append(os.path.join(wf_dir, fn))
    act_dir = os.path.join(root, ".github", "actions")
    for dirpath, _dirs, files in os.walk(act_dir):
        for fn in sorted(files):
            if fn in ("action.yml", "action.yaml"):
                targets.append(os.path.join(dirpath, fn))
    for path in targets:
        check_file(path, os.path.relpath(path, root), offences, counts)

    print(
        f"census: {counts['files']} files, {counts['docker_steps']} docker build steps, "
        f"{counts['upload_steps']} upload-artifact steps"
    )
    if counts["files"] == 0 or counts["upload_steps"] == 0 or counts["docker_steps"] == 0:
        print("FAIL: the census found no subject; it cannot vacuously pass")
        return 1
    for o in offences:
        print(f"FAIL: {o}")
    return 1 if offences else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
