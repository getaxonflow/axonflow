"""Policy tests for infrastructure/cloudformation/release-image-copier.yaml.

The release image copies (release ECR -> the AWS Marketplace registry, and release ECR -> GHCR)
run in-region in their own CodeBuild project, so no layer crosses an operator's network. These
tests hold the properties the reviewed design promises:

* the project has NO source (no checkout, no CodeConnection: enterprise #5193) and verifies
  every script and input by sha256 before running anything;
* skopeo comes from its upstream image pinned by digest;
* the role can upload and tag images in exactly the two registries, write-once (it can never
  delete an image or change a repository), reads one secret only when the ghcr job is enabled,
  and carries an explicit deny on every other path, a NotAction backstop equal to the allow
  list, and a permissions boundary that grants nothing more;
* only that role writes run outputs, and nobody deletes them.

Each property also has a planted mutation that must be reported, so a check that silently
stops checking fails here.

Needs PyYAML (macOS: run with /usr/bin/python3, which has it):
    /usr/bin/python3 .github/scripts/test_release_image_copier_infrastructure.py
"""

from __future__ import annotations

import copy
import hashlib
import json
import pathlib
import re
import unittest

import yaml

ROOT = pathlib.Path(__file__).resolve().parents[2]
TEMPLATE = ROOT / "infrastructure/cloudformation/release-image-copier.yaml"

IMAGE = "aws/codebuild/standard:7.0-26.10.28"
SKOPEO = "quay.io/skopeo/stable@sha256:2d55d2055726ea4646bf53793e6d9faf13ad59e50202c91b20b89649c5d8ac94"
RELEASE_REPOS = "arn:${AWS::Partition}:ecr:${AWS::Region}:${AWS::AccountId}:repository/axonflow-*"
MP_REPOS = "arn:${AWS::Partition}:ecr:${AWS::Region}:${MarketplaceRegistryId}:repository/axonflow/axonflow-*"
BUCKET = "arn:${AWS::Partition}:s3:::axonflow-release-copier-${AWS::AccountId}-${AWS::Region}"
ALLOWED_ACTIONS = {
    "sts:GetCallerIdentity", "ecr:GetAuthorizationToken", "ecr:BatchCheckLayerAvailability",
    "ecr:BatchGetImage", "ecr:CompleteLayerUpload", "ecr:DescribeImages", "ecr:DescribeRepositories",
    "ecr:GetDownloadUrlForLayer", "ecr:InitiateLayerUpload", "ecr:PutImage", "ecr:UploadLayerPart",
    "s3:GetObject", "s3:PutObject", "secretsmanager:GetSecretValue", "kms:Decrypt",
    "logs:CreateLogGroup", "logs:CreateLogStream", "logs:PutLogEvents",
}
SCRIPT_CHECK = 'echo "$SCRIPT_SHA256  $W/copy.sh" | sha256sum -c - || { echo "REFUSED: script sha256 mismatch"; exit 1; }'
TSV_CHECK = 'echo "$TSV_SHA256  $W/images.tsv" | sha256sum -c - || { echo "REFUSED: TSV sha256 mismatch"; exit 1; }'
GHCR_SECRET_PATTERN = "arn:${AWS::Partition}:secretsmanager:${AWS::Region}:${AWS::AccountId}:secret:axonflow/release/ghcr-write-token-*"
DECRYPT_CONDITION = {"StringEquals": {
    "kms:ViaService": {"Fn::Sub": "secretsmanager.${AWS::Region}.amazonaws.com"},
    "kms:EncryptionContext:SecretARN": {"Fn::Ref": "GhcrTokenSecretArn"},
}}
UPLOAD = {"ecr:CompleteLayerUpload", "ecr:InitiateLayerUpload", "ecr:UploadLayerPart"}
TRUST_CONDITION = {
    "StringEquals": {"aws:SourceAccount": {"Fn::Ref": "AWS::AccountId"}},
    "ArnEquals": {"aws:SourceArn": {"Fn::Sub": "arn:${AWS::Partition}:codebuild:${AWS::Region}:${AWS::AccountId}:project/axonflow-release-image-copier"}},
}
MUST_DENY = {
    "ecr:BatchDeleteImage", "ecr:DeleteRepository", "ecr:SetRepositoryPolicy", "ecr:DeleteRepositoryPolicy",
    "ecr:PutLifecyclePolicy", "ecr:PutImageTagMutability", "ecr:CreateRepository", "ecr:PutRegistryPolicy",
    "codebuild:StartBuild", "codebuild:UpdateProject", "codeconnections:*", "codestar-connections:*",
    "iam:*", "cloudformation:*", "kms:Encrypt", "kms:GenerateDataKey", "kms:Sign", "kms:CreateGrant",
    "kms:PutKeyPolicy", "kms:ReEncryptFrom", "kms:ScheduleKeyDeletion", "states:*", "sts:AssumeRole", "s3:Delete*",
}


class CfnLoader(yaml.SafeLoader):
    pass


def _tag(loader: CfnLoader, suffix: str, node: yaml.Node) -> object:
    if isinstance(node, yaml.ScalarNode):
        return {"Fn::" + suffix: loader.construct_scalar(node)}
    if isinstance(node, yaml.SequenceNode):
        return {"Fn::" + suffix: loader.construct_sequence(node)}
    return {"Fn::" + suffix: loader.construct_mapping(node)}


CfnLoader.add_multi_constructor("!", _tag)


def load_template() -> dict:
    return yaml.load(TEMPLATE.read_text(encoding="utf-8"), Loader=CfnLoader)


def _list(value: object) -> list:
    return value if isinstance(value, list) else [value]


def _text(value: object) -> str:
    if isinstance(value, dict) and len(value) == 1:
        return str(next(iter(value.values())))
    return str(value)


def _statements(policy_statements: list) -> list[tuple[dict, str | None]]:
    """Flatten the role's statements; an !If [Cond, stmt, NoValue] yields (stmt, Cond)."""
    out = []
    for s in policy_statements:
        if isinstance(s, dict) and "Fn::If" in s:
            cond, yes, _no = s["Fn::If"]
            out.append((yes, cond))
        else:
            out.append((s, None))
    return out


OPENERS = re.compile(r"^(if|while|until|for|case|select)\b|[{(]\s*$|\b(then|do)\s*$")
CLOSERS = re.compile(r"^(fi|done|esac)\b|^\}\s*$|^\)\s*$")
# Anything that could make a check compare a file with its own hash, or stop a check from
# being fatal: reassigning the expected hash, shadowing a command or builtin, or aliases.
HASH_ASSIGN = re.compile(r"(?<![A-Za-z0-9_])(SCRIPT_SHA256|TSV_SHA256)\s*\+?=|"
                         r"\b(read|export|declare|local|typeset|readonly|unset)\b[^\n]*\b(SCRIPT_SHA256|TSV_SHA256)\b|"
                         r"printf\s+-v\s+(SCRIPT_SHA256|TSV_SHA256)\b")
SHADOWING = re.compile(r"^\s*(function\s+[A-Za-z_]|[A-Za-z_][A-Za-z0-9_.:-]*\s*\(\s*\)|alias\s|enable\s|"
                       r"shopt\s+-s\s+expand_aliases|set\s+\+[a-z]*e|trap\s)")

# Indirection that can run or redefine anything without naming it: eval, sourcing, hashed paths,
# and environment hooks. Searched anywhere on a line.
INDIRECTION = re.compile(r"\beval\b|(^|[;&|(]\s*)(source|\.)\s+\S|\bhash\s+-|\bBASH_ENV\b|\bENV=|"
                         r"\bcommand_not_found_handle\b|\bBASH_FUNC_")
PATH_ASSIGN = re.compile(r"\bPATH\s*\+?=")
SHIM_TARGET = re.compile(r"\$W/bin/([^\s\"']+)")
BUILD_PATH_LINE = 'W=/codebuild/output/job; test -f "$W/verified"; export PATH="$W/bin:$PATH"'


def _lines(block: str) -> list[str]:
    return block.split("\n")


def _top_level(lines: list[str], idx: int, base_indent: int, start: int = 0) -> bool:
    """True when lines[idx] sits at base_indent with no open if/while/for/case/{/( before it
    (counted from start), and the previous code line does not continue into it."""
    if len(lines[idx]) - len(lines[idx].lstrip()) != base_indent:
        return False
    depth = 0
    for line in lines[start:idx]:
        code = line.strip()
        if not code or code.startswith("#"):
            continue
        if CLOSERS.match(code):
            depth -= 1
        if OPENERS.search(code) and not re.search(r"\b(fi|done|esac)\s*;?\s*$", code):
            depth += 1
    prev = next((l.strip() for l in reversed(lines[start:idx]) if l.strip() and not l.strip().startswith("#")), "")
    return depth == 0 and not re.search(r"(&&|\|\||\||\\)$", prev)


def integrity_violations(bs: str) -> list[str]:
    """The two sha256 checks must be whole, top-level, fatal lines that nothing can bypass."""
    out: list[str] = []
    try:
        phases = yaml.safe_load(bs)["phases"]
        pre = phases["pre_build"]["commands"][0]
        build = "\n".join(phases["build"]["commands"])
    except Exception:  # noqa: BLE001 - a buildspec that does not parse is itself a violation
        return ["the buildspec does not parse"]
    lines = _lines(pre)
    script = [i for i, l in enumerate(lines) if l.strip() == SCRIPT_CHECK]
    tsv = [i for i, l in enumerate(lines) if l.strip() == TSV_CHECK]
    if len(script) != 1 or len(tsv) != 1:
        out.append("each sha256 check must appear exactly once, as a whole line, in pre_build")
        return out
    if sum("sha256sum" in l for l in lines) != 2 or "sha256sum" in build:
        out.append("the buildspec has a sha256sum use other than the two fatal checks")
    base = len(lines[0]) - len(lines[0].lstrip())
    if not _top_level(lines, script[0], base):
        out.append("the script sha256 check is not a top-level pre_build line")
    branch = [i for i, l in enumerate(lines) if l.strip() == "mp-*)"]
    if len(branch) != 1 or not (branch[0] < tsv[0]):
        out.append("the TSV sha256 check is not inside the mp-*) branch")
    else:
        body_indent = len(lines[branch[0] + 1]) - len(lines[branch[0] + 1].lstrip())
        end = next((i for i in range(branch[0] + 1, len(lines)) if lines[i].strip() == ";;"), len(lines))
        if not (tsv[0] < end and _top_level(lines, tsv[0], body_indent, branch[0] + 1)):
            out.append("the TSV sha256 check is not a direct line of the mp-*) branch")
    for name, block in (("pre_build", pre), ("build", build)):
        for l in _lines(block):
            code = l.strip()
            if HASH_ASSIGN.search(code):
                out.append(f"{name} assigns an expected hash: {code[:80]}")
            if SHADOWING.match(code):
                out.append(f"{name} defines a function, alias or shell override: {code[:80]}")
            if INDIRECTION.search(code):
                out.append(f"{name} uses eval, sourcing, hash or an environment hook: {code[:80]}")
            if PATH_ASSIGN.search(code) and not (name == "build" and code == BUILD_PATH_LINE):
                out.append(f"{name} changes PATH outside the one build-phase line: {code[:80]}")
            for target in SHIM_TARGET.findall(code):
                if target not in ("skopeo", "gh"):
                    out.append(f"{name} writes or names a $W/bin entry other than skopeo and gh: {target}")
    out.extend(_control_flow_violations(lines, script[0], tsv[0], base))
    return out


MARKER = 'touch "$W/verified"'
COPY_LINES = {  # the only pre_build lines that may name the downloaded script: fetch, check, chmod
    'aws s3 cp "s3://$COPIER_BUCKET/scripts/$SCRIPT_SHA256" "$W/copy.sh" --only-show-errors',
    'echo "$SCRIPT_SHA256  $W/copy.sh" | sha256sum -c - || { echo "REFUSED: script sha256 mismatch"; exit 1; }',
    'chmod 0555 "$W/copy.sh"',
}
LEADING_STRING = re.compile(r"^'[^']*'")  # a shim line: one single-quoted printf argument
EARLY_END = re.compile(r"\bexec\b|\breturn\b|\bexit\b(?!\s+1\s*;?\s*\}?\s*$|\s+1\s*;)")


def _balanced(code: str) -> bool:
    """Both quote kinds pair up on the line (outside the other kind), so no line opens a string
    that swallows the lines after it."""
    single = double = False
    i = 0
    while i < len(code):
        c = code[i]
        if c == "\\" and not single:
            i += 2
            continue
        if c == "'" and not double:
            single = not single
        elif c == '"' and not single:
            double = not double
        i += 1
    return not single and not double


def _control_flow_violations(lines: list[str], script: int, tsv: int, base: int) -> list[str]:
    """Nothing in pre_build may end it early, swallow a check into a string or heredoc, write the
    verified marker anywhere but last, or run the script before its check."""
    out: list[str] = []
    code = [(i, l.strip()) for i, l in enumerate(lines) if l.strip() and not l.strip().startswith("#")]
    marks = [i for i, c in code if MARKER in c]
    if len(marks) != 1 or code[-1][1] != MARKER or not (marks[0] > script and marks[0] > tsv) \
            or not _top_level(lines, marks[0], base):
        out.append('touch "$W/verified" is not the single, top-level, last pre_build line after both checks')
    for i, c in code:
        bare = LEADING_STRING.sub("", c)
        if EARLY_END.search(bare):
            out.append(f"pre_build has an exit other than exit 1, or an exec or return: {c[:80]}")
        if "<<" in c:
            out.append(f"pre_build has a heredoc: {c[:80]}")
        if not _balanced(c):
            out.append(f"a pre_build line does not balance its quotes: {c[:80]}")
        if "$W/copy.sh" in c and c not in COPY_LINES:
            out.append(f"pre_build names the script outside fetch, check and chmod: {c[:80]}")
    return out


def violations(t: dict) -> list[str]:
    """Every broken property of the template; empty means the reviewed design holds."""
    out: list[str] = []
    res = t.get("Resources", {})
    projects = [r for r in res.values() if r.get("Type") == "AWS::CodeBuild::Project"]
    if len(projects) != 1:
        return [f"expected exactly one CodeBuild project, found {len(projects)}"]
    p = projects[0]["Properties"]
    src = p.get("Source", {})
    if src.get("Type") != "NO_SOURCE" or "Location" in src or "Auth" in src:
        out.append("project source is not NO_SOURCE (no location, no auth)")
    if "SecondarySources" in p or "FileSystemLocations" in p or "VpcConfig" in p:
        out.append("project has secondary sources, file systems or a VPC")
    bs = str(src.get("BuildSpec", ""))
    out.extend(integrity_violations(bs))
    try:
        phases = yaml.safe_load(bs)["phases"]
        starts = {ph: phases[ph]["commands"][0].split("\n", 1)[0].strip() for ph in ("pre_build", "build")}
    except Exception:  # noqa: BLE001 - a buildspec that does not parse is itself a violation
        starts = {}
    if starts != {"pre_build": "set -euo pipefail", "build": "set -euo pipefail"}:
        out.append("pre_build and build do not each start with set -euo pipefail")
    if 'test -f "$W/verified"' not in bs:
        out.append("the build phase does not require the pre_build verification marker")
    if bs.count(SKOPEO) != 2 or re.search(r"quay\.io/skopeo/stable(?!@sha256:)", bs):
        out.append("skopeo is not the digest-pinned upstream image")
    if "CODEBUILD_SRC_DIR" in bs or "git clone" in bs:
        out.append("the buildspec reads a source checkout")
    if 'REFUSED: the ghcr job is disabled' not in bs:
        out.append("the ghcr job does not refuse without a token secret")
    env = p.get("Environment", {})
    if env.get("Image") != IMAGE or env.get("ImagePullCredentialsType") != "CODEBUILD":
        out.append("image or image pull credentials are not the pinned ones")
    names = sorted(v.get("Name") for v in env.get("EnvironmentVariables", []))
    if names != ["COPIER_BUCKET", "GHCR_TOKEN_SECRET_ARN"] or any(v.get("Type") != "PLAINTEXT" for v in env.get("EnvironmentVariables", [])):
        out.append("project environment variables are not exactly COPIER_BUCKET and GHCR_TOKEN_SECRET_ARN (PLAINTEXT)")
    if p.get("Cache") != {"Type": "NO_CACHE"}:
        out.append("project cache is not exactly NO_CACHE")
    if p.get("Artifacts", {}).get("Type") != "NO_ARTIFACTS":
        out.append("project has artifacts")
    if p.get("ConcurrentBuildLimit") != 1 or not (0 < int(p.get("TimeoutInMinutes", 0)) <= 60):
        out.append("concurrency is not 1 or the timeout is not at most 60 minutes")

    role = res.get("CopierRole", {}).get("Properties", {})
    if role.get("PermissionsBoundary") != {"Fn::Ref": "CopierBoundary"}:
        out.append("role has no permissions boundary")
    if role.get("ManagedPolicyArns"):
        out.append("role has attached managed policies")
    trust = _list(role.get("AssumeRolePolicyDocument", {}).get("Statement", []))
    if len(trust) != 1 or trust[0].get("Principal") != {"Service": "codebuild.amazonaws.com"} \
            or trust[0].get("Condition") != TRUST_CONDITION:
        out.append("role trust is not codebuild.amazonaws.com bound to exactly this project and account")
    stmts = _statements([s for pol in role.get("Policies", []) for s in _list(pol["PolicyDocument"]["Statement"])])
    allows = [(s, c) for s, c in stmts if s.get("Effect") == "Allow"]
    denies = [s for s, c in stmts if s.get("Effect") == "Deny"]
    if any(c for s, c in stmts if s.get("Effect") == "Deny"):
        out.append("a deny is conditional on a template condition")
    allowed = {a for s, _ in allows for a in _list(s.get("Action", []))}
    if allowed != ALLOWED_ACTIONS:
        out.append(f"role allow list differs: +{sorted(allowed - ALLOWED_ACTIONS)} -{sorted(ALLOWED_ACTIONS - allowed)}")
    if any("*" in a for a in allowed) or any("NotAction" in s or "NotResource" in s for s, _ in allows):
        out.append("role allows a wildcard action, a NotAction or a NotResource")
    for s, cond in allows:
        acts = set(_list(s.get("Action", [])))
        arns = {_text(r) for r in _list(s.get("Resource", []))}
        if acts & UPLOAD and arns != {MP_REPOS}:
            out.append("layer uploads are allowed outside the Marketplace repositories")
        if "ecr:PutImage" in acts and not (arns == {MP_REPOS} or (arns == {RELEASE_REPOS} and cond == "GhcrEnabled")):
            out.append("ecr:PutImage is allowed outside the Marketplace repositories, or on the release repositories without the ghcr job")
        if "secretsmanager:GetSecretValue" in acts and (cond != "GhcrEnabled" or s.get("Resource") != {"Fn::Ref": "GhcrTokenSecretArn"}):
            out.append("the secret read is not exactly the GHCR token under the GhcrEnabled condition")
        if "s3:PutObject" in acts and arns != {f"{BUCKET}/runs/*"}:
            out.append("s3:PutObject is allowed outside runs/")
        if "s3:GetObject" in acts and arns != {f"{BUCKET}/scripts/*", f"{BUCKET}/inputs/*"}:
            out.append("s3:GetObject is allowed outside scripts/ and inputs/")
        if "kms:Decrypt" in acts and (
            acts != {"kms:Decrypt"} or cond != "GhcrEnabled" or s.get("Resource") != "*"
            or s.get("Condition") != DECRYPT_CONDITION
        ):
            out.append("kms:Decrypt is not exactly Secrets Manager decrypting the GHCR token under GhcrEnabled")
        if s.get("Resource") == "*" and acts - {"sts:GetCallerIdentity", "ecr:GetAuthorizationToken", "kms:Decrypt"}:
            out.append("an allow on Resource * beyond the two unscopable calls")
    denied = {a for s in denies for a in _list(s.get("Action", []))}
    missing = sorted(MUST_DENY - denied)
    if missing:
        out.append(f"explicit deny missing for {missing}")
    rel_upload = [s for s in denies if set(_list(s.get("Action", []))) >= UPLOAD
                  and _text(s.get("Resource")) == "arn:${AWS::Partition}:ecr:${AWS::Region}:${AWS::AccountId}:repository/*"]
    if len(rel_upload) != 1:
        out.append("no deny of layer uploads to the release registry")
    outside = [s for s in denies if "NotResource" in s and "ecr:PutImage" in _list(s.get("Action", []))]
    if len(outside) != 1 or {_text(r) for r in _list(outside[0]["NotResource"])} != {RELEASE_REPOS, MP_REPOS}:
        out.append("no deny of image writes outside the two registries")
    via = [s for s in denies if _list(s.get("Action")) == ["kms:Decrypt"]
           and s.get("Condition") == {"StringNotEquals": {"kms:ViaService": {"Fn::Sub": "secretsmanager.${AWS::Region}.amazonaws.com"}}}]
    other = [s for s in denies if _list(s.get("Action")) == ["kms:Decrypt"]
             and s.get("Condition") == {"StringNotLike": {"kms:EncryptionContext:SecretARN": {"Fn::Sub": GHCR_SECRET_PATTERN}}}]
    if len(via) != 1 or len(other) != 1:
        out.append("kms:Decrypt is not denied outside Secrets Manager and for every other secret")
    backstop = [s for s in denies if "NotAction" in s]
    if len(backstop) != 1 or set(_list(backstop[0]["NotAction"])) != ALLOWED_ACTIONS or backstop[0].get("Resource") != "*":
        out.append("the NotAction backstop is not exactly the allow list on *")

    bound = res.get("CopierBoundary", {}).get("Properties", {}).get("PolicyDocument", {})
    b_allowed = {a for s in _list(bound.get("Statement", [])) if s.get("Effect") == "Allow" for a in _list(s.get("Action", []))}
    if b_allowed != ALLOWED_ACTIONS:
        out.append("the permissions boundary does not equal the allow list")

    bp = res.get("CopierBucketPolicy", {}).get("Properties", {}).get("PolicyDocument", {})
    bps = {s.get("Sid"): s for s in _list(bp.get("Statement", []))}
    w = bps.get("OnlyTheCopierRoleWritesRuns", {})
    if w.get("Effect") != "Deny" or "s3:PutObject" not in _list(w.get("Action", [])) \
            or w.get("Condition") != {"ArnNotEquals": {"aws:PrincipalArn": {"Fn::GetAtt": "CopierRole.Arn"}}}:
        out.append("the bucket does not deny run writes by anyone but the role")
    d = bps.get("NobodyDeletesRunOutputs", {})
    if d.get("Effect") != "Deny" or "Condition" in d or "s3:DeleteObjectVersion" not in _list(d.get("Action", [])):
        out.append("the bucket does not deny every run-output deletion")
    if "DenyInsecureTransport" not in bps:
        out.append("the bucket does not deny insecure transport")
    cb = res.get("CopierBucket", {}).get("Properties", {})
    if cb.get("VersioningConfiguration", {}).get("Status") != "Enabled":
        out.append("the copier bucket is not versioned")
    if not all(cb.get("PublicAccessBlockConfiguration", {}).get(k) is True for k in
               ("BlockPublicAcls", "BlockPublicPolicy", "IgnorePublicAcls", "RestrictPublicBuckets")):
        out.append("the copier bucket does not block all public access")
    return out


def _bs_edit(t: dict, fn) -> None:
    src = t["Resources"]["CopierProject"]["Properties"]["Source"]
    src["BuildSpec"] = fn(src["BuildSpec"])


def _insert_before(bs: str, stripped: str, new_lines: list[str]) -> str:
    """Insert lines before the one whose strip() == stripped, at that line's indentation."""
    lines = bs.split("\n")
    i = next(i for i, l in enumerate(lines) if l.strip() == stripped)
    ind = lines[i][: len(lines[i]) - len(lines[i].lstrip())]
    return "\n".join(lines[:i] + [ind + n for n in new_lines] + lines[i:])


def _wrap(bs: str, stripped: str, before: str, after: str) -> str:
    lines = bs.split("\n")
    i = next(i for i, l in enumerate(lines) if l.strip() == stripped)
    ind = lines[i][: len(lines[i]) - len(lines[i].lstrip())]
    return "\n".join(lines[:i] + [ind + before, lines[i], ind + after] + lines[i + 1:])


def _digest(t: dict) -> str:
    return hashlib.sha256(json.dumps(t, sort_keys=True, default=str).encode()).hexdigest()


def _role_statements(t: dict) -> list:
    return t["Resources"]["CopierRole"]["Properties"]["Policies"][0]["PolicyDocument"]["Statement"]


def _statement(t: dict, sid: str) -> dict:
    for s in _role_statements(t):
        inner = s["Fn::If"][1] if isinstance(s, dict) and "Fn::If" in s else s
        if inner.get("Sid") == sid:
            return inner
    raise KeyError(sid)


class ReleaseImageCopierTemplateTest(unittest.TestCase):
    def test_reviewed_design_holds(self) -> None:
        self.assertEqual(violations(load_template()), [])

    def test_every_planted_weakening_is_reported(self) -> None:
        proj = lambda t: t["Resources"]["CopierProject"]["Properties"]  # noqa: E731
        bucket_stmt = lambda t, sid: next(s for s in t["Resources"]["CopierBucketPolicy"]["Properties"]["PolicyDocument"]["Statement"] if s.get("Sid") == sid)  # noqa: E731

        def m_source(t): proj(t)["Source"] = {"Type": "GITHUB", "Location": "https://github.com/x/y", "BuildSpec": "x"}
        def m_no_script_check(t): proj(t)["Source"]["BuildSpec"] = proj(t)["Source"]["BuildSpec"].replace('echo "$SCRIPT_SHA256  $W/copy.sh" | sha256sum -c -', "true")
        def m_no_tsv_check(t): proj(t)["Source"]["BuildSpec"] = proj(t)["Source"]["BuildSpec"].replace('echo "$TSV_SHA256  $W/images.tsv" | sha256sum -c -', "true")
        def m_script_check_nonfatal(t): proj(t)["Source"]["BuildSpec"] = proj(t)["Source"]["BuildSpec"].replace(SCRIPT_CHECK, 'echo "$SCRIPT_SHA256  $W/copy.sh" | sha256sum -c - || true')
        def m_tsv_check_nonfatal(t): proj(t)["Source"]["BuildSpec"] = proj(t)["Source"]["BuildSpec"].replace(TSV_CHECK, 'echo "$TSV_SHA256  $W/images.tsv" | sha256sum -c - || true')
        def m_script_check_bare(t): proj(t)["Source"]["BuildSpec"] = proj(t)["Source"]["BuildSpec"].replace(SCRIPT_CHECK, 'echo "$SCRIPT_SHA256  $W/copy.sh" | sha256sum -c - || echo mismatch')
        def m_no_errexit(t):
            def f(bs):
                i = bs.index("set -euo pipefail", bs.index("pre_build:"))
                return bs[:i] + "set -uo pipefail" + bs[i + len("set -euo pipefail"):]
            _bs_edit(t, f)
        # R3 plants (#5218): each must be reported.
        S_DL = 'aws s3 cp "s3://$COPIER_BUCKET/scripts/$SCRIPT_SHA256" "$W/copy.sh" --only-show-errors'
        T_DL = 'aws s3 cp "s3://$COPIER_BUCKET/inputs/$TSV_SHA256.tsv" "$W/images.tsv" --only-show-errors'
        def p1_script_self_hash(t): _bs_edit(t, lambda bs: _insert_before(bs, SCRIPT_CHECK, ['SCRIPT_SHA256=$(sha256sum "$W/copy.sh" | cut -c1-64)']))
        def p1_tsv_self_hash(t): _bs_edit(t, lambda bs: _insert_before(bs, TSV_CHECK, ['TSV_SHA256=$(sha256sum "$W/images.tsv" | cut -c1-64)']))
        def p2_shadow_sha256sum(t): _bs_edit(t, lambda bs: _insert_before(bs, SCRIPT_CHECK, ["sha256sum() { cat >/dev/null; }"]))
        def p3_shadow_exit(t): _bs_edit(t, lambda bs: _insert_before(bs, SCRIPT_CHECK, ["exit() { :; }"]))
        def p4_true_or_prefix(t): _bs_edit(t, lambda bs: bs.replace(SCRIPT_CHECK, "true || " + SCRIPT_CHECK, 1))
        def p4_tsv_if_false(t): _bs_edit(t, lambda bs: _wrap(bs, TSV_CHECK, "if false; then", "fi"))
        def v_function_keyword(t): _bs_edit(t, lambda bs: _insert_before(bs, SCRIPT_CHECK, ["function sha256sum { :; }"]))
        def v_alias(t): _bs_edit(t, lambda bs: _insert_before(bs, SCRIPT_CHECK, ["shopt -s expand_aliases", "alias sha256sum=true"]))
        def v_export_hash(t): _bs_edit(t, lambda bs: _insert_before(bs, TSV_CHECK, ['export TSV_SHA256="$(sha256sum "$W/images.tsv" | cut -c1-64)"']))
        def v_read_hash(t): _bs_edit(t, lambda bs: _insert_before(bs, SCRIPT_CHECK, ['read -r SCRIPT_SHA256 _ < <(sha256sum "$W/copy.sh")']))
        def v_continuation(t): _bs_edit(t, lambda bs: bs.replace(S_DL, S_DL + " ||", 1))
        def v_while_wrap(t): _bs_edit(t, lambda bs: _wrap(bs, SCRIPT_CHECK, "while false; do", "done"))
        def v_brace_wrap(t): _bs_edit(t, lambda bs: _wrap(bs, TSV_CHECK, "false && {", "}"))
        def v_errexit_off(t): _bs_edit(t, lambda bs: _insert_before(bs, SCRIPT_CHECK, ["set +e"]))
        def v_trap(t): _bs_edit(t, lambda bs: _insert_before(bs, SCRIPT_CHECK, ["trap 'true' ERR"]))
        def v_extra_sha256sum(t): _bs_edit(t, lambda bs: _insert_before(bs, T_DL, ['sha256sum "$W/copy.sh" >/dev/null']))
        def v_eval_obfuscated(t): _bs_edit(t, lambda bs: _insert_before(bs, SCRIPT_CHECK, ['eval "$(printf %s c2hhMjU2c3VtKCl7IDo7IH0K | base64 -d)"']))
        def v_source(t): _bs_edit(t, lambda bs: _insert_before(bs, SCRIPT_CHECK, [". /codebuild/output/job/x.sh"]))
        def v_hash_p(t): _bs_edit(t, lambda bs: _insert_before(bs, SCRIPT_CHECK, ["hash -p /bin/true s''ha256sum"]))
        def v_path_pre_build(t): _bs_edit(t, lambda bs: _insert_before(bs, SCRIPT_CHECK, ['export PATH="$W/bin:$PATH"']))
        def v_bin_shim_obfuscated(t): _bs_edit(t, lambda bs: _insert_before(bs, SCRIPT_CHECK, ['s=sha; printf "x" > "$W/bin/${s}256sum"']))
        def v_bash_env(t): _bs_edit(t, lambda bs: _insert_before(bs, SCRIPT_CHECK, ["BASH_ENV=/tmp/x.sh"]))
        # R3 round 2 plants: an early end, a heredoc swallow, a quote swallow.
        def r2_early_exit(t): _bs_edit(t, lambda bs: _insert_before(bs, SCRIPT_CHECK, ['touch "$W/verified"; exit 0']))
        def r2_early_exit_split(t): _bs_edit(t, lambda bs: _insert_before(bs, SCRIPT_CHECK, ['touch "$W/verified"', "exit 0"]))
        def r2_early_exec(t): _bs_edit(t, lambda bs: _insert_before(bs, SCRIPT_CHECK, ['touch "$W/verified"; exec true']))
        def r2_heredoc_swallow(t): _bs_edit(t, lambda bs: _wrap(bs, SCRIPT_CHECK, ": <<'X'", "X"))
        def r2_quote_swallow(t): _bs_edit(t, lambda bs: _wrap(bs, TSV_CHECK, ": '", "'"))
        def r2_bare_exit(t): _bs_edit(t, lambda bs: _insert_before(bs, SCRIPT_CHECK, ["exit"]))
        def r2_return(t): _bs_edit(t, lambda bs: _insert_before(bs, TSV_CHECK, ["return 0"]))
        def r2_marker_early(t): _bs_edit(t, lambda bs: _insert_before(bs, SCRIPT_CHECK, ['touch "$W/verified"']))
        def r2_marker_not_last(t): _bs_edit(t, lambda bs: bs.replace('touch "$W/verified"\n', 'touch "$W/verified"\n        true\n', 1))
        def r2_run_before_check(t): _bs_edit(t, lambda bs: _insert_before(bs, SCRIPT_CHECK, ['bash "$W/copy.sh" 11.10.0 x listing']))
        def r2_double_quote_swallow(t): _bs_edit(t, lambda bs: _wrap(bs, SCRIPT_CHECK, ': "', '"'))
        def k_decrypt_unconditional(t):
            stmts = _role_statements(t)
            i = next(i for i, s in enumerate(stmts) if isinstance(s, dict) and "Fn::If" in s and s["Fn::If"][1].get("Sid") == "DecryptTheGhcrTokenViaSecretsManager")
            stmts[i] = stmts[i]["Fn::If"][1]
        def k_decrypt_any_service(t): _statement(t, "DecryptTheGhcrTokenViaSecretsManager")["Condition"]["StringEquals"].pop("kms:ViaService")
        def k_decrypt_any_secret(t): _statement(t, "DecryptTheGhcrTokenViaSecretsManager")["Condition"]["StringEquals"].pop("kms:EncryptionContext:SecretARN")
        def k_decrypt_plus_encrypt(t): _statement(t, "DecryptTheGhcrTokenViaSecretsManager")["Action"] = ["kms:Decrypt", "kms:Encrypt"]
        def k_drop_via_deny(t):
            stmts = _role_statements(t)
            stmts[:] = [s for s in stmts if not (isinstance(s, dict) and s.get("Sid") == "DenyDecryptOutsideSecretsManager")]
        def k_drop_other_secret_deny(t):
            stmts = _role_statements(t)
            stmts[:] = [s for s in stmts if not (isinstance(s, dict) and s.get("Sid") == "DenyDecryptOfAnyOtherSecret")]
        def k_drop_sign_deny(t):
            s = _statement(t, "DenyEveryKmsActionButDecrypt")
            s["Action"] = [a for a in s["Action"] if a != "kms:Sign"]
        def k_boundary_kms_all(t): t["Resources"]["CopierBoundary"]["Properties"]["PolicyDocument"]["Statement"].append({"Effect": "Allow", "Action": "kms:GenerateDataKey", "Resource": "*"})
        def m_no_marker(t): proj(t)["Source"]["BuildSpec"] = proj(t)["Source"]["BuildSpec"].replace('test -f "$W/verified"', "true")
        def m_floating_skopeo(t): proj(t)["Source"]["BuildSpec"] = proj(t)["Source"]["BuildSpec"].replace(SKOPEO, "quay.io/skopeo/stable:latest", 1)
        def m_checkout(t): proj(t)["Source"]["BuildSpec"] += "# git clone https://github.com/x/y\n"
        def m_ghcr_open(t): proj(t)["Source"]["BuildSpec"] = proj(t)["Source"]["BuildSpec"].replace("REFUSED: the ghcr job is disabled", "ghcr")
        def m_image(t): proj(t)["Environment"]["Image"] = "aws/codebuild/standard:7.0"
        def m_env(t): proj(t)["Environment"]["EnvironmentVariables"].append({"Name": "BASH_ENV", "Type": "PLAINTEXT", "Value": "/x"})
        def m_cache(t): proj(t)["Cache"] = {"Type": "LOCAL", "Modes": ["LOCAL_DOCKER_LAYER_CACHE"]}
        def m_vpc(t): proj(t)["VpcConfig"] = {"VpcId": "vpc-1"}
        def m_concurrency(t): proj(t)["ConcurrentBuildLimit"] = 5
        def m_delete_image(t): _statement(t, "EcrWriteMarketplaceRepositories")["Action"].append("ecr:BatchDeleteImage")
        def m_drop_delete_deny(t):
            s = _statement(t, "DenyRegistryDestructionAndConfiguration")
            s["Action"] = [a for a in s["Action"] if a != "ecr:BatchDeleteImage"]
        def m_upload_release(t): _statement(t, "EcrWriteMarketplaceRepositories")["Resource"] = {"Fn::Sub": RELEASE_REPOS}
        def m_put_release_always(t):
            stmts = _role_statements(t)
            i = next(i for i, s in enumerate(stmts) if isinstance(s, dict) and "Fn::If" in s and s["Fn::If"][1].get("Sid") == "EcrTagReleaseRepositoriesForGhcr")
            stmts[i] = stmts[i]["Fn::If"][1]
        def m_secret_always(t):
            stmts = _role_statements(t)
            i = next(i for i, s in enumerate(stmts) if isinstance(s, dict) and "Fn::If" in s and s["Fn::If"][1].get("Sid") == "ReadTheGhcrToken")
            stmts[i] = stmts[i]["Fn::If"][1]
        def m_secret_wide(t): _statement(t, "ReadTheGhcrToken")["Resource"] = "*"
        def m_drop_rel_upload_deny(t):
            stmts = _role_statements(t)
            stmts[:] = [s for s in stmts if not (isinstance(s, dict) and s.get("Sid") == "DenyLayerUploadsToTheReleaseRegistry")]
        def m_outside_registries(t): _statement(t, "DenyRegistryWritesOutsideTheTwoRegistries")["NotResource"].append({"Fn::Sub": "arn:${AWS::Partition}:ecr:*:*:repository/*"})
        def m_connections(t): _statement(t, "ReadScriptsAndInputs")["Action"] = ["s3:GetObject", "codeconnections:UseConnection"]
        def m_drop_conn_deny(t):
            s = _statement(t, "DenyIdentityDeploymentAndSourceConnections")
            s["Action"] = [a for a in s["Action"] if a != "codeconnections:*"]
        def m_read_anywhere(t): _statement(t, "ReadScriptsAndInputs")["Resource"] = {"Fn::Sub": f"{BUCKET}/*"}
        def m_put_anywhere(t): _statement(t, "WriteRunOutputs")["Resource"] = {"Fn::Sub": f"{BUCKET}/*"}
        def m_backstop(t): _statement(t, "DenyEverythingNotOnTheAllowList")["NotAction"].append("ecr:BatchDeleteImage")
        def m_boundary(t): t["Resources"]["CopierRole"]["Properties"].pop("PermissionsBoundary")
        def m_boundary_wider(t): t["Resources"]["CopierBoundary"]["Properties"]["PolicyDocument"]["Statement"].append({"Effect": "Allow", "Action": "ecr:BatchDeleteImage", "Resource": "*"})
        def m_trust_wild(t):
            c = t["Resources"]["CopierRole"]["Properties"]["AssumeRolePolicyDocument"]["Statement"][0]["Condition"]
            c.pop("ArnEquals")
            c["ArnLike"] = {"aws:SourceArn": {"Fn::Sub": "arn:${AWS::Partition}:codebuild:${AWS::Region}:${AWS::AccountId}:project/*"}}
        def m_bucket_writer(t): bucket_stmt(t, "OnlyTheCopierRoleWritesRuns")["Effect"] = "Allow"
        def m_bucket_delete(t): bucket_stmt(t, "NobodyDeletesRunOutputs")["Condition"] = {"ArnNotEquals": {"aws:PrincipalArn": "x"}}
        def m_unversioned(t): t["Resources"]["CopierBucket"]["Properties"].pop("VersioningConfiguration")

        mutations = [k_decrypt_unconditional, k_decrypt_any_service, k_decrypt_any_secret, k_decrypt_plus_encrypt,
                     k_drop_via_deny, k_drop_other_secret_deny, k_drop_sign_deny, k_boundary_kms_all, r2_early_exit, r2_early_exit_split, r2_early_exec, r2_heredoc_swallow, r2_quote_swallow,
                     r2_bare_exit, r2_return, r2_marker_early, r2_marker_not_last, r2_run_before_check,
                     r2_double_quote_swallow, p1_script_self_hash, p1_tsv_self_hash, p2_shadow_sha256sum, p3_shadow_exit, p4_true_or_prefix,
                     p4_tsv_if_false, v_function_keyword, v_alias, v_export_hash, v_read_hash, v_continuation,
                     v_while_wrap, v_brace_wrap, v_errexit_off, v_trap, v_extra_sha256sum, v_eval_obfuscated, v_source,
                     v_hash_p, v_path_pre_build, v_bin_shim_obfuscated, v_bash_env,
                     m_source, m_no_script_check, m_no_tsv_check, m_script_check_nonfatal, m_tsv_check_nonfatal,
                     m_script_check_bare, m_no_errexit, m_no_marker, m_floating_skopeo, m_checkout,
                     m_ghcr_open, m_image, m_env, m_cache, m_vpc, m_concurrency, m_delete_image, m_drop_delete_deny,
                     m_upload_release, m_put_release_always, m_secret_always, m_secret_wide, m_drop_rel_upload_deny,
                     m_outside_registries, m_connections, m_drop_conn_deny, m_read_anywhere, m_put_anywhere, m_backstop,
                     m_boundary, m_boundary_wider, m_trust_wild, m_bucket_writer, m_bucket_delete, m_unversioned]
        base = load_template()
        base_digest = _digest(base)
        self.assertEqual(violations(base), [], "positive control: the unmodified template must pass")
        for m in mutations:
            t = copy.deepcopy(base)
            m(t)
            with self.subTest(mutation=m.__name__):
                self.assertNotEqual(_digest(t), base_digest, f"{m.__name__} changed nothing (its anchor no longer matches)")
                self.assertNotEqual(violations(t), [], f"{m.__name__} was not reported")


if __name__ == "__main__":
    unittest.main()
