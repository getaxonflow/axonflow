"""Policy tests for infrastructure/cloudformation/release-images-verify.yaml (#5192).

The release kit's images-verify runs in-region in its own CodeBuild project. These tests hold
the properties the reviewed design promises:

* the project has NO source (no checkout, no CodeConnection) and runs the pinned buildspec;
* its role is read-only: an explicit deny on every write path, a NotAction backstop equal to
  the allow list, and a permissions boundary that grants nothing more;
* only that role can write run outputs, and nobody can rewrite or delete them.

Each property also has a planted mutation that must be reported, so a check that silently
stops checking fails here.
"""

from __future__ import annotations

import copy
import hashlib
import pathlib
import unittest

import yaml

ROOT = pathlib.Path(__file__).resolve().parents[2]
TEMPLATE = ROOT / "infrastructure/cloudformation/release-images-verify.yaml"

# The release kit pins the same value (lib/remote.sh REMOTE_BUILDSPEC_SHA256) and refuses a
# build whose buildspec differs. Change both together, in a reviewed kit.
BUILDSPEC_SHA256 = "7654bb9144a5e705a6afe69fde7c7b7bb645922672db524e37d07d7c8d463f5d"
IMAGE = "aws/codebuild/standard:7.0-26.10.28"
REPOS = {
    "agent", "orchestrator", "customer-portal", "customer-portal-ui", "prometheus",
    "grafana", "performance-testing", "gateway-adapters", "case-workflows",
}
ALLOWED_ACTIONS = {
    "sts:GetCallerIdentity", "ecr:GetAuthorizationToken", "ecr:BatchCheckLayerAvailability",
    "ecr:BatchGetImage", "ecr:DescribeImages", "ecr:DescribeRepositories",
    "ecr:GetDownloadUrlForLayer", "s3:ListBucket", "s3:GetObject", "kms:Decrypt",
    "codebuild:BatchGetBuilds", "states:ListExecutions", "states:DescribeExecution",
    "logs:CreateLogGroup", "logs:CreateLogStream", "logs:PutLogEvents", "s3:PutObject",
}
RESULTS_ARN = "arn:${AWS::Partition}:s3:::axonflow-release-verify-${AWS::AccountId}-${AWS::Region}"
# The exact trust condition: this account, and exactly this project's ARN (no wildcard, no project/*).
TRUST_CONDITION = {
    "StringEquals": {"aws:SourceAccount": {"Fn::Ref": "AWS::AccountId"}},
    "ArnEquals": {"aws:SourceArn": {"Fn::Sub": "arn:${AWS::Partition}:codebuild:${AWS::Region}:${AWS::AccountId}:project/axonflow-release-images-verify"}},
}
MUST_DENY = {
    "ecr:PutImage", "ecr:InitiateLayerUpload", "ecr:UploadLayerPart", "ecr:CompleteLayerUpload",
    "ecr:BatchDeleteImage", "ecr:TagResource", "ecr:PutImageTagMutability",
    "codebuild:StartBuild", "codebuild:StartBuildBatch", "codebuild:RetryBuild",
    "states:StartExecution", "states:StartSyncExecution", "kms:Sign", "kms:GenerateDataKey",
    "codeconnections:*", "codestar-connections:*", "secretsmanager:*", "iam:*",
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
    """The literal text of a scalar or an intrinsic (!Sub/!Ref/...)."""
    if isinstance(value, dict) and len(value) == 1:
        return str(next(iter(value.values())))
    return str(value)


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
    if hashlib.sha256(str(src.get("BuildSpec", "")).encode()).hexdigest() != BUILDSPEC_SHA256:
        out.append("inline buildspec does not match the kit's pin")
    env = p.get("Environment", {})
    if env.get("Image") != IMAGE or env.get("ImagePullCredentialsType") != "CODEBUILD":
        out.append("image or image pull credentials are not the pinned ones")
    if env.get("PrivilegedMode") is not True or env.get("Type") != "LINUX_CONTAINER":
        out.append("environment is not a privileged LINUX_CONTAINER")
    names = sorted(v.get("Name") for v in env.get("EnvironmentVariables", []))
    if names != ["VERIFY_BUCKET"] or any(v.get("Type") != "PLAINTEXT" for v in env.get("EnvironmentVariables", [])):
        out.append("project environment variables are not exactly VERIFY_BUCKET (PLAINTEXT)")
    if p.get("Cache") != {"Type": "NO_CACHE"}:
        out.append("project cache is not exactly NO_CACHE (a LOCAL docker-layer cache can carry a poisoned image store)")
    if p.get("Artifacts", {}).get("Type") != "NO_ARTIFACTS":
        out.append("project has artifacts")
    if p.get("ConcurrentBuildLimit") != 1 or not (0 < int(p.get("TimeoutInMinutes", 0)) <= 90):
        out.append("concurrency is not 1 or the timeout is not at most 90 minutes")

    role = res.get("VerifyRole", {}).get("Properties", {})
    if role.get("PermissionsBoundary") != {"Fn::Ref": "VerifyBoundary"}:
        out.append("role has no permissions boundary")
    if role.get("ManagedPolicyArns"):
        out.append("role has attached managed policies")
    trust = _list(role.get("AssumeRolePolicyDocument", {}).get("Statement", []))
    if len(trust) != 1 or trust[0].get("Principal") != {"Service": "codebuild.amazonaws.com"} \
            or trust[0].get("Condition") != TRUST_CONDITION:
        out.append("role trust is not codebuild.amazonaws.com bound to exactly this project and account")
    stmts = [s for pol in role.get("Policies", []) for s in _list(pol["PolicyDocument"]["Statement"])]
    allows = [s for s in stmts if s.get("Effect") == "Allow"]
    denies = [s for s in stmts if s.get("Effect") == "Deny"]
    allowed = {a for s in allows for a in _list(s.get("Action", []))}
    if allowed != ALLOWED_ACTIONS:
        out.append(f"role allow list differs: +{sorted(allowed - ALLOWED_ACTIONS)} -{sorted(ALLOWED_ACTIONS - allowed)}")
    if any("*" in a for a in allowed) or any("NotAction" in s or "NotResource" in s for s in allows):
        out.append("role allows a wildcard action, a NotAction or a NotResource")
    for s in allows:
        if "ecr:BatchGetImage" in _list(s.get("Action", [])):
            arns = {_text(r) for r in _list(s.get("Resource", []))}
            want = {f"arn:${{AWS::Partition}}:ecr:${{AWS::Region}}:${{AWS::AccountId}}:repository/axonflow-{r}" for r in REPOS}
            if arns != want:
                out.append("ECR reads are not exactly the nine release repositories")
        if "kms:Decrypt" in _list(s.get("Action", [])):
            cond = str(s.get("Condition", {}))
            if "kms:ViaService" not in cond or "kms:EncryptionContext:aws:s3:arn" not in cond:
                out.append("kms:Decrypt is not limited to S3 and the evidence bucket")
        if s.get("Sid") == "ReadKitInputs" and (_list(s.get("Action")) != ["s3:GetObject"] or _text(s.get("Resource")) != f"{RESULTS_ARN}/inputs/*"):
            out.append("kit inputs are not read-only and limited to inputs/")
        if "s3:PutObject" in _list(s.get("Action", [])) and not _text(s.get("Resource")).endswith("/outputs/*"):
            out.append("s3:PutObject is allowed outside outputs/")
        if s.get("Resource") == "*" and set(_list(s["Action"])) - {"sts:GetCallerIdentity", "ecr:GetAuthorizationToken"}:
            out.append("an allow on Resource * beyond the two unscopable calls")
    denied = {a for s in denies for a in _list(s.get("Action", []))}
    s3deny = [s for s in denies if s.get("Sid") == "DenyS3DeletesAndConfiguration"]
    if len(s3deny) != 1 or not {"s3:Delete*", "s3:PutBucket*", "s3:PutLifecycleConfiguration"} <= set(_list(s3deny[0].get("Action"))) \
            or s3deny[0].get("Resource") != "*":
        out.append("the role does not deny S3 deletes and bucket configuration on *")
    missing = sorted(MUST_DENY - denied)
    if missing:
        out.append(f"explicit deny missing for {missing}")
    backstop = [s for s in denies if "NotAction" in s]
    if len(backstop) != 1 or set(_list(backstop[0]["NotAction"])) != ALLOWED_ACTIONS or backstop[0].get("Resource") != "*":
        out.append("the NotAction backstop is not exactly the allow list on *")
    if not any(s.get("NotResource") and "s3:PutObject" in _list(s.get("Action", []))
               and _text(s["NotResource"]).endswith("/outputs/*") for s in denies):
        out.append("no deny of s3:PutObject outside outputs/")

    bound = res.get("VerifyBoundary", {}).get("Properties", {}).get("PolicyDocument", {})
    b_allowed = {a for s in _list(bound.get("Statement", [])) if s.get("Effect") == "Allow" for a in _list(s.get("Action", []))}
    if b_allowed != ALLOWED_ACTIONS:
        out.append("the permissions boundary does not equal the allow list")

    bp = res.get("VerifyBucketPolicy", {}).get("Properties", {}).get("PolicyDocument", {})
    bps = {s.get("Sid"): s for s in _list(bp.get("Statement", []))}
    w = bps.get("OnlyTheVerifyRoleWritesOutputs", {})
    if w.get("Effect") != "Deny" or "s3:PutObject" not in _list(w.get("Action", [])) \
            or w.get("Condition") != {"ArnNotEquals": {"aws:PrincipalArn": {"Fn::GetAtt": "VerifyRole.Arn"}}}:
        out.append("the bucket does not deny output writes by anyone but the role")
    d = bps.get("NobodyDeletesOrRewritesOutputVersions", {})
    if d.get("Effect") != "Deny" or "Condition" in d or "s3:DeleteObjectVersion" not in _list(d.get("Action", [])):
        out.append("the bucket does not deny every output deletion")
    if "DenyInsecureTransport" not in bps:
        out.append("the bucket does not deny insecure transport")
    vb = res.get("VerifyBucket", {}).get("Properties", {})
    rules = {r.get("Id"): r for r in vb.get("LifecycleConfiguration", {}).get("Rules", [])}
    keep = rules.get("KeepRunOutputs400Days", {})
    if keep.get("Status") != "Enabled" or keep.get("Prefix") != "outputs/" or int(keep.get("ExpirationInDays", 0)) < 365:
        out.append("run outputs are not kept for at least a year")
    if vb.get("VersioningConfiguration", {}).get("Status") != "Enabled":
        out.append("the results bucket is not versioned")
    if not all(vb.get("PublicAccessBlockConfiguration", {}).get(k) is True for k in
               ("BlockPublicAcls", "BlockPublicPolicy", "IgnorePublicAcls", "RestrictPublicBuckets")):
        out.append("the results bucket does not block all public access")
    return out


def _statement(t: dict, sid: str) -> dict:
    for s in t["Resources"]["VerifyRole"]["Properties"]["Policies"][0]["PolicyDocument"]["Statement"]:
        if s.get("Sid") == sid:
            return s
    raise KeyError(sid)


class ReleaseImagesVerifyTemplateTest(unittest.TestCase):
    def test_reviewed_design_holds(self) -> None:
        self.assertEqual(violations(load_template()), [])

    def test_buildspec_equals_the_kits_pinned_bytes(self) -> None:
        bs = load_template()["Resources"]["VerifyProject"]["Properties"]["Source"]["BuildSpec"]
        self.assertEqual(hashlib.sha256(bs.encode()).hexdigest(), BUILDSPEC_SHA256)
        self.assertNotIn("CODEBUILD_SRC_DIR", bs)
        self.assertIn("sha256sum -c --quiet MANIFEST.sha256", bs)

    def test_every_planted_weakening_is_reported(self) -> None:
        def m_source(t):
            t["Resources"]["VerifyProject"]["Properties"]["Source"] = {
                "Type": "GITHUB", "Location": "https://github.com/x/y", "BuildSpec": "x"}
        def m_buildspec(t):
            t["Resources"]["VerifyProject"]["Properties"]["Source"]["BuildSpec"] += "# changed\n"
        def m_image(t):
            t["Resources"]["VerifyProject"]["Properties"]["Environment"]["Image"] = "aws/codebuild/standard:7.0"
        def m_env(t):
            t["Resources"]["VerifyProject"]["Properties"]["Environment"]["EnvironmentVariables"].append(
                {"Name": "BASH_ENV", "Type": "PLAINTEXT", "Value": "/x"})
        def m_connections(t):
            _statement(t, "ReadKitInputs")["Action"] = ["s3:GetObject", "codeconnections:UseConnection"]
        def m_drop_deny(t):
            s = _statement(t, "DenyStartingOrChangingBuilds")
            s["Action"] = [a for a in s["Action"] if a != "codebuild:StartBuild"]
        def m_drop_sign_deny(t):
            s = _statement(t, "DenyKmsSigningAndWrites")
            s["Action"] = [a for a in s["Action"] if a != "kms:Sign"]
        def m_wild_ecr(t):
            _statement(t, "EcrReadTheNineReleaseRepositories")["Resource"] = "*"
        def m_push(t):
            _statement(t, "EcrReadTheNineReleaseRepositories")["Action"].append("ecr:PutImage")
        def m_backstop(t):
            _statement(t, "DenyEverythingNotOnTheAllowList")["NotAction"].append("ecr:PutImage")
        def m_put_anywhere(t):
            _statement(t, "WriteRunOutputs")["Resource"] = {"Fn::Sub": "arn:${AWS::Partition}:s3:::x/*"}
        def m_kms(t):
            _statement(t, "DecryptEvidenceViaS3Only").pop("Condition")
        def m_boundary(t):
            t["Resources"]["VerifyRole"]["Properties"].pop("PermissionsBoundary")
        def m_boundary_wider(t):
            t["Resources"]["VerifyBoundary"]["Properties"]["PolicyDocument"]["Statement"].append(
                {"Effect": "Allow", "Action": "ecr:PutImage", "Resource": "*"})
        def m_bucket_writer(t):
            for s in t["Resources"]["VerifyBucketPolicy"]["Properties"]["PolicyDocument"]["Statement"]:
                if s.get("Sid") == "OnlyTheVerifyRoleWritesOutputs":
                    s["Effect"] = "Allow"
        def m_bucket_delete(t):
            for s in t["Resources"]["VerifyBucketPolicy"]["Properties"]["PolicyDocument"]["Statement"]:
                if s.get("Sid") == "NobodyDeletesOrRewritesOutputVersions":
                    s["Condition"] = {"ArnNotEquals": {"aws:PrincipalArn": "x"}}
        def m_concurrency(t):
            t["Resources"]["VerifyProject"]["Properties"]["ConcurrentBuildLimit"] = 5
        def m_vpc(t):
            t["Resources"]["VerifyProject"]["Properties"]["VpcConfig"] = {"VpcId": "vpc-1"}
        def m_cache(t):
            t["Resources"]["VerifyProject"]["Properties"]["Cache"] = {"Type": "LOCAL", "Modes": ["LOCAL_DOCKER_LAYER_CACHE"]}
        def m_no_cache_key(t):
            t["Resources"]["VerifyProject"]["Properties"].pop("Cache")
        def m_trust_wild(t):
            c = t["Resources"]["VerifyRole"]["Properties"]["AssumeRolePolicyDocument"]["Statement"][0]["Condition"]
            c.pop("ArnEquals")
            c["ArnLike"] = {"aws:SourceArn": {"Fn::Sub": "arn:${AWS::Partition}:codebuild:${AWS::Region}:${AWS::AccountId}:project/*"}}
        def m_trust_no_account(t):
            t["Resources"]["VerifyRole"]["Properties"]["AssumeRolePolicyDocument"]["Statement"][0]["Condition"].pop("StringEquals")
        def m_writer_any_role(t):
            for s in t["Resources"]["VerifyBucketPolicy"]["Properties"]["PolicyDocument"]["Statement"]:
                if s.get("Sid") == "OnlyTheVerifyRoleWritesOutputs":
                    s["Condition"] = {"ArnNotEquals": {"aws:PrincipalArn": "arn:aws:iam::686831565523:role/*"}}
        def m_s3_deny(t):
            s = _statement(t, "DenyS3DeletesAndConfiguration")
            s["Action"] = [a for a in s["Action"] if a != "s3:Delete*"]
        def m_read_inputs(t):
            _statement(t, "ReadKitInputs")["Resource"] = {"Fn::Sub": RESULTS_ARN + "/*"}
        def m_outputs_lifecycle(t):
            for r in t["Resources"]["VerifyBucket"]["Properties"]["LifecycleConfiguration"]["Rules"]:
                if r["Id"] == "KeepRunOutputs400Days":
                    r["ExpirationInDays"] = 1
        def m_trust(t):
            t["Resources"]["VerifyRole"]["Properties"]["AssumeRolePolicyDocument"]["Statement"][0].pop("Condition")
        for mutate in (m_source, m_buildspec, m_image, m_env, m_connections, m_drop_deny, m_drop_sign_deny,
                       m_wild_ecr, m_push, m_backstop, m_put_anywhere, m_kms, m_boundary, m_boundary_wider,
                       m_bucket_writer, m_bucket_delete, m_concurrency, m_vpc, m_trust, m_cache, m_no_cache_key,
                       m_trust_wild, m_trust_no_account, m_writer_any_role, m_s3_deny, m_read_inputs,
                       m_outputs_lifecycle):
            with self.subTest(mutation=mutate.__name__):
                t = copy.deepcopy(load_template())
                mutate(t)
                self.assertNotEqual(violations(t), [], f"{mutate.__name__} was not reported")


if __name__ == "__main__":
    unittest.main()
