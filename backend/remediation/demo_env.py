"""The simulated cloud used in DEMO_MODE.

demo/ holds the pristine snapshot (real AWS/Azure API response shapes).
instance/demo_state/ is a working copy that fixes and "drift" scenarios change,
exactly like a real account would change.
"""
from __future__ import annotations

import json
import os
import shutil

AZ_SUB = "/subscriptions/b3f1c2e8-5a7d-4e0f-9c11-2d6a8e4f7b90"


def reset_state(src: str, dst: str) -> None:
    if os.path.exists(dst):
        shutil.rmtree(dst)
    shutil.copytree(src, dst, ignore=shutil.ignore_patterns(".gitkeep", ".DS_Store"))


def ensure_state(src: str, dst: str) -> None:
    if not os.path.isdir(os.path.join(dst, "aws")):
        reset_state(src, dst)


def _edit(path, fn):
    with open(path, encoding="utf-8") as f:
        data = json.load(f)
    data = fn(data) or data
    with open(path, "w", encoding="utf-8") as f:
        json.dump(data, f, indent=2)


def _reopen_bucket(state):
    def fn(d):
        b = next(b for b in d["Buckets"] if b["Name"] == "acme-customer-exports")
        pol = json.loads(b["Policy"]) if b.get("Policy") else {"Version": "2012-10-17", "Statement": []}
        pol["Statement"] = [s for s in pol["Statement"] if s.get("Sid") != "CdnTest"] + [
            {"Sid": "CdnTest", "Effect": "Allow", "Principal": "*", "Action": "s3:GetObject", "Resource": "arn:aws:s3:::acme-customer-exports/*"}]
        b["Policy"] = json.dumps(pol)
        b["PublicAccessBlockConfiguration"] = {k: False for k in ("BlockPublicAcls", "IgnorePublicAcls", "BlockPublicPolicy", "RestrictPublicBuckets")}
    _edit(os.path.join(state, "aws", "acme-prod", "s3.json"), fn)


def _guest_owner(state):
    def fn(d):
        n = "a1000000-0000-4000-8000-0000000000aa"
        d = [a for a in d if a["name"] != n]
        d.append({"id": f"{AZ_SUB}/providers/Microsoft.Authorization/roleAssignments/{n}", "name": n, "properties": {
            "roleDefinitionId": f"{AZ_SUB}/providers/Microsoft.Authorization/roleDefinitions/8e3af657-a8ff-443c-a75c-2fe8c4bcb635",
            "principalId": "7e8f9a0b-1c2d-4e3f-8a4b-5c6d7e8f9a01", "principalType": "User", "scope": AZ_SUB,
            "createdOn": "just now"}})
        return d
    _edit(os.path.join(state, "azure", "acme-production", "role_assignments.json"), fn)


def _ci_kms(state):
    def fn(d):
        u = next(u for u in d["UserDetailList"] if u["UserName"] == "ci-deploy")
        pol = next(p for p in u["UserPolicyList"] if p["PolicyName"] == "deploy-inline")
        pol["PolicyDocument"]["Statement"] = [s for s in pol["PolicyDocument"]["Statement"] if s.get("Sid") != "Debug"] + [
            {"Sid": "Debug", "Effect": "Allow", "Action": "kms:*", "Resource": "*"}]
    _edit(os.path.join(state, "aws", "acme-prod", "iam_authorization_details.json"), fn)


SCENARIOS = {
    "reopen-bucket": {"label": "Developer re-opens the customer exports bucket", "provider": "aws",
                      "detail": "Adds a Principal \"*\" statement to acme-customer-exports and turns off Block Public Access.", "fn": _reopen_bucket},
    "guest-owner": {"label": "Admin gives the partner contractor Owner on the subscription", "provider": "azure",
                    "detail": "Creates an Owner role assignment for the B2B guest at subscription scope.", "fn": _guest_owner},
    "ci-kms": {"label": "Someone adds kms:* to the CI user's policy", "provider": "aws",
               "detail": "Appends a 'Debug' statement with kms:* on all resources to ci-deploy's inline policy.", "fn": _ci_kms},
}


def inject(state: str, name: str) -> dict:
    sc = SCENARIOS[name]
    sc["fn"](state)
    return {k: v for k, v in sc.items() if k != "fn"}
