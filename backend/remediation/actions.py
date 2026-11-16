"""Auto-remediation actions.

Each action works on the *raw provider document* (the same JSON shape in demo
and live mode):
    locate()   -> the current document (before)
    transform  -> the least-privilege version (after)
    calls()    -> the exact SDK call(s) that apply it to the real cloud
In demo mode the document is written back to the simulated cloud (state
folder); in live mode the SDK calls are executed with boto3 / Azure SDK.
"""
from __future__ import annotations

import copy
import json
import os
import uuid

MFA_GUARD = {
    "Version": "2012-10-17",
    "Statement": [{
        "Sid": "DenyAllExceptMFASetupWithoutMFA", "Effect": "Deny",
        "NotAction": ["iam:CreateVirtualMFADevice", "iam:EnableMFADevice", "iam:GetUser", "iam:ListMFADevices",
                      "iam:ListVirtualMFADevices", "iam:ResyncMFADevice", "iam:ChangePassword", "sts:GetSessionToken"],
        "Resource": "*", "Condition": {"BoolIfExists": {"aws:MultiFactorAuthPresent": "false"}}}]}

CIS_PASSWORD_POLICY = {"MinimumPasswordLength": 14, "RequireSymbols": True, "RequireNumbers": True,
                       "RequireUppercaseCharacters": True, "RequireLowercaseCharacters": True,
                       "PasswordReusePrevention": 24, "MaxPasswordAge": 90}


# ------------------------------------------------------------------ file helpers
def _read(path):
    with open(path, encoding="utf-8") as f:
        return json.load(f)


def _write(path, obj):
    with open(path, "w", encoding="utf-8") as f:
        json.dump(obj, f, indent=2)


def account_dir(state_dir: str, provider: str, account: str) -> str:
    """Find the simulated-cloud folder for an AWS account alias or Azure subscription name."""
    root = os.path.join(state_dir, provider)
    for d in sorted(os.listdir(root)) if os.path.isdir(root) else []:
        full = os.path.join(root, d)
        meta = os.path.join(full, "account.json" if provider == "aws" else "subscription.json")
        if os.path.exists(meta):
            m = _read(meta)
            if account in (m.get("AccountAlias"), m.get("AccountId"), m.get("displayName"), m.get("subscriptionId"), d):
                return full
    raise FileNotFoundError(f"No demo data for {provider} account {account}")


def _policy_doc(iam: dict, meta: dict):
    """Return (container, key) holding the policy document described by grant meta."""
    t = meta["type"]
    if t == "managed":
        p = next(p for p in iam["Policies"] if p["Arn"] == meta["arn"])
        v = next(v for v in p["PolicyVersionList"] if v["IsDefaultVersion"])
        return v, "Document"
    lists = {"inline_user": ("UserDetailList", "UserName", meta.get("user"), "UserPolicyList"),
             "inline_role": ("RoleDetailList", "RoleName", meta.get("role"), "RolePolicyList"),
             "inline_group": ("GroupDetailList", "GroupName", meta.get("group"), "GroupPolicyList")}[t]
    owner = next(x for x in iam[lists[0]] if x[lists[1]] == lists[2])
    pol = next(x for x in owner[lists[3]] if x["PolicyName"] == meta["name"])
    return pol, "PolicyDocument"


def _put_policy_call(meta, doc):
    j = json.dumps(doc)
    t = meta["type"]
    if t == "managed":
        return ("iam.create_policy_version", {"PolicyArn": meta["arn"], "PolicyDocument": j, "SetAsDefault": True})
    if t == "inline_user":
        return ("iam.put_user_policy", {"UserName": meta["user"], "PolicyName": meta["name"], "PolicyDocument": j})
    if t == "inline_role":
        return ("iam.put_role_policy", {"RoleName": meta["role"], "PolicyName": meta["name"], "PolicyDocument": j})
    return ("iam.put_group_policy", {"GroupName": meta["group"], "PolicyName": meta["name"], "PolicyDocument": j})


# ------------------------------------------------------------------ plan / apply
class Plan:
    def __init__(self, finding, fix, d):
        self.finding, self.fix, self.dir = finding, fix, d
        self.file = None          # demo file that changes
        self.state = None         # full loaded file
        self.writes: dict = {}    # extra files for multi-file changes {path: new content}
        self.before = self.after = None
        self.calls: list[tuple[str, dict]] = []
        self.target = ""

    def as_dict(self):
        return {"findingId": self.finding["id"], "rule": self.finding["rule"], "action": self.fix["action"],
                "label": self.fix.get("label", ""), "target": self.target, "before": self.before, "after": self.after,
                "apiCalls": [{"call": c, "args": a} for c, a in self.calls]}


def build_plan(finding: dict, state_dir: str) -> Plan:
    fix = finding.get("fix")
    if not fix:
        raise ValueError("This finding has no automatic fix; follow the manual steps.")
    prov = finding["provider"]
    d = account_dir(state_dir, prov, finding["account"])
    plan = Plan(finding, fix, d)
    BUILDERS[fix["action"]](plan, fix["params"])
    return plan


def apply_demo(plan: Plan) -> dict:
    """Write the new document(s) to the simulated cloud. Returns undo data."""
    writes = dict(plan.writes)
    if plan.file:
        writes[plan.file] = plan.state
    undo = {"files": [{"file": f, "content": _read(f)} for f in writes]}
    for f, content in writes.items():
        _write(f, content)
    return undo


def undo_demo(undo: dict) -> None:
    for item in undo.get("files") or [undo]:
        _write(item["file"], item["content"])


# ---------------- AWS builders
def _iam(plan):
    plan.file = os.path.join(plan.dir, "iam_authorization_details.json")
    plan.state = _read(plan.file)
    return plan.state


def b_restrict_trust(plan, p):
    iam = _iam(plan)
    role = next(r for r in iam["RoleDetailList"] if r["RoleName"] == p["role"])
    plan.before = copy.deepcopy(role["AssumeRolePolicyDocument"])
    st = role["AssumeRolePolicyDocument"]["Statement"][p["statement_index"]]
    st["Principal"] = {"AWS": f"arn:aws:iam::{p['account_id']}:root"}
    plan.after = role["AssumeRolePolicyDocument"]
    plan.target = f"Trust policy of role {p['role']}"
    plan.calls = [("iam.update_assume_role_policy", {"RoleName": p["role"], "PolicyDocument": json.dumps(plan.after)})]


def _policy_change(plan, p, mutate, target):
    iam = _iam(plan)
    meta = p["policy"]
    holder, key = _policy_doc(iam, meta)
    if meta["type"] == "managed" and meta["arn"].startswith("arn:aws:iam::aws:policy/"):
        return _replace_aws_managed(plan, iam, meta, holder[key], mutate, target)
    plan.before = copy.deepcopy(holder[key])
    mutate(holder[key]["Statement"])
    plan.after = holder[key]
    plan.target = target
    plan.calls = [_put_policy_call(meta, plan.after)]


def _replace_aws_managed(plan, iam, meta, doc, mutate, target):
    """AWS-managed policies (e.g. AmazonS3FullAccess) cannot be edited. Instead, every
    identity that has it attached gets an inline copy with the fix, and the managed
    policy is detached."""
    new_doc = copy.deepcopy(doc)
    if isinstance(new_doc.get("Statement"), dict):
        new_doc["Statement"] = [new_doc["Statement"]]
    mutate(new_doc["Statement"])
    inline = "cs-" + meta["name"]
    plan.before = {"AttachedPolicy": meta["arn"], "Document": doc}
    plan.calls = []
    kinds = (("UserDetailList", "UserName", "UserPolicyList", "user"), ("RoleDetailList", "RoleName", "RolePolicyList", "role"),
             ("GroupDetailList", "GroupName", "GroupPolicyList", "group"))
    holders = []
    for lst, nk, pk, kind in kinds:
        for ent in iam.get(lst, []):
            if any(a["PolicyArn"] == meta["arn"] for a in ent.get("AttachedManagedPolicies", [])):
                ent["AttachedManagedPolicies"] = [a for a in ent["AttachedManagedPolicies"] if a["PolicyArn"] != meta["arn"]]
                ent[pk] = [x for x in ent.get(pk, []) if x["PolicyName"] != inline] + \
                          [{"PolicyName": inline, "PolicyDocument": copy.deepcopy(new_doc)}]
                key = {"user": "UserName", "role": "RoleName", "group": "GroupName"}[kind]
                plan.calls += [(f"iam.put_{kind}_policy", {key: ent[nk], "PolicyName": inline, "PolicyDocument": json.dumps(new_doc)}),
                               (f"iam.detach_{kind}_policy", {key: ent[nk], "PolicyArn": meta["arn"]})]
                holders.append(f"{kind} {ent[nk]}")
    plan.after = {"DetachedPolicy": meta["arn"], "NewInlinePolicy": inline, "AppliedTo": holders, "Document": new_doc}
    plan.target = f"{target} (AWS-managed: replaced by inline copy on {', '.join(holders)})"


def b_scope_passrole(plan, p):
    def m(sts):
        st = sts[p["statement_index"]]
        st["Action"] = [a for a in (st["Action"] if isinstance(st["Action"], list) else [st["Action"]]) if a.lower() != "iam:passrole"]
        sts.append({"Sid": "PassExecutionRoleOnly", "Effect": "Allow", "Action": "iam:PassRole", "Resource": p["roles"] or [],
                    "Condition": {"StringEquals": {"iam:PassedToService": "lambda.amazonaws.com"}}})
    _policy_change(plan, p, m, f"Policy {p['policy']['name']}")


def b_replace_actions(plan, p):
    def m(sts):
        st = sts[p["statement_index"]]
        st["Action"], st["Resource"] = p["actions"], p["resources"]
    _policy_change(plan, p, m, f"Policy {p['policy']['name']}")


def b_remove_unused(plan, p):
    def m(sts):
        st = sts[p["statement_index"]]
        acts = st["Action"] if isinstance(st["Action"], list) else [st["Action"]]
        st["Action"] = [a for a in acts if a.split(":")[0] not in p["remove_services"]]
    _policy_change(plan, p, m, f"Policy {p['policy']['name']}")


def b_require_mfa(plan, p):
    iam = _iam(plan)
    user = next(u for u in iam["UserDetailList"] if u["UserName"] == p["user"])
    plan.before = {"UserPolicyList": [x["PolicyName"] for x in user["UserPolicyList"]]}
    user["UserPolicyList"] = [x for x in user["UserPolicyList"] if x["PolicyName"] != "require-mfa"]
    user["UserPolicyList"].append({"PolicyName": "require-mfa", "PolicyDocument": copy.deepcopy(MFA_GUARD)})
    plan.after = {"PolicyName": "require-mfa", "PolicyDocument": MFA_GUARD}
    plan.target = f"User {p['user']}"
    plan.calls = [("iam.put_user_policy", {"UserName": p["user"], "PolicyName": "require-mfa", "PolicyDocument": json.dumps(MFA_GUARD)})]


def b_deactivate_key(plan, p):
    plan.file = os.path.join(plan.dir, "credentials.json")
    plan.state = _read(plan.file)
    key = next(k for k in plan.state["Users"][p["user"]]["AccessKeys"] if k["AccessKeyId"] == p["key_id"])
    plan.before = {"AccessKeyId": key["AccessKeyId"], "Status": key["Status"]}
    key["Status"] = "Inactive"
    plan.after = {"AccessKeyId": key["AccessKeyId"], "Status": "Inactive"}
    plan.target = f"Access key of {p['user']}"
    plan.calls = [("iam.update_access_key", {"UserName": p["user"], "AccessKeyId": p["key_id"], "Status": "Inactive"})]


def b_block_public(plan, p):
    plan.file = os.path.join(plan.dir, "s3.json")
    plan.state = _read(plan.file)
    b = next(b for b in plan.state["Buckets"] if b["Name"] == p["bucket"])
    from ..scanner.policy import is_public_statement
    pol = json.loads(b["Policy"]) if b.get("Policy") else None
    plan.before = {"Policy": pol, "PublicAccessBlockConfiguration": b.get("PublicAccessBlockConfiguration")}
    if pol:
        pol["Statement"] = [s for s in pol["Statement"] if not is_public_statement(s)]
    b["Policy"] = json.dumps(pol) if pol and pol["Statement"] else None
    b["PublicAccessBlockConfiguration"] = {k: True for k in ("BlockPublicAcls", "IgnorePublicAcls", "BlockPublicPolicy", "RestrictPublicBuckets")}
    plan.after = {"Policy": pol if pol and pol["Statement"] else None, "PublicAccessBlockConfiguration": b["PublicAccessBlockConfiguration"]}
    plan.target = f"Bucket {p['bucket']}"
    plan.calls = ([("s3.put_bucket_policy", {"Bucket": p["bucket"], "Policy": b["Policy"]})] if b["Policy"]
                  else [("s3.delete_bucket_policy", {"Bucket": p["bucket"]})]) + \
                 [("s3.put_public_access_block", {"Bucket": p["bucket"], "PublicAccessBlockConfiguration": b["PublicAccessBlockConfiguration"]})]


def b_password_policy(plan, p):
    plan.file = os.path.join(plan.dir, "account.json")
    plan.state = _read(plan.file)
    plan.before = plan.state.get("PasswordPolicy")
    plan.state["PasswordPolicy"] = dict(CIS_PASSWORD_POLICY)
    plan.after = plan.state["PasswordPolicy"]
    plan.target = "Account password policy"
    plan.calls = [("iam.update_account_password_policy", dict(CIS_PASSWORD_POLICY))]


# ---------------- Azure builders
def _assignments(plan):
    plan.file = os.path.join(plan.dir, "role_assignments.json")
    plan.state = _read(plan.file)
    return plan.state


def b_remove_assignment(plan, p):
    ras = _assignments(plan)
    a = next(a for a in ras if a["id"] == p["assignment_id"])
    plan.before = a
    plan.state = [x for x in ras if x["id"] != p["assignment_id"]]
    plan.after = None
    plan.target = "Role assignment " + a["name"]
    plan.calls = [("authorization.role_assignments.delete_by_id", {"role_assignment_id": a["id"]})]


def b_revoke_principal(plan, p):
    ras = _assignments(plan)
    mine = [a for a in ras if a["properties"]["principalId"] == p["principal_object_id"]]
    plan.before = mine
    plan.state = [a for a in ras if a["properties"]["principalId"] != p["principal_object_id"]]
    plan.after = []
    plan.target = f"All role assignments of principal {p['principal_object_id'][:8]}…"
    plan.calls = [("authorization.role_assignments.delete_by_id", {"role_assignment_id": a["id"]}) for a in mine]


def b_replace_assignment(plan, p):
    ras = _assignments(plan)
    defs = _read(os.path.join(plan.dir, "role_definitions.json"))
    new_def = next(d for d in defs if d["properties"]["roleName"] == p["new_role"])
    a = next(a for a in ras if a["id"] == p["assignment_id"])
    plan.before = copy.deepcopy(a)
    name = str(uuid.uuid5(uuid.NAMESPACE_URL, a["id"] + p["new_scope"]))
    new = {"id": f"{p['new_scope']}/providers/Microsoft.Authorization/roleAssignments/{name}", "name": name,
           "properties": {"roleDefinitionId": new_def["id"], "principalId": a["properties"]["principalId"],
                          "principalType": a["properties"].get("principalType"), "scope": p["new_scope"],
                          "createdOn": "now (CloudSentry remediation)"}}
    plan.state = [x for x in ras if x["id"] != a["id"]] + [new]
    plan.after = new
    plan.target = "Role assignment " + a["name"]
    plan.calls = [("authorization.role_assignments.delete_by_id", {"role_assignment_id": a["id"]}),
                  ("authorization.role_assignments.create", {"scope": p["new_scope"], "role_assignment_name": name,
                   "parameters": {"role_definition_id": new_def["id"], "principal_id": a["properties"]["principalId"]}})]


def b_delete_role(plan, p):
    plan.file = os.path.join(plan.dir, "role_definitions.json")
    defs = _read(plan.file)
    d = next(d for d in defs if d["id"] == p["role_definition_id"])
    plan.before = d
    plan.state = [x for x in defs if x["id"] != d["id"]]
    plan.after = None
    plan.target = "Custom role " + d["properties"]["roleName"]
    plan.calls = [("authorization.role_definitions.delete", {"scope": d["properties"]["assignableScopes"][0], "role_definition_id": d["name"]})]


def b_storage_set(plan, p):
    plan.file = os.path.join(plan.dir, "storage_accounts.json")
    plan.state = _read(plan.file)
    s = next(s for s in plan.state if s["id"] == p["storage_id"])
    plan.before = {k: s["properties"].get(k) for k in p["properties"]}
    s["properties"].update(p["properties"])
    plan.after = dict(p["properties"])
    plan.target = "Storage account " + s["name"]
    rg = s["id"].split("/")[4]
    snake = {"allowBlobPublicAccess": "allow_blob_public_access", "allowSharedKeyAccess": "allow_shared_key_access",
             "minimumTlsVersion": "minimum_tls_version"}
    plan.calls = [("storage.storage_accounts.update", {"resource_group_name": rg, "account_name": s["name"],
                   "parameters": {snake[k]: v for k, v in p["properties"].items()}})]


# ---------------- least-privilege policy (from the generator)
def b_aws_least_privilege(plan, p):
    iam = _iam(plan)
    key = {"user": ("UserDetailList", "UserName", "UserPolicyList"), "role": ("RoleDetailList", "RoleName", "RolePolicyList")}[p["kind"]]
    ent = next(x for x in iam[key[0]] if x[key[1]] == p["name"])
    plan.before = {"InlinePolicies": [x["PolicyName"] for x in ent[key[2]]],
                   "AttachedManagedPolicies": [x["PolicyName"] for x in ent.get("AttachedManagedPolicies", [])],
                   "Groups": ent.get("GroupList", [])}
    kept = [x for x in ent[key[2]] if x["PolicyName"] in ("require-mfa",)]
    removed_inline = [x["PolicyName"] for x in ent[key[2]] if x not in kept]
    detached = [x["PolicyArn"] for x in ent.get("AttachedManagedPolicies", [])]
    ent[key[2]] = kept + [{"PolicyName": "cloudsentry-least-privilege", "PolicyDocument": p["policy"]}]
    ent["AttachedManagedPolicies"] = []
    if p["kind"] == "user":
        ent["GroupList"] = []
    plan.after = {"PolicyName": "cloudsentry-least-privilege", "PolicyDocument": p["policy"],
                  "Removed": {"inline": removed_inline, "detached": detached, "groups": p.get("groups", [])}}
    plan.target = f"IAM {p['kind']} {p['name']}"
    nm = {"user": "UserName", "role": "RoleName"}[p["kind"]]
    k = p["kind"]
    plan.calls = [(f"iam.put_{k}_policy", {nm: p["name"], "PolicyName": "cloudsentry-least-privilege", "PolicyDocument": json.dumps(p["policy"])})]
    plan.calls += [(f"iam.delete_{k}_policy", {nm: p["name"], "PolicyName": n}) for n in removed_inline]
    plan.calls += [(f"iam.detach_{k}_policy", {nm: p["name"], "PolicyArn": a}) for a in detached]
    if k == "user":
        plan.calls += [("iam.remove_user_from_group", {"UserName": p["name"], "GroupName": g}) for g in p.get("groups", [])]


def b_azure_least_privilege(plan, p):
    ras = _assignments(plan)
    defs_file = os.path.join(plan.dir, "role_definitions.json")
    defs = _read(defs_file)
    role = p["role"]
    scope = role["AssignableScopes"][0]
    sub = "/".join(scope.split("/")[:3])
    rid = str(uuid.uuid5(uuid.NAMESPACE_URL, role["Name"]))
    new_def = {"id": f"{sub}/providers/Microsoft.Authorization/roleDefinitions/{rid}", "name": rid, "properties": {
        "roleName": role["Name"], "type": "CustomRole", "description": role["Description"], "updatedOn": "now (CloudSentry)",
        "permissions": [{"actions": role["Actions"], "notActions": [], "dataActions": [], "notDataActions": []}],
        "assignableScopes": role["AssignableScopes"]}}
    mine = [a for a in ras if a["properties"]["principalId"] == p["principal_object_id"]]
    an = str(uuid.uuid5(uuid.NAMESPACE_URL, rid + p["principal_object_id"]))
    new_asg = {"id": f"{scope}/providers/Microsoft.Authorization/roleAssignments/{an}", "name": an, "properties": {
        "roleDefinitionId": new_def["id"], "principalId": p["principal_object_id"],
        "principalType": mine[0]["properties"].get("principalType") if mine else "User", "scope": scope,
        "createdOn": "now (CloudSentry)"}}
    plan.before = mine
    plan.state = [a for a in ras if a["properties"]["principalId"] != p["principal_object_id"]] + [new_asg]
    plan.writes[defs_file] = [d for d in defs if d["id"] != new_def["id"]] + [new_def]
    plan.after = {"roleDefinition": new_def, "assignment": new_asg}
    plan.target = f"Role assignments of {p['principal_object_id'][:8]}…"
    plan.calls = [("authorization.role_definitions.create_or_update", {"scope": scope, "role_definition_id": rid,
                   "role_definition": {"role_name": role["Name"], "permissions": [{"actions": role["Actions"]}], "assignable_scopes": [scope]}})]
    plan.calls += [("authorization.role_assignments.delete_by_id", {"role_assignment_id": a["id"]}) for a in mine]
    plan.calls += [("authorization.role_assignments.create", {"scope": scope, "role_assignment_name": an,
                    "parameters": {"role_definition_id": new_def["id"], "principal_id": p["principal_object_id"]}})]


def build_custom_plan(action: str, params: dict, state_dir: str, provider: str, account: str, label: str, ref: dict) -> Plan:
    d = account_dir(state_dir, provider, account)
    plan = Plan(ref, {"action": action, "label": label, "params": params}, d)
    BUILDERS[action](plan, params)
    return plan


BUILDERS = {
    "aws.restrict_trust": b_restrict_trust, "aws.scope_passrole": b_scope_passrole,
    "aws.replace_actions": b_replace_actions, "aws.remove_unused_services": b_remove_unused,
    "aws.require_mfa": b_require_mfa, "aws.deactivate_key": b_deactivate_key,
    "aws.block_public_bucket": b_block_public, "aws.password_policy": b_password_policy,
    "azure.remove_assignment": b_remove_assignment, "azure.revoke_principal": b_revoke_principal, "azure.replace_assignment": b_replace_assignment,
    "azure.delete_role_definition": b_delete_role, "azure.storage_set": b_storage_set,
    "aws.apply_least_privilege": b_aws_least_privilege, "azure.apply_least_privilege": b_azure_least_privilege,
}
