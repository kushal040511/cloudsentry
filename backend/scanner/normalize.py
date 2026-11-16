"""Normaliser: AWS IAM + Azure RBAC  ->  one common Inventory.

AWS:   user/role/group policies           -> Grant(actions, resources)
Azure: role assignment (role @ scope)     -> Grant(actions, scope)
Both:  buckets, KMS keys, storage accounts -> Resource(sensitivity from tags)
"""
from __future__ import annotations

from ..models.inventory import Grant, Inventory, Principal, Resource
from .policy import as_list, statements


def _tag(tags, key: str) -> str | None:
    if isinstance(tags, dict):
        return tags.get(key)
    for t in tags or []:
        if (t.get("Key") or t.get("TagKey")) == key:
            return t.get("Value") or t.get("TagValue")
    return None


def _sensitivity(tags) -> str:
    v = (_tag(tags, "data-classification") or "unknown").lower()
    return v if v in ("confidential", "internal", "public") else "unknown"


def scope_label(scope: str) -> str:
    parts = scope.strip("/").split("/")
    if len(parts) == 2:
        return "subscription"
    if "resourceGroups" in parts:
        i = parts.index("resourceGroups")
        rg = parts[i + 1]
        return rg if len(parts) == i + 2 else parts[-1]
    return scope


# ---------------------------------------------------------------- AWS
def _policy_grants(inv: Inventory, principal_id: str, doc, ref_base: str, source: str, via: str, meta: dict):
    inv.policies_evaluated += 1
    for i, st in enumerate(statements(doc)):
        inv.grants.append(Grant(
            principal_id=principal_id, provider="aws", effect=st.get("Effect", "Allow"),
            actions=as_list(st.get("Action")), not_actions=as_list(st.get("NotAction")),
            resources=as_list(st.get("Resource")) or ["*"], source=source, ref=f"{ref_base}#{i}",
            conditions=st.get("Condition"), via=via,
            meta=dict(meta, statement_index=i, sid=st.get("Sid", ""))))


def normalize_aws(inv: Inventory, raw: dict) -> None:
    acct = raw["account"]
    aid, alias = acct["AccountId"], acct.get("AccountAlias") or acct["AccountId"]
    acct_dir = raw.get("_dir")
    iam = raw["iam"]
    managed = {p["Arn"]: p for p in iam.get("Policies", [])}

    def managed_doc(arn):
        p = managed.get(arn)
        if not p:
            return None
        for v in p.get("PolicyVersionList", []):
            if v.get("IsDefaultVersion"):
                return v["Document"]
        return None

    root_id = f"arn:aws:iam::{aid}:root"
    inv.principals[root_id] = Principal(root_id, "root", "aws", alias, "root",
                                        {"mfa": bool(acct.get("AccountSummary", {}).get("AccountMFAEnabled"))})
    inv.accounts.append({"provider": "aws", "id": aid, "name": alias, "dir": acct_dir,
                         "root_mfa": bool(acct.get("AccountSummary", {}).get("AccountMFAEnabled")),
                         "password_policy": acct.get("PasswordPolicy")})

    groups = {g["GroupName"]: g for g in iam.get("GroupDetailList", [])}
    creds = raw.get("credentials", {}).get("Users", {})
    last = raw.get("last_accessed", {})

    def attach_managed(pid, attached, via):
        for a in attached:
            doc = managed_doc(a["PolicyArn"])
            if doc is not None:
                _policy_grants(inv, pid, doc, f"policy:{a['PolicyArn']}", f"managed policy {a['PolicyName']}", via,
                               {"type": "managed", "arn": a["PolicyArn"], "name": a["PolicyName"], "dir": acct_dir})

    for u in iam.get("UserDetailList", []):
        c = creds.get(u["UserName"], {})
        pid = u["Arn"]
        inv.principals[pid] = Principal(pid, u["UserName"], "aws", alias, "user", {
            "created": u.get("CreateDate"), "groups": u.get("GroupList", []),
            "password_enabled": c.get("PasswordEnabled", False), "mfa": bool(c.get("MFADevices")),
            "access_keys": c.get("AccessKeys", []), "expected_cidrs": c.get("ExpectedSourceCidrs", []),
            "last_accessed": last.get(pid), "account_id": aid})
        for p in u.get("UserPolicyList", []):
            _policy_grants(inv, pid, p["PolicyDocument"], f"inline:{pid}:{p['PolicyName']}", f"inline policy {p['PolicyName']}", "",
                           {"type": "inline_user", "user": u["UserName"], "name": p["PolicyName"], "dir": acct_dir})
        attach_managed(pid, u.get("AttachedManagedPolicies", []), "")
        for gname in u.get("GroupList", []):
            g = groups.get(gname, {})
            attach_managed(pid, g.get("AttachedManagedPolicies", []), f"group {gname}")
            for p in g.get("GroupPolicyList", []):
                _policy_grants(inv, pid, p["PolicyDocument"], f"inline:{g['Arn']}:{p['PolicyName']}",
                               f"inline policy {p['PolicyName']}", f"group {gname}",
                               {"type": "inline_group", "group": gname, "name": p["PolicyName"], "dir": acct_dir})

    for r in iam.get("RoleDetailList", []):
        pid = r["Arn"]
        inv.policies_evaluated += 1  # trust policy
        inv.principals[pid] = Principal(pid, r["RoleName"], "aws", alias, "role", {
            "trust": statements(r.get("AssumeRolePolicyDocument")), "created": r.get("CreateDate"),
            "account_id": aid, "admin": False, "last_accessed": last.get(pid)})
        for p in r.get("RolePolicyList", []):
            _policy_grants(inv, pid, p["PolicyDocument"], f"inline:{pid}:{p['PolicyName']}", f"inline policy {p['PolicyName']}", "",
                           {"type": "inline_role", "role": r["RoleName"], "name": p["PolicyName"], "dir": acct_dir})
        attach_managed(pid, r.get("AttachedManagedPolicies", []), "")

    for b in raw.get("s3", {}).get("Buckets", []):
        rid = f"arn:aws:s3:::{b['Name']}"
        inv.policies_evaluated += 1 if b.get("Policy") else 0
        inv.resources[rid] = Resource(rid, b["Name"], "aws", alias, "s3_bucket", _sensitivity(b.get("Tags")), {
            "policy": statements(b.get("Policy")), "bpa": b.get("PublicAccessBlockConfiguration") or {},
            "account_bpa": b.get("AccountPublicAccessBlock") or {},
            "contains": _tag(b.get("Tags"), "contains"), "objects": b.get("ObjectCount"), "dir": acct_dir})
    for k in raw.get("kms", {}).get("Keys", []):
        inv.resources[k["Arn"]] = Resource(k["Arn"], k.get("Alias") or k["KeyId"], "aws", alias, "kms_key",
                                           _sensitivity(k.get("Tags")), {"description": k.get("Description", "")})


# ---------------------------------------------------------------- Azure
def normalize_azure(inv: Inventory, raw: dict) -> None:
    sub = raw["subscription"]
    sid, sname = sub["subscriptionId"], sub.get("displayName") or sub["subscriptionId"]
    sub_scope = f"/subscriptions/{sid}"
    adir = raw.get("_dir")

    inv.resources[sub_scope] = Resource(sub_scope, sname, "azure", sname, "subscription", "internal", {})
    defs = {d["id"].lower(): d for d in raw.get("role_definitions", [])}
    pr = raw.get("principals", {})
    apps = {a["appId"]: a for a in pr.get("applications", [])}

    for u in pr.get("users", []):
        pid = "azure:" + u["id"]
        inv.principals[pid] = Principal(pid, u.get("displayName") or u["userPrincipalName"], "azure", sname, "user", {
            "object_id": u["id"], "upn": u.get("userPrincipalName"), "mail": u.get("mail"),
            "guest": u.get("userType") == "Guest", "enabled": u.get("accountEnabled", True),
            "last_sign_in": (u.get("signInActivity") or {}).get("lastSignInDateTime"),
            "mfa": u.get("mfaRegistered"), "password_enabled": True})
    for s in pr.get("servicePrincipals", []):
        pid = "azure:" + s["id"]
        app = apps.get(s.get("appId"), {})
        inv.principals[pid] = Principal(pid, s["displayName"], "azure", sname, "service_principal", {
            "object_id": s["id"], "app_id": s.get("appId"), "secrets": app.get("passwordCredentials", [])})

    custom = []
    counts: dict[str, int] = {}
    for a in raw.get("role_assignments", []):
        p = a["properties"]
        counts[p["roleDefinitionId"].lower()] = counts.get(p["roleDefinitionId"].lower(), 0) + 1
        d = defs.get(p["roleDefinitionId"].lower())
        if not d:
            continue
        inv.policies_evaluated += 1
        dp = d["properties"]
        pid = "azure:" + p["principalId"]
        if pid not in inv.principals:
            inv.principals[pid] = Principal(pid, p["principalId"], "azure", sname,
                                            "service_principal" if p.get("principalType") == "ServicePrincipal" else "user", {})
        for perm in dp.get("permissions", []):
            inv.grants.append(Grant(
                principal_id=pid, provider="azure", effect="Allow",
                actions=perm.get("actions", []), not_actions=perm.get("notActions", []),
                data_actions=perm.get("dataActions", []), resources=[p["scope"]],
                source=f"{dp['roleName']} role at {scope_label(p['scope'])}", ref=f"assignment:{a['id']}",
                via="role assignment",
                meta={"type": "role_assignment", "assignment_id": a["id"], "role_name": dp["roleName"],
                      "role_type": dp.get("type"), "role_definition_id": d["id"], "scope": p["scope"],
                      "created": p.get("createdOn"), "dir": adir}))
    for d in raw.get("role_definitions", []):
        dp = d["properties"]
        if dp.get("type") == "CustomRole":
            inv.policies_evaluated += 1
            perms = dp.get("permissions", [{}])[0]
            custom.append({"id": d["id"], "name": dp["roleName"], "actions": perms.get("actions", []),
                           "data_actions": perms.get("dataActions", []), "updated": dp.get("updatedOn"),
                           "assignments": counts.get(d["id"].lower(), 0)})

    for s in raw.get("storage_accounts", []):
        rg = scope_label("/".join(s["id"].split("/")[:5]))
        inv.resources[s["id"]] = Resource(s["id"], s["name"], "azure", sname, "storage_account",
                                          _sensitivity(s.get("tags")), dict(s.get("properties", {}),
                                          contains=(s.get("tags") or {}).get("contains"), resource_group=rg, dir=adir))
    inv.accounts.append({"provider": "azure", "id": sid, "name": sname, "dir": adir, "custom_roles": custom})


def normalize(raw: dict) -> Inventory:
    inv = Inventory()
    for a in raw.get("aws", []):
        normalize_aws(inv, a)
    for z in raw.get("azure", []):
        normalize_azure(inv, z)
    return inv


# ---------------------------------------------------------------- activity logs
def _aws_events(inv: Inventory, raw: dict) -> None:
    aid = raw["account"]["AccountId"]
    for e in raw.get("cloudtrail", {}).get("Records", []):
        ui = e.get("userIdentity") or {}
        arn = ui.get("arn") or ""
        if ":assumed-role/" in arn:  # arn:aws:sts::A:assumed-role/Role/session -> role ARN
            acct, rest = arn.split("::")[1].split(":assumed-role/")
            arn = f"arn:aws:iam::{acct}:role/{rest.split('/')[0]}"
        if arn not in inv.principals:
            continue
        svc = (e.get("eventSource") or "").split(".")[0]
        inv.activity.append({
            "provider": "aws", "principal_id": arn, "time": e.get("eventTime"), "service": svc,
            "action": f"{svc}:{e.get('eventName')}", "resources": [r.get("ARN") for r in e.get("resources") or [] if r.get("ARN")],
            "ip": e.get("sourceIPAddress"), "region": e.get("awsRegion"), "key": ui.get("accessKeyId"), "account_id": aid})


def _azure_events(inv: Inventory, raw: dict) -> None:
    by_upn = {(p.attrs.get("upn") or "").lower(): p.id for p in inv.principals.values() if p.provider == "azure"}
    by_mail = {(p.attrs.get("mail") or "").lower(): p.id for p in inv.principals.values() if p.provider == "azure" and p.attrs.get("mail")}
    by_app = {p.attrs.get("app_id"): p.id for p in inv.principals.values() if p.provider == "azure" and p.attrs.get("app_id")}
    by_oid = {p.attrs.get("object_id"): p.id for p in inv.principals.values() if p.provider == "azure"}
    for e in raw.get("activity_log", []):
        caller = (e.get("caller") or "").lower()
        pid = by_upn.get(caller) or by_mail.get(caller) or by_app.get(e.get("caller")) or by_oid.get(e.get("caller"))
        if not pid:
            continue
        op = (e.get("operationName") or {}).get("value", "")
        inv.activity.append({
            "provider": "azure", "principal_id": pid, "time": e.get("eventTimestamp"), "service": "/".join(op.split("/")[:2]),
            "action": op, "resources": [e.get("resourceId")] if e.get("resourceId") else [],
            "ip": (e.get("httpRequest") or {}).get("clientIpAddress"), "region": None, "key": None})


_base_normalize = normalize


def normalize(raw: dict) -> Inventory:  # noqa: F811  (extends the base normaliser with activity data)
    inv = _base_normalize(raw)
    for a in raw.get("aws", []):
        _aws_events(inv, a)
    for z in raw.get("azure", []):
        _azure_events(inv, z)
    inv.activity.sort(key=lambda e: e["time"] or "")
    return inv
