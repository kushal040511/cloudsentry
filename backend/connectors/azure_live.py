"""Live Azure connector (read-only). Produces the same raw shape as demo/azure/*.

Sign-in: the simplest way is `az login` (Azure CLI) - CloudSentry then uses that
session. A service principal in .env (AZURE_TENANT_ID / AZURE_CLIENT_ID /
AZURE_CLIENT_SECRET) is used instead when filled in. The identity needs Reader on
the subscription; directory look-ups use Microsoft Graph.

Privacy and scale: we do NOT list every user in the tenant (a university tenant can
hold thousands of students). Only the identities that actually hold a role on the
subscription are looked up, with one Graph `getByIds` call.

Features that need an Entra ID P1/P2 licence (sign-in activity, MFA registration
report) are optional: without the licence they are skipped with a warning.
"""
from __future__ import annotations

import os

from ..remediation.live import azure_client_kwargs, azure_credential, azure_emulator_url



def _arm() -> str:
    return azure_emulator_url() or "https://management.azure.com"


def _graph_base() -> str:
    return (azure_emulator_url() + "/v1.0") if azure_emulator_url() else "https://graph.microsoft.com/v1.0"


def _verify() -> bool:
    return not azure_emulator_url()   # the local emulator uses a self-signed certificate


def azure_configured() -> bool:
    sub = os.getenv("AZURE_SUBSCRIPTION_ID", "")
    return bool(sub) and not sub.startswith("your-")


def _get(token, url, warnings, what):
    import requests
    out = []
    while url:
        r = requests.get(url, headers={"Authorization": f"Bearer {token}"}, timeout=30, verify=_verify())
        if r.status_code >= 400:
            warnings.append(f"Azure {what}: HTTP {r.status_code} {_msg(r)}")
            return None
        body = r.json()
        if "value" not in body:
            return body
        out += body["value"]
        url = body.get("@odata.nextLink") or body.get("nextLink")
    return out


def _msg(r):
    try:
        return r.json().get("error", {}).get("message", "")[:160]
    except ValueError:
        return r.text[:160]


def collect_azure() -> list[dict]:
    import requests
    from azure.mgmt.authorization import AuthorizationManagementClient
    from azure.mgmt.storage import StorageManagementClient

    if azure_emulator_url():
        import urllib3
        urllib3.disable_warnings()
    GRAPH, ARM, kw = _graph_base(), _arm(), azure_client_kwargs()
    warnings: list[str] = []
    sub_id = os.environ["AZURE_SUBSCRIPTION_ID"]
    cred = azure_credential()
    auth = AuthorizationManagementClient(cred, sub_id, **kw)
    scope = f"/subscriptions/{sub_id}"
    arm = cred.get_token("https://management.azure.com/.default").token

    sub_info = _get(arm, f"{ARM}{scope}?api-version=2022-12-01", warnings, "subscription") or {}

    # --- role definitions (built-in + custom) in the REST shape
    role_defs = []
    for d in auth.role_definitions.list(scope):
        x = d.as_dict()
        role_defs.append({"id": x["id"], "name": x["name"], "properties": {
            "roleName": x.get("role_name"), "type": x.get("role_type"), "description": x.get("description", ""),
            "updatedOn": str(x.get("updated_on") or ""),
            "permissions": [{"actions": p.get("actions", []), "notActions": p.get("not_actions", []),
                             "dataActions": p.get("data_actions", []), "notDataActions": p.get("not_data_actions", [])}
                            for p in x.get("permissions", [])],
            "assignableScopes": x.get("assignable_scopes", [])}})

    # --- role assignments on (or inherited by) the subscription
    assignments = []
    for a in auth.role_assignments.list_for_subscription():
        a = a.as_dict()
        assignments.append({"id": a["id"], "name": a["name"], "properties": {
            "roleDefinitionId": a["role_definition_id"], "principalId": a["principal_id"],
            "principalType": a.get("principal_type"), "scope": a["scope"], "createdOn": str(a.get("created_on") or "")}})

    # --- storage accounts
    storage = []
    for s in StorageManagementClient(cred, sub_id, **kw).storage_accounts.list():
        p = getattr(s, "properties", None) or s           # newer SDKs nest these under .properties
        val = lambda k: getattr(getattr(p, k, None), "value", getattr(p, k, None))  # noqa: E731  (enum -> plain string)
        storage.append({"id": s.id, "name": s.name, "location": s.location, "tags": dict(s.tags or {}), "properties": {
            "allowBlobPublicAccess": bool(val("allow_blob_public_access")),
            "allowSharedKeyAccess": val("allow_shared_key_access") is not False,
            "minimumTlsVersion": val("minimum_tls_version"), "supportsHttpsTrafficOnly": val("enable_https_traffic_only")}})

    # --- directory: only the principals that hold a role here
    principals = {"users": [], "servicePrincipals": [], "applications": []}
    scanner_oid = None
    try:
        g = cred.get_token("https://graph.microsoft.com/.default").token
        me = _get(g, f"{GRAPH}/me?$select=id", [], "me")  # fails for a service principal; that's fine
        scanner_oid = (me or {}).get("id")
        if not scanner_oid and os.getenv("AZURE_CLIENT_ID", "") and not os.getenv("AZURE_CLIENT_ID").startswith("your-"):
            sp = _get(g, f"{GRAPH}/servicePrincipals(appId='{os.getenv('AZURE_CLIENT_ID')}')?$select=id", [], "sp")
            scanner_oid = (sp or {}).get("id")
        ids = sorted({a["properties"]["principalId"] for a in assignments})
        for i in range(0, len(ids), 1000):
            r = requests.post(f"{GRAPH}/directoryObjects/getByIds", headers={"Authorization": f"Bearer {g}"}, timeout=30, verify=_verify(),
                              json={"ids": ids[i:i + 1000], "types": ["user", "servicePrincipal", "group"]})
            if r.status_code >= 400:
                warnings.append(f"Azure directory look-up: HTTP {r.status_code} {_msg(r)} - identities shown by ID only")
                break
            for o in r.json().get("value", []):
                t = o.get("@odata.type", "")
                if t.endswith("user"):
                    principals["users"].append({k: o.get(k) for k in ("id", "displayName", "userPrincipalName", "mail",
                                                                       "userType", "accountEnabled")})
                elif t.endswith("servicePrincipal"):
                    principals["servicePrincipals"].append({k: o.get(k) for k in ("id", "displayName", "appId", "servicePrincipalType")})
        # app secrets (only for apps registered in this tenant)
        for sp in principals["servicePrincipals"]:
            if sp.get("servicePrincipalType") != "Application":
                continue
            app = _get(g, f"{GRAPH}/applications(appId='{sp['appId']}')?$select=appId,displayName,passwordCredentials", [], "app")
            if app and app.get("appId"):
                principals["applications"].append({k: app.get(k) for k in ("appId", "displayName", "passwordCredentials")})
        # premium-only extras
        lic = []
        for u in principals["users"]:
            x = _get(g, f"{GRAPH}/users/{u['id']}?$select=id,signInActivity", lic, "sign-in activity")
            if x is None:
                break
            u["signInActivity"] = x.get("signInActivity")
        reg = _get(g, f"{GRAPH}/reports/authenticationMethods/userRegistrationDetails", lic, "MFA report")
        if reg is not None:
            m = {r["id"]: r.get("isMfaRegistered") for r in reg}
            for u in principals["users"]:
                u["mfaRegistered"] = m.get(u["id"])
        if lic:
            warnings.append("Azure: sign-in activity / MFA registration need an Entra ID P1 licence - those checks were skipped")
    except Exception as exc:  # Graph is optional; RBAC + storage results still count
        warnings.append(f"Azure directory (Microsoft Graph) unavailable: {exc}")

    # --- activity log (free, last 30 days) for anomaly detection
    activity = []
    try:
        from datetime import datetime, timedelta, timezone
        since = (datetime.now(timezone.utc) - timedelta(days=30)).strftime("%Y-%m-%dT%H:%M:%SZ")
        url = (f"{ARM}{scope}/providers/Microsoft.Insights/eventtypes/management/values"
               f"?api-version=2015-04-01&$filter=eventTimestamp ge '{since}'")
        while url and len(activity) < 3000:
            r = requests.get(url, headers={"Authorization": f"Bearer {arm}"}, timeout=30, verify=_verify())
            if r.status_code >= 400:
                warnings.append(f"Azure activity log: HTTP {r.status_code} {_msg(r)}")
                break
            body = r.json()
            activity += body.get("value", [])
            url = body.get("nextLink")
    except Exception as exc:
        warnings.append(f"Azure activity log: {exc}")

    return [{"activity_log": activity,
             "subscription": {"subscriptionId": sub_id, "ScannerObjectId": scanner_oid,
                              "displayName": os.getenv("AZURE_SUBSCRIPTION_NAME") or sub_info.get("displayName") or sub_id},
             "role_definitions": role_defs, "role_assignments": assignments,
             "principals": principals, "storage_accounts": storage, "warnings": warnings}]
