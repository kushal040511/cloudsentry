"""A small local emulator for the parts of Azure that CloudSentry uses.

Azure has no official emulator for role-based access control, so this one speaks just the REST
endpoints CloudSentry calls, in Azure's real JSON format:

  Azure Resource Manager  roleDefinitions / roleAssignments (list, create, delete),
                          storageAccounts (list, update), subscription, activity log
  Microsoft Graph         /me, directoryObjects/getByIds, applications, users, MFA report

The real Azure SDK (azure-mgmt-authorization, azure-mgmt-storage) talks to it over HTTPS (a
self-signed local certificate), so CloudSentry's live Azure connector and live fixes run unchanged.
It starts with the same lab as cloud-setup/azure/lab.sh, plus a guest user and a short scripted
activity history (including one simulated suspicious event) so every feature can be shown.
Everything is in memory; nothing leaves your computer.
"""
from __future__ import annotations

import copy
import re
import threading
import uuid
from datetime import datetime, timedelta, timezone

SUB = "5f6c1e2a-7b3d-4c8e-9a10-c5e7a0e1b2d3"
TENANT = "0d2f4a6c-8e10-4b12-a314-e516f718a91b"
SUB_NAME = "cloudsentry-azure-emulator"
S = f"/subscriptions/{SUB}"
RG = "cs-lab-rg"
RGS = f"{S}/resourceGroups/{RG}"
AUTH = "/providers/Microsoft.Authorization"

ME = "a1b2c3d4-0001-4000-8000-00000000a001"          # the signed-in lab admin (protected)
GUEST = "a1b2c3d4-0002-4000-8000-00000000a002"
SP = "a1b2c3d4-0003-4000-8000-00000000a003"
APP_ID = "b7c8d9e0-0003-4000-8000-00000000b003"

OWNER = "8e3af657-a8ff-443c-a75c-2fe8c4bcb635"       # real built-in role IDs
CONTRIB = "b24988ac-6180-42a0-ab88-20f7382dd24c"
READER = "acdd72a7-3385-48ef-bd42-f606fba81ae7"
WILD = "c0ffee00-0000-4000-8000-00000000c001"
UNUSED = "c0ffee00-0000-4000-8000-00000000c002"


def _iso(dt):
    return dt.strftime("%Y-%m-%dT%H:%M:%SZ")


def _rd(rid, name, typ, actions, not_actions=(), scopes=("/",), desc=""):
    return {"id": f"{S}{AUTH}/roleDefinitions/{rid}", "name": rid, "type": "Microsoft.Authorization/roleDefinitions",
            "properties": {"roleName": name, "type": typ, "description": desc, "updatedOn": "2026-09-01T10:00:00Z",
                           "permissions": [{"actions": list(actions), "notActions": list(not_actions),
                                            "dataActions": [], "notDataActions": []}],
                           "assignableScopes": list(scopes)}}


def _ra(scope, role, pid, ptype, created="2026-10-02T09:00:00Z"):
    n = str(uuid.uuid5(uuid.NAMESPACE_URL, scope + role + pid))
    return {"id": f"{scope}{AUTH}/roleAssignments/{n}", "name": n, "type": "Microsoft.Authorization/roleAssignments",
            "properties": {"roleDefinitionId": f"{S}{AUTH}/roleDefinitions/{role}", "principalId": pid,
                           "principalType": ptype, "scope": scope, "createdOn": created}}


def initial_state(now: datetime | None = None) -> dict:
    now = now or datetime.now(timezone.utc)
    defs = [
        _rd(OWNER, "Owner", "BuiltInRole", ["*"], desc="Grants full access to manage all resources."),
        _rd(CONTRIB, "Contributor", "BuiltInRole", ["*"],
            ["Microsoft.Authorization/*/Delete", "Microsoft.Authorization/*/Write",
             "Microsoft.Authorization/elevateAccess/Action"], desc="Manage resources, but not access."),
        _rd(READER, "Reader", "BuiltInRole", ["*/read"], desc="View all resources."),
        _rd(WILD, "CS Lab Wildcard Role", "CustomRole", ["*"], scopes=[RGS],
            desc="CloudSentry lab: wildcard custom role (Owner in disguise)"),
        _rd(UNUSED, "CS Lab Unused Role", "CustomRole", ["Microsoft.Storage/storageAccounts/read"], scopes=[RGS],
            desc="CloudSentry lab: unused custom role"),
    ]
    assigns = [
        _ra(S, OWNER, ME, "User", "2026-09-01T10:00:00Z"),
        _ra(S, OWNER, SP, "ServicePrincipal"),                 # AZ-RBAC-001
        _ra(RGS, WILD, SP, "ServicePrincipal"),                # AZ-RBAC-003
        _ra(RGS, CONTRIB, GUEST, "User"),                      # AZ-ENTRA-004
    ]
    users = {
        ME: {"id": ME, "displayName": "Lab Admin (emulator sign-in)", "userPrincipalName": "labadmin@cloudsentry-emulator.onmicrosoft.com",
             "mail": None, "userType": "Member", "accountEnabled": True,
             "signInActivity": {"lastSignInDateTime": _iso(now - timedelta(hours=1))}, "mfa": True},
        GUEST: {"id": GUEST, "displayName": "Partner Contractor (guest)",
                "userPrincipalName": "contractor_partner-studio.example#EXT#@cloudsentry-emulator.onmicrosoft.com",
                "mail": "contractor@partner-studio.example", "userType": "Guest", "accountEnabled": True,
                "signInActivity": {"lastSignInDateTime": _iso(now - timedelta(hours=3))}, "mfa": False},
    }
    sps = {SP: {"id": SP, "displayName": "cs-lab-ci-pipeline", "appId": APP_ID, "servicePrincipalType": "Application"}}
    apps = {APP_ID: {"appId": APP_ID, "displayName": "cs-lab-ci-pipeline", "passwordCredentials": [{
        "keyId": "5ec2e7a1-0000-4000-8000-0000000000aa", "displayName": "ci secret",
        "startDateTime": _iso(now - timedelta(days=40)), "endDateTime": _iso(now + timedelta(days=690))}]}}
    storage = [{"id": f"{RGS}/providers/Microsoft.Storage/storageAccounts/cslabemulator01", "name": "cslabemulator01",
                "type": "Microsoft.Storage/storageAccounts", "location": "centralindia", "kind": "StorageV2",
                "sku": {"name": "Standard_LRS"},
                "tags": {"data-classification": "confidential", "contains": "sample customer records (fake)"},
                "properties": {"allowBlobPublicAccess": True, "allowSharedKeyAccess": True, "minimumTlsVersion": "TLS1_2",
                               "supportsHttpsTrafficOnly": True, "provisioningState": "Succeeded"}}]
    return {"defs": defs, "assigns": assigns, "users": users, "sps": sps, "apps": apps, "storage": storage,
            "activity": _activity(now, storage[0]["id"])}


def _activity(now, sa_id):
    """A scripted 3-week history: normal work by the admin and the guest, then one simulated
    suspicious event (the guest lists storage keys at 02:14 from a never-seen network)."""
    ev = []

    def add(t, caller, op, rid, ip):
        ev.append({"eventTimestamp": _iso(t), "caller": caller, "operationName": {"value": op},
                   "resourceId": rid, "httpRequest": {"clientIpAddress": ip}, "status": {"value": "Succeeded"},
                   "subscriptionId": SUB, "correlationId": str(uuid.uuid4())})
    admin = "labadmin@cloudsentry-emulator.onmicrosoft.com"
    guest = "contractor@partner-studio.example"
    start = (now - timedelta(days=21)).replace(hour=0, minute=0, second=0, microsecond=0)
    for d in range(20):
        day = start + timedelta(days=d)
        if day.weekday() < 5:
            add(day + timedelta(hours=10, minutes=5 * d % 50), admin, "Microsoft.Resources/subscriptions/resourceGroups/read", RGS, "49.204.11.20")
            add(day + timedelta(hours=11, minutes=7 * d % 50), admin, "Microsoft.Storage/storageAccounts/read", sa_id, "49.204.11.20")
            if d % 2 == 0:
                add(day + timedelta(hours=15, minutes=3 * d % 40), guest, "Microsoft.Storage/storageAccounts/read", sa_id, "103.21.58.40")
    add(now - timedelta(hours=3, minutes=12), guest, "Microsoft.Storage/storageAccounts/listKeys/action", sa_id, "45.155.205.233")
    add(now - timedelta(hours=3, minutes=10), guest, "Microsoft.Storage/storageAccounts/listKeys/action", sa_id, "45.155.205.233")
    return ev


def create_app(state: dict | None = None):
    from flask import Flask, jsonify, request

    app = Flask("cloudsentry-azure-emulator")
    st = state or initial_state()
    lock = threading.Lock()

    def err(code, msg, status):
        return jsonify({"error": {"code": code, "message": msg}}), status

    def principal(pid):
        if pid in st["users"]:
            u = dict(st["users"][pid])
            u.pop("mfa", None)
            u.pop("signInActivity", None)
            return dict(u, **{"@odata.type": "#microsoft.graph.user"})
        if pid in st["sps"]:
            return dict(st["sps"][pid], **{"@odata.type": "#microsoft.graph.servicePrincipal"})
        return None

    @app.route("/<path:raw>", methods=["GET", "PUT", "PATCH", "DELETE", "POST"])
    def any_route(raw):
        p = "/" + re.sub(r"/+", "/", raw).strip("/")
        low = p.lower()
        m = request.method
        with lock:
            # ---------------- Microsoft Graph
            if low.startswith("/v1.0/"):
                g = p[len("/v1.0"):]
                if g == "/me":
                    return jsonify({"id": ME, "displayName": st["users"][ME]["displayName"]})
                if g == "/directoryObjects/getByIds" and m == "POST":
                    ids = (request.get_json(silent=True) or {}).get("ids", [])
                    return jsonify({"value": [o for o in (principal(i) for i in ids) if o]})
                mm = re.match(r"/(applications|servicePrincipals)\(appId='([^']+)'\)$", g)
                if mm:
                    if mm.group(1) == "applications" and mm.group(2) in st["apps"]:
                        return jsonify(st["apps"][mm.group(2)])
                    sp = next((x for x in st["sps"].values() if x["appId"] == mm.group(2)), None)
                    return jsonify(sp) if sp and mm.group(1) == "servicePrincipals" else err("Request_ResourceNotFound", "not found", 404)
                mm = re.match(r"/users/([^/?]+)$", g)
                if mm and mm.group(1) in st["users"]:
                    u = st["users"][mm.group(1)]
                    return jsonify({"id": u["id"], "signInActivity": u.get("signInActivity")})
                if g == "/reports/authenticationMethods/userRegistrationDetails":
                    return jsonify({"value": [{"id": u["id"], "isMfaRegistered": u["mfa"]} for u in st["users"].values()]})
                return err("Request_ResourceNotFound", f"emulator: {g} not supported", 404)

            # ---------------- Azure Resource Manager
            if low == f"/subscriptions/{SUB}":
                return jsonify({"id": S, "subscriptionId": SUB, "displayName": SUB_NAME, "state": "Enabled", "tenantId": TENANT})
            if low.endswith("/providers/microsoft.insights/eventtypes/management/values"):
                return jsonify({"value": st["activity"]})
            # role definitions
            mm = re.match(r"(.*)/providers/microsoft\.authorization/roledefinitions(?:/([^/]+))?$", low)
            if mm:
                rid = mm.group(2)
                if not rid and m == "GET":
                    return jsonify({"value": st["defs"]})
                cur = next((d for d in st["defs"] if d["name"].lower() == rid), None)
                if m == "GET":
                    return jsonify(cur) if cur else err("RoleDefinitionDoesNotExist", "not found", 404)
                if m == "DELETE":
                    if cur and any(a["properties"]["roleDefinitionId"].lower().endswith(rid) for a in st["assigns"]):
                        return err("RoleDefinitionHasAssignments", "Role definition has assignments", 409)
                    st["defs"] = [d for d in st["defs"] if d is not cur]
                    return (jsonify(cur), 200) if cur else ("", 204)
                if m == "PUT":
                    body = (request.get_json(silent=True) or {}).get("properties", {})
                    new = _rd(rid, body.get("roleName"), "CustomRole", [], scopes=body.get("assignableScopes", [RGS]),
                              desc=body.get("description", ""))
                    new["properties"]["permissions"] = [dict({"notActions": [], "dataActions": [], "notDataActions": []}, **x)
                                                        for x in body.get("permissions", [])]
                    new["properties"]["updatedOn"] = _iso(datetime.now(timezone.utc))
                    st["defs"] = [d for d in st["defs"] if d["name"].lower() != rid] + [new]
                    return jsonify(new), 201
            # role assignments
            mm = re.match(r"(.*)/providers/microsoft\.authorization/roleassignments(?:/([^/]+))?$", p, re.I)
            if mm:
                scope, name = mm.group(1), mm.group(2)
                if not name and m == "GET":
                    return jsonify({"value": st["assigns"]})
                cur = next((a for a in st["assigns"] if a["name"].lower() == (name or "").lower()), None)
                if m == "GET":
                    return jsonify(cur) if cur else err("RoleAssignmentNotFound", "not found", 404)
                if m == "DELETE":
                    st["assigns"] = [a for a in st["assigns"] if a is not cur]
                    return (jsonify(cur), 200) if cur else ("", 204)
                if m == "PUT":
                    body = (request.get_json(silent=True) or {}).get("properties", {})
                    pid = body.get("principalId")
                    ptype = body.get("principalType") or ("ServicePrincipal" if pid in st["sps"] else "User")
                    new = {"id": f"{scope}{AUTH}/roleAssignments/{name}", "name": name,
                           "type": "Microsoft.Authorization/roleAssignments",
                           "properties": {"roleDefinitionId": body.get("roleDefinitionId"), "principalId": pid,
                                          "principalType": ptype, "scope": scope, "createdOn": _iso(datetime.now(timezone.utc))}}
                    st["assigns"] = [a for a in st["assigns"] if a["name"].lower() != name.lower()] + [new]
                    return jsonify(new), 201
            # storage accounts
            if low == f"/subscriptions/{SUB}/providers/microsoft.storage/storageaccounts" and m == "GET":
                return jsonify({"value": st["storage"]})
            mm = re.match(r".*/providers/microsoft\.storage/storageaccounts/([^/]+)$", low)
            if mm:
                sa = next((s for s in st["storage"] if s["name"].lower() == mm.group(1)), None)
                if not sa:
                    return err("ResourceNotFound", "storage account not found", 404)
                if m == "PATCH":
                    body = request.get_json(silent=True) or {}
                    sa["properties"].update(body.get("properties", {}))
                    if body.get("tags") is not None:
                        sa["tags"] = body["tags"]
                return jsonify(copy.deepcopy(sa))
            return err("NotSupportedByEmulator", f"{m} {p} is not emulated", 404)

    return app


def start(port: int = 5006):
    """Start the emulator over HTTPS (self-signed) in a background thread. Returns the server."""
    import logging

    from werkzeug.serving import make_server
    logging.getLogger("werkzeug").setLevel(logging.ERROR)
    srv = make_server("127.0.0.1", port, create_app(), threaded=True, ssl_context="adhoc")
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    return srv
