"""Azure RBAC / Entra ID / Storage rules."""
from __future__ import annotations

import os

from ..findings import Finding, days_since, parse_time
from ..normalize import scope_label
from ..policy import azure_action_allowed
from . import rule

PRIV_ACTION = "Microsoft.Authorization/roleAssignments/write"


def _assignments(inv):
    """One entry per role assignment (grants are per permission block)."""
    seen, out = set(), []
    for g in inv.grants:
        if g.provider == "azure" and g.ref not in seen:
            seen.add(g.ref)
            out.append(g)
    return out


def _is_privileged(g) -> bool:
    return azure_action_allowed(g.actions, g.not_actions, PRIV_ACTION)


def _can_write(g) -> bool:
    return azure_action_allowed(g.actions, g.not_actions, "Microsoft.Resources/deployments/write")


def DEPLOY_RG() -> str:
    """Resource group a pipeline identity is narrowed to (demo: rg-web, live lab: cs-lab-rg)."""
    return os.getenv("CLOUDSENTRY_AZURE_DEPLOY_RG") or "rg-web"


def _rg_scope(scope_sub: str, rg: str) -> str:
    return f"{scope_sub}/resourceGroups/{rg}"


@rule("AZ-RBAC-001", "Privileged role at subscription scope for a workload identity", "azure", "critical", "MCSB PA-1, PA-7")
def sp_owner(inv, ctx):
    """A service principal with Owner (or any role that can assign roles) on the whole subscription can take over everything."""
    out = []
    for g in _assignments(inv):
        p = inv.principals.get(g.principal_id)
        scope = g.meta["scope"]
        if not p or p.kind != "service_principal" or scope_label(scope) != "subscription" or not _is_privileged(g):
            continue
        sub = scope.rstrip("/")
        out.append(Finding(
            "AZ-RBAC-001", f"Service principal {p.name} holds {g.meta['role_name']} on the whole subscription", "critical", "azure",
            p.account, f"sp: {p.name}", g.meta["assignment_id"],
            f"{p.name} is assigned {g.meta['role_name']} at subscription scope. It can grant itself or others any role, "
            f"read every storage account key and change every resource.",
            ["Replace Owner with Contributor scoped to the resource groups the pipeline deploys to.",
             "Move role-assignment rights to a separate, human-approved process.",
             "Switch the pipeline to workload identity federation so no client secret is stored."],
            {"roleDefinitionName": g.meta["role_name"], "scope": scope, "principalType": "ServicePrincipal",
             "createdOn": g.meta.get("created")}, [g.ref],
            {"action": "azure.replace_assignment", "label": f"Downgrade to Contributor on {DEPLOY_RG()}",
             "params": {"assignment_id": g.meta["assignment_id"], "new_role": "Contributor", "new_scope": _rg_scope(sub, DEPLOY_RG())}}))
    return out


@rule("AZ-RBAC-003", "Custom role with wildcard permissions", "azure", "high", "MCSB PA-7")
def custom_wildcard(inv, ctx):
    """A custom role with "*" actions is Owner in disguise and is easy to overlook in reviews."""
    out = []
    for g in _assignments(inv):
        if g.meta.get("role_type") != "CustomRole" or "*" not in g.actions:
            continue
        p = inv.principals.get(g.principal_id)
        out.append(Finding(
            "AZ-RBAC-003", f"Custom role {g.meta['role_name']} grants \"*\" to {p.name if p else g.principal_id}", "high", "azure",
            p.account if p else "", f"role: {g.meta['role_name']}", g.meta["assignment_id"],
            f"The custom role {g.meta['role_name']} allows every action and every data action. It is assigned to "
            f"{p.name if p else g.principal_id} at {scope_label(g.meta['scope'])} scope.",
            ["Remove the assignment once the migration is finished.", "Replace the role with a built-in role that matches the task."],
            {"roleName": g.meta["role_name"], "actions": g.actions, "dataActions": g.data_actions, "scope": g.meta["scope"]}, [g.ref],
            {"action": "azure.remove_assignment", "label": "Remove this role assignment",
             "params": {"assignment_id": g.meta["assignment_id"]}}))
    return out


@rule("AZ-RBAC-012", "Custom role is unused", "azure", "low", "MCSB PA-4")
def unused_custom(inv, ctx):
    """Unused custom roles clutter reviews and can be re-assigned by mistake."""
    out = []
    for a in inv.accounts:
        if a["provider"] != "azure":
            continue
        for r in a["custom_roles"]:
            if r["assignments"] == 0:
                age = days_since(r.get("updated"), ctx["now"])
                out.append(Finding(
                    "AZ-RBAC-012", f"Custom role {r['name']} is unused", "low", "azure", a["name"], f"role: {r['name']}", r["id"],
                    f"{r['name']} has no assignments{f' and has not been modified in {age} days' if age else ''}.",
                    ["Delete the custom role definition."], {"assignments": 0, "updatedOn": r.get("updated")},
                    [f"customrole:{r['id']}"],
                    {"action": "azure.delete_role_definition", "label": "Delete the unused role",
                     "params": {"role_definition_id": r["id"]}}, category="hygiene"))
    return out


@rule("AZ-ENTRA-004", "Guest user with write access to production", "azure", "high", "MCSB PA-4")
def guest_write(inv, ctx):
    """External (B2B guest) accounts should not hold write roles on production resources."""
    out = []
    for g in _assignments(inv):
        p = inv.principals.get(g.principal_id)
        if not p or not p.attrs.get("guest") or not _can_write(g):
            continue
        idle = days_since(p.attrs.get("last_sign_in"), ctx["now"])
        out.append(Finding(
            "AZ-ENTRA-004", f"Guest user has {g.meta['role_name']} on {scope_label(g.meta['scope'])}", "high", "azure", p.account,
            p.attrs.get("mail") or p.name, g.meta["assignment_id"],
            f"A B2B guest account holds {g.meta['role_name']} on {scope_label(g.meta['scope'])}."
            + (f" The guest has not signed in for {idle} days." if idle and idle > 30 else ""),
            ["Remove the role assignment.", "Run an access review on guest accounts with production roles."],
            {"userType": "Guest", "roleDefinitionName": g.meta["role_name"], "scope": g.meta["scope"],
             "lastSignIn": p.attrs.get("last_sign_in"), "mfaRegistered": p.attrs.get("mfa")}, [g.ref],
            {"action": "azure.remove_assignment", "label": "Remove the guest's role assignment",
             "params": {"assignment_id": g.meta["assignment_id"]}}))
    return out


@rule("AZ-ENTRA-006", "Privileged user without MFA", "azure", "high", "MCSB IM-6")
def priv_no_mfa(inv, ctx):
    """Users holding write or admin roles must have MFA registered."""
    out = []
    for g in _assignments(inv):
        p = inv.principals.get(g.principal_id)
        if not p or p.kind != "user" or p.attrs.get("guest") or p.attrs.get("mfa") is not False or not _can_write(g):
            continue
        out.append(Finding(
            "AZ-ENTRA-006", f"{p.name} holds {g.meta['role_name']} without MFA", "high", "azure", p.account,
            p.attrs.get("upn") or p.name, f"nomfa:{p.id}",
            f"{p.name} has {g.meta['role_name']} at {scope_label(g.meta['scope'])} scope but has no MFA method registered.",
            ["Require MFA registration with a Conditional Access policy.", "Block sign-in until MFA is registered."],
            {"userPrincipalName": p.attrs.get("upn"), "mfaRegistered": False, "role": g.meta["role_name"]},
            [f"nomfa:{p.id}"], None, "credential"))
    return out


@rule("AZ-ENTRA-009", "App secret valid for more than one year", "azure", "medium", "MCSB IM-8")
def long_secrets(inv, ctx):
    """Long-lived client secrets widen the window if one leaks; prefer certificates or federation."""
    out = []
    for p in inv.principals.values():
        if p.provider != "azure" or p.kind != "service_principal":
            continue
        for s in p.attrs.get("secrets", []):
            start, end = parse_time(s.get("startDateTime")), parse_time(s.get("endDateTime"))
            if start and end and (end - start).days > 365 and end > ctx["now"]:
                out.append(Finding(
                    "AZ-ENTRA-009", f"App {p.name} has a secret valid until {end.date()}", "medium", "azure", p.account,
                    f"app: {p.name}", f"{p.attrs.get('app_id')}:{s.get('keyId')}",
                    f"{p.name} has a client secret valid for {(end - start).days} days. Long-lived secrets widen the window if one leaks.",
                    ["Issue a secret valid for 6 months or less and rotate on a schedule.",
                     "Prefer a certificate, managed identity or workload identity federation."],
                    {"keyId": (s.get("keyId") or "")[:4] + "...", "startDateTime": s.get("startDateTime"), "endDateTime": s.get("endDateTime")},
                    [f"secret:{p.id}"], None, "credential"))
    return out


def _storage(inv):
    return [r for r in inv.resources.values() if r.kind == "storage_account"]


@rule("AZ-STG-003", "Storage account allows anonymous blob access", "azure", "critical", "NIST AC-3")
def storage_public(inv, ctx):
    """allowBlobPublicAccess lets any container be made public. Accounts tagged public (web assets) are accepted."""
    out = []
    for r in _storage(inv):
        if r.attrs.get("allowBlobPublicAccess") and r.sensitivity != "public":
            sev = "critical" if r.sensitivity == "confidential" else "high"
            out.append(Finding(
                "AZ-STG-003", f"Storage account {r.name} allows anonymous blob access", sev, "azure", r.account, r.name, f"public:{r.id}",
                f"allowBlobPublicAccess is true on {r.name}"
                + (f", which holds {r.attrs['contains']}" if r.attrs.get("contains") else "") + ". Any container can be opened to the internet.",
                ["Set allowBlobPublicAccess to false.", "Serve public files from a separate, public-only account."],
                {"allowBlobPublicAccess": True, "data-classification": r.sensitivity}, [f"storage:{r.id}"],
                {"action": "azure.storage_set", "label": "Disable anonymous blob access",
                 "params": {"storage_id": r.id, "properties": {"allowBlobPublicAccess": False}}}, "data"))
    return out


@rule("AZ-STG-005", "Shared key access enabled on confidential storage", "azure", "medium", "MCSB IM-1")
def storage_shared_key(inv, ctx):
    """Account keys bypass Entra ID and RBAC: anyone who can list keys can read all data."""
    out = []
    for r in _storage(inv):
        if r.attrs.get("allowSharedKeyAccess") and r.sensitivity == "confidential":
            out.append(Finding(
                "AZ-STG-005", f"{r.name} accepts shared account keys", "medium", "azure", r.account, r.name, f"sharedkey:{r.id}",
                f"allowSharedKeyAccess is true on {r.name}. Anyone with listKeys permission (e.g. Contributor) can read all data, bypassing data roles.",
                ["Set allowSharedKeyAccess to false and use Entra ID authorisation.", "Rotate both account keys."],
                {"allowSharedKeyAccess": True}, [f"storagekey:{r.id}"],
                {"action": "azure.storage_set", "label": "Disable shared key access",
                 "params": {"storage_id": r.id, "properties": {"allowSharedKeyAccess": False}}}, "data"))
    return out


@rule("AZ-STG-007", "Storage account accepts TLS below 1.2", "azure", "low", "MCSB DP-3")
def storage_tls(inv, ctx):
    """Old TLS versions are vulnerable to downgrade attacks."""
    out = []
    for r in _storage(inv):
        v = r.attrs.get("minimumTlsVersion") or "TLS1_0"
        if v in ("TLS1_0", "TLS1_1"):
            out.append(Finding(
                "AZ-STG-007", f"{r.name} allows {v.replace('_', '.')}", "low", "azure", r.account, r.name, f"tls:{r.id}",
                f"minimumTlsVersion is {v} on {r.name}.", ["Raise minimumTlsVersion to TLS1_2."],
                {"minimumTlsVersion": v}, [f"tls:{r.id}"],
                {"action": "azure.storage_set", "label": "Require TLS 1.2",
                 "params": {"storage_id": r.id, "properties": {"minimumTlsVersion": "TLS1_2"}}}, "hygiene"))
    return out
