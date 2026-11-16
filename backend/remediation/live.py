"""Execute a remediation plan against the real cloud.

Safety layers:
  1. the user approves the plan in the UI (admin role, optional two-person rule);
  2. the server must be started with CLOUDSENTRY_ALLOW_LIVE_FIX=true;
  3. CloudSentry refuses to change its *own* identity (the scanner user / az login
     user) or anything listed in CLOUDSENTRY_PROTECTED, so it cannot lock itself out;
  4. the cloud permissions given to CloudSentry decide the rest - the remediator
     policy in cloud-setup/ only allows changes to cs-lab-* resources.
Every call is written to the audit log.
"""
from __future__ import annotations

import json
import os


class LiveFixError(RuntimeError):
    pass


def live_fix_enabled() -> bool:
    return os.getenv("CLOUDSENTRY_ALLOW_LIVE_FIX", "false").lower() == "true"


def _load(path, default=None):
    try:
        with open(path, encoding="utf-8") as f:
            return json.load(f)
    except (OSError, ValueError):
        return default


def protected_names(plan) -> set[str]:
    names = {x.strip() for x in os.getenv("CLOUDSENTRY_PROTECTED", "").split(",") if x.strip()}
    acct = _load(os.path.join(plan.dir, "account.json"), {}) or {}
    arn = acct.get("ScannerArn") or ""
    if ":user/" in arn:
        names.add(arn.split("/")[-1])
    elif ":assumed-role/" in arn:
        names.add(arn.split(":assumed-role/")[1].split("/")[0])
    sub = _load(os.path.join(plan.dir, "subscription.json"), {}) or {}
    if sub.get("ScannerObjectId"):
        names.add(sub["ScannerObjectId"])
    return names


def check_protected(plan) -> None:
    """Raise if the plan would change CloudSentry's own identity or a protected one."""
    names = protected_names(plan)
    if not names:
        return
    owners = {a["id"]: a["properties"]["principalId"]
              for a in _load(os.path.join(plan.dir, "role_assignments.json"), []) or []}
    for call, args in plan.calls:
        for k in ("UserName", "RoleName", "GroupName"):
            if args.get(k) in names:
                raise PermissionError(f"Refused: {call} would change {args[k]}, which is CloudSentry's own (or a protected) "
                                      f"identity. Fix it by hand or remove it from CLOUDSENTRY_PROTECTED.")
        rid = args.get("role_assignment_id")
        if rid and owners.get(rid) in names:
            raise PermissionError("Refused: this would remove a role assignment of the identity CloudSentry signs in with.")
        params = args.get("parameters")
        if isinstance(params, dict) and params.get("principal_id") in names and call.endswith("delete_by_id"):
            raise PermissionError("Refused: this would change the identity CloudSentry signs in with.")


def azure_emulator_url() -> str:
    """AZURE_EMULATOR_URL points CloudSentry at the local Azure emulator (python -m backend.cli emulator)."""
    return (os.getenv("AZURE_EMULATOR_URL") or "").rstrip("/")


class _EmulatorToken:
    """The emulator accepts any token; this avoids needing an Azure sign-in."""
    def get_token(self, *scopes, **kw):
        import time
        from azure.core.credentials import AccessToken
        return AccessToken("cloudsentry-emulator-token", int(time.time()) + 3600)


def azure_client_kwargs() -> dict:
    """Extra arguments for Azure SDK clients: the emulator's address and its self-signed certificate."""
    url = azure_emulator_url()
    if not url:
        return {}
    import urllib3
    urllib3.disable_warnings()   # local self-signed certificate
    return {"base_url": url, "connection_verify": False}


def azure_credential():
    """Service principal from .env if filled in, otherwise the `az login` session."""
    if azure_emulator_url():
        return _EmulatorToken()
    from azure.identity import AzureCliCredential, ClientSecretCredential
    t, c, s = os.getenv("AZURE_TENANT_ID", ""), os.getenv("AZURE_CLIENT_ID", ""), os.getenv("AZURE_CLIENT_SECRET", "")
    if t and c and s and not any(v.startswith("your-") for v in (t, c, s)):
        return ClientSecretCredential(t, c, s)
    return AzureCliCredential(process_timeout=30)


def apply_live(plan) -> list[str]:
    if not live_fix_enabled():
        raise PermissionError("Live remediation is disabled. Set CLOUDSENTRY_ALLOW_LIVE_FIX=true to allow changes.")
    check_protected(plan)
    done = []
    for call, args in plan.calls:
        try:
            _run(call, args)
        except Exception as exc:  # report exactly how far we got
            msg = getattr(exc, "response", {}).get("Error", {}).get("Message") if hasattr(exc, "response") else None
            raise LiveFixError(f"{call} failed: {msg or exc}. "
                               + (f"Already applied: {', '.join(done)}." if done else "Nothing was changed.")) from exc
        done.append(call)
    return done


def _run(call, args):
    service, _, method = call.partition(".")
    if service in ("iam", "s3"):
        from ..connectors.aws_live import session
        client = session().client(service)
        if method == "create_policy_version":  # IAM keeps max 5 versions
            vers = client.list_policy_versions(PolicyArn=args["PolicyArn"])["Versions"]
            if len(vers) >= 5:
                oldest = sorted([v for v in vers if not v["IsDefaultVersion"]], key=lambda v: v["CreateDate"])[0]
                client.delete_policy_version(PolicyArn=args["PolicyArn"], VersionId=oldest["VersionId"])
        getattr(client, method)(**args)
        return
    cred, sub = azure_credential(), os.environ["AZURE_SUBSCRIPTION_ID"]
    if service == "authorization":
        from azure.mgmt.authorization import AuthorizationManagementClient
        from azure.mgmt.authorization.models import Permission, RoleAssignmentCreateParameters, RoleDefinition
        c = AuthorizationManagementClient(cred, sub, **azure_client_kwargs())
        group, _, fn = method.partition(".")
        args = dict(args)
        if method == "role_assignments.create":
            args["parameters"] = RoleAssignmentCreateParameters(**args["parameters"])
        if method == "role_definitions.create_or_update":
            rd = args["role_definition"]
            args["role_definition"] = RoleDefinition(role_name=rd["role_name"], role_type="CustomRole",
                                                     permissions=[Permission(actions=x["actions"]) for x in rd["permissions"]],
                                                     assignable_scopes=rd["assignable_scopes"])
        getattr(getattr(c, group), fn)(**args)
    elif service == "storage":
        from azure.mgmt.storage import StorageManagementClient
        from azure.mgmt.storage.models import StorageAccountUpdateParameters
        c = StorageManagementClient(cred, sub, **azure_client_kwargs())
        c.storage_accounts.update(args["resource_group_name"], args["account_name"],
                                  StorageAccountUpdateParameters(**args["parameters"]))
    else:
        raise ValueError(f"Unknown call {call}")
