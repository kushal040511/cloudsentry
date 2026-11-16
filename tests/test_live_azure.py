"""Live Azure connector test with the Azure SDK and Microsoft Graph replaced by fakes.

The fakes return objects built by the real SDK model classes from real REST JSON,
so this checks the connector's mapping into CloudSentry's raw format, the
'only principals that hold a role' look-up, and the no-premium-licence fallbacks.
"""
import pytest

pytest.importorskip("azure.mgmt.authorization")

from azure.mgmt.authorization.models import RoleAssignment, RoleDefinition  # noqa: E402
from azure.mgmt.storage.models import StorageAccount  # noqa: E402

SUB = "00000000-1111-2222-3333-444444444444"
S = f"/subscriptions/{SUB}"
OWNER = f"{S}/providers/Microsoft.Authorization/roleDefinitions/8e3af657-a8ff-443c-a75c-2fe8c4bcb635"
CONTRIB = f"{S}/providers/Microsoft.Authorization/roleDefinitions/b24988ac-6180-42a0-ab88-20f7382dd24c"
WILD = f"{S}/providers/Microsoft.Authorization/roleDefinitions/aaaaaaaa-0000-0000-0000-000000000001"
SP_OID, ME_OID, APP_ID = "sp-object-1", "me-object-1", "app-id-1"


def _rd(i, name, typ, actions):
    return RoleDefinition.deserialize({"id": i, "name": i.split("/")[-1], "type": "Microsoft.Authorization/roleDefinitions",
                                       "properties": {"roleName": name, "type": typ, "permissions": [{"actions": actions, "notActions": []}],
                                                      "assignableScopes": [S], "updatedOn": "2026-01-01T00:00:00Z"}})


def _ra(n, role, pid, ptype, scope):
    return RoleAssignment.deserialize({"id": f"{scope}/providers/Microsoft.Authorization/roleAssignments/{n}", "name": n,
                                       "properties": {"roleDefinitionId": role, "principalId": pid, "principalType": ptype,
                                                      "scope": scope, "createdOn": "2026-10-01T00:00:00Z"}})


class FakeAuth:
    def __init__(self, *a):
        self.role_definitions = type("RD", (), {"list": lambda _s, scope: [
            _rd(OWNER, "Owner", "BuiltInRole", ["*"]), _rd(CONTRIB, "Contributor", "BuiltInRole", ["*"]),
            _rd(WILD, "CS Lab Wildcard Role", "CustomRole", ["*"])]})()
        self.role_assignments = type("RA", (), {"list_for_subscription": lambda _s: [
            _ra("a1", OWNER, SP_OID, "ServicePrincipal", S), _ra("a2", OWNER, ME_OID, "User", S),
            _ra("a3", WILD, SP_OID, "ServicePrincipal", f"{S}/resourceGroups/cs-lab-rg")]})()


class FakeStorage:
    def __init__(self, *a):
        sa = StorageAccount({"id": f"{S}/resourceGroups/cs-lab-rg/providers/Microsoft.Storage/storageAccounts/cslabx",
                                         "name": "cslabx", "location": "centralindia",
                                         "tags": {"data-classification": "confidential"},
                                         "properties": {"allowBlobPublicAccess": True, "minimumTlsVersion": "TLS1_2"}})
        self.storage_accounts = type("SA", (), {"list": lambda _s: [sa]})()


class Tok:
    token = "t"


class FakeCred:
    def get_token(self, *a):
        return Tok()


class Resp:
    def __init__(self, code, body):
        self.status_code, self._b, self.text = code, body, str(body)

    def json(self):
        return self._b


def fake_get(url, **kw):
    if "/me?" in url:
        return Resp(200, {"id": ME_OID})
    if "applications(appId=" in url:
        return Resp(200, {"appId": APP_ID, "displayName": "cs-lab-ci-pipeline",
                          "passwordCredentials": [{"keyId": "k1", "startDateTime": "2026-10-01T00:00:00Z",
                                                   "endDateTime": "2028-10-01T00:00:00Z"}]})
    if "signInActivity" in url or "userRegistrationDetails" in url:
        return Resp(403, {"error": {"message": "Neither tenant is B2C or tenant doesn't have premium license"}})
    if "eventtypes/management" in url:
        return Resp(200, {"value": []})
    if "api-version=2022-12-01" in url:
        return Resp(200, {"displayName": "Azure for Students"})
    raise AssertionError(url)


def fake_post(url, json=None, **kw):
    assert url.endswith("/directoryObjects/getByIds")
    assert sorted(json["ids"]) == sorted([SP_OID, ME_OID])      # only role holders are looked up
    return Resp(200, {"value": [
        {"@odata.type": "#microsoft.graph.servicePrincipal", "id": SP_OID, "displayName": "cs-lab-ci-pipeline",
         "appId": APP_ID, "servicePrincipalType": "Application"},
        {"@odata.type": "#microsoft.graph.user", "id": ME_OID, "displayName": "Kushal", "userPrincipalName": "k@x.edu",
         "userType": "Member", "accountEnabled": True}]})


def test_azure_live_connector_maps_and_scans(monkeypatch):
    import requests

    from backend.connectors import azure_live
    from backend.scanner.engine import run_rules
    from backend.scanner.normalize import normalize
    from datetime import datetime, timezone

    monkeypatch.setenv("AZURE_SUBSCRIPTION_ID", SUB)
    monkeypatch.setenv("AZURE_SUBSCRIPTION_NAME", "")
    monkeypatch.setattr(azure_live, "azure_credential", lambda: FakeCred())
    monkeypatch.setattr("azure.mgmt.authorization.AuthorizationManagementClient", FakeAuth)
    monkeypatch.setattr("azure.mgmt.storage.StorageManagementClient", FakeStorage)
    monkeypatch.setattr(requests, "get", fake_get)
    monkeypatch.setattr(requests, "post", fake_post)

    raw = azure_live.collect_azure()[0]
    assert raw["subscription"]["ScannerObjectId"] == ME_OID
    assert raw["subscription"]["displayName"] == "Azure for Students"
    assert any("P1" in w for w in raw["warnings"])                  # premium checks skipped, not crashed
    inv = normalize({"aws": [], "azure": [raw]})
    rules = {f.rule for f in run_rules(inv, {"now": datetime(2026, 11, 16, tzinfo=timezone.utc)})}
    assert {"AZ-RBAC-001", "AZ-RBAC-003", "AZ-ENTRA-009", "AZ-STG-003", "AZ-STG-005"} <= rules
