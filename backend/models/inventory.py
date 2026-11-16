"""Provider-neutral data model.

Every connector produces raw provider data. The normaliser turns AWS IAM and
Azure RBAC into these four shapes, so rules, the graph and scoring can treat
both clouds the same way: a *principal* holds *grants* of *actions* on
*resources*.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

SENSITIVITY_RANK = {"confidential": 3, "internal": 2, "public": 1, "unknown": 1}


@dataclass
class Principal:
    id: str                      # ARN (AWS) or "azure:<objectId>"
    name: str
    provider: str                # "aws" | "azure"
    account: str                 # account alias / subscription name
    kind: str                    # user | role | group | service_principal | root
    attrs: dict[str, Any] = field(default_factory=dict)


@dataclass
class Resource:
    id: str                      # ARN or Azure resource id
    name: str
    provider: str
    account: str
    kind: str                    # s3_bucket | kms_key | storage_account | subscription | resource_group
    sensitivity: str = "unknown"  # confidential | internal | public | unknown
    attrs: dict[str, Any] = field(default_factory=dict)


@dataclass
class Grant:
    """One permission statement that applies to a principal."""
    principal_id: str
    provider: str
    effect: str                  # Allow | Deny
    actions: list[str]
    not_actions: list[str]
    resources: list[str]         # AWS ARNs/patterns, or Azure scopes
    source: str                  # human readable: "inline policy deploy-inline"
    ref: str                     # stable id used to link findings to graph edges
    data_actions: list[str] = field(default_factory=list)
    conditions: dict[str, Any] | None = None
    via: str = ""                # e.g. "group data-team" or "role assignment"
    meta: dict[str, Any] = field(default_factory=dict)


@dataclass
class Inventory:
    principals: dict[str, Principal] = field(default_factory=dict)
    resources: dict[str, Resource] = field(default_factory=dict)
    grants: list[Grant] = field(default_factory=list)
    accounts: list[dict[str, Any]] = field(default_factory=list)
    activity: list[dict[str, Any]] = field(default_factory=list)   # normalised CloudTrail / Azure activity events
    policies_evaluated: int = 0

    def grants_for(self, principal_id: str) -> list[Grant]:
        return [g for g in self.grants if g.principal_id == principal_id]

    def stats(self) -> dict[str, int]:
        return {
            "identities": len([p for p in self.principals.values() if p.kind != "root"]),
            "resources": len(self.resources),
            "grants": len(self.grants),
            "policies": self.policies_evaluated,
            "events": len(self.activity),
        }
