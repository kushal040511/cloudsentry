"""Small, dependency-free evaluators for AWS policy documents and Azure RBAC.

These are deliberately simple (no condition evaluation) - see the
"Limitations" slide: conditions are treated as restricting, never as granting.
"""
from __future__ import annotations

import fnmatch
import json
from typing import Any, Iterable


def as_list(v: Any) -> list:
    if v is None:
        return []
    return v if isinstance(v, list) else [v]


def wild(pattern: str, value: str) -> bool:
    """Case-insensitive glob match used by both IAM and RBAC (* and ?)."""
    return fnmatch.fnmatchcase(value.lower(), pattern.lower())


def statements(doc: Any) -> list[dict]:
    if isinstance(doc, str):
        doc = json.loads(doc)
    if not doc:
        return []
    return as_list(doc.get("Statement"))


# ---------------- AWS ----------------

def action_matches(actions: Iterable[str], not_actions: Iterable[str], action: str) -> bool:
    actions, not_actions = list(actions), list(not_actions)
    if actions:
        return any(wild(a, action) for a in actions)
    if not_actions:  # NotAction: everything except
        return not any(wild(a, action) for a in not_actions)
    return False


def resource_matches(patterns: Iterable[str], arn: str) -> bool:
    return any(wild(p, arn) for p in patterns)


def principal_values(principal: Any) -> list[str]:
    """Flatten a policy Principal block into strings ("*", ARNs, service names)."""
    if principal == "*":
        return ["*"]
    out: list[str] = []
    if isinstance(principal, dict):
        for v in principal.values():
            out += [str(x) for x in as_list(v)]
    return out


def is_public_statement(st: dict) -> bool:
    """Allow statement whose principal is everyone and has no condition."""
    if st.get("Effect") != "Allow" or st.get("Condition"):
        return False
    p = st.get("Principal")
    return p == "*" or "*" in principal_values(p)


# ---------------- Azure ----------------

def scope_covers(scope: str, resource_id: str) -> bool:
    scope = scope.rstrip("/").lower()
    rid = resource_id.lower()
    return scope in ("", "/") or rid == scope or rid.startswith(scope + "/")


def azure_action_allowed(actions, not_actions, action: str) -> bool:
    return any(wild(a, action) for a in actions) and not any(wild(n, action) for n in not_actions)
