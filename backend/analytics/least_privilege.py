"""Usage-based least-privilege policy generator.

    used      = actions the identity really called (CloudTrail / Azure activity log),
                excluding events flagged as anomalous (an attacker's calls must not be "learned")
    proposed  = a policy that allows exactly `used`, on exactly the resources touched
    removed   = granted permission patterns that matched no used action  (granted - used)

The proposal is verified (every observed call is still allowed) and its security
effect is measured by rebuilding the permission graph with the new policy and
re-running BFS.
"""
from __future__ import annotations

import copy
import os

from ..graph.builder import GraphBuilder, find_paths
from ..models.inventory import Grant
from ..scanner.normalize import scope_label
from ..scanner.policy import action_matches, azure_action_allowed, resource_matches, scope_covers
from .anomaly import analyse

KEEP_POLICIES = {"require-mfa"}


def _generalise(arn: str) -> str:
    if arn.startswith("arn:aws:s3:::") and "/" in arn:
        return arn.split("/")[0] + "/*"
    return arn


def _used_events(inv, pid):
    bad = {(e["time"], e["action"]) for e in analyse(inv.activity).get(pid, {}).get("events", [])}
    evs = [e for e in inv.activity if e["principal_id"] == pid]
    return [e for e in evs if (e["time"], e["action"]) not in bad], len(bad)


def _aws_policy(events):
    by_action: dict[str, set] = {}
    for e in events:
        if e["action"] == "s3:ListBucket":  # bucket-level action: needs the bucket ARN, not objects
            res = {r.split("/")[0] for r in e["resources"]} or {"*"}
        else:
            res = {_generalise(r) for r in e["resources"]} or {"*"}
        by_action.setdefault(e["action"], set()).update(res)
    groups: dict[tuple, list] = {}
    for act, res in by_action.items():
        groups.setdefault(tuple(sorted(res)), []).append(act)
    sts = []
    for i, (res, acts) in enumerate(sorted(groups.items(), key=lambda kv: sorted(kv[1])[0]), 1):
        sts.append({"Sid": f"Observed{i}", "Effect": "Allow", "Action": sorted(acts),
                    "Resource": list(res) if len(res) > 1 else res[0]})
    return {"Version": "2012-10-17", "Statement": sts}, by_action  # noqa


def _common_scope(resource_ids):
    parts = [r.split("/") for r in resource_ids]
    common = []
    for col in zip(*parts):
        if len(set(c.lower() for c in col)) != 1:
            break
        common.append(col[0])
    scope = "/".join(common)
    # trim to a valid scope boundary (subscription / resource group / full resource id)
    segs = scope.strip("/").split("/")
    if len(segs) >= 4 and segs[2].lower() == "resourcegroups":
        if len(segs) >= 8:
            return "/" + "/".join(segs[:8])
        return "/" + "/".join(segs[:4])
    return "/" + "/".join(segs[:2])


def _paths_via(inv, pid, grants_override, now):
    inv2 = copy.copy(inv)
    inv2.grants = grants_override
    G = GraphBuilder(inv2, now=now).build()
    pairs = find_paths(inv2, G)
    return pairs, [k for k, path in pairs.items() if pid in path]


def generate(inv, pid, now, state_dir=None) -> dict:
    p = inv.principals.get(pid)
    if not p:
        raise KeyError("Unknown identity")
    events, excluded = _used_events(inv, pid)
    mine = [g for g in inv.grants if g.principal_id == pid]
    out = {"principal": {"id": pid, "name": p.name, "provider": p.provider, "kind": p.kind, "account": p.account},
           "events": len(events), "excludedAnomalous": excluded}
    if not events:
        out["available"] = False
        out["reason"] = "No activity recorded for this identity, so there is nothing to learn from. Unused identities should be disabled instead."
        return out
    out["available"] = True
    before_pairs, before_via = _paths_via(inv, pid, inv.grants, now)

    if p.provider == "aws":
        policy, used = _aws_policy(events)
        current = []
        for g in mine:
            if g.effect != "Allow":
                continue
            pats = g.actions or [f"NotAction {', '.join(g.not_actions)}"]
            for a in pats:
                hits = sorted(u for u, res in used.items() if action_matches([a], [], u)
                              and any(r == "*" or resource_matches(g.resources, r) for r in res))
                current.append({"pattern": a, "resources": g.resources, "source": g.source + (f" ({g.via})" if g.via else ""),
                                "usedBy": hits, "unused": not hits})
        new_grants = [x for x in inv.grants if x.principal_id != pid or (x.effect == "Deny")]
        for i, st in enumerate(policy["Statement"]):
            new_grants.append(Grant(pid, "aws", "Allow", st["Action"], [], st["Resource"] if isinstance(st["Resource"], list) else [st["Resource"]],
                                    "generated least-privilege policy", f"lp:{pid}#{i}"))
        verified = all(any(action_matches(st["Action"], [], a) and resource_matches(
            st["Resource"] if isinstance(st["Resource"], list) else [st["Resource"]], r) for st in policy["Statement"])
            for a, res in used.items() for r in res if r != "*")
        out.update({"format": "AWS IAM policy", "proposed": policy, "usedActions": sorted(used),
                    "services": {"granted": sorted({c["pattern"].split(":")[0] for c in current if ":" in c["pattern"]} | ({"*"} if any(c["pattern"] == "*" for c in current) else set())),
                                 "used": sorted({a.split(":")[0] for a in used})}})
        groups = p.attrs.get("groups", [])
        apply_params = {"kind": p.kind, "name": p.name, "policy": policy, "groups": groups}
    else:
        ops = sorted({e["action"] for e in events})
        scope = _common_scope([r for e in events for r in e["resources"]])
        role = {"Name": f"{p.name}-least-privilege", "IsCustom": True,
                "Description": f"Generated by CloudSentry from {len(events)} observed operations",
                "Actions": ops, "NotActions": [], "DataActions": [], "AssignableScopes": [scope]}
        current = []
        for g in {g.ref: g for g in mine}.values():
            gs = [x for x in mine if x.ref == g.ref]
            acts = [a for x in gs for a in x.actions]
            nots = [a for x in gs for a in x.not_actions]
            for a in acts:
                hits = sorted(o for o in ops if azure_action_allowed([a], nots, o))
                current.append({"pattern": a, "resources": [g.meta["scope"]], "source": g.source, "usedBy": hits, "unused": not hits})
        new_grants = [x for x in inv.grants if x.principal_id != pid]
        new_grants.append(Grant(pid, "azure", "Allow", ops, [], [scope], f"{role['Name']} role at {scope_label(scope)}", f"lp:{pid}",
                                meta={"scope": scope, "role_name": role["Name"], "role_type": "CustomRole", "assignment_id": f"lp-{pid}"}))
        verified = all(scope_covers(scope, r) for e in events for r in e["resources"])
        policy = role
        out.update({"format": "Azure custom role", "proposed": role, "usedActions": ops,
                    "services": {"granted": sorted({c["pattern"] for c in current}), "used": ops}})
        apply_params = {"principal_object_id": p.attrs.get("object_id"), "role": role}

    after_pairs, after_via = _paths_via(inv, pid, new_grants, now)
    out.update({
        "current": current,
        "removedPatterns": [c["pattern"] for c in current if c["unused"]],
        "narrowed": [{"pattern": c["pattern"], "resources": c["resources"], "to": c["usedBy"]}
                     for c in current if not c["unused"] and ("*" in c["pattern"] or "*" in c["resources"])],
        "verified": verified,
        "impact": {"pathsViaBefore": len(before_via), "pathsViaAfter": len(after_via),
                   "pathsBefore": len(before_pairs), "pathsAfter": len(after_pairs)},
        "apply": {"action": "aws.apply_least_privilege" if p.provider == "aws" else "azure.apply_least_privilege",
                  "params": apply_params},
    })
    return out
