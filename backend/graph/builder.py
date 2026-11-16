"""Permission graph + BFS attack-path discovery.

Nodes  : entry points (internet, any AWS account, leaked key, phished password,
         leaked client secret, partner tenant), identities, roles / role
         assignments, compute created by an attacker, and data resources.
Edges  : "can reach" relations. Each edge keeps one or more *ways* it is
         possible; each way lists the refs (policy statements, trust
         policies, settings) it depends on. A fix removes refs, so an edge
         disappears only when every way is broken.
"""
from __future__ import annotations

from collections import deque

import networkx as nx

from ..scanner.findings import SEVERITIES, days_since
from ..scanner.normalize import scope_label
from ..scanner.policy import (action_matches, azure_action_allowed, principal_values, resource_matches,
                              scope_covers, is_public_statement)
from ..scanner.rules.aws_rules import mfa_enforced

ENTRIES = {
    "ext:internet": ("Anyone on the internet", "No credentials needed"),
    "ext:any-aws": ("Any AWS account", "Outside your organisation"),
    "ext:stolen-key": ("Leaked access key", "Old key copied from CI or a laptop"),
    "ext:phishing": ("Phished password", "Account has no MFA"),
    "ext:ci-secret": ("Leaked client secret", "Secret stored in a CI pipeline"),
    "ext:partner": ("Compromised partner", "Guest account from another tenant"),
}
DATA_READ = {"s3_bucket": "s3:GetObject", "kms_key": "kms:Decrypt"}
KIND_LABEL = {"s3_bucket": "S3 bucket", "kms_key": "KMS key", "storage_account": "Storage account"}


def _aws_allows(inv, pid, action, arn):
    """Refs of Allow statements that let `pid` call `action` on `arn` (conditions ignored, unconditional Deny wins)."""
    refs, denied = [], False
    for g in inv.grants_for(pid):
        if action_matches(g.actions, g.not_actions, action) and resource_matches(g.resources, arn):
            if g.effect == "Deny" and not g.conditions:
                denied = True
            elif g.effect == "Allow":
                refs.append(g)
    return [] if denied else refs


class GraphBuilder:
    def __init__(self, inv, exclude: set[str] | None = None, now=None):
        self.inv, self.ex, self.now = inv, exclude or set(), now
        self.g = nx.DiGraph()

    # ---- helpers
    def node(self, nid, kind, label, detail="", provider=""):
        if nid not in self.g:
            self.g.add_node(nid, kind=kind, label=label, detail=detail, provider=provider)

    def edge(self, a, b, label, refs):
        if any(r in self.ex for r in refs):
            return
        if self.g.has_edge(a, b):
            ways = self.g[a][b]["ways"]
            if not any(w["refs"] == refs for w in ways):
                ways.append({"label": label, "refs": refs})
        else:
            self.g.add_edge(a, b, ways=[{"label": label, "refs": refs}])

    def p_node(self, p):
        admin = any(g.effect == "Allow" and "*" in g.actions and "*" in g.resources for g in self.inv.grants_for(p.id))
        kind = "role" if p.kind == "role" else "user"
        detail = {"user": "IAM user" if p.provider == "aws" else ("Guest user" if p.attrs.get("guest") else "Entra ID user"),
                  "role": "IAM role", "service_principal": "Service principal"}.get(p.kind, p.kind)
        self.node(p.id, kind, p.name, f"{detail}{' · AdministratorAccess' if admin else ''} · {p.account}", p.provider)

    def r_node(self, r):
        extra = f" · {r.attrs['contains']}" if r.attrs.get("contains") else ""
        self.node(r.id, "data", r.name, f"{KIND_LABEL.get(r.kind, r.kind)} · {r.sensitivity}{extra}", r.provider)

    def entry(self, eid, target_pid, label, refs):
        lab, det = ENTRIES[eid]
        self.node(eid, "external", lab, det)
        self.edge(eid, target_pid, label, refs)

    # ---- build
    def build(self):
        inv = self.inv
        for p in inv.principals.values():
            if p.kind != "root":
                self.p_node(p)
        for r in inv.resources.values():
            if r.kind in KIND_LABEL:
                self.r_node(r)
        self._aws()
        self._azure()
        self._entries()
        return self.g

    def _aws(self):
        inv = self.inv
        aws_p = [p for p in inv.principals.values() if p.provider == "aws" and p.kind in ("user", "role")]
        roles = [p for p in aws_p if p.kind == "role"]
        for p in aws_p:
            acct = p.attrs.get("account_id")
            # data access
            for r in inv.resources.values():
                if r.provider != "aws" or r.kind not in DATA_READ or acct not in r.id and r.kind == "kms_key":
                    continue
                if r.kind == "s3_bucket" and r.account != p.account:
                    continue
                arn = r.id + "/*" if r.kind == "s3_bucket" else r.id
                for g in _aws_allows(inv, p.id, DATA_READ[r.kind], arn):
                    via = f" ({g.via})" if g.via else ""
                    act = "full admin" if "*" in g.actions else ", ".join(a for a in g.actions if a.split(":")[0] in (DATA_READ[r.kind].split(":")[0], "*"))
                    self.edge(p.id, r.id, f"{act} via {g.source}{via}", [g.ref])
            # role assumption
            for r in roles:
                if r.id == p.id:
                    continue
                for i, st in enumerate(r.attrs.get("trust", [])):
                    if st.get("Effect") != "Allow" or st.get("Condition"):
                        continue
                    vals = principal_values(st.get("Principal"))
                    if p.id in vals:
                        self.edge(p.id, r.id, "Trusted directly by role", [f"trustst:{r.id}#{i}"])
                    elif f"arn:aws:iam::{acct}:root" in vals or "*" in vals:
                        tref = [f"trust:{r.id}"] if "*" in vals else []
                        for g in _aws_allows(inv, p.id, "sts:AssumeRole", r.id):
                            self.edge(p.id, r.id, "sts:AssumeRole", [g.ref] + tref)
            # PassRole -> Lambda escalation
            create = _aws_allows(inv, p.id, "lambda:CreateFunction", f"arn:aws:lambda:*:{acct}:function:x")
            if create:
                for r in roles:
                    if r.attrs.get("account_id") != acct:
                        continue
                    if not any("lambda.amazonaws.com" in principal_values(st.get("Principal")) for st in r.attrs.get("trust", [])):
                        continue
                    for g in _aws_allows(inv, p.id, "iam:PassRole", r.id):
                        cid = f"compute:{p.id}"
                        self.node(cid, "compute", f"Lambda by {p.name}", f"New function created by {p.name}", "aws")
                        self.edge(p.id, cid, "lambda:CreateFunction", [create[0].ref])
                        self.edge(cid, r.id, f"Runs as passed role (iam:PassRole on {', '.join(g.resources)})", [g.ref])

    def _azure(self):
        inv = self.inv
        by_ref: dict[str, list] = {}
        for g in inv.grants:
            if g.provider == "azure":
                by_ref.setdefault(g.ref, []).append(g)
        storages = [r for r in inv.resources.values() if r.kind == "storage_account"]
        for ref, gs in by_ref.items():
            g0 = gs[0]
            if g0.principal_id not in self.g:
                continue
            aid = f"asg:{g0.meta['assignment_id']}"
            self.node(aid, "role", f"{g0.meta['role_name']} @ {scope_label(g0.meta['scope'])}", "Azure role assignment", "azure")
            self.edge(g0.principal_id, aid, "Role assignment", [ref])
            for r in storages:
                if not scope_covers(g0.meta["scope"], r.id):
                    continue
                for g in gs:
                    if r.attrs.get("allowSharedKeyAccess") and azure_action_allowed(
                            g.actions, g.not_actions, "Microsoft.Storage/storageAccounts/listKeys/action"):
                        self.edge(aid, r.id, "Lists account keys", [ref, f"storagekey:{r.id}"])
                    if azure_action_allowed(g.data_actions, [], "Microsoft.Storage/storageAccounts/blobServices/containers/blobs/read"):
                        self.edge(aid, r.id, "Reads blobs (data role)", [ref])
                    if azure_action_allowed(g.actions, g.not_actions, "Microsoft.Authorization/roleAssignments/write"):
                        self.edge(aid, r.id, "Can grant itself a data role", [ref])

    def _entries(self):
        inv, now = self.inv, self.now
        for r in inv.resources.values():
            if r.kind == "s3_bucket":
                bpa, abpa = r.attrs.get("bpa", {}), r.attrs.get("account_bpa", {})
                if not (bpa.get("BlockPublicPolicy") and bpa.get("RestrictPublicBuckets")) and \
                        not (abpa.get("BlockPublicPolicy") and abpa.get("RestrictPublicBuckets")) and \
                        any(is_public_statement(st) for st in r.attrs.get("policy", [])):
                    self.entry("ext:internet", r.id, "Public bucket policy (Principal *)", [f"bucket:{r.id}"])
            if r.kind == "storage_account" and r.attrs.get("allowBlobPublicAccess"):
                self.entry("ext:internet", r.id, "Anonymous blob access allowed", [f"storage:{r.id}"])
        for p in inv.principals.values():
            if p.provider == "aws" and p.kind == "role":
                for st in p.attrs.get("trust", []):
                    if st.get("Effect") == "Allow" and not st.get("Condition") and "*" in principal_values({"AWS": (st.get("Principal") or {}).get("AWS", [])}):
                        self.entry("ext:any-aws", p.id, "Trust policy allows \"*\"", [f"trust:{p.id}"])
            if p.provider == "aws" and p.kind == "user":
                for k in p.attrs.get("access_keys", []):
                    age = days_since(k.get("CreateDate"), now)
                    if k.get("Status") == "Active" and age and age > 90:
                        self.entry("ext:stolen-key", p.id, f"Uses {age}-day-old access key", [f"key:{p.id}:{k['AccessKeyId']}"])
                if p.attrs.get("password_enabled") and not p.attrs.get("mfa") and not mfa_enforced(inv, p.id):
                    self.entry("ext:phishing", p.id, "Password only, no MFA", [f"nomfa:{p.id}"])
            if p.provider == "azure" and p.kind == "user":
                if p.attrs.get("guest"):
                    self.entry("ext:partner", p.id, "Guest account (B2B)", [f"guest:{p.id}"])
                elif p.attrs.get("mfa") is False:
                    self.entry("ext:phishing", p.id, "Password only, no MFA", [f"nomfa:{p.id}"])
            if p.provider == "azure" and p.kind == "service_principal" and p.attrs.get("secrets"):
                self.entry("ext:ci-secret", p.id, "Client secret", [f"secret:{p.id}"])


def bfs_paths(G: nx.DiGraph, source: str, targets: set[str]) -> dict[str, list[str]]:
    """Breadth-first search from `source`. Returns the shortest node path to each reachable target.

    1. queue <- [source]; parent[source] <- None
    2. pop u; for each neighbour v not yet seen: parent[v] <- u, push v
    3. walking parent[] back from a target gives the shortest path
    """
    parent = {source: None}
    q = deque([source])
    while q:
        u = q.popleft()
        for v in G.successors(u):
            if v not in parent:
                parent[v] = u
                q.append(v)
    out = {}
    for t in targets:
        if t in parent and t != source:
            path, cur = [], t
            while cur is not None:
                path.append(cur)
                cur = parent[cur]
            out[t] = path[::-1]
    return out


def find_paths(inv, G) -> dict[tuple[str, str], list[str]]:
    targets = {r.id for r in inv.resources.values() if r.sensitivity == "confidential" and r.id in G}
    pairs = {}
    for e in [n for n, d in G.nodes(data=True) if d["kind"] == "external"]:
        for t, path in bfs_paths(G, e, targets).items():
            pairs[(e, t)] = path
    return pairs


def describe_paths(inv, G, pairs, findings) -> list[dict]:
    ref_to_f: dict[str, list] = {}
    sev_of = {}
    for f in findings:
        sev_of[f.id] = f.severity
        for r in f.refs:
            ref_to_f.setdefault(r, []).append(f.id)
    out = []
    for (e, t), path in pairs.items():
        nodes, edges, fids = [], [], []
        for i, n in enumerate(path):
            d = G.nodes[n]
            nodes.append({"id": n, "kind": d["kind"], "label": d["label"], "detail": d["detail"], "provider": d.get("provider", "")})
            if i:
                ways = G[path[i - 1]][n]["ways"]
                ef = sorted({fid for w in ways for r in w["refs"] for fid in ref_to_f.get(r, [])})
                fids += [x for x in ef if x not in fids]
                edges.append({"from": path[i - 1], "to": n, "label": ways[0]["label"],
                              "alternatives": len(ways) - 1, "findings": ef})
        sevs = [sev_of[x] for x in fids]
        sev = "critical" if "critical" in sevs or e in ("ext:internet", "ext:any-aws") else ("high" if "high" in sevs or len(path) <= 3 else "medium")
        tgt = G.nodes[t]
        out.append({"id": "", "key": f"{e}|{t}", "severity": sev,
                    "summary": f"{G.nodes[e]['label']} can reach {tgt['label']}", "entry": e, "target": t,
                    "length": len(path) - 1, "nodes": nodes, "edges": edges, "findings": fids})
    out.sort(key=lambda p: (SEVERITIES.index(p["severity"]), p["length"], p["summary"]))
    for i, p in enumerate(out, 1):
        p["id"] = f"P-{i}"
    return out


def graph_json(G) -> dict:
    return {"nodes": [{"id": n, **d} for n, d in G.nodes(data=True)],
            "edges": [{"from": a, "to": b, "label": d["ways"][0]["label"], "refs": sorted({r for w in d["ways"] for r in w["refs"]})}
                      for a, b, d in G.edges(data=True)]}
