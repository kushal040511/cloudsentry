"""Access explorer: forward and reverse breadth-first search on the permission graph.

  * What can identity X reach?   -> BFS from X
  * Who can reach resource Y?    -> BFS from Y on the *reversed* graph (every edge flipped)
"""
from __future__ import annotations

from ..graph.builder import bfs_paths


def _node(G, n):
    d = G.nodes[n]
    return {"id": n, "kind": d["kind"], "label": d["label"], "detail": d["detail"], "provider": d.get("provider", "")}


def _edges(G, path):
    return [{"from": a, "to": b, "label": G[a][b]["ways"][0]["label"]} for a, b in zip(path, path[1:])]


def what_can_reach(inv, G, pid) -> dict:
    if pid not in G:
        raise KeyError("Unknown identity")
    data = {n for n, d in G.nodes(data=True) if d["kind"] == "data"}
    reach = bfs_paths(G, pid, data)
    p = inv.principals.get(pid)
    grants = []
    for g in inv.grants:
        if g.principal_id == pid:
            grants.append({"effect": g.effect, "source": g.source, "via": g.via, "actions": g.actions or ["NotAction: " + ", ".join(g.not_actions)],
                           "dataActions": g.data_actions, "resources": g.resources})
    events = [e for e in inv.activity if e["principal_id"] == pid]
    return {"identity": _node(G, pid), "kind": p.kind if p else "", "grants": grants,
            "activity": {"events": len(events), "actionsUsed": sorted({e["action"] for e in events})},
            "reachable": sorted([{"resource": _node(G, t), "hops": len(path) - 1,
                                  "nodes": [_node(G, n) for n in path], "edges": _edges(G, path)} for t, path in reach.items()],
                                key=lambda r: (r["resource"]["detail"].find("confidential") < 0, r["hops"]))}


def who_can_reach(inv, G, rid) -> dict:
    if rid not in G:
        raise KeyError("Unknown resource")
    R = G.reverse(copy=False)
    sources = {n for n, d in G.nodes(data=True) if d["kind"] in ("user", "role", "external")}
    back = bfs_paths(R, rid, sources)
    rows = []
    for s, rpath in back.items():
        path = rpath[::-1]  # turn the reversed path back into source -> resource
        rows.append({"who": _node(G, s), "hops": len(path) - 1, "nodes": [_node(G, n) for n in path], "edges": _edges(G, path)})
    rows.sort(key=lambda r: (r["who"]["kind"] != "external", r["hops"], r["who"]["label"]))
    return {"resource": _node(G, rid), "count": len(rows),
            "entryPoints": sum(1 for r in rows if r["who"]["kind"] == "external"), "rows": rows}


def catalogue(inv, G) -> dict:
    ids = [{"id": p.id, "name": p.name, "provider": p.provider, "kind": p.kind, "account": p.account}
           for p in inv.principals.values() if p.kind != "root" and p.id in G]
    res = [_node(G, n) for n, d in G.nodes(data=True) if d["kind"] == "data"]
    return {"identities": sorted(ids, key=lambda x: (x["provider"], x["name"].lower())),
            "resources": sorted(res, key=lambda x: ("confidential" not in x["detail"], x["label"]))}
