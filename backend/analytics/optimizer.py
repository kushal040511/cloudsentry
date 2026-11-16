"""Remediation plan optimiser: the fewest / cheapest fixes that close EVERY attack path.

This is a (weighted) *hitting-set* problem: each attack path must be "hit" by at
least one fix. It is NP-hard in general, so we compute two answers:

  * Greedy  - repeatedly pick the fix with the best (new paths closed / cost).
              Fast, guaranteed within a ln(n) factor of optimal.
  * Optimal - exhaustive search over fix combinations of increasing size,
              feasible here because only findings that sit on a path are candidates.

Both are evaluated by *simulation*: remove the chosen findings' settings from the
graph and run BFS again - so fixes that only work together are handled correctly.
Cost: 1 for an automatic fix, 3 for a manual one (needs a person).
"""
from __future__ import annotations

import itertools
import time
from collections import deque

COST_AUTO, COST_MANUAL = 1, 3


class FastGraph:
    """Adjacency with the refs each edge depends on, for very fast what-if BFS."""

    def __init__(self, G, targets):
        self.entries = [n for n, d in G.nodes(data=True) if d["kind"] == "external"]
        self.targets = set(targets)
        self.adj = {n: [(v, [set(w["refs"]) for w in G[n][v]["ways"]]) for v in G.successors(n)] for n in G.nodes}

    def pairs(self, excluded: set) -> set:
        out = set()
        for s in self.entries:
            seen, q = {s}, deque([s])
            while q:
                u = q.popleft()
                for v, ways in self.adj[u]:
                    if v not in seen and any(not (w & excluded) for w in ways):
                        seen.add(v)
                        q.append(v)
            out |= {(s, t) for t in seen & self.targets}
        return out


def optimise(model, budget_s: float = 2.5) -> dict:
    G, findings, pairs = model["G"], model["findings"], model["pairs"]
    paths = {p["key"]: p for p in model["paths"]}
    all_pairs = set(pairs)
    if not all_pairs:
        return {"paths": 0, "greedy": None, "optimal": None, "candidates": 0, "uncovered": []}
    targets = {t for _, t in all_pairs}
    fg = FastGraph(G, targets)
    on_path = {fid for p in model["paths"] for fid in p["findings"]}
    cand = [f for f in findings if f.id in on_path and f.refs]
    refs = {f.id: set(f.refs) for f in cand}
    cost = {f.id: COST_AUTO if f.fix else COST_MANUAL for f in cand}
    fmap = {f.id: f for f in cand}

    def closed(ids):
        ex = set().union(*(refs[i] for i in ids)) if ids else set()
        return all_pairs - fg.pairs(ex)

    # ---- greedy (cost-effectiveness)
    t0 = time.perf_counter()
    chosen, done, steps = [], set(), []
    while done != all_pairs:
        best, best_val, best_new = None, 0, set()
        for f in cand:
            if f.id in chosen:
                continue
            new = closed(chosen + [f.id]) - done
            val = len(new) / cost[f.id]
            if val > best_val or (val == best_val and best and val > 0 and cost[f.id] < cost[best]):
                best, best_val, best_new = f.id, val, new
        if not best:
            break
        chosen.append(best)
        done |= best_new
        steps.append({"finding": best, "newlyClosed": len(best_new), "closedSoFar": len(done)})
    greedy_ms = round((time.perf_counter() - t0) * 1000, 1)
    uncovered = all_pairs - done

    # ---- exact search (cheapest complete cover), bounded by the greedy answer
    t0, evaluated, timed_out = time.perf_counter(), 0, False
    g_cost = sum(cost[i] for i in chosen)
    best_set, best_cost = list(chosen), g_cost
    ids = [f.id for f in cand]
    for k in range(1, len(chosen) + 1):
        for combo in itertools.combinations(ids, k):
            c = sum(cost[i] for i in combo)
            if c >= best_cost:
                continue
            evaluated += 1
            if closed(list(combo)) == all_pairs - uncovered:
                best_set, best_cost = list(combo), c
            if time.perf_counter() - t0 > budget_s:
                timed_out = True
                break
        if timed_out:
            break
    exact_ms = round((time.perf_counter() - t0) * 1000, 1)

    # order the optimal set by marginal gain for a sensible "do this first" list
    order, so_far = [], set()
    remaining = list(best_set)
    while remaining:
        nxt = max(remaining, key=lambda i: len(closed([x["finding"] for x in order] + [i]) - so_far))
        newly = closed([x["finding"] for x in order] + [nxt]) - so_far
        so_far |= newly
        order.append({"finding": nxt, "newlyClosed": len(newly), "closedSoFar": len(so_far)})
        remaining.remove(nxt)

    def describe(seq):
        return [{"id": s["finding"], "title": fmap[s["finding"]].title, "rule": fmap[s["finding"]].rule,
                 "severity": fmap[s["finding"]].severity, "auto": bool(fmap[s["finding"]].fix),
                 "cost": cost[s["finding"]], "newlyClosed": s["newlyClosed"], "closedSoFar": s["closedSoFar"]} for s in seq]

    return {
        "paths": len(all_pairs), "candidates": len(cand), "totalFindings": len(findings),
        "uncovered": [paths[f"{a}|{b}"]["summary"] for a, b in uncovered if f"{a}|{b}" in paths],
        "greedy": {"fixes": describe(steps), "cost": g_cost, "count": len(chosen), "ms": greedy_ms},
        "optimal": {"fixes": describe(order), "cost": best_cost, "count": len(best_set), "ms": exact_ms,
                    "evaluated": evaluated, "proven": not timed_out},
        "naive": {"count": len(cand), "note": "fixing every finding on a path"},
    }
