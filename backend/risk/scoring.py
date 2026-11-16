"""Weighted risk scoring.

finding risk = severity weight x (1 + 0.5 x attack paths it closes, max 4) x reach
    severity weight : critical 10, high 7, medium 4, low 1
    reach           : 1.5 if it leads to confidential data, else 1.0
posture score  = 100 x 100 / (100 + total risk)      (100 = nothing left to fix)
"""
from __future__ import annotations

from ..graph.builder import GraphBuilder, find_paths
from ..scanner.findings import SEV_WEIGHT


def paths_closed_by(inv, findings, pairs, now) -> dict[str, list[str]]:
    """For each finding, which current attack paths disappear if it is fixed?
    Re-builds the graph without the finding's refs and re-runs BFS (what-if analysis)."""
    out = {}
    for f in findings:
        if not f.refs:
            out[f.id] = []
            continue
        G2 = GraphBuilder(inv, exclude=set(f.refs), now=now).build()
        remaining = find_paths(inv, G2)
        out[f.id] = [k for k in pairs if k not in remaining]
    return out


def score(findings, closed: dict[str, list], path_key_to_id: dict[str, str]) -> dict:
    total = 0.0
    rows = {}
    for f in findings:
        n = len(closed.get(f.id, []))
        reach = 1.5 if n else 1.0
        risk = round(SEV_WEIGHT[f.severity] * (1 + 0.5 * min(n, 4)) * reach, 1)
        total += risk
        rows[f.id] = {"risk": risk, "pathsClosed": n,
                      "pathIds": sorted({path_key_to_id[f"{a}|{b}"] for a, b in closed.get(f.id, [])}, key=lambda x: int(x[2:]))}
    posture = round(100 * 100 / (100 + total))
    return {"findings": rows, "totalRisk": round(total, 1), "score": posture}
