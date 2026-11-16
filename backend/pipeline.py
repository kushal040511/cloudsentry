"""One scan = Collect -> Normalise -> Detect -> Map paths -> Score."""
from __future__ import annotations

import time
import uuid
from datetime import datetime, timezone

from .connectors import collect, write_snapshot
from .graph.builder import GraphBuilder, describe_paths, find_paths, graph_json
from .risk.scoring import paths_closed_by, score
from .scanner.engine import run_rules
from .scanner.findings import SEVERITIES
from .scanner.normalize import normalize


def build_model(state_dir: str, now: datetime | None = None) -> dict:
    """Rebuild the in-memory model from the current cloud state (demo state, or the
    snapshot saved by the last live collection). Used by the analysis features."""
    from .connectors.demo import collect_demo
    now = now or datetime.now(timezone.utc)
    inv = normalize(collect_demo(state_dir))
    findings = run_rules(inv, {"now": now})
    G = GraphBuilder(inv, now=now).build()
    pairs = find_paths(inv, G)
    return {"inv": inv, "findings": findings, "G": G, "pairs": pairs, "now": now,
            "paths": describe_paths(inv, G, pairs, findings)}


def run_scan(mode: str, state_dir: str, now: datetime | None = None) -> dict:
    now = now or datetime.now(timezone.utc)
    stages, t0 = [], time.perf_counter()

    def stage(name, detail, t):
        stages.append({"name": name, "ms": round((time.perf_counter() - t) * 1000, 1), "detail": detail})

    t = time.perf_counter()
    raw = collect(mode, state_dir)
    if mode == "live":
        write_snapshot(raw, state_dir)
    stage("Collect", f"{len(raw['aws'])} AWS account(s), {len(raw['azure'])} Azure subscription(s)", t)

    t = time.perf_counter()
    inv = normalize(raw)
    st = inv.stats()
    stage("Normalise", f"{st['identities']} identities, {st['grants']} grants, {st['resources']} resources", t)

    t = time.perf_counter()
    findings = run_rules(inv, {"now": now})
    stage("Detect", f"{len(findings)} findings from rule matching", t)

    t = time.perf_counter()
    G = GraphBuilder(inv, now=now).build()
    pairs = find_paths(inv, G)
    paths = describe_paths(inv, G, pairs, findings)
    stage("Map paths", f"BFS over {G.number_of_nodes()} nodes / {G.number_of_edges()} edges: {len(paths)} attack paths", t)

    t = time.perf_counter()
    key_to_id = {p["key"]: p["id"] for p in paths}
    closed = paths_closed_by(inv, findings, pairs, now)
    risk = score(findings, closed, key_to_id)
    stage("Score", f"Total risk {risk['totalRisk']} -> posture {risk['score']}/100", t)

    fdicts = []
    for f in findings:
        d = f.to_dict()
        d.update(risk["findings"][f.id])
        d["fixable"] = bool(f.fix)
        fdicts.append(d)

    accounts = []
    for a in inv.accounts:
        accounts.append({"provider": a["provider"], "name": a["name"], "id": a["id"]})
    counts = {s: sum(1 for f in findings if f.severity == s) for s in SEVERITIES}
    return {
        "scan": {"id": "scan-" + uuid.uuid4().hex[:8], "mode": mode,
                 "startedAt": now.isoformat().replace("+00:00", "Z"),
                 "finishedAt": datetime.now(timezone.utc).isoformat().replace("+00:00", "Z"),
                 "durationMs": round((time.perf_counter() - t0) * 1000, 1),
                 "accounts": accounts, "identitiesScanned": st["identities"], "policiesEvaluated": st["policies"],
                 "resources": st["resources"], "grants": st["grants"], "stages": stages, "errors": raw.get("errors", []),
                 "warnings": raw.get("warnings", []), "clouds": raw.get("clouds", {})},
        "posture": {"score": risk["score"], "totalRisk": risk["totalRisk"], "bySeverity": counts,
                    "fixable": sum(1 for f in findings if f.fix), "paths": len(paths)},
        "findings": fdicts, "attackPaths": paths, "graph": graph_json(G),
    }
