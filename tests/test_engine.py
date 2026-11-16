"""Run with:  pytest -q"""
import os
import shutil

import pytest

from backend.graph.builder import GraphBuilder, bfs_paths, find_paths
from backend.pipeline import run_scan
from backend.remediation.actions import apply_demo, build_plan
from backend.scanner.normalize import normalize
from backend.connectors import collect

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
DEMO = os.path.join(ROOT, "demo")


@pytest.fixture()
def state(tmp_path):
    d = tmp_path / "state"
    shutil.copytree(DEMO, d)
    return str(d)


def rules_of(result):
    return {f["rule"] for f in result["findings"]}


def test_normaliser_merges_both_clouds():
    inv = normalize(collect("demo", DEMO))
    providers = {p.provider for p in inv.principals.values()}
    assert providers == {"aws", "azure"}
    assert any(g.provider == "azure" and g.meta["role_name"] == "Owner" for g in inv.grants)


def test_rules_detect_known_misconfigurations(state):
    r = run_scan("demo", state)
    for rule in ["AWS-IAM-004", "AWS-S3-002", "AWS-IAM-007", "AWS-IAM-011", "AWS-IAM-021", "AZ-RBAC-001", "AZ-ENTRA-004", "AZ-STG-003"]:
        assert rule in rules_of(r), rule


def test_public_website_bucket_is_not_flagged(state):
    r = run_scan("demo", state)
    assert not any("acme-marketing-site" in f["resource"] for f in r["findings"])


def test_bfs_returns_shortest_path():
    import networkx as nx
    G = nx.DiGraph()
    G.add_edges_from([("a", "b"), ("b", "c"), ("c", "t"), ("a", "t2"), ("t2", "t")])
    assert bfs_paths(G, "a", {"t"})["t"] == ["a", "t2", "t"]


def test_attack_paths_found(state):
    r = run_scan("demo", state)
    summaries = [p["summary"] for p in r["attackPaths"]]
    assert "Any AWS account can reach acme-customer-exports" in summaries
    assert any(p["length"] == 4 for p in r["attackPaths"])  # leaked key -> user -> lambda -> admin role -> data


def test_set_difference_unused_permissions(state):
    r = run_scan("demo", state)
    f = next(f for f in r["findings"] if f["rule"] == "AWS-IAM-021")
    assert f["evidence"]["Unused (G - U)"] == ["dynamodb", "ec2", "rds"]


def test_fix_closes_attack_paths(state):
    before = run_scan("demo", state)
    f = next(f for f in before["findings"] if f["rule"] == "AWS-IAM-004")
    assert f["pathsClosed"] == 2
    apply_demo(build_plan(f, state))
    after = run_scan("demo", state)
    assert "AWS-IAM-004" not in rules_of(after)
    assert len(after["attackPaths"]) == len(before["attackPaths"]) - 2
    assert after["posture"]["score"] > before["posture"]["score"]


def test_fixing_everything_closes_every_path(state):
    for _ in range(40):  # apply one fix at a time, re-scanning in between (like the UI does)
        r = run_scan("demo", state)
        fixable = [f for f in r["findings"] if f["fix"]]
        if not fixable:
            break
        apply_demo(build_plan(fixable[0], state))
    after = run_scan("demo", state)
    assert after["attackPaths"] == []
    assert after["posture"]["score"] >= 80


def test_api_flow(tmp_path, monkeypatch):
    from backend.app import create_app
    app = create_app({"TESTING": True, "AUTH_ENABLED": False, "STATE_DIR": str(tmp_path / "state"),
                      "SQLALCHEMY_DATABASE_URI": "sqlite:///" + str(tmp_path / "t.db")})
    with app.app_context():
        from backend import service
        service.init_state()
    c = app.test_client()
    res = c.post("/api/scans").get_json()
    fid = next(f["id"] for f in res["findings"] if f["rule"] == "AWS-S3-002")
    assert c.post(f"/api/findings/{fid}/fix", json={}).status_code == 400          # approval required
    out = c.post(f"/api/findings/{fid}/fix", json={"approve": True}).get_json()
    assert "Bucket acme-customer-exports is readable by anyone on the internet" in out["result"]["delta"]["resolvedFindings"]
    ev = next(e for e in c.get("/api/audit").get_json() if e["action"] == "fix")
    assert ev["canUndo"]
    undone = c.post(f"/api/audit/{ev['id']}/undo").get_json()
    assert "AWS-S3-002" in rules_of(undone)
    assert c.get("/api/reports/latest.pdf").data[:4] == b"%PDF"
