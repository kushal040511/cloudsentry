"""Tests for the v3 features: anomaly detection, least privilege, optimiser, compliance, roles, guardrails."""
import os
import shutil

import pytest

from backend.analytics.anomaly import analyse
from backend.analytics.least_privilege import generate
from backend.analytics.optimizer import optimise
from backend.compliance.frameworks import evaluate
from backend.pipeline import build_model, run_scan

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
DEMO = os.path.join(ROOT, "demo")
CI = "arn:aws:iam::418297305561:user/ci-deploy"


@pytest.fixture()
def state(tmp_path):
    d = tmp_path / "state"
    shutil.copytree(DEMO, d)
    return str(d)


def test_anomaly_detection_flags_only_the_attacks(state):
    m = build_model(state)
    flagged = analyse(m["inv"].activity)
    names = sorted(m["inv"].principals[p].name for p in flagged)
    assert names == ["Contractor (Partner Studio)", "ci-deploy"]   # normal users are not flagged
    assert "new_network" in flagged[CI]["events"][0]["signals"]


def test_least_privilege_policy_is_minimal_and_verified(state):
    m = build_model(state)
    lp = generate(m["inv"], CI, m["now"])
    acts = {a for st in lp["proposed"]["Statement"] for a in st["Action"]}
    assert acts == {"lambda:GetFunction", "lambda:PublishVersion", "lambda:UpdateFunctionCode"}
    assert lp["excludedAnomalous"] == 5            # the attacker's calls are not learned
    assert "iam:PassRole" in lp["removedPatterns"]
    assert lp["verified"] and lp["impact"]["pathsViaAfter"] == 0


def test_optimiser_closes_every_path_with_fewer_fixes(state):
    m = build_model(state)
    plan = optimise(m)
    assert plan["paths"] == len(m["pairs"]) and not plan["uncovered"]
    assert plan["optimal"]["cost"] <= plan["greedy"]["cost"]
    assert plan["optimal"]["count"] < plan["candidates"]


def test_compliance_scores(state):
    r = run_scan("demo", state)
    fw = {f["id"]: f for f in evaluate(r["findings"])}
    assert set(fw) == {"nist", "cis-aws", "mcsb"}
    assert fw["cis-aws"]["percent"] < 100


def _app(tmp_path, auth=True):
    from backend.app import create_app
    app = create_app({"TESTING": True, "AUTH_ENABLED": auth, "STATE_DIR": str(tmp_path / "state"),
                      "SQLALCHEMY_DATABASE_URI": "sqlite:///" + str(tmp_path / "t.db")})
    with app.app_context():
        from backend import service
        service.init_state()
    return app


def _login(c, u, p):
    return c.post("/login", data={"username": u, "password": p})


def test_roles_and_two_person_approval(tmp_path):
    app = _app(tmp_path)
    c = app.test_client()
    assert c.get("/api/status").status_code == 401
    _login(c, "viewer", "viewer123")
    assert c.post("/api/scans").status_code == 403                    # viewer cannot scan
    c.get("/logout")
    _login(c, "analyst", "analyst123")
    res = c.post("/api/scans").get_json()
    fid = next(f["id"] for f in res["findings"] if f["rule"] == "AWS-IAM-004")
    assert c.post(f"/api/findings/{fid}/fix", json={"approve": True}).status_code == 403   # analyst cannot apply
    req = c.post(f"/api/findings/{fid}/request", json={"note": "please"}).get_json()
    c.get("/logout")
    _login(c, "admin", "admin123")
    c.post("/api/settings", json={"two_person_rule": True})
    assert c.post(f"/api/findings/{fid}/fix", json={"approve": True}).status_code == 403   # must go through approval
    out = c.post(f"/api/requests/{req['id']}/approve").get_json()
    assert out["request"]["status"] == "applied"
    assert "AWS-IAM-004" not in {f["rule"] for f in out["result"]["findings"]}


def test_guardrail_fixes_drift_automatically(tmp_path):
    app = _app(tmp_path, auth=False)
    c = app.test_client()
    c.post("/api/scans")
    first = c.get("/api/scans/latest").get_json()
    bucket = next(f for f in first["findings"] if f["rule"] == "AWS-S3-002")
    c.post(f"/api/findings/{bucket['id']}/fix", json={"approve": True})
    c.post("/api/settings", json={"guardrails": ["AWS-S3-002"]})
    out = c.post("/api/demo/inject/reopen-bucket").get_json()        # someone re-opens the bucket
    assert out.get("guardrailApplied")                                # ...and it is closed again automatically
    assert "AWS-S3-002" not in {f["rule"] for f in out["findings"]}
    kinds = {a["kind"] for a in c.get("/api/alerts").get_json()}
    assert "guardrail" in kinds


def test_least_privilege_apply_closes_paths(tmp_path):
    app = _app(tmp_path, auth=False)
    c = app.test_client()
    before = c.post("/api/scans").get_json()
    out = c.post("/api/least-privilege/apply", json={"approve": True, "id": CI}).get_json()
    assert len(out["result"]["attackPaths"]) == len(before["attackPaths"]) - 2
    gh = "azure:5c6d7e8f-9a0b-4c1d-8e2f-3a4b5c6d7e8f"
    out2 = c.post("/api/least-privilege/apply", json={"approve": True, "id": gh}).get_json()
    assert "AZ-RBAC-001" not in {f["rule"] for f in out2["result"]["findings"]}
