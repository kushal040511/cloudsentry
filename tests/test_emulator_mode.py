"""Emulator mode: AWS through a local moto *server* (real HTTP API calls) + Azure from labelled demo data."""
import os
import socket
import sys

import pytest

pytest.importorskip("moto.server")

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "cloud-setup", "aws"))


def _free_port():
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()
    return port


@pytest.fixture()
def emu_app(tmp_path, monkeypatch):
    monkeypatch.setenv("MOTO_IAM_LOAD_MANAGED_POLICIES", "true")
    from moto.server import ThreadedMotoServer
    port = _free_port()
    srv = ThreadedMotoServer(ip_address="127.0.0.1", port=port, verbose=False)
    srv.start()
    for k, v in {"AWS_ENDPOINT_URL": f"http://127.0.0.1:{port}", "AWS_ACCESS_KEY_ID": "testing",
                 "AWS_SECRET_ACCESS_KEY": "testing", "AWS_REGION": "us-east-1", "AWS_DEFAULT_REGION": "us-east-1",
                 "AWS_MAX_ATTEMPTS": "1", "CLOUDSENTRY_DEMO_CLOUDS": "azure", "CLOUDSENTRY_ALLOW_LIVE_FIX": "true",
                 "AZURE_SUBSCRIPTION_ID": "", "CLOUDSENTRY_PROTECTED": ""}.items():
        monkeypatch.setenv(k, v)
    import boto3
    import lab
    lab.setup(public=True, region="us-east-1", show_key=False)
    boto3.client("iam").create_account_alias(AccountAlias="cloudsentry-aws-emulator")
    from backend.app import create_app
    app = create_app({"TESTING": True, "DEMO_MODE": False, "AUTH_ENABLED": False, "SCHEDULER": False,
                      "STATE_DIR": str(tmp_path / "live_snapshot"),
                      "SQLALCHEMY_DATABASE_URI": "sqlite:///" + str(tmp_path / "t.db")})
    yield app
    srv.stop()


def test_emulator_scan_is_labelled_and_fixes_work(emu_app):
    import boto3
    from backend import service
    with emu_app.app_context():
        r = service.do_scan(trigger="test", actor="test")
        assert r["scan"]["clouds"] == {"aws": "connected (emulator)", "azure": "demo data"}
        names = {a["name"] for a in r["scan"]["accounts"]}
        assert "cloudsentry-aws-emulator" in names                     # nobody can mistake it for a real account
        rules = {f["rule"] for f in r["findings"]}
        assert {"AWS-IAM-004", "AWS-S3-002", "AZ-RBAC-001", "AZ-STG-003"} <= rules

        aws_fix = next(f for f in r["findings"] if f["rule"] == "AWS-S3-002")
        service.apply_fix(aws_fix["id"], actor="test")                   # real S3 API calls to the emulator
        az = next(f for f in service.latest_result()["findings"] if f["rule"] == "AZ-STG-003")
        assert service.preview_fix(az["id"])["mode"] == "demo"
        service.apply_fix(az["id"], actor="test")                        # demo-data cloud: changes the snapshot files
        after = service.do_scan(trigger="test", actor="test")            # fixes persist across scans
    rules = {f["rule"] for f in after["findings"]}
    assert "AWS-S3-002" not in rules and "AZ-STG-003" not in rules
    bucket = [b["Name"] for b in boto3.client("s3").list_buckets()["Buckets"] if b["Name"].startswith("cs-lab-")][0]
    assert boto3.client("s3").get_public_access_block(Bucket=bucket)["PublicAccessBlockConfiguration"]["BlockPublicPolicy"]


@pytest.fixture()
def full_emu_app(emu_app, monkeypatch):
    """AWS emulator (from emu_app) + the local Azure emulator over HTTPS."""
    from backend import azure_emulator
    port = _free_port()
    srv = azure_emulator.start(port)
    monkeypatch.setenv("AZURE_EMULATOR_URL", f"https://127.0.0.1:{port}")
    monkeypatch.setenv("AZURE_SUBSCRIPTION_ID", azure_emulator.SUB)
    monkeypatch.setenv("CLOUDSENTRY_DEMO_CLOUDS", "")
    monkeypatch.setenv("CLOUDSENTRY_AZURE_DEPLOY_RG", "cs-lab-rg")
    yield emu_app
    srv.shutdown()


def test_both_emulators_scan_and_fix_with_real_sdk_calls(full_emu_app):
    from backend import service
    with full_emu_app.app_context():
        r = service.do_scan(trigger="test", actor="test")
        assert r["scan"]["clouds"] == {"aws": "connected (emulator)", "azure": "connected (emulator)"}
        assert {a["name"] for a in r["scan"]["accounts"]} >= {"cloudsentry-aws-emulator", "cloudsentry-azure-emulator"}
        rules = {f["rule"] for f in r["findings"]}
        assert {"AZ-RBAC-001", "AZ-RBAC-003", "AZ-RBAC-012", "AZ-ENTRA-004", "AZ-ENTRA-009",
                "AZ-STG-003", "AZ-STG-005", "ACT-001"} <= rules           # incl. anomaly from the activity log
        for rule in ("AZ-RBAC-001", "AZ-STG-003", "AZ-ENTRA-004", "AZ-RBAC-012"):
            f = next(f for f in service.latest_result()["findings"] if f["rule"] == rule)
            assert service.preview_fix(f["id"])["mode"] == "live"
            service.apply_fix(f["id"], actor="test")                      # Azure SDK -> emulator
        after = service.do_scan(trigger="test", actor="test")
    left = {f["rule"] for f in after["findings"]}
    assert not {"AZ-RBAC-001", "AZ-STG-003", "AZ-ENTRA-004", "AZ-RBAC-012"} & left
