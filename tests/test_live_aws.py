"""Live-mode test against an emulated AWS account (moto).

The lab script builds the vulnerable setup, CloudSentry scans it through the *live*
connector, applies real SDK fixes, and the re-scan must show the findings gone.
Run: pytest tests/test_live_aws.py   (needs `pip install moto`)
"""
import importlib.util
import os
import sys

import pytest

moto = pytest.importorskip("moto")

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "cloud-setup", "aws"))


@pytest.fixture()
def live_app(tmp_path, monkeypatch):
    for k, v in {"AWS_ACCESS_KEY_ID": "testing", "AWS_SECRET_ACCESS_KEY": "testing", "AWS_DEFAULT_REGION": "us-east-1",
                 "AWS_REGION": "us-east-1", "MOTO_IAM_LOAD_MANAGED_POLICIES": "true", "CLOUDSENTRY_ALLOW_LIVE_FIX": "true",
                 "AZURE_SUBSCRIPTION_ID": "", "CLOUDSENTRY_PROTECTED": ""}.items():
        monkeypatch.setenv(k, v)
    with moto.mock_aws():
        import lab
        lab.setup(public=True, region="us-east-1")
        from backend.app import create_app
        app = create_app({"TESTING": True, "DEMO_MODE": False, "AUTH_ENABLED": False, "SCHEDULER": False,
                          "STATE_DIR": str(tmp_path / "live_snapshot"),
                          "SQLALCHEMY_DATABASE_URI": "sqlite:///" + str(tmp_path / "t.db")})
        yield app


def _rules(result):
    return {f["rule"] for f in result["findings"]}


def test_live_scan_finds_the_lab_misconfigurations(live_app):
    from backend import service
    with live_app.app_context():
        r = service.do_scan(trigger="test", actor="test")
    assert r["scan"]["mode"] == "live"
    assert r["scan"]["clouds"] == {"aws": "connected", "azure": "not configured"}
    assert {"AWS-IAM-002", "AWS-IAM-004", "AWS-IAM-005", "AWS-IAM-007", "AWS-IAM-012",
            "AWS-IAM-015", "AWS-IAM-020", "AWS-S3-002"} <= _rules(r)
    assert any(p["severity"] == "critical" for p in r["attackPaths"])   # internet / any account -> confidential bucket


def test_live_fixes_change_the_real_account(live_app):
    import boto3
    from backend import service
    with live_app.app_context():
        r = service.do_scan(trigger="test", actor="test")
        before = len(r["findings"])
        for rule in ("AWS-S3-002", "AWS-IAM-004", "AWS-IAM-012", "AWS-IAM-015", "AWS-IAM-020"):
            f = next(f for f in service.latest_result()["findings"] if f["rule"] == rule)
            service.apply_fix(f["id"], actor="test")
        after = service.do_scan(trigger="test", actor="test")
    assert not {"AWS-S3-002", "AWS-IAM-004", "AWS-IAM-012", "AWS-IAM-015", "AWS-IAM-020"} & _rules(after)
    assert len(after["findings"]) < before
    iam, s3 = boto3.client("iam"), boto3.client("s3")
    bucket = [b["Name"] for b in s3.list_buckets()["Buckets"] if b["Name"].startswith("cs-lab-")][0]
    assert s3.get_public_access_block(Bucket=bucket)["PublicAccessBlockConfiguration"]["BlockPublicPolicy"]
    trust = iam.get_role(RoleName="cs-lab-partner-role")["Role"]["AssumeRolePolicyDocument"]
    assert "*" not in str(trust["Statement"][0]["Principal"])
    assert "require-mfa" in iam.list_user_policies(UserName="cs-lab-admin-user")["PolicyNames"]
    # AWS-managed AmazonS3FullAccess cannot be edited -> replaced by a scoped inline copy
    attached = [p["PolicyName"] for p in iam.list_attached_user_policies(UserName="cs-lab-dev-user")["AttachedPolicies"]]
    assert "AmazonS3FullAccess" not in attached
    assert "cs-AmazonS3FullAccess" in iam.list_user_policies(UserName="cs-lab-dev-user")["PolicyNames"]
    assert iam.get_account_password_policy()["PasswordPolicy"]["MinimumPasswordLength"] == 14


def test_live_fix_refuses_protected_identity(live_app, monkeypatch):
    from backend import service
    monkeypatch.setenv("CLOUDSENTRY_PROTECTED", "cs-lab-admin-user")
    with live_app.app_context():
        service.do_scan(trigger="test", actor="test")
        f = next(f for f in service.latest_result()["findings"] if f["rule"] == "AWS-IAM-012")
        with pytest.raises(PermissionError):
            service.apply_fix(f["id"], actor="test")


def test_live_fix_blocked_without_flag(live_app, monkeypatch):
    from backend import service
    monkeypatch.setenv("CLOUDSENTRY_ALLOW_LIVE_FIX", "false")
    with live_app.app_context():
        service.do_scan(trigger="test", actor="test")
        f = next(f for f in service.latest_result()["findings"] if f["rule"] == "AWS-S3-002")
        with pytest.raises(PermissionError):
            service.apply_fix(f["id"], actor="test")
