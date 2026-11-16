"""Local AWS and Azure emulators with the CloudSentry lab.

    python -m backend.cli emulator      run them in their own window
    python backend/app.py               ...or let the app start them itself: when .env points
                                        AWS_ENDPOINT_URL / AZURE_EMULATOR_URL at 127.0.0.1 and
                                        nothing is listening there yet, the app starts the emulator

AWS: moto's server mode speaks the real AWS API (IAM, STS, S3, ...), so CloudSentry's *live*
connector and *live* fixes run unchanged - the same boto3 calls a real account gets.
Azure: backend/azure_emulator.py speaks the Azure Resource Manager + Microsoft Graph endpoints
CloudSentry uses, so the real Azure SDK and the live Azure connector run unchanged too.
Everything is in memory and disappears when the process stops.

The accounts are named "cloudsentry-aws-emulator" / "cloudsentry-azure-emulator" and the UI shows
"connected (emulator)", so nobody can mistake them for real cloud accounts.
"""
from __future__ import annotations

import importlib.util
import os
import socket
import time
from urllib.parse import urlparse

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
ALIAS = "cloudsentry-aws-emulator"
_running: dict = {}


def _listening(port: int) -> bool:
    with socket.socket() as s:
        s.settimeout(0.5)
        return s.connect_ex(("127.0.0.1", port)) == 0


def _local_port(url: str):
    u = urlparse(url or "")
    return u.port if u.hostname in ("127.0.0.1", "localhost") and u.port else None


def start_aws(port: int = 5005):
    os.environ["MOTO_IAM_LOAD_MANAGED_POLICIES"] = "true"   # AdministratorAccess, AmazonS3FullAccess ...
    from moto.server import ThreadedMotoServer               # ImportError -> caller explains
    import logging
    logging.getLogger("werkzeug").setLevel(logging.ERROR)
    srv = ThreadedMotoServer(ip_address="127.0.0.1", port=port, verbose=False)
    srv.start()
    url = f"http://127.0.0.1:{port}"
    os.environ.update({"AWS_ENDPOINT_URL": url, "AWS_ACCESS_KEY_ID": "testing", "AWS_SECRET_ACCESS_KEY": "testing",
                       "AWS_REGION": "us-east-1", "AWS_DEFAULT_REGION": "us-east-1", "AWS_MAX_ATTEMPTS": "1"})
    spec = importlib.util.spec_from_file_location("cs_lab", os.path.join(ROOT, "cloud-setup", "aws", "lab.py"))
    lab = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(lab)
    print(f"AWS emulator running at {url} (in memory)")
    lab.setup(public=True, region="us-east-1", show_key=False)
    import boto3
    boto3.client("iam").create_account_alias(AccountAlias=ALIAS)
    _running["aws"] = srv
    return srv


def start_azure(port: int = 5006):
    from . import azure_emulator
    srv = azure_emulator.start(port)
    os.environ.setdefault("AZURE_SUBSCRIPTION_ID", azure_emulator.SUB)
    print(f"\nAzure emulator running at https://127.0.0.1:{port} (subscription {azure_emulator.SUB_NAME})")
    print("  [ok]   cs-lab-ci-pipeline: Owner on the whole subscription, client secret valid ~2 years")
    print("  [ok]   'CS Lab Wildcard Role' (Actions: *) assigned to cs-lab-ci-pipeline; 'CS Lab Unused Role' unassigned")
    print("  [ok]   Partner Contractor (guest): Contributor on cs-lab-rg, no MFA")
    print("  [ok]   storage cslabemulator01: confidential, anonymous blob access allowed, shared keys on")
    print("  [ok]   3 weeks of scripted activity log incl. one simulated suspicious event (guest listKeys at night, new IP)")
    _running["azure"] = srv
    return srv


def ensure_running() -> list[str]:
    """Called by the app at start-up in live mode: start any emulator .env points at that isn't running."""
    notes = []
    aws_port = _local_port(os.getenv("AWS_ENDPOINT_URL", ""))
    if aws_port and not _listening(aws_port) and "aws" not in _running:
        try:
            start_aws(aws_port)
            notes.append(f"started the AWS emulator on port {aws_port}")
        except ImportError:
            notes.append("AWS emulator needs moto - run: pip install moto")
        except OSError as exc:
            notes.append(f"AWS emulator could not start on port {aws_port}: {exc}")
    az_port = _local_port(os.getenv("AZURE_EMULATOR_URL", ""))
    if az_port and not _listening(az_port) and "azure" not in _running:
        try:
            start_azure(az_port)
            notes.append(f"started the Azure emulator on port {az_port}")
        except (ImportError, OSError, SystemExit) as exc:
            notes.append(f"Azure emulator could not start on port {az_port}: {exc}")
    return notes


def run(port: int = 5005, azure_port: int = 5006) -> int:
    try:
        aws = start_aws(port)
    except ImportError:
        print("The emulator needs moto: pip install moto")
        return 1
    except OSError as exc:
        print(f"Port {port} is busy ({exc}). Is the emulator (or the app) already running?")
        return 1
    az = start_azure(azure_port)
    from . import azure_emulator
    print("\n" + "=" * 72)
    print("Leave this window open. cloudsentry/.env should contain:\n")
    for line in ("DEMO_MODE=false", f"AWS_ENDPOINT_URL=http://127.0.0.1:{port}", "AWS_ACCESS_KEY_ID=testing",
                 "AWS_SECRET_ACCESS_KEY=testing", "AWS_REGION=us-east-1", f"AZURE_EMULATOR_URL=https://127.0.0.1:{azure_port}",
                 f"AZURE_SUBSCRIPTION_ID={azure_emulator.SUB}", "CLOUDSENTRY_AZURE_DEPLOY_RG=cs-lab-rg",
                 "CLOUDSENTRY_DEMO_CLOUDS=", "CLOUDSENTRY_ALLOW_LIVE_FIX=true"):
        print(line)
    print("\nThen in a second Terminal window:  python backend/app.py")
    print("=" * 72)
    try:
        while True:
            time.sleep(3600)
    except KeyboardInterrupt:
        print("\nStopping the emulators (all lab data is discarded).")
        aws.stop()
        az.shutdown()
    return 0
