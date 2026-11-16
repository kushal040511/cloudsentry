"""`python -m backend.cli doctor` - check that live mode can reach each cloud and has
the permissions it needs, before you try a scan in front of the class."""
from __future__ import annotations

import os

G, R, Y, E = "\033[32m", "\033[31m", "\033[33m", "\033[0m"


def line(ok, text, hint=""):
    mark = f"{G}OK  {E}" if ok is True else (f"{Y}WARN{E}" if ok is None else f"{R}FAIL{E}")
    print(f"  {mark} {text}" + (f"\n         -> {hint}" if hint else ""))
    return ok


def check_aws() -> bool:
    print("\nAWS")
    from .connectors.aws_live import aws_configured, session
    if not aws_configured():
        line(None, "no AWS credentials found", "put AWS_ACCESS_KEY_ID / AWS_SECRET_ACCESS_KEY in .env (see docs/LIVE_SETUP.md)")
        return False
    from botocore.exceptions import ClientError
    s = session()
    try:
        who = s.client("sts").get_caller_identity()
    except Exception as exc:
        return line(False, f"credentials rejected: {exc}", "check the key in .env has no spaces and is Active")
    line(True, f"signed in as {who['Arn']} (account {who['Account']}, region {s.region_name})")
    iam, s3, ct = s.client("iam"), s.client("s3"), s.client("cloudtrail")
    checks = [
        ("read IAM users, roles and policies", lambda: iam.get_account_authorization_details(MaxItems=1), True),
        ("read account summary (root MFA)", lambda: iam.get_account_summary(), True),
        ("list IAM users", lambda: iam.list_users(MaxItems=1), True),
        ("list S3 buckets", lambda: s3.list_buckets(), True),
        ("read CloudTrail event history", lambda: ct.lookup_events(MaxResults=1), False),
    ]
    good = True
    for text, fn, needed in checks:
        try:
            fn()
            line(True, text)
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            from .connectors.aws_live import emulator
            line(False if needed else None, f"{text}: {code}",
                 "not provided by the emulator (fine)" if emulator() else "attach cloud-setup/aws/cloudsentry-scanner-policy.json")
            good = good and not needed
        except Exception as exc:
            line(False if needed else None, f"{text}: {type(exc).__name__}")
            good = good and not needed
    fix = os.getenv("CLOUDSENTRY_ALLOW_LIVE_FIX", "false").lower() == "true"
    line(True if fix else None, f"live fixes {'ENABLED' if fix else 'disabled (scan + preview only)'}",
         "" if fix else "set CLOUDSENTRY_ALLOW_LIVE_FIX=true in .env to let approved fixes change the account")
    return good


def check_azure() -> bool:
    print("\nAzure")
    from .connectors.azure_live import azure_configured
    if not azure_configured():
        line(None, "AZURE_SUBSCRIPTION_ID not set", "run `az login`, then put AZURE_SUBSCRIPTION_ID in .env (see docs/LIVE_SETUP.md)")
        return False
    from .remediation.live import azure_client_kwargs, azure_credential, azure_emulator_url
    sub = os.environ["AZURE_SUBSCRIPTION_ID"]
    azure_client_kwargs()  # (emulator) silence the self-signed certificate warning
    try:
        cred = azure_credential()
        cred.get_token("https://management.azure.com/.default")
    except Exception as exc:
        return line(False, f"cannot sign in: {str(exc).splitlines()[0][:150]}", "run `az login` (or fill AZURE_CLIENT_* in .env)")
    line(True, f"signed in ({'local Azure EMULATOR at ' + azure_emulator_url() if azure_emulator_url() else type(cred).__name__}), subscription {sub}")
    good = True
    try:
        from azure.mgmt.authorization import AuthorizationManagementClient
        n = sum(1 for _ in AuthorizationManagementClient(cred, sub, **azure_client_kwargs()).role_assignments.list_for_subscription())
        line(True, f"read role assignments ({n} found)")
    except Exception as exc:
        good = line(False, f"read role assignments: {str(exc).splitlines()[0][:150]}", "give the identity Reader on the subscription")
    try:
        from azure.mgmt.storage import StorageManagementClient
        n = sum(1 for _ in StorageManagementClient(cred, sub, **azure_client_kwargs()).storage_accounts.list())
        line(True, f"list storage accounts ({n} found)")
    except Exception as exc:
        good = line(False, f"list storage accounts: {str(exc).splitlines()[0][:150]}")
    try:
        import requests
        t = cred.get_token("https://graph.microsoft.com/.default").token
        base = (azure_emulator_url() + "/v1.0") if azure_emulator_url() else "https://graph.microsoft.com/v1.0"
        r = requests.post(f"{base}/directoryObjects/getByIds", json={"ids": []}, verify=not azure_emulator_url(),
                          headers={"Authorization": f"Bearer {t}"}, timeout=20)
        line(r.status_code < 400 or None, "Microsoft Graph directory look-up" + ("" if r.status_code < 400 else f": HTTP {r.status_code}"),
             "" if r.status_code < 400 else "identities will be shown by ID only")
    except Exception as exc:
        line(None, f"Microsoft Graph: {exc}", "identities will be shown by ID only")
    return good


def run() -> int:
    demo = os.getenv("DEMO_MODE", "true").lower() == "true"
    print(f"CloudSentry doctor - DEMO_MODE={'true (built-in demo cloud)' if demo else 'false (live clouds)'}")
    a, z = check_aws(), check_azure()
    print()
    if demo:
        print("You are in demo mode. Set DEMO_MODE=false in .env to scan the clouds above.")
    elif a or z:
        print(f"{G}Ready for a live scan{E} of: " + ", ".join(n for n, ok in (("AWS", a), ("Azure", z)) if ok))
    else:
        print(f"{R}No cloud is ready yet.{E} Follow docs/LIVE_SETUP.md.")
    return 0 if (a or z or demo) else 1
