"""Connectors read identity data from each cloud and return *raw* provider data.

Demo mode reads JSON files that have exactly the shape of the real API
responses (boto3 / Azure SDK / Microsoft Graph), so the rest of the pipeline
cannot tell demo data from a live account.
"""
import os

from .demo import collect_demo  # noqa: F401


def collect(mode: str, state_dir: str) -> dict:
    if mode == "live":
        from .aws_live import aws_configured, collect_aws
        from .azure_live import azure_configured, collect_azure
        from .aws_live import emulator
        raw = {"aws": [], "azure": [], "errors": [], "warnings": [], "clouds": {}, "demo_providers": []}
        for name, ok, fn in (("aws", aws_configured, collect_aws), ("azure", azure_configured, collect_azure)):
            if not ok():
                if demo_source(name):   # clearly-labelled demo data for a cloud we cannot reach
                    raw[name] = _demo_cloud(name, state_dir)
                    raw["clouds"][name] = "demo data"
                    raw["demo_providers"].append(name)
                else:
                    raw["clouds"][name] = "not configured"
                continue
            try:
                raw[name] = fn()
                from ..remediation.live import azure_emulator_url
                emu = emulator() if name == "aws" else bool(azure_emulator_url())
                raw["clouds"][name] = "connected (emulator)" if emu else "connected"
                for e in raw[name]:
                    raw["warnings"] += e.pop("warnings", [])
            except Exception as exc:  # keep scanning the other cloud
                raw["clouds"][name] = "error"
                raw["errors"].append(f"{name}: {type(exc).__name__}: {exc}")
        if all(v in ("not configured", "demo data") for v in raw["clouds"].values()):
            raw["errors"].append("Live mode: no cloud credentials found. Run `python -m backend.cli doctor` "
                                 "and see docs/LIVE_SETUP.md.")
        return raw
    return collect_demo(state_dir)


DEMO_SOURCE = os.path.join(os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))), "demo")


def demo_source(provider: str) -> bool:
    """CLOUDSENTRY_DEMO_CLOUDS=azure (or aws,azure): in live mode, use the built-in demo data for that
    cloud. It is always labelled "demo data" in the UI, the report and the scan record."""
    return provider in {x.strip().lower() for x in os.getenv("CLOUDSENTRY_DEMO_CLOUDS", "").split(",") if x.strip()}


def _demo_cloud(provider: str, state_dir: str) -> list:
    """Demo data lives inside the live snapshot folder so approved fixes persist between scans."""
    import shutil
    d = os.path.join(state_dir, provider)
    if not os.path.isdir(d):
        shutil.copytree(os.path.join(DEMO_SOURCE, provider), d)
    return collect_demo(state_dir)[provider]


def write_snapshot(raw: dict, state_dir: str) -> None:
    """Live mode: save what was collected in the same folder layout as demo/,
    so remediation can compute before/after documents from the latest scan."""
    import json
    import os
    files = {"aws": {"account": "account.json", "iam": "iam_authorization_details.json", "credentials": "credentials.json",
                     "last_accessed": "service_last_accessed.json", "s3": "s3.json", "kms": "kms.json", "cloudtrail": "cloudtrail.json"},
             "azure": {"subscription": "subscription.json", "role_definitions": "role_definitions.json",
                       "role_assignments": "role_assignments.json", "principals": "principals.json",
                       "storage_accounts": "storage_accounts.json", "activity_log": "activity_log.json"}}
    import shutil
    for prov, entries in (("aws", raw.get("aws", [])), ("azure", raw.get("azure", []))):
        if prov in raw.get("demo_providers", []):
            continue  # demo data is already in the snapshot folder
        shutil.rmtree(os.path.join(state_dir, prov), ignore_errors=True)
        for e in entries:
            name = (e["account"].get("AccountAlias") or e["account"]["AccountId"]) if prov == "aws" else e["subscription"]["subscriptionId"]
            d = os.path.join(state_dir, prov, name)
            os.makedirs(d, exist_ok=True)
            for key, fname in files[prov].items():
                with open(os.path.join(d, fname), "w", encoding="utf-8") as f:
                    json.dump(e.get(key), f, indent=2, default=str)
            e["_dir"] = d
