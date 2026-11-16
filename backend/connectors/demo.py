"""Demo connector: reads the simulated cloud from the demo state folder."""
from __future__ import annotations

import json
import os


def _load(path: str, default=None):
    if not os.path.exists(path):
        return default
    with open(path, encoding="utf-8") as f:
        return json.load(f)


def collect_demo(state_dir: str) -> dict:
    raw = {"aws": [], "azure": [], "errors": []}
    aws_root = os.path.join(state_dir, "aws")
    for acct in sorted(os.listdir(aws_root)) if os.path.isdir(aws_root) else []:
        d = os.path.join(aws_root, acct)
        if not os.path.isdir(d):
            continue
        raw["aws"].append({
            "account": _load(os.path.join(d, "account.json"), {}),
            "iam": _load(os.path.join(d, "iam_authorization_details.json"), {}),
            "credentials": _load(os.path.join(d, "credentials.json"), {"Users": {}}),
            "last_accessed": _load(os.path.join(d, "service_last_accessed.json"), {}),
            "s3": _load(os.path.join(d, "s3.json"), {"Buckets": []}),
            "kms": _load(os.path.join(d, "kms.json"), {"Keys": []}),
            "cloudtrail": _load(os.path.join(d, "cloudtrail.json"), {"Records": []}),
            "_dir": d,
        })
    az_root = os.path.join(state_dir, "azure")
    for sub in sorted(os.listdir(az_root)) if os.path.isdir(az_root) else []:
        d = os.path.join(az_root, sub)
        if not os.path.isdir(d):
            continue
        raw["azure"].append({
            "subscription": _load(os.path.join(d, "subscription.json"), {}),
            "role_definitions": _load(os.path.join(d, "role_definitions.json"), []),
            "role_assignments": _load(os.path.join(d, "role_assignments.json"), []),
            "principals": _load(os.path.join(d, "principals.json"), {}),
            "storage_accounts": _load(os.path.join(d, "storage_accounts.json"), []),
            "activity_log": _load(os.path.join(d, "activity_log.json"), []),
            "_dir": d,
        })
    return raw
