"""Behavioural anomaly detection on CloudTrail / Azure activity logs.

For every identity we learn a *baseline* from its older events (IP ranges,
regions, services, working hours) and score each event of the last 7 days:

    signal                          weight
    new source network (/16)          2
    dormant > 30 days, then active    2
    sensitive action (keys, code, roles) 2
    new region                        1
    new service                       1
    unusual hour (z-score > 2.5)      1
    reconnaissance call               1

An identity is flagged when an event scores >= 4 (>= 6 is treated as critical).
"""
from __future__ import annotations

import statistics
from datetime import timedelta

from ..scanner.findings import parse_time

SENSITIVE = {"lambda:CreateFunction", "lambda:UpdateFunctionConfiguration", "iam:PassRole", "iam:CreateAccessKey",
             "iam:AttachUserPolicy", "iam:PutUserPolicy", "iam:CreateUser", "secretsmanager:GetSecretValue",
             "Microsoft.Storage/storageAccounts/listKeys/action", "Microsoft.Authorization/roleAssignments/write",
             "Microsoft.KeyVault/vaults/secrets/read"}
RECON = {"sts:GetCallerIdentity", "iam:ListRoles", "iam:ListUsers", "s3:ListBuckets", "iam:GetAccountAuthorizationDetails",
         "Microsoft.Authorization/roleAssignments/read"}
WEIGHTS = {"new_network": 2, "dormant": 2, "sensitive_action": 2, "new_region": 1, "new_service": 1, "unusual_hour": 1, "recon": 1}
WINDOW_DAYS, MIN_BASELINE, FLAG, CRITICAL = 7, 5, 4, 6


def _net(ip: str | None) -> str | None:
    if not ip or ":" in ip or ip.count(".") != 3:
        return ip
    a, b, *_ = ip.split(".")
    return f"{a}.{b}.0.0/16"


def analyse(activity: list[dict]) -> dict[str, dict]:
    """Returns {principal_id: {score, events: [...], baseline: {...}}} for flagged identities."""
    times = [parse_time(e["time"]) for e in activity if e.get("time")]
    if not times:
        return {}
    reference = max(times)
    start = reference - timedelta(days=WINDOW_DAYS)
    by_p: dict[str, list] = {}
    for e in activity:
        by_p.setdefault(e["principal_id"], []).append(e)

    out = {}
    for pid, evs in by_p.items():
        evs = sorted(evs, key=lambda e: e["time"])
        base = [e for e in evs if parse_time(e["time"]) < start]
        recent = [e for e in evs if parse_time(e["time"]) >= start]
        if len(base) < MIN_BASELINE or not recent:
            continue
        nets = {_net(e["ip"]) for e in base}
        regions = {e["region"] for e in base if e["region"]}
        services = {e["service"] for e in base}
        hours = [parse_time(e["time"]).hour + parse_time(e["time"]).minute / 60 for e in base]
        mu, sd = statistics.mean(hours), max(statistics.pstdev(hours), 1.0)
        last_base = parse_time(base[-1]["time"])
        flagged, prev = [], last_base
        for e in recent:
            t = parse_time(e["time"])
            sig = []
            if _net(e["ip"]) not in nets:
                sig.append("new_network")
            if e["region"] and regions and e["region"] not in regions:
                sig.append("new_region")
            if e["service"] not in services:
                sig.append("new_service")
            z = abs((t.hour + t.minute / 60) - mu) / sd
            if z > 2.5:
                sig.append("unusual_hour")
            if (t - prev).days > 30:
                sig.append("dormant")
            if e["action"] in SENSITIVE:
                sig.append("sensitive_action")
            if e["action"] in RECON:
                sig.append("recon")
            prev = t
            score = sum(WEIGHTS[s] for s in sig)
            if score >= 3:
                flagged.append({"time": e["time"], "action": e["action"], "ip": e["ip"], "region": e["region"],
                                "key": e.get("key"), "signals": sig, "score": score, "hour_z": round(z, 1)})
        if flagged and max(f["score"] for f in flagged) >= FLAG:
            out[pid] = {"score": max(f["score"] for f in flagged), "events": flagged,
                        "baseline": {"events": len(base), "networks": sorted(n for n in nets if n), "regions": sorted(regions),
                                     "services": sorted(services), "usual_hours_utc": f"{min(hours):.0f}:00-{max(hours) + 1:.0f}:00",
                                     "from": base[0]["time"], "to": base[-1]["time"]},
                        "window": {"from": start.isoformat()[:19] + "Z", "to": reference.isoformat()[:19] + "Z"}}
    return out
