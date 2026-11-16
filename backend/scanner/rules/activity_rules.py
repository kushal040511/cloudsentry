"""Activity-log rules (both clouds)."""
from __future__ import annotations

from ...analytics.anomaly import CRITICAL, analyse
from ..findings import Finding
from . import rule

LABEL = {"new_network": "never-seen network", "new_region": "new region", "new_service": "new service",
         "unusual_hour": "unusual hour", "dormant": "dormant account woke up", "sensitive_action": "sensitive action",
         "recon": "reconnaissance"}


@rule("ACT-001", "Suspicious activity compared with the identity's baseline", "any", "high", "NIST SI-4, AU-6")
def suspicious_activity(inv, ctx):
    """Learns each identity's normal networks, regions, services and hours from its logs, then scores recent events (anomaly detection)."""
    out = []
    for pid, a in analyse(inv.activity).items():
        p = inv.principals.get(pid)
        if not p:
            continue
        fix, refs = None, [f"activity:{pid}"]
        if p.provider == "aws":
            keys = {e["key"] for e in a["events"] if e.get("key")}
            active = [k for k in p.attrs.get("access_keys", []) if k["AccessKeyId"] in keys and k.get("Status") == "Active"]
            if keys and not active:
                continue  # the credential used has already been disabled
            if active:
                refs = [f"key:{pid}:{k['AccessKeyId']}" for k in active] + refs
                fix = {"action": "aws.deactivate_key", "label": "Disable the credential that was used",
                       "params": {"user": p.name, "key_id": active[0]["AccessKeyId"]}}
        else:
            assigned = [g for g in inv.grants if g.principal_id == pid]
            if not assigned:
                continue
            fix = {"action": "azure.revoke_principal", "label": "Revoke all of this identity's role assignments",
                   "params": {"principal_object_id": p.attrs.get("object_id")}}
        ev = a["events"]
        signals = sorted({s for e in ev for s in e["signals"]}, key=list(LABEL).index)
        sev = "critical" if a["score"] >= CRITICAL else "high"
        ips = sorted({e["ip"] for e in ev if e["ip"]})
        out.append(Finding(
            "ACT-001", f"Suspicious activity by {p.name}", sev, p.provider, p.account, p.name, f"activity:{pid}",
            f"{len(ev)} recent call{'s' if len(ev) > 1 else ''} do not match {p.name}'s {a['baseline']['events']}-event baseline: "
            f"{', '.join(LABEL[s] for s in signals)}. Source {', '.join(ips)}; actions {', '.join(sorted({e['action'] for e in ev}))}. "
            f"Anomaly score {a['score']} (flag at 4).",
            ["Disable the credential or sign-in immediately and investigate.",
             "Review everything this identity did from the new address.", "Rotate any secrets it could read."],
            {"baseline": a["baseline"], "suspicious_events": ev, "window": a["window"]}, refs, fix, "activity"))
    return out
