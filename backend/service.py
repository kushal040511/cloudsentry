"""Application service: ties the scan pipeline, storage, remediation, governance and audit together."""
from __future__ import annotations

import json
import os
import shutil
import tempfile
import threading

from flask import current_app

from .analytics.access import catalogue, what_can_reach, who_can_reach
from .analytics.least_privilege import generate as generate_lp
from .analytics.optimizer import optimise
from .audit.log import record
from .compliance.frameworks import evaluate as evaluate_compliance
from .models.db import Alert, AuditEvent, FindingState, FixRequest, ScanRecord, Setting, db, utcnow
from .pipeline import build_model, run_scan
from .remediation import demo_env
from .remediation.actions import apply_demo, build_custom_plan, build_plan, undo_demo
from .remediation.live import apply_live, live_fix_enabled

LOCK = threading.RLock()   # scans, fixes and drift never run at the same time (UI + scheduler)

DEFAULT_SETTINGS = {"scan_interval_min": 0, "guardrails": [], "webhook_url": "", "two_person_rule": False}


def cfg(key):
    return current_app.config[key]


def mode():
    return "demo" if cfg("DEMO_MODE") else "live"


def init_state():
    if mode() == "demo":
        demo_env.ensure_state(cfg("DEMO_SOURCE"), cfg("STATE_DIR"))


# ------------------------------------------------------------------ settings
def get_settings() -> dict:
    out = dict(DEFAULT_SETTINGS)
    for s in Setting.query.all():
        out[s.key] = json.loads(s.value)
    return out


def set_settings(patch: dict, actor="admin") -> dict:
    cur = get_settings()
    changed = {}
    for k, v in patch.items():
        if k not in DEFAULT_SETTINGS:
            continue
        if k == "scan_interval_min":
            v = max(0, min(1440, int(v)))
        if k == "guardrails":
            v = sorted({str(x) for x in v})
        if k == "two_person_rule":
            v = bool(v)
        if cur.get(k) != v:
            changed[k] = {"from": cur.get(k), "to": v}
            row = db.session.get(Setting, k) or Setting(key=k)
            row.value = json.dumps(v)
            db.session.add(row)
    db.session.commit()
    if changed:
        record("settings", "Settings changed: " + ", ".join(changed), mode(), actor, details=changed)
    return get_settings()


# ------------------------------------------------------------------ alerts
def _webhook(url: str, text: str, alert_id: int, app):
    import requests
    try:
        r = requests.post(url, json={"text": text}, timeout=5)
        status = "sent" if r.ok else f"failed: HTTP {r.status_code}"
    except Exception as exc:  # network errors must never break scanning
        status = f"failed: {type(exc).__name__}"
    with app.app_context():
        a = db.session.get(Alert, alert_id)
        if a:
            a.webhook = status[:40]
            db.session.commit()


def raise_alert(kind, severity, title, detail="", finding_id=None):
    a = Alert(kind=kind, severity=severity, title=title, detail=detail[:800], finding_id=finding_id)
    db.session.add(a)
    db.session.commit()
    url = get_settings().get("webhook_url")
    if url:
        a.webhook = "sending"
        db.session.commit()
        threading.Thread(target=_webhook, daemon=True,
                         args=(url, f"[CloudSentry] {severity.upper()}: {title}\n{detail}", a.id,
                               current_app._get_current_object())).start()
    return a


def alerts(limit=100):
    return [a.to_dict() for a in Alert.query.order_by(Alert.id.desc()).limit(limit)]


def mark_alerts_read():
    Alert.query.filter_by(read=False).update({"read": True})
    db.session.commit()


# ------------------------------------------------------------------ scanning
def _latest_record():
    return ScanRecord.query.order_by(ScanRecord.started_at.desc()).first()


def latest_result():
    rec = _latest_record()
    return json.loads(rec.result) if rec else None


def _do_scan(trigger="manual scan", actor="analyst", resolved_by=None):
    prev = latest_result()
    result = run_scan(mode(), cfg("STATE_DIR"))
    now = utcnow()

    # finding lifecycle: first seen / resolved
    current = {f["id"] for f in result["findings"]}
    first_scan = prev is None
    for f in result["findings"]:
        st = db.session.get(FindingState, f["id"])
        if not st:
            st = FindingState(id=f["id"], rule=f["rule"], title=f["title"], severity=f["severity"], provider=f["provider"], first_seen=now)
            db.session.add(st)
        elif st.resolved_at:  # re-appeared (drift)
            st.resolved_at, st.resolved_by, st.first_seen = None, None, now
        st.last_seen, st.title, st.severity = now, f["title"], f["severity"]
        f["firstSeen"] = st.first_seen.isoformat() + "Z"
        f["isNew"] = (not first_scan) and st.first_seen == now
    resolved = []
    for st in FindingState.query.filter(FindingState.resolved_at.is_(None)).all():
        if st.id not in current:
            st.resolved_at, st.resolved_by = now, resolved_by or trigger
            resolved.append(st.to_dict())

    delta = None
    if prev:
        prev_keys = {p["key"]: p for p in prev["attackPaths"]}
        cur_keys = {p["key"] for p in result["attackPaths"]}
        delta = {"scoreBefore": prev["posture"]["score"], "scoreAfter": result["posture"]["score"],
                 "pathsBefore": len(prev["attackPaths"]), "pathsAfter": len(result["attackPaths"]),
                 "closedPaths": [prev_keys[k]["summary"] for k in prev_keys if k not in cur_keys],
                 "newPaths": [p["summary"] for p in result["attackPaths"] if p["key"] not in prev_keys],
                 "resolvedFindings": [r["title"] for r in resolved],
                 "newFindings": [f["title"] for f in result["findings"] if f["isNew"]]}
    result["delta"] = delta
    result["scan"]["trigger"] = trigger
    result["resolved"] = [s.to_dict() for s in FindingState.query.filter(FindingState.resolved_at.isnot(None))
                          .order_by(FindingState.resolved_at.desc()).limit(50)]
    result["compliance"] = evaluate_compliance(result["findings"])

    rec = ScanRecord(id=result["scan"]["id"], started_at=now, mode=mode(), score=result["posture"]["score"],
                     total_risk=result["posture"]["totalRisk"], finding_count=len(result["findings"]),
                     path_count=len(result["attackPaths"]), counts=json.dumps(result["posture"]["bySeverity"]),
                     trigger=trigger, result=json.dumps(result))
    db.session.add(rec)
    db.session.commit()
    record("scan", f"Scan finished: {len(result['findings'])} findings, {len(result['attackPaths'])} attack paths, "
                   f"posture {result['posture']['score']}/100", mode(), actor,
           details={"trigger": trigger, "stages": result["scan"]["stages"], "durationMs": result["scan"]["durationMs"]})

    # alerts for anything new and serious
    if prev:
        for f in result["findings"]:
            if f["isNew"] and f["severity"] in ("critical", "high"):
                raise_alert("anomaly" if f["rule"] == "ACT-001" else "new_finding", f["severity"], f["title"], f["description"], f["id"])
        for p in result["attackPaths"]:
            if p["key"] not in {x["key"] for x in prev["attackPaths"]}:
                raise_alert("new_path", p["severity"], f"New attack path: {p['summary']}",
                            " -> ".join(n["label"] for n in p["nodes"]))
    return result


def _demo_backed(plan) -> bool:
    """Demo mode, or a cloud shown from demo data inside live mode (CLOUDSENTRY_DEMO_CLOUDS)."""
    from .connectors import demo_source
    return mode() == "demo" or demo_source((plan.finding or {}).get("provider", ""))


def _apply_plan(plan, actor, action="fix", summary=None, finding=None):
    if _demo_backed(plan):
        undo = apply_demo(plan)
        calls = [c for c, _ in plan.calls]
    else:
        try:
            calls = apply_live(plan)
        except Exception as exc:
            record(action, f"FAILED {plan.fix.get('label')}: {exc}", mode(), actor, finding, plan.target, plan.as_dict(), "failed")
            raise
        undo = None
    record(action, summary or f"{plan.fix.get('label')} ({plan.finding.get('rule')})", mode(), actor, finding or plan.finding,
           plan.target, {"before": plan.before, "after": plan.after, "apiCalls": calls}, "success", undo)
    return calls


def _enforce_guardrails(result):
    """Continuous enforcement: findings whose rule is on the guardrail list are fixed
    automatically (no human approval), then the cloud is re-scanned."""
    rules = set(get_settings()["guardrails"])
    todo = [f for f in result["findings"] if f["rule"] in rules and f.get("fix")]
    if not todo or (mode() == "live" and not live_fix_enabled()):
        return result
    applied = []
    for f in todo:
        try:
            plan = build_plan(f, cfg("STATE_DIR"))
            _apply_plan(plan, "guardrail", "guardrail", f"Guardrail auto-fixed: {f['title']} ({f['rule']})", f)
            applied.append(f["title"])
            raise_alert("guardrail", f["severity"], f"Guardrail auto-fixed: {f['title']}",
                        f"{plan.fix.get('label')} - applied automatically because {f['rule']} is a guardrail.", f["id"])
        except Exception as exc:
            raise_alert("guardrail", "high", f"Guardrail could not fix {f['title']}", str(exc), f["id"])
    if not applied:
        return result
    out = _do_scan(trigger="re-scan after guardrail auto-fix", actor="guardrail", resolved_by="guardrail")
    if out.get("delta") and result.get("delta"):  # report the change since the scan before the drift
        out["delta"]["scoreBefore"] = result["delta"]["scoreBefore"]
        out["delta"]["pathsBefore"] = result["delta"]["pathsBefore"]
        out["delta"]["newFindings"] = result["delta"]["newFindings"]
    out["guardrailApplied"] = applied
    return out


def do_scan(trigger="manual scan", actor="analyst", resolved_by=None, enforce=True):
    with LOCK:
        result = _do_scan(trigger, actor, resolved_by)
        return _enforce_guardrails(result) if enforce else result


def history(limit=30):
    return [r.summary() for r in ScanRecord.query.order_by(ScanRecord.started_at.desc()).limit(limit)][::-1]


# ------------------------------------------------------------------ fixes
def _finding(fid):
    res = latest_result()
    f = next((f for f in (res or {}).get("findings", []) if f["id"] == fid), None)
    if not f:
        raise KeyError(f"Finding {fid} is not in the latest scan. Run a scan first.")
    return f, res


def preview_fix(fid):
    f, res = _finding(fid)
    plan = build_plan(f, cfg("STATE_DIR"))
    out = plan.as_dict()
    out["mode"] = "demo" if _demo_backed(plan) else mode()   # demo-data cloud: shows the mapped SDK calls
    out["liveEnabled"] = live_fix_enabled()
    out["twoPersonRule"] = get_settings()["two_person_rule"]
    out["pathsClosed"] = [p["summary"] for p in res["attackPaths"] if p["id"] in f.get("pathIds", [])]
    out["pending"] = [r.to_dict() for r in FixRequest.query.filter_by(finding_id=fid, status="pending")]
    if mode() == "demo":  # what-if: apply to a scratch copy and re-score
        tmp = tempfile.mkdtemp(prefix="cs-whatif-")
        try:
            scratch = os.path.join(tmp, "state")
            shutil.copytree(cfg("STATE_DIR"), scratch)
            apply_demo(build_plan(f, scratch))
            after = run_scan("demo", scratch)
            out["predicted"] = {"scoreBefore": res["posture"]["score"], "scoreAfter": after["posture"]["score"],
                                "pathsBefore": len(res["attackPaths"]), "pathsAfter": len(after["attackPaths"])}
        finally:
            shutil.rmtree(tmp, ignore_errors=True)
    return out


def apply_fix(fid, actor="admin", via_request=None):
    with LOCK:
        if get_settings()["two_person_rule"] and not via_request:
            raise PermissionError("Two-person rule is on: an analyst must request this fix and a different admin must approve it.")
        f, _ = _finding(fid)
        plan = build_plan(f, cfg("STATE_DIR"))
        label = plan.fix.get("label")
        _apply_plan(plan, actor, "fix", f"{label} ({f['rule']})" + (f" · request #{via_request} approved" if via_request else ""), f)
        result = do_scan(trigger=f"re-scan after fixing {fid}", actor="cloudsentry", resolved_by=f"fix by {actor}")
        return {"plan": plan.as_dict(), "result": result}


# ------------------------------------------------------------------ fix requests (approval workflow)
def request_fix(fid, actor, note=""):
    f, _ = _finding(fid)
    if not f.get("fix"):
        raise ValueError("This finding has no automatic fix to request.")
    existing = FixRequest.query.filter_by(finding_id=fid, status="pending").first()
    if existing:
        return existing.to_dict()
    r = FixRequest(finding_id=fid, rule=f["rule"], title=f["title"], severity=f["severity"], requested_by=actor, note=note[:500])
    db.session.add(r)
    db.session.commit()
    record("request", f"Fix requested: {f['title']}", mode(), actor, f, details={"note": note})
    raise_alert("approval", f["severity"], f"Approval needed: {f['title']}", f"Requested by {actor}. {note}", fid)
    return r.to_dict()


def list_requests():
    return [r.to_dict() for r in FixRequest.query.order_by(FixRequest.id.desc()).limit(100)]


def decide_request(rid, approve: bool, actor: str, note=""):
    r = db.session.get(FixRequest, rid)
    if not r or r.status != "pending":
        raise KeyError("This request is not pending.")
    if approve and get_settings()["two_person_rule"] and r.requested_by == actor:
        raise PermissionError("Two-person rule: you cannot approve your own request.")
    r.decided_by, r.decided_at = actor, utcnow()
    if not approve:
        r.status, r.result = "rejected", note or "rejected"
        db.session.commit()
        record("request", f"Fix request #{rid} rejected: {r.title}", mode(), actor, {"id": r.finding_id, "rule": r.rule})
        return {"request": r.to_dict()}
    try:
        out = apply_fix(r.finding_id, actor=actor, via_request=rid)
        r.status, r.result = "applied", "applied and verified by re-scan"
    except KeyError:
        r.status, r.result = "stale", "finding no longer present"
        out = {"result": latest_result()}
    except Exception as exc:
        r.status, r.result = "failed", str(exc)[:500]
        db.session.commit()
        raise
    db.session.commit()
    out["request"] = r.to_dict()
    return out


# ------------------------------------------------------------------ undo / drift / reset
def undo(event_id, actor="admin"):
    with LOCK:
        ev = db.session.get(AuditEvent, event_id)
        if not ev or not ev.undo_blob or ev.undone:
            raise KeyError("Nothing to undo for this event.")
        undo_demo(json.loads(ev.undo_blob))
        ev.undone = True
        db.session.commit()
        record("undo", f"Rolled back: {ev.summary}", mode(), actor, {"id": ev.finding_id, "rule": ev.rule}, ev.target)
        return do_scan(trigger=f"re-scan after undo #{event_id}", actor="cloudsentry", enforce=False)


def inject(name, actor="analyst"):
    if mode() != "demo":
        raise PermissionError("Drift scenarios only run in demo mode.")
    with LOCK:
        sc = demo_env.inject(cfg("STATE_DIR"), name)
        record("inject", f"Drift: {sc['label']}", mode(), actor, target=sc["provider"], details=sc)
        return do_scan(trigger=f"re-scan after drift: {sc['label']}", actor="cloudsentry")


def reset(actor="admin"):
    if mode() != "demo":
        raise PermissionError("Reset only applies to demo mode.")
    with LOCK:
        demo_env.reset_state(cfg("DEMO_SOURCE"), cfg("STATE_DIR"))
        FindingState.query.delete()
        ScanRecord.query.delete()
        Alert.query.delete()
        FixRequest.query.filter_by(status="pending").update({"status": "stale", "result": "demo reset"})
        db.session.commit()
        record("reset", "Demo cloud restored to the original snapshot", mode(), actor)
        return do_scan(trigger="first scan after reset", enforce=False)


# ------------------------------------------------------------------ analysis features
def model():
    return build_model(cfg("STATE_DIR"))


def fix_plan():
    return optimise(model())


def apply_fix_plan(actor="admin"):
    """Apply every automatic fix in the optimal plan, re-planning between steps."""
    with LOCK:
        if get_settings()["two_person_rule"]:
            raise PermissionError("Two-person rule is on: request each fix for approval instead.")
        plan = optimise(model())
        if not plan.get("optimal"):
            return {"applied": [], "manual": [], "result": latest_result()}
        applied, manual = [], []
        for step in plan["optimal"]["fixes"]:
            if not step["auto"]:
                manual.append(step["title"])
                continue
            m = model()
            f = next((x for x in m["findings"] if x.id == step["id"]), None)
            if not f:
                continue
            p = build_plan(f.to_dict(), cfg("STATE_DIR"))
            _apply_plan(p, actor, "fix", f"{p.fix.get('label')} ({f.rule}) · optimal fix plan", f.to_dict())
            applied.append(step["title"])
        result = do_scan(trigger=f"re-scan after applying the fix plan ({len(applied)} fixes)", actor="cloudsentry",
                         resolved_by=f"fix plan by {actor}")
        return {"applied": applied, "manual": manual, "result": result}


def access_catalogue():
    m = model()
    return catalogue(m["inv"], m["G"])


def access_identity(pid):
    m = model()
    return what_can_reach(m["inv"], m["G"], pid)


def access_resource(rid):
    m = model()
    return who_can_reach(m["inv"], m["G"], rid)


def least_privilege(pid):
    m = model()
    return generate_lp(m["inv"], pid, m["now"])


def least_privilege_candidates():
    m = model()
    inv = m["inv"]
    out = []
    for pid in sorted({e["principal_id"] for e in inv.activity}):
        p = inv.principals[pid]
        out.append({"id": pid, "name": p.name, "provider": p.provider, "kind": p.kind, "account": p.account,
                    "events": sum(1 for e in inv.activity if e["principal_id"] == pid)})
    return out


def apply_least_privilege(pid, actor="admin"):
    with LOCK:
        if get_settings()["two_person_rule"]:
            raise PermissionError("Two-person rule is on: least-privilege changes need a separate approver.")
        gen = least_privilege(pid)
        if not gen.get("available"):
            raise ValueError(gen.get("reason", "Nothing to apply."))
        pr = gen["principal"]
        ref = {"id": "LP-" + pr["name"][:12], "rule": "LEAST-PRIVILEGE"}
        plan = build_custom_plan(gen["apply"]["action"], gen["apply"]["params"], cfg("STATE_DIR"), pr["provider"],
                                 pr["account"], f"Apply least-privilege {gen['format']} to {pr['name']}", ref)
        _apply_plan(plan, actor, "least-privilege", f"Least-privilege {gen['format']} applied to {pr['name']}", ref)
        result = do_scan(trigger=f"re-scan after least-privilege for {pr['name']}", actor="cloudsentry",
                         resolved_by=f"least-privilege by {actor}")
        return {"plan": plan.as_dict(), "result": result}


def compliance():
    res = latest_result()
    return evaluate_compliance(res["findings"]) if res else []
