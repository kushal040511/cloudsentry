"""REST API used by the dashboard (and handy for curl demos). Every route checks the caller's role."""
from __future__ import annotations

import csv
import io
import json

from flask import Blueprint, Response, jsonify, request

from .. import service
from ..audit.log import recent
from ..auth import actor, current_user, require
from ..models.db import Alert, FixRequest
from ..remediation.demo_env import SCENARIOS
from ..remediation.live import live_fix_enabled
from ..reports.pdf import build_report
from ..scanner.rules import RULE_INFO

api = Blueprint("api", __name__, url_prefix="/api")


def _err(msg, code=400):
    return jsonify({"error": str(msg)}), code


def _call(fn, *a, **kw):
    """Run a service call and turn known errors into clean JSON responses."""
    try:
        return jsonify(fn(*a, **kw))
    except PermissionError as exc:
        return _err(exc, 403)
    except (KeyError, ValueError) as exc:
        return _err(exc.args[0] if exc.args else exc, 404)
    except RuntimeError as exc:  # live cloud call failed (e.g. AccessDenied) - show the reason
        return _err(str(exc), 502)


# ---------------------------------------------------------------- status / meta
@api.get("/me")
@require("viewer")
def me():
    return jsonify(current_user())


@api.get("/status")
@require("viewer")
def status():
    last = service.latest_result()
    from ..connectors import demo_source
    from ..connectors.aws_live import emulator
    from ..remediation.live import azure_emulator_url
    return jsonify({"mode": service.mode(), "liveFixEnabled": live_fix_enabled(), "user": current_user(),
                    "awsEmulator": emulator(), "azureEmulator": bool(azure_emulator_url()), "demoClouds": [c for c in ("aws", "azure") if demo_source(c)],
                    "lastScan": last["scan"] if last else None,
                    "unreadAlerts": Alert.query.filter_by(read=False).count(),
                    "pendingRequests": FixRequest.query.filter_by(status="pending").count(),
                    "settings": service.get_settings(),
                    "scenarios": [{"id": k, "label": v["label"], "detail": v["detail"], "provider": v["provider"]} for k, v in SCENARIOS.items()]
                    if service.mode() == "demo" else []})


@api.get("/rules")
@require("viewer")
def rules():
    return jsonify(sorted(RULE_INFO.values(), key=lambda r: r["id"]))


# ---------------------------------------------------------------- scans
@api.post("/scans")
@require("analyst")
def scan():
    return jsonify(service.do_scan(trigger="manual scan", actor=actor()))


@api.get("/scans")
@require("viewer")
def scans():
    return jsonify(service.history())


@api.get("/scans/latest")
@require("viewer")
def latest():
    res = service.latest_result()
    return jsonify(res) if res else _err("No scan yet", 404)


# ---------------------------------------------------------------- fixes + approvals
@api.get("/findings/<fid>/fix")
@require("analyst")
def fix_preview(fid):
    return _call(service.preview_fix, fid)


@api.post("/findings/<fid>/fix")
@require("admin")
def fix_apply(fid):
    body = request.get_json(silent=True) or {}
    if body.get("approve") is not True:
        return _err("Remediation needs explicit approval: send {\"approve\": true}.", 400)
    return _call(service.apply_fix, fid, actor=actor())


@api.post("/findings/<fid>/request")
@require("analyst")
def fix_request(fid):
    body = request.get_json(silent=True) or {}
    return _call(service.request_fix, fid, actor(), body.get("note", ""))


@api.get("/requests")
@require("viewer")
def requests_list():
    return jsonify(service.list_requests())


@api.post("/requests/<int:rid>/<decision>")
@require("admin")
def request_decide(rid, decision):
    if decision not in ("approve", "reject"):
        return _err("Use approve or reject", 404)
    body = request.get_json(silent=True) or {}
    return _call(service.decide_request, rid, decision == "approve", actor(), body.get("note", ""))


@api.get("/fix-plan")
@require("viewer")
def fix_plan():
    return jsonify(service.fix_plan())


@api.post("/fix-plan/apply")
@require("admin")
def fix_plan_apply():
    body = request.get_json(silent=True) or {}
    if body.get("approve") is not True:
        return _err("Send {\"approve\": true} to apply the plan.", 400)
    return _call(service.apply_fix_plan, actor())


# ---------------------------------------------------------------- analysis
@api.get("/access/catalogue")
@require("viewer")
def access_catalogue():
    return jsonify(service.access_catalogue())


@api.get("/access/identity")
@require("viewer")
def access_identity():
    return _call(service.access_identity, request.args.get("id", ""))


@api.get("/access/resource")
@require("viewer")
def access_resource():
    return _call(service.access_resource, request.args.get("id", ""))


@api.get("/least-privilege")
@require("viewer")
def least_privilege():
    pid = request.args.get("id")
    if not pid:
        return jsonify(service.least_privilege_candidates())
    return _call(service.least_privilege, pid)


@api.post("/least-privilege/apply")
@require("admin")
def least_privilege_apply():
    body = request.get_json(silent=True) or {}
    if body.get("approve") is not True:
        return _err("Send {\"approve\": true, \"id\": ...} to apply.", 400)
    return _call(service.apply_least_privilege, body.get("id", ""), actor())


@api.get("/compliance")
@require("viewer")
def compliance():
    return jsonify(service.compliance())


# ---------------------------------------------------------------- governance
@api.get("/settings")
@require("viewer")
def settings_get():
    return jsonify(service.get_settings())


@api.post("/settings")
@require("admin")
def settings_set():
    return jsonify(service.set_settings(request.get_json(silent=True) or {}, actor()))


@api.post("/settings/test-alert")
@require("admin")
def settings_test_alert():
    a = service.raise_alert("test", "low", "Test alert from CloudSentry", f"Sent by {actor()} from Settings.")
    return jsonify(a.to_dict())


@api.get("/alerts")
@require("viewer")
def alerts():
    return jsonify(service.alerts())


@api.post("/alerts/read")
@require("viewer")
def alerts_read():
    service.mark_alerts_read()
    return jsonify({"ok": True})


@api.get("/audit")
@require("viewer")
def audit():
    return jsonify(recent())


@api.post("/audit/<int:event_id>/undo")
@require("admin")
def undo(event_id):
    return _call(service.undo, event_id, actor())


@api.post("/demo/inject/<name>")
@require("analyst")
def inject(name):
    if name not in SCENARIOS:
        return _err("Unknown scenario", 404)
    return _call(service.inject, name, actor())


@api.post("/demo/reset")
@require("admin")
def reset():
    return _call(service.reset, actor())


# ---------------------------------------------------------------- exports
@api.get("/reports/latest.pdf")
@require("viewer")
def report():
    res = service.latest_result()
    if not res:
        return _err("No scan yet", 404)
    pdf = build_report(res, recent())
    return Response(pdf, mimetype="application/pdf",
                    headers={"Content-Disposition": f"attachment; filename=cloudsentry-report-{res['scan']['id']}.pdf"})


@api.get("/export/findings.csv")
@require("viewer")
def export_csv():
    res = service.latest_result() or {"findings": [], "scan": {"id": "none"}}
    buf = io.StringIO()
    w = csv.writer(buf)
    w.writerow(["id", "severity", "rule", "provider", "account", "resource", "title", "risk", "paths_closed", "auto_fix", "first_seen"])
    for f in res["findings"]:
        w.writerow([f["id"], f["severity"], f["rule"], f["provider"], f["account"], f["resource"], f["title"], f["risk"],
                    f["pathsClosed"], "yes" if f["fixable"] else "no", f.get("firstSeen", "")])
    return Response(buf.getvalue(), mimetype="text/csv",
                    headers={"Content-Disposition": f"attachment; filename=cloudsentry-findings-{res['scan']['id']}.csv"})


@api.get("/export/scan.json")
@require("viewer")
def export_json():
    res = service.latest_result() or {}
    return Response(json.dumps(res, indent=2), mimetype="application/json",
                    headers={"Content-Disposition": "attachment; filename=cloudsentry-scan.json"})
