"""SQLite storage (via Flask-SQLAlchemy): scan history, finding lifecycle, audit log."""
from __future__ import annotations

import json
from datetime import datetime, timezone

from flask_sqlalchemy import SQLAlchemy

db = SQLAlchemy()


def utcnow():
    return datetime.now(timezone.utc).replace(tzinfo=None)


class ScanRecord(db.Model):
    id = db.Column(db.String(32), primary_key=True)
    started_at = db.Column(db.DateTime, default=utcnow, index=True)
    mode = db.Column(db.String(8))
    score = db.Column(db.Integer)
    total_risk = db.Column(db.Float)
    finding_count = db.Column(db.Integer)
    path_count = db.Column(db.Integer)
    counts = db.Column(db.Text)
    trigger = db.Column(db.String(64))
    result = db.Column(db.Text)

    def summary(self):
        return {"id": self.id, "startedAt": self.started_at.isoformat() + "Z", "mode": self.mode, "score": self.score,
                "totalRisk": self.total_risk, "findings": self.finding_count, "paths": self.path_count,
                "bySeverity": json.loads(self.counts or "{}"), "trigger": self.trigger}


class FindingState(db.Model):
    id = db.Column(db.String(16), primary_key=True)
    rule = db.Column(db.String(32))
    title = db.Column(db.String(300))
    severity = db.Column(db.String(10))
    provider = db.Column(db.String(10))
    first_seen = db.Column(db.DateTime, default=utcnow)
    last_seen = db.Column(db.DateTime, default=utcnow)
    resolved_at = db.Column(db.DateTime, nullable=True)
    resolved_by = db.Column(db.String(64), nullable=True)

    def to_dict(self):
        return {"id": self.id, "rule": self.rule, "title": self.title, "severity": self.severity, "provider": self.provider,
                "firstSeen": self.first_seen.isoformat() + "Z", "resolvedAt": self.resolved_at.isoformat() + "Z" if self.resolved_at else None,
                "resolvedBy": self.resolved_by}


class AuditEvent(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    ts = db.Column(db.DateTime, default=utcnow, index=True)
    actor = db.Column(db.String(64))
    action = db.Column(db.String(24))       # scan | fix | undo | inject | reset
    mode = db.Column(db.String(8))
    finding_id = db.Column(db.String(16), nullable=True)
    rule = db.Column(db.String(32), nullable=True)
    target = db.Column(db.String(300), nullable=True)
    summary = db.Column(db.String(500))
    details = db.Column(db.Text, nullable=True)
    result = db.Column(db.String(16), default="success")
    undo_blob = db.Column(db.Text, nullable=True)
    undone = db.Column(db.Boolean, default=False)

    def to_dict(self):
        return {"id": self.id, "ts": self.ts.isoformat() + "Z", "actor": self.actor, "action": self.action, "mode": self.mode,
                "findingId": self.finding_id, "rule": self.rule, "target": self.target, "summary": self.summary,
                "details": json.loads(self.details) if self.details else None, "result": self.result,
                "canUndo": bool(self.undo_blob) and not self.undone, "undone": self.undone}


class Setting(db.Model):
    key = db.Column(db.String(64), primary_key=True)
    value = db.Column(db.Text)


class Alert(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    ts = db.Column(db.DateTime, default=utcnow, index=True)
    kind = db.Column(db.String(24))        # new_finding | new_path | guardrail | anomaly | approval
    severity = db.Column(db.String(10))
    title = db.Column(db.String(300))
    detail = db.Column(db.String(800))
    finding_id = db.Column(db.String(16), nullable=True)
    read = db.Column(db.Boolean, default=False)
    webhook = db.Column(db.String(40), nullable=True)   # sent | failed: ... | None

    def to_dict(self):
        return {"id": self.id, "ts": self.ts.isoformat() + "Z", "kind": self.kind, "severity": self.severity, "title": self.title,
                "detail": self.detail, "findingId": self.finding_id, "read": self.read, "webhook": self.webhook}


class User(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    username = db.Column(db.String(64), unique=True, nullable=False)
    password_hash = db.Column(db.String(256), nullable=False)
    role = db.Column(db.String(16), nullable=False)    # viewer | analyst | admin
    created = db.Column(db.DateTime, default=utcnow)

    def to_dict(self):
        return {"username": self.username, "role": self.role}


class FixRequest(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    ts = db.Column(db.DateTime, default=utcnow, index=True)
    finding_id = db.Column(db.String(16))
    rule = db.Column(db.String(32))
    title = db.Column(db.String(300))
    severity = db.Column(db.String(10))
    requested_by = db.Column(db.String(64))
    note = db.Column(db.String(500))
    status = db.Column(db.String(16), default="pending")   # pending | applied | rejected | failed | stale
    decided_by = db.Column(db.String(64), nullable=True)
    decided_at = db.Column(db.DateTime, nullable=True)
    result = db.Column(db.String(500), nullable=True)

    def to_dict(self):
        return {"id": self.id, "ts": self.ts.isoformat() + "Z", "findingId": self.finding_id, "rule": self.rule, "title": self.title,
                "severity": self.severity, "requestedBy": self.requested_by, "note": self.note, "status": self.status,
                "decidedBy": self.decided_by, "decidedAt": self.decided_at.isoformat() + "Z" if self.decided_at else None,
                "result": self.result}
