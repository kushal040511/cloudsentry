"""Append-only audit trail: every scan, fix, undo and demo change is recorded."""
from __future__ import annotations

import json

from ..models.db import AuditEvent, db


def record(action, summary, mode, actor="analyst", finding=None, target=None, details=None, result="success", undo=None):
    ev = AuditEvent(action=action, summary=summary, mode=mode, actor=actor,
                    finding_id=(finding or {}).get("id"), rule=(finding or {}).get("rule"), target=target,
                    details=json.dumps(details, default=str) if details is not None else None,
                    result=result, undo_blob=json.dumps(undo) if undo else None)
    db.session.add(ev)
    db.session.commit()
    return ev


def recent(limit=200):
    return [e.to_dict() for e in AuditEvent.query.order_by(AuditEvent.id.desc()).limit(limit)]
