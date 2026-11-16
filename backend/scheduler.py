"""Background scheduler: runs a scan every N minutes (Settings -> Scheduled scans).
Combined with guardrails this gives continuous enforcement without anyone clicking."""
from __future__ import annotations

import threading
import time
from datetime import timedelta

_started = False


def start(app):
    global _started
    if _started:
        return
    _started = True

    def loop():
        from . import service
        from .models.db import ScanRecord, utcnow
        while True:
            time.sleep(5)
            try:
                with app.app_context():
                    every = int(service.get_settings().get("scan_interval_min") or 0)
                    if every <= 0:
                        continue
                    last = ScanRecord.query.order_by(ScanRecord.started_at.desc()).first()
                    if last is None or utcnow() - last.started_at >= timedelta(minutes=every):
                        service.do_scan(trigger=f"scheduled scan (every {every} min)", actor="scheduler")
            except Exception as exc:  # keep the scheduler alive
                app.logger.warning("scheduled scan failed: %s", exc)

    threading.Thread(target=loop, name="cloudsentry-scheduler", daemon=True).start()
