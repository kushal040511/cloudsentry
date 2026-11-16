from __future__ import annotations

from .findings import SEVERITIES
from .rules import RULES


def run_rules(inv, ctx) -> list:
    findings, seen = [], set()
    for fn in RULES:
        for f in fn(inv, ctx):
            if f.id not in seen:
                seen.add(f.id)
                findings.append(f)
    findings.sort(key=lambda f: (SEVERITIES.index(f.severity), f.rule))
    return findings
