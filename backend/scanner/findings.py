from __future__ import annotations

import hashlib
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from typing import Any

SEVERITIES = ["critical", "high", "medium", "low"]
SEV_WEIGHT = {"critical": 10, "high": 7, "medium": 4, "low": 1}


def parse_time(v) -> datetime | None:
    if not v:
        return None
    if isinstance(v, datetime):
        return v if v.tzinfo else v.replace(tzinfo=timezone.utc)
    s = str(v).replace("Z", "+00:00")
    try:
        d = datetime.fromisoformat(s)
    except ValueError:
        return None
    return d if d.tzinfo else d.replace(tzinfo=timezone.utc)


def days_since(v, now: datetime) -> int | None:
    d = parse_time(v)
    return None if d is None else (now - d).days


@dataclass
class Finding:
    rule: str
    title: str
    severity: str
    provider: str
    account: str
    resource: str             # display name / ARN
    resource_id: str          # stable id of the thing that is wrong
    description: str
    remediation: list[str]
    evidence: Any = None
    refs: list[str] = field(default_factory=list)   # links to graph edges
    fix: dict | None = None    # {"action": ..., "params": {...}} when auto-fixable
    category: str = "identity"
    id: str = ""

    def __post_init__(self):
        if not self.id:
            h = hashlib.sha1(f"{self.rule}|{self.resource_id}".encode()).hexdigest()[:6].upper()
            self.id = f"F-{h}"

    def to_dict(self) -> dict:
        return asdict(self)
