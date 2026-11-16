"""Rule registry. Each rule is a function (inventory, ctx) -> list[Finding]."""
from __future__ import annotations

RULES: list = []
RULE_INFO: dict[str, dict] = {}


def rule(rule_id: str, title: str, provider: str, severity: str, cis: str = ""):
    def deco(fn):
        fn.rule_id = rule_id
        RULES.append(fn)
        RULE_INFO[rule_id] = {"id": rule_id, "title": title, "provider": provider,
                              "default_severity": severity, "reference": cis, "doc": (fn.__doc__ or "").strip()}
        return fn
    return deco


from . import activity_rules, aws_rules, azure_rules  # noqa: E402,F401  (registers rules)

# rules whose findings come with an automatic fix (shown in Settings -> Guardrails)
AUTO_FIX = {"ACT-001", "AWS-IAM-004", "AWS-IAM-007", "AWS-IAM-011", "AWS-IAM-012", "AWS-IAM-015", "AWS-IAM-020", "AWS-IAM-021",
            "AWS-S3-002", "AWS-S3-003", "AZ-RBAC-001", "AZ-RBAC-003", "AZ-RBAC-012", "AZ-ENTRA-004", "AZ-STG-003", "AZ-STG-005",
            "AZ-STG-007"}
for _rid, _info in RULE_INFO.items():
    _info["autoFix"] = _rid in AUTO_FIX
