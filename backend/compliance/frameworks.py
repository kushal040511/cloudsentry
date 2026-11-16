"""Maps detection rules to controls in three frameworks and scores pass/fail.

A control FAILS while any open finding produced by one of its rules exists in a
cloud the framework applies to; otherwise it PASSES.
"""
from __future__ import annotations

FRAMEWORKS = [
    {"id": "nist", "name": "NIST SP 800-53 Rev. 5", "provider": None, "controls": [
        {"id": "AC-2", "title": "Account management", "rules": ["AZ-ENTRA-004", "AZ-RBAC-012"]},
        {"id": "AC-3", "title": "Access enforcement", "rules": ["AWS-S3-002", "AWS-S3-003", "AZ-STG-003", "AWS-IAM-004"]},
        {"id": "AC-6", "title": "Least privilege", "rules": ["AWS-IAM-007", "AWS-IAM-015", "AWS-IAM-021", "AZ-RBAC-001", "AZ-RBAC-003"]},
        {"id": "AC-6(5)", "title": "Least privilege | privileged accounts", "rules": ["AWS-IAM-005", "AZ-RBAC-001"]},
        {"id": "IA-2(1)", "title": "Multi-factor authentication to privileged accounts", "rules": ["AWS-IAM-002", "AWS-IAM-012", "AZ-ENTRA-006"]},
        {"id": "IA-5", "title": "Authenticator management", "rules": ["AWS-IAM-011", "AWS-IAM-020", "AZ-ENTRA-009", "AZ-STG-005"]},
        {"id": "SC-8", "title": "Transmission confidentiality and integrity", "rules": ["AZ-STG-007"]},
        {"id": "SI-4", "title": "System monitoring", "rules": ["ACT-001"]},
        {"id": "AU-6", "title": "Audit record review, analysis and reporting", "rules": ["ACT-001"]},
    ]},
    {"id": "cis-aws", "name": "CIS AWS Foundations Benchmark v1.4.0", "provider": "aws", "controls": [
        {"id": "1.5", "title": "Ensure MFA is enabled for the root user account", "rules": ["AWS-IAM-002"]},
        {"id": "1.8", "title": "Ensure the password policy requires a minimum length of 14", "rules": ["AWS-IAM-020"]},
        {"id": "1.9", "title": "Ensure the password policy prevents password reuse", "rules": ["AWS-IAM-020"]},
        {"id": "1.10", "title": "Ensure MFA is enabled for all IAM users with a console password", "rules": ["AWS-IAM-012"]},
        {"id": "1.14", "title": "Ensure access keys are rotated every 90 days or less", "rules": ["AWS-IAM-011"]},
        {"id": "1.16", "title": "Ensure IAM policies with full \"*:*\" admin privileges are not attached", "rules": ["AWS-IAM-005"]},
        {"id": "2.1.5", "title": "Ensure S3 buckets are configured with Block Public Access", "rules": ["AWS-S3-002", "AWS-S3-003"]},
    ]},
    {"id": "mcsb", "name": "Microsoft cloud security benchmark", "provider": "azure", "controls": [
        {"id": "IM-1", "title": "Use a centralised identity and authentication system", "rules": ["AZ-STG-005"]},
        {"id": "IM-6", "title": "Use strong authentication controls", "rules": ["AZ-ENTRA-006"]},
        {"id": "IM-8", "title": "Restrict the exposure of credentials and secrets", "rules": ["AZ-ENTRA-009"]},
        {"id": "PA-1", "title": "Separate and limit highly privileged users", "rules": ["AZ-RBAC-001"]},
        {"id": "PA-4", "title": "Review and reconcile user access regularly", "rules": ["AZ-ENTRA-004", "AZ-RBAC-012"]},
        {"id": "PA-7", "title": "Follow just enough administration (least privilege)", "rules": ["AZ-RBAC-001", "AZ-RBAC-003"]},
        {"id": "DP-3", "title": "Encrypt sensitive data in transit", "rules": ["AZ-STG-007"]},
        {"id": "LT-1", "title": "Enable threat detection capabilities", "rules": ["ACT-001"]},
    ]},
]


def evaluate(findings: list[dict]) -> list[dict]:
    out = []
    for fw in FRAMEWORKS:
        rows = []
        for c in fw["controls"]:
            hits = [f for f in findings if f["rule"] in c["rules"] and (fw["provider"] is None or f["provider"] == fw["provider"])]
            rows.append({**c, "status": "fail" if hits else "pass",
                         "findings": [{"id": f["id"], "title": f["title"], "severity": f["severity"]} for f in hits]})
        passed = sum(r["status"] == "pass" for r in rows)
        out.append({"id": fw["id"], "name": fw["name"], "provider": fw["provider"], "controls": rows,
                    "passed": passed, "total": len(rows), "percent": round(100 * passed / len(rows))})
    return out
