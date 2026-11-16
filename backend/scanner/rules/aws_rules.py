"""AWS IAM / S3 rules. Each docstring is shown in the rule catalogue."""
from __future__ import annotations

import ipaddress

from ..findings import Finding, days_since
from ..policy import action_matches, is_public_statement, principal_values, resource_matches
from . import rule

SENSITIVE_SERVICES = {"kms": ["kms:Decrypt", "kms:GenerateDataKey", "kms:DescribeKey"],
                      "s3": ["s3:GetObject", "s3:ListBucket"],
                      "secretsmanager": ["secretsmanager:GetSecretValue"],
                      "iam": None}


def _aws(inv, kind=None):
    return [p for p in inv.principals.values() if p.provider == "aws" and (kind is None or p.kind == kind)]


def _is_full_admin(g) -> bool:
    return g.effect == "Allow" and "*" in g.actions and "*" in g.resources


def mfa_enforced(inv, pid) -> bool:
    """True if a Deny-unless-MFA guard policy applies to this principal."""
    for g in inv.grants_for(pid):
        if g.effect == "Deny" and "aws:MultiFactorAuthPresent" in str(g.conditions or {}):
            return True
    return False


@rule("AWS-IAM-002", "Root account has no MFA", "aws", "high", "CIS AWS 1.5")
def root_mfa(inv, ctx):
    """The root user can do anything in the account and cannot be restricted by IAM; it must have MFA."""
    out = []
    for a in inv.accounts:
        if a["provider"] == "aws" and not a["root_mfa"]:
            out.append(Finding(
                "AWS-IAM-002", f"Root account of {a['name']} has no MFA device", "high", "aws", a["name"],
                f"arn:aws:iam::{a['id']}:root", f"root:{a['id']}",
                f"The root user in {a['name']} has no MFA device registered. Anyone with the root password controls the whole account.",
                ["Register a hardware security key or virtual MFA for the root user.",
                 "Store the recovery process with your break-glass procedures.",
                 "Stop using root for daily work."],
                {"AccountMFAEnabled": 0}, [f"rootmfa:{a['id']}"], None, "credential"))
    return out


@rule("AWS-IAM-004", "Role trust policy allows any AWS account", "aws", "critical", "AWS IAM best practice")
def open_trust(inv, ctx):
    """A role whose trust policy names "*" with no condition can be assumed from any AWS account in the world."""
    out = []
    for r in _aws(inv, "role"):
        for i, st in enumerate(r.attrs.get("trust", [])):
            if st.get("Effect") == "Allow" and not st.get("Condition") and "AWS" in (st.get("Principal") or {}) \
                    and "*" in principal_values({"AWS": st["Principal"]["AWS"]}):
                admin = any(_is_full_admin(g) for g in inv.grants_for(r.id))
                out.append(Finding(
                    "AWS-IAM-004", f"Role {r.name} can be assumed by any AWS account", "critical", "aws", r.account,
                    r.id, r.id,
                    f"The trust policy on {r.name} names \"*\" as the principal with no external ID or organisation condition. "
                    f"Any AWS account can call sts:AssumeRole{' and receive AdministratorAccess' if admin else ''}.",
                    ["Replace the \"*\" principal with the specific account or role ARNs that need access.",
                     "Add a condition on aws:PrincipalOrgID or sts:ExternalId.",
                     f"Review CloudTrail AssumeRole events for {r.name} for unknown callers."],
                    {"Statement": [st]}, [f"trust:{r.id}"],
                    {"action": "aws.restrict_trust", "label": "Restrict trust to this account",
                     "params": {"role": r.name, "account_id": r.attrs["account_id"], "statement_index": i}}))
    return out


@rule("AWS-IAM-005", "Administrator policy attached directly to a user", "aws", "medium", "CIS AWS 1.16")
def user_admin(inv, ctx):
    """Full admin should be reached through a role with MFA, not a long-lived user."""
    out = []
    for u in _aws(inv, "user"):
        g = next((g for g in inv.grants_for(u.id) if _is_full_admin(g) and not g.via), None)
        if g:
            out.append(Finding(
                "AWS-IAM-005", f"User {u.name} has full administrator access", "medium" if u.attrs.get("mfa") else "high",
                "aws", u.account, u.id, u.id,
                f"{g.source} grants \"*\" on \"*\" directly to the user {u.name}.",
                ["Move administrators to a role that requires MFA to assume.", "Detach AdministratorAccess from the user."],
                {"AttachedPolicy": g.source}, [f"useradmin:{u.id}"], None))
    return out


@rule("AWS-IAM-007", "User can pass any role to a service", "aws", "high", "Privilege escalation (PassRole)")
def passrole(inv, ctx):
    """iam:PassRole on "*" plus lambda:CreateFunction lets a user run code as any role, including admin roles."""
    out = []
    for p in _aws(inv):
        for g in inv.grants_for(p.id):
            if g.effect != "Allow" or "*" in g.actions or "*" not in g.resources:
                continue
            if action_matches(g.actions, g.not_actions, "iam:PassRole"):
                acct = p.attrs.get("account_id")
                lambda_roles = [r for r in _aws(inv, "role") if r.attrs.get("account_id") == acct
                                and any("lambda.amazonaws.com" in principal_values(st.get("Principal")) for st in r.attrs.get("trust", []))]
                safe = [r.id for r in lambda_roles if not any(_is_full_admin(x) for x in inv.grants_for(r.id))]
                admins = [r.name for r in lambda_roles if r.id not in safe]
                out.append(Finding(
                    "AWS-IAM-007", f"{p.name} can pass any role to any service", "high", "aws", p.account, p.id, g.ref,
                    f"{g.source} allows iam:PassRole on Resource \"*\". Combined with lambda:CreateFunction, {p.name} can run code as "
                    f"any role{(' - including ' + ', '.join(admins)) if admins else ''}.",
                    ["Limit iam:PassRole to the specific execution role ARNs the pipeline uses.",
                     "Add an iam:PassedToService condition for lambda.amazonaws.com."],
                    {"PolicyName": g.meta.get("name"), "Statement": [{"Effect": "Allow", "Action": g.actions, "Resource": g.resources}]},
                    [g.ref],
                    {"action": "aws.scope_passrole", "label": "Scope PassRole to the execution role",
                     "params": {"policy": g.meta, "statement_index": g.meta["statement_index"], "roles": safe}}))
    return out


def _ip_outside(ip, cidrs):
    try:
        return bool(cidrs) and not any(ipaddress.ip_address(ip) in ipaddress.ip_network(c) for c in cidrs)
    except ValueError:
        return False


@rule("AWS-IAM-011", "Active access key older than 90 days", "aws", "high", "CIS AWS 1.14")
def old_keys(inv, ctx):
    """Long-lived access keys leak through CI logs, laptops and repos; rotate them every 90 days."""
    out = []
    for u in _aws(inv, "user"):
        for k in u.attrs.get("access_keys", []):
            age = days_since(k.get("CreateDate"), ctx["now"])
            if k.get("Status") != "Active" or age is None or age <= 90:
                continue
            last = k.get("LastUsed") or {}
            ip = last.get("SourceIp")
            odd = bool(ip and _ip_outside(ip, u.attrs.get("expected_cidrs")))
            sev = "high" if age > 365 or odd else "medium"
            used = days_since(last.get("LastUsedDate"), ctx["now"])
            desc = f"{u.name} has an active access key created {age} days ago."
            if used is not None:
                desc += f" It was last used {used} day{'s' if used != 1 else ''} ago"
                desc += f" from {ip}, outside the expected CI address ranges." if odd else "."
            out.append(Finding(
                "AWS-IAM-011", f"Access key not rotated in {age} days", sev, "aws", u.account, u.id, f"{u.id}:{k['AccessKeyId']}",
                desc,
                ["Create a new access key and update the CI secret.", "Deactivate, then delete, the old key after builds pass.",
                 "Move CI to OIDC federation so it no longer needs a long-lived key."],
                {"AccessKeyId": k["AccessKeyId"][:4] + "*" * 12 + k["AccessKeyId"][-4:], "Status": k["Status"],
                 "CreateDate": k.get("CreateDate"), "LastUsedDate": last.get("LastUsedDate"),
                 "LastUsedRegion": last.get("Region"), **({"SourceIp": ip} if ip else {})},
                [f"key:{u.id}:{k['AccessKeyId']}"],
                {"action": "aws.deactivate_key", "label": "Deactivate the old key",
                 "params": {"user": u.name, "key_id": k["AccessKeyId"]}}, "credential"))
    return out


@rule("AWS-IAM-012", "Console user without MFA", "aws", "high", "CIS AWS 1.10")
def console_no_mfa(inv, ctx):
    """A password-only console login is one phishing email away from compromise."""
    out = []
    for u in _aws(inv, "user"):
        if u.attrs.get("password_enabled") and not u.attrs.get("mfa") and not mfa_enforced(inv, u.id):
            out.append(Finding(
                "AWS-IAM-012", f"Console user {u.name} has no MFA", "high", "aws", u.account, u.id, u.id,
                f"{u.name} signs in to the AWS console with a password only. A phished password gives full use of the user's permissions.",
                ["Register an MFA device for the user.",
                 "Attach a guard policy that denies everything except MFA setup until MFA is present."],
                {"PasswordEnabled": True, "MFADevices": []}, [f"nomfa:{u.id}"],
                {"action": "aws.require_mfa", "label": "Enforce MFA with a guard policy", "params": {"user": u.name}}, "credential"))
    return out


@rule("AWS-IAM-015", "Wildcard actions on a sensitive service", "aws", "medium", "Least privilege")
def service_wildcards(inv, ctx):
    """Grants such as kms:* or s3:* on Resource "*" give far more than any job needs."""
    out, seen = [], set()
    for p in _aws(inv):
        for g in inv.grants_for(p.id):
            if g.effect != "Allow" or "*" in g.actions or g.ref in seen:
                continue
            wild = [a for a in g.actions if a.endswith(":*") and a.split(":")[0] in SENSITIVE_SERVICES]
            if not wild or "*" not in g.resources:
                continue
            seen.add(g.ref)
            svc = wild[0].split(":")[0]
            safe_actions = SENSITIVE_SERVICES.get(svc)
            acct = p.attrs.get("account_id")
            scoped = [r.id for r in inv.resources.values() if r.provider == "aws" and r.sensitivity != "confidential"
                      and acct and acct in r.id and ((svc == "kms" and r.kind == "kms_key") or (svc == "s3" and r.kind == "s3_bucket"))]
            name = g.meta.get("name") or g.source
            fix = None
            if safe_actions:
                res = scoped if svc == "kms" else [x for r in scoped for x in (r, r + "/*")]
                fix = {"action": "aws.replace_actions", "label": f"Replace {wild[0]} with read-only actions",
                       "params": {"policy": g.meta, "statement_index": g.meta["statement_index"],
                                  "actions": safe_actions, "resources": res or ["*"]}}
            users = sorted({x.principal_id.split('/')[-1] for x in inv.grants if x.ref == g.ref})
            out.append(Finding(
                "AWS-IAM-015", f"Policy {name} uses {', '.join(wild)} on all resources", "high" if svc == "iam" else "medium",
                "aws", p.account, g.meta.get("arn") or name, g.ref,
                f"{g.source} grants {', '.join(wild)} on every resource, including confidential ones. Used by: {', '.join(users)}.",
                [f"Replace {wild[0]} with the specific actions the team uses.", "Scope Resource to the keys or buckets the team owns."],
                {"PolicyName": name, "Statement": [{"Sid": g.meta.get("sid") or None, "Effect": "Allow", "Action": g.actions, "Resource": g.resources}]},
                [g.ref], fix))
    return out


@rule("AWS-IAM-020", "Weak account password policy", "aws", "low", "CIS AWS 1.8-1.9")
def password_policy(inv, ctx):
    """Passwords should be at least 14 characters and not reused."""
    out = []
    for a in inv.accounts:
        if a["provider"] != "aws":
            continue
        pp = a.get("password_policy") or {}
        if (pp.get("MinimumPasswordLength") or 0) < 14 or not pp.get("PasswordReusePrevention"):
            out.append(Finding(
                "AWS-IAM-020", f"Password policy allows {pp.get('MinimumPasswordLength', 6)}-character passwords", "low", "aws", a["name"],
                "account password policy", f"pwpolicy:{a['id']}",
                f"MinimumPasswordLength is {pp.get('MinimumPasswordLength', 'not set')} and reuse prevention is "
                f"{'off' if not pp.get('PasswordReusePrevention') else 'on'}.",
                ["Set MinimumPasswordLength to 14.", "Set PasswordReusePrevention to 24."],
                pp or {"PasswordPolicy": None}, [f"pwpolicy:{a['id']}"],
                {"action": "aws.password_policy", "label": "Apply CIS password policy", "params": {}}, "hygiene"))
    return out


@rule("AWS-IAM-021", "Granted permissions never used (set difference)", "aws", "medium", "Least privilege")
def unused_permissions(inv, ctx):
    """Unused = Granted services - Used services (from IAM last-accessed data). Anything granted but never used can be removed."""
    out = []
    for p in _aws(inv):
        la = p.attrs.get("last_accessed")
        if not la:
            continue
        used = {s["ServiceNamespace"] for s in la if s.get("LastAuthenticated")}
        for g in inv.grants_for(p.id):
            if g.effect != "Allow" or "*" in g.actions:
                continue
            granted = {a.split(":")[0] for a in g.actions if ":" in a}
            unused = sorted(granted - used)
            if not unused:
                continue
            out.append(Finding(
                "AWS-IAM-021", f"{p.name} has {len(unused)} unused service permission{'s' if len(unused) > 1 else ''}", "medium",
                "aws", p.account, p.id, g.ref,
                f"Granted services {sorted(granted)} minus used services {sorted(used & granted)} = {unused}. "
                f"These were never used, so removing them shrinks the attack surface without breaking anything.",
                [f"Remove {', '.join(s + ':*' for s in unused)} from {g.source}.", "Re-check last-accessed data after 30 days."],
                {"Granted": sorted(granted), "Used": sorted(used & granted), "Unused (G - U)": unused}, [g.ref],
                {"action": "aws.remove_unused_services", "label": "Remove the unused permissions",
                 "params": {"policy": g.meta, "statement_index": g.meta["statement_index"], "remove_services": unused}}))
    return out


def _bpa_blocks(bpa) -> bool:
    return bool(bpa.get("BlockPublicPolicy") and bpa.get("RestrictPublicBuckets"))


@rule("AWS-S3-002", "Bucket policy grants public access", "aws", "critical", "CIS AWS 2.1.5")
def public_bucket(inv, ctx):
    """A bucket policy with Principal "*" exposes objects to the whole internet. Buckets tagged public (websites) are accepted."""
    out = []
    for r in inv.resources.values():
        if r.kind != "s3_bucket" or r.sensitivity == "public" or _bpa_blocks(r.attrs.get("bpa", {})) \
                or _bpa_blocks(r.attrs.get("account_bpa", {})):  # account-level Block Public Access also wins
            continue
        pub = [st for st in r.attrs.get("policy", []) if is_public_statement(st)]
        if pub:
            sev = "critical" if r.sensitivity == "confidential" else "high"
            what = f" It holds {r.attrs['contains']}." if r.attrs.get("contains") else ""
            out.append(Finding(
                "AWS-S3-002", f"Bucket {r.name} is readable by anyone on the internet", sev, "aws", r.account, r.id, r.id,
                f"A bucket policy statement allows {', '.join(sorted({a for st in pub for a in (st['Action'] if isinstance(st['Action'], list) else [st['Action']])}))} "
                f"to Principal \"*\" and Block Public Access is off.{what}",
                ["Remove the public statement from the bucket policy.", "Turn on Block Public Access for the bucket and the account.",
                 "If a CDN needs access, serve through CloudFront with origin access control."],
                {"Statement": pub, "PublicAccessBlock": r.attrs.get("bpa")}, [f"bucket:{r.id}"],
                {"action": "aws.block_public_bucket", "label": "Remove public statement + enable Block Public Access",
                 "params": {"bucket": r.name}}, "data"))
    return out


@rule("AWS-S3-003", "Block Public Access disabled on a sensitive bucket", "aws", "medium", "CIS AWS 2.1.5")
def bpa_off(inv, ctx):
    """Even without a public policy today, a sensitive bucket should refuse public policies and ACLs."""
    out = []
    for r in inv.resources.values():
        if r.kind != "s3_bucket" or r.sensitivity not in ("confidential", "internal"):
            continue
        bpa = r.attrs.get("bpa", {})
        if all(bpa.get(k) for k in ("BlockPublicAcls", "IgnorePublicAcls", "BlockPublicPolicy", "RestrictPublicBuckets")):
            continue
        if any(is_public_statement(st) for st in r.attrs.get("policy", [])):
            continue  # already reported as AWS-S3-002
        out.append(Finding(
            "AWS-S3-003", f"Block Public Access is off for {r.name}", "medium", "aws", r.account, r.id, f"bpa:{r.id}",
            f"{r.name} is tagged {r.sensitivity} but Block Public Access is not fully enabled.",
            ["Enable all four Block Public Access settings on the bucket."], bpa, [f"bpa:{r.id}"],
            {"action": "aws.block_public_bucket", "label": "Enable Block Public Access", "params": {"bucket": r.name}}, "data"))
    return out
