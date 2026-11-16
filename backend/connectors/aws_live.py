"""Live AWS connector (read-only). Produces the same raw shape as demo/aws/*.

Credentials come from the normal boto3 chain: AWS_ACCESS_KEY_ID / AWS_SECRET_ACCESS_KEY
in .env, an AWS_PROFILE, or SSO. The exact read permissions needed are in
cloud-setup/aws/cloudsentry-scanner-policy.json (all read-only).

Every optional call is wrapped so a missing permission becomes a *warning* shown
in the UI instead of failing the whole scan.
"""
from __future__ import annotations

import json
import os
import time

PLACEHOLDER = "your-"


def _iso(v):
    return v.isoformat().replace("+00:00", "Z") if hasattr(v, "isoformat") else v


def _plain(obj):
    return json.loads(json.dumps(obj, default=_iso))


def aws_configured() -> bool:
    """True if boto3 can find real credentials (ignores the placeholders in .env.example)."""
    if (os.getenv("AWS_ACCESS_KEY_ID") or "").startswith(PLACEHOLDER):
        return False
    try:
        import boto3
        return boto3.Session().get_credentials() is not None
    except Exception:
        return False


def emulator() -> bool:
    """True when AWS_ENDPOINT_URL points at a local AWS-compatible emulator (moto server)."""
    return bool(os.getenv("AWS_ENDPOINT_URL"))


def session():
    import boto3
    if emulator():
        os.environ.setdefault("AWS_MAX_ATTEMPTS", "1")   # the emulator answers instantly; no retry back-off
    return boto3.Session(region_name=os.getenv("AWS_REGION", "us-east-1"))


def collect_aws() -> list[dict]:
    from botocore.exceptions import ClientError

    warnings: list[str] = []

    def soft(what, fn, default=None):
        try:
            return fn()
        except ClientError as exc:
            warnings.append(f"AWS {what}: {exc.response.get('Error', {}).get('Code', exc)}")
            return default
        except Exception as exc:  # e.g. an API not available in this partition/emulator
            warnings.append(f"AWS {what}: {type(exc).__name__}")
            return default

    s = session()
    sts, iam = s.client("sts"), s.client("iam")
    caller = sts.get_caller_identity()
    account_id = caller["Account"]
    aliases = soft("list account aliases", lambda: iam.list_account_aliases().get("AccountAliases", []), [])

    # --- identities and every policy document attached to them
    details = {"UserDetailList": [], "GroupDetailList": [], "RoleDetailList": [], "Policies": []}
    for page in iam.get_paginator("get_account_authorization_details").paginate(
            Filter=["User", "Role", "Group", "LocalManagedPolicy"]):
        for k in details:
            details[k] += page.get(k, [])
    details = _plain(details)

    # Service-linked roles belong to AWS services and cannot be edited; leave them out.
    skipped = [r["RoleName"] for r in details["RoleDetailList"] if r.get("Path", "").startswith("/aws-service-role/")]
    details["RoleDetailList"] = [r for r in details["RoleDetailList"] if not r.get("Path", "").startswith("/aws-service-role/")]

    # AWS-managed policies (AdministratorAccess, AmazonS3FullAccess ...) that are attached:
    # fetch their default version so the normaliser sees the real permissions.
    have = {p["Arn"] for p in details["Policies"]}
    attached = {a["PolicyArn"]: a["PolicyName"]
                for kind in ("UserDetailList", "RoleDetailList", "GroupDetailList")
                for e in details[kind] for a in e.get("AttachedManagedPolicies", [])}
    for arn, name in attached.items():
        if arn in have:
            continue
        pol = soft(f"read policy {name}", lambda: iam.get_policy(PolicyArn=arn)["Policy"])
        if not pol:
            continue
        ver = soft(f"read policy {name}", lambda: iam.get_policy_version(PolicyArn=arn, VersionId=pol["DefaultVersionId"])["PolicyVersion"])
        if not ver:
            continue
        doc = ver["Document"]
        if isinstance(doc, str):  # boto3 normally decodes it; moto/older SDKs may not
            from urllib.parse import unquote
            doc = json.loads(unquote(doc))
        details["Policies"].append(_plain({"PolicyName": name, "Arn": arn, "DefaultVersionId": pol["DefaultVersionId"],
                                           "AwsManaged": arn.startswith("arn:aws:iam::aws:policy/"),
                                           "PolicyVersionList": [{"VersionId": ver["VersionId"], "IsDefaultVersion": True, "Document": doc}]}))

    pw = None
    try:
        pw = iam.get_account_password_policy()["PasswordPolicy"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchEntity":
            warnings.append(f"AWS password policy: {exc.response['Error']['Code']}")
    summary = soft("account summary", lambda: iam.get_account_summary()["SummaryMap"], {})

    # --- credentials: console password, access keys, MFA devices
    users = {}
    for u in details["UserDetailList"]:
        name = u["UserName"]
        try:
            iam.get_login_profile(UserName=name)
            pw_enabled = True
        except ClientError:
            pw_enabled = False
        keys = []
        for k in soft(f"list access keys of {name}", lambda: iam.list_access_keys(UserName=name)["AccessKeyMetadata"], []):
            last = soft("access key last used", lambda: iam.get_access_key_last_used(AccessKeyId=k["AccessKeyId"])["AccessKeyLastUsed"], {})
            keys.append({"AccessKeyId": k["AccessKeyId"], "Status": k["Status"], "CreateDate": _iso(k["CreateDate"]),
                         "LastUsed": {"LastUsedDate": _iso(last.get("LastUsedDate")), "Region": last.get("Region"),
                                      "ServiceName": last.get("ServiceName")}})
        mfa = soft(f"list MFA of {name}", lambda: iam.list_mfa_devices(UserName=name)["MFADevices"], [])
        users[name] = {"PasswordEnabled": pw_enabled, "AccessKeys": keys, "MFADevices": _plain(mfa)}

    # --- service last-accessed data powers the set-difference (granted - used) rule
    last_accessed, jobs = {}, {}
    for e in ([] if emulator() else details["UserDetailList"] + details["RoleDetailList"]):
        job = soft("service last accessed", lambda: iam.generate_service_last_accessed_details(Arn=e["Arn"])["JobId"])
        if job:
            jobs[e["Arn"]] = job
    deadline = time.time() + 30
    for arn, job in jobs.items():
        while True:
            r = soft("service last accessed", lambda: iam.get_service_last_accessed_details(JobId=job), {})
            if r.get("JobStatus") != "IN_PROGRESS" or time.time() > deadline:
                break
            time.sleep(0.5)
        if r.get("JobStatus") == "COMPLETED":
            last_accessed[arn] = [{"ServiceNamespace": x["ServiceNamespace"], "LastAuthenticated": _iso(x.get("LastAuthenticated"))}
                                  for x in r.get("ServicesLastAccessed", [])]

    # --- S3: bucket policy, Block Public Access (bucket + account level), tags
    s3 = s.client("s3")
    account_bpa = {}
    try:
        if emulator():
            raise LookupError("skipped")
        account_bpa = s.client("s3control").get_public_access_block(AccountId=account_id)["PublicAccessBlockConfiguration"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] not in ("NoSuchPublicAccessBlockConfiguration",):
            warnings.append(f"AWS account-level Block Public Access: {exc.response['Error']['Code']}")
    except LookupError:
        pass
    except Exception as exc:
        warnings.append(f"AWS account-level Block Public Access: {type(exc).__name__}")
    buckets = []
    for b in soft("list buckets", lambda: s3.list_buckets().get("Buckets", []), []):
        name = b["Name"]
        entry = {"Name": name, "CreationDate": _iso(b["CreationDate"]), "Tags": [], "Policy": None,
                 "PublicAccessBlockConfiguration": None, "AccountPublicAccessBlock": account_bpa or None}
        for key, call, field in (("Policy", s3.get_bucket_policy, "Policy"),
                                 ("PublicAccessBlockConfiguration", s3.get_public_access_block, "PublicAccessBlockConfiguration"),
                                 ("Tags", s3.get_bucket_tagging, "TagSet")):
            try:
                entry[key] = call(Bucket=name)[field]
            except ClientError as exc:
                code = exc.response["Error"]["Code"]
                if code not in ("NoSuchBucketPolicy", "NoSuchPublicAccessBlockConfiguration", "NoSuchTagSet"):
                    warnings.append(f"AWS S3 {name} {key}: {code}")
        buckets.append(entry)

    # --- KMS customer keys (AWS-owned keys are skipped)
    kms = s.client("kms")
    keys = []
    try:
        aliases_by_key = {a.get("TargetKeyId"): a["AliasName"] for a in kms.list_aliases().get("Aliases", []) if a.get("TargetKeyId")}
        for k in kms.list_keys().get("Keys", []):
            try:
                meta = kms.describe_key(KeyId=k["KeyId"])["KeyMetadata"]
                if meta.get("KeyManager") != "CUSTOMER" or meta.get("KeyState") == "PendingDeletion":
                    continue
                tags = kms.list_resource_tags(KeyId=k["KeyId"]).get("Tags", [])
            except ClientError:
                continue
            keys.append({"KeyId": k["KeyId"], "Arn": k["KeyArn"], "Alias": aliases_by_key.get(k["KeyId"], ""),
                         "Description": meta.get("Description", ""), "Tags": tags})
    except ClientError as exc:
        warnings.append(f"AWS KMS: {exc.response['Error']['Code']}")
    except Exception as exc:
        warnings.append(f"AWS KMS: {type(exc).__name__}")

    # --- CloudTrail event history (free, last 30 days, capped) feeds anomaly detection
    records = []
    try:
        if emulator():
            raise LookupError("skipped")
        from datetime import datetime, timedelta, timezone
        pages = s.client("cloudtrail").get_paginator("lookup_events").paginate(
            StartTime=datetime.now(timezone.utc) - timedelta(days=30), PaginationConfig={"MaxItems": 3000})
        for page in pages:
            for e in page.get("Events", []):
                if e.get("CloudTrailEvent"):
                    records.append(json.loads(e["CloudTrailEvent"]))
    except LookupError:
        warnings.append("AWS emulator: CloudTrail history, service last-accessed data and account-level Block Public "
                        "Access are not provided by the emulator, so activity-based checks are skipped")
    except ClientError as exc:
        warnings.append(f"AWS CloudTrail: {exc.response['Error']['Code']}")
    except Exception as exc:
        warnings.append(f"AWS CloudTrail: {type(exc).__name__}")

    if skipped:
        warnings.append(f"AWS: skipped {len(skipped)} AWS service-linked role(s) (owned by AWS, cannot be changed)")

    return [{
        "cloudtrail": {"Records": records},
        "account": {"AccountId": account_id, "AccountAlias": aliases[0] if aliases else account_id,
                    "AccountSummary": summary, "PasswordPolicy": pw, "ScannerArn": caller["Arn"]},
        "iam": details, "credentials": {"Users": users}, "last_accessed": last_accessed,
        "s3": {"Buckets": buckets}, "kms": {"Keys": keys}, "warnings": list(dict.fromkeys(warnings)),
    }]
