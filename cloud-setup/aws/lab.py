#!/usr/bin/env python3
"""CloudSentry AWS lab - creates a small, FREE, deliberately misconfigured setup to scan.

Run it in AWS CloudShell (already signed in, boto3 pre-installed) or on a laptop
with admin credentials:

    python3 lab.py setup            create the scanner user + the vulnerable lab
    python3 lab.py setup --public   also make the lab bucket public (needs account-level
                                    Block Public Access turned off; the bucket only holds FAKE data)
    python3 lab.py status           show what exists
    python3 lab.py teardown         delete every cs-lab-* resource (add --all to also delete the scanner user)

Everything uses always-free services (IAM, S3 with one tiny file, CloudTrail event
history). No EC2, no KMS keys, nothing that bills by the hour.
"""
from __future__ import annotations

import argparse
import io
import json
import os
import secrets
import string
import sys

import boto3
from botocore.exceptions import ClientError

HERE = os.path.dirname(os.path.abspath(__file__))
SCANNER = "cloudsentry-scanner"
PREFIX = "cs-lab-"
FAKE_CSV = ("customer_id,name,email,card_last4\n"
            "1001,Test Person A,a@example.com,0000\n"
            "1002,Test Person B,b@example.com,0000\n"
            "# FAKE SAMPLE DATA created by the CloudSentry lab - not real customers\n")


def say(ok, msg):
    print(("  [ok]   " if ok else "  [skip] ") + msg)


def _doc(name):
    with open(os.path.join(HERE, name), encoding="utf-8") as f:
        return f.read()


def _exists(fn, *a, **kw):
    try:
        fn(*a, **kw)
        return True
    except ClientError as exc:
        if exc.response["Error"]["Code"] in ("NoSuchEntity", "404", "NoSuchBucket"):
            return False
        raise


def setup(public: bool, region: str, show_key: bool = True):
    s = boto3.Session(region_name=region)
    iam, s3, sts = s.client("iam"), s.client("s3"), s.client("sts")
    acct = sts.get_caller_identity()["Account"]
    bucket = f"{PREFIX}confidential-{acct}"
    print(f"\nAWS account {acct}, region {region}\n")

    # 1. the scanner identity CloudSentry signs in with (read + narrowly-scoped fix rights)
    print("Scanner identity")
    if not _exists(iam.get_user, UserName=SCANNER):
        iam.create_user(UserName=SCANNER, Tags=[{"Key": "purpose", "Value": "cloudsentry"}])
    iam.put_user_policy(UserName=SCANNER, PolicyName="cloudsentry-scanner-read", PolicyDocument=_doc("cloudsentry-scanner-policy.json"))
    iam.put_user_policy(UserName=SCANNER, PolicyName="cloudsentry-remediator-lab-only", PolicyDocument=_doc("cloudsentry-remediator-policy.json"))
    say(True, f"user {SCANNER} with read-only scan policy + fix rights limited to {PREFIX}* resources")
    keys = iam.list_access_keys(UserName=SCANNER)["AccessKeyMetadata"]
    if keys:
        say(False, f"{SCANNER} already has an access key ({keys[0]['AccessKeyId'][:8]}...) - not creating another")
        new_key = None
    else:
        new_key = iam.create_access_key(UserName=SCANNER)["AccessKey"]

    print("\nDeliberately vulnerable lab (all names start with cs-lab-)")
    admin = "arn:aws:iam::aws:policy/AdministratorAccess"

    # 2. admin user with console password and no MFA  -> AWS-IAM-005, AWS-IAM-012
    u = PREFIX + "admin-user"
    if not _exists(iam.get_user, UserName=u):
        iam.create_user(UserName=u)
    iam.attach_user_policy(UserName=u, PolicyArn=admin)
    if not _exists(iam.get_login_profile, UserName=u):
        pw = "".join(secrets.choice(string.ascii_letters + string.digits) for _ in range(28)) + "!aA1"
        iam.create_login_profile(UserName=u, Password=pw, PasswordResetRequired=True)  # password is thrown away
    say(True, f"{u}: AdministratorAccess attached directly, console password, no MFA")

    # 3. developer with AmazonS3FullAccess (s3:* on *) + permissions never used  -> AWS-IAM-015, AWS-IAM-021
    u = PREFIX + "dev-user"
    if not _exists(iam.get_user, UserName=u):
        iam.create_user(UserName=u)
    iam.attach_user_policy(UserName=u, PolicyArn="arn:aws:iam::aws:policy/AmazonS3FullAccess")
    iam.put_user_policy(UserName=u, PolicyName=PREFIX + "dev-extra", PolicyDocument=json.dumps({
        "Version": "2012-10-17", "Statement": [{"Effect": "Allow", "Resource": "*",
                                                "Action": ["dynamodb:GetItem", "sqs:SendMessage", "sns:Publish"]}]}))
    say(True, f"{u}: AmazonS3FullAccess (s3:* on every bucket) + DynamoDB/SQS/SNS rights it never uses")

    # 4. CI user that can pass any role to Lambda  -> AWS-IAM-007 (privilege escalation)
    u = PREFIX + "ci-user"
    if not _exists(iam.get_user, UserName=u):
        iam.create_user(UserName=u)
    iam.put_user_policy(UserName=u, PolicyName=PREFIX + "ci-deploy", PolicyDocument=json.dumps({
        "Version": "2012-10-17", "Statement": [{"Effect": "Allow", "Resource": "*",
                                                "Action": ["iam:PassRole", "lambda:CreateFunction", "lambda:InvokeFunction"]}]}))
    say(True, f"{u}: iam:PassRole + lambda:CreateFunction on * (can run code as any role)")

    # 5. Lambda execution role with admin  -> makes the PassRole escalation path end at admin
    r = PREFIX + "lambda-admin-role"
    if not _exists(iam.get_role, RoleName=r):
        iam.create_role(RoleName=r, AssumeRolePolicyDocument=json.dumps({
            "Version": "2012-10-17", "Statement": [{"Effect": "Allow", "Principal": {"Service": "lambda.amazonaws.com"},
                                                    "Action": "sts:AssumeRole"}]}))
    iam.attach_role_policy(RoleName=r, PolicyArn=admin)
    say(True, f"{r}: Lambda role with AdministratorAccess")

    # 6. confidential bucket with a FAKE sample file, Block Public Access off  -> AWS-S3-003 (+ AWS-S3-002 with --public)
    try:
        if not _exists(s3.head_bucket, Bucket=bucket):
            kw = {} if region == "us-east-1" else {"CreateBucketConfiguration": {"LocationConstraint": region}}
            s3.create_bucket(Bucket=bucket, **kw)
        s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [
            {"Key": "data-classification", "Value": "confidential"}, {"Key": "contains", "Value": "sample customer records (fake)"}]})
        s3.upload_fileobj(io.BytesIO(FAKE_CSV.encode()), bucket, "customers-SAMPLE.csv")
        s3.delete_public_access_block(Bucket=bucket)
        say(True, f"bucket {bucket}: tagged confidential, Block Public Access OFF, one fake CSV")
    except ClientError as exc:
        say(False, f"bucket {bucket}: {exc.response['Error']['Code']} - {exc.response['Error']['Message']}")

    # 7. role that ANY AWS account can assume, able to read that bucket  -> AWS-IAM-004 (critical) + attack path
    r = PREFIX + "partner-role"
    trust = json.dumps({"Version": "2012-10-17", "Statement": [{"Effect": "Allow", "Principal": {"AWS": "*"}, "Action": "sts:AssumeRole"}]})
    try:
        if not _exists(iam.get_role, RoleName=r):
            iam.create_role(RoleName=r, AssumeRolePolicyDocument=trust)
        else:
            iam.update_assume_role_policy(RoleName=r, PolicyDocument=trust)
        iam.put_role_policy(RoleName=r, PolicyName=PREFIX + "partner-read", PolicyDocument=json.dumps({
            "Version": "2012-10-17", "Statement": [{"Effect": "Allow", "Action": ["s3:GetObject", "s3:ListBucket"],
                                                    "Resource": [f"arn:aws:s3:::{bucket}", f"arn:aws:s3:::{bucket}/*"]}]}))
        say(True, f"{r}: trust policy Principal \"*\" (any AWS account) -> can read {bucket}")
    except ClientError as exc:
        say(False, f"{r}: {exc.response['Error']['Message']}")

    if public:
        try:
            s3.put_bucket_policy(Bucket=bucket, Policy=json.dumps({"Version": "2012-10-17", "Statement": [{
                "Sid": "PublicRead", "Effect": "Allow", "Principal": "*", "Action": "s3:GetObject", "Resource": f"arn:aws:s3:::{bucket}/*"}]}))
            say(True, f"{bucket}: public-read bucket policy (Principal *)")
        except ClientError as exc:
            say(False, f"public bucket policy refused ({exc.response['Error']['Code']}): account-level Block Public Access is on. "
                       "That is the safe default; AWS-S3-003 will still be reported.")

    # 8. weak password policy  -> AWS-IAM-020 (only if the account has none yet)
    try:
        iam.get_account_password_policy()
        say(False, "account already has a password policy - left unchanged")
    except ClientError:
        iam.update_account_password_policy(MinimumPasswordLength=8, AllowUsersToChangePassword=True)
        say(True, "account password policy: 8 characters, no reuse prevention")

    print("\nDone. Expected findings: AWS-IAM-002 (if root has no MFA), -004, -005, -007, -012, -015, -020, -021, AWS-S3-003/-002")
    if new_key and show_key:
        print("\n" + "=" * 70)
        print("Put these two lines in cloudsentry/.env (shown ONCE - copy them now):\n")
        print(f"AWS_ACCESS_KEY_ID={new_key['AccessKeyId']}")
        print(f"AWS_SECRET_ACCESS_KEY={new_key['SecretAccessKey']}")
        print(f"AWS_REGION={region}")
        print("=" * 70)


def status(region: str):
    s = boto3.Session(region_name=region)
    iam, s3 = s.client("iam"), s.client("s3")
    users = [u["UserName"] for u in iam.list_users()["Users"] if u["UserName"].startswith(PREFIX) or u["UserName"] == SCANNER]
    roles = [r["RoleName"] for r in iam.list_roles()["Roles"] if r["RoleName"].startswith(PREFIX)]
    buckets = [b["Name"] for b in s3.list_buckets().get("Buckets", []) if b["Name"].startswith(PREFIX)]
    print("users:  ", ", ".join(users) or "-")
    print("roles:  ", ", ".join(roles) or "-")
    print("buckets:", ", ".join(buckets) or "-")


def _delete_user(iam, name):
    for p in iam.list_attached_user_policies(UserName=name)["AttachedPolicies"]:
        iam.detach_user_policy(UserName=name, PolicyArn=p["PolicyArn"])
    for p in iam.list_user_policies(UserName=name)["PolicyNames"]:
        iam.delete_user_policy(UserName=name, PolicyName=p)
    for k in iam.list_access_keys(UserName=name)["AccessKeyMetadata"]:
        iam.delete_access_key(UserName=name, AccessKeyId=k["AccessKeyId"])
    for g in iam.list_groups_for_user(UserName=name)["Groups"]:
        iam.remove_user_from_group(UserName=name, GroupName=g["GroupName"])
    for m in iam.list_mfa_devices(UserName=name)["MFADevices"]:
        iam.deactivate_mfa_device(UserName=name, SerialNumber=m["SerialNumber"])
    try:
        iam.delete_login_profile(UserName=name)
    except ClientError:
        pass
    iam.delete_user(UserName=name)


def teardown(everything: bool, region: str):
    s = boto3.Session(region_name=region)
    iam, s3 = s.client("iam"), s.client("s3")
    for u in iam.list_users()["Users"]:
        if u["UserName"].startswith(PREFIX) or (everything and u["UserName"] == SCANNER):
            _delete_user(iam, u["UserName"])
            say(True, f"deleted user {u['UserName']}")
    for r in iam.list_roles()["Roles"]:
        if r["RoleName"].startswith(PREFIX):
            for p in iam.list_attached_role_policies(RoleName=r["RoleName"])["AttachedPolicies"]:
                iam.detach_role_policy(RoleName=r["RoleName"], PolicyArn=p["PolicyArn"])
            for p in iam.list_role_policies(RoleName=r["RoleName"])["PolicyNames"]:
                iam.delete_role_policy(RoleName=r["RoleName"], PolicyName=p)
            iam.delete_role(RoleName=r["RoleName"])
            say(True, f"deleted role {r['RoleName']}")
    for b in s3.list_buckets().get("Buckets", []):
        if b["Name"].startswith(PREFIX):
            for o in s3.list_objects_v2(Bucket=b["Name"]).get("Contents", []):
                s3.delete_object(Bucket=b["Name"], Key=o["Key"])
            s3.delete_bucket(Bucket=b["Name"])
            say(True, f"deleted bucket {b['Name']}")
    print("Teardown finished. (The account password policy is left as it is - stronger is fine.)")


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("cmd", choices=["setup", "status", "teardown"])
    ap.add_argument("--public", action="store_true", help="also attach a public-read policy to the lab bucket")
    ap.add_argument("--all", action="store_true", help="teardown: also delete the cloudsentry-scanner user")
    ap.add_argument("--region", default=os.getenv("AWS_REGION") or os.getenv("AWS_DEFAULT_REGION") or "us-east-1")
    a = ap.parse_args(argv)
    if a.cmd == "setup":
        setup(a.public, a.region)
    elif a.cmd == "status":
        status(a.region)
    else:
        teardown(a.all, a.region)
    return 0


if __name__ == "__main__":
    sys.exit(main())
