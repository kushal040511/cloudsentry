# Running CloudSentry on real AWS and Azure (free tier)

This guide connects CloudSentry to **your own free AWS account and Azure subscription**,
creates a small **lab** of deliberately misconfigured resources, scans it live, and fixes it live.

Time needed: about 45 minutes the first time. Cost: **₹0 / $0** if you follow it (details at the end).

> Safety rule: only use an account that has nothing important in it. The lab creates
> weak settings on purpose. Run the **teardown** step after your review.

---

## Part A: AWS

### A1. Create the AWS free account (about 10 minutes)
You need: an email address that has never been used for AWS, your mobile number, and a debit/credit
card that works for international payments (AWS makes a small refundable verification charge).

1. Open https://aws.amazon.com/free and click **Create a free account**.
2. Enter your **email** and an **account name** (e.g. `kushal-cloudsentry`) and click **Verify email address**.
   Type the code from your inbox.
3. Set a strong **root password**.
4. **Choose your account plan: Free plan.** It is free for up to 6 months and comes with credits.
   You are never charged unless you upgrade to a paid plan yourself.
5. Contact information: choose **Personal**, then fill in your name, phone and address in India.
6. Billing: enter the card. Approve the bank OTP for the small verification charge, which is refunded.
7. Identity check: choose **SMS**, enter your number and type the code you receive.
8. Support plan: **Basic support - Free**, then **Complete sign up**.
9. Wait for the "account is ready" email (a few minutes, sometimes up to an hour), then click
   **Sign in to the Console**, choose **Root user** and sign in.
10. **Turn on MFA for root:** click your account name (top right), then **Security credentials**, then
    **Assign MFA device**, then **Authenticator app**. Scan the QR code with Google/Microsoft Authenticator and
    enter two codes in a row.
11. Optional but good: **Billing and Cost Management**, then **Budgets**, then **Create budget**, then
    **Zero spend budget**. You get an email if anything ever costs money.

### A2. Build the lab with AWS CloudShell (no software to install)
1. In the AWS console, pick the region **N. Virginia (us-east-1)** at the top right.
2. Click the **CloudShell** icon (`>_`) in the top bar. A terminal opens in the browser.
3. Upload the lab folder: **Actions → Upload file**. Upload these three files from
   `cloudsentry/cloud-setup/aws/`:
   - `lab.py`
   - `cloudsentry-scanner-policy.json`
   - `cloudsentry-remediator-policy.json`
4. Run:
   ```bash
   python3 lab.py setup
   ```
5. At the end it prints three lines like:
   ```
   AWS_ACCESS_KEY_ID=AKIA...
   AWS_SECRET_ACCESS_KEY=...
   AWS_REGION=us-east-1
   ```
   **Copy them now.** The secret is shown only once. These belong to the user
   `cloudsentry-scanner`, the identity CloudSentry signs in with.

What the lab creates (everything starts with `cs-lab-`):

| Resource | What is wrong with it | Rule it triggers |
|---|---|---|
| `cs-lab-admin-user` | AdministratorAccess on a user, console password, no MFA | AWS-IAM-005, AWS-IAM-012 |
| `cs-lab-dev-user` | AmazonS3FullAccess (s3:\* on every bucket) + DynamoDB/SQS/SNS rights it never uses | AWS-IAM-015, AWS-IAM-021 |
| `cs-lab-ci-user` | iam:PassRole + lambda:CreateFunction on \* | AWS-IAM-007 (privilege escalation) |
| `cs-lab-lambda-admin-role` | Lambda role with admin rights (end point of the escalation) | attack path |
| `cs-lab-partner-role` | Trust policy allows **any AWS account** to assume it; can read the bucket | AWS-IAM-004 (critical) + attack path |
| `cs-lab-confidential-<id>` | Bucket tagged confidential, Block Public Access off, one **fake** CSV | AWS-S3-003 |
| Account password policy | 8 characters, no reuse check (only if you had none) | AWS-IAM-020 |

Optional: `python3 lab.py setup --public` also tries to make the bucket public (AWS-S3-002).
New accounts block this at account level, which is the safe default. CloudSentry then
correctly reports that the bucket is **not** public. Leave it that way unless your teacher
wants to see the public-bucket fix live.

What CloudSentry is allowed to do with that key:
- **Read** IAM, S3, KMS and CloudTrail (`cloudsentry-scanner-policy.json`, read-only).
- **Change only `cs-lab-*` users, roles and buckets**, plus the password policy
  (`cloudsentry-remediator-policy.json`). Even a bug in CloudSentry cannot touch anything else.
  This is least privilege applied to the tool itself.

---

## Part B: Azure

### B1. Create Azure for Students (about 10 minutes, no card)
1. Open https://azure.microsoft.com/free/students and click **Start free**.
2. Sign in with a Microsoft account. Using your **SRM college email** is easiest, because it proves you are a student.
   If it asks to create an account, follow the steps and verify the email code.
3. Fill in the form (name, country **India**, date of birth, school name) and verify your phone with an SMS code.
   If your college email is not accepted automatically, it asks you to verify the school. Follow the email link.
4. Accept the agreement and click **Sign up**. You get **US$100 credit for 12 months**, with **no card needed**.
   When the credit runs out, the services simply stop; you are not charged.
5. You land in the **Azure portal** (https://portal.azure.com). Search for **Subscriptions** and check that
   **Azure for Students** is listed and **Active**.

If Azure for Students is refused: use the normal **Azure free account** (https://azure.microsoft.com/free).
It needs a card for identity checks but stays free with US$200 credit for 30 days.

### B2. Install the Azure CLI on your Mac and sign in
```bash
brew install azure-cli
az login                     # a browser window opens; sign in
az account show -o table     # check the right subscription is selected
```
CloudSentry uses this `az login` session, so you do not need to create a service principal.

### B3. Build the lab
```bash
cd ~/Desktop/cloudsentry/cloud-setup/azure
bash lab.sh setup
```
If it says the region is not allowed (Azure for Students limits regions), run
`LOCATION=eastus bash lab.sh setup` or try `southeastasia`.

At the end it prints:
```
AZURE_SUBSCRIPTION_ID=...
AZURE_SUBSCRIPTION_NAME=...
CLOUDSENTRY_AZURE_DEPLOY_RG=cs-lab-rg
```

What the lab creates:

| Resource | What is wrong with it | Rule |
|---|---|---|
| Storage account `cslab…` | Tagged confidential, anonymous blob access allowed, shared keys on | AZ-STG-003 (critical), AZ-STG-005 |
| App `cs-lab-ci-pipeline` | **Owner on the whole subscription**, 2-year client secret | AZ-RBAC-001 (critical), AZ-ENTRA-009 |
| Role `CS Lab Wildcard Role` | Custom role with `"*"`, assigned to the pipeline | AZ-RBAC-003 |
| Role `CS Lab Unused Role` | Custom role nobody uses | AZ-RBAC-012 |

Note: some college directories do not let students register apps. Then the app step is
skipped and you still get the storage and custom-role findings.

---

## Part C: Point CloudSentry at the clouds

1. Open `~/Desktop/cloudsentry/.env` (copy `.env.example` to `.env` first if you don't have one) and set:
   ```
   DEMO_MODE=false
   CLOUDSENTRY_ALLOW_LIVE_FIX=false      # start read-only

   AWS_ACCESS_KEY_ID=AKIA...             # from step A2
   AWS_SECRET_ACCESS_KEY=...
   AWS_REGION=us-east-1

   AZURE_SUBSCRIPTION_ID=...             # from step B3
   AZURE_SUBSCRIPTION_NAME=Azure for Students
   CLOUDSENTRY_AZURE_DEPLOY_RG=cs-lab-rg
   ```
   Leave `AZURE_TENANT_ID / AZURE_CLIENT_ID / AZURE_CLIENT_SECRET` empty. CloudSentry then uses `az login`.

2. Install the packages and run the check:
   ```bash
   cd ~/Desktop/cloudsentry
   source venv/bin/activate
   pip install -r requirements.txt
   python -m backend.cli doctor
   ```
   Every line should be `OK` (a `WARN` is fine). `doctor` shows exactly which permission is missing.

3. Start the app and scan:
   ```bash
   python backend/app.py        # http://127.0.0.1:5001, log in as admin / admin123
   ```
   Click **Run scan**. The bar at the top of the Overview shows `AWS: connected`, `Azure: connected`
   and any **collection notes**, which list things that could not be read and why.

4. To fix things live, stop the app, set `CLOUDSENTRY_ALLOW_LIVE_FIX=true` in `.env`, and start it again.
   The left panel then says **"Approved fixes WILL change real resources"**. Open a finding,
   then **Preview fix**, then **Approve**. CloudSentry runs the real boto3 / Azure SDK calls, re-scans, and
   the finding disappears. You can check the change in the AWS / Azure console.

### Safety features in live mode
- Nothing changes unless `CLOUDSENTRY_ALLOW_LIVE_FIX=true` **and** an admin approves the fix.
- CloudSentry **refuses to change its own identity** (the `cloudsentry-scanner` user or your
  `az login` account), so it cannot lock itself out. Add more names to `CLOUDSENTRY_PROTECTED=` in `.env`.
- AWS-managed policies such as AmazonS3FullAccess cannot be edited, so CloudSentry detaches
  them and puts a tightened inline copy on the user instead.
- Every live call is in the **Audit log**. If a call fails (for example AccessDenied), the
  message says exactly which step failed and what was already changed.

---

## If you cannot get a cloud account yet: emulator mode (AWS + Azure)

New AWS accounts can wait up to 2 days for verification, and college accounts are often blocked from Azure.
You can still run the **live** code path end to end against two local emulators:

| Emulator | What it is | How CloudSentry talks to it |
|---|---|---|
| AWS, `http://127.0.0.1:5005` | moto server: an open-source AWS API emulator | real boto3 calls (IAM, STS, S3) |
| Azure, `https://127.0.0.1:5006` | `backend/azure_emulator.py`: emulates the Azure Resource Manager + Microsoft Graph endpoints CloudSentry uses, in Azure's real JSON format | real Azure SDK (`azure-mgmt-authorization`, `azure-mgmt-storage`) and Graph REST calls |

**Window 1:**
```bash
cd ~/Desktop/cloudsentry
source venv/bin/activate
pip install -r requirements.txt
python -m backend.cli emulator
```
This starts both emulators and builds the lab in each. Leave the window open; everything is in memory and disappears with Ctrl+C.

**`.env`** (the emulator window prints these):
```
DEMO_MODE=false
AWS_ENDPOINT_URL=http://127.0.0.1:5005
AWS_ACCESS_KEY_ID=testing
AWS_SECRET_ACCESS_KEY=testing
AWS_REGION=us-east-1
AZURE_EMULATOR_URL=https://127.0.0.1:5006
AZURE_SUBSCRIPTION_ID=5f6c1e2a-7b3d-4c8e-9a10-c5e7a0e1b2d3
CLOUDSENTRY_AZURE_DEPLOY_RG=cs-lab-rg
CLOUDSENTRY_DEMO_CLOUDS=
CLOUDSENTRY_ALLOW_LIVE_FIX=true
```

**Window 2:** `python -m backend.cli doctor`, then `python backend/app.py`

What you will see, and what to tell your teacher:
- The Overview bar says **AWS: connected (emulator)** and **Azure: connected (emulator)**, and the left panel says
  **Live mode · AWS + Azure emulator**. The accounts are named **cloudsentry-aws-emulator** and **cloudsentry-azure-emulator**,
  and the PDF report lists the data sources.
- Findings come from real API calls answered by the emulators. Fixes run the real boto3 / Azure SDK calls
  (delete and create role assignments, delete custom roles, update storage settings, change IAM policies). The re-scan
  confirms them, and everything goes into the audit log. This is exactly the code a real account uses.
- The Azure emulator includes a guest user and a short **scripted** activity history with one simulated suspicious
  event, so anomaly detection can be shown. The AWS emulator has no CloudTrail history.
- Suggested line: *"Our AWS account is still in verification and Azure blocked our college account, so the live
  connectors talk to local AWS- and Azure-compatible emulators. The code path is identical; only the endpoint differs."*

When a real account works: delete `AWS_ENDPOINT_URL` (AWS) or `AZURE_EMULATOR_URL` (Azure) from `.env`,
fill in the real details, and nothing else changes.
(`CLOUDSENTRY_DEMO_CLOUDS=azure` is still available if you prefer to show Azure from the demo data, labelled "demo data".)

---

## Part D: Clean up after the review
```bash
# AWS (in CloudShell)
python3 lab.py teardown --all      # deletes every cs-lab-* resource and the scanner user

# Azure (on your Mac)
bash lab.sh teardown
```
Then set `DEMO_MODE=true` in `.env` to go back to the demo cloud.

---

## Cost check
| Item | Why it is free |
|---|---|
| IAM users, roles, policies | IAM is always free |
| S3 bucket with one 200-byte file | far below the S3 free tier (5 GB) |
| CloudTrail event history | the 90-day event history is free (no trail is created) |
| Azure role assignments, custom roles, app registration | free |
| Azure storage account (empty) | you pay only for data stored: a few paise at most, covered by student credit |
| Azure activity log | free |

No EC2, no virtual machines, no KMS keys: nothing in the lab bills by the hour.

---

## What is real vs. what needs time
- **Real immediately:** all identity, policy, bucket and storage findings, attack paths,
  risk scores, compliance mapping, live fixes and the audit trail.
- **Needs history:** *suspicious-activity detection* compares each identity against its own
  normal behaviour, so it needs at least 5 logged actions per identity. A brand-new lab
  account has almost none, so this feature is shown with the demo cloud. On a real account
  it starts working after a few days of use.
- **Needs an Entra ID P1 licence:** Azure sign-in activity and the MFA registration report.
  Without the licence those two checks are skipped, and the Overview notes say so.
