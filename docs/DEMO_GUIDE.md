# CloudSentry — demo guide (final review)

Start: `source venv/bin/activate && python backend/app.py` → http://127.0.0.1:5001
Sign in as **admin**. If you practised before, click **Reset demo** twice.

## 10-minute demo

**1. Sign-in and roles (30 s).** *"A security tool must be protected too. There are 3 roles:
viewer, analyst, admin. Only admins can change the cloud."*

**2. Run scan (1 min).** Click **Run scan** and narrate the 5 stages.
Point at: posture 24/100, 12 attack paths, 23 findings, 6 critical.

**3. Anomaly detection (1.5 min).** Findings → *Suspicious activity by ci-deploy*.
*"From its own history, ci-deploy always runs from GitHub's network, in us-east-1, during
working hours, and only touches Lambda. On 31 Oct its key was used from 185.220.101.47 at
22:37, in eu-west-2, calling sts, iam and s3 for the first time, then CreateFunction. Score 6,
so it is critical."* Then show the guest who was dormant for 3 months and suddenly listed the
payment storage keys at 2 am (score 8).

**4. Attack path + BFS (1.5 min).** Overview shows the longest chain: leaked key → ci-deploy →
new Lambda → prod-admin → customer data. Then go to **Permission graph**, pick
*Leaked access key*, and click **Animate BFS**.

**5. Access explorer (1 min).** *Who can reach this resource?* → acme-customer-exports.
*"This is BFS on the reversed graph: 7 things can reach the customer data, 3 of them from
outside."*

**6. Least privilege (1.5 min).** **Least privilege** → ci-deploy.
*"It learned from 34 normal calls and ignored the 5 attacker calls. It granted 4 permission
patterns but used only 3 actions, so iam:PassRole and CreateFunction are removed. The new
policy is verified, and paths through ci-deploy go from 2 to 0."* → **Apply**.

**7. Approval workflow (1 min).** Sign out → **analyst** → open a finding → **Preview fix**
(diff + exact SDK call + predicted score) → **Request approval**. Sign out → **admin** →
**Approvals** → **Approve & apply**.

**8. Fix plan (1 min).** **Fix plan**: *"Fixing every finding on a path would take N fixes.
Greedy finds a smaller set, and exhaustive search over thousands of combinations proves the
minimum."* (From a fresh reset the numbers are 15 → 8 fixes for 12 paths; they are smaller
after steps 6–7.)
→ **Apply** → attack paths drop to **0** and posture rises to about **64**.

**9. Continuous enforcement (1 min).** **Settings** → tick guardrail **AWS-S3-002** → Save.
Then **Simulate drift → Developer re-opens the customer exports bucket**. The banner says
the bucket was re-opened and closed again automatically. Show **Alerts** (and the webhook).

**10. Compliance + audit + export (30 s).** **Compliance** now shows the scores going up.
**Audit log** lists every action, approval and sign-in. **Export → PDF report**.

## Live part: real AWS + Azure (3-4 minutes, after the demo-cloud walkthrough)

Before class: build the lab (docs/LIVE_SETUP.md), set `DEMO_MODE=false` and `CLOUDSENTRY_ALLOW_LIVE_FIX=true`,
run `python -m backend.cli doctor` (all OK), and keep the AWS and Azure consoles open in two tabs.

1. **Show it is real.** Overview bar: `AWS: connected`, `Azure: connected`. Open the AWS console, then IAM, then Users:
   the same `cs-lab-*` users CloudSentry lists. *"This is my own free-tier account, scanned live."*
2. **Critical finding.** `cs-lab-partner-role can be assumed by any AWS account`. Show its trust policy in the
   AWS console (`"AWS": "*"`), then the attack path in CloudSentry: any AWS account, then the role, then the confidential bucket.
3. **Fix it live.** Preview fix (shows the exact `iam.update_assume_role_policy` call), then Approve. Refresh the
   AWS console: the trust policy now names only our account. Re-scan: the finding and the path are gone.
4. **Azure.** `cs-lab-ci-pipeline holds Owner on the whole subscription`. Approve the fix and show the Azure portal:
   Owner is removed and Contributor on `cs-lab-rg` is added.
5. **Safety.** Point at the left panel ("fixes WILL change real resources") and say: the tool's own key can only change
   `cs-lab-*` resources, it refuses to modify its own identity, and every call is in the Audit log.

**No real account yet?** Use emulator mode (docs/LIVE_SETUP.md). Do the same steps, but instead of the AWS/Azure consoles,
show the emulator window and the **connected (emulator)** labels, and say plainly why (AWS verification pending, Azure
blocked for the college account). Steps 2-5 work the same, including the Azure Owner fix and the guest anomaly.

If the Wi-Fi fails, switch back to `DEMO_MODE=true`. The demo cloud uses the same JSON format, so nothing else changes.

## Questions you may get

- **Is it hard-coded?** No. `demo/` holds files in the exact format the AWS and Azure APIs return. Edit one and re-scan. `DEMO_MODE=false` scans real accounts with the same code.
- **Why BFS?** The graph is unweighted, so BFS gives the shortest path, which is the easiest attack. Reverse BFS answers "who can reach this?".
- **Is the fix plan optimal?** The general problem is NP-hard (hitting set). Greedy is fast; exact search proves the minimum here because only about 15 findings sit on paths.
- **How is anomaly detection done?** It learns a per-identity baseline and adds weighted signals (new network, region, service, unusual hour by z-score, dormant account, sensitive action). There is no training data, so it is explainable.
- **How do you stop least privilege from learning the attacker?** Events flagged as anomalous are excluded before the policy is generated.
- **Is auto-fix safe?** Roles, an optional two-person rule, a preview diff, audit, undo in demo mode, and live changes switched off unless explicitly enabled.

**"Did you test it on a real cloud?"** Yes. It runs on our own free-tier AWS account and Azure for Students
subscription with a lab of `cs-lab-*` misconfigurations (`cloud-setup/`). Automated tests also run the full
scan, fix and re-scan loop against an emulated AWS account (moto).

**"Isn't giving a security tool write access dangerous?"** That's why the tool follows least privilege itself:
its read policy is read-only, its fix policy is limited to `cs-lab-*` resources, live fixes need an
environment switch plus admin approval (optionally two people), and it refuses to change its own identity.

**"Why is anomaly detection empty on the live account?"** It learns each identity's normal behaviour from at least
5 past actions. A new lab account has almost no history, so we show it on the demo cloud's 30 days of logs.
