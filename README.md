# CloudSentry

**Multi-cloud IAM misconfiguration scanner with auto-remediation and continuous enforcement (AWS + Azure).**

CloudSentry reads who-can-do-what in AWS IAM and Azure RBAC, plus the activity logs
(CloudTrail, Azure activity log). It puts both clouds into one common model, finds
dangerous settings with a rule engine, spots suspicious behaviour with anomaly detection,
and uses **breadth-first search** on a permission graph to show how an attacker could chain
problems to reach confidential data. Then it works out the **fewest fixes** that close every
path, writes **least-privilege policies from real usage**, and applies fixes through an
**approval workflow** or automatic **guardrails**. Every action is audited and mapped to
**NIST 800-53, CIS AWS and the Microsoft cloud security benchmark**.

---

## Run it

```bash
cd ~/Desktop/cloudsentry
source venv/bin/activate          # or: python3 -m venv venv && source venv/bin/activate
pip install -r requirements.txt
python backend/app.py
```

Open **http://127.0.0.1:5001** and sign in. The first visit runs a scan automatically.

| User | Password | Can |
|---|---|---|
| `admin` | `admin123` | everything: apply / approve fixes, least-privilege, settings, undo, reset |
| `analyst` | `analyst123` | scan, simulate drift, preview fixes, **request** fixes |
| `viewer` | `viewer123` | read dashboards and reports |

(The login page has one-click buttons for these. Change them before using a real account.)

Terminal and tests:

```bash
python -m backend.cli scan              # scan from the terminal
python -m backend.cli fix F-01E09A --yes
python -m backend.cli report out.pdf
pytest -q                               # 23 tests
```

## What it does (pages)

| Page | What you see | Technique |
|---|---|---|
| **Overview** | posture score, attack paths, fix-first list, trend | weighted risk scoring |
| **Findings** | 23 findings from 21 rules, auto/manual fix, open/resolved | rule-based matching |
| **Attack paths** | chains from an entry point to confidential data | BFS (shortest path) |
| **Permission graph** | the whole model; *Animate BFS* shows the search level by level | BFS |
| **Access explorer** | "what can X reach?" / "who can reach Y?" | forward BFS / BFS on the reversed graph |
| **Fix plan** | fewest fixes that close every path; greedy vs proven optimum | weighted hitting set (greedy + exhaustive search) |
| **Least privilege** | policy generated from real usage, verified, with path impact | set difference: granted − used, from activity logs |
| **Approvals** | analyst requests → admin approves; optional two-person rule | separation of duties |
| **Compliance** | pass/fail per control in 3 frameworks | rule → control mapping |
| **Alerts** | new critical findings, new paths, anomalies, guardrail actions, webhook | event alerting |
| **Audit log** | every scan / fix / approval / sign-in with before-after and SDK calls; undo | append-only audit |
| **Settings** | scheduled scans, guardrails (auto-fix rules), webhook, two-person rule | continuous enforcement |

Also: **Simulate drift** (someone makes a bad change), **PDF / CSV / JSON export**.

## Demo mode vs live mode

| | Demo mode (default) | Live mode |
|---|---|---|
| Data | `demo/` — fake company "Acme": 2 AWS accounts + 1 Azure subscription, including 30 days of CloudTrail and Azure activity logs, stored in the **exact JSON the real APIs return** | your real AWS account + Azure subscription |
| Fixes | really change the simulated cloud (`instance/demo_state/`); undo and reset | real SDK calls, only with `CLOUDSENTRY_ALLOW_LIVE_FIX=true` |
| Keys | none | `.env` (see `.env.example`) |

### Live mode on free-tier accounts (step by step: [docs/LIVE_SETUP.md](docs/LIVE_SETUP.md))

```bash
# AWS CloudShell:   python3 lab.py setup        -> creates cs-lab-* misconfigurations + the scanner key
# Mac:              az login && bash cloud-setup/azure/lab.sh setup
# then in .env:     DEMO_MODE=false, the AWS key, AZURE_SUBSCRIPTION_ID
python -m backend.cli doctor        # checks every permission before you scan
python backend/app.py               # Run scan -> real findings; Approve -> real boto3 / Azure SDK fix
```

- **No account yet?** `python -m backend.cli emulator` runs local **AWS (moto) and Azure (`backend/azure_emulator.py`)
  emulators** with the lab. Set `AWS_ENDPOINT_URL` and `AZURE_EMULATOR_URL`; the real boto3 / Azure SDK code runs
  unchanged, and the UI labels both clouds **connected (emulator)**.
- **Least privilege for the tool itself:** the scanner key is read-only plus fix rights **only on `cs-lab-*`
  resources** (`cloud-setup/aws/*.json`).
- **Self-protection:** CloudSentry refuses to change the identity it signs in with (and anything in `CLOUDSENTRY_PROTECTED`).
- **Partial access is fine:** anything it cannot read becomes a *collection note* on the Overview, not a crash.
  Azure only looks up the identities that hold roles (it never lists a whole university directory).
- **AWS-managed policies** (e.g. AmazonS3FullAccess) cannot be edited, so the fix detaches them and adds a tightened inline copy.
- Tested end-to-end against an emulated AWS account (`tests/test_live_aws.py`, moto) and with
  real Azure SDK models (`tests/test_live_azure.py`).

## How it works

```
 Collect ─▶ Normalise ─▶ Detect ─────────▶ Map paths ─▶ Score ─▶ Plan ─▶ Fix ─▶ Re-scan
 boto3,     IAM + RBAC   21 rules +        BFS over     risk     hitting  approval /  verify,
 Azure SDK, → grants,    anomaly scoring   permission   weights  set,     guardrail   alert,
 logs       events       on activity logs  graph                 LP gen.              audit
```

* **Normalise** (`backend/scanner/normalize.py`): every AWS policy statement and Azure role
  assignment becomes a *grant* (principal → actions → resources/scope); CloudTrail and Azure
  activity events become one event format.
* **Rules** (`backend/scanner/rules/`): 10 AWS, 10 Azure, 1 cross-cloud activity rule.
* **Anomaly detection** (`backend/analytics/anomaly.py`): each identity's baseline (networks,
  regions, services, working hours) is learned from older events; recent events score points
  for a new /16 network (2), dormant > 30 days (2), sensitive action (2), new region (1),
  new service (1), unusual hour by z-score > 2.5 (1), reconnaissance call (1). Score ≥ 4 is
  flagged, ≥ 6 is critical. It catches the stolen CI key used from a Tor exit node at night, and
  the dormant guest who suddenly lists storage keys, without flagging normal users.
* **Attack paths** (`backend/graph/builder.py`): NetworkX graph; `bfs_paths()` is a hand-written BFS.
* **Risk** (`backend/risk/scoring.py`): what-if re-runs BFS without each finding to count the
  paths it closes; `risk = severity × (1 + 0.5 × paths) × reach`, `posture = 100·100/(100+total)`.
* **Fix plan** (`backend/analytics/optimizer.py`): choose the cheapest set of fixes that hits
  every path (NP-hard hitting set). Greedy = best paths-closed ÷ cost; exact = all combinations
  up to the greedy size (about 8,000, in about 0.2 s). Auto fix costs 1, manual 3.
* **Least privilege** (`backend/analytics/least_privilege.py`): used = actions seen in the logs
  (suspicious events excluded); proposed policy = exactly those actions on exactly those
  resources; removed = granted − used. It is verified against every observed call, and its effect
  is measured by rebuilding the graph.
* **Remediation** (`backend/remediation/`): 15 fix types; each shows a line diff plus the exact
  SDK call (`iam.update_assume_role_policy`, `authorization.role_assignments.delete_by_id`, …).
* **Guardrails + scheduler** (`backend/service.py`, `backend/scheduler.py`): scans every N
  minutes; findings from guardrail rules are fixed immediately and alerted.

## Project layout

```
backend/
  app.py, auth.py, scheduler.py, service.py, pipeline.py, cli.py, doctor.py (live-mode checks), emulator.py, azure_emulator.py
  connectors/   demo.py, aws_live.py (IAM, S3, KMS, CloudTrail), azure_live.py (RBAC, Storage, Graph, activity log)
  scanner/      normalize.py, policy.py, findings.py, rules/{aws,azure,activity}_rules.py
  graph/        builder.py (graph + BFS)
  analytics/    anomaly.py, least_privilege.py, access.py, optimizer.py
  risk/         scoring.py
  remediation/  actions.py (15 fix types), live.py (SDK calls + self-protection), demo_env.py (demo cloud + drift)
  compliance/   frameworks.py (NIST, CIS AWS, MCSB)
  models/       inventory.py (common model), db.py (scans, findings, audit, alerts, users, requests, settings)
  audit/, reports/ (PDF), api/routes.py (REST API with role checks)
frontend/      templates (dashboard, login), static (app.js, features.js, app.css)
demo/          the demo cloud in real API format (incl. cloudtrail.json, activity_log.json)
cloud-setup/   aws/lab.py + scanner/remediator IAM policies, azure/lab.sh (free-tier lab, setup/teardown)
tests/         23 pytest tests (incl. live AWS on moto, AWS + Azure emulators over HTTP(S), live Azure connector)
docs/          slides, scripts, DEMO_GUIDE.md
```

## REST API (all need a signed-in session; role in brackets)

`POST /api/scans` [analyst] · `GET /api/scans/latest` · `GET /api/findings/<id>/fix` [analyst] ·
`POST /api/findings/<id>/fix` [admin] · `POST /api/findings/<id>/request` [analyst] ·
`POST /api/requests/<id>/approve|reject` [admin] · `GET /api/fix-plan` · `POST /api/fix-plan/apply` [admin] ·
`GET /api/access/identity?id=` · `GET /api/access/resource?id=` · `GET /api/least-privilege?id=` ·
`POST /api/least-privilege/apply` [admin] · `GET /api/compliance` · `GET|POST /api/settings` [admin to change] ·
`GET /api/alerts` · `GET /api/audit` · `POST /api/audit/<id>/undo` [admin] · `POST /api/demo/inject/<name>` [analyst] ·
`POST /api/demo/reset` [admin] · `GET /api/reports/latest.pdf` · `GET /api/export/findings.csv` · `GET /api/export/scan.json`

## Limitations

AWS and Azure only. Policy conditions, SCPs, permission boundaries and Azure deny assignments
are not evaluated. Anomaly detection is statistical, not machine learning, and needs at least
5 baseline events per identity, so on a brand-new lab account it has little to learn from. Azure sign-in
activity and MFA registration need an Entra ID P1 licence and are skipped without one. Scans are periodic
(minimum 1 minute), not real-time. Use live auto-fix only on a test account (the lab in `cloud-setup/`).
