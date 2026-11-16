# CloudSentry: Project Explanation and Speaking Script

Status covered: everything built so far. Parts not built yet are marked "planned".

---

## PART A: EXPLANATION

### 1. The idea
Companies run their systems on cloud platforms like AWS and Azure. Each platform has an access-control system (IAM on AWS, RBAC on Azure) that decides who can do what. Mistakes here are dangerous: someone gets more power than they need, or a storage bucket is left open to the whole internet. Attackers look for exactly these mistakes.

CloudSentry finds these mistakes, shows how an attacker could chain them together, and (planned) fixes them automatically. The principle is **least privilege**: give every person and program only the access they need, and nothing more.

### 2. The three layers
- **Backend (Python + Flask):** the server. It will hold the scanning logic.
- **Frontend (HTML, CSS, JavaScript):** the dashboard the user sees.
- **Data:** the findings shown on the dashboard. Right now this is sample data.

### 3. Backend folders (each has one job)
| Folder | Job | Status |
|---|---|---|
| connectors | Fetch IAM data from AWS and Azure | Planned |
| scanner/rules | Check data against security rules | Planned |
| graph | Build the map of who can reach what | Planned |
| risk | Score how dangerous each problem is | Planned |
| remediation | Fix problems automatically | Planned |
| reports, audit, models, api | PDF reports, logs, data shapes, endpoints | Planned |

### 4. What the backend does today (app.py)
1. Starts the Flask web server.
2. Serves the dashboard page.
3. Provides a /health address that answers "ok" (the dashboard shows "API connected").
4. Reads DEMO_MODE from the .env file. When true, sample data is used and no real cloud accounts are needed. Real keys stay in .env, which .gitignore keeps out of git.

### 5. The data (demo-data.js)
A sample scan for an invented company, Acme:
- **Summary:** 3 accounts (2 AWS, 1 Azure), 214 identities, 1,187 policies checked.
- **12 findings:** 3 critical, 4 high, 3 medium, 2 low. Each has an ID, severity, rule ID, resource, description, evidence (the bad policy) and fix steps.
- **3 attack paths:** chains that link findings together.

### 6. How the data connects
A single small problem may look harmless, but problems link together. Each attack path is a chain where every link is a finding.

Example, Path 1 (critical): an outsider from any AWS account -> uses F-101 (role trusts everyone) -> becomes the prod-admin role -> uses F-102 (public bucket) -> reads customer exports.

Fixing F-101 breaks that path. The dashboard shows this: each finding says which paths it opens, and the "Fix these first" list ranks findings by severity, then by how many paths they open.

### 7. The dashboard (fully built)
- **Overview:** headline, most dangerous path drawn as a chain, severity bar, scanned accounts, "Fix these first" list.
- **Findings:** searchable table, filter by AWS/Azure and severity.
- **Attack paths:** all chains; click a link to see the mistake behind it.
- Clicking a finding opens a side panel: description, paths it opens, how to fix, raw evidence.
- Also: keyboard support, dark mode, works on small screens.

### 8. How it works, start to finish
1. Run app.py; Flask starts.
2. Browser opens the page; it loads demo-data.js.
3. app.js reads the data and builds every screen.
4. The page checks /health and shows "API connected".
5. Search, filters and clicks are handled in the browser.

### 9. Built vs planned
- **Built:** project structure, Flask server, complete dashboard, realistic sample dataset showing the final design.
- **Planned:** reading real AWS/Azure data, security rules, graph search for attack paths, risk scoring, auto-fix.

---

## PART B: SPEAKING SCRIPT (about 5 minutes)

**Slide/Step 1: The problem (30 sec)**
"Companies store their systems on cloud platforms like AWS and Azure. These platforms control who can access what. When those settings are too generous, attackers can misuse them. Our project, CloudSentry, is designed to find these mistakes and fix them before an attacker does."

**Step 2: The principle (20 sec)**
"The rule we enforce is called least privilege: everyone gets only the access they truly need."

**Step 3: The structure (40 sec)**
"We built the project in three layers: a Python Flask backend, a browser dashboard, and the data. The backend is split into folders, each with one job: connectors to fetch cloud data, rules to spot mistakes, a graph to map who can reach what, risk scoring, and remediation to fix problems."

**Step 4: What is working now (40 sec)**
"So far, the Flask server is running and serves the dashboard. It has a health check, and a demo mode so we can present without real cloud accounts or real keys."

**Step 5: The data (40 sec)**
"For the demo we created a realistic sample company. It has 12 findings across AWS and Azure, from critical to low. Each finding has a description, the exact bad setting as evidence, and steps to fix it."

**Step 6: The key idea, attack paths (60 sec)**
"The most important idea is that problems link together. For example, one role trusts every AWS account, and a storage bucket holding customer data is public. Separately they look like two issues. Together they form a path: an outsider becomes the admin role and then reads customer data. Our dashboard draws these chains and shows which single fix breaks the most paths, so teams fix the most dangerous problems first."

**Step 7: The dashboard demo (60 sec)**
"On the Overview, you see the most dangerous path and a Fix-these-first list. On Findings, you can search and filter by cloud and severity. Clicking any finding opens the details, evidence and fix steps."

**Step 8: Honest status and next steps (30 sec)**
"To be clear about status: the interface, structure and data design are complete. The scanning engine is next: connecting to real AWS and Azure, writing the detection rules, building the attack-path graph, scoring risk, and automatic remediation."

---

## PART C: LIKELY QUESTIONS

**Is the data real?**
No. It is realistic sample data in the exact format the real scanner will produce, so the dashboard will not need changes later.

**Why build the dashboard first?**
It fixes the data format early, and it lets us demonstrate the idea without needing real cloud accounts.

**What is an attack path?**
A chain of permissions and mistakes an attacker could follow from an outside starting point to sensitive data.

**How will it find the paths?**
Planned: treat identities, roles and resources as points in a graph, and search it for routes to sensitive data.

**Why keep keys in .env?**
So secrets never go into the code or into git.
