"""Command-line interface.

    python -m backend.cli scan            run a scan and print findings + attack paths
    python -m backend.cli fix F-01E09A    preview a fix; add --yes to apply it
    python -m backend.cli report out.pdf  write the PDF report
    python -m backend.cli reset           restore the demo cloud
    python -m backend.cli rules           list detection rules
    python -m backend.cli doctor          check live-mode credentials and permissions
    python -m backend.cli emulator        run local AWS + Azure emulators with the lab (labelled as emulator)
"""
from __future__ import annotations

import argparse
import json
import os
import sys

os.environ.setdefault("CLOUDSENTRY_SCHEDULER", "false")  # the CLI never runs background scans
from backend.app import create_app  # noqa: E402

C = {"critical": "\033[31m", "high": "\033[33m", "medium": "\033[93m", "low": "\033[34m", "end": "\033[0m", "b": "\033[1m"}


def show(result):
    p = result["posture"]
    print(f"\n{C['b']}Posture {p['score']}/100{C['end']} · {len(result['findings'])} findings · {len(result['attackPaths'])} attack paths")
    for st in result["scan"]["stages"]:
        print(f"  {st['name']:<10} {st['ms']:>6} ms  {st['detail']}")
    print(f"\n{C['b']}Findings (highest risk first){C['end']}")
    for f in sorted(result["findings"], key=lambda f: -f["risk"]):
        auto = "auto-fix" if f["fixable"] else "manual"
        print(f"  {f['id']}  {C[f['severity']]}{f['severity']:<8}{C['end']} risk {f['risk']:>5}  {f['title']}  [{f['rule']}, {auto}]")
    print(f"\n{C['b']}Attack paths (BFS){C['end']}")
    for a in result["attackPaths"]:
        print(f"  {a['id']:<5} {C[a['severity']]}{a['severity']:<8}{C['end']} " + " -> ".join(n["label"] for n in a["nodes"]))
    if result.get("delta"):
        d = result["delta"]
        print(f"\nChange: posture {d['scoreBefore']} -> {d['scoreAfter']}, paths {d['pathsBefore']} -> {d['pathsAfter']}")


def main(argv=None):
    ap = argparse.ArgumentParser(prog="cloudsentry")
    sub = ap.add_subparsers(dest="cmd", required=True)
    sub.add_parser("scan")
    f = sub.add_parser("fix")
    f.add_argument("finding_id")
    f.add_argument("--yes", action="store_true", help="apply after showing the plan")
    r = sub.add_parser("report")
    r.add_argument("path", nargs="?", default="cloudsentry-report.pdf")
    sub.add_parser("reset")
    sub.add_parser("rules")
    sub.add_parser("doctor")
    em = sub.add_parser("emulator")
    em.add_argument("--port", type=int, default=5005, help="AWS emulator port")
    em.add_argument("--azure-port", type=int, default=5006, help="Azure emulator port")
    args = ap.parse_args(argv)
    if args.cmd == "emulator":
        from backend.emulator import run as run_emulator
        return run_emulator(args.port, args.azure_port)
    if args.cmd == "doctor":
        from backend.doctor import run
        return run()

    app = create_app()
    from backend import service
    from backend.audit.log import recent
    from backend.reports.pdf import build_report
    from backend.scanner.rules import RULE_INFO

    with app.app_context():
        if args.cmd == "scan":
            show(service.do_scan(trigger="cli scan", actor="cli"))
        elif args.cmd == "fix":
            if not service.latest_result():
                service.do_scan(trigger="cli scan", actor="cli")
            plan = service.preview_fix(args.finding_id)
            print(json.dumps({k: plan[k] for k in ("target", "before", "after", "apiCalls", "pathsClosed", "predicted") if k in plan}, indent=2))
            if args.yes:
                show(service.apply_fix(args.finding_id, actor="cli")["result"])
            else:
                print("\nNot applied. Re-run with --yes to approve.")
        elif args.cmd == "report":
            res = service.latest_result() or service.do_scan(trigger="cli scan", actor="cli")
            with open(args.path, "wb") as fh:
                fh.write(build_report(res, recent()))
            print(f"Wrote {args.path}")
        elif args.cmd == "reset":
            show(service.reset(actor="cli"))
        elif args.cmd == "rules":
            for rl in sorted(RULE_INFO.values(), key=lambda x: x["id"]):
                print(f"  {rl['id']:<13} {rl['default_severity']:<8} {rl['title']}  ({rl['reference']})")
    return 0


if __name__ == "__main__":
    sys.exit(main())
