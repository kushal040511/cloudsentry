"""PDF security report (ReportLab)."""
from __future__ import annotations

import io
from datetime import datetime

from reportlab.lib import colors
from reportlab.lib.enums import TA_LEFT
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
from reportlab.lib.units import mm
from reportlab.platypus import KeepTogether, PageBreak, Paragraph, SimpleDocTemplate, Spacer, Table, TableStyle

NAVY, TEAL, GREY, LINE = colors.HexColor("#16263A"), colors.HexColor("#1F6F78"), colors.HexColor("#4A5B70"), colors.HexColor("#D3DAE2")
SEV = {"critical": colors.HexColor("#C2322B"), "high": colors.HexColor("#C96A12"),
       "medium": colors.HexColor("#9A7D10"), "low": colors.HexColor("#50708F")}


def _esc(s):
    return str(s).replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")


def build_report(result: dict, audit: list[dict]) -> bytes:
    buf = io.BytesIO()
    ss = getSampleStyleSheet()
    H1 = ParagraphStyle("h1", parent=ss["Title"], textColor=NAVY, alignment=TA_LEFT, fontSize=22, spaceAfter=4)
    H2 = ParagraphStyle("h2", parent=ss["Heading2"], textColor=TEAL, fontSize=13, spaceBefore=10, spaceAfter=6)
    B = ParagraphStyle("b", parent=ss["BodyText"], fontSize=9.5, leading=13, textColor=NAVY)
    S = ParagraphStyle("s", parent=B, fontSize=8.5, leading=11, textColor=GREY)

    scan, posture = result["scan"], result["posture"]

    def foot(c, d):
        c.saveState()
        c.setFont("Helvetica", 8)
        c.setFillColor(GREY)
        c.drawString(18 * mm, 10 * mm, f"CloudSentry security report · {scan['id']} · {scan['mode']} mode")
        c.drawRightString(A4[0] - 18 * mm, 10 * mm, f"Page {d.page}")
        c.restoreState()

    doc = SimpleDocTemplate(buf, pagesize=A4, leftMargin=18 * mm, rightMargin=18 * mm, topMargin=16 * mm, bottomMargin=18 * mm,
                            title="CloudSentry security report")
    el = [Paragraph("CloudSentry security report", H1),
          Paragraph(f"Multi-cloud IAM misconfiguration scan · generated {datetime.now().strftime('%d %b %Y %H:%M')}", S),
          Spacer(1, 8)]
    accts = ", ".join(f"{a['name']} ({a['provider'].upper()})" for a in scan["accounts"])
    el.append(Paragraph(f"Scanned <b>{scan['identitiesScanned']}</b> identities and <b>{scan['policiesEvaluated']}</b> policies "
                        f"across {len(scan['accounts'])} accounts: {_esc(accts)}.", B))
    if scan.get("clouds"):
        src = ", ".join(f"{k.upper()}: {v}" for k, v in scan["clouds"].items())
        el.append(Paragraph(f"Data sources: {_esc(src)}.", B))
    bs = posture["bySeverity"]
    summary = Table([["Posture score", "Attack paths", "Critical", "High", "Medium", "Low"],
                     [f"{posture['score']}/100", str(len(result["attackPaths"])), bs["critical"], bs["high"], bs["medium"], bs["low"]]],
                    colWidths=[32 * mm, 30 * mm, 26 * mm, 26 * mm, 26 * mm, 26 * mm])
    summary.setStyle(TableStyle([("FONT", (0, 0), (-1, 0), "Helvetica-Bold", 8.5), ("TEXTCOLOR", (0, 0), (-1, 0), GREY),
                                 ("FONT", (0, 1), (-1, 1), "Helvetica-Bold", 16), ("TEXTCOLOR", (0, 1), (-1, 1), NAVY),
                                 ("TEXTCOLOR", (2, 1), (2, 1), SEV["critical"]), ("TEXTCOLOR", (3, 1), (3, 1), SEV["high"]),
                                 ("BOX", (0, 0), (-1, -1), 0.6, LINE), ("INNERGRID", (0, 0), (-1, -1), 0.4, LINE),
                                 ("TOPPADDING", (0, 0), (-1, -1), 6), ("BOTTOMPADDING", (0, 0), (-1, -1), 6)]))
    el += [Spacer(1, 8), summary, Paragraph(
        "Posture score = 100 × 100 / (100 + total risk). Finding risk = severity weight × (1 + 0.5 × attack paths it closes) × reach.", S)]

    if result.get("compliance"):
        el.append(Paragraph("Compliance", H2))
        rows = [["Framework", "Controls passing", "Score"]] + [[fw["name"], f"{fw['passed']} / {fw['total']}", f"{fw['percent']}%"]
                                                                for fw in result["compliance"]]
        ct = Table(rows, colWidths=[100 * mm, 40 * mm, 30 * mm])
        ct.setStyle(TableStyle([("FONT", (0, 0), (-1, 0), "Helvetica-Bold", 8.5), ("FONT", (0, 1), (-1, -1), "Helvetica", 9),
                                ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#EEF1F4")), ("LINEBELOW", (0, 0), (-1, -1), 0.4, LINE)]))
        el.append(ct)
        failing = [f"{fw['name'].split(' ')[0]} {c['id']}" for fw in result["compliance"] for c in fw["controls"] if c["status"] == "fail"]
        if failing:
            el.append(Paragraph("Failing controls: " + ", ".join(failing), S))

    el.append(Paragraph("Attack paths", H2))
    if not result["attackPaths"]:
        el.append(Paragraph("No identity can reach confidential data. ", B))
    for p in result["attackPaths"]:
        chain = " → ".join(f"<b>{_esc(n['label'])}</b>" for n in p["nodes"])
        el.append(Paragraph(f"<font color='{SEV[p['severity']].hexval()}'>■</font> <b>{p['id']}</b> {_esc(p['summary'])}<br/>"
                            f"<font size=8.5 color='#4A5B70'>{chain} · broken by fixing {', '.join(p['findings']) or '—'}</font>", B))
        el.append(Spacer(1, 3))

    el.append(Paragraph("Findings (fix in this order)", H2))
    rows = [["ID", "Severity", "Finding", "Risk", "Closes"]]
    for f in sorted(result["findings"], key=lambda f: -f["risk"]):
        rows.append([f["id"], Paragraph(f"<font color='{SEV[f['severity']].hexval()}'><b>{f['severity'].upper()}</b></font>", S),
                     Paragraph(f"<b>{_esc(f['title'])}</b><br/>{_esc(f['account'])} · {_esc(f['rule'])}", S), f"{f['risk']}", str(f["pathsClosed"])])
    t = Table(rows, colWidths=[20 * mm, 20 * mm, 104 * mm, 16 * mm, 14 * mm], repeatRows=1)
    t.setStyle(TableStyle([("FONT", (0, 0), (-1, 0), "Helvetica-Bold", 8.5), ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#EEF1F4")),
                           ("FONT", (0, 1), (-1, -1), "Helvetica", 8.5), ("VALIGN", (0, 0), (-1, -1), "TOP"),
                           ("LINEBELOW", (0, 0), (-1, -1), 0.4, LINE)]))
    el.append(t)

    el.append(PageBreak())
    el.append(Paragraph("Remediation guide", H2))
    for f in sorted(result["findings"], key=lambda f: -f["risk"]):
        steps = "".join(f"{i}. {_esc(s)}<br/>" for i, s in enumerate(f["remediation"], 1))
        auto = f"<br/><i>Automatic fix available: {_esc(f['fix']['label'])}</i>" if f.get("fix") else "<br/><i>Manual fix</i>"
        el.append(KeepTogether([Paragraph(f"<b>{f['id']} · {_esc(f['title'])}</b>", B),
                                Paragraph(_esc(f["description"]), S), Paragraph(steps + auto, S), Spacer(1, 6)]))

    fixes = [a for a in audit if a["action"] in ("fix", "undo", "inject")]
    if fixes or result.get("resolved"):
        el.append(Paragraph("Changes and resolved findings", H2))
        for a in fixes[:40]:
            el.append(Paragraph(f"{a['ts'][:19].replace('T', ' ')} · <b>{a['action']}</b> · {_esc(a['summary'])}"
                                f"{' · ' + _esc(a['target']) if a.get('target') else ''}", S))
        for r in (result.get("resolved") or [])[:40]:
            el.append(Paragraph(f"Resolved {r['resolvedAt'][:19].replace('T', ' ')} · {r['id']} · {_esc(r['title'])}", S))
    doc.build(el, onFirstPage=foot, onLaterPages=foot)
    return buf.getvalue()
