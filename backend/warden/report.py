"""Exportable reports (spec 3.7): per-incident and weekly, as Markdown or PDF.

Written for non-technical readers (investors, customers, auditors), with the
technical evidence in an appendix.
"""
from __future__ import annotations

import io
from datetime import datetime, timezone
from typing import Optional

from .schema import Incident, Severity

LABEL = {"critical": "Critical", "high": "High risk", "medium": "Medium", "low": "Low",
         "false_positive": "False alarm", "info": "Info"}
STATUS = {"open": "Needs a decision", "watching": "Being watched", "auto_closed": "Closed by Warden",
          "resolved": "Resolved"}


def _fmt(dt: datetime) -> str:
    return dt.astimezone(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")


def incident_markdown(inc: Incident) -> str:
    v = inc.verdict
    lines = [f"# Incident {inc.id}: {v.title if v else inc.key}", ""]
    if v:
        lines += [f"**Severity:** {LABEL[v.severity.value]}  ", f"**Confidence:** {v.confidence}  ",
                  f"**Status:** {STATUS.get(inc.status, inc.status)}  ",
                  f"**Window:** {_fmt(inc.opened_at)} – {_fmt(inc.updated_at)}  ",
                  f"**Alerts grouped:** {inc.alert_count}", "", "## What happened", "", v.summary, "",
                  "## Why Warden thinks so", ""]
        lines += [f"- {r}" for r in v.reasons]
        lines += ["", "## Recommended next step", "", v.next_step, ""]
    if inc.actions:
        lines += ["## Response steps", "", "| # | Step | Risk | Status | Result |", "|---|---|---|---|---|"]
        for n, a in enumerate(inc.actions, 1):
            lines.append(f"| {n} | {a.title} | {a.risk.replace('_', ' ')} | {a.status} | {(a.result or '').replace('|', '/')} |")
        lines.append("")
    br = inc.graph.get("blast_radius")
    if br:
        lines += ["## Reach (blast radius)", "", br["summary"], ""]
        if br["attempted"]:
            lines.append(f"- Tried: {', '.join(br['attempted'])}")
        if br["touched"]:
            lines.append(f"- Reached: {', '.join(br['touched'])}")
        if br["at_risk"]:
            lines.append(f"- Could reach next: {', '.join(br['at_risk'])}")
        lines.append("")
    lines += ["## Appendix: technical evidence", ""]
    if inc.mitre:
        lines += [f"- MITRE ATT&CK {m.technique_id} {m.name} ({m.tactic}) — {m.evidence}" for m in inc.mitre]
    if v:
        lines += [f"- {e}" for e in v.evidence]
        lines += ["", f"_Verdict engine: {v.engine}_"]
    if inc.user_feedback:
        lines += ["", f"_User feedback: {inc.user_feedback}_"]
    return "\n".join(lines) + "\n"


def weekly_markdown(tenant_name: str, incidents: list[Incident], kpis: dict, since: datetime, until: datetime) -> str:
    sev_count = {s.value: 0 for s in Severity}
    for i in incidents:
        if i.verdict:
            sev_count[i.verdict.severity.value] += 1
    lines = [f"# Security summary — {tenant_name}", "",
             f"Period: {since.strftime('%Y-%m-%d')} to {until.strftime('%Y-%m-%d')}", "",
             "## In one paragraph", ""]
    open_n = kpis.get("incidents_open", 0)
    red = kpis.get("alert_reduction_pct")
    lines.append(
        f"Warden reviewed {kpis.get('alerts_total', 0):,} alerts and grouped them into {len(incidents)} incidents. "
        + (f"{red}% of alerts needed no human attention. " if red is not None else "")
        + (f"{open_n} incident(s) still need a decision." if open_n else "Nothing is waiting for a decision.")
    )
    lines += ["", "## Incidents by severity", "", "| Severity | Count |", "|---|---|"]
    for s in ("critical", "high", "medium", "low", "false_positive"):
        lines.append(f"| {LABEL[s]} | {sev_count[s]} |")
    lines += ["", "## Notable incidents", ""]
    notable = [i for i in incidents if i.verdict and i.verdict.severity.rank >= Severity.medium.rank]
    if not notable:
        lines.append("None this period.")
    for i in notable:
        done = sum(1 for a in i.actions if a.status in ("executed", "dry_run"))
        lines += [f"### {i.verdict.title}", "",
                  f"{LABEL[i.verdict.severity.value]} · {STATUS.get(i.status, i.status)} · {_fmt(i.opened_at)}", "",
                  i.verdict.summary, ""]
        if i.actions:
            lines.append(f"Response: {done} of {len(i.actions)} steps completed.")
            lines.append("")
    lines += ["## Metrics", "",
              f"- Alerts needing no human: {red if red is not None else 'n/a'}% (target 80–90%)",
              f"- Mean time to acknowledge: {kpis.get('mtta_minutes') or 'n/a'} minutes",
              f"- Decision accuracy (from your feedback): {kpis.get('decision_accuracy_pct') or 'n/a'}%", ""]
    return "\n".join(lines)


def markdown_to_pdf(md: str, title: Optional[str] = None) -> bytes:
    """Render the small Markdown subset used by these reports with reportlab."""
    from reportlab.lib import colors
    from reportlab.lib.pagesizes import A4
    from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
    from reportlab.lib.units import mm
    from reportlab.platypus import Paragraph, SimpleDocTemplate, Spacer, Table, TableStyle
    from xml.sax.saxutils import escape

    styles = getSampleStyleSheet()
    body = ParagraphStyle("body", parent=styles["BodyText"], fontSize=10.5, leading=15,
                          textColor=colors.HexColor("#1E2A32"))
    h1 = ParagraphStyle("h1", parent=styles["Heading1"], fontSize=18, leading=23, textColor=colors.HexColor("#1E2A32"))
    h2 = ParagraphStyle("h2", parent=styles["Heading2"], fontSize=13.5, leading=18, textColor=colors.HexColor("#2B5F80"),
                        spaceBefore=10)
    h3 = ParagraphStyle("h3", parent=styles["Heading3"], fontSize=11.5, leading=15, spaceBefore=6)

    def inline(t: str) -> str:
        t = escape(t)
        parts = t.split("**")
        t = "".join(f"<b>{p}</b>" if i % 2 else p for i, p in enumerate(parts))
        parts = t.split("_")
        if len(parts) >= 3 and t.startswith("_") and t.rstrip().endswith("_"):
            t = f"<i>{t.strip('_')}</i>"
        return t.rstrip()

    story, table = [], []

    def flush_table():
        if not table:
            return
        rows = [r for r in table if not set("".join(r)) <= set("-: ")]
        t = Table([[Paragraph(inline(c), body) for c in r] for r in rows], repeatRows=1)
        t.setStyle(TableStyle([("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#E8EFF4")),
                               ("GRID", (0, 0), (-1, -1), 0.4, colors.HexColor("#CBD3CE")),
                               ("VALIGN", (0, 0), (-1, -1), "TOP")]))
        story.append(t)
        story.append(Spacer(1, 4 * mm))
        table.clear()

    for raw in md.splitlines():
        line = raw.rstrip()
        if line.startswith("|"):
            table.append([c.strip() for c in line.strip("|").split("|")])
            continue
        flush_table()
        if not line:
            story.append(Spacer(1, 2 * mm))
        elif line.startswith("### "):
            story.append(Paragraph(inline(line[4:]), h3))
        elif line.startswith("## "):
            story.append(Paragraph(inline(line[3:]), h2))
        elif line.startswith("# "):
            story.append(Paragraph(inline(line[2:]), h1))
        elif line.startswith("- "):
            story.append(Paragraph("• " + inline(line[2:]), body))
        else:
            story.append(Paragraph(inline(line), body))
    flush_table()

    buf = io.BytesIO()
    SimpleDocTemplate(buf, pagesize=A4, leftMargin=18 * mm, rightMargin=18 * mm, topMargin=16 * mm,
                      bottomMargin=16 * mm, title=title or "Warden report").build(story)
    return buf.getvalue()


# ---------------------------------------------------------------------------- security readiness
# The same question answered by a Windows check or a Linux check
ALIASES = {"bitlocker": ("bitlocker", "disk_encryption")}
WINDOWS_ONLY = {"antivirus", "remote_desktop", "backup", "sysmon"}
LINUX_ONLY = {"ssh", "auto_updates"}


def _status_of(pc: dict, cid: str) -> str:
    ids = ALIASES.get(cid, (cid,))
    c = next((c for c in pc.get("checks", []) if c["id"] in ids), None)
    if c:
        return c["status"]
    linux = pc.get("platform") == "linux"
    if (linux and cid in WINDOWS_ONLY) or (not linux and cid in LINUX_ONLY):
        return "n/a"
    return "unknown"


def _tally(computers: list[dict], cid: str) -> tuple[int, int, int]:
    """(good, problem, unknown) counts for one check across the computers it applies to."""
    st = [_status_of(pc, cid) for pc in computers]
    return (sum(s == "good" for s in st), sum(s in ("bad", "warn") for s in st), sum(s in ("unknown", "off") for s in st))


def _answer(good: int, bad: int, unknown: int) -> str:
    if good and not bad and not unknown:
        return "Yes"
    if not good and not bad:
        return "Unknown"
    if not good:
        return "No"
    return "Partly"


def readiness_markdown(tenant_name: str, computers: list[dict], kpis: dict, alerts: dict, people: list[dict],
                       accounts: Optional[dict], incidents: list[Incident], now: datetime) -> str:
    """Answers the questions cyber-insurance forms and customers' security questionnaires usually ask,
    from what Warden checked itself. Anything it could not see is marked Unknown, never guessed."""
    n = len(computers)
    scored = [pc["score"] for pc in computers if pc.get("score") is not None]
    office = round(sum(scored) / len(scored)) if scored else None
    lines = [f"# Security readiness — {tenant_name}", "",
             f"Prepared by Warden on {now.strftime('%Y-%m-%d')} from automatic checks of {n} Windows computer{'s' if n != 1 else ''}.",
             "", "## In one paragraph", ""]
    if not n:
        lines += ["No computer has sent a health check yet, so most answers below are Unknown.", ""]
    else:
        fix = sum(pc.get("to_fix", 0) for pc in computers)
        lines += [f"Average health score: **{office if office is not None else 'n/a'}/100**. "
                  + (f"{fix} item(s) are worth fixing (listed at the end)." if fix else "Nothing Warden can see needs fixing."), ""]

    def row(q, cid, extra=""):
        g, b, u = _tally(computers, cid)
        m = g + b + u
        ev = f"{g} of {m} computers OK" + (f", {b} not" if b else "") + (f", {u} could not be checked" if u else "")
        return f"| {q} | {_answer(g, b, u)} | {ev}{extra} |"

    lines += ["## Common questions", "", "| Question | Answer | What Warden saw |", "|---|---|---|"]
    # MFA
    if accounts and accounts.get("users_total"):
        no = accounts.get("without_2fa") or []
        lines.append(f"| Is two-step sign-in (MFA) required for email? | {'Yes' if not no else ('No' if len(no) == accounts['users_total'] else 'Partly')} | "
                     f"{accounts['users_total'] - len(no)} of {accounts['users_total']} {accounts.get('provider_label', 'email')} accounts use it |")
    else:
        lines.append("| Is two-step sign-in (MFA) required for email? | Unknown | Connect Google Workspace or Microsoft 365 in Warden to check |")
    if people:
        on = sum(1 for p in people if p.get("two_step"))
        lines.append(f"| Is two-step sign-in used for the security dashboard (Warden)? | {'Yes' if on == len(people) else ('No' if not on else 'Partly')} | {on} of {len(people)} people |")
    lines.append(row("Are laptops and computers encrypted?", "bitlocker"))
    lines.append(row("Are security updates installed within 30 days?", "updates"))
    lines.append(row("Is antivirus running and up to date?", "antivirus"))
    lines.append(row("Is the firewall on?", "firewall"))
    lines.append(row("Is Remote Desktop closed or protected?", "remote_desktop"))
    if any(pc.get("platform") == "linux" for pc in computers):
        lines.append(row("Is remote sign-in (SSH) on Linux computers protected?", "ssh"))
    lines.append(row("Are administrator rights limited, and old accounts switched off?", "accounts"))
    lines.append(row("Are backups made?", "backup", " (Warden cannot check that one copy is kept offline: confirm that yourself)"))
    g, b, u = _tally(computers, "sysmon")
    win = sum(1 for pc in computers if pc.get("platform") != "linux")
    lines.append(f"| Is there detailed activity logging on computers (EDR-like)? | {'Yes' if win and g == win else ('Partly' if g else 'No')} | "
                 f"Warden watches {n} computer(s); Sysmon detailed logging on {g} of {win} Windows computer(s) |")
    channel = "Telegram" if alerts.get("enabled") and alerts.get("telegram_chat_id") else ""
    lines.append(f"| Is someone alerted about attacks, day and night? | {'Yes' if channel else 'Partly'} | "
                 + (f"Warden alerts by {channel} for {alerts.get('min_severity', 'high')} and worse, plus the dashboard |" if channel
                    else "Alerts show in the Warden dashboard; phone alerts are not set up |"))
    recent = [i for i in incidents if i.verdict and i.verdict.severity.rank >= Severity.medium.rank]
    open_n = sum(1 for i in recent if i.status == "open")
    lines.append(f"| Were security incidents handled? | {'Yes' if not open_n else 'Partly'} | "
                 f"{len(recent)} medium or worse in the last 90 days, {open_n} still open"
                 + (f"; first look after {kpis['mtta_minutes']} min on average" if kpis.get("mtta_minutes") else "") + " |")

    if n:
        names = {"good": "OK", "warn": "Check", "bad": "No", "unknown": "?", "off": "–", "n/a": "n/a"}
        lines += ["", "## Each computer", "",
                  "| Computer | Score | Encryption | Updates | Antivirus | Firewall | Remote Desktop | Backup | Sysmon |",
                  "|---|---|---|---|---|---|---|---|---|"]
        for pc in sorted(computers, key=lambda p: (p.get("score") is None, p.get("score") or 0)):
            cells = [names.get(_status_of(pc, c), "?") for c in
                     ("bitlocker", "updates", "antivirus", "firewall", "remote_desktop", "backup", "sysmon")]
            lines.append(f"| {pc['host']}{' (not checked lately)' if pc.get('stale') else ''} | "
                         f"{pc.get('score') if pc.get('score') is not None else '?'} | " + " | ".join(cells) + " |")
        todo = [(pc["host"], c) for pc in computers for c in pc.get("checks", []) if c["status"] in ("bad", "warn")]
        lines += ["", "## To answer Yes everywhere", ""]
        if not todo:
            lines.append("Nothing to do.")
        for host, c in todo:
            lines += [f"**{host} — {c['title']}:** {c['detail']}", "", f"**How:** {c['fix']}" if c.get("fix") else "", ""]
    if accounts and accounts.get("without_2fa"):
        lines += ["", "**Email accounts without two-step sign-in:** " + ", ".join(accounts["without_2fa"][:30]), ""]
    lines += ["", "---", "",
              "_These answers come from what Warden could check automatically on the date above. Items marked Unknown "
              "need your own confirmation. This is not legal or insurance advice._", ""]
    return "\n".join(l for l in lines if l is not None)
