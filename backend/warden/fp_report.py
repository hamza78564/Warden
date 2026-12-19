"""False-alarm reports: what a customer sends to Warden's makers so a noisy rule can be fixed.

Only what is needed to understand why a rule fired: event types, tags, program paths, command lines. Names of
people and computers, IP and e-mail addresses, Windows account IDs and home-folder names are replaced, and the
customer sees exactly what will be sent before anything leaves (nothing is sent automatically).
"""
from __future__ import annotations

import re
from typing import Any

from .schema import Incident, Severity

GENERIC = {"system", "nt authority", "local service", "network service", "administrator", "administrators", "guest",
           "-", "", "anonymous logon", "root", "localhost", "workgroup", "builtin", "nt service", "window manager",
           "font driver host", "users", "windows", "microsoft"}
NAME_FIELDS = ("User", "SubjectUserName", "TargetUserName", "SubjectDomainName", "TargetDomainName", "WorkstationName",
               "Workstation", "AccountName", "AccountDomain", "RunAsUser", "SourceUser", "TargetUser", "UserName",
               "computer", "host", "Computer", "MemberName")
DROP = {"os_installed", "record_id", "id"}
IPV4 = re.compile(r"\b(?!127\.0\.0\.1\b|0\.0\.0\.0\b)(?:\d{1,3}\.){3}\d{1,3}\b")
EMAIL = re.compile(r"[\w.+-]+@[\w-]+(?:\.[\w-]+)+")
SID = re.compile(r"\bS-1-5-21(?:-\d+){3,4}\b", re.I)
GUID = re.compile(r"\{[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\}", re.I)
WIN_HOME = re.compile(r"(?i)(\\users\\)(?!public\\|default\\|all users\\)[^\\\"' ]+")
NIX_HOME = re.compile(r"(/home/)[^/\"' ]+")
MAX_EVENTS = 20


def rule_of(inc: Incident) -> str:
    """A short name for the rule behind an incident, the same for every customer (used to count noisy rules)."""
    evs = sorted(inc.events, key=lambda e: e.severity.rank, reverse=True)
    for e in evs:
        for t in e.tags:
            if t.startswith("cmd_"):
                return t[4:]
    if evs:
        tags = [t for t in evs[0].tags if t not in ("attacker_command", "sysmon")]
        return "/".join(tags[:2]) or evs[0].action
    return inc.key.split(":", 1)[0]


def _names(inc: Incident) -> list[str]:
    found: set[str] = set()

    def add(v: Any) -> None:
        for part in re.split(r"[\\/@]", str(v or "")):
            p = part.strip().rstrip("$")
            if len(p) >= 2 and p.lower() not in GENERIC:
                found.add(p)
    for a in inc.actors:
        add(a.split(":", 1)[-1])
    for r in inc.resources:
        add(r.split(":", 1)[-1] if r.startswith("host:") else "")
    for e in inc.events:
        add(e.actor.name)
        add(e.source.split(":", 1)[-1])
        raw = e.raw if isinstance(e.raw, dict) else {}
        data = raw.get("data") if isinstance(raw.get("data"), dict) else {}
        for k in NAME_FIELDS:
            add(raw.get(k)); add(data.get(k))
    return sorted(found, key=len, reverse=True)


def _scrubber(names: list[str]):
    pats = [re.compile(r"(?<![\w])" + re.escape(n) + r"(?![\w])", re.I) for n in names]

    def text(s: str) -> str:
        s = EMAIL.sub("<email>", s)
        s = SID.sub("<account-id>", s)
        s = GUID.sub("<guid>", s)
        s = IPV4.sub("<ip>", s)
        s = WIN_HOME.sub(r"\1<user>", s)
        s = NIX_HOME.sub(r"\1<user>", s)
        for p in pats:
            s = p.sub("<name>", s)
        return s[:2000]

    def walk(v: Any) -> Any:
        if isinstance(v, dict):
            return {k: walk(x) for k, x in v.items() if k not in DROP}
        if isinstance(v, list):
            return [walk(x) for x in v[:50]]
        if isinstance(v, str):
            return text(v)
        return v
    return walk


def build(inc: Incident, version: str, note: str = "") -> dict:
    scrub = _scrubber(_names(inc))
    alerting = [e for e in inc.events if e.severity.rank >= Severity.low.rank] or list(inc.events)
    alerting.sort(key=lambda e: e.severity.rank, reverse=True)
    v = inc.verdict
    return {
        "kind": "warden_false_alarm",
        "warden_version": version,
        "rule": rule_of(inc),
        "title": scrub(v.title) if v else "",
        "severity": v.severity.value if v else "",
        "mitre": sorted({m.technique_id for m in inc.mitre}),
        "evidence": scrub(list(v.evidence)) if v else [],
        "note": scrub(str(note or "")[:1000]),
        "events": [{"source_type": e.source_type, "action": e.action, "severity": e.severity.value,
                    "tags": e.tags, "raw": scrub(e.raw if isinstance(e.raw, dict) else {})}
                   for e in alerting[:MAX_EVENTS]],
        "events_total": len(inc.events),
    }


def noisy_rules(incidents: list[Incident], top: int = 6) -> list[dict]:
    """Which rules raised the most incidents, and how many of those turned out to be nothing."""
    rows: dict[str, dict] = {}
    for inc in incidents:
        r = rows.setdefault(rule_of(inc), {"rule": rule_of(inc), "title": inc.verdict.title if inc.verdict else "",
                                           "incidents": 0, "false_alarms": 0, "closed_by_warden": 0})
        r["incidents"] += 1
        r["false_alarms"] += inc.user_feedback == "false_positive"
        r["closed_by_warden"] += inc.status == "auto_closed"
    out = sorted(rows.values(), key=lambda r: (r["false_alarms"], r["incidents"]), reverse=True)
    return out[:top]
