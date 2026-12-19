"""Wazuh alerts -> UnifiedEvent.

Accepts the manager's ``alerts.json`` (one JSON alert per line), a JSON list of
alerts, or Wazuh indexer search hits (``{"hits": {"hits": [{"_source": ...}]}}``).

Windows alerts (``data.win``) are mapped with the same rules as the direct
Windows collector, so both paths give identical incidents. Other alerts are
mapped generically from the Wazuh rule: its level gives the severity, its
groups give the detection tags, and its MITRE ids are kept as ``mitre:`` tags.
"""
from __future__ import annotations

import json
from typing import Any, Iterable

from ..schema import Actor, ActorType, Outcome, Severity, UnifiedEvent
from ._util import parse_ts, stable_id
from .windows import is_noise, map_event

GROUP_TAGS = {
    "authentication_failed": ["auth", "auth_failure"],
    "authentication_failures": ["auth", "auth_failure", "brute_force"],
    "authentication_success": ["auth", "auth_success"],
    "invalid_login": ["auth", "auth_failure"],
    "brute_force": ["brute_force"],
    "adduser": ["persistence", "account_created"],
    "account_changed": ["privilege_change"],
    "rootcheck": ["integrity"],
    "syscheck": ["file_change"],
    "web": ["web"],
    "attack": ["attack"],
    "recon": ["discovery"],
    "vulnerability-detector": ["vulnerability"],
    "malware": ["malware"],
}
AUTH_GROUPS = {"authentication_failed", "authentication_success", "invalid_login", "authentication_failures"}


def _level_to_severity(level: int) -> Severity:
    if level >= 13:
        return Severity.critical
    if level >= 10:
        return Severity.high
    if level >= 7:
        return Severity.medium
    if level >= 4:
        return Severity.low
    return Severity.info


def _alerts(payload: Any) -> list[dict]:
    if isinstance(payload, str):
        out = []
        for line in payload.splitlines():
            line = line.strip()
            if line:
                try:
                    out.append(json.loads(line))
                except json.JSONDecodeError:
                    continue
        return out
    if isinstance(payload, dict):
        hits = (payload.get("hits") or {}).get("hits")
        if isinstance(hits, list):
            return [h.get("_source", h) for h in hits]
        return [payload]
    if isinstance(payload, list):
        return [a.get("_source", a) if isinstance(a, dict) else a for a in payload]
    raise ValueError("Wazuh payload must be alerts.json text, an alert, a list or indexer hits")


def _one(a: dict) -> UnifiedEvent | None:
    rule = a.get("rule") or {}
    agent = a.get("agent") or {}
    data = a.get("data") or {}
    computer = agent.get("name") or a.get("manager", {}).get("name") or "wazuh"
    ts = parse_ts(a.get("timestamp") or a.get("@timestamp"))
    rid = f"wazuh-{a['id']}" if a.get("id") else stable_id("wazuh", a)
    mitre_tags = [f"mitre:{t}" for t in ((rule.get("mitre") or {}).get("id") or [])]

    win = data.get("win")
    if isinstance(win, dict):
        try:
            eid = int((win.get("system") or {}).get("eventID"))
        except (TypeError, ValueError):
            eid = None
        ed = win.get("eventdata") or {}
        if eid is not None:
            if is_noise(eid, ed):
                return None
            ev = map_event(eid, ed, ts=ts, computer=computer, rec_id=rid, source_type="wazuh", raw=a)
            if ev:
                ev.source = f"wazuh:{computer}"
                ev.tags += [t for t in mitre_tags if t not in ev.tags]
                return ev

    groups = rule.get("groups") or []
    tags: list[str] = []
    for g in groups:
        tags += [t for t in GROUP_TAGS.get(g, []) if t not in tags]
    tags += mitre_tags
    level = int(rule.get("level") or 0)
    sev = _level_to_severity(level)
    if level < 3 and not tags:
        return None
    is_auth = bool(set(groups) & AUTH_GROUPS)
    failed = "auth_failure" in tags
    user = data.get("dstuser") or data.get("srcuser") or data.get("user")
    ip = data.get("srcip")
    return UnifiedEvent(
        id=rid, timestamp=ts, source=f"wazuh:{computer}", source_type="wazuh",
        actor=Actor(type=ActorType.user if user else (ActorType.ip if ip else ActorType.unknown), name=user, ip=ip),
        action="host:Logon" if is_auth else f"wazuh:{rule.get('id', 'alert')}",
        resource=f"host:{computer}",
        outcome=Outcome.failure if failed else Outcome.success,
        severity=sev, tags=tags,
        raw=a,  # kept unchanged so re-reading it later gives the same event id
    )


def normalize(payload: Any) -> Iterable[UnifiedEvent]:
    for a in _alerts(payload):
        if isinstance(a, dict):
            ev = _one(a)
            if ev:
                yield ev
