"""AWS VPC Flow Logs (default v2 format) -> UnifiedEvent.

Accepts either the raw space-separated text (one record per line, optional
header line) or a list of dicts with the v2 field names.

v2 fields: version account-id interface-id srcaddr dstaddr srcport dstport
protocol packets bytes start end action log-status
"""
from __future__ import annotations

from typing import Any, Iterable

from ..schema import Actor, ActorType, Outcome, Severity, UnifiedEvent
from ._util import parse_ts, stable_id

FIELDS = [
    "version", "account-id", "interface-id", "srcaddr", "dstaddr", "srcport", "dstport",
    "protocol", "packets", "bytes", "start", "end", "action", "log-status",
]
PROTO = {"6": "tcp", "17": "udp", "1": "icmp"}
# Ports where an inbound accepted connection from the internet deserves attention.
RISKY_PORTS = {"22": "ssh", "3389": "rdp", "5432": "postgres", "3306": "mysql", "6379": "redis", "9200": "elasticsearch", "27017": "mongodb"}


def _is_private(ip: str) -> bool:
    if ip.startswith("10.") or ip.startswith("192.168."):
        return True
    if ip.startswith("172."):
        try:
            return 16 <= int(ip.split(".")[1]) <= 31
        except (IndexError, ValueError):
            return False
    return False


def _records(payload: Any) -> list[dict]:
    if isinstance(payload, str):
        out = []
        for line in payload.splitlines():
            parts = line.split()
            if not parts or parts[0] == "version":
                continue
            if len(parts) < len(FIELDS):
                continue
            out.append(dict(zip(FIELDS, parts)))
        return out
    if isinstance(payload, dict):
        if "lines" in payload and isinstance(payload["lines"], str):
            return _records(payload["lines"])
        return [payload]
    if isinstance(payload, list):
        recs: list[dict] = []
        for item in payload:
            recs.extend(_records(item) if isinstance(item, str) else [item])
        return recs
    raise ValueError("VPC flow payload must be text, an object or an array")


def _one(rec: dict) -> UnifiedEvent | None:
    if rec.get("log-status") in ("NODATA", "SKIPDATA"):
        return None
    src, dst = rec["srcaddr"], rec["dstaddr"]
    dport = str(rec.get("dstport", ""))
    proto = PROTO.get(str(rec.get("protocol")), str(rec.get("protocol")))
    accepted = rec.get("action") == "ACCEPT"
    inbound_from_internet = not _is_private(src) and _is_private(dst)

    tags = ["network"]
    severity = Severity.info
    if inbound_from_internet:
        tags.append("inbound_internet")
        if not accepted:
            tags.append("blocked_probe")
            severity = Severity.low  # like GuardDuty Recon:PortProbe — an alert, usually noise
        elif dport in RISKY_PORTS:
            tags += ["exposed_service", RISKY_PORTS[dport]]
            severity = Severity.medium
    if not _is_private(dst) and _is_private(src) and int(rec.get("bytes", 0) or 0) > 500_000_000:
        tags.append("large_egress")
        severity = Severity.medium

    return UnifiedEvent(
        id=stable_id("vpc", rec),
        timestamp=parse_ts(rec["start"]),
        source=f"aws:{rec.get('account-id', 'unknown')}",
        source_type="vpc_flow",
        actor=Actor(type=ActorType.ip, ip=src),
        action=f"network:{proto}/{dport}",
        resource=f"{dst}:{dport}",
        outcome=Outcome.success if accepted else Outcome.denied,
        severity=severity,
        tags=tags,
        raw=rec,
    )


def normalize(payload: Any) -> Iterable[UnifiedEvent]:
    for rec in _records(payload):
        ev = _one(rec)
        if ev is not None:
            yield ev
