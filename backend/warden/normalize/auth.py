"""Application authentication logs -> UnifiedEvent.

Accepted record shape (JSON, one per event)::

    {"ts": "2026-11-18T09:42:01Z", "event": "login_failure", "user": "dev@acme.io",
     "ip": "185.220.101.41", "user_agent": "...", "app": "acme-web", "mfa": false}

``event`` is one of: login_success, login_failure, mfa_success, mfa_failure,
password_reset, account_locked, token_issued, logout.
"""
from __future__ import annotations

from typing import Any, Iterable

from ..schema import Actor, ActorType, Outcome, Severity, UnifiedEvent
from ._util import as_records, parse_ts, stable_id

MAP: dict[str, tuple[str, Outcome, Severity, list[str]]] = {
    "login_success": ("app:Login", Outcome.success, Severity.info, ["auth", "auth_success"]),
    "login_failure": ("app:Login", Outcome.failure, Severity.low, ["auth", "auth_failure"]),
    "mfa_success": ("app:MfaChallenge", Outcome.success, Severity.info, ["auth", "mfa"]),
    "mfa_failure": ("app:MfaChallenge", Outcome.failure, Severity.low, ["auth", "auth_failure", "mfa"]),
    "password_reset": ("app:PasswordReset", Outcome.success, Severity.low, ["auth", "credential_change"]),
    "account_locked": ("app:AccountLocked", Outcome.success, Severity.medium, ["auth", "lockout"]),
    "token_issued": ("app:TokenIssued", Outcome.success, Severity.info, ["auth"]),
    "logout": ("app:Logout", Outcome.success, Severity.info, ["auth"]),
}


def _one(rec: dict) -> UnifiedEvent:
    ev = rec.get("event", "unknown")
    action, outcome, severity, tags = MAP.get(ev, (f"app:{ev}", Outcome.unknown, Severity.info, ["auth"]))
    tags = list(tags)
    if ev == "login_success" and rec.get("mfa") is False:
        tags.append("no_mfa")
    app = rec.get("app", "app")
    return UnifiedEvent(
        id=rec.get("id") or stable_id("auth", rec),
        timestamp=parse_ts(rec["ts"]),
        source=f"app:{app}",
        source_type="auth",
        actor=Actor(
            type=ActorType.user if rec.get("user") else ActorType.ip,
            name=rec.get("user"),
            ip=rec.get("ip"),
            user_agent=rec.get("user_agent"),
        ),
        action=action,
        resource=f"app:{app}",
        outcome=outcome,
        severity=severity,
        tags=tags,
        raw=rec,
    )


def normalize(payload: Any) -> Iterable[UnifiedEvent]:
    for rec in as_records(payload, "events"):
        yield _one(rec)
