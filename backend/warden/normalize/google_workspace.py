"""Google Workspace login audit -> UnifiedEvent.

Input: activity items from the Admin SDK Reports API (applicationName=login), exactly as Google returns them::

    {"id": {"time": "2026-11-18T10:00:00.000Z", "uniqueQualifier": "-123", "applicationName": "login",
            "customerId": "C01abc"},
     "actor": {"email": "sara@company.com", "profileId": "..."},
     "ipAddress": "203.0.113.7",
     "events": [{"type": "login", "name": "login_failure",
                 "parameters": [{"name": "login_type", "value": "google_password"},
                                {"name": "login_challenge_method", "multiValue": ["password"]}]}]}

Kept: sign-ins (success / failure), Google's own warnings (suspicious sign-in, leaked password, hijacked account,
government-backed attack), two-step verification turned off, recovery details changed, password changes, and
mail forwarded outside the company. Everything else is ignored.
"""
from __future__ import annotations

from typing import Any, Iterable, Optional

from ..schema import Actor, ActorType, Outcome, Severity, UnifiedEvent
from ._util import as_records, parse_ts, stable_id

STRONG_CHALLENGES = ("google_prompt", "security_key", "passkey", "totp", "authenticator", "backup_code", "phone",
                     "sms", "voice", "idv", "internal_two_factor", "offline_otp")


def _params(ev: dict) -> dict:
    out = {}
    for p in ev.get("parameters") or []:
        name = p.get("name")
        if not name:
            continue
        for k in ("value", "boolValue", "intValue", "multiValue", "multiIntValue"):
            if k in p:
                out[name] = p[k]
                break
    return out


def _map(name: str, p: dict) -> Optional[dict]:
    methods = p.get("login_challenge_method") or []
    methods = [methods] if isinstance(methods, str) else list(methods)
    if name == "login_success":
        tags = ["auth", "auth_success", "email"]
        sev = Severity.info
        if methods and not any(any(s in m for s in STRONG_CHALLENGES) for m in methods):
            tags.append("no_mfa")
        if p.get("is_suspicious") in (True, "true"):
            tags += ["provider_flagged", "suspicious_signin"]
            sev = Severity.high
        return dict(action="email:Login", outcome=Outcome.success, severity=sev, tags=tags)
    if name == "login_failure":
        return dict(action="email:Login", outcome=Outcome.failure, severity=Severity.low,
                    tags=["auth", "auth_failure", "email"])
    if name in ("suspicious_login", "suspicious_login_less_secure_app", "suspicious_programmatic_login",
                "risky_sensitive_action_blocked"):
        return dict(action="email:SuspiciousSignIn", outcome=Outcome.denied, severity=Severity.high,
                    tags=["auth", "provider_flagged", "suspicious_signin"], affected=True)
    if name in ("account_disabled_password_leak", "account_disabled_hijacked", "user_signed_out_due_to_suspicious_session_cookie"):
        return dict(action="email:AccountCompromised", outcome=Outcome.success, severity=Severity.critical,
                    tags=["provider_flagged", "account_compromised"], affected=True)
    if name == "gov_attack_warning":
        return dict(action="email:AttackWarning", outcome=Outcome.success, severity=Severity.high,
                    tags=["provider_flagged", "targeted_attack"], affected=True)
    if name == "2sv_disable":
        return dict(action="email:MfaDisabled", outcome=Outcome.success, severity=Severity.medium,
                    tags=["defense_evasion", "mfa_disabled"])
    if name in ("recovery_email_edit", "recovery_phone_edit", "recovery_secret_qa_edit"):
        return dict(action="email:RecoveryChanged", outcome=Outcome.success, severity=Severity.low,
                    tags=["persistence", "recovery_changed"])
    if name == "password_edit":
        return dict(action="email:PasswordChanged", outcome=Outcome.success, severity=Severity.info,
                    tags=["password_changed"])
    if name == "email_forwarding_out_of_domain":
        return dict(action="email:ForwardingOutside", outcome=Outcome.success, severity=Severity.high,
                    tags=["exfiltration", "mail_forwarding"])
    return None


def normalize(payload: Any) -> Iterable[UnifiedEvent]:
    for item in as_records(payload, "items"):
        ident = item.get("id") or {}
        actor = (item.get("actor") or {}).get("email")
        ip = item.get("ipAddress") or None
        fixed = item.get("_event_index")          # set when re-reading one stored event (see raw below)
        for i, ev in enumerate(item.get("events") or []):
            n = fixed if fixed is not None else i
            p = _params(ev)
            m = _map(ev.get("name") or "", p)
            if not m:
                continue
            who = (p.get("affected_email_address") if m.get("affected") else None) or actor
            domain = (who or actor or "workspace").split("@")[-1]
            uq = ident.get("uniqueQualifier")
            rid = f"gws-{uq}-{n}" if uq else stable_id("gws", {"item": item, "n": n})
            target = None
            if m["action"] == "email:ForwardingOutside":
                target = next((str(v) for k, v in p.items() if "address" in k and k != "affected_email_address"), None)
            yield UnifiedEvent(
                id=rid, timestamp=parse_ts(ident.get("time")), source=f"google:{domain}", source_type="google_workspace",
                actor=Actor(type=ActorType.user if who else ActorType.ip, name=who, ip=ip),
                action=m["action"], resource=(f"mail:{target}" if target else f"account:{who}" if who else f"tenant:{domain}"),
                outcome=m["outcome"], severity=m["severity"], tags=list(m["tags"]),
                # the original record (this one event of it), so Warden can re-read it with newer rules later
                raw={**{k: v for k, v in item.items() if k != "events"}, "events": [ev], "_event_index": n},
            )
