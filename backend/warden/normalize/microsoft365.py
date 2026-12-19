"""Microsoft 365 audit records -> UnifiedEvent.

Input: records from the Office 365 Management Activity API content blobs (Audit.AzureActiveDirectory and
Audit.Exchange), exactly as Microsoft returns them::

    {"CreationTime": "2026-11-18T10:00:00", "Id": "…", "Operation": "UserLoginFailed", "Workload": "AzureActiveDirectory",
     "UserId": "sara@company.com", "ActorIpAddress": "203.0.113.7", "ResultStatus": "Success",
     "LogonError": "InvalidUserNameOrPassword", "ErrorNumber": "50126",
     "ExtendedProperties": [{"Name": "UserAgent", "Value": "…"}]}

Note from Microsoft's schema: for sign-in records, ResultStatus "Succeeded" only means the request went through;
LogonError says whether the sign-in itself failed. ClientIP is empty for these records; ActorIpAddress has it.

Kept: sign-ins, account lockouts, MFA denials (push fatigue), new users, admin-role grants, MFA turned off,
and mailbox forwarding / inbox rules that forward or hide mail. Everything else is ignored.
"""
from __future__ import annotations

from typing import Any, Iterable, Optional

from ..schema import Actor, ActorType, Outcome, Severity, UnifiedEvent
from ._util import as_records, parse_ts, stable_id

# Entra error numbers (AADSTS…) that mean "wrong user name or password" / "account locked" / "MFA denied".
BAD_PASSWORD = {"50126", "50034", "50055", "50056"}
LOCKED = {"50053"}
MFA_DENIED = {"500121"}
# The first leg of every normal MFA sign-in is logged as a "failure" that only asks for the second factor: not a wrong password.
MFA_INTERRUPT = {"50074", "50076", "50079", "50072"}
ADMIN_ROLE_WORDS = ("admin", "administrator")
FORWARD_PARAMS = ("ForwardTo", "ForwardAsAttachmentTo", "RedirectTo", "ForwardingSmtpAddress", "ForwardingAddress")


def _kv(items) -> dict:
    out = {}
    for x in items or []:
        if isinstance(x, dict) and x.get("Name"):
            out[str(x["Name"])] = x.get("Value") if "Value" in x else x.get("NewValue")
    return out


def _ip(v: Optional[str]) -> Optional[str]:
    if not v:
        return None
    v = str(v).strip()
    if v.startswith("[") and "]" in v:          # [2001:db8::1]:443
        return v[1:v.index("]")]
    if v.count(":") == 1:                         # 203.0.113.7:51234
        v = v.split(":")[0]
    return v or None


def _map(r: dict) -> Optional[dict]:
    op = r.get("Operation") or ""
    wl = r.get("Workload") or ""
    err = str(r.get("ErrorNumber") or "").strip()
    logon_error = (r.get("LogonError") or "").strip()
    if op in ("UserLoggedIn", "UserLoginFailed"):
        failed = op == "UserLoginFailed" or bool(logon_error)
        if not failed:
            return dict(action="email:Login", outcome=Outcome.success, severity=Severity.info, tags=["auth", "auth_success", "email"])
        if err in LOCKED or "locked" in logon_error.lower():
            return dict(action="email:AccountLocked", outcome=Outcome.failure, severity=Severity.medium, tags=["auth", "lockout"])
        if err in MFA_DENIED:
            return dict(action="email:MfaDenied", outcome=Outcome.failure, severity=Severity.low, tags=["auth", "mfa_denied"])
        if err in MFA_INTERRUPT or "StrongAuth" in logon_error:
            return None                           # normal second-factor step, not a failure
        if err in BAD_PASSWORD or logon_error in ("InvalidUserNameOrPassword", "UserAccountNotFound", "InvalidPassword"):
            return dict(action="email:Login", outcome=Outcome.failure, severity=Severity.low, tags=["auth", "auth_failure", "email"])
        return None                               # blocked by policy, expired session, ...: context only
    if wl == "AzureActiveDirectory":
        if op == "Add member to role.":
            role = str(_kv(r.get("ModifiedProperties")).get("Role.DisplayName") or r.get("ObjectId") or "")
            admin = any(w in role.lower() for w in ADMIN_ROLE_WORDS) or not role
            return dict(action="email:AdminRoleAdded", outcome=Outcome.success,
                        severity=Severity.high if admin else Severity.low,
                        tags=["privilege_escalation", "admin_granted"] if admin else ["privilege_change"], role=role)
        if op == "Add user.":
            return dict(action="email:CreateUser", outcome=Outcome.success, severity=Severity.medium,
                        tags=["persistence", "account_created"])
        if op == "Disable Strong Authentication.":
            return dict(action="email:MfaDisabled", outcome=Outcome.success, severity=Severity.medium,
                        tags=["defense_evasion", "mfa_disabled"])
        return None
    if wl == "Exchange" and op in ("New-InboxRule", "Set-InboxRule", "Set-Mailbox", "UpdateInboxRules"):
        p = _kv(r.get("Parameters"))
        fwd = next((str(p[k]) for k in FORWARD_PARAMS if p.get(k)), None)
        if fwd and fwd.lower().startswith("smtp:"):
            fwd = fwd[5:]
        hides = str(p.get("DeleteMessage", "")).lower() == "true" or str(p.get("MoveToFolder", "")).lower() in ("rss subscriptions", "rss feeds", "conversation history", "archive")
        if fwd:
            return dict(action="email:ForwardingRule", outcome=Outcome.success, severity=Severity.high,
                        tags=["exfiltration", "mail_forwarding"], target=fwd)
        if hides and op != "Set-Mailbox":
            return dict(action="email:HidingRule", outcome=Outcome.success, severity=Severity.medium,
                        tags=["defense_evasion", "mail_hiding_rule"])
    return None


def normalize(payload: Any) -> Iterable[UnifiedEvent]:
    for r in as_records(payload, "records"):
        m = _map(r)
        if not m:
            continue
        who = r.get("UserId") or None
        tenant = (who or "").split("@")[-1] if who and "@" in who else (r.get("OrganizationId") or "m365")
        ip = _ip(r.get("ActorIpAddress") or r.get("ClientIP") or r.get("ClientIPAddress"))
        ext = _kv(r.get("ExtendedProperties"))
        rid = f"m365-{r['Id']}" if r.get("Id") else stable_id("m365", r)
        resource = (f"mail:{m['target']}" if m.get("target") else f"role:{m['role']}" if m.get("role")
                    else f"user:{r.get('ObjectId')}" if m["action"] == "email:CreateUser" and r.get("ObjectId")
                    else f"account:{who}" if who else f"tenant:{tenant}")
        raw = dict(r)          # the original record, so Warden can re-read it with newer rules later
        if m["action"] == "email:AdminRoleAdded":
            target = next((t.get("ID") for t in (r.get("Target") or []) if isinstance(t, dict) and "@" in str(t.get("ID", ""))), None)
            raw["member"] = target or r.get("ObjectId")
        yield UnifiedEvent(
            id=rid, timestamp=parse_ts(r.get("CreationTime")), source=f"microsoft:{tenant}", source_type="microsoft365",
            actor=Actor(type=ActorType.user if who else ActorType.ip, name=who, ip=ip, user_agent=ext.get("UserAgent")),
            action=m["action"], resource=resource, outcome=m["outcome"], severity=m["severity"], tags=list(m["tags"]), raw=raw,
        )
