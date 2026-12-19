"""AWS CloudTrail -> UnifiedEvent."""
from __future__ import annotations

from typing import Any, Iterable

from ..schema import Actor, ActorType, Outcome, Severity, UnifiedEvent
from ._util import as_records, parse_ts, stable_id

# Actions that matter for security, with a base severity and detection tags.
SENSITIVE: dict[str, tuple[Severity, list[str]]] = {
    "StopLogging": (Severity.high, ["defense_evasion", "logging_disabled"]),
    "DeleteTrail": (Severity.high, ["defense_evasion", "logging_disabled"]),
    "UpdateTrail": (Severity.medium, ["defense_evasion"]),
    "PutBucketPolicy": (Severity.medium, ["data_exposure"]),
    "PutBucketAcl": (Severity.medium, ["data_exposure"]),
    "DeleteBucket": (Severity.high, ["impact"]),
    "CreateAccessKey": (Severity.medium, ["persistence", "credential_created"]),
    "CreateUser": (Severity.medium, ["persistence"]),
    "CreateLoginProfile": (Severity.medium, ["persistence"]),
    "AttachUserPolicy": (Severity.medium, ["privilege_escalation"]),
    "PutUserPolicy": (Severity.medium, ["privilege_escalation"]),
    "AttachRolePolicy": (Severity.medium, ["privilege_escalation"]),
    "AuthorizeSecurityGroupIngress": (Severity.low, ["network_change"]),
    "ModifyInstanceAttribute": (Severity.low, ["infra_change"]),
    "ListBuckets": (Severity.low, ["discovery"]),
    "ListUsers": (Severity.low, ["discovery"]),
    "GetCallerIdentity": (Severity.info, ["discovery"]),
    "DescribeInstances": (Severity.info, ["discovery"]),
    # Routine on their own; they become alerts when denied or when they appear
    # inside a suspicious incident (the triage stage weighs them in context).
    "GetObject": (Severity.info, ["data_access"]),
    "GetSecretValue": (Severity.info, ["credential_access"]),
    "ConsoleLogin": (Severity.info, ["auth"]),
}

DENIED_CODES = {"AccessDenied", "AccessDeniedException", "UnauthorizedOperation", "Client.UnauthorizedOperation"}


def _actor(rec: dict) -> Actor:
    ui = rec.get("userIdentity") or {}
    ui_type = ui.get("type", "")
    name = ui.get("userName")
    arn = ui.get("arn") or ""
    if not name and ":assumed-role/" in arn:
        # arn:aws:sts::ACCOUNT:assumed-role/ROLE_NAME/SESSION_NAME -> ROLE_NAME
        name = arn.split(":assumed-role/", 1)[1].split("/", 1)[0]
    elif not name and arn:
        name = arn.rsplit("/", 1)[-1]
    if not name:
        name = (ui.get("sessionContext", {}).get("sessionIssuer", {}) or {}).get("userName")
    if ui_type in ("IAMUser", "Root"):
        a_type = ActorType.user
        name = name or ("root" if ui_type == "Root" else None)
    elif ui_type in ("AssumedRole", "AWSService", "AWSAccount", "FederatedUser"):
        a_type = ActorType.service if ui_type != "FederatedUser" else ActorType.user
        name = name or ui.get("invokedBy") or ui.get("principalId")
    else:
        a_type = ActorType.unknown
    ip = rec.get("sourceIPAddress")
    if ip and not _looks_like_ip(ip):  # e.g. "ec2.amazonaws.com"
        name = name or ip
        ip = None
    return Actor(
        type=a_type,
        name=name,
        ip=ip,
        user_agent=rec.get("userAgent"),
        access_key_id=ui.get("accessKeyId"),
    )


def _looks_like_ip(s: str) -> bool:
    parts = s.split(".")
    if len(parts) == 4 and all(p.isdigit() for p in parts):
        return True
    return ":" in s and all(c in "0123456789abcdefABCDEF:" for c in s)


def _resource(rec: dict) -> str | None:
    rp = rec.get("requestParameters") or {}
    if isinstance(rp, dict):
        if "bucketName" in rp:
            key = rp.get("key")
            return f"s3://{rp['bucketName']}" + (f"/{key}" if key else "")
        for k in ("userName", "roleName", "groupId", "instanceId", "trailName", "name", "secretId", "accessKeyId"):
            if k in rp:
                return f"{k}:{rp[k]}"
        items = (rp.get("instancesSet") or {}).get("items") if isinstance(rp.get("instancesSet"), dict) else None
        if items:
            return f"instanceId:{items[0].get('instanceId')}"
    res = rec.get("resources")
    if isinstance(res, list) and res:
        return res[0].get("ARN") or res[0].get("arn")
    if rec.get("eventName") == "ConsoleLogin":
        return f"aws-console:{rec.get('recipientAccountId', '')}"
    return None


def _one(rec: dict) -> UnifiedEvent:
    name = rec.get("eventName", "Unknown")
    service = (rec.get("eventSource") or "").split(".")[0]
    action = name if name == "ConsoleLogin" else (f"{service}:{name}" if service else name)
    severity, tags = SENSITIVE.get(name, (Severity.info, []))
    tags = list(tags)

    error = rec.get("errorCode")
    outcome = Outcome.success
    if name == "ConsoleLogin":
        resp = (rec.get("responseElements") or {}).get("ConsoleLogin")
        mfa = (rec.get("additionalEventData") or {}).get("MFAUsed")
        if resp == "Failure" or error:
            outcome = Outcome.failure
            tags.append("auth_failure")
            severity = Severity.low
        else:
            tags.append("auth_success")
            if mfa == "No":
                tags.append("no_mfa")
    elif error:
        outcome = Outcome.denied if error in DENIED_CODES else Outcome.failure
        if outcome is Outcome.denied:
            tags.append("access_denied")
            if severity.rank < Severity.low.rank:
                severity = Severity.low

    # Exposure checks on request parameters
    rp = rec.get("requestParameters") or {}
    if name == "AuthorizeSecurityGroupIngress" and "0.0.0.0/0" in str(rp):
        tags.append("open_to_world")
        severity = Severity.medium
    if name in ("AttachUserPolicy", "AttachRolePolicy") and "AdministratorAccess" in str(rp):
        tags.append("admin_granted")
        severity = Severity.high
    if (rec.get("userIdentity") or {}).get("type") == "Root":
        tags.append("root_activity")
        if severity.rank < Severity.medium.rank:
            severity = Severity.medium

    account = rec.get("recipientAccountId") or (rec.get("userIdentity") or {}).get("accountId") or "unknown"
    return UnifiedEvent(
        id=rec.get("eventID") or stable_id("ct", rec),
        timestamp=parse_ts(rec["eventTime"]),
        source=f"aws:{account}",
        source_type="cloudtrail",
        actor=_actor(rec),
        action=action,
        resource=_resource(rec),
        outcome=outcome,
        severity=severity,
        tags=tags,
        raw=rec,
    )


def normalize(payload: Any) -> Iterable[UnifiedEvent]:
    for rec in as_records(payload, "Records"):
        yield _one(rec)
