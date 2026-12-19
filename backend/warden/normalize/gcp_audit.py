"""GCP Cloud Audit Logs -> UnifiedEvent."""
from __future__ import annotations

from typing import Any, Iterable

from ..schema import Actor, ActorType, Outcome, Severity, UnifiedEvent
from ._util import as_records, parse_ts, stable_id

SENSITIVE: dict[str, tuple[Severity, list[str]]] = {
    "SetIamPolicy": (Severity.medium, ["privilege_escalation"]),
    "CreateServiceAccountKey": (Severity.medium, ["persistence", "credential_created"]),
    "DeleteSink": (Severity.high, ["defense_evasion", "logging_disabled"]),
    "UpdateSink": (Severity.medium, ["defense_evasion"]),
    "storage.buckets.setIamPolicy": (Severity.medium, ["data_exposure"]),
    "storage.objects.get": (Severity.low, ["data_access"]),
    "storage.buckets.list": (Severity.low, ["discovery"]),
    "compute.firewalls.insert": (Severity.low, ["network_change"]),
    "compute.instances.delete": (Severity.medium, ["impact"]),
    "AccessSecretVersion": (Severity.medium, ["credential_access"]),
}


def _short(method: str) -> str:
    # "google.iam.admin.v1.CreateServiceAccountKey" -> "CreateServiceAccountKey"
    # "v1.compute.firewalls.insert" -> "compute.firewalls.insert"
    if method.startswith("v1.") or method.startswith("beta."):
        return method.split(".", 1)[1]
    if method.startswith("storage."):
        return method
    return method.rsplit(".", 1)[-1]


def _one(rec: dict) -> UnifiedEvent:
    pp = rec.get("protoPayload") or {}
    method = pp.get("methodName", "unknown")
    short = _short(method)
    severity, tags = SENSITIVE.get(short, (Severity.info, []))
    tags = list(tags)

    status = pp.get("status") or {}
    code = status.get("code", 0)
    if code in (0, None):
        outcome = Outcome.success
    elif code == 7:  # PERMISSION_DENIED
        outcome = Outcome.denied
        tags.append("access_denied")
        if severity.rank < Severity.low.rank:
            severity = Severity.low
    elif code == 16:  # UNAUTHENTICATED
        outcome = Outcome.failure
        tags.append("auth_failure")
    else:
        outcome = Outcome.failure

    if short == "SetIamPolicy" and "roles/owner" in str(pp.get("request") or pp.get("serviceData") or ""):
        tags.append("admin_granted")
        severity = Severity.high
    if "allUsers" in str(pp.get("request") or ""):
        tags.append("open_to_world")
        severity = Severity.high

    auth = pp.get("authenticationInfo") or {}
    email = auth.get("principalEmail")
    meta = pp.get("requestMetadata") or {}
    a_type = ActorType.service if email and email.endswith("gserviceaccount.com") else (
        ActorType.user if email else ActorType.unknown
    )
    project = ((rec.get("resource") or {}).get("labels") or {}).get("project_id", "unknown")
    return UnifiedEvent(
        id=rec.get("insertId") or stable_id("gcp", rec),
        timestamp=parse_ts(rec.get("timestamp") or rec.get("receiveTimestamp")),
        source=f"gcp:{project}",
        source_type="gcp_audit",
        actor=Actor(type=a_type, name=email, ip=meta.get("callerIp"), user_agent=meta.get("callerSuppliedUserAgent")),
        action=f"gcp:{short}",
        resource=pp.get("resourceName"),
        outcome=outcome,
        severity=severity,
        tags=tags,
        raw=rec,
    )


def normalize(payload: Any) -> Iterable[UnifiedEvent]:
    for rec in as_records(payload, "entries"):
        yield _one(rec)
