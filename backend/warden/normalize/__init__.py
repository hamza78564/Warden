"""Normalization layer (spec 3.1): source-specific records -> UnifiedEvent.

Usage::

    events = normalize("cloudtrail", payload)

``payload`` may be a single record, a list of records, or the native wrapper of
the source (``{"Records": [...]}`` for CloudTrail, newline-delimited text for
VPC Flow Logs).
"""
from __future__ import annotations

from typing import Any, Callable, Iterable

from ..schema import UnifiedEvent
from . import auth, cloudtrail, gcp_audit, google_workspace, linux, microsoft365, vpc_flow, wazuh, windows

NORMALIZERS: dict[str, Callable[[Any], Iterable[UnifiedEvent]]] = {
    "cloudtrail": cloudtrail.normalize,
    "gcp_audit": gcp_audit.normalize,
    "auth": auth.normalize,
    "vpc_flow": vpc_flow.normalize,
    "windows": windows.normalize,
    "wazuh": wazuh.normalize,
    "linux": linux.normalize,
    "google_workspace": google_workspace.normalize,
    "microsoft365": microsoft365.normalize,
}


class UnknownSourceType(ValueError):
    pass


def normalize(source_type: str, payload: Any) -> list[UnifiedEvent]:
    try:
        fn = NORMALIZERS[source_type]
    except KeyError as exc:
        raise UnknownSourceType(
            f"Unknown source_type {source_type!r}; expected one of {sorted(NORMALIZERS)}"
        ) from exc
    events = list(fn(payload))
    events.sort(key=lambda e: e.timestamp)
    return events
