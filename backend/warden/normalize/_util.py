from __future__ import annotations

import hashlib
import json
import re
from datetime import datetime, timezone
from typing import Any


def parse_ts(value: Any) -> datetime:
    """Parse ISO-8601 strings (with Z or offset) or epoch seconds into aware UTC."""
    if isinstance(value, datetime):
        dt = value
    elif isinstance(value, (int, float)):
        dt = datetime.fromtimestamp(float(value), tz=timezone.utc)
    elif isinstance(value, str):
        s = value.strip()
        if s.isdigit():
            dt = datetime.fromtimestamp(int(s), tz=timezone.utc)
        else:
            if s.endswith("Z"):
                s = s[:-1] + "+00:00"
            # Windows writes 7 fractional digits and Wazuh "+0000"; older Pythons accept neither.
            s = re.sub(r"(\.\d{6})\d+", r"\1", s)
            s = re.sub(r"([+-]\d{2})(\d{2})$", r"\1:\2", s)
            dt = datetime.fromisoformat(s)
    else:
        raise ValueError(f"Unparseable timestamp: {value!r}")
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


def stable_id(prefix: str, record: Any) -> str:
    digest = hashlib.sha256(json.dumps(record, sort_keys=True, default=str).encode()).hexdigest()
    return f"{prefix}-{digest[:16]}"


def as_records(payload: Any, wrapper_key: str | None = None) -> list[dict]:
    if payload is None:
        return []
    if isinstance(payload, dict):
        if wrapper_key and wrapper_key in payload and isinstance(payload[wrapper_key], list):
            return payload[wrapper_key]
        return [payload]
    if isinstance(payload, list):
        return payload
    raise ValueError("Payload must be a JSON object or array")
