"""Unified data model (spec 3.1).

Every source-specific event is normalized into ``UnifiedEvent``. Everything
downstream (correlation, enrichment, triage, graph, reports) only ever sees
this schema, which is why the normalization layer decides the quality of the
whole system.
"""
from __future__ import annotations

from datetime import datetime
from enum import Enum
from typing import Any, Optional

from pydantic import BaseModel, Field


# Sources that describe one computer (as opposed to a cloud account or an app).
HOST_SOURCES = ("windows", "wazuh", "linux")
# Computers whose own logs we read directly: unrelated activity an hour apart is a separate story.
DIRECT_HOST_SOURCES = ("windows", "linux")
# Email / identity providers.
EMAIL_SOURCES = ("google_workspace", "microsoft365")


class Severity(str, Enum):
    critical = "critical"
    high = "high"
    medium = "medium"
    low = "low"
    false_positive = "false_positive"
    info = "info"

    @property
    def rank(self) -> int:
        return {
            "critical": 5,
            "high": 4,
            "medium": 3,
            "low": 2,
            "info": 1,
            "false_positive": 0,
        }[self.value]


class Outcome(str, Enum):
    success = "success"
    failure = "failure"
    denied = "denied"
    unknown = "unknown"


class ActorType(str, Enum):
    user = "user"
    service = "service"
    ip = "ip"
    unknown = "unknown"


class Actor(BaseModel):
    type: ActorType = ActorType.unknown
    name: Optional[str] = None          # user name / role / service account
    ip: Optional[str] = None            # source IP when known
    user_agent: Optional[str] = None
    access_key_id: Optional[str] = None


class UnifiedEvent(BaseModel):
    """The unified schema: id, timestamp, source, source_type, actor, action,
    resource, outcome, severity (+ raw for evidence)."""

    id: str
    timestamp: datetime
    source: str                 # e.g. "aws:123456789012", "gcp:my-project", "app:auth"
    source_type: str            # cloudtrail | gcp_audit | auth | vpc_flow
    actor: Actor
    action: str                 # normalized verb, e.g. "ConsoleLogin", "s3:GetObject"
    resource: Optional[str] = None
    outcome: Outcome = Outcome.unknown
    severity: Severity = Severity.info
    tags: list[str] = Field(default_factory=list)   # detection tags, e.g. "auth_failure"
    raw: dict[str, Any] = Field(default_factory=dict)


class Enrichment(BaseModel):
    indicator: str
    kind: str                       # ip | domain | hash
    reputation: Optional[int] = None  # 0 (clean) .. 100 (malicious)
    country: Optional[str] = None
    asn_org: Optional[str] = None
    known_benign: Optional[str] = None  # e.g. "Googlebot crawler"
    sources: list[str] = Field(default_factory=list)
    notes: list[str] = Field(default_factory=list)


class MitreMatch(BaseModel):
    technique_id: str
    name: str
    tactic: str
    score: float
    evidence: str


class Action(BaseModel):
    id: str
    kind: str                     # block_ip | disable_access_key | suspend_user | enable_mfa_guide | isolate_instance
    title: str                    # plain-language title
    explanation: str              # plain-language consequence
    target: str
    risk: str                     # safe | needs_approval | manual_only
    reversible: bool = True
    command: Optional[str] = None  # exact command for manual steps (shown with a copy button)
    fix: Optional[str] = None      # a fixed action the Windows collector can do itself ("Do it for me", see fixes.py)
    fix_param: str = ""
    status: str = "proposed"      # proposed | approved | executed | dry_run | failed | rejected
    result: Optional[str] = None


class Verdict(BaseModel):
    severity: Severity
    confidence: str               # high | medium | low
    title: str                    # one-line plain-language headline
    summary: str                  # 2–3 sentence plain-language story
    reasons: list[str]            # why, in plain language
    evidence: list[str]           # technical evidence the verdict relied on
    next_step: str
    engine: str                   # which model/engine produced it
    settled: bool = False         # a fully understood, harmless-or-explained pattern: the AI does not re-judge it


class Incident(BaseModel):
    id: str
    key: str                      # correlation key
    opened_at: datetime
    updated_at: datetime
    event_ids: list[str]
    alert_count: int
    actors: list[str]
    resources: list[str]
    indicators: list[str]
    events: list[UnifiedEvent] = Field(default_factory=list)
    enrichments: list[Enrichment] = Field(default_factory=list)
    mitre: list[MitreMatch] = Field(default_factory=list)
    verdict: Optional[Verdict] = None
    actions: list[Action] = Field(default_factory=list)
    graph: dict[str, Any] = Field(default_factory=dict)
    status: str = "open"          # open | watching | auto_closed | resolved
    detected_at: Optional[datetime] = None   # when Warden first raised it (MTTA starts here)
    acknowledged_at: Optional[datetime] = None
    user_feedback: Optional[str] = None   # "false_positive" | "confirmed"
