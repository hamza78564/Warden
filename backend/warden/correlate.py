"""Behavioural detectors + alert deduplication and correlation (spec 3.2).

Two stages:

1. **Deterministic grouping.** Events are grouped by their primary entity
   (public source IP, else the actor) inside a sliding time window. Blocked
   probes from known-benign networks (search crawlers, research scanners) are
   folded into one group. This is cheap and explains itself.
2. **LLM-assisted merging.** Candidate groups that share an entity (user,
   access key, resource) are offered to a *merge advisor*. With an LLM
   configured, the advisor is the model (``llm.LLMMergeAdvisor``); otherwise a
   rule says: merge when one group is a successful login from the internet and
   the other is activity by that same identity.

Only groups containing at least one *alert* (severity >= low) become incidents;
info-level events in the same group are kept as context.
"""
from __future__ import annotations

import hashlib
from collections import defaultdict
from dataclasses import dataclass, field
from datetime import timedelta
from typing import Callable, Optional, Protocol

from .enrich import is_public_ip
from .schema import DIRECT_HOST_SOURCES, HOST_SOURCES, Outcome, Severity, UnifiedEvent

WINDOW = timedelta(hours=2)
QUIET = timedelta(hours=1)   # a computer's story ends after an hour with nothing worth a look in it
WINDOWS_HOST_WINDOW = timedelta(minutes=30)  # one computer's activity: unrelated events an hour apart are separate stories
AUTH_ACTIONS = {"ConsoleLogin", "app:Login", "win:Logon", "host:Logon", "email:Login"}
# Any successful step of a sign-in flow counts for location/device baselines.
SIGNIN_STEPS = AUTH_ACTIONS | {"app:MfaChallenge"}


def is_alert(e: UnifiedEvent) -> bool:
    return e.severity.rank >= Severity.low.rank


# --------------------------------------------------------------------------- detectors
def detect(events: list[UnifiedEvent], history: Optional[list[UnifiedEvent]] = None,
           country_of: Optional[Callable[[str], Optional[str]]] = None) -> list[UnifiedEvent]:
    """Add behavioural tags in place (events must be time-sorted).

    * ``new_location`` — successful sign-in from an IP (or country) this
      identity has never used before, given it has prior history.
    * ``new_device``   — same, for the user agent.
    * ``brute_force``  — 10+ failed sign-ins from one IP within 15 minutes.
    * ``success_after_failures`` — a successful sign-in from an IP that was
      just brute forcing.
    """
    seen_ips: dict[str, set[str]] = defaultdict(set)
    seen_countries: dict[str, set[str]] = defaultdict(set)
    seen_uas: dict[str, set[str]] = defaultdict(set)
    known = set()

    def remember(e: UnifiedEvent) -> None:
        if e.actor.name and e.outcome is Outcome.success:
            known.add(e.actor.name)
            if e.actor.ip:
                seen_ips[e.actor.name].add(e.actor.ip)
                if country_of:
                    c = country_of(e.actor.ip)
                    if c:
                        seen_countries[e.actor.name].add(c)
            if e.actor.user_agent:
                seen_uas[e.actor.name].add(e.actor.user_agent)

    for e in history or []:
        remember(e)

    fails: dict[str, list] = defaultdict(list)
    seen_services: set[tuple] = set()
    for e in history or []:
        if "service_installed" in e.tags:
            seen_services.add((e.source, e.resource, str((e.raw.get("data") or {}).get("ImagePath", "")).lower()))
    for e in events:
        if "service_installed" in e.tags:
            k = (e.source, e.resource, str((e.raw.get("data") or {}).get("ImagePath", "")).lower())
            if k in seen_services and "suspicious_path" not in e.tags:
                e.tags.append("seen_before")
                e.severity = Severity.info  # re-install of something already known (e.g. anti-cheat on game start)
            seen_services.add(k)
        name, ip = e.actor.name, e.actor.ip
        # Failures are counted per source IP, or per account when there is no IP
        # (e.g. wrong passwords typed at a Windows lock screen).
        fkey = ip or (f"user:{name}" if name else None)
        if e.action in AUTH_ACTIONS and e.outcome is Outcome.failure and fkey:
            q = fails[fkey]
            q.append(e.timestamp)
            while q and e.timestamp - q[0] > timedelta(minutes=15):
                q.pop(0)
            if len(q) >= 10 and "brute_force" not in e.tags:
                e.tags.append("brute_force")
        if e.action in SIGNIN_STEPS and e.outcome is Outcome.success and name:
            # only misses from the last 15 minutes count (old ones from yesterday are not "before this sign-in")
            nfail = sum(1 for t in fails.get(fkey, []) if timedelta(0) <= e.timestamp - t <= timedelta(minutes=15)) \
                if (e.action in AUTH_ACTIONS and fkey) else 0
            if nfail >= 10:
                e.tags.append("success_after_failures")
                e.severity = Severity.high
            elif nfail >= 5 and fkey.startswith("user:"):
                # No IP to judge by (lock screen / local sign-in): 5-9 misses then success is worth a look,
                # but a person fumbling their own password does the same, so it is not "high" on its own.
                e.tags.append("repeated_failures")
                if e.severity.rank < Severity.medium.rank:
                    e.severity = Severity.medium
            if name in known:
                new_ip = bool(ip) and is_public_ip(ip) and ip not in seen_ips[name]
                country = country_of(ip) if (country_of and new_ip) else None
                # New place = a public IP never used before whose country is new
                # for this identity (or unknown). Same-country IP changes (ISP
                # rotation) are not flagged.
                if new_ip and (country is None or country not in seen_countries[name]):
                    e.tags.append("new_location")
                    if e.severity.rank < Severity.low.rank:
                        e.severity = Severity.low
                if e.actor.user_agent and seen_uas[name] and e.actor.user_agent not in seen_uas[name]:
                    e.tags.append("new_device")
        remember(e)
    return events


# --------------------------------------------------------------------------- grouping
def _significant(e: UnifiedEvent) -> bool:
    """Worth a look on its own. Warden's own tasks going and coming back (an update) do not keep a story open."""
    return is_alert(e) and not {"warden_tampered", "warden_task"} & set(e.tags)


@dataclass
class Group:
    key: str
    events: list[UnifiedEvent] = field(default_factory=list)

    @property
    def start(self):
        return self.events[0].timestamp

    @property
    def end(self):
        return self.events[-1].timestamp

    @property
    def alerts(self) -> list[UnifiedEvent]:
        return [e for e in self.events if is_alert(e)]

    def identities(self) -> set[str]:
        out = set()
        for e in self.events:
            if e.actor.name:
                out.add(f"actor:{e.actor.name}")
            if e.actor.access_key_id:
                out.add(f"key:{e.actor.access_key_id}")
            if e.source_type in HOST_SOURCES:
                out.add(f"host:{e.source.split(':', 1)[-1]}")
        return out

    def summary(self) -> str:
        actions: dict[str, int] = defaultdict(int)
        for e in self.events:
            actions[f"{e.action}/{e.outcome.value}"] += 1
        top = ", ".join(f"{k} x{v}" for k, v in sorted(actions.items(), key=lambda kv: -kv[1])[:8])
        return (f"key={self.key} window={self.start.isoformat()}..{self.end.isoformat()} "
                f"identities={sorted(self.identities())} actions=[{top}]")

    @property
    def id(self) -> str:
        h = hashlib.sha256(f"{self.key}|{self.start.isoformat()}".encode()).hexdigest()[:10]
        return f"inc-{h}"


class MergeAdvisor(Protocol):
    def should_merge(self, a: Group, b: Group) -> bool: ...


class RuleMergeAdvisor:
    """Merge an internet sign-in group with follow-on activity by the same identity."""

    def should_merge(self, a: Group, b: Group) -> bool:
        shared = {i for i in a.identities() & b.identities()}
        if not shared:
            return False

        def internet_login(g: Group) -> bool:
            return any(e.action in AUTH_ACTIONS and e.outcome is Outcome.success and e.actor.ip
                       and is_public_ip(e.actor.ip) for e in g.events)

        def compromised(g: Group) -> bool:
            return any("success_after_failures" in e.tags for e in g.events)

        def suspect(g: Group) -> bool:
            return any("repeated_failures" in e.tags for e in g.events)

        def serious(g: Group) -> bool:  # new admin, new account, odd service, cleared log ...
            return any((e.severity.rank >= Severity.high.rank and _significant(e)) or "credential_created" in e.tags
                       for e in g.events)

        if any(i.startswith("host:") for i in shared) and (compromised(a) or compromised(b)):
            return True  # anything on a computer right after it was broken into belongs to that story
        if any(i.startswith("host:") for i in shared) and ((suspect(a) and serious(b)) or (suspect(b) and serious(a))):
            return True  # several wrong passwords, a sign-in, then serious changes on the same computer
        def malware(g: Group) -> bool:
            return any("malware" in e.tags for e in g.events)

        if any(i.startswith("host:") for i in shared) and ((malware(a) and serious(b)) or (malware(b) and serious(a))):
            return True  # an antivirus finding plus serious changes on the same computer is one story
        if not any(i.startswith(("actor:", "key:")) for i in shared):
            return False
        return internet_login(a) or internet_login(b)


def _primary_key(e: UnifiedEvent, org_of: Optional[Callable[[str], Optional[str]]]) -> str:
    ip = e.actor.ip
    if "blocked_probe" in e.tags and ip:
        org = org_of(ip) if org_of else None
        return "probe:known-benign" if org else f"probe:{ip}"
    if ip and is_public_ip(ip):
        return f"ip:{ip}"
    if "malware" in e.tags:
        return f"malware:{e.source}"   # an antivirus finding is its own story, not part of whatever the user did before
    if "service_installed" in e.tags and not e.actor.name:
        return f"service:{e.source}:{e.resource}"
    if e.actor.name:
        return f"actor:{e.actor.name}"
    return f"src:{e.source}"


def correlate(events: list[UnifiedEvent],
              org_of: Optional[Callable[[str], Optional[str]]] = None,
              advisor: Optional[MergeAdvisor] = None,
              window: timedelta = WINDOW) -> list[Group]:
    """Return groups (candidate incidents) that contain at least one alert."""
    advisor = advisor or RuleMergeAdvisor()
    open_groups: dict[str, Group] = {}
    groups: list[Group] = []
    for e in sorted(events, key=lambda x: x.timestamp):
        k = _primary_key(e, org_of)
        g = open_groups.get(k)
        host = e.source_type in DIRECT_HOST_SOURCES
        gap = min(window, WINDOWS_HOST_WINDOW) if host else window
        last = max((x.timestamp for x in g.events if _significant(x)), default=None) if (g and host) else None
        # On one computer a story closes after an hour without anything worth a look, even if small events
        # (updates, Warden reinstalls) keep coming: what happens later is a new story, not "more of the same".
        if g is None or e.timestamp - g.end > gap or (last is not None and e.timestamp - last > QUIET):
            g = Group(key=k)
            open_groups[k] = g
            groups.append(g)
        g.events.append(e)

    # Attach identity-only context (e.g. API calls signed with the session the
    # attacker just obtained, made from an AWS-internal address) to the IP group.
    candidates = [g for g in groups if g.alerts or g.key.startswith("ip:")]
    merged = True
    while merged:
        merged = False
        for i, a in enumerate(candidates):
            for b in candidates[i + 1:]:
                w = (min(window, WINDOWS_HOST_WINDOW)
                     if all(e.source_type in DIRECT_HOST_SOURCES for e in a.events + b.events) else window)
                overlap = a.start - w <= b.end and b.start - w <= a.end
                if overlap and advisor.should_merge(a, b):
                    a.events = sorted(a.events + b.events, key=lambda x: x.timestamp)
                    candidates.remove(b)
                    merged = True
                    break
            if merged:
                break
    return [g for g in candidates if g.alerts]
