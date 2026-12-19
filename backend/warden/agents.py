"""Multi-agent orchestration (spec 4.4).

Agents, each with one job, run in a fixed, auditable order:

  Collector        -> behavioural detectors, IOC extraction, grouping into incidents
  Enrichment       -> threat-intel context for every indicator
  MITRE            -> map activity to ATT&CK techniques (rules + RAG retrieval)
  Analyst          -> explainable verdict (LLM + RAG, or offline rules)
  Graph            -> attack path and blast radius
  Playbook         -> concrete response steps with risk levels
  IOC Correlation  -> links incidents that share infrastructure or identities
  Orchestrator     -> runs the agents, applies policy (auto-close noise, keep a
                      human in the loop for anything risky) and records a trace
                      of every step for transparency.

The orchestrator is plain Python so it has no framework dependency; each agent
has the ``run(ctx)`` shape of a LangGraph node, so the same agents can be wired
into a LangGraph ``StateGraph`` if you want tool-calling ReAct loops later.
"""
from __future__ import annotations

import ipaddress
import os
import re
import time
from collections import Counter, defaultdict
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from typing import Optional

from . import playbooks
from .correlate import Group, RuleMergeAdvisor, correlate, detect, is_alert
from .enrich import Enricher, is_public_ip
from .graph import build_graph
from .llm import LLM, LLMMergeAdvisor
from .normalize.win_commands import ALL_RULES as COMMAND_RULES
from .rag import KnowledgeBase
from .schema import Incident, MitreMatch, Severity, UnifiedEvent, HOST_SOURCES
from .triage import triage

# tag / action -> technique id. Precise rules first; RAG supplies the
# description and a similarity score for transparency.
MITRE_RULES: list[tuple[str, str]] = [
    ("account_created", "T1136.001"),
    ("scheduled_task", "T1053.005"),
    ("defender_off", "T1562.001"),
    ("defender_exclusion", "T1562.001"),
    ("defender_tamper", "T1562.001"),
    ("warden_tampered", "T1562.001"),
    ("ransomware_signs", "T1486"),
    ("ransomware_prep", "T1490"),
    *[(f"cmd_{r.key}", r.technique) for r in COMMAND_RULES],
    ("malware", "T1204.002"),
    ("suspicious_script", "T1059.001"),
    ("service_installed", "T1543.003"),
    ("action:win:AuditLogCleared", "T1070.001"),
    ("action:win:AddToGroup", "T1098"),
    ("action:linux:AddToGroup", "T1098"),
    ("action:linux:LogsCleared", "T1070.002"),
    ("action:linux:RiskyCommand", "T1059.004"),
    ("ssh", "T1021.004"),
    ("mail_forwarding", "T1114.003"),
    ("mfa_disabled", "T1556.006"),
    ("mail_hiding_rule", "T1564.008"),
    ("mfa_denied", "T1621"),
    ("account_compromised", "T1078"),
    ("suspicious_signin", "T1078.004"),
    ("remote_desktop", "T1021.001"),
    ("powershell", "T1059.001"),
    ("brute_force", "T1110"),
    ("success_after_failures", "T1078.004"),
    ("new_location+no_mfa", "T1078.004"),
    ("action:s3:ListBuckets", "T1619"),
    ("action:iam:ListUsers", "T1087.004"),
    ("action:sts:GetCallerIdentity", "T1580"),
    ("action:ec2:DescribeInstances", "T1580"),
    ("data_access", "T1530"),
    ("credential_created", "T1098.001"),
    ("admin_granted", "T1098.003"),
    ("action:iam:CreateUser", "T1136.003"),
    ("logging_disabled", "T1562.008"),
    ("credential_access", "T1552.005"),
    ("blocked_probe", "T1046"),
    ("open_to_world", "T1190"),
    ("exposed_service", "T1190"),
    ("impact", "T1485"),
    ("large_egress", "T1537"),
    ("data_exposure", "T1537"),
]


@dataclass
class Context:
    tenant: str
    events: list[UnifiedEvent]
    history: list[UnifiedEvent] = field(default_factory=list)
    groups: list[Group] = field(default_factory=list)
    incidents: list[Incident] = field(default_factory=list)
    trace: list[dict] = field(default_factory=list)
    # events of incidents a person already settled (false alarm, resolved, deleted): they do not raise other
    # alerts. Kept per event, because an incident's id can change when the grouping improves.
    dismissed: set = field(default_factory=set)


class CollectorAgent:
    name = "collector"

    def __init__(self, enricher: Enricher, llm: Optional[LLM]):
        self.enricher, self.llm = enricher, llm

    def run(self, ctx: Context) -> str:
        country = lambda ip: self.enricher.enrich(ip).country if is_public_ip(ip) else None  # noqa: E731
        detect(ctx.events, history=ctx.history, country_of=country)
        # Grouping stays rule-based by default: it is part of detection, and log text could try to steer a model.
        use_model = self.llm is not None and os.getenv("WARDEN_LLM_MERGE") == "1"
        advisor = LLMMergeAdvisor(self.llm) if use_model else RuleMergeAdvisor()
        ctx.groups = correlate(ctx.events, org_of=self.enricher.org_of, advisor=advisor)
        for g in ctx.groups:
            indicators = sorted({e.actor.ip for e in g.events if e.actor.ip and is_public_ip(e.actor.ip)})
            ctx.incidents.append(Incident(
                id=g.id, key=g.key, opened_at=g.start, updated_at=g.end,
                event_ids=[e.id for e in g.events], alert_count=len(g.alerts),
                actors=sorted({e.actor.name for e in g.events if e.actor.name}),
                resources=sorted({e.resource for e in g.events if e.resource})[:50],
                indicators=indicators, events=g.events))
        alerts = sum(1 for e in ctx.events if is_alert(e))
        return f"{len(ctx.events)} events, {alerts} alerts -> {len(ctx.incidents)} incidents"


class EnrichmentAgent:
    name = "enrichment"

    def __init__(self, enricher: Enricher):
        self.enricher = enricher

    def run(self, ctx: Context) -> str:
        n = 0
        for inc in ctx.incidents:
            inc.enrichments = [self.enricher.enrich(i) for i in inc.indicators[:25]]
            n += len(inc.enrichments)
        return f"enriched {n} indicators"


class MitreAgent:
    name = "mitre"

    def __init__(self, kb: KnowledgeBase):
        self.kb = kb

    def run(self, ctx: Context) -> str:
        total = 0
        for inc in ctx.incidents:
            tags = Counter(t for e in inc.events for t in e.tags)
            actions = Counter(e.action for e in inc.events)
            found: dict[str, int] = {}
            for rule, tid in MITRE_RULES:
                if rule.startswith("action:"):
                    n = actions.get(rule[7:], 0)
                elif "+" in rule:
                    n = min(tags.get(r, 0) for r in rule.split("+"))
                else:
                    n = tags.get(rule, 0)
                if n:
                    found[tid] = found.get(tid, 0) + n
            # Windows hosts: local accounts/logs, not the cloud variants.
            if all(e.source_type in HOST_SOURCES for e in inc.events):
                for cloud, local in (("T1098.003", "T1098"), ("T1562.008", "T1070.001"), ("T1078.004", "T1078"),
                                     ("T1136.003", "T1136.001")):
                    if cloud in found:
                        found[local] = found.get(local, 0) + found.pop(cloud)
                if all(e.source_type == "linux" for e in inc.events):     # Linux flavours of the same ideas
                    for win, lin in (("T1070.001", "T1070.002"), ("T1543.003", "T1543.002")):
                        if win in found:
                            found[lin] = found.get(lin, 0) + found.pop(win)
            for t, n in tags.items():  # techniques Wazuh already identified
                if t.startswith("mitre:"):
                    found[t[6:]] = found.get(t[6:], 0) + n
            query = " ".join(tags) + " " + " ".join(actions)
            sims = {h.meta.get("technique_id"): h.score for h in self.kb.retrieve(query, k=8, kind="mitre")}
            for tid, n in found.items():
                doc = self.kb.technique(tid)
                if not doc:
                    continue
                inc.mitre.append(MitreMatch(technique_id=tid, name=doc.meta["name"], tactic=doc.meta["tactic"],
                                            score=round(sims.get(tid, 0.0), 3), evidence=f"{n} matching event(s)"))
            order = ["initial-access", "credential-access", "execution", "lateral-movement", "discovery", "persistence",
                     "privilege-escalation", "defense-evasion", "collection", "exfiltration", "impact"]
            inc.mitre.sort(key=lambda m: order.index(m.tactic) if m.tactic in order else 99)
            total += len(inc.mitre)
        return f"mapped {total} technique matches"


class AnalystAgent:
    name = "analyst"

    def __init__(self, kb: KnowledgeBase, llm: Optional[LLM], cache=None):
        self.kb, self.llm, self.cache = kb, llm, cache

    def run(self, ctx: Context) -> str:
        engines = Counter()
        for inc in ctx.incidents:
            inc.verdict = triage(inc, self.kb, self.llm, self.cache)
            engines[inc.verdict.engine] += 1
        return "verdicts by " + ", ".join(f"{k} ({v})" for k, v in engines.items())


COMBINE_WINDOW_HOURS = 24


def _host(e: UnifiedEvent) -> str:
    return e.source.split(":", 1)[-1] if e.source_type in HOST_SOURCES else ""


def _program_of(e: UnifiedEvent) -> str:
    """The program, with version numbers taken out: a game that updates every week is still one program."""
    d = (e.raw.get("data") or {}) if isinstance(e.raw, dict) else {}
    p = str(d.get("SourceImage") or d.get("Image") or "").lower()
    p = re.sub(r"\\version-[0-9a-f]+\\", r"\\version-*\\", p)
    return re.sub(r"\d+(\.\d+)+", "*", p)


def _serious(e: UnifiedEvent) -> bool:
    """A sign worth a look on its own (not a building block, not Warden being reinstalled)."""
    return (e.severity.rank >= Severity.medium.rank and "building_block" not in e.tags
            and not {"warden_task", "warden_tampered"} & set(e.tags))


class CombineAgent:
    """Building blocks (common in normal use: code pushed into another program, a program's code swapped) only
    become an alert when they add up on the same computer within a day, the way large detection systems do it
    ("risk-based alerting" / "higher-order rules"):

      * together with any other serious sign on that computer (a new admin, a startup entry, a flagged script,
        Defender finding something...), or
      * done by two or more different unsigned programs, or two different such tricks by the same unsigned one.

    On their own they stay "Needs a look" (medium), whatever the analyst engine said: one sign alone is not
    enough to wake someone up. Nothing is dropped; everything stays in the story.
    """
    name = "combine"

    def run(self, ctx: Context) -> str:
        span = timedelta(hours=COMBINE_WINDOW_HOURS)
        by_host: dict[str, list] = defaultdict(list)
        for inc in ctx.incidents:
            for e in inc.events:
                if _host(e):
                    by_host[_host(e)].append((inc, e))
        raised = capped = 0
        for inc in ctx.incidents:
            v = inc.verdict
            blocks = [e for e in inc.events if "building_block" in e.tags]
            if v is None or not blocks or v.severity is Severity.false_positive:
                continue
            if any(_serious(e) and e.severity.rank > Severity.medium.rank for e in inc.events) or \
                    v.severity is Severity.critical and any(_serious(e) for e in inc.events):
                continue   # something stronger already leads this story
            host = _host(blocks[0])
            t0, t1 = min(e.timestamp for e in blocks) - span, max(e.timestamp for e in blocks) + span
            near = [(i, e) for i, e in by_host.get(host, []) if t0 <= e.timestamp <= t1]
            others = [(i, e) for i, e in near if _serious(e) and e.id not in ctx.dismissed and (i is inc or
                      i.verdict is None or i.verdict.severity.rank >= Severity.medium.rank)]
            unsigned: dict[str, set] = defaultdict(set)
            for i, e in near:
                if e.id in ctx.dismissed:
                    continue
                if "building_block" in e.tags and str(e.raw.get("signer") or "").strip() in ("", "unsigned"):
                    unsigned[_program_of(e)].add(e.raw.get("command_rule"))
            why = ""
            if others:
                i, e = others[0]
                what = (i.verdict.title if (i is not inc and i.verdict) else e.raw.get("command") or e.action)
                why = (f"On the same computer within a day: {what}. Together these look like an attack, "
                       "not normal software.")
            elif len(unsigned) >= 2:
                names = sorted(p.rsplit(chr(92), 1)[-1] for p in unsigned)[:3]
                why = (f"{len(unsigned)} different unsigned programs ({', '.join(names)}) did this on the same "
                       "computer within a day. One program doing it can be normal; several is how malware spreads.")
            elif any(len(rules) >= 2 for rules in unsigned.values()):
                why = ("The same unsigned program both pushed code into others and had its own code swapped: "
                       "two hiding tricks from one program.")
            if why:
                v.severity, v.confidence, v.settled = Severity.high, "medium", True
                v.reasons.insert(0, why)
                raised += 1
            elif v.severity.rank > Severity.medium.rank:
                v.severity, v.settled = Severity.medium, True
                v.reasons.insert(0, "On its own this is common: games' anti-cheat, security tools and virtual-machine "
                                    "tools do it too. Warden raises it at once if anything else suspicious happens "
                                    "on this computer.")
                capped += 1
        return f"raised {raised}, kept {capped} as 'needs a look'"


class GraphAgent:
    name = "graph"

    def run(self, ctx: Context) -> str:
        for inc in ctx.incidents:
            inc.graph = build_graph(inc, ctx.history + [e for e in ctx.events if e.id not in set(inc.event_ids)])
        return "built attack paths"


class PlaybookAgent:
    name = "playbook"

    def run(self, ctx: Context) -> str:
        n = 0
        for inc in ctx.incidents:
            inc.actions = playbooks.generate(inc)
            n += len(inc.actions)
        return f"proposed {n} response steps"


class IOCCorrelationAgent:
    name = "ioc_correlation"

    def run(self, ctx: Context) -> str:
        by_net: dict[str, list[Incident]] = defaultdict(list)
        by_actor: dict[str, list[Incident]] = defaultdict(list)
        for inc in ctx.incidents:
            for ip in inc.indicators:
                try:
                    by_net[str(ipaddress.ip_network(f"{ip}/24", strict=False))].append(inc)
                except ValueError:
                    pass
            for a in inc.actors:
                by_actor[a].append(inc)
        links = 0
        for label, groups in list(by_net.items()) + [(f"identity {k}", v) for k, v in by_actor.items()]:
            uniq = {i.id: i for i in groups}
            if len(uniq) < 2:
                continue
            for inc in uniq.values():
                if inc.verdict and inc.verdict.severity is not Severity.false_positive:
                    others = [o for o in uniq if o != inc.id]
                    inc.verdict.evidence.append(f"Shares {label} with incident(s) {', '.join(others)}")
                    links += 1
        return f"{links} cross-incident links"


class Orchestrator:
    """Runs the agents and applies policy."""

    def __init__(self, kb: KnowledgeBase, enricher: Enricher, llm: Optional[LLM] = None, cache=None):
        self.agents = [
            CollectorAgent(enricher, llm), EnrichmentAgent(enricher), MitreAgent(kb),
            GraphAgent(), AnalystAgent(kb, llm, cache), CombineAgent(), PlaybookAgent(), IOCCorrelationAgent(),
        ]

    def run(self, tenant: str, events: list[UnifiedEvent], history: Optional[list[UnifiedEvent]] = None,
            dismissed: Optional[set] = None) -> Context:
        ctx = Context(tenant=tenant, events=sorted(events, key=lambda e: e.timestamp), history=history or [],
                      dismissed=set(dismissed or ()))
        for agent in self.agents:
            t0 = time.perf_counter()
            note = agent.run(ctx)
            ctx.trace.append({"agent": agent.name, "result": note, "ms": round(1000 * (time.perf_counter() - t0), 1)})
        self.apply_policy(ctx)
        return ctx

    @staticmethod
    def apply_policy(ctx: Context) -> None:
        """Noise is closed automatically; anything that could hurt waits for a human."""
        for inc in ctx.incidents:
            v = inc.verdict
            if v is None:
                continue
            if v.severity is Severity.false_positive or (v.severity is Severity.low and v.confidence != "low"):
                inc.status = "auto_closed"
            elif (v.severity is Severity.medium and not any(a.risk != "manual_only" for a in inc.actions)) \
                    or v.severity is Severity.low:
                inc.status = "watching"      # low but not fully understood: shown, never a "decision" to make
            else:
                inc.status = "open"
        ctx.trace.append({"agent": "orchestrator", "result": dict(Counter(i.status for i in ctx.incidents)), "ms": 0})
