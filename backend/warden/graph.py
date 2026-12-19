"""Attack path and blast radius (spec 3.5).

Builds a small entity graph for one incident:

    internet address --signed in--> identity --used--> access key
                                       |
                                       +--tried / accessed--> resource

Node ``state``:
  * ``touched``   — the attacker actually reached it (successful action)
  * ``attempted`` — they tried and were denied / failed
  * ``at_risk``   — not touched yet, but reachable: resources and keys this
                    identity has used before (from history). This is the
                    potential blast radius.
"""
from __future__ import annotations

from typing import Iterable

from .enrich import is_public_ip
from .schema import Incident, Outcome, Severity, UnifiedEvent

HOST_SOURCES = {"windows", "linux", "wazuh"}
WINDOWS_ITSELF = {"SYSTEM", "LOCAL SERVICE", "NETWORK SERVICE", "NT AUTHORITY", "-"}

AUTH = {"ConsoleLogin", "app:Login", "win:Logon", "host:Logon"}
RANK = {"at_risk": 0, "attempted": 1, "touched": 2}


def _label_resource(r: str) -> str:
    if r.startswith("s3://"):
        return r[5:].split("/", 1)[0]
    return r.split(":", 1)[-1] if ":" in r and not r.startswith("arn:") else r.rsplit(":", 1)[-1]


def build_graph(inc: Incident, history: Iterable[UnifiedEvent] = ()) -> dict:
    nodes: dict[str, dict] = {}
    edges: dict[tuple, dict] = {}

    def node(nid: str, kind: str, label: str, state: str, note: str = "") -> None:
        cur = nodes.get(nid)
        if cur is None or RANK[state] > RANK[cur["state"]]:
            nodes[nid] = {"id": nid, "kind": kind, "label": label, "state": state, "note": note or (cur or {}).get("note", "")}

    def edge(a: str, b: str, label: str, state: str) -> None:
        k = (a, b, label)
        cur = edges.get(k)
        if cur is None or RANK[state] > RANK[cur["state"]]:
            edges[k] = {"from": a, "to": b, "label": label, "state": state}

    benign = {e.indicator for e in inc.enrichments if e.known_benign}
    recreated = {e.resource for e in inc.events if "warden_task" in e.tags}

    def counts(e: UnifiedEvent) -> bool:
        """On a computer, only what is worth a look goes in the picture: a new admin, a startup entry, a flagged
        program. Ordinary scheduled tasks, Warden's own tasks being reinstalled and routine programs would make
        it look as if the attacker "reached" them."""
        if e.source_type not in HOST_SOURCES or e.action in AUTH:
            return True
        if "warden_task" in e.tags or ("warden_tampered" in e.tags and e.resource in recreated):
            return False
        return e.severity.rank >= Severity.medium.rank
    for e in inc.events:
        if not counts(e):
            continue
        ok = e.outcome is Outcome.success
        st = "touched" if ok else "attempted"
        on_host = e.source_type in ("windows", "wazuh")
        ip = e.actor.ip if e.actor.ip and (is_public_ip(e.actor.ip) or on_host) else None
        ident = f"identity:{e.actor.name}" if e.actor.name else None
        if ident and e.source_type in HOST_SOURCES and e.actor.name.upper().split("\\")[-1] in WINDOWS_ITSELF:
            ident = None   # SYSTEM etc.: Windows (or Defender) acting, not an account someone got into
        if ip:
            node(f"ip:{ip}", "ip", ip, "touched",
                 "Known organisation" if ip in benign else
                 ("Outside address" if is_public_ip(ip) else "Another computer on your network"))
        if ident:
            node(ident, "identity", e.actor.name, st if e.action in AUTH else "touched",
                 "Account" if e.actor.type.value == "user" else "Service identity")
            if ip:
                edge(f"ip:{ip}", ident, "signed in" if e.action in AUTH else "acted as", st)
        if e.actor.access_key_id and ident:
            kid = f"key:{e.actor.access_key_id}"
            node(kid, "access_key", e.actor.access_key_id[:4] + "…" + e.actor.access_key_id[-4:], "touched",
                 "A password your apps use")
            edge(ident, kid, "used", "touched")
        anchor = ident or (f"ip:{ip}" if ip else None)
        if not anchor and e.source_type in HOST_SOURCES:
            # done by Windows itself or by no named account (Defender, a file change): it happened on this computer
            pc = e.source.split(":", 1)[-1]
            anchor = f"host:{pc}"
            node(anchor, "resource", pc, "touched", "This computer")
        if e.resource and e.action not in AUTH and anchor:
            if e.source_type == "vpc_flow":  # one node per host, not per port
                host = e.resource.rsplit(":", 1)[0]
                rid = f"res:{host}"
                node(rid, "resource", host, st, "Your server")
            else:
                rid, label = f"res:{e.resource}", _label_resource(e.resource)
                data = (e.raw.get("data") or {}) if isinstance(e.raw, dict) else {}
                rule = e.raw.get("command_rule") if isinstance(e.raw, dict) else None
                if e.resource.startswith("host:") and e.source_type in HOST_SOURCES:
                    # the computer itself is not a step: name what was hit on it, or leave it out
                    if rule in ("code_injection", "injection_script_host", "injection_odd_target", "injection_from_document") and " inside " in str(e.raw.get("command") or ""):
                        label = str(e.raw["command"]).split(" inside ", 1)[1].split(" ")[0]
                        rid = f"res:inject:{label}"
                    elif "ransomware_signs" in e.tags:
                        label, rid = "Your files", "res:files"
                    elif not (rule == "autorun_added" and data.get("TargetObject")):
                        continue
                if rule == "autorun_added" and data.get("TargetObject"):
                    # the startup entry itself, not the computer it is on
                    label = str(data["TargetObject"]).rsplit("\\", 1)[-1]
                    rid = f"res:autorun:{label}"
                note = ("Administrators group" if "admin_granted" in e.tags else
                        "New account" if "account_created" in e.tags else
                        "Starts with Windows" if e.raw.get("command_rule") == "autorun_added" else
                        "Found by Microsoft Defender" if "malware" in e.tags else
                        "Code was pushed into it" if rid.startswith("res:inject:") else
                        "Renamed like ransomware" if rid == "res:files" else
                        "Ran a hidden command" if "suspicious_process" in e.tags else "")
                node(rid, "resource", label, st, note)
            edge(anchor, rid, "accessed" if ok else "tried", st)

    # Blast radius: what this identity could reach next, based on its history.
    identities = {n["label"] for n in nodes.values() if n["kind"] == "identity"}
    for h in history:
        if h.source_type in HOST_SOURCES:
            continue   # on a computer, "used before" (groups, programs, tasks) is not a meaningful next target
        if h.actor.name not in identities or h.outcome is not Outcome.success:
            continue
        ident = f"identity:{h.actor.name}"
        if h.actor.access_key_id:
            kid = f"key:{h.actor.access_key_id}"
            if kid not in nodes:
                node(kid, "access_key", h.actor.access_key_id[:4] + "…" + h.actor.access_key_id[-4:], "at_risk",
                     "Long-term key owned by this account")
                edge(ident, kid, "owns", "at_risk")
        if h.resource and h.action not in AUTH:
            rid = f"res:{h.resource}"
            if rid not in nodes:
                node(rid, "resource", _label_resource(h.resource), "at_risk", "Used by this account before")
                edge(ident, rid, "can reach", "at_risk")

    at_risk = [n["label"] for n in nodes.values() if n["state"] == "at_risk"]
    touched = [n["label"] for n in nodes.values() if n["state"] == "touched" and n["kind"] == "resource"]
    attempted = [n["label"] for n in nodes.values() if n["state"] == "attempted" and n["kind"] == "resource"]
    return {
        "nodes": list(nodes.values()),
        "edges": list(edges.values()),
        "blast_radius": {"touched": touched, "attempted": attempted, "at_risk": at_risk,
                         "summary": (f"Reached {len(touched)} resource(s), tried {len(attempted)}, "
                                     f"and could reach {len(at_risk)} more.")},
    }
