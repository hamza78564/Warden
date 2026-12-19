"""Context enrichment (spec 3.4).

Each indicator (IP, domain, hash) is enriched from every configured provider and
the results are merged into one ``Enrichment``:

* ``LocalIntel``   — bundled offline data: known-bad IPs, known crawler ranges,
                     coarse GeoIP. Always on, so the product works with no keys.
* ``AbuseIPDB``    — reputation score (env ``ABUSEIPDB_API_KEY``).
* ``VirusTotal``   — IP / domain / file-hash verdicts (env ``VIRUSTOTAL_API_KEY``).
* ``OTX``          — AlienVault OTX pulses (env ``OTX_API_KEY``).
* ``MISP``         — your MISP instance (env ``MISP_URL`` + ``MISP_API_KEY``).

GeoIP (MaxMind) is used when ``GEOIP_DB`` points at a GeoLite2-Country.mmdb and
the ``geoip2`` package is installed. Results are cached per process.
"""
from __future__ import annotations

import ipaddress
import json
import logging
import os
import urllib.parse
import urllib.request
from functools import lru_cache
from pathlib import Path
from typing import Iterable, Optional, Protocol

from .schema import Enrichment

log = logging.getLogger(__name__)
KB = Path(__file__).parent / "knowledge"
HTTP_TIMEOUT = float(os.getenv("WARDEN_HTTP_TIMEOUT", "6"))


def is_public_ip(value: str) -> bool:
    try:
        ip = ipaddress.ip_address(value)
    except ValueError:
        return False
    return not (ip.is_private or ip.is_loopback or ip.is_link_local or ip.is_reserved or ip.is_multicast)


def indicator_kind(value: str) -> str:
    try:
        ipaddress.ip_address(value)
        return "ip"
    except ValueError:
        pass
    if len(value) in (32, 40, 64) and all(c in "0123456789abcdefABCDEF" for c in value):
        return "hash"
    return "domain"


class Provider(Protocol):
    name: str

    def lookup(self, indicator: str, kind: str) -> Optional[Enrichment]: ...


class LocalIntel:
    name = "local"

    def __init__(self, path: Path = KB / "threat_intel.json"):
        data = json.loads(path.read_text())
        self.bad = {d["ip"]: d for d in data["known_bad_ips"]}
        self.bad_nets = [(ipaddress.ip_network(d["cidr"]), d) for d in data.get("known_bad_networks", [])]
        self.benign = [(ipaddress.ip_network(d["cidr"]), d) for d in data["known_benign_networks"]]
        self.geo = [(ipaddress.ip_network(d["cidr"]), d) for d in data["geo"]]

    def lookup(self, indicator: str, kind: str) -> Optional[Enrichment]:
        if kind != "ip" or not is_public_ip(indicator):
            return None
        ip = ipaddress.ip_address(indicator)
        e = Enrichment(indicator=indicator, kind="ip", sources=[self.name])
        hit = self.bad.get(indicator)
        if hit is None:
            for net, d in self.bad_nets:
                if ip in net:
                    hit = d
                    break
        if hit:
            e.reputation = hit["reputation"]
            e.notes.append(hit["note"])
        for net, d in self.benign:
            if ip in net:
                e.known_benign = d["org"]
                e.asn_org = d["org"]
                e.reputation = 0
                e.notes.append(f"Belongs to {d['org']} ({d['note']})")
                break
        for net, d in self.geo:
            if ip in net:
                e.country = d["country"]
                e.asn_org = e.asn_org or d.get("org")
                break
        return e


def _get_json(url: str, headers: dict[str, str]) -> Optional[dict]:
    req = urllib.request.Request(url, headers={"Accept": "application/json", **headers})
    try:
        with urllib.request.urlopen(req, timeout=HTTP_TIMEOUT) as r:  # noqa: S310 (fixed https hosts)
            return json.loads(r.read().decode())
    except Exception as exc:  # network errors must never break triage
        log.warning("enrichment request failed: %s (%s)", url.split("?")[0], exc)
        return None


class AbuseIPDB:
    name = "abuseipdb"

    def __init__(self, key: str):
        self.key = key

    def lookup(self, indicator: str, kind: str) -> Optional[Enrichment]:
        if kind != "ip" or not is_public_ip(indicator):
            return None
        q = urllib.parse.urlencode({"ipAddress": indicator, "maxAgeInDays": 90})
        data = _get_json(f"https://api.abuseipdb.com/api/v2/check?{q}", {"Key": self.key})
        if not data or "data" not in data:
            return None
        d = data["data"]
        e = Enrichment(indicator=indicator, kind="ip", sources=[self.name],
                       reputation=d.get("abuseConfidenceScore"), country=d.get("countryCode"),
                       asn_org=d.get("isp"))
        if d.get("totalReports"):
            e.notes.append(f"Reported {d['totalReports']} times to AbuseIPDB in the last 90 days")
        return e


class VirusTotal:
    name = "virustotal"

    def __init__(self, key: str):
        self.key = key

    def lookup(self, indicator: str, kind: str) -> Optional[Enrichment]:
        path = {"ip": "ip_addresses", "domain": "domains", "hash": "files"}[kind]
        if kind == "ip" and not is_public_ip(indicator):
            return None
        data = _get_json(f"https://www.virustotal.com/api/v3/{path}/{urllib.parse.quote(indicator)}",
                         {"x-apikey": self.key})
        if not data or "data" not in data:
            return None
        attrs = data["data"].get("attributes", {})
        stats = attrs.get("last_analysis_stats", {})
        total = sum(stats.values()) or 1
        bad = stats.get("malicious", 0) + stats.get("suspicious", 0)
        e = Enrichment(indicator=indicator, kind=kind, sources=[self.name],
                       reputation=round(100 * bad / total), country=attrs.get("country"),
                       asn_org=attrs.get("as_owner"))
        if bad:
            e.notes.append(f"{bad} of {total} VirusTotal engines flag this {kind}")
        return e


class OTX:
    name = "otx"

    def __init__(self, key: str):
        self.key = key

    def lookup(self, indicator: str, kind: str) -> Optional[Enrichment]:
        section = {"ip": "IPv4", "domain": "domain", "hash": "file"}[kind]
        if kind == "ip" and not is_public_ip(indicator):
            return None
        data = _get_json(f"https://otx.alienvault.com/api/v1/indicators/{section}/{urllib.parse.quote(indicator)}/general",
                         {"X-OTX-API-KEY": self.key})
        if not data:
            return None
        pulses = (data.get("pulse_info") or {}).get("count", 0)
        e = Enrichment(indicator=indicator, kind=kind, sources=[self.name])
        if pulses:
            e.reputation = min(100, 40 + pulses * 10)
            e.notes.append(f"Appears in {pulses} AlienVault OTX threat reports")
        return e


class MISP:
    name = "misp"

    def __init__(self, url: str, key: str):
        self.url, self.key = url.rstrip("/"), key

    def lookup(self, indicator: str, kind: str) -> Optional[Enrichment]:
        body = json.dumps({"value": indicator, "limit": 5}).encode()
        req = urllib.request.Request(f"{self.url}/attributes/restSearch", data=body, method="POST",
                                     headers={"Authorization": self.key, "Accept": "application/json",
                                              "Content-Type": "application/json"})
        try:
            with urllib.request.urlopen(req, timeout=HTTP_TIMEOUT) as r:  # noqa: S310
                data = json.loads(r.read().decode())
        except Exception as exc:
            log.warning("MISP lookup failed: %s", exc)
            return None
        attrs = ((data.get("response") or {}).get("Attribute")) or []
        if not attrs:
            return None
        return Enrichment(indicator=indicator, kind=kind, sources=[self.name], reputation=80,
                          notes=[f"Found in {len(attrs)} MISP event attribute(s)"])


class MaxMindGeo:
    name = "maxmind"

    def __init__(self, db_path: str):
        import geoip2.database  # optional dependency

        self.reader = geoip2.database.Reader(db_path)

    def lookup(self, indicator: str, kind: str) -> Optional[Enrichment]:
        if kind != "ip" or not is_public_ip(indicator):
            return None
        try:
            r = self.reader.country(indicator)
        except Exception:
            return None
        return Enrichment(indicator=indicator, kind="ip", sources=[self.name], country=r.country.iso_code)


def default_providers() -> list[Provider]:
    providers: list[Provider] = [LocalIntel()]
    if os.getenv("GEOIP_DB"):
        try:
            providers.append(MaxMindGeo(os.environ["GEOIP_DB"]))
        except Exception as exc:  # geoip2 missing or bad path
            log.warning("MaxMind disabled: %s", exc)
    if os.getenv("ABUSEIPDB_API_KEY"):
        providers.append(AbuseIPDB(os.environ["ABUSEIPDB_API_KEY"]))
    if os.getenv("VIRUSTOTAL_API_KEY"):
        providers.append(VirusTotal(os.environ["VIRUSTOTAL_API_KEY"]))
    if os.getenv("OTX_API_KEY"):
        providers.append(OTX(os.environ["OTX_API_KEY"]))
    if os.getenv("MISP_URL") and os.getenv("MISP_API_KEY"):
        providers.append(MISP(os.environ["MISP_URL"], os.environ["MISP_API_KEY"]))
    return providers


def merge(parts: Iterable[Enrichment], indicator: str, kind: str) -> Enrichment:
    out = Enrichment(indicator=indicator, kind=kind)
    for p in parts:
        out.sources += [s for s in p.sources if s not in out.sources]
        out.notes += [n for n in p.notes if n not in out.notes]
        if p.reputation is not None:
            # Highest reputation wins, except a confirmed benign owner which pins it to 0.
            out.reputation = p.reputation if out.reputation is None else max(out.reputation, p.reputation)
        out.country = out.country or p.country
        out.asn_org = out.asn_org or p.asn_org
        out.known_benign = out.known_benign or p.known_benign
    if out.known_benign:
        out.reputation = 0
    return out


class Enricher:
    def __init__(self, providers: Optional[list[Provider]] = None):
        self.providers = providers if providers is not None else default_providers()
        self._cache: dict[str, Enrichment] = {}

    def enrich(self, indicator: str) -> Enrichment:
        if indicator in self._cache:
            return self._cache[indicator]
        kind = indicator_kind(indicator)
        parts = []
        for p in self.providers:
            try:
                r = p.lookup(indicator, kind)
            except Exception as exc:
                log.warning("provider %s failed: %s", p.name, exc)
                r = None
            if r:
                parts.append(r)
        e = merge(parts, indicator, kind)
        self._cache[indicator] = e
        return e

    def org_of(self, indicator: str) -> Optional[str]:
        return self.enrich(indicator).known_benign


@lru_cache(maxsize=1)
def shared_enricher() -> Enricher:
    return Enricher()
