"""Pull alerts from a Wazuh indexer (OpenSearch) — spec 6, Wazuh integration.

    python -m warden.cli pull-wazuh --tenant demo --url https://localhost:9200 \
        --user admin --password <password> --since-hours 24 --insecure

``--insecure`` skips TLS verification for the self-signed certificate a fresh
Wazuh install uses; only use it for an indexer on your own machine or network.
Alternatively copy ``/var/ossec/logs/alerts/alerts.json`` from the manager and
upload it on the Sources page (type: Wazuh).
"""
from __future__ import annotations

import base64
import json
import ssl
import urllib.request
from datetime import datetime, timedelta, timezone
from typing import Iterator


def pull(url: str, user: str, password: str, since_hours: int = 24, min_level: int = 3,
         insecure: bool = False, page: int = 1000, index: str = "wazuh-alerts-*") -> Iterator[list[dict]]:
    """Yield batches of alert ``_source`` documents, oldest first."""
    ctx = ssl.create_default_context()
    if insecure:
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
    auth = base64.b64encode(f"{user}:{password}".encode()).decode()
    since = (datetime.now(timezone.utc) - timedelta(hours=since_hours)).strftime("%Y-%m-%dT%H:%M:%S.000Z")
    search_after = None
    while True:
        body: dict = {
            "size": page,
            "sort": [{"timestamp": "asc"}, {"_id": "asc"}],
            "query": {"bool": {"filter": [{"range": {"timestamp": {"gte": since}}},
                                          {"range": {"rule.level": {"gte": min_level}}}]}},
        }
        if search_after:
            body["search_after"] = search_after
        req = urllib.request.Request(f"{url.rstrip('/')}/{index}/_search", data=json.dumps(body).encode(),
                                     method="POST", headers={"Authorization": f"Basic {auth}",
                                                             "Content-Type": "application/json"})
        with urllib.request.urlopen(req, timeout=30, context=ctx) as r:  # noqa: S310 (user-provided indexer URL)
            hits = json.loads(r.read().decode()).get("hits", {}).get("hits", [])
        if not hits:
            return
        yield [h["_source"] for h in hits]
        search_after = hits[-1].get("sort")
        if len(hits) < page or not search_after:
            return
