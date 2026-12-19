"""Notifications and ticketing (spec 6): Slack / Teams webhooks, PagerDuty, Jira, Linear.

All optional and configured with environment variables. Failures are logged and
never block triage.

  SLACK_WEBHOOK_URL, TEAMS_WEBHOOK_URL
  PAGERDUTY_ROUTING_KEY                       (Events API v2, critical/high only)
  JIRA_URL, JIRA_EMAIL, JIRA_API_TOKEN, JIRA_PROJECT
  LINEAR_API_KEY, LINEAR_TEAM_ID
  WARDEN_PUBLIC_URL                           (links back to the dashboard)
"""
from __future__ import annotations

import base64
import json
import re
import logging
import os
import urllib.error
import urllib.request

from .schema import Incident, Severity

log = logging.getLogger(__name__)


def _post(url: str, body: dict, headers: dict | None = None) -> bool:
    req = urllib.request.Request(url, data=json.dumps(body).encode(), method="POST",
                                 headers={"Content-Type": "application/json", **(headers or {})})
    try:
        with urllib.request.urlopen(req, timeout=8) as r:  # noqa: S310 (configured endpoints)
            return 200 <= r.status < 300
    except Exception as exc:
        log.warning("notification to %s failed: %s", url.split("?")[0], exc)
        return False


def _link(inc: Incident) -> str:
    base = os.getenv("WARDEN_PUBLIC_URL", "http://localhost:8000").rstrip("/")
    return f"{base}/incidents/{inc.id}"


_TOKEN = re.compile(r"^\d{5,15}:[A-Za-z0-9_-]{20,80}$")
_BAD_TOKEN = "That does not look like a bot token. Copy it again from @BotFather (it looks like 123456789:AA…)."


def telegram_send(token: str, chat_id: str, text: str) -> tuple[bool, str]:
    """Send a Telegram message. Returns (ok, error text in plain words)."""
    token = (token or "").strip()
    if not _TOKEN.match(token):     # the token goes into the address: never let it change where we connect
        return False, _BAD_TOKEN
    req = urllib.request.Request(f"https://api.telegram.org/bot{token}/sendMessage", method="POST",
                                 data=json.dumps({"chat_id": chat_id, "text": text,
                                                  "disable_web_page_preview": True}).encode(),
                                 headers={"Content-Type": "application/json"})
    try:
        with urllib.request.urlopen(req, timeout=10) as r:  # noqa: S310
            return (200 <= r.status < 300), ""
    except urllib.error.HTTPError as exc:
        if exc.code in (401, 404):
            return False, "Telegram says this bot token is not valid. Copy it again from @BotFather."
        if exc.code in (400, 403):
            return False, "Telegram could not reach that chat. Send any message to your bot first, then try again."
        return False, f"Telegram answered with an error ({exc.code})."
    except Exception as exc:
        return False, f"Could not reach Telegram ({exc.__class__.__name__}). Check the internet connection."


def telegram_find_chat(token: str) -> tuple[str | None, str]:
    """Find the chat id of whoever last wrote to the bot (so people never have to look it up)."""
    token = (token or "").strip()
    if not _TOKEN.match(token):
        return None, _BAD_TOKEN
    try:
        with urllib.request.urlopen(f"https://api.telegram.org/bot{token}/getUpdates", timeout=10) as r:  # noqa: S310
            data = json.loads(r.read().decode())
    except urllib.error.HTTPError as exc:
        return None, ("This bot token is not valid. Copy it again from @BotFather." if exc.code in (401, 404)
                      else f"Telegram answered with an error ({exc.code}).")
    except Exception as exc:
        return None, f"Could not reach Telegram ({exc.__class__.__name__}). Check the internet connection."
    for upd in reversed(data.get("result", [])):
        chat = (upd.get("message") or upd.get("channel_post") or {}).get("chat")
        if chat and "id" in chat:
            return str(chat["id"]), ""
    return None, "No message found yet. Open your bot in Telegram, press Start, send it any message, then try again."


def alert_text(inc: Incident) -> str:
    v = inc.verdict
    return (f"Warden — {v.severity.value.upper()}\n{v.title}\n\n{v.summary}\n\n"
            f"What to do: {v.next_step}\n{_link(inc)}")


def notify(inc: Incident, cfg: dict | None = None) -> list[str]:
    """Send the incident to every configured channel. Returns channels that succeeded.

    cfg are the person's own settings from the Settings page (Telegram);
    environment variables configure the team channels (Slack, Teams, …)."""
    v = inc.verdict
    cfg = cfg or {}
    if v is None or inc.status != "open":
        return []
    sent = []
    if cfg.get("enabled") and cfg.get("telegram_token") and cfg.get("telegram_chat_id"):
        floor = Severity.medium.rank if cfg.get("min_severity") == "medium" else Severity.high.rank
        if v.severity.rank >= floor:
            ok, err = telegram_send(cfg["telegram_token"], cfg["telegram_chat_id"], alert_text(inc))
            sent.append("telegram" if ok else "telegram_failed")
    if v.severity.rank < Severity.high.rank:
        return sent
    text = f"[{v.severity.value.upper()}] {v.title}\n{v.summary}\nNext step: {v.next_step}\n{_link(inc)}"
    if os.getenv("SLACK_WEBHOOK_URL") and _post(os.environ["SLACK_WEBHOOK_URL"], {"text": text}):
        sent.append("slack")
    if os.getenv("TEAMS_WEBHOOK_URL") and _post(os.environ["TEAMS_WEBHOOK_URL"], {"text": text}):
        sent.append("teams")
    if os.getenv("PAGERDUTY_ROUTING_KEY") and _post("https://events.pagerduty.com/v2/enqueue", {
        "routing_key": os.environ["PAGERDUTY_ROUTING_KEY"], "event_action": "trigger", "dedup_key": inc.id,
        "payload": {"summary": v.title[:1000], "source": "warden",
                    "severity": "critical" if v.severity is Severity.critical else "error"},
        "links": [{"href": _link(inc), "text": "Open in Warden"}]}):
        sent.append("pagerduty")
    if all(os.getenv(k) for k in ("JIRA_URL", "JIRA_EMAIL", "JIRA_API_TOKEN", "JIRA_PROJECT")):
        auth = base64.b64encode(f"{os.environ['JIRA_EMAIL']}:{os.environ['JIRA_API_TOKEN']}".encode()).decode()
        if _post(f"{os.environ['JIRA_URL'].rstrip('/')}/rest/api/2/issue", {"fields": {
                "project": {"key": os.environ["JIRA_PROJECT"]}, "issuetype": {"name": "Task"},
                "summary": f"[Warden] {v.title}"[:250], "description": text}}, {"Authorization": f"Basic {auth}"}):
            sent.append("jira")
    if os.getenv("LINEAR_API_KEY") and os.getenv("LINEAR_TEAM_ID"):
        q = ("mutation($t:String!,$d:String!,$team:String!){issueCreate(input:{title:$t,description:$d,teamId:$team})"
             "{success}}")
        if _post("https://api.linear.app/graphql", {"query": q, "variables": {
                "t": f"[Warden] {v.title}"[:250], "d": text, "team": os.environ["LINEAR_TEAM_ID"]}},
                {"Authorization": os.environ["LINEAR_API_KEY"]}):
            sent.append("linear")
    return sent
