"""Tells the owner when Warden's own eyes go quiet.

An attacker who gets in often switches monitoring off first, so a collector that stops sending is itself a warning.
* This computer's live collector: after 5 minutes of silence.
* A Linux server sending through the entrance: after 15 minutes (servers are meant to stay on).
* A colleague's Windows laptop: after a day (laptops are switched off at night and go home).
It also says when a quiet one is back. After this computer sleeps or Warden starts, it waits 5 minutes
before judging, so waking up never looks like an attack.
"""
from __future__ import annotations

import logging
import threading
import time
from datetime import datetime, timedelta, timezone
from typing import Callable, Optional

log = logging.getLogger("warden.watchdog")

LIMITS = {"local": timedelta(minutes=5), "linux": timedelta(minutes=15), "windows": timedelta(hours=24)}
GRACE = timedelta(minutes=5)
EVERY_SECONDS = 60


def _parse(ts: Optional[str]) -> Optional[datetime]:
    if not ts:
        return None
    try:
        t = datetime.fromisoformat(str(ts).replace("Z", "+00:00"))
        return t if t.tzinfo else t.replace(tzinfo=timezone.utc)
    except ValueError:
        return None


def _ago(d: timedelta) -> str:
    m = int(d.total_seconds() // 60)
    if m < 120:
        return f"{m} minutes"
    h = m // 60
    return f"{h} hours" if h < 48 else f"{h // 24} days"


class Watchdog:
    def __init__(self, service, devices, tenant: str, clock: Callable[[], datetime] = lambda: datetime.now(timezone.utc)):
        self.service, self.devices, self.tenant, self.clock = service, devices, tenant, clock
        self.last_check: Optional[datetime] = None
        self.grace_until: Optional[datetime] = None
        self._stop = threading.Event()

    def _watched(self) -> list[dict]:
        out = []
        for c in self.service.system_status(self.tenant).get("collectors", []):
            out.append({"key": f"local:{c['host']}", "kind": "local", "label": f"The live collector on {c['host']}",
                        "seen": _parse(c.get("last_seen")), "link": "/settings/computer"})
        for d in self.devices.list(self.tenant):
            kind = "linux" if d.get("kind") == "linux" else "windows"
            out.append({"key": f"device:{d['id']}", "kind": kind, "label": d.get("name") or d.get("host") or "A computer",
                        "seen": _parse(d.get("last_seen")), "link": "/settings/devices"})
        return out

    def check(self) -> list[str]:
        """One round. Returns the titles of the messages it sent (for tests and the log)."""
        now = self.clock()
        if self.last_check is None or now - self.last_check > timedelta(minutes=3):
            self.grace_until = now + GRACE          # just started, or this computer was asleep
        self.last_check = now
        if self.grace_until and now < self.grace_until:
            return []
        store = self.service.store
        state = dict(store.get_setting("_global", "watchdog", {}) or {})
        sent, changed = [], False
        for w in self._watched():
            if not w["seen"]:
                continue                             # never reported yet: nothing to compare with
            quiet = now - w["seen"]
            silent = quiet > LIMITS[w["kind"]]
            prev = state.get(w["key"])
            if silent and prev != "silent":
                title, body = self._silent_text(w, quiet)
                self.service.tell_owner(self.tenant, title, body, w["link"])
                sent.append(title)
                state[w["key"]] = "silent"; changed = True
            elif not silent and prev == "silent":
                title = f"{w['label']} is sending again" if w["kind"] != "local" else f"{w['label']} is working again"
                self.service.tell_owner(self.tenant, title, "Warden can see it again.", w["link"])
                sent.append(title)
                state[w["key"]] = "ok"; changed = True
            elif not silent and prev != "ok":
                state[w["key"]] = "ok"; changed = True
        if changed:
            store.set_setting("_global", "watchdog", state)
        return sent

    @staticmethod
    def _silent_text(w: dict, quiet: timedelta) -> tuple[str, str]:
        if w["kind"] == "local":
            return (f"{w['label']} stopped working",
                    f"Warden has not heard from it for {_ago(quiet)}, so it cannot see what happens on this computer. "
                    "If you did not stop it, check the computer: switching monitoring off is often an attacker's first "
                    "step. Restarting the computer starts it again.")
        if w["kind"] == "linux":
            return (f"{w['label']} stopped sending to Warden",
                    f"Nothing for {_ago(quiet)}. If the server was not shut down on purpose, check it: switching "
                    "monitoring off is often an attacker's first step.")
        return (f"{w['label']} has not reported for {_ago(quiet)}",
                "It is probably switched off or away from the office. If it should be on, check it.")

    def start_background(self) -> None:
        def loop():
            while not self._stop.wait(EVERY_SECONDS):
                try:
                    self.check()
                except Exception as exc:     # never let the watchdog take Warden down
                    log.warning("watchdog round failed: %s", exc)
        self.check()                          # sets the start-up grace period
        threading.Thread(target=loop, name="warden-watchdog", daemon=True).start()

    def stop(self) -> None:
        self._stop.set()
