"""Storage with per-tenant isolation (spec 8: separation of customer data).

SQLite (stdlib) for the MVP and local/self-hosted use. Every table carries a
``tenant`` column and every query filters on it. The interface is small so a
PostgreSQL implementation (spec 4.2) can replace it without touching callers.
"""
from __future__ import annotations

import hashlib
import json
import secrets
import sqlite3
import threading
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Iterable, Optional

from .schema import Incident, UnifiedEvent

SCHEMA = """
CREATE TABLE IF NOT EXISTS tenants (
  id TEXT PRIMARY KEY, name TEXT NOT NULL, plan TEXT NOT NULL DEFAULT 'free',
  api_key_hash TEXT UNIQUE, created_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS events (
  tenant TEXT NOT NULL, id TEXT NOT NULL, ts TEXT NOT NULL, source TEXT NOT NULL,
  source_type TEXT NOT NULL, severity TEXT NOT NULL, body TEXT NOT NULL,
  PRIMARY KEY (tenant, id)
);
CREATE INDEX IF NOT EXISTS events_ts ON events(tenant, ts);
CREATE TABLE IF NOT EXISTS incidents (
  tenant TEXT NOT NULL, id TEXT NOT NULL, opened_at TEXT NOT NULL, severity TEXT, status TEXT,
  body TEXT NOT NULL, PRIMARY KEY (tenant, id)
);
CREATE TABLE IF NOT EXISTS audit (
  tenant TEXT NOT NULL, ts TEXT NOT NULL, actor TEXT NOT NULL, action TEXT NOT NULL, detail TEXT
);
CREATE TABLE IF NOT EXISTS sources (
  tenant TEXT NOT NULL, source TEXT NOT NULL, source_type TEXT NOT NULL, first_seen TEXT, last_seen TEXT,
  events INTEGER NOT NULL DEFAULT 0, PRIMARY KEY (tenant, source, source_type)
);
CREATE TABLE IF NOT EXISTS ratings (
  tenant TEXT NOT NULL, ts TEXT NOT NULL, kind TEXT NOT NULL, score INTEGER NOT NULL, comment TEXT
);
CREATE TABLE IF NOT EXISTS settings (
  tenant TEXT NOT NULL, key TEXT NOT NULL, value TEXT NOT NULL, PRIMARY KEY (tenant, key)
);
CREATE TABLE IF NOT EXISTS hidden_incidents (
  tenant TEXT NOT NULL, id TEXT NOT NULL, alert_count INTEGER NOT NULL, ts TEXT NOT NULL,
  PRIMARY KEY (tenant, id)
);
CREATE TABLE IF NOT EXISTS deleted_incidents (
  tenant TEXT NOT NULL, id TEXT NOT NULL, deleted_at TEXT NOT NULL, deleted_by TEXT NOT NULL, reason TEXT,
  severity TEXT, title TEXT, body TEXT NOT NULL, PRIMARY KEY (tenant, id)
);
CREATE TABLE IF NOT EXISTS incident_log (
  tenant TEXT NOT NULL, inc_id TEXT NOT NULL, ts TEXT NOT NULL, kind TEXT NOT NULL, who TEXT, detail TEXT
);
CREATE INDEX IF NOT EXISTS incident_log_inc ON incident_log(tenant, inc_id, ts);
CREATE TABLE IF NOT EXISTS notifications (
  id INTEGER PRIMARY KEY AUTOINCREMENT, tenant TEXT NOT NULL, ts TEXT NOT NULL, kind TEXT NOT NULL,
  title TEXT NOT NULL, body TEXT, link TEXT, read INTEGER NOT NULL DEFAULT 0, dismissed INTEGER NOT NULL DEFAULT 0
);
CREATE INDEX IF NOT EXISTS notifications_tenant ON notifications(tenant, dismissed, ts);
CREATE TABLE IF NOT EXISTS runs (
  tenant TEXT NOT NULL, ts TEXT NOT NULL, trace TEXT NOT NULL
);
"""


def now_iso() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def hash_key(key: str) -> str:
    return hashlib.sha256(key.encode()).hexdigest()


class Store:
    def __init__(self, path: str | Path = "warden.db", seal_old_secrets: bool = True):
        self.path = str(path)
        if self.path != ":memory:":
            Path(self.path).parent.mkdir(parents=True, exist_ok=True)
        self._local = threading.local()
        self._mem: Optional[sqlite3.Connection] = None
        self.db.executescript(SCHEMA)
        try:  # older databases: remember WHICH events a deleted incident held
            self.db.execute("ALTER TABLE hidden_incidents ADD COLUMN event_ids TEXT")
            self.db.commit()
        except sqlite3.OperationalError:
            pass
        from .secretbox import SecretBox
        self.box = SecretBox(None if self.path == ":memory:" else Path(self.path).resolve().parent)
        if seal_old_secrets:
            self._seal_old_secrets()

    @property
    def db(self) -> sqlite3.Connection:
        if self.path == ":memory:":
            if self._mem is None:
                self._mem = sqlite3.connect(":memory:", check_same_thread=False)
                self._mem.row_factory = sqlite3.Row
            return self._mem
        conn = getattr(self._local, "conn", None)
        if conn is None:
            conn = sqlite3.connect(self.path)
            conn.row_factory = sqlite3.Row
            conn.execute("PRAGMA journal_mode=WAL")
            self._local.conn = conn
        return conn

    # ------------------------------------------------------------------ tenants
    def create_tenant(self, tenant_id: str, name: str, plan: str = "free") -> str:
        key = "wdn_" + secrets.token_urlsafe(24)
        self.db.execute("INSERT INTO tenants(id, name, plan, api_key_hash, created_at) VALUES (?,?,?,?,?)",
                        (tenant_id, name, plan, hash_key(key), now_iso()))
        self.db.commit()
        return key  # shown once, only the hash is stored

    def ensure_tenant(self, tenant_id: str, name: str, plan: str = "growth") -> None:
        self.db.execute("INSERT OR IGNORE INTO tenants(id, name, plan, api_key_hash, created_at) VALUES (?,?,?,?,?)",
                        (tenant_id, name, plan, None, now_iso()))
        self.db.commit()

    def set_api_key(self, tenant_id: str, key: str) -> None:
        """Replace the tenant's machine key (used by the Windows collector). Only the hash is stored."""
        cur = self.db.execute("UPDATE tenants SET api_key_hash = ? WHERE id = ?", (hash_key(key), tenant_id))
        if cur.rowcount == 0:
            raise KeyError(tenant_id)
        self.db.commit()

    def tenant_for_key(self, key: str) -> Optional[dict]:
        row = self.db.execute("SELECT * FROM tenants WHERE api_key_hash = ?", (hash_key(key),)).fetchone()
        return dict(row) if row else None

    def tenant_ids(self) -> list[str]:
        return [r[0] for r in self.db.execute("SELECT id FROM tenants")]

    def tenant(self, tenant_id: str) -> Optional[dict]:
        row = self.db.execute("SELECT * FROM tenants WHERE id = ?", (tenant_id,)).fetchone()
        return dict(row) if row else None

    # ------------------------------------------------------------------ events
    def add_events(self, tenant: str, events: Iterable[UnifiedEvent]) -> int:
        n = 0
        cur = self.db.cursor()
        for e in events:
            r = cur.execute(
                "INSERT OR IGNORE INTO events(tenant, id, ts, source, source_type, severity, body) VALUES (?,?,?,?,?,?,?)",
                (tenant, e.id, e.timestamp.isoformat(), e.source, e.source_type, e.severity.value, e.model_dump_json()))
            if r.rowcount:
                n += 1
                ts = e.timestamp.isoformat()
                cur.execute(
                    "INSERT INTO sources(tenant, source, source_type, first_seen, last_seen, events) VALUES (?,?,?,?,?,1) "
                    "ON CONFLICT(tenant, source, source_type) DO UPDATE SET events = events + 1, "
                    "last_seen = MAX(last_seen, excluded.last_seen), first_seen = MIN(first_seen, excluded.first_seen)",
                    (tenant, e.source, e.source_type, ts, ts))
        self.db.commit()
        return n

    def update_events(self, tenant: str, events: Iterable[UnifiedEvent]) -> None:
        self.db.executemany("UPDATE events SET severity = ?, body = ? WHERE tenant = ? AND id = ?",
                            [(e.severity.value, e.model_dump_json(), tenant, e.id) for e in events])
        self.db.commit()

    def delete_sources(self, tenant: str, sources: Iterable[str]) -> int:
        srcs = list(sources)
        q = ",".join("?" * len(srcs))
        n = self.db.execute(f"DELETE FROM events WHERE tenant = ? AND source IN ({q})", [tenant, *srcs]).rowcount
        self.db.execute(f"DELETE FROM sources WHERE tenant = ? AND source IN ({q})", [tenant, *srcs])
        self.db.commit()
        return n

    def change_stamp(self, tenant: str) -> str:
        """Cheap fingerprint of everything the dashboard shows; it changes whenever something new happens."""
        q = self.db.execute(
            "SELECT (SELECT COALESCE(MAX(rowid),0) FROM events WHERE tenant = ?),"
            " (SELECT COUNT(*) || ':' || COALESCE(SUM(length(body)),0) FROM incidents WHERE tenant = ?),"
            " (SELECT COALESCE(MAX(id),0) || ':' || COUNT(*) FROM notifications WHERE tenant = ? AND dismissed = 0),"
            " (SELECT COALESCE(SUM(read),0) FROM notifications WHERE tenant = ?),"
            # computer health reports and the "I have a backup" answers (the start of each value is its time)
            " (SELECT COALESCE(group_concat(key || substr(value, 1, 40)), '') FROM settings WHERE tenant = ?"
            "  AND (key LIKE 'health:%' OR key LIKE 'health_backup:%' OR key = 'accounts_check'))",
            (tenant, tenant, tenant, tenant, tenant)).fetchone()
        return "|".join(str(x) for x in q)

    # Settings fields that hold secrets: encrypted on the way in, decrypted on the way out (see secretbox.py).
    SECRET_FIELDS = {"alerts": ("telegram_token",), "ai": ("key",), "hibp": ("key",),
                     "email_google": ("client_secret", "refresh_token"), "email_microsoft": ("client_secret",)}

    def get_setting(self, tenant: str, key: str, default=None):
        row = self.db.execute("SELECT value FROM settings WHERE tenant = ? AND key = ?", (tenant, key)).fetchone()
        if not row:
            return default
        value = json.loads(row[0])
        fields = self.SECRET_FIELDS.get(key)
        if fields and isinstance(value, dict):
            value = dict(value)
            for f in fields:
                if value.get(f):
                    value[f] = self.box.open(value[f]) or ""
        return value

    def set_setting(self, tenant: str, key: str, value) -> None:
        fields = self.SECRET_FIELDS.get(key)
        if fields and isinstance(value, dict):
            value = dict(value)
            for f in fields:
                if value.get(f):
                    value[f] = self.box.seal(value[f])
        self.db.execute("INSERT INTO settings VALUES (?,?,?) ON CONFLICT(tenant, key) DO UPDATE SET value=excluded.value",
                        (tenant, key, json.dumps(value)))
        self.db.commit()

    def _seal_old_secrets(self) -> None:
        """Older versions saved secrets as plain text: encrypt them in place."""
        names = tuple(self.SECRET_FIELDS)
        rows = self.db.execute(f"SELECT tenant, key, value FROM settings WHERE key IN ({','.join('?' * len(names))})",
                               names).fetchall()
        for tenant, key, raw in rows:
            try:
                value = json.loads(raw)
            except ValueError:
                continue
            if isinstance(value, dict) and any(value.get(f) and not self.box.is_sealed(value[f])
                                               for f in self.SECRET_FIELDS[key]):
                self.set_setting(tenant, key, value)

    def settings_with_prefix(self, tenant: str, prefix: str) -> dict:
        rows = self.db.execute("SELECT key, value FROM settings WHERE tenant = ? AND key LIKE ?", (tenant, prefix + "%")).fetchall()
        return {r[0][len(prefix):]: json.loads(r[1]) for r in rows}

    def unhide_incident(self, tenant: str, inc_id: str) -> None:
        self.db.execute("DELETE FROM hidden_incidents WHERE tenant = ? AND id = ?", (tenant, inc_id))
        self.db.commit()

    def dismiss_notifications_for(self, tenant: str, link: str) -> None:
        self.db.execute("UPDATE notifications SET dismissed = 1 WHERE tenant = ? AND link = ?", (tenant, link))
        self.db.commit()

    def delete_incident(self, tenant: str, inc_id: str) -> None:
        self.db.execute("DELETE FROM incidents WHERE tenant = ? AND id = ?", (tenant, inc_id))
        self.db.commit()

    def hide_incident(self, tenant: str, inc_id: str, alert_count: int, event_ids: Optional[list] = None) -> None:
        self.db.execute("INSERT OR REPLACE INTO hidden_incidents(tenant, id, alert_count, ts, event_ids) VALUES (?,?,?,?,?)",
                        (tenant, inc_id, alert_count, datetime.now(timezone.utc).isoformat(), json.dumps(event_ids or [])))
        self.db.commit()

    def hidden_event_ids(self, tenant: str) -> set:
        rows = self.db.execute("SELECT event_ids FROM hidden_incidents WHERE tenant = ? AND event_ids IS NOT NULL", (tenant,)).fetchall()
        out: set = set()
        for r in rows:
            out.update(json.loads(r[0] or "[]"))
        return out

    def hidden_incidents(self, tenant: str) -> dict:
        rows = self.db.execute("SELECT id, alert_count FROM hidden_incidents WHERE tenant = ?", (tenant,)).fetchall()
        return {r[0]: r[1] for r in rows}

    def events(self, tenant: str, since: Optional[str] = None, until: Optional[str] = None) -> list[UnifiedEvent]:
        q, args = "SELECT body FROM events WHERE tenant = ?", [tenant]
        if since:
            q += " AND ts >= ?"
            args.append(since)
        if until:
            q += " AND ts < ?"
            args.append(until)
        q += " ORDER BY ts"
        return [UnifiedEvent.model_validate_json(r["body"]) for r in self.db.execute(q, args)]

    def events_matching(self, tenant: str, source: str, since: str, needles: tuple[str, ...]) -> list[UnifiedEvent]:
        """A few kinds of event from one source (the body holds the action name; cheap to pre-filter in SQL)."""
        like = " OR ".join("body LIKE ?" for _ in needles)
        rows = self.db.execute(f"SELECT body FROM events WHERE tenant = ? AND lower(source) = lower(?) AND ts >= ? AND ({like})",
                               [tenant, source, since, *[f"%{n}%" for n in needles]])
        return [UnifiedEvent.model_validate_json(r["body"]) for r in rows]

    def latest_event_ts(self, tenant: str) -> Optional[str]:
        row = self.db.execute("SELECT MAX(ts) FROM events WHERE tenant = ?", (tenant,)).fetchone()
        return row[0] if row else None

    def has_events(self, tenant: str) -> bool:
        return self.db.execute("SELECT 1 FROM events WHERE tenant = ? LIMIT 1", (tenant,)).fetchone() is not None

    def prune_events(self, tenant: str, older_than: str) -> int:
        """Forget raw events older than the cut-off. Incidents keep their own copy of the events they are built on."""
        n = self.db.execute("DELETE FROM events WHERE tenant = ? AND ts < ?", (tenant, older_than)).rowcount
        if n:
            self.db.commit()
        return n

    def count_alerts_since(self, tenant: str, since: str) -> int:
        return self.db.execute(
            "SELECT COUNT(*) FROM events WHERE tenant = ? AND ts >= ? AND severity NOT IN ('info')",
            (tenant, since)).fetchone()[0]

    def sources(self, tenant: str) -> list[dict]:
        return [dict(r) for r in self.db.execute("SELECT source, source_type, first_seen, last_seen, events FROM sources "
                                                 "WHERE tenant = ? ORDER BY source_type", (tenant,))]

    # ------------------------------------------------------------------ incidents
    def save_incident(self, tenant: str, inc: Incident) -> None:
        self.db.execute(
            "INSERT INTO incidents(tenant, id, opened_at, severity, status, body) VALUES (?,?,?,?,?,?) "
            "ON CONFLICT(tenant, id) DO UPDATE SET severity=excluded.severity, status=excluded.status, body=excluded.body",
            (tenant, inc.id, inc.opened_at.isoformat(), inc.verdict.severity.value if inc.verdict else None,
             inc.status, inc.model_dump_json()))
        self.db.commit()

    def incident(self, tenant: str, inc_id: str) -> Optional[Incident]:
        row = self.db.execute("SELECT body FROM incidents WHERE tenant = ? AND id = ?", (tenant, inc_id)).fetchone()
        return Incident.model_validate_json(row["body"]) if row else None

    def incidents(self, tenant: str, status: Optional[str] = None) -> list[Incident]:
        q, args = "SELECT body FROM incidents WHERE tenant = ?", [tenant]
        if status:
            q += " AND status = ?"
            args.append(status)
        q += " ORDER BY opened_at DESC"
        return [Incident.model_validate_json(r["body"]) for r in self.db.execute(q, args)]

    # ------------------------------------------------------------------ notifications
    def add_notification(self, tenant: str, kind: str, title: str, body: str = "", link: str = "") -> int:
        cur = self.db.execute("INSERT INTO notifications(tenant, ts, kind, title, body, link) VALUES (?,?,?,?,?,?)",
                              (tenant, now_iso(), kind, title[:300], body[:1000], link))
        self.db.commit()
        return cur.lastrowid

    def withdraw_notifications_for(self, tenant: str, link: str, body: str) -> int:
        """The incident behind these messages is gone (Warden now knows it was normal): say so, keep no dead link."""
        cur = self.db.execute("UPDATE notifications SET kind = 'handled', body = ?, link = '' WHERE tenant = ? AND link = ?",
                              (body[:1000], tenant, link))
        self.db.commit()
        return cur.rowcount

    def dangling_incident_links(self, tenant: str) -> list[str]:
        """Messages that still point at an incident that no longer exists."""
        return [r[0] for r in self.db.execute(
            "SELECT DISTINCT n.link FROM notifications n WHERE n.tenant = ? AND n.link LIKE '/incidents/%' AND NOT EXISTS "
            "(SELECT 1 FROM incidents i WHERE i.tenant = n.tenant AND '/incidents/' || i.id = n.link)", (tenant,))]

    def notifications(self, tenant: str, limit: int = 50) -> list[dict]:
        return [dict(r) for r in self.db.execute(
            "SELECT id, ts, kind, title, body, link, read FROM notifications WHERE tenant = ? AND dismissed = 0 "
            "ORDER BY id DESC LIMIT ?", (tenant, limit))]

    def unread_count(self, tenant: str) -> int:
        return self.db.execute("SELECT COUNT(*) FROM notifications WHERE tenant = ? AND dismissed = 0 AND read = 0",
                               (tenant,)).fetchone()[0]

    def mark_notifications_read(self, tenant: str) -> None:
        self.db.execute("UPDATE notifications SET read = 1 WHERE tenant = ? AND read = 0", (tenant,))
        self.db.commit()

    def dismiss_notification(self, tenant: str, nid: int) -> bool:
        n = self.db.execute("UPDATE notifications SET dismissed = 1 WHERE tenant = ? AND id = ? AND dismissed = 0", (tenant, nid)).rowcount
        self.db.commit()
        return n > 0

    def notification_links(self, tenant: str) -> set:
        rows = self.db.execute("SELECT link FROM notifications WHERE tenant = ? AND link != ''", (tenant,)).fetchall()
        return {r[0] for r in rows}

    def dismiss_all_notifications(self, tenant: str) -> int:
        n = self.db.execute("UPDATE notifications SET dismissed = 1 WHERE tenant = ? AND dismissed = 0", (tenant,)).rowcount
        self.db.commit()
        return n

    # ------------------------------------------------------------------ audit / ratings / runs
    # ---------------------------------------------------------------- deleted incidents (kept, so nothing vanishes)
    def archive_incident(self, tenant: str, inc, deleted_by: str, reason: str) -> None:
        self.db.execute("INSERT OR REPLACE INTO deleted_incidents VALUES (?,?,?,?,?,?,?,?)",
                        (tenant, inc.id, now_iso(), deleted_by, reason[:500],
                         inc.verdict.severity.value if inc.verdict else "", (inc.verdict.title if inc.verdict else inc.key)[:300],
                         inc.model_dump_json()))
        self.db.commit()

    # How long a deleted incident can still be restored. The line in the activity log stays for good.
    KEEP_DELETED_DAYS = 90
    KEEP_DELETED_SERIOUS_DAYS = 365      # high and critical: someone may ask about them much later

    def _keep_days(self, severity: str) -> int:
        return self.KEEP_DELETED_SERIOUS_DAYS if severity in ("high", "critical") else self.KEEP_DELETED_DAYS

    def deleted_incidents(self, tenant: str, limit: int = 200) -> list[dict]:
        out = []
        for r in self.db.execute("SELECT id, deleted_at, deleted_by, reason, severity, title FROM deleted_incidents "
                                 "WHERE tenant = ? ORDER BY deleted_at DESC LIMIT ?", (tenant, limit)):
            d = dict(r)
            gone = datetime.fromisoformat(d["deleted_at"]) + timedelta(days=self._keep_days(d["severity"] or ""))
            d["removed_for_good_at"] = gone.isoformat()
            out.append(d)
        return out

    def purge_deleted(self, tenant: str) -> list[str]:
        """Remove deleted incidents that are past their keep time. Returns their titles (for the activity log)."""
        now = datetime.now(timezone.utc)
        gone = []
        for r in self.db.execute("SELECT id, deleted_at, severity, title FROM deleted_incidents WHERE tenant = ?", (tenant,)).fetchall():
            if datetime.fromisoformat(r["deleted_at"]) + timedelta(days=self._keep_days(r["severity"] or "")) <= now:
                gone.append((r["id"], r["title"]))
        for inc_id, _ in gone:
            self.db.execute("DELETE FROM deleted_incidents WHERE tenant = ? AND id = ?", (tenant, inc_id))
        if gone:
            self.db.commit()
        return [t for _, t in gone]

    def take_deleted(self, tenant: str, inc_id: str):
        row = self.db.execute("SELECT body FROM deleted_incidents WHERE tenant = ? AND id = ?", (tenant, inc_id)).fetchone()
        if not row:
            return None
        self.db.execute("DELETE FROM deleted_incidents WHERE tenant = ? AND id = ?", (tenant, inc_id))
        self.db.commit()
        return Incident.model_validate_json(row[0])

    # ---------------------------------------------------------------- per-incident log: who was told, who looked
    def log_incident(self, tenant: str, inc_id: str, kind: str, who: str = "", detail: str = "") -> None:
        self.db.execute("INSERT INTO incident_log VALUES (?,?,?,?,?,?)", (tenant, inc_id, now_iso(), kind, who[:200], detail[:500]))
        self.db.commit()

    def incident_log(self, tenant: str, inc_id: str) -> list[dict]:
        return [dict(r) for r in self.db.execute(
            "SELECT ts, kind, who, detail FROM incident_log WHERE tenant = ? AND inc_id = ? ORDER BY ts, rowid", (tenant, inc_id))]

    def logged(self, tenant: str, inc_id: str, kind: str, who: str) -> bool:
        return self.db.execute("SELECT 1 FROM incident_log WHERE tenant = ? AND inc_id = ? AND kind = ? AND who = ? LIMIT 1",
                               (tenant, inc_id, kind, who)).fetchone() is not None

    def audit(self, tenant: str, actor: str, action: str, detail: dict | str = "") -> None:
        self.db.execute("INSERT INTO audit(tenant, ts, actor, action, detail) VALUES (?,?,?,?,?)",
                        (tenant, now_iso(), actor, action, json.dumps(detail) if isinstance(detail, dict) else detail))
        self.db.commit()

    def audit_log(self, tenant: str, limit: int = 200) -> list[dict]:
        return [dict(r) for r in self.db.execute(
            "SELECT ts, actor, action, detail FROM audit WHERE tenant = ? ORDER BY ts DESC, rowid DESC LIMIT ?",
            (tenant, limit))]

    def add_rating(self, tenant: str, kind: str, score: int, comment: str = "") -> None:
        self.db.execute("INSERT INTO ratings(tenant, ts, kind, score, comment) VALUES (?,?,?,?,?)",
                        (tenant, now_iso(), kind, score, comment))
        self.db.commit()

    def ratings(self, tenant: str, kind: str) -> list[int]:
        return [r[0] for r in self.db.execute("SELECT score FROM ratings WHERE tenant = ? AND kind = ?", (tenant, kind))]

    def save_run(self, tenant: str, trace: list[dict]) -> None:
        self.db.execute("INSERT INTO runs(tenant, ts, trace) VALUES (?,?,?)", (tenant, now_iso(), json.dumps(trace)))
        self.db.commit()

    def last_run(self, tenant: str) -> Optional[dict]:
        r = self.db.execute("SELECT ts, trace FROM runs WHERE tenant = ? ORDER BY rowid DESC LIMIT 1", (tenant,)).fetchone()
        return {"ts": r["ts"], "trace": json.loads(r["trace"])} if r else None

    def active_days(self, tenant: str, actor_prefix: str = "user:") -> int:
        """Distinct days with a human action in the last 30 days (retention signal)."""
        return self.db.execute(
            "SELECT COUNT(DISTINCT substr(ts, 1, 10)) FROM audit WHERE tenant = ? AND actor LIKE ? "
            "AND ts >= date('now', '-30 day')", (tenant, actor_prefix + "%")).fetchone()[0]
