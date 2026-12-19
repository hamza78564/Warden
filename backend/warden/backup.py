"""Automatic backups of the Warden database (safe while the server is running)."""
from __future__ import annotations

import logging
import sqlite3
import threading
import time
from datetime import datetime, timezone
from pathlib import Path

log = logging.getLogger(__name__)
KEEP = 7
EVERY_HOURS = 24


def backup_dir(db_path: str) -> Path:
    return Path(db_path).parent / "backups"


def list_backups(db_path: str) -> list[Path]:
    d = backup_dir(db_path)
    return sorted(d.glob("warden-*.db"), reverse=True) if d.exists() else []


def make_backup(db_path: str) -> Path | None:
    """Copy the live database with SQLite's own backup API (consistent even while writing)."""
    if db_path == ":memory:" or not Path(db_path).exists():
        return None
    d = backup_dir(db_path)
    d.mkdir(parents=True, exist_ok=True)
    target = d / f"warden-{datetime.now(timezone.utc):%Y%m%d-%H%M%S}.db"
    src = sqlite3.connect(db_path)
    dst = sqlite3.connect(str(target))
    try:
        src.backup(dst)
    finally:
        dst.close()
        src.close()
    for old in list_backups(db_path)[KEEP:]:
        try:
            old.unlink()
        except OSError:
            pass
    return target


def last_backup_age_hours(db_path: str) -> float | None:
    b = list_backups(db_path)
    if not b:
        return None
    return (time.time() - b[0].stat().st_mtime) / 3600


def backup_if_due(db_path: str) -> Path | None:
    age = last_backup_age_hours(db_path)
    if age is None or age >= EVERY_HOURS:
        return make_backup(db_path)
    return None


def start_background(db_path: str) -> threading.Thread:
    def loop() -> None:
        while True:
            try:
                backup_if_due(db_path)
            except Exception as exc:  # never crash the server because of a backup
                log.warning("backup failed: %s", exc)
            time.sleep(3600)
    t = threading.Thread(target=loop, name="warden-backup", daemon=True)
    t.start()
    return t
