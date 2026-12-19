"""Automatic updates.

Every 12 hours Warden reads a small file online (``latest.json``) that says which version is newest and where
its installer is. Before anything is installed:

1. the file must carry a valid signature made with the publisher's private signing key (Ed25519). The matching
   public key is built into Warden, so a hacked website or a man in the middle can't offer a fake update;
2. the downloaded installer must match the SHA-256 written in that signed file;
3. the person clicks "Update now", and Windows asks them for permission (UAC).

The online address and the public key come from ``update.json`` next to Warden, written when the installer is
built (tools/Build-Installer.ps1). Without that file (for example when running from the source folder), updates
are simply off.
"""
from __future__ import annotations

import base64
import hashlib
import json
import logging
import os
import re
import tempfile
import threading
import time
import urllib.request
from datetime import datetime, timezone
from pathlib import Path
from typing import Callable, Optional

log = logging.getLogger("warden.updates")
APP_ROOT = Path(__file__).resolve().parents[2]
CONFIG = APP_ROOT / "update.json"
CHECK_EVERY = 12 * 3600
MAX_FEED = 64 * 1024
MAX_INSTALLER = 400 * 1024 * 1024
HEX64 = re.compile(r"^[0-9a-fA-F]{64}$")


def version_tuple(v: str) -> tuple[int, ...]:
    return tuple(int(x) for x in re.findall(r"\d+", v or "")[:4]) or (0,)


def signed_message(version: str, url: str, sha256: str) -> bytes:
    return f"warden-release\n{version}\n{url}\n{sha256.lower()}\n".encode()


def verify_feed(feed: dict, public_key_hex: str) -> None:
    """Raise ValueError unless the release file is complete and signed by the publisher."""
    from cryptography.exceptions import InvalidSignature
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
    for k in ("version", "url", "sha256", "signature"):
        if not isinstance(feed.get(k), str) or not feed[k]:
            raise ValueError(f"the release file has no {k}")
    if not feed["url"].startswith("https://"):
        raise ValueError("the installer address must start with https://")
    if not HEX64.match(feed["sha256"]):
        raise ValueError("the release file has a malformed SHA-256")
    try:
        Ed25519PublicKey.from_public_bytes(bytes.fromhex(public_key_hex)).verify(
            base64.b64decode(feed["signature"]), signed_message(feed["version"], feed["url"], feed["sha256"]))
    except (InvalidSignature, ValueError) as exc:
        raise ValueError("the release file's signature is not valid, so it was ignored") from exc


def _http_get(url: str, max_bytes: int, dest: Optional[Path] = None, timeout: float = 30) -> bytes | str:
    req = urllib.request.Request(url, headers={"User-Agent": "Warden-updater"})
    with urllib.request.urlopen(req, timeout=timeout) as r:   # noqa: S310 (https enforced by the caller)
        if dest is None:
            data = r.read(max_bytes + 1)
            if len(data) > max_bytes:
                raise ValueError("the release file is too large")
            return data
        h, size = hashlib.sha256(), 0
        with open(dest, "wb") as f:
            while True:
                chunk = r.read(1024 * 256)
                if not chunk:
                    break
                size += len(chunk)
                if size > max_bytes:
                    raise ValueError("the installer is larger than expected")
                h.update(chunk)
                f.write(chunk)
        return h.hexdigest()


class Updater:
    def __init__(self, current: str, config_path: Path = CONFIG,
                 get: Callable = _http_get, on_new: Optional[Callable[[dict], None]] = None):
        self.current = current
        self.config_path = config_path
        self.get = get
        self.on_new = on_new
        self.available: Optional[dict] = None
        self.checked_at: Optional[str] = None
        self.error = ""
        self.installing = False
        self._last = 0.0
        self._announced: set[str] = set()
        self._lock = threading.Lock()

    # -------------------------------------------------------------- config
    def config(self) -> Optional[dict]:
        try:
            cfg = json.loads(self.config_path.read_text())
        except (OSError, ValueError):
            return None
        if cfg.get("feed", "").startswith("https://") and HEX64.match(cfg.get("public_key", "")):
            return cfg
        return None

    def status(self) -> dict:
        a = self.available
        return {"current": self.current, "configured": self.config() is not None, "checked_at": self.checked_at,
                "error": self.error, "installing": self.installing,
                "available": {k: a.get(k) for k in ("version", "notes", "published")} if a else None}

    # -------------------------------------------------------------- check
    def check(self, force: bool = False) -> dict:
        cfg = self.config()
        if not cfg:
            return self.status()
        with self._lock:
            if not force and time.monotonic() - self._last < CHECK_EVERY and self.checked_at:
                return self.status()
            self._last = time.monotonic()
            try:
                feed = json.loads(self.get(cfg["feed"], MAX_FEED))
                verify_feed(feed, cfg["public_key"])
                self.available = feed if version_tuple(feed["version"]) > version_tuple(self.current) else None
                self.error = ""
            except Exception as exc:
                self.error = f"Could not check for updates: {exc}"
                log.info(self.error)
            self.checked_at = datetime.now(timezone.utc).isoformat(timespec="seconds")
        if self.available and self.available["version"] not in self._announced:
            self._announced.add(self.available["version"])
            if self.on_new:
                try:
                    self.on_new(self.available)
                except Exception:
                    pass
        return self.status()

    # -------------------------------------------------------------- install
    def download(self, folder: Optional[Path] = None) -> Path:
        a = self.available
        if not a:
            raise RuntimeError("There is no new version to install.")
        folder = folder or Path(tempfile.gettempdir()) / "warden-update"
        folder.mkdir(parents=True, exist_ok=True)
        dest = folder / f"Warden-Setup-{re.sub(r'[^0-9A-Za-z.-]', '', a['version'])}.exe"
        digest = self.get(a["url"], MAX_INSTALLER, dest)
        if str(digest).lower() != a["sha256"].lower():
            try:
                dest.unlink()
            except OSError:
                pass
            raise RuntimeError("The downloaded installer did not match its signed fingerprint, so it was deleted.")
        return dest

    def install(self) -> dict:
        """Download, verify, then start the installer (Windows asks the person for permission)."""
        if os.name != "nt":
            raise RuntimeError("Updates can be installed this way on Windows only.")
        if self.installing:
            return {"started": True}
        exe = self.download()
        # check once more right before starting it, so the file cannot be swapped after the first check
        if hashlib.sha256(exe.read_bytes()).hexdigest() != self.available["sha256"].lower():
            raise RuntimeError("The installer changed after it was checked, so it was not started.")
        import ctypes
        rc = ctypes.windll.shell32.ShellExecuteW(None, "runas", str(exe),
                                                 "/SILENT /SUPPRESSMSGBOXES /NORESTART", None, 1)
        if rc <= 32:
            raise RuntimeError("Windows did not start the installer (permission was probably refused).")
        self.installing = True
        return {"started": True}

    def start_background(self) -> None:
        if not self.config():
            return

        def loop():
            time.sleep(60)
            while True:
                self.check()
                time.sleep(CHECK_EVERY)
        threading.Thread(target=loop, name="warden-updates", daemon=True).start()
