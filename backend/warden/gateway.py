"""The entrance for other computers.

Warden's web pages only answer on this computer (127.0.0.1). Other computers (a Linux server, a colleague's
laptop, a Kali virtual machine) send their security events to a *separate* listener instead:

* HTTPS with a certificate made on this computer. Collectors don't trust it because of a certificate authority;
  they check its exact fingerprint (pinning), which they were given when they were added. A look-alike server
  can't receive anything, not even the device key.
* One key per device, stored only as a hash. Removing a device stops it at once.
* It only accepts events and heartbeats. Nothing can be read back, and the pages are not reachable from here.
* Size and rate limits, so one noisy or misbehaving computer can't flood Warden.

Off by default; turned on from Settings -> Other computers.
"""
from __future__ import annotations

import hashlib
import json
import logging
import os
import re
import secrets
import socket
import threading
import time
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Optional

log = logging.getLogger("warden.gateway")

PORT = int(os.getenv("WARDEN_GATEWAY_PORT", "8443"))
MAX_BODY = 5 * 1024 * 1024
MAX_RECORDS = 5000
RATE_PER_MINUTE = 60
SOURCE_TYPES = ("linux", "windows")
COLLECTOR_DIR = Path(__file__).resolve().parents[2] / "collectors"
LINUX_COLLECTOR = COLLECTOR_DIR / "linux" / "warden-collector.py"
WINDOWS_COLLECTOR = COLLECTOR_DIR / "windows" / "Collect-WindowsEvents.ps1"
WINDOWS_JOIN = COLLECTOR_DIR / "windows" / "Join-Warden.ps1"
SERVED = {"linux": LINUX_COLLECTOR, "windows": WINDOWS_COLLECTOR, "windows-join": WINDOWS_JOIN}
VIRTUALBOX_HOST = "10.0.2.2"   # how a VirtualBox virtual machine (NAT) sees the computer it runs on

SCHEMA = """
CREATE TABLE IF NOT EXISTS devices (
  id TEXT PRIMARY KEY, tenant TEXT NOT NULL, name TEXT NOT NULL, kind TEXT NOT NULL,
  key_hash TEXT NOT NULL UNIQUE, created_at TEXT NOT NULL, last_seen TEXT, host TEXT,
  revoked INTEGER NOT NULL DEFAULT 0
);
"""


def _now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def _hash(key: str) -> str:
    return hashlib.sha256(key.encode()).hexdigest()


def clean_name(name: str) -> str:
    name = re.sub(r"[^A-Za-z0-9._-]+", "-", (name or "").strip()).strip("-.")[:40]
    if not name:
        raise ValueError("Give the computer a short name, like kali or web-server.")
    return name


class Devices:
    """Paired computers and their keys (only the hash of each key is kept)."""

    def __init__(self, store):
        self.store = store
        store.db.executescript(SCHEMA)

    @property
    def db(self):
        return self.store.db

    def add(self, tenant: str, name: str, kind: str = "linux") -> tuple[dict, str]:
        if kind not in SOURCE_TYPES:
            raise ValueError("Unknown kind of computer.")
        name = clean_name(name)
        if self.db.execute("SELECT 1 FROM devices WHERE tenant = ? AND name = ? AND revoked = 0", (tenant, name)).fetchone():
            raise ValueError(f"There is already a computer called {name}. Remove it first or pick another name.")
        key = "wdev_" + secrets.token_urlsafe(32)
        dev_id = "dev-" + secrets.token_hex(6)
        self.db.execute("INSERT INTO devices(id, tenant, name, kind, key_hash, created_at) VALUES (?,?,?,?,?,?)",
                        (dev_id, tenant, name, kind, _hash(key), _now()))
        self.db.commit()
        return self.get(dev_id), key

    def get(self, dev_id: str) -> Optional[dict]:
        r = self.db.execute("SELECT * FROM devices WHERE id = ?", (dev_id,)).fetchone()
        return self._public(r) if r else None

    @staticmethod
    def _public(r) -> dict:
        return {"id": r["id"], "tenant": r["tenant"], "name": r["name"], "kind": r["kind"],
                "created_at": r["created_at"], "last_seen": r["last_seen"], "host": r["host"]}

    def list(self, tenant: str) -> list[dict]:
        rows = self.db.execute("SELECT * FROM devices WHERE tenant = ? AND revoked = 0 ORDER BY created_at", (tenant,))
        return [self._public(r) for r in rows]

    def remove(self, tenant: str, dev_id: str) -> None:
        cur = self.db.execute("UPDATE devices SET revoked = 1 WHERE id = ? AND tenant = ? AND revoked = 0", (dev_id, tenant))
        self.db.commit()
        if cur.rowcount == 0:
            raise ValueError("That computer was not found.")

    def by_key(self, key: Optional[str]) -> Optional[dict]:
        if not key or not key.startswith("wdev_") or len(key) > 200:
            return None
        r = self.db.execute("SELECT * FROM devices WHERE key_hash = ? AND revoked = 0", (_hash(key),)).fetchone()
        return self._public(r) if r else None

    def bind(self, dev: dict, host: Optional[str]) -> Optional[str]:
        """The computer name this key files everything under. The first name it reports is kept, and it may not be
        a name another paired computer (or the Warden computer itself) already uses: a stolen, unused key must not
        pass itself off as an existing computer (its events, health and pending "Do it for me" steps)."""
        if dev.get("host"):
            return dev["host"]
        if not host:
            return None
        import platform
        want = str(host)[:70]
        taken = {str(r[0]).split(".")[0].lower() for r in self.db.execute(
            "SELECT host FROM devices WHERE tenant = ? AND revoked = 0 AND host IS NOT NULL AND id != ?",
            (dev["tenant"], dev["id"]))}
        taken.add(platform.node().split(".")[0].lower())
        name, n = want, 2
        while name.split(".")[0].lower() in taken:
            name, n = f"{want} ({n})", n + 1
        self.db.execute("UPDATE devices SET host = COALESCE(host, ?) WHERE id = ?", (name, dev["id"]))
        self.db.commit()
        row = self.db.execute("SELECT host FROM devices WHERE id = ?", (dev["id"],)).fetchone()
        dev["host"] = row[0] if row else name
        return dev["host"]

    def seen(self, dev_id: str, host: Optional[str]) -> None:
        # the first host name a key reports is kept: a key cannot later claim to be another computer
        self.db.execute("UPDATE devices SET last_seen = ?, host = COALESCE(host, ?) WHERE id = ?",
                        (_now(), (host or None) and str(host)[:80], dev_id))
        self.db.commit()


# ----------------------------------------------------------------------------- certificate
def ensure_certificate(folder: Path) -> tuple[Path, Path, str]:
    """A self-signed certificate for the entrance; made once and kept. Returns (cert, key, sha256 fingerprint)."""
    folder.mkdir(parents=True, exist_ok=True)
    cert_path, key_path = folder / "gateway-cert.pem", folder / "gateway-key.pem"
    if not (cert_path.exists() and key_path.exists()):
        try:
            from cryptography import x509
            from cryptography.hazmat.primitives import hashes, serialization
            from cryptography.hazmat.primitives.asymmetric import ec
            from cryptography.x509.oid import NameOID
        except ImportError as exc:
            raise RuntimeError("A package for encrypted connections is missing. Run Install-Warden.bat once "
                               "(it adds it), then try again.") from exc
        key = ec.generate_private_key(ec.SECP256R1())
        name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "Warden entrance")])
        now = datetime.now(timezone.utc)
        cert = (x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(key.public_key())
                .serial_number(x509.random_serial_number()).not_valid_before(now - timedelta(days=1))
                .not_valid_after(now + timedelta(days=3650))
                .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
                .sign(key, hashes.SHA256()))
        key_path.write_bytes(key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                               serialization.NoEncryption()))
        try:
            os.chmod(key_path, 0o600)
        except OSError:
            pass
        cert_path.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    return cert_path, key_path, fingerprint(cert_path)


def fingerprint(cert_path: Path) -> str:
    import ssl
    der = ssl.PEM_cert_to_DER_cert(cert_path.read_text())
    return hashlib.sha256(der).hexdigest()


def host_addresses() -> list[str]:
    """Addresses other computers can try to reach this one at, best guess first."""
    found: list[str] = []
    try:   # the address used to reach the internet (no packet is actually sent)
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.connect(("192.0.2.1", 9))
        found.append(s.getsockname()[0])
        s.close()
    except OSError:
        pass
    try:
        for info in socket.getaddrinfo(socket.gethostname(), None, socket.AF_INET):
            found.append(info[4][0])
    except OSError:
        pass
    out = []
    for a in found:
        if a.startswith(("127.", "169.254.", "0.")) or a in out:
            continue
        out.append(a)
    return out + [VIRTUALBOX_HOST]


def served_file(name: str) -> tuple[bytes, str]:
    data = SERVED[name].read_bytes()
    return data, hashlib.sha256(data).hexdigest()


def linux_collector() -> tuple[bytes, str]:
    return served_file("linux")


def windows_install_command(addresses: list[str], port: int, fp: str, key: str, name: str) -> str:
    """One line for PowerShell opened as Administrator on the Windows laptop. The two downloads are checked by
    their SHA-256 before anything runs; after that, every connection checks Warden's certificate fingerprint."""
    _, join_hash = served_file("windows-join")
    _, coll_hash = served_file("windows")
    hosts = ",".join(f"'{a}'" for a in addresses)
    return ("$d=\"$env:TEMP\\warden-join\"; New-Item -ItemType Directory -Force $d | Out-Null; "
            "[Net.ServicePointManager]::SecurityProtocol='Tls12'; $o=@{UseBasicParsing=$true; TimeoutSec=5}; "
            # Windows PowerShell 5 cannot use a PowerShell block as the certificate check (it fails with "An
            # unexpected error occurred on a send"), so a tiny compiled one is used. Safe: both files are then
            # checked by SHA-256, and the collector itself checks Warden's certificate fingerprint.
            "if($PSVersionTable.PSVersion.Major -ge 6){$o.SkipCertificateCheck=$true}else{ "
            "if(-not ('WardenJoinTrust' -as [type])){ Add-Type 'using System.Net; public static class WardenJoinTrust { "
            "public static void On() { ServicePointManager.SecurityProtocol = SecurityProtocolType.Tls12; "
            "ServicePointManager.ServerCertificateValidationCallback = delegate { return true; }; } }' }; [WardenJoinTrust]::On() }; "
            f"foreach($h in {hosts}){{ try{{ Invoke-WebRequest @o \"https://${{h}}:{port}/v1/collector/windows-join\" -OutFile \"$d\\Join-Warden.ps1\"; "
            f"Invoke-WebRequest @o \"https://${{h}}:{port}/v1/collector/windows\" -OutFile \"$d\\Collect-WindowsEvents.ps1\"; break }}catch{{}} }}; "
            f"if((Test-Path \"$d\\Join-Warden.ps1\") -and (Get-FileHash \"$d\\Join-Warden.ps1\" -Algorithm SHA256).Hash -eq '{join_hash}' -and "
            f"(Get-FileHash \"$d\\Collect-WindowsEvents.ps1\" -Algorithm SHA256).Hash -eq '{coll_hash}'){{ "
            f"powershell.exe -NoProfile -ExecutionPolicy Bypass -File \"$d\\Join-Warden.ps1\" -Servers '{','.join(addresses)}' "
            f"-Port {port} -Fingerprint {fp} -Name '{name}' -Key '{key}' }} "
            "else { Write-Host 'Download check failed. Nothing was installed.' -ForegroundColor Red }")


def linux_install_command(addresses: list[str], port: int, fp: str, key: str, name: str) -> str:
    """One line to paste on the Linux computer. The download itself is checked by its SHA-256, and every
    connection after that checks the entrance's certificate fingerprint, so nothing relies on -k."""
    _, script_hash = linux_collector()
    hosts = " ".join(addresses)
    return (f'for h in {hosts}; do curl -fsSk --connect-timeout 3 "https://$h:{port}/v1/collector/linux" '
            f'-o /tmp/warden-collector.py && break; done && '
            f'echo "{script_hash}  /tmp/warden-collector.py" | sha256sum -c --quiet - && '
            f"printf '%s' '{key}' | sudo python3 /tmp/warden-collector.py install "
            f'--servers {",".join(addresses)} --port {port} --fingerprint {fp} --name {name}')


# ----------------------------------------------------------------------------- the web app
def make_app(service, devices: Devices):
    from starlette.applications import Starlette
    from starlette.concurrency import run_in_threadpool
    from starlette.requests import Request
    from starlette.responses import JSONResponse, Response
    from starlette.routing import Route

    hits: dict[str, list[float]] = {}
    lock = threading.Lock()

    def limited(dev_id: str) -> bool:
        now = time.monotonic()
        with lock:
            q = [t for t in hits.get(dev_id, []) if now - t < 60]
            q.append(now)
            hits[dev_id] = q
            return len(q) > RATE_PER_MINUTE

    bad: dict[str, list[float]] = {}

    def device_for(request: Request) -> Optional[dict]:
        """The paired computer behind this key. Addresses that keep sending wrong keys are slowed down."""
        ip = request.client.host if request.client else "?"
        now = time.monotonic()
        with lock:
            recent = [t for t in bad.get(ip, []) if now - t < 300]
            bad[ip] = recent
            if len(recent) >= 20:
                return None
        auth = request.headers.get("authorization", "")
        dev = devices.by_key(auth[7:].strip() if auth.lower().startswith("bearer ") else None)
        if not dev:
            with lock:
                bad.setdefault(ip, []).append(now)
                if len(bad) > 10000:          # keep memory bounded
                    bad.clear()
        return dev

    async def body_json(request: Request):
        size = int(request.headers.get("content-length") or 0)
        if size > MAX_BODY:
            return None, JSONResponse({"detail": "Too much at once; send smaller batches."}, 413)
        raw = await request.body()
        if len(raw) > MAX_BODY:
            return None, JSONResponse({"detail": "Too much at once; send smaller batches."}, 413)
        try:
            return json.loads(raw.decode("utf-8", errors="replace") or "null"), None
        except json.JSONDecodeError:
            return None, JSONResponse({"detail": "Not JSON."}, 400)

    async def ping(request: Request):
        return JSONResponse({"warden": "entrance"})

    async def collector(request: Request):
        name = request.path_params["name"]
        if name not in SERVED:
            return JSONResponse({"detail": "Not here."}, 404)
        data, digest = served_file(name)
        kind = "text/x-python" if name == "linux" else "text/plain; charset=utf-8"
        return Response(data, media_type=kind, headers={"X-Content-SHA256": digest})

    async def ingest(request: Request):
        dev = device_for(request)
        if not dev:
            return JSONResponse({"detail": "This computer is not (or no longer) allowed to send to Warden."}, 401)
        if limited(dev["id"]):
            return JSONResponse({"detail": "Too many requests; slow down."}, 429)
        st = request.path_params["source_type"]
        if st not in SOURCE_TYPES:
            return JSONResponse({"detail": "Unknown kind of data."}, 404)
        if st != dev["kind"]:   # a Linux key sends Linux events only (a stolen key cannot fake a Windows PC)
            return JSONResponse({"detail": f"This key is for a {dev['kind']} computer."}, 403)
        payload, err = await body_json(request)
        if err:
            return err
        records = payload if isinstance(payload, list) else (payload or {}).get("events", [])
        if not isinstance(records, list) or len(records) > MAX_RECORDS:
            return JSONResponse({"detail": f"Send a list of at most {MAX_RECORDS} events."}, 413)
        records = [r for r in records if isinstance(r, dict)]
        host = devices.bind(dev, next((r.get("host") or r.get("computer") for r in records
                                       if r.get("host") or r.get("computer")), None))
        if host:   # events are always filed under this key's own computer, whatever name they carry
            field = "computer" if st == "windows" else "host"
            for r in records:
                r[field] = host
        try:
            out = await run_in_threadpool(service.ingest, dev["tenant"], st, records, f"device:{dev['name']}")
            if out.get("stored"):
                await run_in_threadpool(service.analyze, dev["tenant"], f"device:{dev['name']}")
        except Exception as exc:          # never leak details to the network; keep them in the log
            log.warning("ingest from %s failed: %s", dev["name"], exc)
            return JSONResponse({"detail": "Warden could not read that batch."}, 422)
        devices.seen(dev["id"], host)
        return JSONResponse({"received": out.get("received"), "stored": out.get("stored")})

    async def heartbeat(request: Request):
        dev = device_for(request)
        if not dev:
            return JSONResponse({"detail": "This computer is not (or no longer) allowed to send to Warden."}, 401)
        if limited(dev["id"]):
            return JSONResponse({"detail": "Too many requests; slow down."}, 429)
        payload, err = await body_json(request)
        if err:
            return err
        host = devices.bind(dev, str((payload or {}).get("host") or dev["name"])[:80])
        devices.seen(dev["id"], host)      # shown under Settings -> Other computers (not under "This computer")
        out = {"ok": True, "name": dev["name"]}
        if dev["kind"] in ("linux", "windows"):   # the collector updates itself when this changes (self_update /
            out["collector_sha256"] = served_file(dev["kind"])[1]   # Update-WardenCollector there)
        if dev["kind"] == "linux":
            out["recheck"] = await run_in_threadpool(service.take_recheck, dev["tenant"], str(dev.get("host") or host))
        return JSONResponse(out)

    async def health(request: Request):
        dev = device_for(request)
        if not dev:
            return JSONResponse({"detail": "This computer is not (or no longer) allowed to send to Warden."}, 401)
        if limited(dev["id"]):
            return JSONResponse({"detail": "Too many requests; slow down."}, 429)
        if dev["kind"] not in ("windows", "linux"):
            return JSONResponse({"detail": "Health checks are for Windows and Linux computers."}, 403)
        payload, err = await body_json(request)
        if err:
            return err
        data = (payload or {}).get("data")
        if not isinstance(data, dict):
            return JSONResponse({"detail": "Send {host, data}."}, 422)
        data["platform"] = dev["kind"]          # a Linux key cannot send a Windows report, or the other way round
        host = devices.bind(dev, str((payload or {}).get("host") or dev["name"])[:80])   # always this key's own computer
        try:
            out = await run_in_threadpool(service.report_health, dev["tenant"], host, data)
        except Exception as exc:
            log.warning("health report from %s failed: %s", dev["name"], exc)
            return JSONResponse({"detail": "Warden could not read that report."}, 422)
        return JSONResponse(out)

    async def fixes_next(request: Request):
        dev = device_for(request)
        if not dev or dev["kind"] != "windows":
            return JSONResponse({"detail": "This computer is not (or no longer) allowed to send to Warden."}, 401)
        if limited(dev["id"]):
            return JSONResponse({"detail": "Too many requests; slow down."}, 429)
        host = str(dev.get("host") or dev["name"])[:80]       # only this key's own computer
        out = await run_in_threadpool(service.next_fixes, dev["tenant"], host)
        again = await run_in_threadpool(service.take_recheck, dev["tenant"], host)
        return JSONResponse({"fixes": out, "recheck": again})

    async def fixes_result(request: Request):
        dev = device_for(request)
        if not dev or dev["kind"] != "windows":
            return JSONResponse({"detail": "This computer is not (or no longer) allowed to send to Warden."}, 401)
        payload, err = await body_json(request)
        if err:
            return err
        p = payload or {}
        host = str(dev.get("host") or dev["name"])[:80]
        await run_in_threadpool(service.fix_result, dev["tenant"], host, str(p.get("id") or "")[:40],
                                bool(p.get("ok")), str(p.get("message") or "")[:2000])
        return JSONResponse({"ok": True})

    async def not_found(request: Request):
        return JSONResponse({"detail": "Not here."}, 404)

    return Starlette(routes=[
        Route("/v1/ping", ping), Route("/v1/collector/{name}", collector),
        Route("/v1/ingest/{source_type}", ingest, methods=["POST"]),
        Route("/v1/heartbeat", heartbeat, methods=["POST"]),
        Route("/v1/health", health, methods=["POST"]),
        Route("/v1/fixes/next", fixes_next, methods=["POST"]),
        Route("/v1/fixes/result", fixes_result, methods=["POST"]),
        Route("/{path:path}", not_found, methods=["GET", "POST", "PUT", "DELETE", "PATCH"]),
    ])


class Gateway:
    """Starts and stops the entrance inside the running Warden (its own thread and port)."""

    def __init__(self, service, devices: Devices, folder: Path, port: int = PORT, bind: str = "0.0.0.0"):
        self.service, self.devices, self.folder, self.port, self.bind = service, devices, folder, port, bind
        self.server = None
        self.thread: Optional[threading.Thread] = None
        self.error = ""
        self.fp = ""

    @property
    def running(self) -> bool:
        return bool(self.server and self.thread and self.thread.is_alive() and getattr(self.server, "started", False))

    def start(self) -> None:
        if self.running:
            return
        import uvicorn
        self.error = ""
        try:
            cert, key, self.fp = ensure_certificate(self.folder)
        except Exception as exc:
            self.error = str(exc)
            raise
        config = uvicorn.Config(make_app(self.service, self.devices), host=self.bind, port=self.port,
                                ssl_certfile=str(cert), ssl_keyfile=str(key), log_level="warning",
                                lifespan="off", access_log=False, server_header=False, date_header=False)
        self.server = uvicorn.Server(config)
        self.thread = threading.Thread(target=self._run, name="warden-entrance", daemon=True)
        self.thread.start()
        for _ in range(100):
            if self.server.started or not self.thread.is_alive():
                break
            time.sleep(0.05)
        if not self.running:
            self.error = self.error or (f"Could not open port {self.port}. Another program may be using it.")
            raise RuntimeError(self.error)

    def _run(self) -> None:
        try:
            self.server.run()
        except BaseException as exc:      # uvicorn exits via SystemExit when the port is taken
            self.error = f"Could not open port {self.port}: {exc}" if str(exc) else f"Could not open port {self.port}."

    def stop(self) -> None:
        if self.server:
            self.server.should_exit = True
        if self.thread:
            self.thread.join(timeout=5)
        self.server, self.thread = None, None

    def status(self) -> dict:
        fp = self.fp
        if not fp and (self.folder / "gateway-cert.pem").exists():
            try:
                fp = fingerprint(self.folder / "gateway-cert.pem")
            except Exception:
                fp = ""
        return {"on": self.running, "port": self.port, "fingerprint": fp, "error": self.error,
                "addresses": host_addresses()}
