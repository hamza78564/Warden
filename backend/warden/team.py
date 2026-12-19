"""Team access: colleagues open Warden from their own computers on the same network.

How it stays safe:
* Off until the owner turns it on, at the Warden computer itself.
* HTTPS on its own port (8444). Warden makes a small certificate authority of its own ("Warden team")
  and each colleague trusts it once. That authority is *name-constrained*: browsers only accept it for
  private network addresses and this computer's name, so even a stolen Warden key could not be used to
  fake google.com or a bank for them.
* Signing in from another computer always needs two-step sign-in (people without it must set it up first).
* Risky things (first-account setup, machine keys, installing updates, opening ports) stay on this computer.
"""
from __future__ import annotations

import base64
import hashlib
import ipaddress
import os
import socket
import threading
import time
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Optional

from .gateway import host_addresses

PORT = int(os.getenv("WARDEN_TEAM_PORT", "8444"))
LEAF_DAYS = 397
# where the Warden authority may vouch for anything: private networks (and Tailscale-style 100.64/10)
ALLOWED_NETWORKS = ["10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "100.64.0.0/10", "127.0.0.0/8",
                    "fc00::/7", "fe80::/10"]


def _crypto():
    try:
        from cryptography import x509
        from cryptography.hazmat.primitives import hashes, serialization
        from cryptography.hazmat.primitives.asymmetric import ec
        from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID
    except ImportError as exc:
        raise RuntimeError("A package for encrypted connections is missing. Run Install-Warden.bat once "
                           "(it adds it), then try again.") from exc
    return x509, hashes, serialization, ec, ExtendedKeyUsageOID, NameOID


def computer_names() -> list[str]:
    """This computer's name as colleagues may type it (DNS-safe, lower case)."""
    raw = socket.gethostname().split(".")[0].lower()
    name = "".join(ch for ch in raw if ch.isalnum() or ch == "-").strip("-")
    return [name, f"{name}.local"] if name else []


def usable_addresses() -> list[str]:
    """Addresses the certificate may name: only private ones (the authority refuses anything else)."""
    nets = [ipaddress.ip_network(n) for n in ALLOWED_NETWORKS]
    out = []
    for a in host_addresses():
        try:
            ip = ipaddress.ip_address(a)
        except ValueError:
            continue
        if any(ip in n for n in nets) and a not in out:
            out.append(a)
    return out


class TeamCertificates:
    """The Warden team authority (kept 10 years, its key sealed with Windows DPAPI) and the server certificate
    it signs (renewed by itself when the computer's address changes)."""

    def __init__(self, folder: Path, box):
        self.folder, self.box = Path(folder), box
        self.ca_cert_path = self.folder / "team-ca.pem"
        self.ca_key_path = self.folder / "team-ca-key.sealed"
        self.cert_path = self.folder / "team-cert.pem"
        self.key_path = self.folder / "team-key.pem"

    # -------------------------------------------------------------- the authority
    def ensure_ca(self):
        x509, hashes, serialization, ec, _, NameOID = _crypto()
        self.folder.mkdir(parents=True, exist_ok=True)
        if self.ca_cert_path.exists() and self.ca_key_path.exists():
            key_pem = self.box.open(self.ca_key_path.read_text().strip())
            if key_pem:
                return (x509.load_pem_x509_certificate(self.ca_cert_path.read_bytes()),
                        serialization.load_pem_private_key(key_pem.encode(), password=None))
            # this computer can no longer read the key (e.g. Windows was reinstalled): start a new authority
        key = ec.generate_private_key(ec.SECP256R1())
        names = computer_names()
        name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, f"Warden team ({names[0] if names else 'local'})"),
                          x509.NameAttribute(NameOID.ORGANIZATION_NAME, "Warden (only this team's computers)")])
        now = datetime.now(timezone.utc)
        permitted = [x509.IPAddress(ipaddress.ip_network(n)) for n in ALLOWED_NETWORKS] + [x509.DNSName(n) for n in names]
        cert = (x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(key.public_key())
                .serial_number(x509.random_serial_number())
                .not_valid_before(now - timedelta(days=1)).not_valid_after(now + timedelta(days=3650))
                .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
                .add_extension(x509.KeyUsage(digital_signature=True, key_cert_sign=True, crl_sign=True,
                                             content_commitment=False, key_encipherment=False, data_encipherment=False,
                                             key_agreement=False, encipher_only=False, decipher_only=False), critical=True)
                .add_extension(x509.NameConstraints(permitted_subtrees=permitted, excluded_subtrees=None), critical=True)
                .add_extension(x509.SubjectKeyIdentifier.from_public_key(key.public_key()), critical=False)
                .sign(key, hashes.SHA256()))
        key_pem = key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                    serialization.NoEncryption()).decode()
        self.ca_key_path.write_text(self.box.seal(key_pem))
        self.ca_cert_path.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
        for p in (self.cert_path, self.key_path):    # anything signed by an older authority is useless now
            p.unlink(missing_ok=True)
        return cert, key

    def ca_der(self) -> bytes:
        _, _, serialization, *_ = _crypto()
        cert, _ = self.ensure_ca()
        return cert.public_bytes(serialization.Encoding.DER)

    def ca_fingerprint(self) -> str:
        """SHA-1 thumbprint, the way Windows shows it in the certificate window (so people can compare)."""
        return hashlib.sha1(self.ca_der()).hexdigest().upper()

    # -------------------------------------------------------------- the server certificate
    def _ca_dns_names(self, ca) -> set[str]:
        x509 = _crypto()[0]
        try:
            nc = ca.extensions.get_extension_for_class(x509.NameConstraints).value
            return {g.value for g in (nc.permitted_subtrees or []) if isinstance(g, x509.DNSName)}
        except x509.ExtensionNotFound:
            return set()

    def ensure_server_cert(self) -> tuple[Path, Path, list[str]]:
        x509, hashes, serialization, ec, EKU, NameOID = _crypto()
        ca, ca_key = self.ensure_ca()
        ips = usable_addresses()
        dns = [n for n in computer_names() if n in self._ca_dns_names(ca)]
        wanted = set(ips) | set(dns)
        if self.cert_path.exists() and self.key_path.exists():
            try:
                cur = x509.load_pem_x509_certificate(self.cert_path.read_bytes())
                san = cur.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
                have = {str(v) for v in san.get_values_for_type(x509.IPAddress)} | set(san.get_values_for_type(x509.DNSName))
                fresh = cur.not_valid_after_utc - datetime.now(timezone.utc) > timedelta(days=30)
                if fresh and wanted <= have and cur.issuer == ca.subject:
                    return self.cert_path, self.key_path, sorted(have)
            except Exception:
                pass
        key = ec.generate_private_key(ec.SECP256R1())
        now = datetime.now(timezone.utc)
        sans = [x509.IPAddress(ipaddress.ip_address(a)) for a in ips] + [x509.DNSName(n) for n in dns]
        if not sans:
            sans = [x509.IPAddress(ipaddress.ip_address("127.0.0.1"))]
        cert = (x509.CertificateBuilder()
                .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "Warden")]))
                .issuer_name(ca.subject).public_key(key.public_key())
                .serial_number(x509.random_serial_number())
                .not_valid_before(now - timedelta(days=1)).not_valid_after(now + timedelta(days=LEAF_DAYS))
                .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
                .add_extension(x509.KeyUsage(digital_signature=True, key_cert_sign=False, crl_sign=False,
                                             content_commitment=False, key_encipherment=False, data_encipherment=False,
                                             key_agreement=False, encipher_only=False, decipher_only=False), critical=True)
                .add_extension(x509.ExtendedKeyUsage([EKU.SERVER_AUTH]), critical=False)
                .add_extension(x509.SubjectAlternativeName(sans), critical=False)
                .add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(ca_key.public_key()), critical=False)
                .sign(ca_key, hashes.SHA256()))
        self.key_path.write_bytes(key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                                    serialization.NoEncryption()))
        # the server sends the authority along with its own certificate
        self.cert_path.write_bytes(cert.public_bytes(serialization.Encoding.PEM) + ca.public_bytes(serialization.Encoding.PEM))
        return self.cert_path, self.key_path, sorted(wanted)

    def windows_setup_command(self, url: str) -> str:
        """One line a colleague pastes into PowerShell (no administrator needed). Windows then asks them
        to confirm the 'Warden team' certificate, and their browser opens Warden."""
        b64 = base64.b64encode(self.ca_der()).decode()
        return ("$c='" + b64 + "'; $f=Join-Path $env:TEMP 'warden-team.cer'; "
                "[IO.File]::WriteAllBytes($f,[Convert]::FromBase64String($c)); "
                "Import-Certificate -FilePath $f -CertStoreLocation Cert:\\CurrentUser\\Root | Out-Null; "
                "Remove-Item $f; Start-Process '" + url + "'")


class RemoteMarker:
    """Wraps the app for the team port: every request coming through here is marked as 'from another computer'."""

    def __init__(self, app):
        self.app = app

    async def __call__(self, scope, receive, send):
        if scope["type"] in ("http", "websocket"):
            scope = dict(scope)
            scope["warden.remote"] = True
        await self.app(scope, receive, send)


class TeamServer:
    """Runs the same Warden app over HTTPS on the network, in its own thread (like the entrance)."""

    def __init__(self, app, certs: TeamCertificates, port: int = PORT, bind: str = "0.0.0.0"):
        self.app, self.certs, self.port, self.bind = app, certs, port, bind
        self.server = None
        self.thread: Optional[threading.Thread] = None
        self.error = ""
        self.names: list[str] = []

    @property
    def running(self) -> bool:
        return bool(self.server and self.thread and self.thread.is_alive() and getattr(self.server, "started", False))

    def start(self) -> None:
        if self.running:
            return
        import ssl
        import uvicorn
        self.error = ""
        cert, key, self.names = self.certs.ensure_server_cert()
        config = uvicorn.Config(RemoteMarker(self.app), host=self.bind, port=self.port,
                                ssl_certfile=str(cert), ssl_keyfile=str(key), ssl_version=ssl.PROTOCOL_TLS_SERVER,
                                log_level="warning", lifespan="off", access_log=False, server_header=False,
                                date_header=False, limit_concurrency=100, timeout_keep_alive=10, h11_max_incomplete_event_size=65536)
        self.server = uvicorn.Server(config)
        self.thread = threading.Thread(target=self._run, name="warden-team", daemon=True)
        self.thread.start()
        for _ in range(100):
            if self.server.started or not self.thread.is_alive():
                break
            time.sleep(0.05)
        if not self.running:
            self.error = self.error or f"Could not open port {self.port}. Another program may be using it."
            raise RuntimeError(self.error)

    def _run(self) -> None:
        try:
            self.server.run()
        except BaseException as exc:
            self.error = f"Could not open port {self.port}: {exc}" if str(exc) else f"Could not open port {self.port}."

    def stop(self) -> None:
        if self.server:
            self.server.should_exit = True
        if self.thread:
            self.thread.join(timeout=5)
        self.server, self.thread = None, None

    def allowed_hosts(self) -> set[str]:
        """Names the browser may use for the team address (anything else is refused: no DNS rebinding)."""
        return {n.lower() for n in (self.names or [])}

    def urls(self) -> list[str]:
        """Best address first: the one this computer uses on its network, then the others, then its name."""
        names = set(self.names or usable_addresses())
        ordered = [a for a in usable_addresses() if a in names] + sorted(n for n in names if not n[0].isdigit() and ":" not in n)
        out = []
        for n in ordered:
            try:
                ip = ipaddress.ip_address(n)
                host = f"[{n}]" if ip.version == 6 else n
                if ip.is_loopback:
                    continue
            except ValueError:
                host = n
            out.append(f"https://{host}:{self.port}")
        return out
