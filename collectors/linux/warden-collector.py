#!/usr/bin/env python3
"""Warden collector for Linux.

Sends this computer's security events (SSH sign-ins, sudo/su password failures, new users, admin-group
changes, ...) to your Warden, every 10 seconds. Uses only what ships with Python 3; nothing to install.

    sudo python3 warden-collector.py install --servers 192.168.1.20,10.0.2.2 --port 8443 \
        --fingerprint <sha256 shown in Warden> --name kali        (the device key is read from standard input)
    sudo python3 warden-collector.py status
    sudo python3 warden-collector.py uninstall

How it stays safe:
* every connection checks the exact certificate fingerprint of your Warden before sending anything,
  so a look-alike server learns nothing, not even the key;
* it runs as a background service with a temporary, unprivileged user that may only read the logs;
* if Warden is off, nothing is lost: it keeps its place in the log and catches up later.
"""
from __future__ import annotations

import argparse
import datetime as dt
import hashlib
import http.client
import json
import os
import re
import shutil
import socket
import ssl
import subprocess
import sys
import time
from pathlib import Path

VERSION = "1.6"
NAME = "warden-collector"
INSTALL_DIR = Path("/usr/local/lib/warden-collector")
CONFIG_DIR = Path("/etc/warden-collector")
CONFIG_FILE = CONFIG_DIR / "config.json"
UNIT_FILE = Path("/etc/systemd/system/warden-collector.service")
DEFAULT_STATE_DIR = Path("/var/lib/warden-collector")
AUTH_LOG = Path("/var/log/auth.log")
INTERVAL = 10
BATCH = 1000
FIRST_RUN_HOURS = 24
# Programs whose messages matter for security. Everything else in the journal stays on this computer.
IDENTS = ["sshd", "sshd-session", "sshd-auth", "sudo", "su", "useradd", "userdel", "usermod", "gpasswd",
          "groupadd", "passwd", "chpasswd", "login", "lightdm", "sddm", "xrdp-sesman", "pkexec"]

UNIT = """[Unit]
Description=Warden collector (sends security events to your Warden)
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
ExecStart=/usr/bin/python3 {script} run
Restart=always
RestartSec=10
# A throwaway user that exists only while the service runs; it may read the logs and nothing else.
DynamicUser=yes
SupplementaryGroups={groups}
StateDirectory=warden-collector
LoadCredential=config:{config}
NoNewPrivileges=yes
ProtectSystem=strict
ProtectHome=yes
PrivateTmp=yes
PrivateDevices=yes
ProtectKernelTunables=yes
ProtectKernelModules=yes
ProtectControlGroups=yes
RestrictAddressFamilies=AF_INET AF_INET6 AF_UNIX
RestrictSUIDSGID=yes
LockPersonality=yes

[Install]
WantedBy=multi-user.target
"""


def say(msg: str) -> None:
    print(msg, flush=True)


# ----------------------------------------------------------------------------- talking to Warden
class PinError(Exception):
    pass


class Rejected(Exception):
    """Warden answered, but said no (for example: this computer was removed)."""

    def __init__(self, status: int, detail: str):
        super().__init__(detail)
        self.status = status


def request(server: str, port: int, fp: str, method: str, path: str, body=None, key: str | None = None,
            timeout: float = 30, raw: bool = False):
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE           # trust comes from the fingerprint check below, not from a CA
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    conn = http.client.HTTPSConnection(server, port, timeout=timeout, context=ctx)
    try:
        conn.connect()
        der = conn.sock.getpeercert(binary_form=True)
        if not der or hashlib.sha256(der).hexdigest() != fp.lower():
            raise PinError(f"{server} is not your Warden (its certificate does not match). Nothing was sent.")
        data = json.dumps(body).encode() if body is not None else None
        headers = {"User-Agent": f"warden-collector/{VERSION}", "Content-Type": "application/json"}
        if key:
            headers["Authorization"] = "Bearer " + key
        conn.request(method, path, body=data, headers=headers)
        resp = conn.getresponse()
        data_in = resp.read()
        if raw and resp.status < 400:
            return data_in
        text = data_in.decode("utf-8", errors="replace")
        try:
            out = json.loads(text) if text else {}
        except json.JSONDecodeError:
            out = {"detail": text[:200]}
        if resp.status >= 400:
            raise Rejected(resp.status, str(out.get("detail") or resp.reason))
        return out
    finally:
        conn.close()


class Link:
    """Remembers which of Warden's addresses works and tries the others when it stops working."""

    def __init__(self, cfg: dict, state: dict):
        self.cfg, self.state = cfg, state

    def order(self) -> list[str]:
        servers = list(self.cfg["servers"])
        best = self.state.get("server")
        return ([best] if best in servers else []) + [s for s in servers if s != best]

    def call(self, method: str, path: str, body=None, raw: bool = False):
        last, pin = None, None
        for server in self.order():
            try:
                out = request(server, self.cfg["port"], self.cfg["fingerprint"], method, path, body, self.cfg["key"], raw=raw)
                self.state["server"] = server
                return out
            except Rejected:
                raise
            except PinError as exc:            # more important than "could not connect": someone may be impersonating Warden
                pin = exc
            except (OSError, http.client.HTTPException) as exc:
                last = exc
        if pin:
            raise pin
        raise ConnectionError(str(last) if last else "No address to try.")


# ----------------------------------------------------------------------------- health check (every 6 hours)
# Read-only, and done without root (the service runs as a throwaway user): it reads configuration files,
# /proc and /sys, and asks apt / systemctl. Anything it cannot see is left out, never guessed.
HEALTH_EVERY = 6 * 3600


def _run(cmd: list[str], timeout: float = 60) -> tuple[int, str]:
    try:
        p = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout,
                           env={**os.environ, "LC_ALL": "C", "LANG": "C"})
        return p.returncode, p.stdout
    except (OSError, subprocess.SubprocessError):
        return -1, ""


def _active(*units: str) -> bool:
    return any(_run(["systemctl", "is-active", "--quiet", u], 10)[0] == 0 for u in units)


def _read(path: str) -> str:
    try:
        return Path(path).read_text(errors="replace")
    except OSError:
        return ""


def _os_name() -> str:
    for line in _read("/etc/os-release").splitlines():
        if line.startswith("PRETTY_NAME="):
            return line.split("=", 1)[1].strip().strip('"')
    return "Linux"


def _root_encrypted():
    """True / False / None (unknown): is the device holding / a dm-crypt (LUKS) device, or built on one?"""
    dev = None
    for line in _read("/proc/self/mountinfo").splitlines():
        parts = line.split()
        if len(parts) > 4 and parts[4] == "/":
            dev = parts[2]
    if not dev or dev.startswith("0:"):
        return None                       # btrfs subvolume, zfs, container...: cannot tell
    seen = set()

    def crypt(sysdir: Path) -> bool:
        real = sysdir.resolve()
        if real in seen:
            return False
        seen.add(real)
        if _read(str(real / "dm" / "uuid")).startswith("CRYPT-"):
            return True
        slaves = real / "slaves"
        if slaves.is_dir():
            return any(crypt(s) for s in slaves.iterdir())
        return False                             # a plain disk or partition

    base = Path("/sys/dev/block") / dev
    return crypt(base) if base.exists() else None


def _sshd() -> dict:
    """Effective PermitRootLogin / PasswordAuthentication from the config files (first value wins, like sshd)."""
    running = _active("ssh", "sshd")
    found: dict = {}

    def walk(path: str, depth: int = 0) -> None:
        if depth > 3:
            return
        for raw in _read(path).splitlines():
            line = raw.split("#", 1)[0].strip()
            if not line:
                continue
            key, _, val = line.partition(" ")
            key, val = key.lower(), val.strip().lower()
            if key == "match":
                return                                   # settings after Match only apply to some users
            if key == "include":
                import glob
                for pattern in val.split():
                    full = pattern if pattern.startswith("/") else "/etc/ssh/" + pattern
                    for f in sorted(glob.glob(full)):
                        walk(f, depth + 1)
            elif key in ("permitrootlogin", "passwordauthentication") and key not in found:
                found[key] = val

    walk("/etc/ssh/sshd_config")
    if not Path("/etc/ssh/sshd_config").exists():
        return {"installed": False, "running": running}
    return {"installed": True, "running": running,
            "root_login": found.get("permitrootlogin", "prohibit-password"),
            "password_login": found.get("passwordauthentication", "yes") != "no"}


def _firewall() -> dict:
    ufw = _read("/etc/ufw/ufw.conf")
    if ufw:
        return {"tool": "ufw", "active": bool(re.search(r"^\s*ENABLED\s*=\s*yes", ufw, re.M | re.I))}
    if Path("/usr/lib/systemd/system/firewalld.service").exists() or Path("/lib/systemd/system/firewalld.service").exists():
        return {"tool": "firewalld", "active": _active("firewalld")}
    for conf in ("/etc/nftables.conf", "/etc/sysconfig/nftables.conf"):
        if Path(conf).exists():
            # The shipped Debian/Kali file allows everything; only a drop/reject rule or policy really filters.
            rules = re.sub(r"#.*", "", _read(conf))
            filters = bool(re.search(r"\b(policy\s+drop|drop|reject)\b", rules))
            return {"tool": "nftables", "active": _active("nftables"), "filters": filters}
    return {"tool": None, "active": False}


def _updates() -> dict:
    u: dict = {"reboot_pending": Path("/var/run/reboot-required").exists()}
    if shutil.which("apt-get"):
        code, out = _run(["apt-get", "-s", "-o", "Debug::NoLocking=1", "-o", "Dir::Cache::pkgcache=",
                          "-o", "Dir::Cache::srcpkgcache=", "dist-upgrade"], 90)
        if code == 0:
            inst = [l for l in out.splitlines() if l.startswith("Inst ")]
            u["missing"] = len(inst)
            u["missing_security"] = sum(1 for l in inst if "security" in l.lower())
        stamps = ["/var/lib/apt/periodic/update-success-stamp", "/var/lib/apt/lists"]
        times = [Path(p).stat().st_mtime for p in stamps if Path(p).exists()]
        if times:
            u["last_refresh"] = dt.datetime.fromtimestamp(max(times), dt.timezone.utc).isoformat(timespec="seconds")
        last = None
        for line in _read("/var/log/dpkg.log").splitlines():
            if " upgrade " in line:
                last = line[:19]
        if last:
            u["last_install"] = dt.datetime.strptime(last, "%Y-%m-%d %H:%M:%S").replace(tzinfo=dt.timezone.utc).isoformat()
        auto = " ".join(_read(str(f)) for f in Path("/etc/apt/apt.conf.d").glob("*") if "upgrade" in f.name.lower()) \
            if Path("/etc/apt/apt.conf.d").is_dir() else ""
        u["auto"] = bool(re.search(r'Unattended-Upgrade\s+"1"', auto))
        u["manager"] = "apt"
    elif shutil.which("dnf"):
        code, out = _run(["dnf", "-q", "--cacheonly", "updateinfo", "list", "--security"], 90)
        if code == 0:
            u["missing_security"] = len([l for l in out.splitlines() if l.strip()])
        u["auto"] = _active("dnf-automatic.timer", "dnf-automatic-install.timer")
        u["manager"] = "dnf"
    return u


def _accounts() -> dict:
    users, root_like = [], []
    for line in _read("/etc/passwd").splitlines():
        f = line.split(":")
        if len(f) < 7:
            continue
        name, uid, shell = f[0], int(f[2]) if f[2].isdigit() else -1, f[6]
        if uid == 0 and name != "root":
            root_like.append(name)
        if uid >= 1000 and uid < 60000 and not shell.endswith(("nologin", "false")):
            users.append(name)
    admins = set()
    for line in _read("/etc/group").splitlines():
        f = line.split(":")
        if len(f) >= 4 and f[0] in ("sudo", "wheel", "admin"):
            admins.update(m for m in f[3].split(",") if m)
    return {"users": users, "admins": sorted(admins), "uid0_others": root_like}


def get_health() -> dict:
    return {"platform": "linux", "os": {"caption": _os_name(), "kernel": os.uname().release},
            "encryption": {"root_encrypted": _root_encrypted()}, "ssh": _sshd(), "firewall": _firewall(),
            "updates": _updates(), "accounts": _accounts()}


# ----------------------------------------------------------------------------- reading the logs
def journal_available() -> bool:
    return shutil.which("journalctl") is not None


def read_journal(state: dict) -> tuple[list[dict], str | None]:
    cmd = ["journalctl", "-o", "json", "--no-pager", "-q"]
    for ident in IDENTS:
        cmd += ["-t", ident]
    if state.get("cursor"):
        cmd += ["--after-cursor", state["cursor"]]
    else:
        cmd += ["--since", f"-{FIRST_RUN_HOURS}h"]
    proc = subprocess.run(cmd, capture_output=True, text=True, timeout=120)
    if proc.returncode != 0 and not proc.stdout:
        raise RuntimeError((proc.stderr or "journalctl failed").strip()[:300])
    records, cursor = [], state.get("cursor")
    for line in proc.stdout.splitlines():
        try:
            e = json.loads(line)
        except json.JSONDecodeError:
            continue
        cursor = e.get("__CURSOR") or cursor
        msg = e.get("MESSAGE")
        if isinstance(msg, list):                    # journald sends non-UTF-8 text as a list of bytes
            msg = bytes(x for x in msg if isinstance(x, int) and 0 <= x < 256).decode("utf-8", errors="replace")
        if not msg:
            continue
        try:
            ts = dt.datetime.fromtimestamp(int(e.get("__REALTIME_TIMESTAMP", "0")) / 1e6, tz=dt.timezone.utc)
        except (TypeError, ValueError):
            continue
        records.append({"ts": ts.strftime("%Y-%m-%dT%H:%M:%S.%fZ"), "host": e.get("_HOSTNAME") or socket.gethostname(),
                        "ident": e.get("SYSLOG_IDENTIFIER") or e.get("_COMM") or "", "pid": e.get("_PID") or e.get("SYSLOG_PID"),
                        "msg": msg, "id": "j-" + hashlib.sha1((e.get("__CURSOR") or line).encode()).hexdigest()[:20]})
    return records, cursor


RX_RFC3339 = re.compile(r"^(?P<ts>\d{4}-\d\d-\d\dT[\d:.]+(?:Z|[+-]\d\d:?\d\d)) (?P<host>\S+) (?P<ident>[^\s\[:]+)(?:\[(?P<pid>\d+)\])?: (?P<msg>.*)$")
RX_CLASSIC = re.compile(r"^(?P<ts>[A-Z][a-z]{2} [ \d]\d \d\d:\d\d:\d\d) (?P<host>\S+) (?P<ident>[^\s\[:]+)(?:\[(?P<pid>\d+)\])?: (?P<msg>.*)$")


def _line_ts(text: str, classic: bool) -> dt.datetime | None:
    try:
        if not classic:
            t = text.replace("Z", "+00:00")
            t = re.sub(r"([+-]\d\d)(\d\d)$", r"\1:\2", t)
            return dt.datetime.fromisoformat(re.sub(r"(\.\d{6})\d+", r"\1", t)).astimezone(dt.timezone.utc)
        now = dt.datetime.now().astimezone()
        d = dt.datetime.strptime(f"{now.year} {text}", "%Y %b %d %H:%M:%S").replace(tzinfo=now.tzinfo)
        if d > now + dt.timedelta(days=1):          # December lines read in January
            d = d.replace(year=now.year - 1)
        return d.astimezone(dt.timezone.utc)
    except ValueError:
        return None


def read_auth_log(state: dict) -> tuple[list[dict], dict]:
    st = AUTH_LOG.stat()
    pos = state.get("auth_offset", 0) if state.get("auth_inode") == st.st_ino else 0
    if pos > st.st_size:                            # the file was rotated or emptied
        pos = 0
    records = []
    first_run = "auth_inode" not in state
    since = dt.datetime.now(dt.timezone.utc) - dt.timedelta(hours=FIRST_RUN_HOURS)
    with AUTH_LOG.open("rb") as f:
        f.seek(pos)
        for raw in f:
            if not raw.endswith(b"\n"):
                break                               # half-written line: read it next time
            offset = pos
            pos += len(raw)
            line = raw.decode("utf-8", errors="replace").rstrip("\n")
            m = RX_RFC3339.match(line) or RX_CLASSIC.match(line)
            if not m or m["ident"] not in IDENTS:
                continue
            ts = _line_ts(m["ts"], classic=m.re is RX_CLASSIC)
            if ts is None or (first_run and ts < since):
                continue
            records.append({"ts": ts.strftime("%Y-%m-%dT%H:%M:%S.%fZ"), "host": m["host"], "ident": m["ident"],
                            "pid": m["pid"], "msg": m["msg"],
                            "id": "f-" + hashlib.sha1(f"{st.st_ino}:{offset}".encode()).hexdigest()[:20]})
    return records, {"auth_inode": st.st_ino, "auth_offset": pos}


# ----------------------------------------------------------------------------- the loop
# ----------------------------------------------------------------------------- updating itself
# The installed program is read-only for the service (ProtectSystem=strict). A newer version from Warden is kept in
# the service's own state folder and started from there. It is only ever taken from your Warden over the pinned
# connection, and only if its SHA-256 matches what Warden said in the same session.
def staged_path() -> Path:
    return state_path().parent / "warden-collector.py"


# The code this process is running. After an update the file on disk can be newer than what is in memory (the staged
# copy is overwritten in place), so compare against this, not against the file.
try:
    RUNNING_SHA = hashlib.sha256(Path(__file__).read_bytes()).hexdigest()
except OSError:
    RUNNING_SHA = ""


def self_update(link: "Link", want: str) -> bool:
    """Download the collector Warden offers if it differs from this one. True when a new one is ready."""
    want = (want or "").lower()
    if not re.fullmatch(r"[0-9a-f]{64}", want):
        return False
    if RUNNING_SHA == want:
        return False
    staged = staged_path()
    if staged.exists() and hashlib.sha256(staged.read_bytes()).hexdigest() == want:
        return True                                   # already downloaded; the restart will pick it up
    data = link.call("GET", "/v1/collector/linux", raw=True)
    if not isinstance(data, (bytes, bytearray)) or hashlib.sha256(data).hexdigest() != want:
        say("Warden offered a collector update, but the download did not match its fingerprint; ignored.")
        return False
    tmp = staged.with_suffix(".tmp")
    tmp.write_bytes(data)
    os.replace(tmp, staged)
    say("Downloaded a newer Warden collector; restarting with it.")
    return True


def start_newest(updated: bool = False) -> None:
    """If a verified newer copy is waiting in the state folder, run that one instead of this file. `updated`: it was
    just downloaded, so restart even when this process was itself started from the staged copy (now overwritten)."""
    staged = staged_path()
    try:
        if staged.exists() and (updated or Path(__file__).resolve() != staged.resolve()) and os.access(staged, os.R_OK):
            os.execv(sys.executable, [sys.executable, str(staged), *sys.argv[1:]])
    except OSError as exc:
        say(f"could not start the updated collector ({exc}); going on with this one")


def state_path() -> Path:
    return Path(os.environ.get("STATE_DIRECTORY", str(DEFAULT_STATE_DIR))) / "state.json"


def load_state() -> dict:
    try:
        return json.loads(state_path().read_text())
    except (OSError, ValueError):
        return {}


def save_state(state: dict) -> None:
    p = state_path()
    try:
        p.parent.mkdir(parents=True, exist_ok=True)
        tmp = p.with_suffix(".tmp")
        tmp.write_text(json.dumps(state))
        tmp.replace(p)
    except OSError as exc:
        say(f"Could not save my place in the log: {exc}")


def load_config() -> dict:
    cred = os.environ.get("CREDENTIALS_DIRECTORY")
    path = Path(cred) / "config" if cred else CONFIG_FILE
    return json.loads(path.read_text())


def one_pass(link: Link, state: dict) -> dict:
    """Read what is new, send it, and only then remember the new position."""
    host = socket.gethostname()
    result = {"sent": 0, "source": None}
    if journal_available():
        records, cursor = read_journal(state)
        result["source"] = "journal"
        for i in range(0, len(records), BATCH):
            link.call("POST", "/v1/ingest/linux", records[i:i + BATCH])
            result["sent"] += len(records[i:i + BATCH])
        if cursor:
            state["cursor"] = cursor
    elif AUTH_LOG.exists():
        records, pos = read_auth_log(state)
        result["source"] = "auth.log"
        for i in range(0, len(records), BATCH):
            link.call("POST", "/v1/ingest/linux", records[i:i + BATCH])
            result["sent"] += len(records[i:i + BATCH])
        state.update(pos)
    else:
        result["source"] = "none"
    hb = link.call("POST", "/v1/heartbeat", {"host": host, "version": VERSION, "source": result["source"]})
    result["update"] = self_update(link, (hb or {}).get("collector_sha256", "")) if isinstance(hb, dict) else False
    now = time.time()
    # every 6 hours, and at once after an update (a new version may check more things)
    asked = isinstance(hb, dict) and bool(hb.get("recheck"))          # someone pressed "Check again now"
    if asked or now - float(state.get("health_at") or 0) > HEALTH_EVERY or state.get("health_version") != VERSION:
        try:
            link.call("POST", "/v1/health", {"host": host, "data": get_health()})
            state["health_at"], state["health_version"] = now, VERSION
        except Rejected as exc:            # an older Warden without health checks: try again later
            state["health_at"], state["health_version"] = now - HEALTH_EVERY + 3600, VERSION
            say(f"health check not accepted: {exc}")
    state["last_ok"] = dt.datetime.now(dt.timezone.utc).isoformat(timespec="seconds")
    state["last_error"] = ""
    save_state(state)
    return result


def run_forever() -> None:
    start_newest()
    cfg = load_config()
    state = load_state()
    link = Link(cfg, state)
    say(f"Warden collector {VERSION} started; sending to {', '.join(cfg['servers'])} every {INTERVAL}s")
    warned = ""
    while True:
        wait = INTERVAL
        try:
            out = one_pass(link, state)
            if out["sent"]:
                say(f"sent {out['sent']} event(s) from the {out['source']}")
            warned = ""
            if out.get("update"):
                start_newest(updated=True)             # replaces this process; systemd keeps the same service
        except Rejected as exc:
            state["last_error"] = f"Warden said no: {exc}"
            wait = 300 if exc.status == 401 else 60
        except Exception as exc:                      # Warden off, network down: try again soon, lose nothing
            state["last_error"] = str(exc)[:300]
            wait = 30
        if state.get("last_error"):
            if state["last_error"] != warned:
                say(state["last_error"])
                warned = state["last_error"]
            save_state(state)
        time.sleep(wait)


# ----------------------------------------------------------------------------- install / status / uninstall
def need_root() -> None:
    if os.geteuid() != 0:
        say("Please run this with sudo.")
        sys.exit(1)


def install(args) -> None:
    need_root()
    if not shutil.which("systemctl"):
        say("This computer does not use systemd, which this installer needs.")
        sys.exit(1)
    key = (args.key or sys.stdin.readline()).strip()
    if not key.startswith("wdev_"):
        say("The device key is missing. Copy the whole command from Warden again.")
        sys.exit(1)
    servers = [s.strip() for s in args.servers.split(",") if s.strip()]
    cfg = {"servers": servers, "port": args.port, "fingerprint": args.fingerprint.lower(), "key": key, "name": args.name}
    say("Checking that this computer can reach your Warden...")
    state: dict = {}
    link = Link(cfg, state)
    try:
        link.call("POST", "/v1/heartbeat", {"host": socket.gethostname(), "version": VERSION, "source": "install"})
    except Rejected as exc:
        say(f"Your Warden refused this computer: {exc}")
        say("In Warden, remove it under Settings -> Other computers and add it again.")
        sys.exit(1)
    except PinError as exc:
        say(f"Stopped: {exc}")
        say("If you did not just re-create Warden's certificate, someone may be pretending to be your Warden.")
        sys.exit(1)
    except ConnectionError as exc:
        say(f"Could not reach your Warden at {', '.join(servers)} (port {args.port}).")
        say(f"Last problem: {exc}")
        say("Check: Warden is running on the other computer, and 'Let other computers send' is on in Settings.")
        sys.exit(1)
    say(f"Reached Warden at {state['server']}.")

    INSTALL_DIR.mkdir(parents=True, exist_ok=True)
    script = INSTALL_DIR / "warden-collector.py"
    shutil.copyfile(Path(__file__).resolve(), script)
    for d in (DEFAULT_STATE_DIR, Path("/var/lib/private") / NAME):     # a copy fetched by an older version: drop it
        try:
            (d / "warden-collector.py").unlink()
        except OSError:
            pass
    os.chmod(script, 0o755)
    CONFIG_DIR.mkdir(parents=True, exist_ok=True)
    os.chmod(CONFIG_DIR, 0o700)
    fd = os.open(CONFIG_FILE, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w") as f:
        json.dump(cfg, f)
    import grp
    groups = []
    for g in ("systemd-journal", "adm"):          # read access to the journal and to /var/log/auth.log
        try:
            grp.getgrnam(g)
            groups.append(g)
        except KeyError:
            pass
    unit = UNIT.format(script=script, config=CONFIG_FILE, groups=" ".join(groups))
    if not groups:
        unit = unit.replace("SupplementaryGroups=\n", "")
    UNIT_FILE.write_text(unit)
    subprocess.run(["systemctl", "daemon-reload"], check=True)
    subprocess.run(["systemctl", "enable", NAME], check=True, capture_output=True)
    # restart, not just start: when re-installing over a running collector, the old one (old key, old version)
    # would otherwise keep running and be refused by Warden
    subprocess.run(["systemctl", "restart", NAME], check=True, capture_output=True)
    for _ in range(20):
        time.sleep(1)
        st = _service_state()
        if st.get("last_ok"):
            break
    st = _service_state()
    if st.get("last_ok"):
        say("Connected. This computer now reports to Warden every 10 seconds.")
        say("Open Warden -> Settings -> Other computers to see it.")
    else:
        say("Installed, but it has not reported yet. Run: sudo python3 " + str(script) + " status")
    try:
        if Path(__file__).resolve() != script.resolve() and str(Path(__file__).resolve()).startswith("/tmp/"):
            Path(__file__).resolve().unlink()
    except OSError:
        pass


def _service_state() -> dict:
    for p in (Path("/var/lib/private/warden-collector/state.json"), DEFAULT_STATE_DIR / "state.json"):
        try:
            return json.loads(p.read_text())
        except (OSError, ValueError):
            continue
    return {}


def status(_args) -> None:
    active = subprocess.run(["systemctl", "is-active", NAME], capture_output=True, text=True).stdout.strip()
    say(f"Service: {active or 'not installed'}")
    st = _service_state()
    if st.get("last_ok"):
        say(f"Last successful report: {st['last_ok']} (to {st.get('server', '?')})")
    if st.get("last_error"):
        say(f"Last problem: {st['last_error']}")
    if not journal_available() and not AUTH_LOG.exists():
        say("Warning: found neither journalctl nor /var/log/auth.log, so there is nothing to read.")


def uninstall(_args) -> None:
    need_root()
    subprocess.run(["systemctl", "disable", "--now", NAME], capture_output=True)
    for p in (UNIT_FILE, CONFIG_FILE, INSTALL_DIR / "warden-collector.py"):
        try:
            p.unlink()
        except FileNotFoundError:
            pass
    for d in (CONFIG_DIR, INSTALL_DIR):
        try:
            d.rmdir()
        except OSError:
            pass
    shutil.rmtree("/var/lib/private/warden-collector", ignore_errors=True)
    shutil.rmtree(DEFAULT_STATE_DIR, ignore_errors=True)
    subprocess.run(["systemctl", "daemon-reload"], capture_output=True)
    say("Removed. This computer no longer sends anything to Warden.")
    say("Also remove it in Warden (Settings -> Other computers) so its key stops working.")


def once(_args) -> None:
    """Run one pass in the foreground (for testing)."""
    cfg = load_config()
    state = load_state()
    try:
        out = one_pass(Link(cfg, state), state)
    except Rejected as exc:
        say(f"Warden said no: {exc}")
        sys.exit(1)
    except (PinError, ConnectionError, RuntimeError) as exc:
        say(f"Problem: {exc}")
        sys.exit(1)
    say(f"OK: sent {out['sent']} event(s) from the {out['source']}")


def main(argv=None) -> None:
    p = argparse.ArgumentParser(prog=NAME, description="Send this computer's security events to your Warden.")
    sub = p.add_subparsers(dest="cmd", required=True)
    i = sub.add_parser("install")
    i.add_argument("--servers", required=True, help="Warden's addresses, comma separated; tried in order")
    i.add_argument("--port", type=int, default=8443)
    i.add_argument("--fingerprint", required=True, help="SHA-256 of Warden's certificate")
    i.add_argument("--name", default=socket.gethostname())
    i.add_argument("--key", help=argparse.SUPPRESS)      # normally read from standard input, so it stays out of logs
    sub.add_parser("status")
    sub.add_parser("uninstall")
    sub.add_parser("run")
    sub.add_parser("once")
    args = p.parse_args(argv)
    {"install": install, "status": status, "uninstall": uninstall, "run": lambda a: run_forever(), "once": once}[args.cmd](args)


if __name__ == "__main__":
    main()
