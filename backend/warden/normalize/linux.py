"""Linux system log -> UnifiedEvent.

Input: a JSON list of records as produced by ``collectors/linux/warden-collector.py``
(one per journald entry or /var/log/auth.log line)::

    {"ts": "2026-11-18T19:20:01.123456Z", "host": "kali", "ident": "sshd-session", "pid": "1234",
     "msg": "Failed password for warden_test from 10.0.2.15 port 51234 ssh2", "id": "j-3f1c..."}

Only security-relevant messages become events: SSH sign-ins, password failures (sudo, su, console,
desktop), new users, admin-group changes, account locks, log wiping and a few risky sudo commands.
Everything else is ignored, the same way ordinary Windows process starts are.

Parsing is done here (not in the collector) so detection can improve without touching the computers.
"""
from __future__ import annotations

import re
from typing import Any, Iterable, Optional

from ..schema import Actor, ActorType, Outcome, Severity, UnifiedEvent
from ._util import as_records, parse_ts, stable_id

SSH_IDENTS = {"sshd", "sshd-session", "sshd-auth"}
ADMIN_GROUPS = {"sudo", "wheel", "admin", "root"}
# PAM services whose "session opened" line is a real sign-in worth remembering (sudo would be far too chatty).
SIGNIN_SESSIONS = {"su", "su-l", "login", "lightdm", "gdm-password", "sddm", "xrdp-sesman"}

RX_SSH_FAIL = re.compile(r"^Failed (?P<method>password|keyboard-interactive/pam|publickey|none|hostbased) for "
                         r"(?P<invalid>invalid user )?(?P<user>\S*) from (?P<ip>\S+) port \d+")
RX_SSH_OK = re.compile(r"^Accepted (?P<method>\S+) for (?P<user>\S+) from (?P<ip>\S+) port \d+")
RX_PAM_FAIL = re.compile(r"pam_unix\((?P<svc>[\w.-]+):auth\): authentication failure;(?P<rest>.*)$")
RX_PAM_OPEN = re.compile(r"pam_unix\((?P<svc>[\w.-]+):session\): session opened for user (?P<user>[^\s(]+)")
RX_FAILLOCK = re.compile(r"pam_faillock\((?P<svc>[\w.-]+):auth\): Consecutive login failures for user (?P<user>\S+)")
RX_NEW_USER = re.compile(r"^new user: name=(?P<user>[^,\s]+)")
RX_DEL_USER = re.compile(r"^delete user '(?P<user>[^']+)'")
RX_USERMOD_ADD = re.compile(r"^add '(?P<user>[^']+)' to group '(?P<group>[^']+)'")
RX_GPASSWD_ADD = re.compile(r"^user (?P<user>\S+) added by (?P<by>\S+) to group (?P<group>\S+)")
RX_PW_CHANGED = re.compile(r"pam_unix\([\w.-]+:chauthtok\): password changed for (?P<user>\S+)")
RX_SUDO_CMD = re.compile(r"^\s*(?P<user>\S+) : (?:.*? ; )?TTY=[^;]* ; PWD=[^;]* ; USER=(?P<target>[^;]*?) ; "
                         r"(?:.*? ; )?COMMAND=(?P<cmd>.*)$")
RX_KV = re.compile(r"(\w+)=(\S*)")

RISKY_SUDO = ("base64 -d", "base64 --decode", "| sh", "|sh", "| bash", "|bash", "bash -i", "/dev/tcp/",
              "nc -e", "ncat -e", "chmod +s", "chmod u+s", "chmod 4755", "/etc/sudoers", "visudo", "cat /etc/shadow",
              "authorized_keys", "setenforce 0", "auditctl -e 0", "systemctl stop auditd", "ufw disable",
              "iptables -f", "iptables --flush")


def _ip(v: Optional[str]) -> Optional[str]:
    if not v or v in ("-", "::1", "127.0.0.1", "0.0.0.0", "::", "localhost"):
        return None
    if v.startswith("::ffff:"):
        v = v[7:]
    return v


def _wipes_logs(cmd: str) -> bool:
    c = cmd.lower()
    if "journalctl" in c and "--vacuum" in c:
        return True
    if "/var/log" in c and any(w in c.split() or c.startswith(w) for w in ("rm", "/usr/bin/rm", "/bin/rm", "shred",
                                                                          "/usr/bin/shred", "truncate", "/usr/bin/truncate")):
        return True
    return "history -c" in c


def _enabled_service(cmd: str) -> Optional[str]:
    parts = cmd.split()
    for i, p in enumerate(parts):
        if p.endswith("systemctl") and i + 1 < len(parts) and parts[i + 1] == "enable":
            names = [x for x in parts[i + 2:] if not x.startswith("-")]
            return names[0] if names else None
    return None


def parse(rec: dict) -> Optional[dict]:
    """Return the fields of an event for a log record, or None if it is not security-relevant."""
    ident = (rec.get("ident") or "").strip()
    msg = (rec.get("msg") or "").strip()
    if not msg:
        return None

    if ident in SSH_IDENTS:
        m = RX_SSH_FAIL.match(msg)
        if m:
            tags = ["auth", "auth_failure", "ssh"] + (["invalid_user"] if m["invalid"] else [])
            return dict(action="host:Logon", outcome=Outcome.failure, severity=Severity.low, tags=tags,
                        actor=m["user"] or None, ip=_ip(m["ip"]), extra={"method": m["method"]})
        m = RX_SSH_OK.match(msg)
        if m:
            return dict(action="host:Logon", outcome=Outcome.success, severity=Severity.info,
                        tags=["auth", "auth_success", "ssh"], actor=m["user"], ip=_ip(m["ip"]),
                        extra={"method": m["method"]})
        # pam_unix lines from sshd repeat the "Failed password" line above, so they are not counted twice
        if "pam_unix(sshd" in msg:
            return None

    m = RX_FAILLOCK.search(msg)
    if m:
        return dict(action="linux:AccountLocked", outcome=Outcome.failure, severity=Severity.medium,
                    tags=["auth", "lockout"], actor=m["user"], ip=None, extra={"service": m["svc"]})

    m = RX_PAM_FAIL.search(msg)
    if m and m["svc"] != "sshd":
        kv = dict(RX_KV.findall(m["rest"]))
        user = kv.get("user") or kv.get("ruser") or None
        svc = m["svc"]
        return dict(action="host:Logon", outcome=Outcome.failure, severity=Severity.low,
                    tags=["auth", "auth_failure", svc.replace("-", "_")], actor=user, ip=_ip(kv.get("rhost")),
                    extra={"service": svc, "by": kv.get("ruser") or kv.get("logname")})

    m = RX_PAM_OPEN.search(msg)
    if m and m["svc"] in SIGNIN_SESSIONS:
        return dict(action="host:Logon", outcome=Outcome.success, severity=Severity.info,
                    tags=["auth", "auth_success", m["svc"].replace("-", "_")], actor=m["user"], ip=None,
                    extra={"service": m["svc"]})

    if ident == "useradd":
        m = RX_NEW_USER.match(msg)
        if m:
            uid = re.search(r"UID=(\d+)", msg)
            shell = re.search(r"shell=(\S+)", msg)
            if uid and int(uid.group(1)) == 0:     # a second root account: full control under another name
                return dict(action="linux:CreateUser", outcome=Outcome.success, severity=Severity.critical,
                            tags=["persistence", "account_created", "root_account"], actor=None, ip=None,
                            resource=f"user:{m['user']}")
            if uid and int(uid.group(1)) < 1000 and shell and shell.group(1).rstrip(",").endswith(("nologin", "/false")):
                # a service account a software install made (e.g. _bloodhound, postgres): nobody can sign in with it
                return dict(action="linux:CreateUser", outcome=Outcome.success, severity=Severity.low,
                            tags=["service_account"], actor=None, ip=None, resource=f"user:{m['user']}")
            return dict(action="linux:CreateUser", outcome=Outcome.success, severity=Severity.medium,
                        tags=["persistence", "account_created"], actor=None, ip=None, resource=f"user:{m['user']}")
        return None
    if ident == "userdel":
        m = RX_DEL_USER.match(msg)
        if m:
            return dict(action="linux:DeleteUser", outcome=Outcome.success, severity=Severity.info,
                        tags=["account_deleted"], actor=None, ip=None, resource=f"user:{m['user']}")
        return None
    if ident in ("usermod", "gpasswd"):
        m = RX_USERMOD_ADD.match(msg) if ident == "usermod" else RX_GPASSWD_ADD.match(msg)
        if m and "shadow group" not in msg:
            group = m["group"]
            admin = group.lower() in ADMIN_GROUPS
            return dict(action="linux:AddToGroup", outcome=Outcome.success,
                        severity=Severity.high if admin else Severity.low,
                        tags=["privilege_escalation", "admin_granted"] if admin else ["privilege_change"],
                        actor=m.groupdict().get("by"), ip=None, resource=f"group:{group}",
                        extra={"member": m["user"]})
        return None

    m = RX_PW_CHANGED.search(msg)
    if m:
        return dict(action="linux:PasswordChanged", outcome=Outcome.success, severity=Severity.info,
                    tags=["password_changed"], actor=m["user"], ip=None, resource=f"user:{m['user']}")

    if ident == "sudo":
        m = RX_SUDO_CMD.match(msg)
        if not m or "incorrect password attempt" in msg:
            return None          # failures are counted from the pam_unix lines, one per wrong password
        cmd = m["cmd"].strip()
        low = cmd.lower()
        if _wipes_logs(cmd):
            return dict(action="linux:LogsCleared", outcome=Outcome.success, severity=Severity.high,
                        tags=["defense_evasion", "logging_disabled"], actor=m["user"], ip=None,
                        resource="logs", extra={"command": cmd})
        svc = _enabled_service(cmd)
        if svc:
            return dict(action="linux:ServiceEnabled", outcome=Outcome.success, severity=Severity.low,
                        tags=["persistence", "service_installed"], actor=m["user"], ip=None,
                        resource=f"service:{svc}", extra={"command": cmd})
        if any(s in low for s in RISKY_SUDO):
            return dict(action="linux:RiskyCommand", outcome=Outcome.success, severity=Severity.medium,
                        tags=["execution", "suspicious_process"], actor=m["user"], ip=None,
                        resource=f"process:{cmd.split()[0].rsplit('/', 1)[-1] if cmd else 'command'}",
                        extra={"command": cmd})
        return None              # ordinary admin commands are not kept
    return None


def normalize(payload: Any) -> Iterable[UnifiedEvent]:
    for rec in as_records(payload, "events"):
        try:
            fields = parse(rec)
        except Exception:
            fields = None
        if not fields:
            continue
        host = str(rec.get("host") or "linux")[:80]
        rid = f"linux-{host}-{rec['id']}" if rec.get("id") else stable_id("linux", rec)
        actor = fields.get("actor")
        ip = fields.get("ip")
        raw = {**rec, **(fields.get("extra") or {})}
        yield UnifiedEvent(
            id=rid, timestamp=parse_ts(rec.get("ts")), source=f"linux:{host}", source_type="linux",
            actor=Actor(type=ActorType.user if actor else (ActorType.ip if ip else ActorType.unknown), name=actor, ip=ip),
            action=fields["action"], resource=fields.get("resource") or f"host:{host}", outcome=fields["outcome"],
            severity=fields["severity"], tags=list(fields["tags"]), raw=raw,
        )
