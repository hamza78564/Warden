"""Computer health check: the basics that stop most break-ins, scored out of 100.

The Windows collector sends a snapshot every few hours (see Get-WardenHealth in Collect-WindowsEvents.ps1).
Each check gets good / warn / bad, or unknown when Warden could not see it. Unknown checks do not count
toward the score: Warden never claims something is missing just because it could not look.
"""
from __future__ import annotations

from datetime import datetime, timezone
from typing import Any, Optional

GOOD, WARN, BAD, UNKNOWN, OFF = "good", "warn", "bad", "unknown", "off"   # off: optional extra, not set up
WEIGHTS = {"bitlocker": 20, "updates": 20, "antivirus": 20, "accounts": 15, "remote_desktop": 10, "firewall": 10,
           "backup": 5, "sysmon": 0,   # Sysmon is an optional extra: never part of the score
           "defender_extra": 10, "isolation": 0,
           # Linux (see _linux below; "updates", "firewall" and "accounts" are shared ids)
           "disk_encryption": 15, "ssh": 20, "auto_updates": 5}
LINUX_WEIGHTS = {"disk_encryption": 15, "updates": 25, "firewall": 20, "ssh": 20, "accounts": 15, "auto_updates": 5}
STALE_HOURS = 48
UNUSED_DAYS = 90
MAX_REPORT_BYTES = 64_000


def _when(v: Any) -> Optional[datetime]:
    if not v:
        return None
    try:
        t = datetime.fromisoformat(str(v).replace("Z", "+00:00"))
    except ValueError:
        return None
    if t.year < 2000:       # Windows writes 1601/1899 for "never"
        return None
    return t if t.tzinfo else t.replace(tzinfo=timezone.utc)


def _days(v: Any, now: datetime) -> Optional[int]:
    t = _when(v)
    return None if t is None else max(0, (now - t).days)


def _check(cid: str, title: str, status: str, detail: str, fix: str = "", command: str = "",
           weight: Optional[int] = None) -> dict:
    c = {"id": cid, "title": title, "status": status, "detail": detail, "fix": fix,
         "weight": WEIGHTS[cid] if weight is None else weight}
    if command:
        c["command"] = command
    return c


HOME_ENCRYPTION_FIX = ("Open Settings → Privacy & security → Device encryption and turn it on (sign in with a Microsoft "
                       "account so the recovery key is saved there). If that page is missing, this computer needs "
                       "Windows Pro to get BitLocker.")


def _bitlocker(b: dict, home: bool = False) -> dict:
    t = "Disk encryption" if home else "Disk encryption (BitLocker)"
    if not b or b.get("status") in (None, "", "unknown"):
        return _check("bitlocker", t, UNKNOWN, "Warden could not read the disk encryption state.")
    s = b["status"]
    if s == "on":
        return _check("bitlocker", t, GOOD, "The Windows drive is encrypted. If the laptop is stolen, the files can't be read.")
    if s == "encrypting":
        return _check("bitlocker", t, GOOD, "The Windows drive is being encrypted right now.")
    if s == "suspended":
        return _check("bitlocker", t, WARN, "Encryption is paused (this happens during some updates), so the drive is readable right now.",
                      "Open Start, type “Manage BitLocker”, and choose “Resume protection”.")
    if s == "not_available" or (home and s == "off"):
        # Windows Home has no BitLocker to switch on, only "Device encryption" on some computers: advice, not a failure
        return _check("bitlocker", t, WARN,
                      "The Windows drive is not encrypted. If this laptop is lost or stolen, anyone can read the files. "
                      "Windows Home has no BitLocker, but many computers can use Device encryption instead.",
                      HOME_ENCRYPTION_FIX)
    return _check("bitlocker", t, BAD, "The Windows drive is not encrypted. If the laptop is lost or stolen, anyone can read every file on it.",
                  "Open Start, type “Manage BitLocker”, choose “Turn on BitLocker”, and save the recovery key somewhere safe "
                  "(your Microsoft account or a printout), not on this computer.")


def _updates(u: dict, now: datetime) -> dict:
    t = "Windows updates"
    if not u:
        return _check("updates", t, UNKNOWN, "Warden could not read the update history.")
    age = _days(u.get("last_install"), now)
    missing = u.get("missing_security")
    fix = "Open Settings → Windows Update, click “Check for updates”, install everything and restart."
    if age is None and missing is None and not u.get("reboot_pending"):
        return _check("updates", t, UNKNOWN, "Warden could not tell when updates were last installed.")
    if (age is not None and age > 30) or (isinstance(missing, int) and missing > 0 and (age or 0) > 14):
        bits = [f"the last update was installed {age} days ago" if age is not None else "",
                f"{missing} security update{'s' if missing != 1 else ''} are waiting" if missing else ""]
        return _check("updates", t, BAD, "Windows is behind on security fixes: " + " and ".join(b for b in bits if b) + ".", fix)
    if u.get("reboot_pending"):
        return _check("updates", t, WARN, "Updates are installed but wait for a restart before they protect you.",
                      "Save your work and restart the computer.")
    if isinstance(missing, int) and missing > 0:
        return _check("updates", t, WARN, f"{missing} security update{'s are' if missing != 1 else ' is'} ready to install.", fix)
    if age is not None and age > 14:
        return _check("updates", t, WARN, f"The last update was installed {age} days ago.", fix)
    return _check("updates", t, GOOD, "Windows is up to date" + (f" (last update {age} day{'s' if age != 1 else ''} ago)." if age is not None else "."))


def _antivirus(d: dict, now: datetime) -> dict:
    t = "Antivirus"
    if not d:
        return _check("antivirus", t, UNKNOWN, "Warden could not read the antivirus state.")
    others = [o for o in (d.get("other_av") or []) if o and "defender" not in str(o).lower()]
    if not d.get("present") or d.get("av_enabled") is False:
        if others:
            return _check("antivirus", t, GOOD, f"Protected by {', '.join(others)}.")
        return _check("antivirus", t, BAD, "No antivirus is protecting this computer.",
                      "Open Windows Security → Virus & threat protection and turn on Real-time protection.")
    if d.get("realtime") is False:
        return _check("antivirus", t, BAD, "Microsoft Defender's real-time protection is off, so new malware is not stopped.",
                      "Open Windows Security → Virus & threat protection → Manage settings and turn on Real-time protection.")
    age = d.get("signature_age_days")
    if isinstance(age, (int, float)) and age > 7:
        return _check("antivirus", t, BAD, f"Defender's virus list is {int(age)} days old, so it misses new threats.",
                      "Open Windows Security → Virus & threat protection → Protection updates → Check for updates.")
    if isinstance(age, (int, float)) and age > 3:
        return _check("antivirus", t, WARN, f"Defender's virus list is {int(age)} days old.",
                      "Open Windows Security → Virus & threat protection → Protection updates → Check for updates.")
    if d.get("tamper_protected") is False:
        return _check("antivirus", t, WARN, "Defender is on, but Tamper Protection is off, so malware could switch Defender off.",
                      "Open Windows Security → Virus & threat protection → Manage settings and turn on Tamper Protection.")
    return _check("antivirus", t, GOOD, "Microsoft Defender is on and up to date.")


TEST_DAYS = 2      # how long test mode should watch normal use before "nothing was hit" means something


def _defender_extra(d: dict, audit: Optional[dict], hardened: Optional[str], now: Optional[datetime] = None) -> dict:
    """Defender's extra protections (attack surface reduction rules and folder protection against ransomware)."""
    from .fixes import ASR_NAMES, ASR_STANDARD, ASR_TEST, defender_active, protection_state
    t = "Extra attack and ransomware protection"
    if not defender_active(d):
        return _check("defender_extra", t, OFF, "These are Microsoft Defender's own protections, so they work only "
                      "when Defender is the antivirus doing the work.")
    st = protection_state(d, audit)
    n_on, n_test = len(st["on"]), len(st["testing"])
    if not st["standard_on"]:
        if hardened:
            return _check("defender_extra", t, BAD, "Protections Warden switched on are off again. If nobody on your "
                          "team did that on purpose, treat it as a warning sign: attackers switch them off first.")
        return _check("defender_extra", t, WARN, "Microsoft Defender has extra protections that stop the most common "
                      "attacks: booby-trapped Office files, programs stealing passwords, ransomware locking your "
                      "folders. They are off, as on most computers.")
    if n_test or st["cfa"] == 2:
        hit = st["hit"]
        bits = [f"{n_on} protection{'s are' if n_on != 1 else ' is'} on"]
        if n_test:
            bits.append(f"{n_test} {'are' if n_test != 1 else 'is'} in test mode (they only note what they would stop)")
        if st["cfa"] == 2:
            bits.append("folder protection against ransomware is in test mode")
        detail = ", ".join(bits) + "."
        if hit or st["cfa_hits"]:
            what = [f"{ASR_TEST[g]} ({n}×)" for g, n in sorted(hit.items(), key=lambda x: -x[1])[:4]]
            if st["cfa_hits"]:
                what.append(f"programs changing files in your folders ({st['cfa_hits']}×)")
            detail += (" In the last 7 days test mode would have stopped: " + "; ".join(what) + ". Warden keeps those in "
                       "test mode, so a program you rely on is not stopped.")
            return _check("defender_extra", t, WARN, detail)
        since = _when(hardened)
        hours = (now - since).total_seconds() / 3600 if since and now else None
        if hours is not None and hours < TEST_DAYS * 24:
            # just switched on: no hits yet says nothing. The important three are already on; let test mode watch.
            left = max(1, round(TEST_DAYS * 24 - hours))
            return _check("defender_extra", t, GOOD, detail + " Test mode started " + (
                "less than an hour ago" if hours < 1 else f"{int(hours)} hour{'s' if int(hours) != 1 else ''} ago") +
                f". In about {left} hours of normal use Warden will show what it would have stopped and offer to "
                "switch the rest on. Nothing to do until then.")
        detail += " Test mode would not have stopped anything you use, so the rest can be switched on."
        return _check("defender_extra", t, WARN, detail)
    if st["cfa"] != 1:
        return _check("defender_extra", t, WARN, f"{n_on} protections are on, but folder protection against "
                      "ransomware is off.", "Open Windows Security → Virus & threat protection → Ransomware "
                      "protection and turn on Controlled folder access.")
    return _check("defender_extra", t, GOOD, f"{n_on} extra protections are on, including folder protection "
                  "against ransomware.")


def _isolation(isolated: bool) -> dict:
    if isolated:
        return _check("isolation", "Network", BAD, "Warden has cut this computer off the network: only Warden can "
                      "reach it. Reconnect it once the problem is dealt with.")
    return _check("isolation", "Network", GOOD, "Connected.")


def _accounts(users: list, now: datetime) -> dict:
    t = "Accounts and administrators"
    if not users:
        return _check("accounts", t, UNKNOWN, "Warden could not read the accounts on this computer.")
    enabled = [u for u in users if u.get("enabled")]
    admins = [u for u in enabled if u.get("admin")]
    bad, warn = [], []
    guest = [u for u in enabled if str(u.get("rid")) == "501"]
    if guest:
        bad.append("the Guest account is turned on")
    nopass = [u["name"] for u in enabled if u.get("password_required") is False and str(u.get("rid")) != "501"]
    if nopass:
        bad.append("these accounts can sign in without a password: " + ", ".join(nopass))
    builtin = [u for u in admins if str(u.get("rid")) == "500"]
    if builtin:
        warn.append("the built-in “Administrator” account is turned on (attackers try it first)")
    if len(admins) > 2:
        warn.append(f"{len(admins)} accounts are administrators: " + ", ".join(u["name"] for u in admins))
    unused = []
    for u in enabled:
        if str(u.get("rid")) in ("500", "501", "503", "504"):
            continue
        last = _days(u.get("last_logon"), now)
        if last is not None and last > UNUSED_DAYS:
            unused.append(f"{u['name']} ({last} days)")
    if unused:
        warn.append("accounts not used for a long time are still on: " + ", ".join(unused))
    fix = ("Open Settings → Accounts → Other users (or run “lusrmgr.msc”). Turn off accounts nobody uses, give every "
           "account a password, and keep only the people who really need it as administrators.")
    if bad:
        return _check("accounts", t, BAD, "Problem: " + "; ".join(bad + warn) + ".", fix)
    if warn:
        return _check("accounts", t, WARN, "Worth a look: " + "; ".join(warn) + ".", fix)
    return _check("accounts", t, GOOD, f"{len(enabled)} account{'s' if len(enabled) != 1 else ''} turned on, "
                                       f"{len(admins)} administrator{'s' if len(admins) != 1 else ''}, none forgotten.")


def _rdp(r: dict) -> dict:
    t = "Remote Desktop"
    if not r or r.get("enabled") is None:
        return _check("remote_desktop", t, UNKNOWN, "Warden could not read the Remote Desktop setting.")
    if not r["enabled"]:
        return _check("remote_desktop", t, GOOD, "Remote Desktop is off, so nobody can connect to this computer from outside.")
    if r.get("nla") is False:
        return _check("remote_desktop", t, BAD,
                      "Remote Desktop is on without Network Level Authentication, so anyone who reaches it gets a sign-in screen to guess passwords at.",
                      "If you don't use it: Settings → System → Remote Desktop → Off. If you do: keep it on and tick "
                      "“Require devices to use Network Level Authentication”.")
    return _check("remote_desktop", t, WARN, "Remote Desktop is on. It is a favourite way in for attackers when it is reachable from the internet.",
                  "If you don't use it, turn it off in Settings → System → Remote Desktop. If you do, never open it to the "
                  "internet on your router; use a VPN.")


def _firewall(f: list) -> dict:
    t = "Firewall"
    if not f:
        return _check("firewall", t, UNKNOWN, "Warden could not read the firewall state.")
    off = [p.get("profile") for p in f if p.get("enabled") is False]
    if off:
        return _check("firewall", t, BAD, "The firewall is off for: " + ", ".join(str(o) for o in off) + " networks.",
                      "Open Windows Security → Firewall & network protection and turn it on for every network type.")
    return _check("firewall", t, GOOD, "The firewall is on for every network type.")


def _backup(b: dict, confirmed: Optional[str]) -> dict:
    t = "Backup"
    found = []
    for o in (b or {}).get("onedrive") or []:
        found.append(f"OneDrive keeps {', '.join(o.get('folders') or ['some folders'])} of {o.get('user')}")
    for u in (b or {}).get("file_history") or []:
        found.append(f"File History is set up for {u}")
    for p in (b or {}).get("products") or []:
        found.append(f"{p} is installed")
    if found:
        return _check("backup", t, GOOD, "; ".join(found)[:400] + ".")
    if confirmed:
        return _check("backup", t, GOOD, f"You told Warden this computer is backed up (on {confirmed[:10]}).")
    return _check("backup", t, UNKNOWN,
                  "Warden could not confirm a backup. Many backup tools are invisible to it, so this is not counted in the score.",
                  "If you have no backup, the easiest start is OneDrive folder backup (Settings → Accounts → Windows backup) "
                  "or an external drive with File History. Keep one copy that is not always plugged in, so ransomware can't reach it. "
                  "If you already have a backup, press “I have a backup”.")


def _sysmon(m: dict, command: str) -> dict:
    t = "Stronger detection (Sysmon)"
    if not m:
        return _check("sysmon", t, UNKNOWN, "Warden could not tell whether Sysmon is installed.")
    if not m.get("installed"):
        c = _check("sysmon", t, OFF,
                   "Optional. Sysmon is a free Microsoft tool that lets Warden see much more: programs reading password "
                   "memory, code hidden inside other programs, programs set to start by themselves. In Warden's tests on "
                   "115 recorded attacks it raised detection from 49 to 72.",
                   "Open PowerShell as Administrator on this computer and run the command below. It shows Microsoft's "
                   "license, checks the download is signed by Microsoft, and installs Sysmon with Warden's light settings. "
                   "Undo any time by adding -Uninstall.")
        c["command"] = command
        return c
    if not m.get("running"):
        c = _check("sysmon", t, BAD, "Sysmon is installed but stopped, so Warden sees less. Attackers stop it to hide.",
                   "Restart the computer, or open PowerShell as Administrator and run the command below.")
        c["command"] = command
        return c
    mine, latest = m.get("warden_config"), m.get("latest_config")
    if mine and latest and mine.upper() != latest.upper():
        c = _check("sysmon", t, WARN, "Sysmon is on, but Warden has newer settings for it.",
                   "Run the command below again to switch Sysmon to the newer settings.")
        c["command"] = command
        return c
    if mine:
        return _check("sysmon", t, GOOD, "Sysmon is on with Warden's settings" + (f" (version {m['version']})." if m.get("version") else "."))
    return _check("sysmon", t, GOOD, "Sysmon is on with its own settings. Warden reads what it records.")


# ---------------------------------------------------------------------------- Linux
def _linux(s: dict, now: datetime) -> list[dict]:
    W = LINUX_WEIGHTS
    out = []
    enc = (s.get("encryption") or {}).get("root_encrypted")
    t = "Disk encryption (LUKS)"
    if enc is True:
        out.append(_check("disk_encryption", t, GOOD, "The system drive is encrypted.", weight=W["disk_encryption"]))
    elif enc is False:
        out.append(_check("disk_encryption", t, WARN,
                          "The system drive is not encrypted. On a laptop, anyone who takes it can read every file. "
                          "A server in a locked room is less at risk.",
                          "Encryption can only be switched on when Linux is installed (tick “Encrypt” / LUKS in the "
                          "installer). For a laptop: back up, reinstall with encryption, restore.", weight=W["disk_encryption"]))
    else:
        out.append(_check("disk_encryption", t, UNKNOWN, "Warden could not tell whether the system drive is encrypted.",
                          weight=W["disk_encryption"]))

    u = s.get("updates") or {}
    apt = u.get("manager") != "dnf"
    cmd = "sudo apt update && sudo apt full-upgrade" if apt else "sudo dnf upgrade --refresh"
    t = "Software updates"
    age = _days(u.get("last_install"), now)
    stale = _days(u.get("last_refresh"), now)
    sec, missing = u.get("missing_security"), u.get("missing")
    if not u:
        out.append(_check("updates", t, UNKNOWN, "Warden could not read the update state.", weight=W["updates"]))
    elif (isinstance(sec, int) and sec > 0) or (age is not None and age > 30):
        bits = [f"{sec} security update{'s are' if sec != 1 else ' is'} waiting" if sec else "",
                f"the last update was {age} days ago" if age is not None and age > 30 else ""]
        out.append(_check("updates", t, BAD, "Behind on security fixes: " + " and ".join(b for b in bits if b) + ".",
                          "Run the command below in a terminal.", cmd, weight=W["updates"]))
    elif isinstance(missing, int) and missing > 0:
        out.append(_check("updates", t, WARN, f"{missing} update{'s are' if missing != 1 else ' is'} ready to install.",
                          "Run the command below in a terminal.", cmd, weight=W["updates"]))
    elif stale is not None and stale > 7:
        out.append(_check("updates", t, WARN, f"The list of available updates was last refreshed {stale} days ago, "
                          "so Warden cannot tell what is missing.", "Run the command below in a terminal.", cmd,
                          weight=W["updates"]))
    elif u.get("reboot_pending"):
        out.append(_check("updates", t, WARN, "Updates are installed but need a restart to take effect.",
                          "Restart the computer when convenient.", "sudo reboot", weight=W["updates"]))
    else:
        out.append(_check("updates", t, GOOD, "Up to date" + (f" (last update {age} day{'s' if age != 1 else ''} ago)." if age is not None else "."),
                          weight=W["updates"]))

    if "auto" in u:
        if u.get("auto"):
            out.append(_check("auto_updates", "Automatic security updates", GOOD, "Security updates install by themselves.",
                              weight=W["auto_updates"]))
        else:
            out.append(_check("auto_updates", "Automatic security updates", WARN,
                              "Security updates wait until someone installs them by hand.",
                              "Run the command below once to install security updates automatically.",
                              "sudo apt install unattended-upgrades && sudo dpkg-reconfigure -plow unattended-upgrades" if apt
                              else "sudo dnf install dnf-automatic && sudo systemctl enable --now dnf-automatic-install.timer",
                              weight=W["auto_updates"]))

    f = s.get("firewall") or {}
    t = "Firewall"
    if not f:
        out.append(_check("firewall", t, UNKNOWN, "Warden could not read the firewall setup.", weight=W["firewall"]))
    elif f.get("active") and f.get("filters") is False:
        out.append(_check("firewall", t, BAD, f"The firewall ({f.get('tool')}) is running, but its rules allow everything, "
                          "so it does not protect anything.",
                          "The easiest real firewall is ufw: it blocks connections from outside and keeps SSH reachable. "
                          "Run the command below.", "sudo apt install ufw && sudo ufw allow OpenSSH && sudo ufw enable",
                          weight=W["firewall"]))
    elif f.get("active"):
        out.append(_check("firewall", t, GOOD, f"The firewall ({f.get('tool')}) is on.", weight=W["firewall"]))
    else:
        tool = f.get("tool")
        # ufw blocks incoming connections out of the box; a bare nftables service may allow everything
        enable = {"ufw": "sudo ufw allow OpenSSH && sudo ufw enable", "firewalld": "sudo systemctl enable --now firewalld",
                  }.get(tool, "sudo apt install ufw && sudo ufw allow OpenSSH && sudo ufw enable")
        out.append(_check("firewall", t, BAD,
                          (f"The firewall ({tool}) is off." if tool else "No firewall is set up.") + " Every service on this computer is open to the network.",
                          "Run the command below. It keeps SSH reachable first, so you do not lock yourself out.", enable,
                          weight=W["firewall"]))

    ssh = s.get("ssh") or {}
    t = "Remote sign-in (SSH)"
    if not ssh:
        out.append(_check("ssh", t, UNKNOWN, "Warden could not read the SSH settings.", weight=W["ssh"]))
    elif not ssh.get("running"):
        out.append(_check("ssh", t, GOOD, "SSH is not running, so nobody can sign in to this computer remotely.", weight=W["ssh"]))
    elif ssh.get("root_login") in ("yes",):
        out.append(_check("ssh", t, BAD, "Anyone can try to sign in as root over SSH. Attackers try this all day long.",
                          "In /etc/ssh/sshd_config set “PermitRootLogin no”, then reload SSH with the command below. "
                          "Sign in as a normal user and use sudo instead.", "sudo systemctl reload ssh", weight=W["ssh"]))
    elif ssh.get("password_login"):
        out.append(_check("ssh", t, WARN, "SSH accepts passwords, which can be guessed. Keys are much safer.",
                          "Set up an SSH key for each person first (ssh-copy-id), then set “PasswordAuthentication no” in "
                          "/etc/ssh/sshd_config and reload SSH with the command below.", "sudo systemctl reload ssh",
                          weight=W["ssh"]))
    else:
        out.append(_check("ssh", t, GOOD, "SSH is on, with keys only and no root sign-in.", weight=W["ssh"]))

    a = s.get("accounts") or {}
    t = "Accounts and administrators"
    if not a:
        out.append(_check("accounts", t, UNKNOWN, "Warden could not read the accounts.", weight=W["accounts"]))
    elif a.get("uid0_others"):
        out.append(_check("accounts", t, BAD, "These accounts have full root power without being “root”: "
                          + ", ".join(a["uid0_others"]) + ". Attackers add such accounts to come back.",
                          "If nobody knows why they exist, remove them (sudo userdel NAME) and look for a break-in.",
                          weight=W["accounts"]))
    elif len(a.get("admins") or []) > 3:
        out.append(_check("accounts", t, WARN, f"{len(a['admins'])} accounts can use sudo: {', '.join(a['admins'])}.",
                          "Keep sudo for the people who need it: sudo gpasswd -d NAME sudo", weight=W["accounts"]))
    else:
        out.append(_check("accounts", t, GOOD, f"{len(a.get('users') or [])} user account(s), "
                          f"{len(a.get('admins') or [])} with sudo.", weight=W["accounts"]))
    return out


def evaluate(snapshot: dict, now: Optional[datetime] = None, backup_confirmed: Optional[str] = None,
             sysmon_command: str = "", hardened: Optional[str] = None) -> dict:
    now = now or datetime.now(timezone.utc)
    s = snapshot or {}
    home = "home" in str((s.get("os") or {}).get("caption", "")).lower()
    if s.get("platform") == "linux":
        return _score(_linux(s, now), s, now, linux=True)
    checks = [_bitlocker(s.get("bitlocker") or {}, home), _updates(s.get("updates") or {}, now),
              _antivirus(s.get("defender") or {}, now), _accounts(s.get("users") or [], now),
              _rdp(s.get("rdp") or {}), _firewall(s.get("firewall") or []), _backup(s.get("backup") or {}, backup_confirmed)]
    if "sysmon" in s:          # older collectors do not send it
        checks.append(_sysmon(s.get("sysmon") or {}, sysmon_command))
    if "asr" in (s.get("defender") or {}):
        checks.append(_defender_extra(s.get("defender") or {}, s.get("_audit"), hardened, now))
    if s.get("isolated"):
        checks.append(_isolation(True))
    return _score(checks, s, now)


def _score(checks: list[dict], s: dict, now: datetime, linux: bool = False) -> dict:
    from .fixes import offered
    can_fix = {} if linux else offered(s, now)
    for c in checks:
        if c["status"] in (BAD, WARN) and can_fix.get(c["id"]):
            c["fixes"] = can_fix[c["id"]]
    value = {GOOD: 1.0, WARN: 0.5, BAD: 0.0}
    counted = [c for c in checks if c["status"] in value]
    total = sum(c["weight"] for c in counted)
    score = round(100 * sum(c["weight"] * value[c["status"]] for c in counted) / total) if total else None
    order = {BAD: 0, WARN: 1, UNKNOWN: 2, GOOD: 3, OFF: 4}
    checks.sort(key=lambda c: (order[c["status"]], -c["weight"]))
    return {"score": score, "checks": checks,
            "to_fix": sum(1 for c in checks if c["status"] in (BAD, WARN)),
            "os": (s.get("os") or {}).get("caption", ""), "platform": "linux" if linux else "windows"}
