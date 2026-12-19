"""Windows Event Log -> UnifiedEvent.

Input: a JSON list of records as produced by
``collectors/windows/Collect-WindowsEvents.ps1``::

    {"ts": "2026-11-18T09:42:01.1234567Z", "event_id": 4625, "computer": "LAPTOP-1",
     "log": "Security", "record_id": 123, "data": {"TargetUserName": "sara", "IpAddress": "192.168.1.7", ...}}

``data`` holds the event's EventData fields by name, exactly as Windows writes
them (the same names Wazuh uses, in camelCase). ``map_event`` is shared with
the Wazuh normalizer.
"""
from __future__ import annotations

import hashlib
import re
from datetime import datetime, timedelta
from typing import Any, Iterable, Optional

from ..enrich import is_public_ip
from . import sysmon
from .win_commands import BUILDING_BLOCKS, FINDINGS, match_command, plain_command, risky_parent, uac_parent
from ..schema import Actor, ActorType, Outcome, Severity, UnifiedEvent
from ._util import as_records, parse_ts, stable_id

LOGON_TYPES = {
    "2": "at the keyboard", "3": "over the network", "4": "batch job", "5": "service",
    "7": "screen unlock", "8": "network (clear text)", "9": "new credentials",
    "10": "remote desktop (RDP)", "11": "cached credentials",
}
SKIP_USERS = {"SYSTEM", "LOCAL SERVICE", "NETWORK SERVICE", "ANONYMOUS LOGON", "-", ""}
ADMIN_GROUPS = {"administrators", "domain admins", "enterprise admins", "remote desktop users", "backup operators"}
SUSPICIOUS_CMD = ("-enc ", "-encodedcommand", "frombase64string", "invoke-expression", "iex(", "downloadstring",
                  "mimikatz", "sekurlsa", "procdump", "vssadmin delete shadows", "wevtutil cl", "bcdedit /set",
                  "shadowcopy delete", "wbadmin delete", "recoveryenabled no")
# what ransomware does right before encrypting: delete Windows' backup copies and recovery options
RANSOMWARE_PREP = ("vssadmin delete shadows", "shadowcopy delete", "wbadmin delete", "recoveryenabled no",
                   "bootstatuspolicy ignoreallfailures")
# Signs that mean little alone: plenty of normal scripts turn text to and from base64 (developer tools, installers).
# They count only next to a strong sign (running what was decoded, downloading, switching protection off...).
WEAK_SCRIPT_SIGNS = {"frombase64string", "-enc", "-encodedcommand"}
# "run this text as code": the core of hidden loaders, but also used by some installed tools' own scripts
RUNS_TEXT = {"invoke-expression", "|iex", "| iex", "iex(", "iex (", "scriptblock]::create"}


def script_signs(low: str) -> list[str]:
    hits = [b.strip() for b in BAD_SCRIPT if b in low]
    return hits if any(h not in WEAK_SCRIPT_SIGNS for h in hits) else []


# Programs that install themselves per user, inside the user's own AppData folder (so "a program in a user folder
# set to start automatically" is just them updating themselves). Matched on the full folder; a program copied
# elsewhere does not match. (A harmful program could put itself in one of these folders: it still shows, as low.)
KNOWN_USER_APPS = re.compile(r"^c:\\users\\[^\\]+\\appdata\\local\\(microsoft\\(onedrive|teams|edge|windowsapps)|"
                             r"google\\chrome|zoom|slack|discord|programs\\(microsoft vs code|zoom|signal-desktop))\\", re.I)


def known_user_app(path: str) -> bool:
    p = expand_env(str(path or "").strip().strip('"')).lower()
    p = re.sub(r"^%localappdata%", "", p)
    return bool(KNOWN_USER_APPS.match(p))


def _own_cleanup(details: str) -> bool:
    """A start-up entry that runs the app's own program, or only deletes files in the app's own folder
    (cmd /q /c del|rmdir "C:\\Users\\x\\AppData\\Local\\Microsoft\\OneDrive\\...")."""
    v = details.strip()
    first = re.split(r'\s+(?=/|-)', v.strip('"'))[0].strip('"')
    if known_user_app(first):
        return True
    m = re.fullmatch(r'"?c:\\windows\\system32\\cmd\.exe"?\s+/q\s+/c\s+(del|rmdir)(\s+/[sq])*\s+"([^"&|<>]+)"', v, re.I)
    return bool(m and known_user_app(m.group(3)))


def decode_powershell(cmd: str) -> str:
    """The text behind powershell -EncodedCommand (base64 of UTF-16 text), or "" when there is none."""
    import base64
    m = re.search(r"-e(nc(odedcommand)?|c)?\s+([a-z0-9+/=]{16,})", str(cmd or ""), re.I)
    if not m:
        return ""
    try:
        return base64.b64decode(m.group(3) + "=" * (-len(m.group(3)) % 4)).decode("utf-16-le", "replace")
    except Exception:
        return ""


# strong signs inside a PowerShell script block or a scheduled task command
BAD_SCRIPT = ("downloadstring", "downloadfile", "net.webclient", "invoke-webrequest", "iwr ", "start-bitstransfer",
              "frombase64string", "-enc ", "-encodedcommand", "invoke-mimikatz", "amsiutils", "amsiinitfailed",
              "add-mppreference", "set-mppreference", "-disablerealtimemonitoring", "reflection.assembly",
              "virtualalloc", "mshta ", "rundll32 ", "regsvr32 ", "certutil -urlcache", "bitsadmin /transfer",
              # hidden loaders: unpack or decrypt something and run it; and fake Windows password prompts
              "invoke-expression", "|iex", "| iex", "iex(", "iex (", "scriptblock]::create", "gzipstream",
              "deflatestream", "-bxor", "createdecryptor", "promptforcredential")
# Task folders Windows fills by itself. Only trusted when the task runs no program (a built-in component).
WINDOWS_TASK_FOLDERS = ("\\microsoft\\", "\\softlanding\\")
DEFENDER_LOG = "windows defender"
POWERSHELL_LOG = "powershell/operational"


# Accounts Windows makes by itself. Matched by the fixed end of their SID (a rename does not change it),
# and by name for the temporary set-up account.
BUILTIN_RIDS = {"500": "Administrator", "501": "Guest", "503": "DefaultAccount", "504": "WDAGUtilityAccount"}
SETUP_ACCOUNTS = {"defaultuser0", "defaultuser1", "defaultuser100000"}
SETUP_WINDOW_MINUTES = 60   # changes in the first hour after Windows was installed are part of the install


# Browsers ask for the Windows password before showing or filling a saved password ("Verify it's you").
# Those checks are logged as sign-ins at the keyboard (type 2) by the browser itself.
BROWSERS = {"msedge.exe": "Edge", "chrome.exe": "Chrome", "firefox.exe": "Firefox", "brave.exe": "Brave",
            "opera.exe": "Opera", "vivaldi.exe": "Vivaldi"}


def browser_of(d: dict) -> Optional[str]:
    if (_get(d, "LogonType") or "") != "2":
        return None
    exe = str(_get(d, "ProcessName") or "").replace("/", "\\").rsplit("\\", 1)[-1].lower()
    return BROWSERS.get(exe)


def _rid(sid: Optional[str]) -> str:
    return str(sid or "").rsplit("-", 1)[-1]


TRUSTED_DIRS = ("c:\\program files\\", "c:\\program files (x86)\\", "c:\\windows\\system32\\",
                "c:\\windows\\syswow64\\", "c:\\windows\\winsxs\\", "\\systemroot\\system32\\",
                "system32\\", "c:\\programdata\\microsoft\\windows defender\\")
SUSPICIOUS_DIRS = ("\\users\\public\\", "\\appdata\\", "\\temp\\", "\\downloads\\", "\\desktop\\",
                   "\\windows\\temp\\", "\\$recycle.bin\\", "\\perflogs\\")
SUSPICIOUS_LAUNCHERS = ("cmd.exe", "cmd /c", "powershell", "pwsh", "rundll32", "mshta", "regsvr32", "wscript",
                        "cscript", ".bat", ".vbs", ".ps1", ".js ", "%comspec%")


# Windows expands these when it starts the program, so judge the real folder (installers often write them).
ENV_PATHS = {"%programfiles%": "c:\\program files", "%programfiles(x86)%": "c:\\program files (x86)",
             "%programw6432%": "c:\\program files",
             "%commonprogramfiles%": "c:\\program files\\common files",
             "%commonprogramfiles(x86)%": "c:\\program files (x86)\\common files",
             "%commonprogramw6432%": "c:\\program files\\common files",
             "%systemroot%": "c:\\windows", "%windir%": "c:\\windows", "%programdata%": "c:\\programdata",
             "%temp%": "c:\\users\\x\\appdata\\local\\temp", "%tmp%": "c:\\users\\x\\appdata\\local\\temp",
             "%appdata%": "c:\\users\\x\\appdata\\roaming", "%localappdata%": "c:\\users\\x\\appdata\\local",
             "%public%": "c:\\users\\public", "%userprofile%": "c:\\users\\x"}


def expand_env(path: str) -> str:
    p = str(path or "").lower().replace("%%", "%")
    for var, real in ENV_PATHS.items():
        p = p.replace(var, real)
    return p


_WIN_DLL_CALL = re.compile(r'"?c:\\windows\\(system32|syswow64)\\[\w.-]+\.dll"?,#?\w+( [\w ,./:-]*)?')


def windows_dll_call(command: Optional[str], arguments: Optional[str]) -> bool:
    """rundll32 from Windows' folder calling a DLL that also sits in Windows' own folder, and nothing else.
    Putting a DLL there already takes full control of the computer, so this is how Windows' own tasks look."""
    cmd = expand_env((command or "").strip().strip('"'))
    if cmd not in ("c:\\windows\\system32\\rundll32.exe", "c:\\windows\\syswow64\\rundll32.exe"):
        return False
    return bool(_WIN_DLL_CALL.fullmatch(expand_env((arguments or "").strip())))


HARDWARE_TOOL_DRIVER = re.compile(r"(cpuz\d{3})\|(\\\?\?\\)?c:\\windows\\temp\\\1\\\1_x64\.sys", re.I)


def service_risk(image_path: Optional[str]) -> str:
    """'trusted' | 'suspicious' | 'unknown', from where the service's program lives."""
    p = expand_env((image_path or "").strip().strip('"').replace("/", "\\"))   # some installers write C:/Program Files/...
    if not p:
        return "unknown"
    if any(s in p for s in SUSPICIOUS_LAUNCHERS) or any(s in p for s in SUSPICIOUS_DIRS):
        return "suspicious"
    p = p.replace("\\??\\", "")
    if re.fullmatch(r"(c:\\windows\\)?(sysmon(64a?)?\.exe|sysmondrv\.sys)", p):
        return "trusted"     # Microsoft Sysmon, installed by Warden's Install-Sysmon.ps1 into C:\Windows
    if p.startswith(TRUSTED_DIRS) or p.startswith(("system32\\drivers", "\\systemroot\\")):
        return "trusted"
    return "unknown"


def _get(d: dict, *names: str) -> Optional[str]:
    """Fetch an EventData field by its Windows name, tolerating Wazuh camelCase."""
    for n in names:
        for k in (n, n[:1].lower() + n[1:]):
            v = d.get(k)
            if v not in (None, "", "-"):
                return str(v)
    return None


def _ip(v: Optional[str]) -> Optional[str]:
    if not v or v in ("-", "::1", "127.0.0.1", "0.0.0.0", "::"):
        return None
    if v.startswith("::ffff:"):
        v = v[7:]
    return v


# PowerShell code Windows generates for its own built-in commands (firewall, scheduled tasks...), and Warden's
# own scripts. Windows flags them out of habit; they are not someone attacking the computer.
_WINDOWS_MODULE_DIRS = ("\\windows\\system32\\windowspowershell\\", "\\windows\\syswow64\\windowspowershell\\",
                        "\\program files\\windowspowershell\\modules\\")
WARDEN_SCRIPTS = ("install-warden.ps1", "collect-windowsevents.ps1", "join-warden.ps1", "run-warden-server.ps1",
                  "stop-warden.ps1", "build-installer.ps1")


# The one-line command Warden shows for adding a Windows computer (gateway.windows_install_command).
WARDEN_JOIN = re.compile(r"/v1/collector/windows-join.*Join-Warden\.ps1.*-Key '(wdev_[A-Za-z0-9_\-]{8,})'", re.S)


def powershell_noise(d: dict) -> bool:
    text = str(_get(d, "ScriptBlockText") or "")
    path = str(_get(d, "Path") or "").lower()
    if "$__cmdletization" in text or "cmdletization" in text[:2000].lower():
        return True
    if any(x in path for x in _WINDOWS_MODULE_DIRS):
        return True
    try:
        if int(_get(d, "MessageNumber") or 1) > 1:     # a long script is logged in many parts: keep the first only
            return True
    except ValueError:
        pass
    return path.rsplit("\\", 1)[-1] in WARDEN_SCRIPTS and "warden" in path


def is_noise(event_id: int, d: dict) -> bool:
    """Machine accounts and built-in service logons: thousands per day, no signal."""
    if event_id not in (4624, 4625, 4672):
        return False
    user = _get(d, "TargetUserName") or ""
    if user.upper() in SKIP_USERS or user.endswith("$") or user.upper().startswith(("DWM-", "UMFD-")):
        return True
    if event_id == 4624 and _get(d, "LogonType") == "5":
        return True
    # An admin signing in makes TWO linked logons at the same instant (UAC: one normal, one elevated).
    # Keep the elevated one; the normal twin is the same sign-in, not a second one.
    linked = _get(d, "TargetLinkedLogonId") or "0x0"
    return event_id == 4624 and _get(d, "ElevatedToken") == "%%1843" and linked not in ("0x0", "-")


def map_event(event_id: int, d: dict, *, ts: datetime, computer: str, rec_id: str,
              source_type: str, raw: dict) -> Optional[UnifiedEvent]:
    """Return a UnifiedEvent for the event IDs Warden understands, else None."""
    sev, tags, outcome, action = Severity.info, [], Outcome.success, f"win:{event_id}"
    user = _get(d, "TargetUserName")
    subject = _get(d, "SubjectUserName")
    ip = _ip(_get(d, "IpAddress"))
    resource = f"host:{computer}"
    actor_name = user

    log = str((raw or {}).get("log") or "").lower()
    if DEFENDER_LOG in log:
        return _defender_event(event_id, d, ts=ts, computer=computer, rec_id=rec_id, source_type=source_type, raw=raw)
    if POWERSHELL_LOG in log:
        if event_id != 4104 or powershell_noise(d):
            return None
        text = str(_get(d, "ScriptBlockText") or "")
        join = WARDEN_JOIN.search(text)
        if join:
            # Warden's own "add this computer" command. The device key is never kept in the logs Warden stores;
            # only its fingerprint, so Warden can check the command really came from one of its own computers.
            raw = {**raw, "warden_join_key": hashlib.sha256(join.group(1).encode()).hexdigest(),
                   "data": {**d, "ScriptBlockText": text.replace(join.group(1), "wdev_***")}}
            d = raw["data"]
            text = d["ScriptBlockText"]
        low = text.lower()
        hits = script_signs(low)
        spath = str(_get(d, "Path") or "").lower()
        if spath.startswith(("c:\\program files\\", "c:\\program files (x86)\\", "c:\\windows\\")):
            # a script shipped with installed software (e.g. Node.js's npx.ps1 runs Invoke-Expression): only the
            # signs that are never part of normal software count
            hits = [h for h in hits if h not in RUNS_TEXT]
        # Windows flags a lot of harmless admin code (even "-ExecutionPolicy Bypass"); only real signs make it an alarm
        sev = Severity.high if hits else Severity.low
        return UnifiedEvent(id=rec_id, timestamp=ts, source=f"windows:{computer}", source_type=source_type,
                            actor=Actor(type=ActorType.user if _get(d, "RunAsUser") else ActorType.unknown, name=_get(d, "RunAsUser")),
                            action="win:SuspiciousScript", resource=f"host:{computer}", outcome=Outcome.success,
                            severity=sev, tags=["execution", "powershell", "suspicious_script"] + (["script_bad_signs"] if hits else []),
                            raw={**raw, "signs": hits[:6]})
    if sysmon.SYSMON_LOG in log and not (raw or {}).get("_as_process_start"):
        return _sysmon_event(event_id, d, ts=ts, computer=computer, rec_id=rec_id, source_type=source_type, raw=raw)
    if log == "warden" and event_id == 90001:
        return UnifiedEvent(id=rec_id, timestamp=ts, source=f"windows:{computer}", source_type=source_type,
                            actor=Actor(type=ActorType.unknown), action="win:RansomwareSigns", resource=f"host:{computer}",
                            outcome=Outcome.success, severity=Severity.critical,
                            tags=["impact", "ransomware", "ransomware_signs"], raw=raw)

    if event_id == 4624:
        action, tags = "win:Logon", ["auth", "auth_success"]
        lt = _get(d, "LogonType") or ""
        tags.append(f"logon_type_{lt}")
        if browser_of(d):
            tags += ["browser_password_prompt", f"browser_{browser_of(d).lower()}"]
        if lt == "10":
            tags.append("remote_desktop")
            if ip and is_public_ip(ip):        # Remote Desktop straight from the internet: worth a look
                sev = Severity.medium
                tags.append("rdp_from_internet")
    elif event_id == 4625:
        action, outcome, sev, tags = "win:Logon", Outcome.failure, Severity.low, ["auth", "auth_failure"]
        lt = _get(d, "LogonType") or ""
        tags.append(f"logon_type_{lt}")
        if browser_of(d):
            tags += ["browser_password_prompt", f"browser_{browser_of(d).lower()}"]
        if lt == "10":
            tags.append("remote_desktop")
    elif event_id == 4740:
        action, sev, tags = "win:AccountLockedOut", Severity.medium, ["auth", "lockout"]
    elif event_id == 4720:
        action, sev, tags = "win:CreateUser", Severity.medium, ["persistence", "account_created"]
        actor_name, resource = subject, f"user:{user}"
        machine = (subject or "").endswith("$")
        if _rid(_get(d, "TargetSid")) in BUILTIN_RIDS or (machine and (user or "").lower() in SETUP_ACCOUNTS):
            # e.g. WDAGUtilityAccount: Windows creates it itself on every Windows 10/11 computer
            sev, tags = Severity.info, ["builtin_account"]
    elif event_id in (4728, 4732, 4756):
        group = _get(d, "TargetUserName") or ""
        member = _get(d, "MemberName", "MemberSid") or ""
        # MemberName is a DN like CN=bob,CN=Users,... ; keep the CN
        if member.upper().startswith("CN="):
            member = member.split(",", 1)[0][3:]
        action, sev, tags = "win:AddToGroup", Severity.low, ["privilege_change"]
        actor_name, resource = subject, f"group:{group}"
        msid = str(_get(d, "MemberSid") or "").upper()
        # Windows filing its own accounts and built-in identities into groups: INTERACTIVE (S-1-5-4), Authenticated
        # Users (S-1-5-11), IUSR (S-1-5-17), NT SERVICE\... (S-1-5-80-...), app pools... Real people and accounts
        # someone made always have a computer- or domain-specific SID (S-1-5-21-...).
        # (Never for administrator groups: everyone-style groups made administrators is a real attack.)
        own = _rid(msid) in BUILTIN_RIDS or (msid.startswith("S-1-") and not msid.startswith("S-1-5-21-")
                                             and group.lower() not in ADMIN_GROUPS)
        if (subject or "").endswith("$") and own:
            sev, tags = Severity.info, ["builtin_account"]
        elif str(_get(d, "TargetSid") or "").endswith("-513"):
            # "None" is the group Windows puts every new local account in automatically. Not a privilege.
            sev, tags, resource = Severity.info, ["default_group"], "group:All local accounts (None)"
        elif group.lower() in ADMIN_GROUPS:
            sev, tags = Severity.high, ["privilege_escalation", "admin_granted"]
        raw = {**raw, "member": member}
    elif event_id == 1102:
        action, sev, tags = "win:AuditLogCleared", Severity.high, ["defense_evasion", "logging_disabled"]
        actor_name = subject or _get(d, "SubjectUserName")
    elif event_id == 7045:
        name = _get(d, "ServiceName") or "service"
        risk = service_risk(_get(d, "ImagePath"))
        action, tags = "win:ServiceInstalled", ["persistence", "service_installed", f"service_{risk}"]
        # Installers and games add drivers/services from Program Files all the time: context, not an alert.
        sev = {"trusted": Severity.info, "unknown": Severity.low, "suspicious": Severity.high}[risk]
        if risk == "suspicious" and HARDWARE_TOOL_DRIVER.fullmatch(f"{name}|{expand_env(_get(d, 'ImagePath') or '')}"):
            # CPU-Z's driver: CPU-Z, HWMonitor and "can my PC run this game" sites unpack it in Windows' temp folder
            risk, sev, tags = "unknown", Severity.low, ["persistence", "service_installed", "hardware_tool_driver"]
        if risk == "suspicious":
            tags.append("suspicious_path")
        actor_name, resource = _get(d, "AccountName") or subject, f"service:{name}"
    elif event_id == 4688:
        cmd = (_get(d, "CommandLine") or _get(d, "NewProcessName") or "").lower()
        plain = plain_command(cmd)
        action, actor_name = "win:ProcessStart", subject
        resource = f"process:{(_get(d, 'NewProcessName') or '').rsplit(chr(92), 1)[-1]}"
        rule = match_command(cmd)
        if any(s in cmd or s in plain for s in RANSOMWARE_PREP):
            sev, tags = Severity.critical, ["impact", "ransomware", "ransomware_prep", "suspicious_process"]
        elif rule:
            sev, tags = rule.severity, ["attacker_command", f"cmd_{rule.key}"]
            raw = {**raw, "command_rule": rule.key, "command": (_get(d, "CommandLine") or "")[:500],
                   "parent": (_get(d, "ParentProcessName") or "").rsplit("\\", 1)[-1]}
        elif uac_parent(_get(d, "ParentProcessName"), _get(d, "NewProcessName")):
            parent = (_get(d, "ParentProcessName") or "").rsplit("\\", 1)[-1]
            sev, tags = Severity.high, ["attacker_command", "cmd_uac_bypass", "privilege_escalation"]
            raw = {**raw, "command_rule": "uac_bypass", "parent": parent, "evidence_label": "Started",
                   "command": f"{parent} started {(_get(d, 'NewProcessName') or '').rsplit(chr(92), 1)[-1]}: "
                              + (_get(d, "CommandLine") or "")[:400]}
        elif any(s in cmd or s in plain for s in SUSPICIOUS_CMD):
            sev, tags = Severity.medium, ["execution", "suspicious_process"]
            if "powershell" in cmd:
                tags.append("powershell")
            decoded = decode_powershell(_get(d, "CommandLine") or "")
            if decoded:
                # Warden reads what was hidden, like an analyst would: an encoded command is judged by what it says
                signs = script_signs(decoded.lower())
                rest = [s for s in SUSPICIOUS_CMD if s in cmd.split("-e")[0] and s not in ("-enc ", "-encodedcommand")]
                if signs:
                    sev, tags = Severity.high, ["execution", "suspicious_process", "powershell", "encoded_bad"]
                elif not rest:
                    sev, tags = Severity.low, ["execution", "powershell", "encoded_harmless"]
                raw = {**raw, "decoded": decoded[:1500], "signs": signs[:6]}
        elif not risky_parent(_get(d, "ParentProcessName"), _get(d, "NewProcessName")):
            return None  # ordinary process starts are not kept
        else:
            sev, tags = Severity.high, ["execution", "suspicious_process"]
        parent_path = _get(d, "ParentProcessName") or ""
        if "ransomware_prep" not in tags and risky_parent(parent_path, _get(d, "NewProcessName")):
            # who started it matters more than the command: Word or a PDF reader starting PowerShell is phishing
            tags.append("risky_parent")
            if sev.rank < Severity.high.rank:
                sev = Severity.high
            raw = {**raw, "parent": parent_path.rsplit("\\", 1)[-1], "command": (_get(d, "CommandLine") or "")[:500]}
    elif event_id in (4698, 4702):
        task = _get(d, "TaskName") or "task"
        command = " ".join(x for x in (_get(d, "TaskCommand"), _get(d, "TaskArguments")) if x).strip()
        low = command.lower()
        action, actor_name, resource = ("win:TaskCreated" if event_id == 4698 else "win:TaskChanged"), subject, f"task:{task}"
        if "warden" in task.lower():
            sev, tags = Severity.info, ["warden_task"]
        elif not command and task.lower().startswith(WINDOWS_TASK_FOLDERS):
            # Windows' own tips/notification and maintenance tasks: they call a built-in component, no program
            sev, tags = Severity.info, ["persistence", "scheduled_task", "task_trusted", "windows_task"]
        else:
            risk = service_risk(_get(d, "TaskCommand"))
            bad = script_signs(low)
            if risk == "suspicious" and not bad and known_user_app(_get(d, "TaskCommand")):
                risk = "unknown"   # an app that installs itself per user (OneDrive, Teams, Chrome...) updating itself
            if risk == "suspicious" and not bad and windows_dll_call(_get(d, "TaskCommand"), _get(d, "TaskArguments")):
                risk = "trusted"   # Windows' own task calling a part of Windows (e.g. after an update)
            if bad or risk == "suspicious":
                sev, tags = Severity.high, ["persistence", "scheduled_task", "suspicious_task"]
            elif risk == "trusted":
                sev, tags = Severity.info, ["persistence", "scheduled_task", "task_trusted"]
            else:
                sev, tags = Severity.low, ["persistence", "scheduled_task"]
            raw = {**raw, "signs": bad[:6]}
        raw = {**raw, "command": command[:500]}
    elif event_id in (4699, 4701):
        task = _get(d, "TaskName") or "task"
        if "warden" not in task.lower():
            return None
        action = "win:TaskDeleted" if event_id == 4699 else "win:TaskDisabled"
        actor_name, resource = subject, f"task:{task}"
        sev, tags = Severity.critical, ["defense_evasion", "warden_tampered"]
    else:
        return None

    return UnifiedEvent(
        id=rec_id, timestamp=ts, source=f"windows:{computer}", source_type=source_type,
        actor=Actor(type=ActorType.user if actor_name else (ActorType.ip if ip else ActorType.unknown),
                    name=actor_name, ip=ip),
        action=action, resource=resource, outcome=outcome, severity=sev, tags=tags, raw=raw,
    )


def _sysmon_event(event_id: int, d: dict, *, ts, computer, rec_id, source_type, raw) -> Optional[UnifiedEvent]:
    """Sysmon: program starts go through the same rules as Windows' own 4688; the rest through sysmon.finding."""
    user = str(_get(d, "User") or "").split("\\")[-1] or None
    if event_id == 1:
        same = {"CommandLine": _get(d, "CommandLine"), "NewProcessName": _get(d, "Image"),
                "ParentProcessName": _get(d, "ParentImage"), "SubjectUserName": user}
        # judged as a Windows process start (the marker stops map_event sending it straight back here; it is not
        # kept, so Warden's later re-checks of the stored event come through this same path)
        ev = map_event(4688, same, ts=ts, computer=computer, rec_id=rec_id, source_type=source_type,
                       raw={**raw, "_as_process_start": True})
        if ev:
            ev.raw.pop("_as_process_start", None)
            ev.tags.append("sysmon")
        return ev
    hit = sysmon.finding(event_id, d)
    if not hit:
        return None
    key, seen = hit
    rule = next(r for r in FINDINGS if r.key == key)
    sev = rule.severity
    if key == "autorun_added" and known_user_app(_get(d, "Image")) and _own_cleanup(str(_get(d, "Details") or "")):
        sev = Severity.low     # e.g. OneDrive's own updater adding a one-time clean-up after an update
    return UnifiedEvent(id=rec_id, timestamp=ts, source=f"windows:{computer}", source_type=source_type,
                        actor=Actor(type=ActorType.user if user else ActorType.unknown, name=user),
                        action=f"win:Sysmon{event_id}", resource=f"host:{computer}", outcome=Outcome.success,
                        severity=sev,
                        tags=["attacker_command", f"cmd_{key}", "sysmon"] + (["building_block"] if key in BUILDING_BLOCKS else []),
                        raw={**raw, "command_rule": key, "command": seen[:500], "evidence_label": "Seen",
                             # who signed the program (the collector checks the file); a hint, never a free pass
                             "signer": str(_get(d, "SourceSigner", "Signer") or "")[:120]})


def _protection_switched_off(old: str, new: str) -> bool:
    """Defender event 5007 names the setting and its value before and after ("...\\Rules\\<id> = 0x1")."""
    o, n = old.lower(), new.lower()
    key = ("\\windows defender exploit guard\\asr\\rules\\", "\\controlled folder access\\enablecontrolledfolderaccess")
    if not any(k in o or k in n for k in key):
        return False
    was_on = re.search(r"=\s*0x[12]\b", o) is not None
    now_off = not n.strip() or re.search(r"=\s*0x0\b", n) is not None
    return was_on and now_off


def _defender_event(event_id: int, d: dict, *, ts, computer, rec_id, source_type, raw) -> Optional[UnifiedEvent]:
    """Microsoft Defender (Operational log): what it found, what it did, and changes to its protection."""
    threat = _get(d, "Threat Name") or ""
    path = (_get(d, "Path") or "").split(";")[0].replace("file:_", "")
    who = _get(d, "Detection User") or _get(d, "RunAsUser")
    category = (_get(d, "Category Name") or "").lower()
    ransom = "ransom" in threat.lower() or "ransom" in category
    resource, tags, sev = f"host:{computer}", [], Severity.info
    if event_id == 1116:
        action, sev, tags = "win:MalwareFound", Severity.high, ["malware", "malware_found"]
    elif event_id == 1117:
        failed = (_get(d, "Error Code") or "0x00000000") not in ("0x00000000", "0")
        action, sev, tags = "win:MalwareAction", (Severity.high if failed else Severity.medium), \
            ["malware", "malware_not_removed" if failed else "malware_removed"]
    elif event_id in (1118, 1119):
        action, sev, tags = "win:MalwareActionFailed", Severity.critical, ["malware", "malware_not_removed"]
    elif event_id in (5001, 5010, 5012):
        action, sev, tags = "win:DefenderOff", Severity.high, ["defense_evasion", "defender_off"]
    elif event_id == 5013:
        action, sev, tags = "win:DefenderTamperBlocked", Severity.high, ["defense_evasion", "defender_tamper"]
    elif event_id == 5007:
        new = (_get(d, "New Value") or "")
        low = new.lower()
        if "\\exclusions\\" in low:
            action, sev, tags = "win:DefenderExclusion", Severity.high, ["defense_evasion", "defender_exclusion"]
            m = re.search(r"\\exclusions\\(paths|extensions|processes|ipaddresses)\\(.+?)(\s=\s|$)", new, re.I)
            a = re.search(r"\\asronlyexclusions\\(.+?)(\s=\s|$)", new, re.I)
            if a and not m:      # an exclusion from the extra protections only (virus checks still apply)
                raw = {**raw, "excluded": a.group(1), "excluded_kind": "asr"}
            else:
                raw = {**raw, "excluded": m.group(2) if m else new[-200:], "excluded_kind": (m.group(1).lower() if m else "")}
        elif "disablerealtimemonitoring = 0x1" in low or "disableantispyware = 0x1" in low or "disableantivirus = 0x1" in low:
            action, sev, tags = "win:DefenderOff", Severity.high, ["defense_evasion", "defender_off"]
        elif _protection_switched_off(_get(d, "Old Value") or "", new):
            # an extra protection (attack surface reduction rule, folder protection) went from on/test to off
            action, sev, tags = "win:DefenderProtectionOff", Severity.high, ["defense_evasion", "protection_off"]
            m = re.search(r"\\rules\\([0-9a-f-]{36})", (_get(d, "Old Value") or new).lower())
            raw = {**raw, "asr_rule": m.group(1) if m else "", "what_off": "cfa" if "controlled folder access" in low
                   or "controlled folder access" in (_get(d, "Old Value") or "").lower() else "asr"}
        else:
            return None   # Defender changes its own settings all the time (updates, scans)
    elif event_id in (1121, 1122):
        # "Path" is the program that was stopped (or would have been); "Process Name" is the other side
        # (for the password-memory rule that is lsass.exe itself, for the Office rules it is the Office program)
        rule = (_get(d, "ID") or "").lower()
        path = _get(d, "Path") or _get(d, "Process Name") or path
        if event_id == 1121:
            action, sev, tags = "win:ASRBlocked", Severity.medium, ["asr_block"]
            if rule == "9e6c4e1f-7d60-472f-ba1a-a39ef669e4b2":
                # Microsoft: many normal programs (VirtualBox, antivirus, management tools) ask for more access to
                # lsass than they need; the block costs them nothing. Only a program from an odd folder matters.
                low = path.lower()
                if low.startswith(("c:\\windows\\", "c:\\program files\\", "c:\\program files (x86)\\")):
                    sev, tags = Severity.low, ["asr_block", "asr_routine"]
                else:
                    sev, tags = Severity.high, ["asr_block", "credential_access"]
        else:
            action, sev, tags = "win:ASRAudited", Severity.info, ["asr_audit"]
        raw = {**raw, "asr_rule": rule, "by": (_get(d, "Process Name") or "")[:300]}
    elif event_id == 1124:
        action, sev, tags = "win:FolderProtectionAudited", Severity.info, ["cfa_audit"]
        path = _get(d, "Process Name") or path
    elif event_id in (1125, 1126):
        dest = _get(d, "Remote Hostname", "Remote IP", "Destination") or ""
        path = _get(d, "Process Name", "Image") or path
        if event_id == 1126:
            action, sev, tags = "win:WebsiteBlocked", Severity.medium, ["netprot_block"]
        else:
            action, sev, tags = "win:WebsiteAudited", Severity.info, ["netprot_audit"]
        raw = {**raw, "destination": dest[:200]}
    elif event_id == 1123:
        action, sev, tags = "win:FolderProtectionBlocked", Severity.medium, ["cfa_block"]
        path = _get(d, "Process Name") or path
    else:
        return None
    if ransom and "malware" in tags:
        sev, tags = Severity.critical, tags + ["ransomware", "impact"]
    if threat:
        resource = f"threat:{threat}"
    return UnifiedEvent(id=rec_id, timestamp=ts, source=f"windows:{computer}", source_type=source_type,
                        actor=Actor(type=ActorType.user if who else ActorType.unknown, name=(who or "").split("\\")[-1] or None),
                        action=action, resource=resource, outcome=Outcome.success, severity=sev,
                        tags=tags, raw={**raw, "threat": threat, "file": path[:300],
                                        "defender_action": _get(d, "Action Name") or ""})


def normalize(payload: Any) -> Iterable[UnifiedEvent]:
    recs = as_records(payload, "events")
    # Local group changes name the member only by SID; resolve it from account creations in the batch.
    sid_names = {str((r.get("data") or {}).get("TargetSid")): (r.get("data") or {}).get("TargetUserName")
                 for r in recs if str(r.get("event_id")) == "4720"}
    for r in recs:
        d = r.get("data") or {}
        if str(r.get("event_id")) in ("4728", "4732", "4756") and _get(d, "MemberName") is None:
            name = sid_names.get(str(d.get("MemberSid")))
            if name:
                r["data"] = {**d, "MemberName": name}
    for rec in recs:
        try:
            eid = int(rec.get("event_id") or rec.get("Id"))
        except (TypeError, ValueError):
            continue
        d = rec.get("data") or {}
        if is_noise(eid, d):
            continue
        computer = rec.get("computer") or rec.get("MachineName") or "windows"
        rid = f"win-{computer}-{rec.get('log', 'Security')}-{rec['record_id']}" if rec.get("record_id") else stable_id("win", rec)
        ev = map_event(eid, d, ts=parse_ts(rec.get("ts") or rec.get("TimeCreated")), computer=computer,
                       rec_id=rid, source_type="windows", raw=rec)
        if ev:
            _mark_windows_setup(ev, rec.get("os_installed"))
            yield ev


def _mark_windows_setup(ev: UnifiedEvent, installed: Optional[str]) -> None:
    """Installing Windows creates the first accounts, makes one an administrator and adds services.
    Those steps are not an attack, so they are labelled and kept low (never hidden).
    Sign-ins are left alone: wrong passwords count the same at any time."""
    if ev.action not in ("win:CreateUser", "win:AddToGroup", "win:ServiceInstalled"):
        return
    # MINWINPC is the name Windows Setup gives the computer until it gets its real name: whatever it does is the
    # install itself (e.g. VirtualBox's unattended install creating "vboxuser"), whenever Windows dates the install.
    in_setup = (ev.actor.name or "").upper().rstrip("$") == "MINWINPC"
    if not in_setup:
        if not installed:
            return
        try:
            start = parse_ts(installed)
        except Exception:
            return
        in_setup = timedelta(minutes=-5) <= ev.timestamp - start <= timedelta(minutes=SETUP_WINDOW_MINUTES)
    if in_setup:
        ev.tags.append("windows_setup")
        if "suspicious_path" not in ev.tags and ev.severity.rank > Severity.low.rank:
            ev.severity = Severity.low
