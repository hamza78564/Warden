"""Sysmon (Microsoft Sysinternals System Monitor): the details ordinary Windows logs leave out.

Only a few kinds of Sysmon events are read, and each one only in the shape attacks take:
  1   program start          -> the same command rules as Windows event 4688 (win_commands.py)
  8   remote thread          -> code pushed into another program
  10  process access         -> something opening LSASS (password memory) the way dumping tools do
  11  file created           -> LSASS dump files, scripts/programs dropped in a Startup folder
  12/13 registry             -> autoruns, hijacks, UAC bypass, security switched off, Remote Desktop on
  17/18 named pipes          -> pipe names of attack frameworks
  19-21 WMI subscriptions    -> hidden WMI triggers that run a command
  25  process tampering      -> a program swapped while running (hollowing, herpaderping)

``keeps`` is the collector's filter (what is worth sending at all); ``finding`` decides what it means.
"""
from __future__ import annotations

import re
from typing import Optional

from .win_commands import USER_DIRS

SYSMON_LOG = "microsoft-windows-sysmon/operational"
EVENT_IDS = (1, 8, 10, 11, 12, 13, 17, 18, 19, 20, 21, 25)

SCRIPT_HOSTS = ("powershell.exe", "pwsh.exe", "rundll32.exe", "regsvr32.exe", "mshta.exe", "wscript.exe", "cscript.exe",
                "cmd.exe", "mavinject.exe", "wmic.exe", "msbuild.exe", "installutil.exe")
# Windows' own programs that open LSASS or other processes all the time (checked by full path, not just name)
LSASS_READERS = {"msmpeng.exe", "csrss.exe", "wininit.exe", "lsass.exe", "services.exe", "svchost.exe", "wmiprvse.exe",
                 "mssense.exe", "sensendr.exe", "nissrv.exe", "securityhealthservice.exe", "smartscreen.exe",
                 "lsaiso.exe", "werfault.exe", "taskhostw.exe", "sysmon.exe", "sysmon64.exe", "vmtoolsd.exe", "mrt.exe"}
INJECTORS_OK = {"csrss.exe", "wininit.exe", "services.exe", "svchost.exe", "lsass.exe", "dwm.exe", "werfault.exe",
                "msmpeng.exe", "sysmon.exe", "sysmon64.exe", "taskmgr.exe", "audiodg.exe", "conhost.exe",
                "vboxtray.exe", "vboxservice.exe"}        # VirtualBox's tools inside a virtual machine (System32)
# Game anti-cheat systems: they hook into other programs (and swap their own code) on purpose, to stop cheats.
# Matched on the exact place each one installs itself; a copy of the same name anywhere else still counts.
GAME_GUARDS = [re.compile(p) for p in (
    r"\\appdata\\local\\roblox\\versions\\version-[0-9a-f]+\\robloxplayerbeta\.exe$",       # Roblox (Hyperion)
    r"^c:\\program files( \(x86\))?\\easyanticheat(_eos)?\\easyanticheat(_eos)?\.exe$",         # Easy Anti-Cheat
    r"^c:\\program files( \(x86\))?\\common files\\battleye\\beservice(_x64)?\.exe$",         # BattlEye
    r"^c:\\program files\\riot vanguard\\vgc\.exe$",                                             # Riot Vanguard
    r"^c:\\program files\\faceit ac\\faceitservice\.exe$",                                       # FACEIT
)]


def game_guard(path: str) -> bool:
    p = str(path or "").lower()
    return any(g.search(p) for g in GAME_GUARDS)


# Virtual-machine tools installed outside Windows' folders that hook into other programs as part of their job
VM_TOOLS = ("c:\\program files\\vmware\\vmware tools\\", "c:\\program files\\oracle\\virtualbox guest additions\\",
            "c:\\program files\\parallels\\parallels tools\\")
WINDOWS_DIRS = ("c:\\windows\\system32\\", "c:\\windows\\syswow64\\", "c:\\programdata\\microsoft\\windows defender\\platform\\",
                "c:\\program files\\windows defender", "c:\\program files\\windows defender advanced threat protection\\")
# Access rights that password dumpers ask for (read memory + query); plain "query" (0x1000/0x1400) is normal
# 0x1410 (query + read) is left out on purpose: cloud agents, backup and monitoring tools use it every day.
DUMP_ACCESS = {"0x1010", "0x1438", "0x143a", "0x1fffff", "0x1f1fff", "0x1f2fff", "0x1f3fff", "0x1f0fff", "0x147a", "0x40",
               "0x1038", "0x10"}
# Default pipe names of Cobalt Strike and Covenant (PsExec's own pipe is left to the PsExec rules: IT staff use it)
C2_PIPES = re.compile(r"\\(msagent_[0-9a-f]{2,}|postex_(ssh_)?[0-9a-f]{2,}|status_[0-9a-f]{2,}|msse-\d+-server|gruntsvc|"
                      r"remcom_communic)", re.I)
STARTUP = re.compile(r"\\start menu\\programs\\startup\\[^\\]+\.(exe|bat|cmd|vbs|vbe|js|jse|ps1|hta|scr|lnk)$", re.I)

AUTORUN_KEY = re.compile(r"\\currentversion\\(run|runonce|runservices|policies\\explorer\\run)\\", re.I)
HIJACK_KEY = re.compile(r"\\image file execution options\\[^\\]+\\(debugger|globalflag)$|\\silentprocessexit\\[^\\]+\\monitorprocess$|"
                        r"\\winlogon\\(userinit|shell)$|\\environment\\userinitmprlogonscript$", re.I)
UAC_KEY = re.compile(r"\\(ms-settings|mscfile|exefile|folder|launcher\.systemsettings|appx82a6gwre4fdg3bt635tn5ctqjf8msdd2)"
                     r"\\shell\\(open|runas)\\command|_classes\\.*\\shell\\runas\\command\\isolatedcommand$|"
                     r"\\environment\\(windir|systemroot)$", re.I)
# (Defender exclusions are read from Defender's own log, event 5007, where Warden can tell who added them.)
SECURITY_KEY = re.compile(r"\\policies\\system\\enablelua$|\\services\\eventlog\\start$|\\control\\minint|"
                          r"processcreationincludecmdline_enabled$", re.I)
RDP_KEY = re.compile(r"\\terminal server\\fdenytsconnections$", re.I)
WINLOGON_DEFAULT = re.compile(r"^(c:\\windows\\system32\\userinit\.exe,?|explorer\.exe)$", re.I)


# The collector's cheap first cut, per event ID (case-insensitive). Keep equal to the $sysmon... lines in
# Collect-WindowsEvents.ps1 (a test checks this). Program starts (1) use COLLECTOR_PREFILTER from win_commands.
COLLECTOR_REGISTRY = (r"\\currentversion\\(run|runonce|runservices|policies\\explorer\\run)\\|image file execution options|"
                      r"silentprocessexit|\\winlogon\\(userinit|shell)$|userinitmprlogonscript|\\shell\\(open|runas)\\command|"
                      r"\\environment\\(windir|systemroot)$|"
                      r"enablelua$|\\eventlog\\start$|\\control\\minint|processcreationincludecmdline|fdenytsconnections")
COLLECTOR_FILES = r"lsass[^\\]*\.dmp$|\\start menu\\programs\\startup\\"
COLLECTOR_PIPES = r"msagent_|postex_|status_|msse-|gruntsvc|remcom_communic"


def _name(path) -> str:
    """The program's file name as written (for people to read)."""
    return str(path or "").replace("/", "\\").rsplit("\\", 1)[-1]


def _exe(path: str) -> str:
    return str(path or "").replace("/", "\\").rsplit("\\", 1)[-1].lower()


def _windows_own(path: str, allowed: set) -> bool:
    p = str(path or "").lower()
    return _exe(p) in allowed and p.startswith(WINDOWS_DIRS)


def _dword(details: str) -> Optional[int]:
    m = re.search(r"dword \((0x[0-9a-f]+)\)", str(details or ""), re.I)
    return int(m.group(1), 16) if m else None


# Where malware puts what it starts at sign-in. AppData is left out: Teams, Discord, Spotify, Zoom and many
# other apps install there and add themselves to Run, so it would cry wolf on every computer.
RISKY_AUTORUN_DIRS = re.compile(r"\\(temp|tmp|users\\public|programdata|downloads|desktop|perflogs|windows\\tasks)\\|\\\$recycle", re.I)


# Windows expands these when it starts the program, so "%TEMP%\x.exe" is as risky as the full path
ENV_DIRS = {"%temp%": "\\temp\\", "%tmp%": "\\tmp\\", "%public%": "\\users\\public\\", "%programdata%": "\\programdata\\",
            "%userprofile%\\downloads": "\\downloads\\", "%userprofile%\\desktop": "\\desktop\\"}


def _risky_target(value: str) -> bool:
    v = str(value or "").lower()
    for var, path in ENV_DIRS.items():
        v = v.replace(var + "\\", "c:" + path).replace(var, "c:" + path)
    return bool(RISKY_AUTORUN_DIRS.search(v)) or any(h in v for h in SCRIPT_HOSTS) or "http" in v


def keeps(eid: int, d: dict) -> bool:
    """The collector's filter: only events that can mean something are sent."""
    from .win_commands import COLLECTOR_PREFILTER
    if eid == 1:
        from .win_commands import COLLECTOR_CHILDREN, COLLECTOR_PARENTS
        from .win_commands import plain_command
        cmd = str(d.get("CommandLine") or "").lower()
        return (re.search(COLLECTOR_PREFILTER, cmd) is not None or re.search(COLLECTOR_PREFILTER, plain_command(cmd)) is not None or
                (re.search(COLLECTOR_PARENTS, str(d.get("ParentImage") or "").lower()) is not None and
                 re.search(COLLECTOR_CHILDREN, str(d.get("Image") or "").lower()) is not None))
    return finding(eid, d) is not None


# Windows programs that malware starts and then swaps its own code into (process hollowing).
# Programs that open documents and web pages. Pushing code into another program is how a booby-trapped file
# or page runs its payload (public Sigma rule "uncommon source image": Internet Explorer, PowerPoint...).
DOCUMENT_PROGRAMS = {"iexplore.exe", "winword.exe", "excel.exe", "powerpnt.exe", "outlook.exe", "msaccess.exe",
                     "mspub.exe", "onenote.exe", "acrord32.exe", "acrobat.exe", "foxitpdfreader.exe"}


def _own_family(src: str, target: str) -> bool:
    """Office talking to its own parts, Internet Explorer to its other half: normal (the Sigma rule's filters)."""
    s, t = src.lower(), target.lower()
    if _exe(src) == "iexplore.exe":
        return _exe(target) in ("iexplore.exe", "rundll32.exe")
    if "\\microsoft office\\" in s:
        return "\\microsoft office\\" in t or _exe(target) == "csrss.exe"
    return _exe(target) == _exe(src)


# Programs that never need code pushed into them (public Sigma rule "uncommon target image", plus LSASS and the
# Remote Desktop client, whose memory holds passwords)
ODD_TARGETS = {"calc.exe", "calculator.exe", "calculatorapp.exe", "mspaint.exe", "notepad.exe", "ping.exe", "sethc.exe",
               "spoolsv.exe", "wordpad.exe", "write.exe", "lsass.exe", "mstsc.exe"}

HOLLOW_TARGETS = {
    "svchost.exe", "explorer.exe", "rundll32.exe", "regsvr32.exe", "dllhost.exe", "notepad.exe", "calc.exe",
    "werfault.exe", "wermgr.exe", "conhost.exe", "cmd.exe", "powershell.exe", "msbuild.exe", "regasm.exe",
    "regsvcs.exe", "installutil.exe", "vbc.exe", "csc.exe", "aspnet_compiler.exe", "applaunch.exe", "mshta.exe",
    "taskhostw.exe", "searchprotocolhost.exe", "spoolsv.exe", "lsass.exe", "winlogon.exe", "services.exe",
    "iexplore.exe", "mspaint.exe", "colorcpl.exe", "nslookup.exe", "wuauclt.exe", "smartscreen.exe", "sihost.exe",
}


def finding(eid: int, d: dict) -> Optional[tuple[str, str]]:
    """(rule key, what Windows saw in plain words) for events that matter, else None. Program starts excluded."""
    img = str(d.get("Image") or d.get("SourceImage") or "")
    if eid == 10:
        target = _exe(d.get("TargetImage"))
        access = str(d.get("GrantedAccess") or "").lower()
        trace = str(d.get("CallTrace") or "").lower()
        if target != "lsass.exe" or _windows_own(img, LSASS_READERS):
            return None
        if access in DUMP_ACCESS or "dbghelp" in trace or "dbgcore" in trace:   # dbghelp/dbgcore: MiniDumpWriteDump
            return "lsass_access", f"{_exe(img) or img} opened lsass.exe (access {access})"
        return None
    if eid == 8:
        src, start_mod = str(d.get("SourceImage") or ""), str(d.get("StartModule") or "")
        if (_windows_own(src, INJECTORS_OK) or src.lower().startswith(VM_TOOLS) or game_guard(src)
                or _exe(src) == _exe(d.get("TargetImage"))):
            return None
        floating = start_mod in ("", "-")              # code that does not come from any file on disk
        what = f"{_name(src)} started code inside {_name(d.get('TargetImage'))}" + (" (code not from any file)" if floating else "")
        # Two kinds are attacks on their own (as in the public Sigma rules): a script host or Windows tool pushing
        # code into another program, and code pushed into a program that never needs it (Notepad, the calculator,
        # LSASS...). Anything else is a "building block": games, security and VM tools do it all the time, so it
        # is recorded and only alerts when it adds up with other signs on the same computer.
        if _exe(src) in SCRIPT_HOSTS:
            return "injection_script_host", what
        if _exe(src) in DOCUMENT_PROGRAMS and not _own_family(src, str(d.get("TargetImage") or "")):
            return "injection_from_document", what
        if _exe(d.get("TargetImage")) in ODD_TARGETS:
            return "injection_odd_target", what
        if floating or re.search(USER_DIRS, src.lower()):
            return "code_injection", what
        return None
    if eid == 11:
        f = str(d.get("TargetFilename") or "")
        if re.search(r"lsass[^\\]*\.dmp$", f, re.I):
            return "lsass_dump_file", f"{_exe(img)} wrote {f}"
        if STARTUP.search(f) and not (f.lower().endswith(".lnk") and _exe(img) == "explorer.exe"):
            return "startup_file", f"{_exe(img)} put {f.rsplit(chr(92), 1)[-1]} in the Startup folder"
        return None
    if eid in (12, 13):
        # Windows' event text doubles % signs ("%%TEMP%%"); show and check them as written
        key, val = str(d.get("TargetObject") or ""), str(d.get("Details") or "").replace("%%", "%")
        who = _exe(img)
        if eid == 13 and AUTORUN_KEY.search(key) and _risky_target(val):
            return "autorun_added", f"{who} set {key.rsplit(chr(92), 1)[-1]} to run {val[:200]}"
        if eid == 13 and HIJACK_KEY.search(key) and not WINLOGON_DEFAULT.match(val.strip()):
            return "hijack_key", f"{who} set {key[-120:]} to {val[:160]}"
        if eid == 13 and UAC_KEY.search(key) and val and val != "(Empty)":
            return "uac_bypass", f"{who} set {key[-120:]} to {val[:160]}"
        if SECURITY_KEY.search(key):
            low = key.lower()
            dw = _dword(val)
            if ("enablelua" in low or "processcreationincludecmdline" in low) and dw != 0:
                return None
            if low.endswith("\\eventlog\\start") and dw != 4:
                return None
            if "\\control\\minint" in low and eid != 12:
                return None
            return "security_off", f"{who} changed {key[-120:]}" + (f" to {val[:80]}" if val else "")
        if eid == 13 and RDP_KEY.search(key) and _dword(val) == 0:
            return "rdp_turned_on", f"{who} allowed Remote Desktop connections"
        return None
    if eid in (17, 18):
        pipe = str(d.get("PipeName") or "")
        if C2_PIPES.search(pipe):
            return "c2_pipe", f"{_exe(img)} used the pipe {pipe}"
        return None
    if eid == 20:
        dest = str(d.get("Destination") or "")
        kind = str(d.get("Type") or "")
        if dest or "command" in kind.lower() or "script" in kind.lower():
            return "wmi_persistence", f"WMI consumer {str(d.get('Name') or '').strip()} runs: {dest[:200]}"
        return None
    if eid == 21:
        return "wmi_persistence", f"WMI trigger {str(d.get('Consumer') or '').strip()[:120]} was connected"
    if eid == 25:
        # "Image is replaced" also comes from games with anti-cheat, packed installers and self-updating apps, wherever
        # they are installed. Malware hollows a Windows program (svchost, rundll32, msbuild...) or runs from a user or
        # temporary folder, so only those count. "Image is locked for access" happens in normal use too.
        p = img.lower()
        if "replaced" not in str(d.get("Type") or "").lower():
            return None
        if game_guard(img):
            return None
        what = f"{_name(img) or img}: {d.get('Type') or 'tampering'}"
        if _exe(img) in HOLLOW_TARGETS and p.startswith(("c:\\windows\\",)):
            return "process_hollowing", what      # a Windows program hollowed out: an attack on its own
        if re.search(USER_DIRS, p) or _exe(img) in HOLLOW_TARGETS:
            return "process_tampering", what      # some other program: a building block
        return None
    return None
