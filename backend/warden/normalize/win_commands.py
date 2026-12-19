"""Commands attackers run with tools that are already on every Windows computer.

Windows logs every program start (event 4688) with its command line. Most starts are normal, so the collector
only sends the ones that mention a tool on COLLECTOR_PREFILTER, and this list decides what each one means.

Every rule is narrow on purpose: it matches the way the tool is misused, not the tool itself
(netsh adding an "allow" rule, not netsh showing settings). Each rule was checked against public attack
recordings (OTRF Security-Datasets) with tools/replay_datasets.py.
"""
from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Optional

from ..schema import Severity

# The collector sends a process start only if its command line matches this (case-insensitive).
# Keep it equal to the $suspicious line in collectors/windows/Collect-WindowsEvents.ps1 (a test checks this).
COLLECTOR_PREFILTER = (
    r"-enc |encodedcommand|frombase64string|invoke-expression|iex\(|downloadstring|mimikatz|sekurlsa|"
    r"procdump|vssadmin|wevtutil|bcdedit /set|wbadmin|cipher(\.exe)?\"?\s+/w|comsvcs|minidump|esentutl|ntdsutil|"
    r"reg(\.exe)?\"?\s+save|reg(\.exe)?\"?\s+add.*(eventlog|minint|userinitmprlogonscript|processcreationincludecmdline)|"
    r"auditpol|mshta|regsvr32|cmstp|mavinject|installutil|msbuild.*\.(xml|txt)|msbuild.*(\\windows\\tasks|\\programdata|\\perflogs|\\users\\public)|"
    r"wuauclt.*/updatedeploymentprovider|bitsadmin|certutil|register-cimprovider|wmic.*/(node|format)|"
    r"netsh.*(firewall|portproxy)|sc(\.exe)?\s+(\\\\\S+\s+)?(create|config)|psexec|rubeus|seatbelt|sharpview|"
    r"sharphound|lazagne|dumpert|herpaderp|hh(\.exe)?\s.*\.chm|control(\.exe)?\s.*\.cpl|rundll32.*(javascript:|vbscript:|https?:)|"
    r"rundll32.*(\\programdata\\|\\temp\\|\\appdata\\roaming\\|\\users\\public\\|\\downloads\\|progra~|~[0-9]\.dll)|"
    r"schtasks.*/create"
)

# Programs that open documents, attachments and web pages. When one of them starts a script host or a Windows tool,
# that is how most phishing begins (a booby-trapped attachment runs code). The collector sends these process
# starts even when the command line itself looks plain (a test checks the PowerShell copy matches).
COLLECTOR_PARENTS = (r"\\(winword|excel|powerpnt|outlook|msaccess|mspub|onenote|acrord32|acrobat|foxitpdfreader|foxitreader|chrome|msedge|firefox|brave|opera|iexplore|"
                     r"fodhelper|computerdefaults|sdclt|eventvwr|slui|changepk|wsreset|clipup|pkgmgr|dism|msconfig|consent|ieinstal|werfault|dllhost|mmc)\.exe$")
# Windows tools that start with administrator rights without asking (auto-elevate). One of them starting a command
# window or script host is how malware gets admin rights past the "Do you want to allow…" prompt (UAC bypass;
# Sigma's UAC-bypass rules for fodhelper, eventvwr, sdclt, wsreset, changepk...).
UAC_PARENTS = {"fodhelper.exe", "computerdefaults.exe", "sdclt.exe", "eventvwr.exe", "slui.exe", "changepk.exe",
               "wsreset.exe", "clipup.exe", "pkgmgr.exe", "dism.exe", "msconfig.exe", "consent.exe", "ieinstal.exe",
               "werfault.exe", "dllhost.exe", "mmc.exe"}
UAC_CHILDREN = {"cmd.exe", "powershell.exe", "pwsh.exe", "wscript.exe", "cscript.exe", "mshta.exe", "rundll32.exe",
                "regsvr32.exe"}
COLLECTOR_CHILDREN = r"\\(powershell|pwsh|mshta|wscript|cscript|certutil|bitsadmin|regsvr32|cmd|rundll32)\.exe$"
BROWSER_PARENTS = {"chrome.exe", "msedge.exe", "firefox.exe", "brave.exe", "opera.exe", "iexplore.exe"}
ANY_PARENT_CHILDREN = {"powershell.exe", "pwsh.exe", "mshta.exe", "wscript.exe", "cscript.exe", "certutil.exe",
                       "bitsadmin.exe", "regsvr32.exe"}


def risky_parent(parent: str, child: str) -> bool:
    """A document/web program started a script host or a Windows tool. Browsers start cmd and rundll32 for
    ordinary reasons (helpers, printing), so for them only script hosts count."""
    import re as _re
    p, c = str(parent or "").lower(), str(child or "").lower()
    if not (_re.search(COLLECTOR_PARENTS, p) and _re.search(COLLECTOR_CHILDREN, c)):
        return False
    pexe, cexe = p.rsplit("\\", 1)[-1], c.rsplit("\\", 1)[-1]
    if pexe in UAC_PARENTS:
        return False          # see uac_parent
    return pexe not in BROWSER_PARENTS or cexe in ANY_PARENT_CHILDREN


def uac_parent(parent: str, child: str) -> bool:
    """An auto-elevating Windows tool started a command window or script host (UAC bypass)."""
    pexe = str(parent or "").lower().rsplit("\\", 1)[-1]
    cexe = str(child or "").lower().rsplit("\\", 1)[-1]
    if pexe in ("dllhost.exe", "mmc.exe", "werfault.exe"):     # busy helpers: only a command window counts
        return cexe in ("cmd.exe", "powershell.exe", "pwsh.exe")
    return pexe in UAC_PARENTS and cexe in UAC_CHILDREN


USER_DIRS = r"(\\users\\|\\programdata\\|\\temp\\|\\tmp\\|\\windows\\tasks\\|\\perflogs\\|\\appdata\\|\\downloads\\|\\desktop\\)"


@dataclass(frozen=True)
class Rule:
    key: str
    pattern: str
    severity: Severity
    tactic: str            # tag used for the kill chain ("credential_access", ...)
    technique: str         # MITRE ATT&CK id
    title: str             # "{host}" is filled in
    what: str              # plain words: what the command does
    why: str               # plain words: why it matters

    def match(self, cmd: str) -> bool:
        return bool(self.pattern) and re.search(self.pattern, cmd, re.I | re.S) is not None


C, H, M = Severity.critical, Severity.high, Severity.medium

# Findings that are common in normal use and only count when they add up with other signs (see triage/combine)
BUILDING_BLOCKS = {"code_injection", "process_tampering"}

RULES: list[Rule] = [
    # ---- stealing passwords
    Rule("mimikatz", r"mimikatz|sekurlsa::|lsadump::|kerberos::(ptt|golden)|invoke-mimikatz",
         C, "credential_access", "T1003.001", "Mimikatz, a password-stealing tool, ran on {host}",
         "A command started Mimikatz, the best-known tool for pulling passwords out of Windows.",
         "Whoever ran it can sign in as the people who used this computer. Nobody runs it by accident."),
    Rule("lsass_dump", r"comsvcs(\.dll)?[\s,#]+.*minidump|minidump.*lsass|procdump.*(lsass|-ma\s)|dumpert",
         C, "credential_access", "T1003.001", "Someone copied Windows' password memory on {host}",
         "A command copied the memory of the Windows process that holds passwords (LSASS).",
         "With that copy an attacker can read the passwords and sign in as anyone who used this computer."),
    Rule("hive_dump", r"reg(\.exe)?\"?\s+save\s+\"?hklm\\+(sam|security|system)\b",
         C, "credential_access", "T1003.002", "Someone copied Windows' password database on {host}",
         "A command saved a copy of the part of Windows that stores account passwords (SAM / SECURITY).",
         "Attackers do this to crack the passwords offline. Normal programs never need it."),
    Rule("vss_copy", r"esentutl.*(/vss|\\config\\sam|ntds\.dit)|ntdsutil.*\bifm\b|copy\s.*(harddiskvolumeshadowcopy|\\config\\sam)",
         C, "credential_access", "T1003.003", "Someone copied locked password files on {host}",
         "A command used a backup trick to copy password files Windows normally keeps locked.",
         "The only common reason to do this is to steal every password stored on the computer."),
    Rule("shadow_create", r"vssadmin(\.exe)?\s+create\s+shadow",
         M, "credential_access", "T1003.003", "A backup snapshot was made by hand on {host}",
         "Someone created a Windows backup snapshot (shadow copy) from the command line.",
         "Backup tools do this, but attackers also use it to copy password files. Check who ran it."),
    # ---- switching off the records
    # cipher /w wipes the free space so deleted files cannot be recovered: ransomware does it after encrypting,
    # privacy-minded people do it too (so high, not critical: alone it is not ransomware)
    Rule("cipher_wipe", r"cipher(\.exe)?\"?\s+/w", H, "impact", "T1485", "Deleted files were wiped for good on {host}",
         "cipher /w overwrote the free space on a drive, so files deleted earlier can never be recovered.",
         "Ransomware does this after locking files, so the originals cannot be brought back. If you did it on purpose "
         "for privacy, that is the answer."),
    Rule("audit_off", r"auditpol(\.exe)?\s+.*(/clear|/remove|disable)",
         H, "defense_evasion", "T1562.002", "Someone switched off Windows' security records on {host}",
         "A command turned off the logging Windows uses to record sign-ins and other security activity.",
         "Attackers switch it off so their next steps leave no trace."),
    Rule("eventlog_off", r"(\\services\\eventlog\b.*\bstart\b.*\b4\b|\\control\\minint|"
                         r"processcreationincludecmdline_enabled.*\b0\b|wevtutil(\.exe)?\s+(sl|set-log)\s.*(/e:false|/enabled:false|/lfn|/logfilename))",
         H, "defense_evasion", "T1562.002", "Someone tried to stop Windows' event logging on {host}",
         "A command changed Windows so it stops writing (or hides) its event logs.",
         "Without those logs nobody can see what happens next. Normal software does not do this."),
    # ---- running code through trusted Windows tools
    Rule("mshta", r"mshta(\.exe)?\"?\s+.*(javascript:|vbscript:|https?://|" + USER_DIRS + r".*\.hta)",
         H, "execution", "T1218.005", "A web script was run through mshta on {host}",
         "mshta, a Windows tool, was used to run a script from the internet or from a user folder.",
         "This is a classic way to sneak in malware past protection. Almost no normal program does it."),
    Rule("regsvr32", r"regsvr32(\.exe)?\"?\s+.*(/i:\s*(https?|\\\\)|scrobj)",
         H, "execution", "T1218.010", "A remote script was run through regsvr32 on {host}",
         "regsvr32 was told to load a script from another computer (the 'Squiblydoo' trick).",
         "Attackers use it because it is a trusted Windows tool. Normal programs do not."),
    # Sigma: "Rundll32 Execution From Uncommon/Suspicious Location" (and its short-name variant)
    Rule("rundll32_userdir", r"rundll32(\.exe)?\"?\s+.*(\\programdata\\|\\temp\\|\\appdata\\roaming\\|\\users\\public\\|"
                             r"\\downloads\\|progra~[0-9]\\|\b\w{1,6}~[0-9]\.dll)",
         H, "execution", "T1218.011", "A program file from an odd folder was run through rundll32 on {host}",
         "rundll32, a Windows tool, was used to run code from a temporary, shared or downloads folder.",
         "Installed programs keep their files in Program Files. Running code this way is how many harmful programs "
         "start without looking like a program."),
    # Sigma: "Suspicious Scheduled Task Creation Involving Temp Folder" / "...Creation Via Schtasks From Env Var Folder"
    # (Microsoft Office itself makes its tasks from XML files in C:\ProgramData\Microsoft\ClickToRun: not counted)
    Rule("schtasks_odd", r"schtasks(\.exe)?\"?\s+.*/create.*(/xml\s+\"?[^\"]*(\\temp\\|\\tmp\\|\\users\\public\\|\\downloads\\|"
                         r"\\appdata\\roaming\\)|"
                         # the PROGRAM the task starts sits in a temporary / shared / downloads folder (not its arguments:
                         # "cmd /c robocopy C:\Users\Public\Documents D:\Backup" is a normal backup)
                         r"/tr\s+[\"']?\s*(cmd(\.exe)?\s+/[ck]\s+)?[\"']?(%temp%|%appdata%|%public%|[a-z]:\\(users\\public|"
                         r"users\\[^\\\"]+\\(appdata|downloads|desktop)|windows\\temp|programdata)\\)|"
                         r"/tr\s+.*(mshta|wscript|cscript|rundll32|regsvr32|harddiskvolumeshadowcopy|"
                         r"\\(windows|local)\\temp\\[^\\\s\"]+\.(exe|bat|cmd|ps1|vbs|js))|"
                         r"/tr\s+.*powershell.*(\s-e(nc|ncodedcommand)?\s|-w(indowstyle)?\s+h|iex|downloadstring|frombase64))",
         H, "persistence", "T1053.005", "A scheduled task was made to run something from an odd place on {host}",
         "schtasks made a task from a temporary file, or one that starts a script tool or a program in a user folder.",
         "That keeps a program coming back after every restart. Installers point their tasks at Program Files."),
    Rule("rundll32_script", r"rundll32(\.exe)?\"?\s+.*(javascript:|vbscript:|https?://)",
         H, "execution", "T1218.011", "A script was run through rundll32 on {host}",
         "rundll32 was used to run script code directly.",
         "This only happens when someone is hiding what they run."),
    Rule("cmstp", r"cmstp(\.exe)?\"?\s+.*(/s|/au).*\.inf", H, "execution", "T1218.003",
         "A connection-profile file was used to run code on {host}",
         "cmstp (a Windows tool for VPN profiles) installed a profile silently.",
         "Attackers use this to run code and skip the 'Allow this app?' prompt."),
    Rule("mavinject", r"mavinject(\.exe)?.*/injectrunning", H, "defense_evasion", "T1218.013",
         "Code was injected into a running program on {host}",
         "mavinject (a Windows tool) pushed a DLL into another running program.",
         "Malware hides inside other programs this way."),
    Rule("hh", r"\bhh(\.exe)?\"?\s+.*(https?://|" + USER_DIRS + r".*\.chm)", M, "execution", "T1218.001",
         "A help file from a user folder or the internet was opened with hh on {host}",
         "hh (the Windows help viewer) opened a compiled help file (.chm) from a downloaded place.",
         "Malicious help files are an old but still used way to run code. Check where the file came from."),
    Rule("installutil", r"installutil(\.exe)?\"?\s+.*" + USER_DIRS, H, "execution", "T1218.004",
         "A .NET tool was used to run a file from a user folder on {host}",
         "InstallUtil (part of .NET) ran a DLL from a user or temporary folder.",
         "Attackers use it to run their code under a trusted Microsoft name."),
    # project file kept in a task/shared folder, or disguised as .xml/.txt (developers build .csproj/.sln files)
    Rule("msbuild", r"msbuild(\.exe)?\"?\s+\"?[^\s\"@]*(\.(xml|txt)\b|(\\windows\\tasks|\\programdata|\\perflogs|\\users\\public)\\[^\s\"]*\.\w*proj\b)", H, "execution", "T1127.001",
         "A build tool ran a project file from an odd folder on {host}",
         "MSBuild (a programmer's tool) built and ran a project file kept in a user or task folder.",
         "On a computer that is not a programmer's, this is almost always an attacker running code."),
    Rule("wuauclt", r"wuauclt(\.exe)?.*/updatedeploymentprovider\s+\"?(?:(?![a-z]:\\windows\\)[^\s\"]*\\[^\s\"]*\.dll|(?!updatedeploymentprovider\.dll)[^\s\"\\]+\.dll)", H, "defense_evasion", "T1218",
         "The Windows Update tool was tricked into loading a DLL on {host}",
         "wuauclt was told to load a DLL from outside Windows' own folders (Windows Update itself only loads its own).",
         "Windows Update never does this by itself. It is a known way to run malware."),
    Rule("cimprovider", r"register-cimprovider.*-path", H, "execution", "T1218",
         "A Windows management tool loaded a DLL on {host}",
         "Register-CimProvider was used to load a DLL.",
         "Attackers use it to run code under a Microsoft name."),
    Rule("control_cpl", r"control(\.exe)?\"?\s+.*" + USER_DIRS + r".*\.cpl", M, "execution", "T1218.002",
         "A Control Panel item from a user folder was opened on {host}",
         "control.exe opened a .cpl file from a user or temporary folder.",
         "Real Control Panel items live in Windows' own folders."),
    Rule("wmic_xsl", r"wmic(\.exe)?.*/format:\s*\"?(https?://|.*\.xsl)", H, "execution", "T1220",
         "WMIC ran a script from a style file on {host}",
         "wmic was told to load a style sheet (.xsl) that contains a script.",
         "This is a way to run code hidden from many tools."),
    Rule("wmic_remote", r"wmic(\.exe)?.*/node:\s*\S+.*process\s+call\s+create", H, "lateral_movement", "T1047",
         "A program was started on another computer with WMIC from {host}",
         "wmic started a program on another computer over the network.",
         "Admins sometimes do this, but it is also how attackers spread between computers."),
    # ---- downloading tools
    Rule("bitsadmin", r"bitsadmin(\.exe)?\s+.*/(transfer|addfile|download)", M, "command_and_control", "T1197",
         "A file was downloaded in the background with bitsadmin on {host}",
         "bitsadmin was used to download a file.",
         "Windows Update uses this service, but people rarely type it. Malware uses it to fetch more tools."),
    Rule("certutil", r"certutil(\.exe)?\s+.*(-urlcache|-verifyctl|-decode\b|-decodehex)", H, "command_and_control", "T1105",
         "certutil was used to download or unpack a file on {host}",
         "certutil, a certificate tool, was used to download or decode a file.",
         "That is not what the tool is for. Attackers use it because it is trusted."),
    # ---- opening the door / staying in
    # Sigma: "Suspicious Program Location Whitelisted In Firewall Via Netsh.EXE"
    Rule("firewall_allow_odd", r"netsh(\.exe)?\s+.*firewall\s+add\s+.*allow.*program=\s*\"?[^\s\"]*"
                               r"(\\temp\\|\\tmp\\|\\users\\public\\|\\downloads\\|\\desktop\\|\\perflogs\\|"
                               r"\$recycle\.bin|\\windows\\tasks\\|\\programdata\\[^\\\s\"]+\.exe)",
         H, "defense_evasion", "T1562.004", "A program in an odd folder was let through the firewall on {host}",
         "A netsh command let a program from a temporary, public or downloads folder accept connections.",
         "Real programs are installed in Program Files. A program in those folders that opens a door to the network "
         "is how remote-control malware gets in."),
    Rule("firewall_open", r"netsh(\.exe)?\s+.*(firewall\s+add\s+.*allow|firewall\s+set\s+.*(opmode\s+disable|state\s+off)|"
                          r"advfirewall\s+set\s+.*state\s+off|portproxy\s+add)", M, "defense_evasion", "T1562.004",
         "The firewall was opened by a command on {host}",
         "A netsh command opened a port, forwarded traffic or switched the firewall off.",
         "Installers sometimes add rules, but switching it off or forwarding ports is how attackers get in."),
    Rule("service_hijack", r"\bsc(\.exe)?\"?\s+(\\\\\S+\s+)?(create|config)\s+.*binpath=\s*\"?.*"
                           r"(cmd(\.exe)?\s|powershell|%comspec%|" + USER_DIRS + r"|\\\\\.\\pipe)",
         H, "persistence", "T1543.003", "A Windows service was set to run a command on {host}",
         "sc.exe made or changed a service so it starts a command line or a program from a user folder.",
         "Services run with full power at every start. Real services point to programs in Program Files or Windows."),
    Rule("logon_script", r"\\environment.*userinitmprlogonscript", H, "persistence", "T1037.001",
         "A hidden script was set to run at every sign-in on {host}",
         "A command set a logon script for the user (UserInitMprLogonScript).",
         "It runs quietly each time they sign in. Rarely used by normal software."),
    # ---- known hacking tools by name
    Rule("hack_tool", r"\b(rubeus|seatbelt|sharpview|sharphound|lazagne|processherpaderping)(\.exe)?\b",
         H, "credential_access", "T1588.002", "A known hacking tool ran on {host}",
         "A program with the name of a well-known attacker tool was started.",
         "These tools collect passwords and map the network. They have no place on a normal computer."),
    Rule("psexec", r"\bpsexec(64)?(\.exe)?\"?\s+.*(-s\b|\\\\)", M, "lateral_movement", "T1569.002",
         "PsExec ran a command with full rights or on another computer from {host}",
         "PsExec (a Microsoft admin tool) ran a command as SYSTEM or on another computer.",
         "IT staff use it, and so do attackers to spread. Check if this was your IT person."),
]


# What Sysmon shows that ordinary Windows logs do not (see normalize/sysmon.py). Same shape, no command pattern.
FINDINGS: list[Rule] = [
    Rule("lsass_access", "", C, "credential_access", "T1003.001", "A program read Windows' password memory on {host}",
         "A program opened the Windows process that holds passwords (LSASS) in the way password-stealing tools do.",
         "Whoever did this can likely sign in as anyone who used this computer. Normal programs do not need this."),
    Rule("lsass_dump_file", "", C, "credential_access", "T1003.001", "A copy of Windows' password memory was saved on {host}",
         "A memory dump file of LSASS (the process that holds passwords) was written to disk.",
         "That file contains passwords. Attackers make it and then take it away."),
    Rule("injection_script_host", "", H, "defense_evasion", "T1055", "A script program pushed code into another program on {host}",
         "PowerShell, a script host or a Windows tool started code running inside another program.",
         "This is how attack tools hide their code inside normal programs. Normal scripts do not do it."),
    Rule("injection_from_document", "", H, "execution", "T1055", "A document or web program pushed code into another program on {host}",
         "Internet Explorer, Word, Excel, PowerPoint, Outlook or a PDF reader started code inside another program.",
         "This is how a booby-trapped file or web page runs its hidden code. These programs do not normally do it."),
    Rule("injection_odd_target", "", H, "defense_evasion", "T1055", "Code was pushed into a program that never needs it on {host}",
         "A program started code inside Notepad, the calculator, the printer service, the password process or a "
         "similar program that has no reason to receive it.",
         "Malware picks these programs to hide in. No normal software needs to do this."),
    Rule("process_hollowing", "", H, "defense_evasion", "T1055.012", "A Windows program's code was swapped while it ran on {host}",
         "A Windows program (such as svchost or rundll32) had its code replaced after it started (process hollowing).",
         "Malware uses this to run under the name of a trusted Windows program."),
    # Building blocks: on their own these are common (games' anti-cheat, security and VM tools), so they are recorded
    # at "medium" and only become serious when they add up with other signs on the same computer.
    Rule("code_injection", "", M, "defense_evasion", "T1055", "A program pushed code into another program on {host}",
         "One program started code running inside another program.",
         "Malware does this to hide, but so do games' anti-cheat, security tools and virtual-machine tools. On its "
         "own it is not enough to call it an attack."),
    Rule("process_tampering", "", M, "defense_evasion", "T1055.012", "A program's code was swapped while it ran on {host}",
         "Windows saw a program whose file or memory was replaced after it started.",
         "Malware uses this to look harmless, but so do packed installers and games' anti-cheat. On its own it is "
         "not enough to call it an attack."),
    Rule("autorun_added", "", H, "persistence", "T1547.001", "A program was set to start at every sign-in on {host}",
         "A registry setting now starts a program from a user or temporary folder (or a script) every time Windows starts.",
         "This is how malware survives a restart. Programs you install normally live in Program Files."),
    Rule("hijack_key", "", H, "persistence", "T1546.012", "A Windows program was set to launch something else on {host}",
         "A registry setting makes Windows run another program when a system tool starts or closes "
         "(Image File Execution Options, SilentProcessExit or Winlogon).",
         "Attackers use this to come back after a restart and to hide."),
    Rule("uac_bypass", "", H, "privilege_escalation", "T1548.002", "Someone tried to skip the 'Allow this app?' prompt on {host}",
         "A registry change made a Windows settings tool open a different program with administrator rights, "
         "without the usual prompt.",
         "This is a known trick to get full rights without asking."),
    Rule("security_off", "", H, "defense_evasion", "T1562.001", "A Windows security setting was switched off on {host}",
         "A registry change turned off a protection: User Account Control, event logging, or a Defender exclusion was added.",
         "Attackers lower the defences before the next step."),
    Rule("wmi_persistence", "", H, "persistence", "T1546.003", "A hidden WMI trigger was set up on {host}",
         "A WMI event subscription was created that runs a command or script when something happens.",
         "It is invisible in the usual places and survives restarts. Small offices almost never use it."),
    Rule("c2_pipe", "", H, "command_and_control", "T1071", "A known attacker tool's channel appeared on {host}",
         "A program opened a named pipe with a name used by attack frameworks (Cobalt Strike, Covenant, PsExec-like tools).",
         "It suggests someone is remotely controlling this computer."),
    Rule("startup_file", "", M, "persistence", "T1547.001", "A file was put in the Startup folder on {host}",
         "A program or script was copied into a Startup folder, so it runs at every sign-in.",
         "Check what it is. Malware likes this folder."),
    Rule("rdp_turned_on", "", M, "lateral_movement", "T1021.001", "Remote Desktop was switched on on {host}",
         "A registry change allowed Remote Desktop connections to this computer.",
         "Fine if you did it on purpose. Attackers switch it on to come back later."),
]
ALL_RULES = RULES + FINDINGS


def plain_command(cmd: str) -> str:
    """A command line as people write it: no quotes, no ".exe", single spaces. Programs started by other programs
    (PowerShell, malware) carry the full quoted path ("C:\\Windows\\system32\\vssadmin.exe" delete shadows) and
    cmd.exe keeps double spaces; neither changes what the command does. (The collector does the same.)"""
    c = str(cmd or "").lower().replace('"', "")
    c = re.sub(r"\.exe\b", "", c)
    return re.sub(r"\s+", " ", c).strip()


def match_command(cmd: str) -> Optional[Rule]:
    """The most serious rule a command line matches, if any."""
    order = [Severity.critical, Severity.high, Severity.medium]
    # quotes around a program's path ("c:\windows\system32\netsh.exe" advfirewall ...) say nothing about what it
    # does, but would hide it from rules written for netsh.exe advfirewall ...
    plain = plain_command(cmd)
    hits = [r for r in RULES if r.match(cmd) or r.match(plain)]
    return min(hits, key=lambda r: order.index(r.severity)) if hits else None
