# Warden replay report

116 attack recordings.

- Caught (medium or worse): **76**
- Seen but rated low/info: **7**
- Logs reached Warden but nothing was raised: **21**
- Nothing reached Warden (the collector does not read those logs): **12**

## Caught

| Attack | Technique | Sent | Result |
|---|---|---|---|
| Dumping NTDS.dit using NTDSutil | T1003.003 | 2/11184 | critical: Someone copied locked password files on DC01 |
| cmd_dumping_ntds_dit_file_volume_shadow_copy.zip |  | 4/16843 | critical: Someone copied Windows' password database on DC01 |
| Lsass Memory Dump via Syscalls | T1003.001 | 4/118 | critical: A program read Windows' password memory on WORKSTATION5; critical: Someone copied Windows' password memory on WORKSTATION5 |
| Psexec Reg LSA Secrets Dump | T1003.004 | 5/286 | critical: Someone copied Windows' password database on WORKSTATION5; low: A new background service (PSEXESVC) was added on WORKSTATION5; critical: Someone copied Windows' password database on WORKSTATION5 |
| SAM Copy via Esentutl VSS | T1003.002 | 2/915 | critical: Someone copied locked password files on WORKSTATION5 |
| Empire Mimikatz LogonPasswords | T1003.001 | 1/6026 | critical: A program read Windows' password memory on WORKSTATION5 |
| Empire Mimikatz Lsadump LSA Patch | T1003.001 | 1/6982 | critical: A program read Windows' password memory on WORKSTATION5 |
| Empire Mimikatz SAM Extract Hashes | T1003.002 | 1477/12349 | critical: A program read Windows' password memory on WORKSTATION5 |
| Dumping NTDS.dit using NinjaCopy | T1003.003 | 3/13969 | high: PowerShell ran a script Windows itself marked as suspicious on DC01; medium: A hidden PowerShell command ran on DC01 |
| Empire Over-Pass-The-Hash | T1550.002 | 3/10271 | critical: A program read Windows' password memory on WORKSTATION6 |
| Empire Powerdump Extract Hashes | T1003.002 | 1/1182 | critical: A program read Windows' password memory on WORKSTATION5 |
| Empire Reg Dump SAM Hive | T1003.002 | 2/738 | critical: Someone copied Windows' password database on WORKSTATION5 |
| Rubeus Elevated ASKTGT CreateNetOnly | T1003.003 | 5/3590 | high: A known hacking tool ran on WORKSTATION6 |
| Rubeus Userland ASKTGT PTT | T1003.003 | 2/1179 | high: A known hacking tool ran on WORKSTATION6 |
| Lsass Memory Dump via Comsvcs.dll | T1003.001 | 4/184 | critical: A copy of Windows' password memory was saved on WORKSTATION5; critical: Someone copied Windows' password memory on WORKSTATION5 |
| RDP TaskManager LSASS Dump | T1003.001 | 11/5489 | critical: A program read Windows' password memory on WORKSTATION5 |
| Disabling Windows Event Logging via Audit Policy Modification | T1562.002 | 15/13645 | high: Someone switched off Windows' security records on PEDRO-COMPUTER |
| Bitsadmin Download Malicious File | T1197 | 2/424 | medium: A file was downloaded in the background with bitsadmin on WORKSTATION5 |
| Stopping Event Log Service via Modification of Start Up Type | T1562.002 | 6/7491 | high: Someone tried to stop Windows' event logging on PEDRO01 |
| Mshta Javascript GetObject Sct | T1218.005 | 2/1151 | high: A web script was run through mshta on WORKSTATION5 |
| Mshta VBScript Execute PowerShell | T1218.005 | 2/1127 | high: A web script was run through mshta on WORKSTATION5 |
| Netsh Open FW Proxy Ports | T1562.004 | 4/2366 | medium: The firewall was opened by a command on WORKSTATION5 |
| cmd_process_herpaderping_mimiexplorer.zip |  | 2/265 | critical: Mimikatz, a password-stealing tool, ran on WORKSTATION5 |
| Process Herpaderping Mimikatz | T1055 | 2/282 | critical: Mimikatz, a password-stealing tool, ran on WORKSTATION5 |
| Stopping Event Logging via Creation of MiniNt Registry Key | T1562.002 | 5/16010 | high: Someone tried to stop Windows' event logging on PEDRO01 |
| Stopping Event Logging via Creation of MiniNt Registry Key | T1562.002 | 5/5778 | high: Someone tried to stop Windows' event logging on PEDRO01 |
| Modifying Security Event Log File Path via Modification of Log Configuration | T1562.002 | 5/25208 | high: Someone tried to stop Windows' event logging on DESKTOP-CQF82L6 |
| Covenant ShellCmd InstallUtil | T1218.004 | 4/1730 | high: A .NET tool was used to run a file from a user folder on WORKSTATION5 |
| Covenant Wuauclt CreateRemoteThread Execution | T1218 | 5/1326 | high: A program pushed code into another program on WORKSTATION5; high: The Windows Update tool was tricked into loading a DLL on WORKSTATION5 |
| Empire Invoke DLLInjection | T1055.001 | 1/12200 | high: A script program pushed code into another program on WORKSTATION5 |
| Empire Regsvr32 Execution | T1218.010 | 4/2390 | high: A remote script was run through regsvr32 on WORKSTATION5 |
| Empire PSInject | T1055.003 | 88/5898 | high: A script program pushed code into another program on WORKSTATION5 |
| Empire Remote WMIC Add User | T1047 | 7/12278 | high: A program was started on another computer with WMIC from WORKSTATION5, WORKSTATION6 |
| CMSTP Proxy Execution | T1218.003 | 4/1166 | high: A connection-profile file was used to run code on WORKSTATION5 |
| Control Panel Execution | T1218.002 | 6/1291 | high: A program file from an odd folder was run through rundll32 on WORKSTATION5 |
| Stopping Event Log Service via Modification of Start Up Type | T1562.002 | 4/6563 | high: A Windows security setting was switched off on PEDRO01; low: 1 wrong password for “pedro” on PEDRO01 |
| HH Execution of Local Compiled HTML Payload | T1218.001 | 2/1221 | medium: A help file from a user folder or the internet was opened with hh on WORKSTATION5 |
| Mavinject Process DLL Injection | T1055 | 3/509 | high: A script program pushed code into another program on WORKSTATION5; high: Code was injected into a running program on WORKSTATION5 |
| Mshta HTML Application (HTA) Execution | T1218.005 | 3/1553 | high: A web script was run through mshta on WORKSTATION5; medium: A file was put in the Startup folder on WORKSTATION5 |
| Register-CimProvider Execute Dll | T1218 | 2/1316 | high: A Windows management tool loaded a DLL on WORKSTATION5 |
| Stopping Event Logging via Creation of MiniNt Registry Key | T1562.002 | 4/8285 | high: A Windows security setting was switched off on PEDRO01 |
| Stopping Event Logging via Creation of MiniNt Registry Key | T1562.002 | 4/6367 | high: A Windows security setting was switched off on PEDRO01 |
| PurpleSharp PE Injection CreateRemoteThread | T1055.002 | 1/692 | high: Code was pushed into a program that never needs it on WORKSTATION5 |
| Disabling Process Command Line Logging via Registry Modification | T1562.002 | 6/8705 | high: A Windows security setting was switched off on PEDRO-COMPUTER; high: Someone tried to stop Windows' event logging on PEDRO-COMPUTER |
| Stopping Event Log Service via Modification of Start Up Type | T1562.002 | 4/3872 | high: A Windows security setting was switched off on PEDRO01 |
| Disabling Process Command Line Logging via Registry Modification | T1562.002 | 4/12752 | high: A Windows security setting was switched off on PEDRO-COMPUTER; low: 1 wrong password for “pedro-admin” on PEDRO-COMPUTER |
| Stopping Event Logging via Creation of MiniNt Registry Key | T1562.002 | 4/4923 | high: A Windows security setting was switched off on PEDRO01 |
| Stopping Event Logging via Creation of MiniNt Registry Key | T1562.002 | 4/6133 | high: A Windows security setting was switched off on PEDRO01 |
| WMIC Remote XSL Jscript Execution | T1220 | 2/1364 | high: WMIC ran a script from a style file on WORKSTATION5 |
| Seatbelt Group User Discovery | T1012 | 2/451 | high: A known hacking tool ran on WORKSTATION5 |
| SharpView PCRE.NET | T1059 | 2/267 | high: A known hacking tool ran on WORKSTATION5 |
| Empire VBS Execution | T1059.005 | 2/2067 | medium: A hidden PowerShell command ran on WORKSTATION5 |
| Python HTTP Server | T1059 | 4/2395 | medium: The firewall was opened by a command on WORKSTATION5 |
| Covenant Remote DCOM Iertutil DLL Hijacking | T1021.003 | 7/37814 | high: A document or web program pushed code into another program on WORKSTATION6; low: Unusual activity by “wardog” |
| Covenant PowerShell Remoting Command | T1021.006 | 6/4284 | critical: A program read Windows' password memory on WORKSTATION6 |
| covenant_psremoting_grunt.zip |  | 5/4305 | medium: A hidden PowerShell command ran on HR001 |
| Covenant Remote WMI Eventing ActiveScriptEventConsumers | T1047 | 12/3719 | high: A hidden WMI trigger was set up on WORKSTATION6 |
| Covenant Remote WMI Wbemcomn DLL Hijacking | T1047 | 9/8947 | high: Code was pushed into a program that never needs it on WORKSTATION6 |
| Empire Invoke DCOM ShellWindows | T1021.003 | 8/32706 | medium: A hidden PowerShell command ran on WORKSTATION6 |
| Empire Invoke Execute MSBuild | T1047 | 13/4559 | high: A build tool ran a project file from an odd folder on WORKSTATION6; high: A build tool ran a project file from an odd folder on WORKSTATION6 |
| Empire Invoke PsExec | T1021 | 6/4348 | high: A program was set to start automatically from an unusual folder on WORKSTATION6; medium: A hidden PowerShell command ran on WORKSTATION6 |
| Empire Invoke PSRemoting | T1021.006 | 5/2744 | medium: A hidden PowerShell command ran on WORKSTATION6 |
| Empire Invoke SMBExec | T1021.002 | 8/7504 | high: A program was set to start automatically from an unusual folder on WORKSTATION6; medium: A hidden PowerShell command ran on WORKSTATION6 |
| Empire Invoke WMI | T1047 | 6/6383 | medium: A hidden PowerShell command ran on WORKSTATION6 |
| Empire Remote WMIC Add User | T1047 | 7/12278 | high: A program was started on another computer with WMIC from WORKSTATION5, WORKSTATION6 |
| Mimikatz Netlogon Unauthenticated NetrServerAuthenticate2 | T1210 | 4/790 | critical: Mimikatz, a password-stealing tool, ran on WORKSTATION5 |
| Remote Scheduled Task Creation | T1053.005 | 6/1041 | high: A scheduled task that runs a suspicious command was added on WORKSTATION6 |
| APT Simulator Cobalt Strike | T1134.001, T1134.002 | 7/2611 | high: A program was set to start automatically from an unusual folder on WORKSTATION5; high: A Windows service was set to run a command on WORKSTATION5; high: A known attacker tool's channel appeared on WORKSTATION5 |
| Logon Scripts via UserInitMprLogonScript | T1037.001 | 3/122 | high: A Windows program was set to launch something else on WORKSTATION5; high: A hidden script was set to run at every sign-in on WORKSTATION5 |
| Empire Elevated Registry Run Keys | T1547.001 | 1/657 | high: A program was set to start at every sign-in on WORKSTATION5 |
| Empire Userland Registry Run Keys | T1547.001 | 73/40569 | medium: Someone connected to MORDORDC, WORKSTATION5 with Remote Desktop from the internet; high: A program was set to start at every sign-in on WORKSTATION5 |
| Empire Elevated Scheduled Tasks | T1053.005 | 28/59399 | medium: A hidden PowerShell command ran on WORKSTATION5; high: A scheduled task was made to run something from an odd place on MORDORDC, WORKSTATION5 |
| Empire Userland Scheduled Tasks | T1053.005 | 3/1297 | high: A scheduled task was made to run something from an odd place on WORKSTATION5 |
| Empire Elevated WMI Eventing | T1546.003 | 28/79896 | medium: A hidden PowerShell command ran on WORKSTATION5; high: A hidden WMI trigger was set up on MORDORDC, WORKSTATION5 |
| Service Modification Fax | T1543.003 | 4/437 | high: A Windows service was set to run a command on WORKSTATION5 |
| Invoke BypassUAC FodHelper | T1548.002 | 5/4139 | high: Someone tried to skip the 'Allow this app?' prompt on WORKSTATION5; high: Someone tried to skip the 'Allow this app?' prompt on WORKSTATION5 |

## Rated low

| Attack | Technique | Sent | Result |
|---|---|---|---|
| Stopping Event Log Service after Stopping Depending Services | T1562.002 | 3/12704 | low: 1 wrong password for “pedro” on PEDRO01 |
| Stopping Event Log Service after Stopping Depending Services | T1562.002 | 5/7511 | low: 3 wrong passwords for “pedro” on PEDRO01 |
| Stopping Event Log Service after Stopping Depending Services | T1562.002 | 3/10854 | low: 1 wrong password for “pedro” on PEDRO01 |
| Stopping Event Log Service after Stopping Depending Services | T1562.002 | 3/24252 | low: 1 wrong password for “pedro” on PEDRO01 |
| DCOM ExecuteExcel4macro | T1021.003 | 3/8121 | low: Unusual activity by “sbeavers” |
| PurpleSharp Active Directory Playbook I | T1021.006, T1110.003, T1135, T1558.003 | 26/25993 | low: 1 wrong password for “nxlogsvc” on WORKSTATION5; low: 1 wrong password for “pbeesly” on WORKSTATION5; low: 1 wrong password for “mscott” on WORKSTATION5 |
| purplesharp_ad_playbook_I_2020-10-22042947.json |  | 26/25993 | low: 1 wrong password for “nxlogsvc” on WORKSTATION5; low: 1 wrong password for “pbeesly” on WORKSTATION5; low: 1 wrong password for “mscott” on WORKSTATION5 |

## Missed

| Attack | Technique | Sent | Result |
|---|---|---|---|
| Covenant DCSync | T1003.006 | 1/869 | - |
| Empire DCSync | T1003.006 | 1/8465 | - |
| Empire Mimikatz Backup Keys | T1003 | 1/7887 | - |
| Empire Powerview Add-DomainObjectAcl | T1222.001 | 9/9002 | - |
| Covenant GetDomainGroup Domain Admins | T1069.002 | 2/619 | - |
| Empire Find Local Admin Access | T1069.001 | 3/4570 | - |
| Empire Remote Get Session | T1049 | 2/5047 | - |
| Empire Shell Net Domain Admins | T1069.002 | 1/1749 | - |
| Empire Net Domain Users | T1087.002 | 1/633 | - |
| covenant_com_wsman_automation.zip |  | 1/811 | - |
| Covenant Remote File Copy | T1021.002 | 1/506 | - |
| DCOM RegisterXLL | T1021.003 | 2/5504 | - |
| Covenant SC.exe Utility Query | T1021.002 | 1/629 | - |
| Covenant SharpSC Create | T1021.002 | 3/3390 | - |
| Covenant SharpSC Query | T1021.002 | 1/349 | - |
| Covenant SharpSC Start | T1021.002 | 1/6046 | - |
| Covenant SharpSC Stop Service | T1021.002 | 1/1264 | - |
| Covenant SharpWMI Exec | T1047 | 5/2343 | - |
| IKEEXT Remote Service DLL Hijack | T1574.001 | 5/6349 | - |
| Remote Scheduled Task Modification | T1053.005 | 1/2657 | - |
| Exchange ProxyLogon SSRF RCE Vuln POC | T1505.003 | 5/10487 | - |

## Not visible to the collector

| Attack | Technique | Sent | Result |
|---|---|---|---|
| MSF Record Mic | T1123 | 0/6202 | - |
| Empire Mimikatz Extract Kerberos Keys | T1003.004 | 0/13199 | - |
| empire_mimikatz_lsadump_inject_protected_mode.zip |  | 0/1224 | - |
| UI Prompt For Credentials Function | T1056.002 | 0/163 | - |
| Windows Vault Web Credentials | T1055 | 0/120 | - |
| Empire Invoke InternalMonologue | T1112 | 0/1635 | - |
| Internet Explorer Version Discovery | T1518 | 0/68 | - |
| PowerShell HTTP Listener | T1059.001 | 0/110 | - |
| Export ADFS Database Configuration Remotely | T0000 | 0/285 | - |
| covenant_dcom_executeexcel4macro_blocked.zip |  | 0/1200 | - |
| raccine_samples.zip |  | 0/6 | - |
| raccine_simulation_mode.zip |  | 0/3 | - |

