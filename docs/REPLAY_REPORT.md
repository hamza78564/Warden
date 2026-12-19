# Warden replay report

116 attack recordings.

- Caught (medium or worse): **52**
- Seen but rated low/info: **17**
- Logs reached Warden but nothing was raised: **27**
- Nothing reached Warden (the collector does not read those logs): **20**

## Caught

| Attack | Technique | Sent | Result |
|---|---|---|---|
| Dumping NTDS.dit using NTDSutil | T1003.003 | 1/11184 | critical: Someone copied locked password files on DC01 |
| cmd_dumping_ntds_dit_file_volume_shadow_copy.zip |  | 2/16843 | critical: Someone copied Windows' password database on DC01 |
| Lsass Memory Dump via Syscalls | T1003.001 | 1/118 | critical: Someone copied Windows' password memory on WORKSTATION5 |
| Psexec Reg LSA Secrets Dump | T1003.004 | 3/286 | critical: Someone copied Windows' password database on WORKSTATION5; low: A new background service (PSEXESVC) was added on WORKSTATION5; critical: Someone copied Windows' password database on WORKSTATION5 |
| SAM Copy via Esentutl VSS | T1003.002 | 1/915 | critical: Someone copied locked password files on WORKSTATION5 |
| Dumping NTDS.dit using NinjaCopy | T1003.003 | 2/13969 | high: PowerShell ran a script Windows itself marked as suspicious on DC01; medium: A hidden PowerShell command ran on DC01 |
| Empire Reg Dump SAM Hive | T1003.002 | 1/738 | critical: Someone copied Windows' password database on WORKSTATION5 |
| Rubeus Elevated ASKTGT CreateNetOnly | T1003.003 | 4/3590 | high: A known hacking tool ran on WORKSTATION6 |
| Rubeus Userland ASKTGT PTT | T1003.003 | 1/1179 | high: A known hacking tool ran on WORKSTATION6 |
| Lsass Memory Dump via Comsvcs.dll | T1003.001 | 1/184 | critical: Someone copied Windows' password memory on WORKSTATION5 |
| Disabling Windows Event Logging via Audit Policy Modification | T1562.002 | 9/13645 | high: Someone switched off Windows' security records on PEDRO-COMPUTER |
| Bitsadmin Download Malicious File | T1197 | 1/424 | medium: A file was downloaded in the background with bitsadmin on WORKSTATION5 |
| Stopping Event Log Service via Modification of Start Up Type | T1562.002 | 4/7491 | high: Someone tried to stop Windows' event logging on PEDRO01 |
| Mshta Javascript GetObject Sct | T1218.005 | 1/1151 | high: A web script was run through mshta on WORKSTATION5 |
| Mshta VBScript Execute PowerShell | T1218.005 | 1/1127 | high: A web script was run through mshta on WORKSTATION5 |
| Netsh Open FW Proxy Ports | T1562.004 | 2/2366 | medium: The firewall was opened by a command on WORKSTATION5 |
| cmd_process_herpaderping_mimiexplorer.zip |  | 1/265 | critical: Mimikatz, a password-stealing tool, ran on WORKSTATION5 |
| Process Herpaderping Mimikatz | T1055 | 1/282 | critical: Mimikatz, a password-stealing tool, ran on WORKSTATION5 |
| Covenant ShellCmd InstallUtil | T1218.004 | 2/1730 | high: A .NET tool was used to run a file from a user folder on WORKSTATION5 |
| Covenant Wuauclt CreateRemoteThread Execution | T1218 | 2/1326 | high: The Windows Update tool was tricked into loading a DLL on WORKSTATION5 |
| Empire Regsvr32 Execution | T1218.010 | 2/2390 | high: A remote script was run through regsvr32 on WORKSTATION5 |
| Empire Remote WMIC Add User | T1047 | 6/12278 | high: A program was started on another computer with WMIC from WORKSTATION5, WORKSTATION6 |
| CMSTP Proxy Execution | T1218.003 | 2/1166 | high: A connection-profile file was used to run code on WORKSTATION5 |
| Control Panel Execution | T1218.002 | 3/1291 | high: A program file from an odd folder was run through rundll32 on WORKSTATION5 |
| HH Execution of Local Compiled HTML Payload | T1218.001 | 1/1221 | medium: A help file from a user folder or the internet was opened with hh on WORKSTATION5 |
| Mavinject Process DLL Injection | T1055 | 1/509 | high: Code was injected into a running program on WORKSTATION5 |
| Mshta HTML Application (HTA) Execution | T1218.005 | 1/1553 | high: A web script was run through mshta on WORKSTATION5 |
| Register-CimProvider Execute Dll | T1218 | 1/1316 | high: A Windows management tool loaded a DLL on WORKSTATION5 |
| Disabling Process Command Line Logging via Registry Modification | T1562.002 | 4/8705 | high: Someone tried to stop Windows' event logging on PEDRO-COMPUTER |
| WMIC Remote XSL Jscript Execution | T1220 | 1/1364 | high: WMIC ran a script from a style file on WORKSTATION5 |
| Seatbelt Group User Discovery | T1012 | 1/451 | high: A known hacking tool ran on WORKSTATION5 |
| SharpView PCRE.NET | T1059 | 1/267 | high: A known hacking tool ran on WORKSTATION5 |
| Empire VBS Execution | T1059.005 | 1/2067 | medium: A hidden PowerShell command ran on WORKSTATION5 |
| Python HTTP Server | T1059 | 2/2395 | medium: The firewall was opened by a command on WORKSTATION5 |
| covenant_psremoting_grunt.zip |  | 4/4305 | medium: A hidden PowerShell command ran on HR001 |
| Empire Invoke DCOM ShellWindows | T1021.003 | 5/32706 | medium: A hidden PowerShell command ran on WORKSTATION6 |
| Empire Invoke Execute MSBuild | T1047 | 10/4559 | high: A build tool ran a project file from an odd folder on WORKSTATION6; high: A build tool ran a project file from an odd folder on WORKSTATION6 |
| Empire Invoke PsExec | T1021 | 4/4348 | high: A program was set to start automatically from an unusual folder on WORKSTATION6; medium: A hidden PowerShell command ran on WORKSTATION6 |
| Empire Invoke PSRemoting | T1021.006 | 4/2744 | medium: A hidden PowerShell command ran on WORKSTATION6 |
| Empire Invoke SMBExec | T1021.002 | 5/7504 | high: A program was set to start automatically from an unusual folder on WORKSTATION6; medium: A hidden PowerShell command ran on WORKSTATION6 |
| Empire Invoke WMI | T1047 | 5/6383 | medium: A hidden PowerShell command ran on WORKSTATION6 |
| Empire Remote WMIC Add User | T1047 | 6/12278 | high: A program was started on another computer with WMIC from WORKSTATION5, WORKSTATION6 |
| Mimikatz Netlogon Unauthenticated NetrServerAuthenticate2 | T1210 | 2/790 | critical: Mimikatz, a password-stealing tool, ran on WORKSTATION5 |
| Remote Scheduled Task Creation | T1053.005 | 4/1041 | high: A scheduled task that runs a suspicious command was added on WORKSTATION6 |
| APT Simulator Cobalt Strike | T1134.001, T1134.002 | 2/2611 | high: A program was set to start automatically from an unusual folder on WORKSTATION5; high: A Windows service was set to run a command on WORKSTATION5 |
| Logon Scripts via UserInitMprLogonScript | T1037.001 | 1/122 | high: A hidden script was set to run at every sign-in on WORKSTATION5 |
| Empire Userland Registry Run Keys | T1547.001 | 70/40569 | medium: Someone connected to MORDORDC, WORKSTATION5 with Remote Desktop from the internet |
| Empire Elevated Scheduled Tasks | T1053.005 | 23/59399 | medium: A hidden PowerShell command ran on WORKSTATION5; high: A scheduled task was made to run something from an odd place on MORDORDC, WORKSTATION5 |
| Empire Userland Scheduled Tasks | T1053.005 | 2/1297 | high: A scheduled task was made to run something from an odd place on WORKSTATION5 |
| Empire Elevated WMI Eventing | T1546.003 | 19/79896 | medium: A hidden PowerShell command ran on WORKSTATION5; medium: Someone connected to WORKSTATION5 with Remote Desktop from the internet |
| Service Modification Fax | T1543.003 | 2/437 | high: A Windows service was set to run a command on WORKSTATION5 |
| Invoke BypassUAC FodHelper | T1548.002 | 2/4139 | high: Someone tried to skip the 'Allow this app?' prompt on WORKSTATION5 |

## Rated low

| Attack | Technique | Sent | Result |
|---|---|---|---|
| Stopping Event Log Service after Stopping Depending Services | T1562.002 | 3/12704 | low: 1 wrong password for “pedro” on PEDRO01 |
| Stopping Event Log Service after Stopping Depending Services | T1562.002 | 5/7511 | low: 3 wrong passwords for “pedro” on PEDRO01 |
| Stopping Event Logging via Creation of MiniNt Registry Key | T1562.002 | 3/16010 | low: 1 wrong password for “pedro” on PEDRO01 |
| Stopping Event Logging via Creation of MiniNt Registry Key | T1562.002 | 3/5778 | low: 1 wrong password for “pedro” on PEDRO01 |
| Stopping Event Log Service via Modification of Start Up Type | T1562.002 | 3/6563 | low: 1 wrong password for “pedro” on PEDRO01 |
| Stopping Event Log Service after Stopping Depending Services | T1562.002 | 3/10854 | low: 1 wrong password for “pedro” on PEDRO01 |
| Stopping Event Log Service after Stopping Depending Services | T1562.002 | 3/24252 | low: 1 wrong password for “pedro” on PEDRO01 |
| Stopping Event Logging via Creation of MiniNt Registry Key | T1562.002 | 3/8285 | low: 1 wrong password for “pedro” on PEDRO01 |
| Stopping Event Logging via Creation of MiniNt Registry Key | T1562.002 | 3/6367 | low: 1 wrong password for “pedro” on PEDRO01 |
| Stopping Event Log Service via Modification of Start Up Type | T1562.002 | 3/3872 | low: 1 wrong password for “pedro” on PEDRO01 |
| Disabling Process Command Line Logging via Registry Modification | T1562.002 | 3/12752 | low: 1 wrong password for “pedro-admin” on PEDRO-COMPUTER |
| Stopping Event Logging via Creation of MiniNt Registry Key | T1562.002 | 3/4923 | low: 1 wrong password for “pedro” on PEDRO01 |
| Stopping Event Logging via Creation of MiniNt Registry Key | T1562.002 | 3/6133 | low: 1 wrong password for “pedro” on PEDRO01 |
| DCOM ExecuteExcel4macro | T1021.003 | 3/8121 | low: Unusual activity by “sbeavers” |
| Covenant Remote DCOM Iertutil DLL Hijacking | T1021.003 | 6/37814 | low: Unusual activity by “wardog” |
| PurpleSharp Active Directory Playbook I | T1021.006, T1110.003, T1135, T1558.003 | 26/25993 | low: 1 wrong password for “nxlogsvc” on WORKSTATION5; low: 1 wrong password for “pbeesly” on WORKSTATION5; low: 1 wrong password for “mscott” on WORKSTATION5 |
| purplesharp_ad_playbook_I_2020-10-22042947.json |  | 26/25993 | low: 1 wrong password for “nxlogsvc” on WORKSTATION5; low: 1 wrong password for “pbeesly” on WORKSTATION5; low: 1 wrong password for “mscott” on WORKSTATION5 |

## Missed

| Attack | Technique | Sent | Result |
|---|---|---|---|
| Covenant DCSync | T1003.006 | 1/869 | - |
| Empire DCSync | T1003.006 | 1/8465 | - |
| Empire Mimikatz Backup Keys | T1003 | 1/7887 | - |
| Empire Over-Pass-The-Hash | T1550.002 | 1/10271 | - |
| RDP TaskManager LSASS Dump | T1003.001 | 8/5489 | - |
| Modifying Security Event Log File Path via Modification of Log Configuration | T1562.002 | 1/25208 | - |
| Empire Powerview Add-DomainObjectAcl | T1222.001 | 9/9002 | - |
| Covenant GetDomainGroup Domain Admins | T1069.002 | 2/619 | - |
| Empire Find Local Admin Access | T1069.001 | 3/4570 | - |
| Empire Remote Get Session | T1049 | 2/5047 | - |
| Empire Shell Net Domain Admins | T1069.002 | 1/1749 | - |
| Empire Net Domain Users | T1087.002 | 1/633 | - |
| covenant_com_wsman_automation.zip |  | 1/811 | - |
| Covenant Remote File Copy | T1021.002 | 1/506 | - |
| DCOM RegisterXLL | T1021.003 | 2/5504 | - |
| Covenant PowerShell Remoting Command | T1021.006 | 5/4284 | - |
| Covenant SC.exe Utility Query | T1021.002 | 1/629 | - |
| Covenant SharpSC Create | T1021.002 | 3/3390 | - |
| Covenant SharpSC Query | T1021.002 | 1/349 | - |
| Covenant SharpSC Start | T1021.002 | 1/6046 | - |
| Covenant SharpSC Stop Service | T1021.002 | 1/1264 | - |
| Covenant SharpWMI Exec | T1047 | 5/2343 | - |
| Covenant Remote WMI Eventing ActiveScriptEventConsumers | T1047 | 10/3719 | - |
| Covenant Remote WMI Wbemcomn DLL Hijacking | T1047 | 6/8947 | - |
| IKEEXT Remote Service DLL Hijack | T1574.001 | 5/6349 | - |
| Remote Scheduled Task Modification | T1053.005 | 1/2657 | - |
| Exchange ProxyLogon SSRF RCE Vuln POC | T1505.003 | 5/10487 | - |

## Not visible to the collector

| Attack | Technique | Sent | Result |
|---|---|---|---|
| MSF Record Mic | T1123 | 0/6202 | - |
| Empire Mimikatz Extract Kerberos Keys | T1003.004 | 0/13199 | - |
| Empire Mimikatz LogonPasswords | T1003.001 | 0/6026 | - |
| empire_mimikatz_lsadump_inject_protected_mode.zip |  | 0/1224 | - |
| Empire Mimikatz Lsadump LSA Patch | T1003.001 | 0/6982 | - |
| Empire Mimikatz SAM Extract Hashes | T1003.002 | 0/12349 | - |
| Empire Powerdump Extract Hashes | T1003.002 | 0/1182 | - |
| UI Prompt For Credentials Function | T1056.002 | 0/163 | - |
| Windows Vault Web Credentials | T1055 | 0/120 | - |
| Empire Invoke DLLInjection | T1055.001 | 0/12200 | - |
| Empire Invoke InternalMonologue | T1112 | 0/1635 | - |
| Empire PSInject | T1055.003 | 0/5898 | - |
| PurpleSharp PE Injection CreateRemoteThread | T1055.002 | 0/692 | - |
| Internet Explorer Version Discovery | T1518 | 0/68 | - |
| PowerShell HTTP Listener | T1059.001 | 0/110 | - |
| Export ADFS Database Configuration Remotely | T0000 | 0/285 | - |
| covenant_dcom_executeexcel4macro_blocked.zip |  | 0/1200 | - |
| raccine_samples.zip |  | 0/6 | - |
| raccine_simulation_mode.zip |  | 0/3 | - |
| Empire Elevated Registry Run Keys | T1547.001 | 0/657 | - |

