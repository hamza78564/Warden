# Warden replay report

277 attack recordings.

- Caught (medium or worse): **81**
- Seen but rated low/info: **3**
- Logs reached Warden but nothing was raised: **19**
- Nothing reached Warden (the collector does not read those logs): **174**

## Caught

| Attack | Technique | Sent | Result |
|---|---|---|---|
| rundll32_cmd_schtask.b64l |  | 6/50 | high: A scheduled task was made to run something from an odd place on MSEDGEWIN10 |
| sideloading_injection_persistence_run_key.b64l |  | 1/7 | high: A program was set to start at every sign-in on MSEDGEWIN10 |
| sideloading_uacbypass_rundll32_injection_c2.b64l |  | 4/18 | high: A document or web program pushed code into another program on MSEDGEWIN10; high: WINWORD.exe started rundll32.exe on MSEDGEWIN10 |
| PanacheSysmon_vs_AtomicRedTeam01.b64l |  | 78/565 | critical: Someone deleted Windows' backup copies on MSEDGEWIN10; critical: A program read Windows' password memory on MSEDGEWIN10 |
| WinDefender_Events_1117_1116_AtomicRedTeam.b64l |  | 11/11 | high: Microsoft Defender found Backdoor:ASP/Ace.T, HackTool:JS/Jsprat, Trojan:PowerShell/Powersploit.M on MSEDGEWIN10 but could not remove it |
| panache_sysmon_vs_EDRTestingScript.b64l |  | 29/122 | high: certutil was used to download or unpack a file on MSEDGEWIN10 |
| CA_keefarce_keepass_credump.b64l |  | 1/5 | medium: A program pushed code into another program on IEWIN7 |
| CA_keepass_KeeThief_Get-KeePassDatabaseKey.b64l |  | 2/2 | high: A script program pushed code into another program on IEWIN7 |
| CA_sysmon_hashdump_cmd_meterpreter.b64l |  | 3/9 | critical: A program read Windows' password memory on IEWIN7 |
| babyshark_mimikatz_powershell.b64l |  | 2/33 | critical: A program read Windows' password memory on IEWIN7 |
| discovery_sysmon_1_iis_pwd_and_config_discovery_appcmd.b64l |  | 1/40 | medium: A hidden PowerShell command ran on IEWIN7 |
| phish_windows_credentials_powershell_scriptblockLog_4104.b64l |  | 2/2 | high: PowerShell ran a script Windows itself marked as suspicious on MSEDGEWIN10 |
| ppl_bypass_ppldump_knowdll_hijack_sysmon_security.b64l |  | 1/20 | critical: A copy of Windows' password memory was saved on MSEDGEWIN10 |
| sysmon_10_11_lsass_memdump.b64l |  | 4/4 | critical: A copy of Windows' password memory was saved on PC04 |
| sysmon_10_11_outlfank_dumpert_and_andrewspecial_memdump.b64l |  | 10/15 | critical: A program read Windows' password memory on ALICE; critical: Someone copied Windows' password memory on ALICE |
| sysmon_10_1_memdump_comsvcs_minidump.b64l |  | 1/6 | critical: Someone copied Windows' password memory on MSEDGEWIN10 |
| sysmon_10_lsass_mimikatz_sekurlsa_logonpasswords.b64l |  | 1/1 | critical: A program read Windows' password memory on PC04 |
| sysmon_2x10_lsass_with_different_pid_RtlCreateProcessReflection.b64l |  | 3/3 | critical: A program read Windows' password memory on LAPTOP-JU4M3I0E |
| sysmon_3_10_Invoke-Mimikatz_hosted_Github.b64l |  | 1/2 | critical: A program read Windows' password memory on IEWIN7 |
| sysmon_rdrleakdiag_lsass_dump.b64l |  | 1/4 | high: Code was pushed into a program that never needs it on DESKTOP-PIU87N6 |
| DE_BYOV_Zam64_CA_Memdump_sysmon_7_10.b64l |  | 1/6 | critical: A program read Windows' password memory on MSEDGEWIN10 |
| DE_Fake_ComputerAccount_4720.b64l |  | 2/2 | medium: A new account ($) was added on 01566S-WIN16-IR |
| DE_UAC_Disabled_Sysmon_12_13.b64l |  | 1/3 | high: A Windows security setting was switched off on DC1 |
| apt10_jjs_sideloading_prochollowing_persist_as_service_sysmon_1_7_8_13.b64l |  | 1/11 | medium: A program pushed code into another program on IEWIN7 |
| de_unmanagedpowershell_psinject_sysmon_7_8_10.b64l |  | 82/84 | high: A script program pushed code into another program on IEWIN7 |
| meterpreter_migrate_to_explorer_sysmon_8.b64l |  | 1/1 | medium: A program pushed code into another program on IEWIN7 |
| sysmon_13_rdp_settings_tampering.b64l |  | 2/20 | medium: The firewall was opened by a command on PC04; medium: Remote Desktop was switched on on PC04 |
| sysmon_2_11_evasion_timestomp_MACE.b64l |  | 1/2 | medium: A file was put in the Startup folder on IEWIN7 |
| Sysmon_meterpreter_ReflectivePEInjection_to_notepad_.b64l |  | 9/13 | high: A script program pushed code into another program on IEWIN7 |
| exec_persist_rundll32_mshta_scheduledtask_sysmon_1_3_11.b64l |  | 4/8 | high: A web script was run through mshta on IEWIN7 |
| exec_sysmon_1_11_lolbin_rundll32_openurl_FileProtocolHandler.b64l |  | 2/11 | high: A program file from an odd folder was run through rundll32 on IEWIN7 |
| exec_sysmon_1_11_lolbin_rundll32_shdocvw_openurl.b64l |  | 1/6 | high: A program file from an odd folder was run through rundll32 on IEWIN7 |
| exec_sysmon_lobin_regsvr32_sct.b64l |  | 1/3 | high: A remote script was run through regsvr32 on IEWIN7 |
| exec_wmic_xsl_internet_sysmon_3_1_11.b64l |  | 1/8 | high: WMIC ran a script from a style file on IEWIN7 |
| susp_explorer_exec.b64l |  | 1/3 | medium: A hidden PowerShell command ran on MSEDGEWIN10 |
| sysmon_1_11_rundll32_cpl_ostap.b64l |  | 3/5 | high: A program file from an odd folder was run through rundll32 on MSEDGEWIN10 |
| sysmon_exec_from_vss_persistence.b64l |  | 10/17 | high: A scheduled task was made to run something from an odd place on IEWIN7 |
| sysmon_lolbas_rundll32_zipfldr_routethecall_shell.b64l |  | 1/2 | medium: A hidden PowerShell command ran on MSEDGEWIN10 |
| sysmon_mshta_sharpshooter_stageless_meterpreter.b64l |  | 1/3 | high: A web script was run through mshta on IEWIN7 |
| sysmon_vbs_sharpshooter_stageless_meterpreter.b64l |  | 1/5 | high: iexplore.exe started wscript.exe on IEWIN7 |
| temp_scheduled_task_4698_4699.b64l |  | 1/2 | high: A scheduled task that runs a suspicious command was added on WIN-77LTAPHIQ1R |
| LM_Remote_Service02_7045.b64l |  | 3/3 | low: A new background service (remotesvc) was added on WIN-77LTAPHIQ1R; high: A program was set to start automatically from an unusual folder on WIN-77LTAPHIQ1R; high: A program was set to start automatically from an unusual folder on WIN-77LTAPHIQ1R |
| LM_ScheduledTask_ATSVC_target_host.b64l |  | 4/34 | high: A scheduled task that runs a suspicious command was added on WIN-77LTAPHIQ1R |
| LM_impacket_docmexec_mmc_sysmon_01.b64l |  | 3/9 | high: Someone tried to skip the 'Allow this app?' prompt on IEWIN7 |
| LM_sysmon_psexec_smb_meterpreter.b64l |  | 3/10 | medium: A hidden PowerShell command ran on IEWIN7 |
| LM_tsclient_startup_folder.b64l |  | 1/4 | medium: A file was put in the Startup folder on ALICE |
| lateral_movement_startup_3_11.b64l |  | 1/2 | medium: A file was put in the Startup folder on MSEDGEWIN10 |
| lm_remote_registry_sysmon_1_13_3.b64l |  | 1/4 | high: A program was set to start at every sign-in on MSEDGEWIN10 |
| smbmap_upload_exec_sysmon.b64l |  | 1/27 | high: A program file from an odd folder was run through rundll32 on MSEDGEWIN10 |
| wmi_remote_registry_sysmon.b64l |  | 1/13 | high: A program was set to start at every sign-in on MSEDGEWIN10 |
| maldoc_mshta_via_shellbrowserwind_rundll32.b64l |  | 2/11 | high: A web script was run through mshta on MSEDGEWIN10 |
| Network_Service_Guest_added_to_admins_4732.b64l |  | 2/2 | high: “S-1-5-20” was added to an admin group by “IEUser” |
| evasion_persis_hidden_run_keyvalue_sysmon_13.b64l |  | 1/1 | high: A program was set to start at every sign-in on MSEDGEWIN10 |
| persistence_SilentProcessExit_ImageHijack_sysmon_13_1.b64l |  | 2/13 | high: A Windows program was set to launch something else on IEWIN7 |
| sysmon_13_1_persistence_via_winlogon_shell.b64l |  | 1/25 | high: A Windows program was set to launch something else on IEWIN7 |
| sysmon_20_21_1_CommandLineEventConsumer.b64l |  | 4/17 | high: A hidden WMI trigger was set up on IEWIN7 |
| wmighost_sysmon_20_21_1.b64l |  | 2/4 | high: A hidden WMI trigger was set up on PC04 |
| PrivEsc_SeImpersonatePriv_enabled_back_for_upnp_localsvc_4698.b64l |  | 1/2 | high: A scheduled task that runs a suspicious command was added on MSEDGEWIN10 |
| Sysmon_13_1_UACBypass_SDCLTBypass.b64l |  | 2/5 | high: Someone tried to skip the 'Allow this app?' prompt on IEWIN7; high: Someone tried to skip the 'Allow this app?' prompt on IEWIN7 |
| Sysmon_13_1_UAC_Bypass_EventVwrBypass.b64l |  | 2/6 | high: Someone tried to skip the 'Allow this app?' prompt on IEWIN7; high: Someone tried to skip the 'Allow this app?' prompt on IEWIN7 |
| Sysmon_UACME_22.b64l |  | 2/19 | high: Someone tried to skip the 'Allow this app?' prompt on MSEDGEWIN10 |
| Sysmon_UACME_23.b64l |  | 1/8 | high: Someone tried to skip the 'Allow this app?' prompt on MSEDGEWIN10 |
| Sysmon_UACME_30.b64l |  | 2/11 | high: Someone tried to skip the 'Allow this app?' prompt on MSEDGEWIN10 |
| Sysmon_UACME_33.b64l |  | 2/9 | high: Someone tried to skip the 'Allow this app?' prompt on MSEDGEWIN10; high: Someone tried to skip the 'Allow this app?' prompt on MSEDGEWIN10 |
| Sysmon_UACME_34.b64l |  | 1/6 | high: Someone tried to skip the 'Allow this app?' prompt on MSEDGEWIN10 |
| Sysmon_UACME_39.b64l |  | 1/7 | high: Someone tried to skip the 'Allow this app?' prompt on MSEDGEWIN10 |
| Sysmon_UACME_41.b64l |  | 1/4 | high: Someone tried to skip the 'Allow this app?' prompt on MSEDGEWIN10 |
| Sysmon_UACME_43.b64l |  | 1/5 | high: Someone tried to skip the 'Allow this app?' prompt on MSEDGEWIN10 |
| Sysmon_UACME_45.b64l |  | 1/8 | high: Someone tried to skip the 'Allow this app?' prompt on MSEDGEWIN10 |
| Sysmon_UACME_53.b64l |  | 1/14 | high: Someone tried to skip the 'Allow this app?' prompt on MSEDGEWIN10 |
| Sysmon_UACME_56.b64l |  | 4/15 | high: Someone tried to skip the 'Allow this app?' prompt on MSEDGEWIN10; high: Someone tried to skip the 'Allow this app?' prompt on MSEDGEWIN10 |
| Sysmon_UACME_63.b64l |  | 1/3 | high: Someone tried to skip the 'Allow this app?' prompt on LAPTOP-JU4M3I0E |
| Sysmon_uacme_58.b64l |  | 2/6 | high: Someone tried to skip the 'Allow this app?' prompt on MSEDGEWIN10; high: Someone tried to skip the 'Allow this app?' prompt on MSEDGEWIN10 |
| System_7045_namedpipe_privesc.b64l |  | 1/1 | high: A program was set to start automatically from an unusual folder on IEWIN7 |
| UACME_61_Changepk.b64l |  | 2/2 | high: Someone tried to skip the 'Allow this app?' prompt on MSEDGEWIN10; high: Someone tried to skip the 'Allow this app?' prompt on MSEDGEWIN10 |
| privesc_rotten_potato_from_webshell_metasploit_sysmon_1_8_3.b64l |  | 1/13 | high: Code was pushed into a program that never needs it on IEWIN7 |
| sysmon_13_1_compmgmtlauncherUACBypass.b64l |  | 1/4 | high: Someone tried to skip the 'Allow this app?' prompt on IEWIN7 |
| sysmon_1_11_exec_as_system_via_schedtask.b64l |  | 1/6 | high: A scheduled task was made to run something from an odd place on IEWIN7 |
| sysmon_1_13_11_cmstp_ini_uacbypass.b64l |  | 2/5 | high: Someone tried to skip the 'Allow this app?' prompt on IEWIN7 |
| sysmon_1_13_UACBypass_AppPath_Control.b64l |  | 1/3 | high: Someone tried to skip the 'Allow this app?' prompt on IEWIN7 |
| sysmon_uacbypass_CDSSync_schtask_hijack_byeintegrity5.b64l |  | 1/8 | high: Someone tried to skip the 'Allow this app?' prompt on LAPTOP-JU4M3I0E |

## Rated low

| Attack | Technique | Sent | Result |
|---|---|---|---|
| CA_4624_4625_LogonType2_LogonProc_chrome.b64l |  | 3/4 | low: Wrong password typed once in Chrome’s “Verify it’s you” box on MSEDGEWIN10 |
| Powershell_4104_MiniDumpWriteDump_Lsass.b64l |  | 1/4 | low: Windows flagged a PowerShell command on MSEDGEWIN10, but it looks harmless |
| remote task update 4624 4702 same logonid.b64l |  | 4/8 | low: Unusual activity by “a-jbrown” |

## Missed

| Attack | Technique | Sent | Result |
|---|---|---|---|
| DE_RDP_Tunnel_5156.b64l |  | 5/101 | - |
| DE_RDP_Tunneling_4624.b64l |  | 3/18 | - |
| remote_pwd_reset_rpc_mimikatz_postzerologon_target_DC.b64l |  | 1/7 | - |
| remote_sam_registry_access_via_backup_operator_priv.b64l |  | 2/31 | - |
| tutto_malseclogon.b64l |  | 1/15 | - |
| DE_suspicious_remote_eventlog_svc_access_5145.b64l |  | 2/8 | - |
| dicovery_4661_net_group_domain_admins_target.b64l |  | 1/63 | - |
| exec_driveby_cve-2018-15982_sysmon_1_10.b64l |  | 1/2 | - |
| ImpersonateUser-via local Pass The Hash Sysmon and Security.b64l |  | 1/14 | - |
| LM_4624_mimikatz_sekurlsa_pth_source_machine.b64l |  | 1/6 | - |
| LM_DCOM_MSHTA_LethalHTA_Sysmon_3_1.b64l |  | 1/2 | - |
| LM_WMI_4624_4688_TargetHost.b64l |  | 4/8 | - |
| Invoke_TokenDuplication_UAC_Bypass4624.b64l |  | 1/1 | - |
| NTLM2SelfRelay-med0x2e-security_4624_4688.b64l |  | 4/11 | - |
| Runas_4624_4648_Webshell_CreateProcessAsUserA.b64l |  | 1/3 | - |
| privesc_KrbRelayUp_windows_4624.b64l |  | 1/1 | - |
| samaccount_spoofing_CVE-2021-42287_CVE-2021-42278_DC_securitylogs.b64l |  | 4/18 | - |
| security_4624_4673_token_manip.b64l |  | 1/14 | - |
| sysmon_privesc_psexec_dwell.b64l |  | 1/12 | - |

## Not visible to the collector

| Attack | Technique | Sent | Result |
|---|---|---|---|
| DE_timestomp_and_dll_sideloading_and_RunPersist.b64l |  | 0/23 | - |
| rundll32_hollowing_wermgr_masquerading.b64l |  | 0/4 | - |
| DE_RDP_Tunneling_TerminalServices-RemoteConnectionManagerOperational_1149.b64l |  | 0/228 | - |
| DE_sysmon-3-rdp-tun.b64l |  | 0/73 | - |
| bits_openvpn.b64l |  | 0/1537 | - |
| tunna_iis_rdp_smb_tunneling_sysmon_3.b64l |  | 0/12 | - |
| 4794_DSRM_password_change_t1098.b64l |  | 0/1 | - |
| ACL_ForcePwd_SPNAdd_User_Computer_Accounts.b64l |  | 0/55 | - |
| CA_DCSync_4662.b64l |  | 0/3 | - |
| CA_Mimikatz_Memssp_Default_Logs_Sysmon_11.b64l |  | 0/1 | - |
| CA_PetiPotam_etw_rpc_efsr_5_6.b64l |  | 0/29109 | - |
| CA_chrome_firefox_opera_4663.b64l |  | 0/5 | - |
| CA_hashdump_4663_4656_lsass_access.b64l |  | 0/2 | - |
| CA_protectedstorage_5145_rpc_masterkey.b64l |  | 0/1 | - |
| CA_teamviewer-dumper_sysmon_10.b64l |  | 0/1 | - |
| LsassSilentProcessExit_process_exit_monitor_3001_lsass.b64l |  | 0/2 | - |
| MSSQL_multiple_failed_logon_EventID_18456.b64l |  | 0/10 | - |
| Sysmon13_MachineAccount_Password_Hash_Changed_via_LsarSetSecret.b64l |  | 0/4 | - |
| Sysmon_13_Local_Admin_Password_Changed.b64l |  | 0/1 | - |
| Zerologon_CVE-2020-1472_DFIR_System_NetLogon_Error_EventID_5805.b64l |  | 0/2 | - |
| Zerologon_VoidSec_CVE-2020-1472_4626_LT3_Anonym_follwedby_4742_DC_Anony_DC.b64l |  | 0/9 | - |
| dc_applog_ntdsutil_dfir_325_326_327.b64l |  | 0/4 | - |
| etw_rpc_zerologon.b64l |  | 0/415 | - |
| kerberos_pwd_spray_4771.b64l |  | 0/12 | - |
| sysmon17_18_kekeo_tsssp_default_np.b64l |  | 0/3 | - |
| sysmon_13_keylogger_directx.b64l |  | 0/6 | - |
| DE_104_system_log_cleared.b64l |  | 0/1 | - |
| DE_1102_security_log_cleared.b64l |  | 0/112 | - |
| DE_EventLog_Service_Crashed.b64l |  | 0/4 | - |
| DE_KernelDebug_and_TestSigning_ON_Security_4826.b64l |  | 0/6 | - |
| DE_Powershell_CLM_Disabled_Sysmon_12.b64l |  | 0/1 | - |
| DE_ProcessHerpaderping_Sysmon_11_10_1_7.b64l |  | 0/4 | - |
| DE_WinEventLogSvc_Crash_System_7036.b64l |  | 0/6 | - |
| DE_remote_eventlog_svc_crash_byt3bl33d3r_sysmon_17_1_3.b64l |  | 0/11 | - |
| DE_renamed_psexec_service_sysmon_17_18.b64l |  | 0/11 | - |
| DE_xp_cmdshell_enabled_MSSQL_EID_15457.b64l |  | 0/4 | - |
| DSE_bypass_BYOV_TDL_dummydriver_sysmon_6_7_13.b64l |  | 0/8 | - |
| Sysmon 7  Update Session Orchestrator Dll Hijack.b64l |  | 0/64 | - |
| Sysmon 7 dllhijack_cdpsshims_CDPSvc.b64l |  | 0/13 | - |
| Sysmon_10_Evasion_Suspicious_NtOpenProcess_CallTrace.b64l |  | 0/1 | - |
| Sysmon_12_DE_AntiForensics_MRU_DeleteKey.b64l |  | 0/3 | - |
| Win_4985_T1186_Process_Doppelganging.b64l |  | 0/2 | - |
| de_PsScriptBlockLogging_disabled_sysmon12_13.b64l |  | 0/2 | - |
| de_hiding_files_via_attrib_cmdlet.b64l |  | 0/1 | - |
| de_portforward_netsh_rdp_sysmon_13_1.b64l |  | 0/3 | - |
| de_powershell_execpolicy_changed_sysmon_13.b64l |  | 0/5 | - |
| de_sysmon_13_VBA_Security_AccessVBOM.b64l |  | 0/1 | - |
| evasion_codeinj_odzhan_conhost_sysmon_10_1.b64l |  | 0/4 | - |
| evasion_codeinj_odzhan_spoolsv_sysmon_10_1.b64l |  | 0/4 | - |
| faxhell_sysmon_7_1_18_3_bindshell_dllhijack.b64l |  | 0/10 | - |
| process_suspend_sysmon_10_ga_800.b64l |  | 0/1 | - |
| sideloading_wwlib_sysmon_7_1_11.b64l |  | 0/7 | - |
| sysmon_10_1_ppid_spoofing.b64l |  | 0/5 | - |
| 4799_remote_local_groups_enumeration.b64l |  | 0/5 | - |
| Discovery_Remote_System_NamedPipes_Sysmon_18.b64l |  | 0/20 | - |
| discovery_UEFI_Settings_rweverything_sysmon_6.b64l |  | 0/1 | - |
| discovery_bloodhound.b64l |  | 0/10 | - |
| discovery_enum_shares_target_sysmon_3_18.b64l |  | 0/4 | - |
| discovery_local_user_or_group_windows_security_4799_4798.b64l |  | 0/3 | - |
| discovery_meterpreter_ps_cmd_process_listing_sysmon_10.b64l |  | 0/52 | - |
| discovery_psloggedon.b64l |  | 0/4 | - |
| discovery_sysmon_18_Invoke_UserHunter_NetSessionEnum_DC-srvsvc.b64l |  | 0/1 | - |
| discovery_sysmon_3_Invoke_UserHunter_SourceMachine.b64l |  | 0/9 | - |
| Exec_sysmon_meterpreter_reversetcp_msipackage.b64l |  | 0/8 | - |
| Exec_via_cpl_Application_Experience_EventID_17_ControlPanelApplet.b64l |  | 0/4 | - |
| evasion_execution_imageload_wuauclt_lolbas.b64l |  | 0/3 | - |
| exec_msxsl_xsl_sysmon_1_7.b64l |  | 0/3 | - |
| exec_sysmon_1_11_lolbin_rundll32_zipfldr_RouteTheCall.b64l |  | 0/2 | - |
| exec_sysmon_1_7_jscript9_defense_evasion.b64l |  | 0/3 | - |
| exec_sysmon_1_ftp.b64l |  | 0/4 | - |
| exec_sysmon_1_lolbin_pcalua.b64l |  | 0/3 | - |
| exec_sysmon_1_lolbin_renamed_regsvr32_scrobj.b64l |  | 0/2 | - |
| exec_sysmon_1_lolbin_rundll32_advpack_RegisterOCX.b64l |  | 0/2 | - |
| exec_sysmon_1_rundll32_pcwutl_LaunchApplication.b64l |  | 0/1 | - |
| execution_evasion_visual_studio_prebuild_event.b64l |  | 0/29 | - |
| revshell_cmd_svchost_sysmon_1.b64l |  | 0/4 | - |
| rogue_msi_url_1040_1042.b64l |  | 0/351 | - |
| susp_explorer_exec_root_cmdline_@rimpq_@CyberRaiju.b64l |  | 0/10 | - |
| sysmon_11_1_lolbas_downldr_desktopimgdownldr.b64l |  | 0/3 | - |
| sysmon_lolbin_bohops_vshadow_exec.b64l |  | 0/6 | - |
| sysmon_zipexec.b64l |  | 0/8 | - |
| windows_bits_4_59_60_lolbas desktopimgdownldr.b64l |  | 0/5 | - |
| DFIR_RDP_Client_TimeZone_RdpCoreTs_104_example.b64l |  | 0/21 | - |
| LM_5145_Remote_FileCopy.b64l |  | 0/869 | - |
| LM_ImageLoad_NFSH_Sysmon_7.b64l |  | 0/2 | - |
| LM_NewShare_Added_Sysmon_12_13.b64l |  | 0/3 | - |
| LM_PowershellRemoting_sysmon_1_wsmprovhost.b64l |  | 0/1 | - |
| LM_REMCOM_5145_TargetHost.b64l |  | 0/30 | - |
| LM_Remote_Service01_5145_svcctl.b64l |  | 0/1 | - |
| LM_WMIC_4648_rpcss.b64l |  | 0/5 | - |
| LM_add_new_namedpipe_tp_nullsession_registry_turla_like_ttp.b64l |  | 0/1 | - |
| LM_dcom_shwnd_shbrwnd_mmc20_failed_traces_system_10016.b64l |  | 0/4 | - |
| LM_regsvc_DirectoryServiceExtPt_Lsass_NTDS_AdamXpn.b64l |  | 0/6 | - |
| LM_renamed_psexecsvc_5145.b64l |  | 0/22 | - |
| LM_sysmon_1_12_13_3_tsclient_SharpRdp.b64l |  | 0/9 | - |
| LM_sysmon_3_12_13_1_SharpRDP.b64l |  | 0/38 | - |
| LM_sysmon_3_DCOM_ShellBrowserWindow_ShellWindows.b64l |  | 0/3 | - |
| LM_sysmon_remote_task_src_powershell.b64l |  | 0/3 | - |
| LM_typical_IIS_webshell_sysmon_1_10_traces.b64l |  | 0/4 | - |
| LM_winrm_exec_sysmon_1_winrshost.b64l |  | 0/3 | - |
| LM_winrm_target_wrmlogs_91_wsmanShellStarted_poorLog.b64l |  | 0/1 | - |
| LM_wmi_PoisonHandler_Mr-Un1k0d3r_sysmon_1_13.b64l |  | 0/15 | - |
| LM_wmiexec_impacket_sysmon_whoami.b64l |  | 0/7 | - |
| LM_xp_cmdshell_MSSQL_Events.b64l |  | 0/21 | - |
| MSSQL_15281_xp_cmdshell_exec_failed_attempt.b64l |  | 0/1 | - |
| RemotePowerShell_MS_Windows-Remote_Management_EventID_169.b64l |  | 0/6 | - |
| dfir_rdpsharp_target_RdpCoreTs_168_68_131.b64l |  | 0/40 | - |
| lm_sysmon_18_remshell_over_namedpipe.b64l |  | 0/7 | - |
| net_share_drive_5142.b64l |  | 0/2 | - |
| powercat_revShell_sysmon_1_3.b64l |  | 0/9 | - |
| remote_file_copy_system_proc_file_write_sysmon_11.b64l |  | 0/2 | - |
| sharprdp_sysmon_7_mstscax.dll.b64l |  | 0/4 | - |
| smb_bi_auth_conn_spoolsample.b64l |  | 0/2 | - |
| spoolsample_5145.b64l |  | 0/1 | - |
| sysmon_1_exec_via_sql_xpcmdshell.b64l |  | 0/1 | - |
| exec_emotet_ps_4104.b64l |  | 0/1 | - |
| exec_emotet_ps_800_get-item.b64l |  | 0/1 | - |
| exec_emotet_ps_800_invoke-item.b64l |  | 0/1 | - |
| exec_emotet_ps_800_new-item.b64l |  | 0/1 | - |
| exec_emotet_ps_800_new-object.b64l |  | 0/1 | - |
| exec_emotet_sysmon_1.b64l |  | 0/1 | - |
| rdpcorets_148_mst120_bluekeep_rpdscan_full.b64l |  | 0/733 | - |
| DACL_DCSync_Right_Powerview_ Add-DomainObjectAcl.b64l |  | 0/28 | - |
| Persistence_Shime_Microsoft-Windows-Application-Experience_Program-Telemetry_500.b64l |  | 0/7 | - |
| Persistence_Winsock_Catalog Change EventId_1.b64l |  | 0/2 | - |
| persist_bitsadmin_Microsoft-Windows-Bits-Client-Operational.b64l |  | 0/6 | - |
| persist_firefox_comhijack_sysmon_11_13_7_1.b64l |  | 0/19 | - |
| persist_turla_outlook_backdoor_comhijack.b64l |  | 0/3 | - |
| persist_valid_account_guest_rid_hijack.b64l |  | 0/4 | - |
| persistence_accessibility_features_osk_sysmon1.b64l |  | 0/3 | - |
| persistence_hidden_local_account_sysmon.b64l |  | 0/1 | - |
| persistence_pendingGPO_sysmon_13.b64l |  | 0/4 | - |
| persistence_security_dcshadow_4742.b64l |  | 0/10 | - |
| persistence_startup_UserShellStartup_Folder_Changed_sysmon_13.b64l |  | 0/1 | - |
| persistence_sysmon_11_13_1_shime_appfix.b64l |  | 0/237 | - |
| sysmon_1_persist_bitsjob_SetNotifyCmdLine.b64l |  | 0/6 | - |
| sysmon_1_smss_child_proc_bootexecute_setupexecute.b64l |  | 0/1 | - |
| sysmon_local_account_creation_and_added_admingroup_12_13.b64l |  | 0/17 | - |
| 4624 LT3 AnonymousLogon Localhost - JuicyPotato.b64l |  | 0/3 | - |
| 4765_sidhistory_add_t1178.b64l |  | 0/3 | - |
| CVE-2020-0796_SMBV3Ghost_LocalPrivEsc_Sysmon_3_1_10.b64l |  | 0/4 | - |
| EfsPotato_sysmon_17_18_privesc_seimpersonate_to_system.b64l |  | 0/20 | - |
| PrivEsc_CVE-2020-1313_Sysmon_13_UScheduler_Cmdline.b64l |  | 0/4 | - |
| PrivEsc_Imperson_NetSvc_to_Sys_Decoder_Sysmon_1_17_18.b64l |  | 0/13 | - |
| PrivEsc_NetSvc_SessionToken_Retrival_via_localSMB_Auth_5145.b64l |  | 0/1 | - |
| RogueWinRM.b64l |  | 0/7 | - |
| Sysmon_UACME_32.b64l |  | 0/8 | - |
| Sysmon_UACME_36_FileCreate.b64l |  | 0/13 | - |
| Sysmon_UACME_37_FileCreate.b64l |  | 0/7 | - |
| Sysmon_UACME_38.b64l |  | 0/8 | - |
| Sysmon_UACME_54.b64l |  | 0/10 | - |
| Sysmon_UACME_64.b64l |  | 0/530 | - |
| UACME_59_Sysmon.b64l |  | 0/7 | - |
| eop_appcontainer_il_broker_filewrite.b64l |  | 0/3 | - |
| privesc_registry_symlink_CVE-2020-1377.b64l |  | 0/30 | - |
| privesc_roguepotato_sysmon_17_18.b64l |  | 0/6 | - |
| privesc_seimpersonate_tosys_spoolsv_sysmon_17_18.b64l |  | 0/7 | - |
| privesc_spoolfool_mahdihtm_sysmon_1_11_7_13.b64l |  | 0/4 | - |
| privesc_spoolsv_spl_file_write_sysmon11.b64l |  | 0/37 | - |
| privesc_sysmon_cve_20201030_spooler.b64l |  | 0/8 | - |
| privesc_unquoted_svc_sysmon_1_11.b64l |  | 0/87 | - |
| privexchange_dirkjan.b64l |  | 0/8 | - |
| sysmon_11_1_15_WScriptBypassUAC.b64l |  | 0/15 | - |
| sysmon_11_1_7_uacbypass_cliconfg.b64l |  | 0/8 | - |
| sysmon_11_7_1_uacbypass_windirectory_mocking.b64l |  | 0/10 | - |
| sysmon_13_1_12_11_perfmonUACBypass.b64l |  | 0/5 | - |
| sysmon_13_1_meterpreter_getsystem_NamedPipeImpersonation.b64l |  | 0/4 | - |
| sysmon_1_7_11_mcx2prov_uacbypass.b64l |  | 0/9 | - |
| sysmon_1_7_11_migwiz.b64l |  | 0/7 | - |
| sysmon_1_7_11_sysprep_uacbypass.b64l |  | 0/7 | - |
| sysmon_1_7_elevate_uacbypass_sysprep.b64l |  | 0/15 | - |
| sysmon_privesc_from_admin_to_system_handle_inheritance.b64l |  | 0/3 | - |
| win10_4703_SeDebugPrivilege_enabled.b64l |  | 0/1 | - |
| UACME_59_Sysmon.b64l |  | 0/7 | - |

