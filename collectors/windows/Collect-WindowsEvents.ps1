<#
.SYNOPSIS
  Reads this computer's security events and sends them to Warden.

.DESCRIPTION
  Collects sign-ins (4624/4625), lockouts (4740), new accounts (4720),
  admin-group changes (4728/4732/4756), cleared security log (1102),
  new services (7045), suspicious process starts (4688), scheduled tasks
  (4698/4702 new or changed; 4699/4701 only when a Warden task is deleted or disabled),
  Microsoft Defender detections and protection changes, and the PowerShell
  script blocks Windows itself marks as suspicious (4104, warning level).
  In -Watch mode it also notices many files being renamed to a new extension
  within a minute (a sign of ransomware).
  Built-in service accounts and machine accounts are skipped.

  Must run as Administrator (Windows only lets admins read the Security log).
  Read-only: it changes nothing except, with -EnableAuditing, turning on the
  Windows audit settings Warden needs.

.EXAMPLE
  .\Collect-WindowsEvents.ps1                      # last 24 hours -> http://127.0.0.1:8000
.EXAMPLE
  .\Collect-WindowsEvents.ps1 -EnableAuditing      # also switch on the needed audit settings
.EXAMPLE
  .\Collect-WindowsEvents.ps1 -InstallSchedule     # send new events every 15 minutes
.EXAMPLE
  .\Collect-WindowsEvents.ps1 -Watch              # keep running and send new events within seconds
.EXAMPLE
  .\Collect-WindowsEvents.ps1 -OutFile events.json # save to a file instead (upload it on the Sources page)
.EXAMPLE
  .\Collect-WindowsEvents.ps1 -Watch -RemoteConfig C:\ProgramData\Warden\remote\config.json
  # this laptop reports to the team's Warden on another computer (set up by Join-Warden.ps1)
#>
[CmdletBinding()]
param(
  [int]$Hours = 24,
  [string]$WardenUrl = "http://127.0.0.1:8000",
  [string]$ApiKey = "",
  [string]$OutFile = "",
  [int]$MaxEvents = 20000,
  [switch]$EnableAuditing,
  [switch]$InstallSchedule,
  [switch]$UninstallSchedule,
  [switch]$Watch,
  [int]$IntervalSeconds = 10,
  [string]$RemoteConfig = ""
)
$ErrorActionPreference = "Stop"
$TaskName = "Warden - send security events"
$CollectorVersion = "2.6"
# The code this process is running (the file can be replaced while it runs; see Update-WardenCollector)
$script:RunningSha = ""
try { $script:RunningSha = (Get-FileHash -Algorithm SHA256 -LiteralPath $PSCommandPath).Hash.ToLower() } catch { }

function Test-Admin {
  $id = [Security.Principal.WindowsIdentity]::GetCurrent()
  return ([Security.Principal.WindowsPrincipal]$id).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
}
if (-not (Test-Admin)) {
  Write-Host "Please run this as Administrator (right-click PowerShell > Run as administrator)." -ForegroundColor Yellow
  Write-Host "Windows only lets administrators read the Security log." -ForegroundColor Yellow
  exit 1
}

# ---- Reporting to Warden on ANOTHER computer: encrypted, and only to the certificate we were given ----------
$Remote = $null
if ($RemoteConfig) {
  $Remote = Get-Content $RemoteConfig -Raw | ConvertFrom-Json
  if (-not ([System.Management.Automation.PSTypeName]'WardenPin').Type) {
    Add-Type -TypeDefinition @"
using System; using System.Net; using System.Net.Security;
using System.Security.Cryptography; using System.Security.Cryptography.X509Certificates;
public static class WardenPin {
  public static string Expected = "";
  public static bool Mismatch = false;
  public static bool Check(object sender, X509Certificate cert, X509Chain chain, SslPolicyErrors errors) {
    if (cert != null) {
      using (SHA256 sha = SHA256.Create()) {
        string h = BitConverter.ToString(sha.ComputeHash(cert.GetRawCertData())).Replace("-", "").ToLowerInvariant();
        if (h == Expected) { return true; }
      }
    }
    Mismatch = true;
    return false;
  }
  public static void Enable(string fingerprint) {
    Expected = fingerprint.ToLowerInvariant();
    ServicePointManager.SecurityProtocol = SecurityProtocolType.Tls12;
    ServicePointManager.ServerCertificateValidationCallback = Check;
  }
}
"@
  }
  [WardenPin]::Enable([string]$Remote.fingerprint)
  $script:RemoteBest = $null
}

function Invoke-WardenRemote([string]$Path, [byte[]]$Body, [int]$Timeout) {
  $servers = @($Remote.servers)
  if ($script:RemoteBest) { $servers = @($script:RemoteBest) + @($servers | Where-Object { $_ -ne $script:RemoteBest }) }
  $last = ""; $pin = ""
  foreach ($s in $servers) {
    [WardenPin]::Mismatch = $false
    try {
      $r = Invoke-RestMethod -Method Post -Uri ("https://{0}:{1}{2}" -f $s, $Remote.port, $Path) -Body $Body `
             -ContentType "application/json; charset=utf-8" -Headers @{ Authorization = "Bearer " + $Remote.key } `
             -TimeoutSec $Timeout -UseBasicParsing
      $script:RemoteBest = $s
      return $r
    } catch {
      $resp = $_.Exception.Response
      if ($resp -and [int]$resp.StatusCode -ge 400) {
        $code = [int]$resp.StatusCode
        if ($code -eq 401 -or $code -eq 403) { throw ("Warden said no (" + $code + "). This computer may have been removed from Warden.") }
        if ($code -eq 413) { throw "Warden said no (413): too much at once." }
        throw ("Warden said no (" + $code + ").")
      }
      if ([WardenPin]::Mismatch) { $pin = "$s is not your Warden (its certificate does not match). Nothing was sent." }
      else { $last = $_.Exception.Message }
    }
  }
  if ($pin) { throw $pin }
  throw ("Could not reach Warden: " + $last)
}

# Warden asks every machine for a private key. The installer saves it where only administrators can read it.
if (-not $ApiKey -and -not $Remote) {
  $keyFile = Join-Path $env:ProgramData "Warden\collector.key"
  if (Test-Path $keyFile) { $ApiKey = (Get-Content $keyFile -Raw).Trim() }
}

if ($UninstallSchedule) {
  Unregister-ScheduledTask -TaskName $TaskName -Confirm:$false -ErrorAction SilentlyContinue
  Write-Host "Scheduled task removed." -ForegroundColor Green
  exit 0
}

if ($EnableAuditing) {
  # Subcategory GUIDs work on every Windows language (names are translated).
  $subcategories = @{
    "{0CCE9215-69AE-11D9-BED3-505054503030}" = "Logon"
    "{0CCE9217-69AE-11D9-BED3-505054503030}" = "Account Lockout"
    "{0CCE9235-69AE-11D9-BED3-505054503030}" = "User Account Management"
    "{0CCE9237-69AE-11D9-BED3-505054503030}" = "Security Group Management"
    "{0CCE922B-69AE-11D9-BED3-505054503030}" = "Process Creation"
    "{0CCE9227-69AE-11D9-BED3-505054503030}" = "Other Object Access Events (scheduled tasks)"
  }
  foreach ($guid in $subcategories.Keys) {
    & auditpol.exe /set /subcategory:"$guid" /success:enable /failure:enable | Out-Null
    Write-Host ("Auditing on: " + $subcategories[$guid])
  }
  & reg.exe add "HKLM\Software\Microsoft\Windows\CurrentVersion\Policies\System\Audit" /v ProcessCreationIncludeCmdLine_Enabled /t REG_DWORD /d 1 /f | Out-Null
  Write-Host "Command lines are now recorded for new processes." -ForegroundColor Green
}

if ($InstallSchedule) {
  $script = $MyInvocation.MyCommand.Path
  $taskArgs = "-NoProfile -ExecutionPolicy Bypass -WindowStyle Hidden -File `"$script`" -Hours 1 -WardenUrl `"$WardenUrl`""
  if ($ApiKey) { $taskArgs += " -ApiKey `"$ApiKey`"" }
  $action = New-ScheduledTaskAction -Execute "powershell.exe" -Argument $taskArgs
  $trigger = New-ScheduledTaskTrigger -Once -At (Get-Date).AddMinutes(1) -RepetitionInterval (New-TimeSpan -Minutes 15)
  $principal = New-ScheduledTaskPrincipal -UserId "SYSTEM" -LogonType ServiceAccount -RunLevel Highest
  Register-ScheduledTask -TaskName $TaskName -Action $action -Trigger $trigger -Principal $principal -Force | Out-Null
  Write-Host "Done. Windows will send new events to Warden every 15 minutes (task: '$TaskName')." -ForegroundColor Green
  Write-Host "Remove it any time with: .\Collect-WindowsEvents.ps1 -UninstallSchedule"
}

$skipUsers = @("SYSTEM", "LOCAL SERVICE", "NETWORK SERVICE", "ANONYMOUS LOGON", "-", "")
# Same list as COLLECTOR_PREFILTER in backend/warden/normalize/win_commands.py (a test checks they match)
$suspicious = '-enc |encodedcommand|frombase64string|invoke-expression|iex\(|downloadstring|mimikatz|sekurlsa|procdump|vssadmin|wevtutil|bcdedit /set|wbadmin|cipher(\.exe)?\"?\s+/w|comsvcs|minidump|esentutl|ntdsutil|reg(\.exe)?\"?\s+save|reg(\.exe)?\"?\s+add.*(eventlog|minint|userinitmprlogonscript|processcreationincludecmdline)|auditpol|mshta|regsvr32|cmstp|mavinject|installutil|msbuild.*\.(xml|txt)|msbuild.*(\\windows\\tasks|\\programdata|\\perflogs|\\users\\public)|wuauclt.*/updatedeploymentprovider|bitsadmin|certutil|register-cimprovider|wmic.*/(node|format)|netsh.*(firewall|portproxy)|sc(\.exe)?\s+(\\\\\S+\s+)?(create|config)|psexec|rubeus|seatbelt|sharpview|sharphound|lazagne|dumpert|herpaderp|hh(\.exe)?\s.*\.chm|control(\.exe)?\s.*\.cpl|rundll32.*(javascript:|vbscript:|https?:)|rundll32.*(\\programdata\\|\\temp\\|\\appdata\\roaming\\|\\users\\public\\|\\downloads\\|progra~|~[0-9]\.dll)|schtasks.*/create'
# Same as COLLECTOR_PARENTS / COLLECTOR_CHILDREN there: a document or web program starting a script host (phishing)
$riskyParents = '\\(winword|excel|powerpnt|outlook|msaccess|mspub|onenote|acrord32|acrobat|foxitpdfreader|foxitreader|chrome|msedge|firefox|brave|opera|iexplore|fodhelper|computerdefaults|sdclt|eventvwr|slui|changepk|wsreset|clipup|pkgmgr|dism|msconfig|consent|ieinstal|werfault|dllhost|mmc)\.exe$'
$riskyChildren = '\\(powershell|pwsh|mshta|wscript|cscript|certutil|bitsadmin|regsvr32|cmd|rundll32)\.exe$'

# When Windows was installed: the first hour after it is set-up work (first accounts, first admin), not an attack.
$osInstalled = ""
try { $osInstalled = (Get-CimInstance Win32_OperatingSystem -ErrorAction Stop).InstallDate.ToUniversalTime().ToString("o") } catch { }

$DefenderLog = "Microsoft-Windows-Windows Defender/Operational"
# Who signed a program (code signing), for Sysmon's "code pushed into another program" and "code swapped"
# events. Warden uses it as one hint among others, never as a free pass. Only a valid signature counts; a file
# that is gone (malware often deletes itself) or not signed gives "". Cached, so each program is checked once.
$script:SignerCache = @{}
function Get-WardenSigner([string]$path) {
  if (-not $path) { return "" }
  $k = $path.ToLower()
  if ($script:SignerCache.ContainsKey($k)) { return $script:SignerCache[$k] }
  $name = ""
  try {
    $sig = Get-AuthenticodeSignature -LiteralPath $path -ErrorAction Stop
    if ($sig.Status -eq "Valid" -and $sig.SignerCertificate) {
      $name = $sig.SignerCertificate.GetNameInfo([System.Security.Cryptography.X509Certificates.X509NameType]::SimpleName, $false)
    }
  } catch { }
  if ($script:SignerCache.Count -gt 500) { $script:SignerCache.Clear() }
  $script:SignerCache[$k] = [string]$name
  return [string]$name
}

# Sysmon (if installed): same filters as backend/warden/normalize/sysmon.py (a test checks they match)
$SysmonLog = "Microsoft-Windows-Sysmon/Operational"
$sysmonRegistry = '\\currentversion\\(run|runonce|runservices|policies\\explorer\\run)\\|image file execution options|silentprocessexit|\\winlogon\\(userinit|shell)$|userinitmprlogonscript|\\shell\\(open|runas)\\command|\\environment\\(windir|systemroot)$|enablelua$|\\eventlog\\start$|\\control\\minint|processcreationincludecmdline|fdenytsconnections'
$sysmonFiles = 'lsass[^\\]*\.dmp$|\\start menu\\programs\\startup\\'
$sysmonPipes = 'msagent_|postex_|status_|msse-|gruntsvc|remcom_communic'
$PowerShellLog = "Microsoft-Windows-PowerShell/Operational"

function Get-WardenRecords([datetime]$Since) {
  $queries = @(
    @{ LogName = "Security"; Id = 4624, 4625, 4740, 4720, 4728, 4732, 4756, 1102, 4688, 4698, 4699, 4701, 4702; StartTime = $Since },
    @{ LogName = "System"; Id = 7045; StartTime = $Since },
    # Defender: found something, could not clean it, protection switched off, settings/exclusions changed,
    # Controlled Folder Access blocked an app, Tamper Protection blocked a change, the extra protections (attack
    # surface reduction, folder protection, network protection) stopped something or would have in test mode
    @{ LogName = $DefenderLog; Id = 1116, 1117, 1118, 1119, 5001, 5007, 5010, 5012, 1121, 1122, 1123, 1124, 1125, 1126, 5013; StartTime = $Since },
    # Windows marks script blocks that look malicious as warnings by itself (no extra logging needed)
    @{ LogName = $PowerShellLog; Id = 4104; Level = 3; StartTime = $Since },
    # Sysmon, only when it is installed: program starts, password-memory access, injection, autoruns, attacker pipes, WMI triggers
    @{ LogName = $SysmonLog; Id = 1, 8, 10, 11, 12, 13, 17, 18, 19, 20, 21, 25; StartTime = $Since }
  )
  $records = New-Object System.Collections.Generic.List[object]
  foreach ($q in $queries) {
    try {
      $events = Get-WinEvent -FilterHashtable $q -MaxEvents $MaxEvents -ErrorAction Stop
    } catch {
      if ($_.FullyQualifiedErrorId -match "NoMatchingEventsFound") { continue }
      if ($q.LogName -ne "Security" -and $q.LogName -ne "System") { continue }   # e.g. Defender replaced by another antivirus
      Write-Warning ("Could not read the " + $q.LogName + " log: " + $_.Exception.Message)
      continue
    }
    foreach ($e in $events) {
      $xml = [xml]$e.ToXml()
      $data = @{}
      if ($xml.Event.EventData) {
        foreach ($d in $xml.Event.EventData.Data) { if ($d.Name) { $data[$d.Name] = [string]$d.InnerText } }
      }
      if ($xml.Event.UserData) {  # 1102 keeps its fields here
        foreach ($n in $xml.Event.UserData.FirstChild.ChildNodes) { $data[$n.LocalName] = [string]$n.InnerText }
      }
      if ($e.LogName -ne "Security" -and $e.UserId) {   # who ran it (Defender/PowerShell logs name the account this way)
        try { $data["RunAsUser"] = $e.UserId.Translate([Security.Principal.NTAccount]).Value } catch { $data["RunAsUser"] = [string]$e.UserId }
      }
      if ($e.Id -eq 4624 -or $e.Id -eq 4625) {
        $u = [string]$data["TargetUserName"]
        if ($skipUsers -contains $u.ToUpper() -or $u.EndsWith('$') -or $u -like "DWM-*" -or $u -like "UMFD-*") { continue }
        if ($e.Id -eq 4624 -and $data["LogonType"] -eq "5") { continue }
      }
      if ($e.Id -eq 4688 -and $e.LogName -eq "Security") {
        $cmd = ([string]$data["CommandLine"]).ToLower()
        # also as people write it: no quotes, no ".exe", single spaces (same as plain_command in win_commands.py)
        $plain = (($cmd -replace '"', '') -replace '\.exe\b', '' -replace '\s+', ' ').Trim()
        $fromDocument = (([string]$data["ParentProcessName"]).ToLower() -match $riskyParents) -and (([string]$data["NewProcessName"]).ToLower() -match $riskyChildren)
        if ($cmd -notmatch $suspicious -and $plain -notmatch $suspicious -and -not $fromDocument) { continue }
      }
      if ($e.LogName -eq "Security" -and $e.Id -in 4698, 4699, 4701, 4702) {
        $task = [string]$data["TaskName"]
        # deleting/disabling matters only for Warden's own tasks (someone switching Warden off)
        if ($e.Id -in 4699, 4701 -and $task -notmatch "Warden") { continue }
        # Windows keeps updating its own tasks; those are not interesting
        if ($e.Id -eq 4702 -and $task -like "\Microsoft\*") { continue }
        if ($data["TaskContent"]) {
          try {
            $tx = [xml]([string]$data["TaskContent"])
            $exec = $tx.Task.Actions.Exec | Select-Object -First 1
            if ($exec) { $data["TaskCommand"] = [string]$exec.Command; $data["TaskArguments"] = [string]$exec.Arguments }
            $data["TaskAuthor"] = [string]$tx.Task.RegistrationInfo.Author
            $data["TaskRunAs"] = [string]$tx.Task.Principals.Principal.UserId
          } catch { }
          $data.Remove("TaskContent")   # the whole XML is large; the command is what matters
        }
      }
      if ($e.LogName -eq $SysmonLog) {
        $keep = switch ($e.Id) {
          1 { $c1 = ([string]$data["CommandLine"]).ToLower(); $p1 = (($c1 -replace '"', '') -replace '\.exe\b', '' -replace '\s+', ' ').Trim()
              ($c1 -match $suspicious) -or ($p1 -match $suspicious) -or ((([string]$data["ParentImage"]).ToLower() -match $riskyParents) -and (([string]$data["Image"]).ToLower() -match $riskyChildren)) }
          10 { ([string]$data["TargetImage"]) -like "*\lsass.exe" }
          11 { ([string]$data["TargetFilename"]) -match $sysmonFiles }
          { $_ -in 12, 13 } { ([string]$data["TargetObject"]) -match $sysmonRegistry }
          { $_ -in 17, 18 } { ([string]$data["PipeName"]) -match $sysmonPipes }
          default { $true }
        }
        if (-not $keep) { continue }
        if ($e.Id -in 8, 25) {
          $prog = if ($e.Id -eq 8) { [string]$data["SourceImage"] } else { [string]$data["Image"] }
          $signer = Get-WardenSigner $prog
          $data["SourceSigner"] = $(if ($signer) { $signer } else { "unsigned" })
        }
      }
      if ($e.LogName -eq $PowerShellLog) {
        $sb = [string]$data["ScriptBlockText"]
        $sp = ([string]$data["Path"]).ToLower()
        # Windows' own generated code for built-in commands, later parts of a long script, and Warden's own scripts
        if ($sb.Contains('$__cmdletization') -or $sp -like "*\windowspowershell\*" -or [int]("0" + $data["MessageNumber"]) -gt 1) { continue }
        if ($sp -match "\\(install-warden|collect-windowsevents|join-warden|run-warden-server|stop-warden|build-installer)\.ps1$" -and $sp -match "warden") { continue }
        if ($sb.Length -gt 4000) { $data["ScriptBlockText"] = $sb.Substring(0, 4000) + " ..." }
      }
      $records.Add([ordered]@{
        ts        = $e.TimeCreated.ToUniversalTime().ToString("o")
        event_id  = $e.Id
        computer  = $env:COMPUTERNAME
        log       = $e.LogName
        record_id = $e.RecordId
        os_installed = $osInstalled
        data      = $data
      })
    }
  }
  return $records.ToArray()
}

function ConvertTo-WardenJson($recs) {
  return (ConvertTo-Json -InputObject @($recs) -Depth 5 -Compress)
}

function Send-ToWarden([string]$json, [int]$Timeout = 120) {
  if ($Remote) { return Invoke-WardenRemote "/v1/ingest/windows" ([Text.Encoding]::UTF8.GetBytes($json)) $Timeout }
  $headers = @{}
  if ($ApiKey) { $headers["X-API-Key"] = $ApiKey }
  $body = [Text.Encoding]::UTF8.GetBytes($json)
  return Invoke-RestMethod -Method Post -Uri "$WardenUrl/api/v1/ingest/windows" -Body $body `
          -ContentType "application/json; charset=utf-8" -Headers $headers -TimeoutSec $Timeout
}

function Send-Heartbeat {
  if ($Remote) {
    $hb = [Text.Encoding]::UTF8.GetBytes((ConvertTo-Json -Compress @{ host = $env:COMPUTERNAME; source = "windows"; version = $CollectorVersion }))
    return (Invoke-WardenRemote "/v1/heartbeat" $hb 15)
  }
  $headers = @{}
  if ($ApiKey) { $headers["X-API-Key"] = $ApiKey }
  $body = [Text.Encoding]::UTF8.GetBytes((ConvertTo-Json -Compress @{ host = $env:COMPUTERNAME }))
  Invoke-RestMethod -Method Post -Uri "$WardenUrl/api/v1/heartbeat" -Body $body `
    -ContentType "application/json; charset=utf-8" -Headers $headers -TimeoutSec 15 | Out-Null
}

# ---- Health check: the basics that stop most break-ins (sent every 6 hours) --------------
# Read-only. Anything Warden cannot read is left out (shown as "could not check"), never guessed.
function Get-WardenHealth {
  $h = [ordered]@{}
  $iso = { param($d) if ($d -and ([datetime]$d).Year -gt 1999) { ([datetime]$d).ToUniversalTime().ToString("o") } else { $null } }
  $os = $null
  try {
    $os = Get-CimInstance Win32_OperatingSystem -ErrorAction Stop
    $h.os = [ordered]@{ caption = [string]$os.Caption; version = [string]$os.Version; build = [string]$os.BuildNumber }
  } catch { }

  # Disk encryption of the Windows drive
  try {
    $v = Get-CimInstance -Namespace "root\cimv2\Security\MicrosoftVolumeEncryption" -ClassName Win32_EncryptableVolume `
         -Filter ("DriveLetter='" + $env:SystemDrive + "'") -ErrorAction Stop
    $status = "unknown"
    if ($v) {
      if ([int]$v.ProtectionStatus -eq 1) { $status = "on" }
      elseif ([int]$v.ConversionStatus -eq 2) { $status = "encrypting" }
      elseif ([int]$v.ConversionStatus -eq 1 -or [int]$v.ConversionStatus -eq 4) { $status = "suspended" }
      elseif ([int]$v.ProtectionStatus -eq 0) { $status = "off" }
    }
    $h.bitlocker = @{ status = $status }
  } catch {
    if ($os -and [string]$os.Caption -match "Home") { $h.bitlocker = @{ status = "not_available" } }
  }

  # Windows updates: newest installed fix, waiting restart, and what Windows already knows is missing
  try {
    $u = [ordered]@{}
    $newest = Get-HotFix -ErrorAction Stop | Where-Object { $_.InstalledOn } | Sort-Object InstalledOn -Descending | Select-Object -First 1
    if ($newest) { $u.last_install = & $iso $newest.InstalledOn }
    try {
      $au = New-Object -ComObject Microsoft.Update.AutoUpdate
      if (-not $u.last_install) { $u.last_install = & $iso $au.Results.LastInstallationSuccessDate }
      $u.last_search = & $iso $au.Results.LastSearchSuccessDate
    } catch { }
    $u.reboot_pending = [bool](Test-Path "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update\RebootRequired")
    $job = Start-Job -ScriptBlock {
      $s = (New-Object -ComObject Microsoft.Update.Session).CreateUpdateSearcher()
      $s.Online = $false   # only what Windows found at its last check: fast, no download
      $r = $s.Search("IsInstalled=0 and IsHidden=0 and Type='Software'")
      @{ all = [int]$r.Updates.Count; security = @($r.Updates | Where-Object { $_.MsrcSeverity }).Count }
    }
    if (Wait-Job $job -Timeout 60) { $m = Receive-Job $job; if ($m) { $u.missing = $m.all; $u.missing_security = $m.security } }
    Remove-Job $job -Force -ErrorAction SilentlyContinue
    $h.updates = $u
  } catch { }

  # Antivirus
  try {
    $d = [ordered]@{ present = $false; other_av = @() }
    try {
      $mp = Get-MpComputerStatus -ErrorAction Stop
      $d.present = $true
      $d.av_enabled = [bool]$mp.AntivirusEnabled
      $d.realtime = [bool]$mp.RealTimeProtectionEnabled
      $d.signature_age_days = [int]$mp.AntivirusSignatureAge
      $d.tamper_protected = [bool]$mp.IsTamperProtected
    } catch { }
    try {   # Defender's extra protections: 0 off, 1 on, 2 test mode (notes only), 6 warn
      $pref = Get-MpPreference -ErrorAction Stop
      $asr = @{}
      $ids = @($pref.AttackSurfaceReductionRules_Ids); $acts = @($pref.AttackSurfaceReductionRules_Actions)
      for ($i = 0; $i -lt $ids.Count; $i++) { if ($ids[$i]) { $asr[([string]$ids[$i]).ToLower()] = [int]$acts[$i] } }
      $d.asr = $asr
      $d.cfa = [int]$pref.EnableControlledFolderAccess
      $d.pua = [int]$pref.PUAProtection
      $d.netprot = [int]$pref.EnableNetworkProtection
    } catch { }
    try {
      foreach ($p in Get-CimInstance -Namespace "root\SecurityCenter2" -ClassName AntiVirusProduct -ErrorAction Stop) {
        if (((([int]$p.productState) -shr 12) -band 0xF) -eq 1) { $d.other_av += [string]$p.displayName }
      }
    } catch { }
    $h.defender = $d
  } catch { }
  # Cut off from the network by Warden ("Cut this computer off" in an incident)?
  try { $h.isolated = @(Get-NetFirewallRule -Group $IsolationGroup -ErrorAction Stop).Count -gt 0 } catch { $h.isolated = $false }

  # Local accounts and who is an administrator (the Administrators group is found by its fixed SID)
  try {
    $admins = @()
    try {
      $gname = (New-Object Security.Principal.SecurityIdentifier("S-1-5-32-544")).Translate([Security.Principal.NTAccount]).Value.Split("\")[-1]
      $grp = [ADSI]("WinNT://./" + $gname + ",group")
      foreach ($m in @($grp.Invoke("Members"))) { $admins += [string]$m.GetType().InvokeMember("Name", "GetProperty", $null, $m, $null) }
    } catch { }
    $users = @()
    foreach ($lu in Get-LocalUser -ErrorAction Stop) {
      $users += [ordered]@{
        name = [string]$lu.Name; enabled = [bool]$lu.Enabled; rid = ([string]$lu.SID).Split("-")[-1]
        admin = [bool]($admins -contains [string]$lu.Name); last_logon = & $iso $lu.LastLogon
        password_required = [bool]$lu.PasswordRequired
      }
    }
    $h.users = $users
  } catch { }

  # Remote Desktop
  try {
    $ts = Get-ItemProperty "HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server" -ErrorAction Stop
    $nla = Get-ItemProperty "HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server\WinStations\RDP-Tcp" -ErrorAction SilentlyContinue
    $h.rdp = @{ enabled = ([int]$ts.fDenyTSConnections -eq 0); nla = ($nla -and [int]$nla.UserAuthentication -eq 1) }
  } catch { }

  # Firewall
  try {
    $h.firewall = @(Get-NetFirewallProfile -ErrorAction Stop | ForEach-Object { @{ profile = [string]$_.Name; enabled = ([string]$_.Enabled -eq "True") } })
  } catch { }

  # Backup: OneDrive folder backup, File History, or a known backup program
  try {
    $b = [ordered]@{ onedrive = @(); file_history = @(); products = @() }
    foreach ($k in Get-ChildItem "Registry::HKEY_USERS" -ErrorAction SilentlyContinue | Where-Object { $_.PSChildName -match "^S-1-5-21-[\d-]+$" }) {
      $sf = Get-ItemProperty ("Registry::HKEY_USERS\" + $k.PSChildName + "\Software\Microsoft\Windows\CurrentVersion\Explorer\User Shell Folders") -ErrorAction SilentlyContinue
      if (-not $sf) { continue }
      $kept = @()
      foreach ($f in @(@("Desktop", "Desktop"), @("Personal", "Documents"), @("My Pictures", "Pictures"))) {
        if ([string]$sf.($f[0]) -match "OneDrive") { $kept += $f[1] }
      }
      if ($kept.Count) {
        $who = $k.PSChildName
        try { $who = (New-Object Security.Principal.SecurityIdentifier($k.PSChildName)).Translate([Security.Principal.NTAccount]).Value.Split("\")[-1] } catch { }
        $b.onedrive += @{ user = $who; folders = $kept }
      }
    }
    foreach ($p in Get-ChildItem "$env:SystemDrive\Users" -Directory -ErrorAction SilentlyContinue) {
      if (Test-Path (Join-Path $p.FullName "AppData\Local\Microsoft\Windows\FileHistory\Configuration\Config1.xml")) { $b.file_history += $p.Name }
    }
    $known = "Backblaze|Acronis|Veeam|Macrium|Carbonite|IDrive|Arq|Duplicati|Cobian|EaseUS Todo Backup|AOMEI Backupper|Paragon Backup|Active Backup for Business|CrashPlan|Synology Drive Client"
    $names = Get-ItemProperty "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\*", "HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\*" -ErrorAction SilentlyContinue |
             Where-Object { $_.DisplayName -match $known } | ForEach-Object { [string]$_.DisplayName }
    $b.products = @($names | Select-Object -Unique -First 5)
    $h.backup = $b
  } catch { }
  # Sysmon (optional): installed, running, and with Warden's current settings?
  try {
    $svc = Get-Service -Name "Sysmon64", "Sysmon", "Sysmon64a" -ErrorAction SilentlyContinue | Select-Object -First 1
    $sm = [ordered]@{ installed = [bool]$svc }
    if ($svc) {
      $sm.running = ($svc.Status -eq "Running")
      try { $sm.version = [string](Get-Item (Join-Path $env:windir ($svc.Name + ".exe"))).VersionInfo.FileVersion } catch { }
      $marker = Join-Path $env:ProgramData "Warden\sysmon\config.sha256"
      if (Test-Path $marker) { $sm.warden_config = ([string](Get-Content $marker -Raw)).Trim() }
      $cfg = Join-Path $PSScriptRoot "sysmon-warden.xml"
      if (Test-Path $cfg) { $sm.latest_config = (Get-FileHash $cfg -Algorithm SHA256).Hash }
    }
    $h.sysmon = $sm
  } catch { }
  return $h
}

function Send-WardenHealth {
  $json = ConvertTo-Json -Compress -Depth 6 @{ host = $env:COMPUTERNAME; data = (Get-WardenHealth) }
  $bytes = [Text.Encoding]::UTF8.GetBytes($json)
  if ($Remote) { Invoke-WardenRemote "/v1/health" $bytes 30 | Out-Null; return }
  $headers = @{}
  if ($ApiKey) { $headers["X-API-Key"] = $ApiKey }
  Invoke-RestMethod -Method Post -Uri "$WardenUrl/api/v1/health/report" -Body $bytes `
    -ContentType "application/json; charset=utf-8" -Headers $headers -TimeoutSec 30 | Out-Null
}

# ---- One-click fixes ("Fix it for me" in Warden's Health page and "Do it for me" in an incident) ----
# Only these fixed actions exist; Warden can ask for one by name, never send a command. Same list as backend/warden/fixes.py.
# The one parameter (a rule list, account, file path or task name) is checked again here before anything is done.

# Defender's attack surface reduction rules (same lists as backend/warden/fixes.py)
$AsrStandard = @("56a863a9-875e-4185-98a7-b882c64b5ce5", "9e6c4e1f-7d60-472f-ba1a-a39ef669e4b2", "e6db77e5-3df2-4cf1-b95a-636979351e5b")
$AsrTest = @("7674ba52-37eb-4a4f-a9a1-f0f9a1619a2c", "d4f940ab-401b-4efc-aadc-ad5f3c50688a", "be9ba2d9-53ea-4cdc-84e5-9b1eeee46550",
             "5beb7efe-fd9a-4556-801d-275e5ffc04cc", "d3e037e1-3eb8-44c8-a917-57927947596d", "3b576869-a4ec-4529-8536-b80a7769e899",
             "75668c1f-73b5-4cf0-bb93-3ecf5cb7cc84", "26190899-1602-49e8-8b27-eb1d0a1ce869", "d1e49aac-8f56-4280-b9ba-993a6d77406c",
             "33ddedf1-c6e0-47cb-833e-de6133960387", "b2b3f03d-6a65-4f7b-a9c7-1c7ef74a9ba4", "c0033c00-d16d-4114-a5a0-dc9b3a7d2ceb",
             "92e97fa1-2edf-4476-bdd6-9dd0b4dddc7b", "c1db55ab-c21a-4637-bb3f-a12568109d35")
$IsolationGroup = "Warden isolation"

function Test-WardenProgramPath([string]$p) {
  # a program file the owner pointed at: a full path to an .exe that exists, not part of Windows and not Warden
  if ($p -notmatch '^[A-Za-z]:\\[^"<>|*?]{1,250}\.exe$') { throw "That does not look like a program's full path." }
  if ($p -match '^[A-Za-z]:\\Windows\\' -or $p -match '\\Warden\\' -or $p -match '\\python[\w.]*\.exe$') {
    throw "That program is part of Windows or Warden; Warden will not touch it."
  }
  if (-not (Test-Path -LiteralPath $p -PathType Leaf)) { throw "That program is not on this computer (any more)." }
}

function Get-WardenKeepAddresses {
  # the addresses this computer uses to reach Warden: they stay open while it is cut off from everything else
  $ips = @()
  if ($Remote) {
    foreach ($s in @($Remote.servers)) {
      try { $ips += @([Net.Dns]::GetHostAddresses([string]$s) | Where-Object { $_.AddressFamily -eq "InterNetwork" } | ForEach-Object { $_.IPAddressToString }) } catch { }
    }
  }
  return @($ips | Select-Object -Unique)
}

function ConvertTo-WardenIp([int64]$n) {
  return ("{0}.{1}.{2}.{3}" -f [math]::Floor($n / 16777216), ([math]::Floor($n / 65536) % 256), ([math]::Floor($n / 256) % 256), ($n % 256))
}

function Get-WardenBlockRanges($keep) {
  # every address except Warden's and the computer's own (127.x), written as ranges ("a-b") the firewall understands
  $open = @(@{ a = [int64]2130706432; b = [int64]2147483647 })        # 127.0.0.0 - 127.255.255.255
  foreach ($ip in $keep) {
    $x = ([Net.IPAddress]$ip).GetAddressBytes()
    $n = [int64]$x[0] * 16777216 + [int64]$x[1] * 65536 + [int64]$x[2] * 256 + [int64]$x[3]
    $open += @{ a = $n; b = $n }
  }
  $ranges = @(); [int64]$start = 0
  foreach ($o in ($open | Sort-Object { $_.a })) {
    if ($o.a -gt $start) { $ranges += ((ConvertTo-WardenIp $start) + "-" + (ConvertTo-WardenIp ($o.a - 1))) }
    if ($o.b + 1 -gt $start) { $start = $o.b + 1 }
  }
  if ($start -le 4294967295) { $ranges += ((ConvertTo-WardenIp $start) + "-255.255.255.255") }
  return @($ranges + "::2-ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff")
}

function Invoke-WardenIsolation {
  $keep = @(Get-WardenKeepAddresses)
  if ($Remote -and $keep.Count -eq 0) { throw "Warden's own address could not be found, so the computer was left connected." }
  $ranges = Get-WardenBlockRanges $keep
  $ports = @("1-66", "69-545", "548-65535")       # leaves the computer's network address renewal (DHCP) working
  Remove-NetFirewallRule -Group $IsolationGroup -ErrorAction SilentlyContinue
  try {
    # block rules win over every allow rule, so nothing else on the computer can open a way out
    New-NetFirewallRule -DisplayName "Warden isolation (out, TCP)" -Group $IsolationGroup -Direction Outbound -Action Block -Protocol TCP -RemoteAddress $ranges -Profile Any -ErrorAction Stop | Out-Null
    New-NetFirewallRule -DisplayName "Warden isolation (out, UDP)" -Group $IsolationGroup -Direction Outbound -Action Block -Protocol UDP -RemotePort $ports -RemoteAddress $ranges -Profile Any -ErrorAction Stop | Out-Null
    New-NetFirewallRule -DisplayName "Warden isolation (in, TCP)" -Group $IsolationGroup -Direction Inbound -Action Block -Protocol TCP -RemoteAddress $ranges -Profile Any -ErrorAction Stop | Out-Null
    New-NetFirewallRule -DisplayName "Warden isolation (in, UDP)" -Group $IsolationGroup -Direction Inbound -Action Block -Protocol UDP -LocalPort $ports -RemoteAddress $ranges -Profile Any -ErrorAction Stop | Out-Null
    Set-NetFirewallProfile -Profile Domain, Private, Public -Enabled True -ErrorAction Stop    # the rules only work with the firewall on
  } catch {
    Remove-NetFirewallRule -Group $IsolationGroup -ErrorAction SilentlyContinue
    throw ("Windows Firewall refused the change, so the computer was left connected: " + $_.Exception.Message)
  }
  # Never lock Warden out: if this computer cannot reach Warden any more, undo at once.
  Start-Sleep -Seconds 2
  try { Send-Heartbeat | Out-Null } catch {
    Remove-NetFirewallRule -Group $IsolationGroup -ErrorAction SilentlyContinue
    throw "After cutting it off, this computer could not reach Warden, so Warden undid it (the computer is connected again)."
  }
  return "This computer is cut off from the network and the internet. Only Warden can still reach it. Undo it from Warden (Reconnect), or on this computer: Remove-NetFirewallRule -Group 'Warden isolation'"
}

function Invoke-WardenFix($job) {
  switch ([string]$job.fix) {
    "firewall_on" { Set-NetFirewallProfile -Profile Domain, Private, Public -Enabled True; return "The firewall is on for every network type." }
    "rdp_off" {
      Set-ItemProperty "HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server" -Name fDenyTSConnections -Value 1
      try { Disable-NetFirewallRule -Group "@FirewallAPI.dll,-28752" -ErrorAction Stop } catch { }   # "Remote Desktop" rules, any language
      return "Remote Desktop is off."
    }
    "rdp_nla_on" { Set-ItemProperty "HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server\WinStations\RDP-Tcp" -Name UserAuthentication -Value 1; return "Network Level Authentication is required now." }
    "defender_realtime_on" {
      Set-MpPreference -DisableRealtimeMonitoring $false
      if (-not (Get-MpComputerStatus).RealTimeProtectionEnabled) { throw "Defender kept it off. A company policy or another antivirus may control it." }
      return "Real-time protection is on."
    }
    "defender_update" { Update-MpSignature; return ("Defender's virus list is up to date (" + (Get-MpComputerStatus).AntivirusSignatureVersion + ").") }
    "guest_off" { Get-LocalUser | Where-Object { ([string]$_.SID).EndsWith("-501") } | Disable-LocalUser; return "The Guest account is off." }
    "builtin_admin_off" {
      $others = @(Get-LocalUser | Where-Object { $_.Enabled -and -not ([string]$_.SID).EndsWith("-500") })
      if ($others.Count -eq 0) { throw "It is the only account that is turned on; Warden left it on." }
      Get-LocalUser | Where-Object { ([string]$_.SID).EndsWith("-500") } | Disable-LocalUser
      return "The built-in Administrator account is off."
    }
    "disable_account" {
      $name = [string]$job.param
      if ($name -notmatch '^[\w .\-]{1,64}$') { throw "That account name does not look right." }
      $u = Get-LocalUser -Name $name -ErrorAction Stop
      if (([string]$u.SID) -match "-50[01]$") { throw "Use the Guest / Administrator fixes for built-in accounts." }
      Disable-LocalUser -Name $name
      return ("The account " + $name + " is off.")
    }
    "protect_start" {
      foreach ($id in $AsrStandard) { Add-MpPreference -AttackSurfaceReductionRules_Ids $id -AttackSurfaceReductionRules_Actions Enabled }
      $now = @{}; $p = Get-MpPreference
      $ids = @($p.AttackSurfaceReductionRules_Ids); $acts = @($p.AttackSurfaceReductionRules_Actions)
      for ($i = 0; $i -lt $ids.Count; $i++) { if ($ids[$i]) { $now[([string]$ids[$i]).ToLower()] = [int]$acts[$i] } }
      foreach ($id in $AsrTest) {    # test mode only for the ones not already set: never weaken what someone switched on
        if (-not $now.ContainsKey($id) -or $now[$id] -eq 0) { Add-MpPreference -AttackSurfaceReductionRules_Ids $id -AttackSurfaceReductionRules_Actions AuditMode }
      }
      if ([int]$p.EnableControlledFolderAccess -eq 0) { Set-MpPreference -EnableControlledFolderAccess AuditMode }
      if ([int]$p.PUAProtection -ne 1) { Set-MpPreference -PUAProtection Enabled }
      if ([int]$p.EnableNetworkProtection -ne 1) { try { Set-MpPreference -EnableNetworkProtection Enabled } catch { } }
      $check = Get-MpPreference
      $on = @($check.AttackSurfaceReductionRules_Ids | Where-Object { $AsrStandard -contains ([string]$_).ToLower() }).Count
      if ($on -lt $AsrStandard.Count) { throw "Defender did not keep the change. A company policy or another antivirus may control it." }
      return "3 protections are on now, and the others are in test mode: they only note what they would have stopped."
    }
    "protect_full" {
      $want = @(([string]$job.param).ToLower().Split(",") | Where-Object { $_ })
      foreach ($w in $want) { if ($w -ne "cfa" -and $AsrTest -notcontains $w) { throw "Warden asked for a protection it does not know." } }
      $n = 0
      foreach ($w in $want) {
        if ($w -eq "cfa") { Set-MpPreference -EnableControlledFolderAccess Enabled }
        else { Add-MpPreference -AttackSurfaceReductionRules_Ids $w -AttackSurfaceReductionRules_Actions Enabled; $n++ }
      }
      return ("Switched on: " + $n + " protection(s)" + $(if ($want -contains "cfa") { " and ransomware protection for your folders." } else { "." }))
    }
    "isolate" { return (Invoke-WardenIsolation) }
    "reconnect" {
      Remove-NetFirewallRule -Group $IsolationGroup -ErrorAction SilentlyContinue
      if (@(Get-NetFirewallRule -Group $IsolationGroup -ErrorAction SilentlyContinue).Count) { throw "Windows Firewall kept the block. Remove it on this computer: Remove-NetFirewallRule -Group 'Warden isolation'" }
      return "This computer is connected to the network again."
    }
    "full_scan" { Start-MpScan -ScanType FullScan -AsJob | Out-Null; return "Defender started a full scan. It can take an hour; anything it finds shows up in Warden." }
    "stop_program" {
      $path = [string]$job.param
      Test-WardenProgramPath $path
      $procs = @(Get-Process -ErrorAction SilentlyContinue | Where-Object { $_.Path -and $_.Path -ieq $path })
      foreach ($pr in $procs) { Stop-Process -Id $pr.Id -Force -ErrorAction SilentlyContinue }
      Start-MpScan -ScanType CustomScan -ScanPath $path
      $left = @(Get-Process -ErrorAction SilentlyContinue | Where-Object { $_.Path -and $_.Path -ieq $path }).Count
      $msg = $(if ($procs.Count) { "Stopped " + ($procs.Count - $left) + " running copy(ies). " } else { "It was not running. " })
      if (-not (Test-Path -LiteralPath $path)) { return ($msg + "Defender removed the file.") }
      return ($msg + "Defender checked the file and found nothing; it is still there.")
    }
    "allow_program" {
      $path = [string]$job.param
      Test-WardenProgramPath $path
      Add-MpPreference -AttackSurfaceReductionOnlyExclusions $path
      Add-MpPreference -ControlledFolderAccessAllowedApplications $path
      return ("Defender's extra protections will let " + (Split-Path $path -Leaf) + " work. Defender's virus checks still apply to it.")
    }
    "remove_exclusion" {
      $ex = [string]$job.param
      if ($ex -notmatch '^[^"<>|]{1,260}$') { throw "That exclusion does not look right." }
      $p = Get-MpPreference
      $removed = $false
      if (@($p.ExclusionPath) -contains $ex) { Remove-MpPreference -ExclusionPath $ex; $removed = $true }
      if (@($p.ExclusionProcess) -contains $ex) { Remove-MpPreference -ExclusionProcess $ex; $removed = $true }
      if (@($p.ExclusionExtension) -contains $ex) { Remove-MpPreference -ExclusionExtension $ex; $removed = $true }
      if (@($p.AttackSurfaceReductionOnlyExclusions) -contains $ex) { Remove-MpPreference -AttackSurfaceReductionOnlyExclusions $ex; $removed = $true }
      if (@($p.ControlledFolderAccessAllowedApplications) -contains $ex) { Remove-MpPreference -ControlledFolderAccessAllowedApplications $ex; $removed = $true }
      if (-not $removed) { return "That exclusion was already gone." }
      return "Removed. Defender checks it again."
    }
    "delete_task" {
      $t = [string]$job.param
      if ($t -notmatch '^\\[^"<>|*?]{1,250}$' -or $t -match 'warden') { throw "That task name does not look right." }
      $folder = $t.Substring(0, $t.LastIndexOf("\") + 1); $name = $t.Substring($t.LastIndexOf("\") + 1)
      $task = Get-ScheduledTask -TaskPath $folder -TaskName $name -ErrorAction SilentlyContinue
      if (-not $task) { return "That task was already gone." }
      Unregister-ScheduledTask -TaskPath $folder -TaskName $name -Confirm:$false
      return "The task is deleted and will not run again."
    }
    "remove_admin" {
      $name = [string]$job.param
      if ($name -notmatch '^[\w .\-]{1,64}$') { throw "That account name does not look right." }
      $group = Get-LocalGroup -SID "S-1-5-32-544"
      $members = @(Get-LocalGroupMember -Group $group -ErrorAction Stop)
      $m = $members | Where-Object { ([string]$_.Name).Split("\")[-1] -ieq $name } | Select-Object -First 1
      if (-not $m) { return ($name + " is not an administrator any more.") }
      $users = @($members | Where-Object { $_.ObjectClass -eq "User" })
      if ($users.Count -le 1) { throw "It is the only administrator account; Warden left it." }
      Remove-LocalGroupMember -Group $group -Member $m
      return ($name + " is no longer an administrator. The account still works.")
    }
    default { throw ("Warden does not know a fix called " + $job.fix + ". Update Warden on this computer.") }
  }
}

function Invoke-WardenFixes {
  $body = [Text.Encoding]::UTF8.GetBytes((ConvertTo-Json -Compress @{ host = $env:COMPUTERNAME }))
  $headers = @{}
  if ($ApiKey) { $headers["X-API-Key"] = $ApiKey }
  if ($Remote) { $r = Invoke-WardenRemote "/v1/fixes/next" $body 15 }
  else { $r = Invoke-RestMethod -Method Post -Uri "$WardenUrl/api/v1/health/fixes/next" -Body $body -ContentType "application/json; charset=utf-8" -Headers $headers -TimeoutSec 15 }
  $did = [bool]$r.recheck     # someone pressed "Check again now" in Warden
  foreach ($job in @($r.fixes)) {
    if (-not $job) { continue }
    $ok = $true
    try { $msg = Invoke-WardenFix $job } catch { $ok = $false; $msg = $_.Exception.Message }
    Write-Log ("Fix " + $job.fix + " " + $job.param + ": " + $(if ($ok) { "done" } else { "failed: " + $msg }))
    $res = [Text.Encoding]::UTF8.GetBytes((ConvertTo-Json -Compress @{ host = $env:COMPUTERNAME; id = [string]$job.id; ok = $ok; message = [string]$msg }))
    if ($Remote) { Invoke-WardenRemote "/v1/fixes/result" $res 15 | Out-Null }
    else { Invoke-RestMethod -Method Post -Uri "$WardenUrl/api/v1/health/fixes/result" -Body $res -ContentType "application/json; charset=utf-8" -Headers $headers -TimeoutSec 15 | Out-Null }
    $did = $true
  }
  return $did
}

# ---- Ransomware sign: many files renamed to a new extension within a minute -------------
# FileSystemWatcher callbacks run on .NET threads and only queue the names; the loop below counts them.
function Start-WardenFileWatch {
  if (-not ([System.Management.Automation.PSTypeName]'WardenFiles').Type) {
    Add-Type -TypeDefinition @'
using System; using System.IO; using System.Collections.Concurrent; using System.Collections.Generic;
public static class WardenFiles {
  public static ConcurrentQueue<string[]> Q = new ConcurrentQueue<string[]>();
  static List<FileSystemWatcher> ws = new List<FileSystemWatcher>();
  static readonly string[] Skip = { "\\appdata\\", "\\$recycle.bin\\", "\\windows\\", "\\programdata\\",
                                    "\\node_modules\\", "\\.git\\", "\\temp\\" };
  static bool Boring(string p) { string l = p.ToLowerInvariant(); foreach (var s in Skip) if (l.Contains(s)) return true; return false; }
  public static void Watch(string root) {
    try {
      var w = new FileSystemWatcher(root);
      w.IncludeSubdirectories = true; w.InternalBufferSize = 65536;
      w.NotifyFilter = NotifyFilters.FileName;
      w.Renamed += (o, e) => { if (Q.Count < 200000 && !Boring(e.FullPath)) Q.Enqueue(new[] { "r", e.OldFullPath, e.FullPath }); };
      w.Created += (o, e) => { if (Q.Count < 200000 && !Boring(e.FullPath)) Q.Enqueue(new[] { "c", "", e.FullPath }); };
      w.Error += (o, e) => { Q.Enqueue(new[] { "overflow", "", root }); };
      w.EnableRaisingEvents = true; ws.Add(w);
    } catch { }
  }
}
'@
  }
  $roots = @("$env:SystemDrive\Users") + @(Get-CimInstance Win32_LogicalDisk -Filter "DriveType=3" -ErrorAction SilentlyContinue |
           Where-Object { $_.DeviceID -ne $env:SystemDrive } | ForEach-Object { $_.DeviceID + "\" })
  foreach ($r in $roots) { if (Test-Path $r) { [WardenFiles]::Watch($r) } }
}

$script:FileHits = New-Object System.Collections.Generic.List[object]
$script:FileAlertAt = [datetime]::MinValue
$BenignExt = @("", ".tmp", ".temp", ".crdownload", ".part", ".partial", ".download", ".bak", ".old", ".swp", ".lock", ".lnk", ".log")
$NoteName = "readme|decrypt|restore|recover|how_to|how-to|help_|_help|ransom|unlock|files.*(back|locked)"
# Programs keep old copies by renaming: logs roll over (app.log.2 -> app.log.3) and settings are saved via a
# temporary file (x.xml-tmp -> x.xml, x.xml -> x.xml-prev). That is housekeeping, not files being locked.
$RotationExt = '^\.\d+$|^\.(.+[-_~])?(tmp|temp|prev|bak|backup|old|orig|new|save|sav)\d*~?$'

function Get-WardenFileSigns {
  $now = Get-Date
  $item = $null
  while ([WardenFiles]::Q.TryDequeue([ref]$item)) {
    if ($item[0] -eq "r") {
      $old = [IO.Path]::GetExtension($item[1]).ToLower(); $new = [IO.Path]::GetExtension($item[2]).ToLower()
      if ($old -ne $new -and $BenignExt -notcontains $new -and $BenignExt -notcontains $old -and
          $new -notmatch $RotationExt -and $old -notmatch $RotationExt) {
        $script:FileHits.Add(@{ t = $now; kind = "rename"; path = $item[2]; ext = $new })
      }
    } elseif ($item[0] -eq "c") {
      $name = [IO.Path]::GetFileName($item[2]).ToLower()
      if ($name -match $NoteName -and $name -match "\.(txt|html|hta|url)$") {
        $script:FileHits.Add(@{ t = $now; kind = "note"; path = $item[2]; ext = "" })
      }
    } elseif ($item[0] -eq "overflow") {
      $script:FileHits.Add(@{ t = $now; kind = "overflow"; path = $item[2]; ext = "" })
    }
  }
  $script:FileHits = [System.Collections.Generic.List[object]]@($script:FileHits | Where-Object { ($now - $_.t).TotalSeconds -le 60 })
  $renames = @($script:FileHits | Where-Object { $_.kind -eq "rename" })
  $notes = @($script:FileHits | Where-Object { $_.kind -eq "note" })
  $noteDirs = @($notes | ForEach-Object { Split-Path -Parent $_.path } | Select-Object -Unique)
  $overflow = @($script:FileHits | Where-Object { $_.kind -eq "overflow" }).Count
  if (($renames.Count -ge 30 -or $noteDirs.Count -ge 5 -or ($overflow -gt 0 -and $renames.Count -ge 10)) -and
      ($now - $script:FileAlertAt).TotalMinutes -ge 10) {
    $script:FileAlertAt = $now
    $top = $renames | Group-Object { $_.ext } | Sort-Object Count -Descending | Select-Object -First 3 | ForEach-Object { $_.Name + " (" + $_.Count + ")" }
    $sample = @($renames + $notes | Select-Object -First 6 | ForEach-Object { $_.path })
    return ,([ordered]@{
      ts = $now.ToUniversalTime().ToString("o"); event_id = 90001; computer = $env:COMPUTERNAME; log = "Warden"
      record_id = [int64]($now.ToUniversalTime() - [datetime]'1970-01-01').TotalSeconds; os_installed = $osInstalled
      data = @{ Renamed = $renames.Count; NewExtensions = ($top -join ", "); RansomNoteFolders = $noteDirs.Count
                Overflow = $overflow; Examples = ($sample -join " | ") }
    })
  }
  return $null
}

# ---- Updating itself -------------------------------------------------------------------------------------
# On another computer: Warden says (in the heartbeat) which collector it has. If it differs from the one running,
# it is downloaded over the same pinned connection, checked against that SHA-256, checked that it is a valid
# PowerShell script, and then started in place of this one. On Warden's own computer the file is replaced by
# Warden's updates; the running copy notices and restarts with it.
function Test-WardenScript([string]$path) {
  $errs = $null
  [void][System.Management.Automation.Language.Parser]::ParseFile($path, [ref]$null, [ref]$errs)
  return (-not $errs -or $errs.Count -eq 0)
}

function Get-WardenSha([byte[]]$data) {
  $h = [Security.Cryptography.SHA256]::Create()
  try { return ([BitConverter]::ToString($h.ComputeHash($data))).Replace("-", "").ToLower() } finally { $h.Dispose() }
}

function Update-WardenCollector([string]$want) {
  $want = ([string]$want).ToLower()
  if ($want -notmatch '^[0-9a-f]{64}$' -or $want -eq $script:RunningSha) { return $false }
  $data = $null
  $servers = @($Remote.servers)
  if ($script:RemoteBest) { $servers = @($script:RemoteBest) + @($servers | Where-Object { $_ -ne $script:RemoteBest }) }
  foreach ($s in $servers) {
    try { $data = (New-Object Net.WebClient).DownloadData(("https://{0}:{1}/v1/collector/windows" -f $s, $Remote.port)); break } catch { }
  }
  if (-not $data) { return $false }
  if ((Get-WardenSha $data) -ne $want) { Write-Log "Warden offered a collector update, but the download did not match its fingerprint; ignored."; return $false }
  $tmp = $PSCommandPath + ".new.ps1"
  [IO.File]::WriteAllBytes($tmp, $data)
  if (-not (Test-WardenScript $tmp)) { Remove-Item $tmp -Force -ErrorAction SilentlyContinue; Write-Log "The collector update is not a valid script; ignored."; return $false }
  Move-Item -LiteralPath $tmp -Destination $PSCommandPath -Force
  Write-Log "Downloaded a newer Warden collector; restarting with it."
  return $true
}

function Restart-WardenCollector {
  # same command line, new process (Stop-Warden.ps1 and Join-Warden.ps1 find it by its command line)
  try {
    $cl = (Get-CimInstance Win32_Process -Filter "ProcessId = $PID").CommandLine
    $argLine = $cl -replace '^\s*("[^"]*"|\S+)\s*', ''
    $p = Start-Process -FilePath (Get-Process -Id $PID).Path -ArgumentList $argLine -WindowStyle Hidden -PassThru
    if ($p) { exit 0 }
  } catch { Write-Log ("Could not restart with the new collector: " + $_.Exception.Message) }
}

# ---- Live mode: keep running, send new events every few seconds -------------------------
if ($Watch) {
  try { Start-WardenFileWatch } catch { }
  $stateDir = Join-Path $env:ProgramData "Warden"
  if ($Remote) { $stateDir = Split-Path -Parent $RemoteConfig }   # keep apart from a local Warden on the same PC
  New-Item -ItemType Directory -Force -Path $stateDir | Out-Null
  $stateFile = Join-Path $stateDir "collector-state.txt"
  $logFile = Join-Path $stateDir "collector.log"
  function Write-Log([string]$m) {
    try {
      if ((Test-Path $logFile) -and ((Get-Item $logFile).Length -gt 1MB)) { Move-Item $logFile ($logFile + ".old") -Force }
      Add-Content -Path $logFile -Value ((Get-Date).ToString("yyyy-MM-dd HH:mm:ss") + "  " + $m)
    } catch { }
  }
  # First run on this computer: look back over the last 30 days (as far as Windows kept its logs), so Warden can
  # show at once what happened before it was installed. Later runs continue where the last one stopped.
  $since = (Get-Date).AddDays(-30)
  if (Test-Path $stateFile) {
    try { $since = [datetime]::Parse((Get-Content $stateFile -Raw).Trim(), [Globalization.CultureInfo]::InvariantCulture, [Globalization.DateTimeStyles]::RoundtripKind) } catch { }
  }
  Write-Log ("Live collector started. Reading events since " + $since.ToString("o"))
  $lastError = ""
  $script:FileChecked = Get-Date
  while ($true) {
    $loopStart = Get-Date
    try {
      $recs = @(Get-WardenRecords $since)
      try { $sign = Get-WardenFileSigns; if ($sign) { $recs += $sign } } catch { }
      if ($recs.Count -gt 0) {
        $stored = 0     # in batches: the first run sends up to 30 days at once
        for ($i = 0; $i -lt $recs.Count; $i += 500) {
          $part = @($recs[$i..([Math]::Min($i + 499, $recs.Count - 1))])
          $r = Send-ToWarden (ConvertTo-WardenJson $part) 120
          $stored += [int]$r.stored
        }
        Write-Log ("Sent " + $recs.Count + " events (" + $stored + " new).")
      }
      try { if (Invoke-WardenFixes) { $script:NextHealth = Get-Date } }    # a fix was done: re-check at once
      catch { if ($_.Exception.Message -ne $script:FixError) { Write-Log ("Could not ask Warden for fixes: " + $_.Exception.Message); $script:FixError = $_.Exception.Message } }
      # Sysmon installed, removed, started or stopped: tell Warden now, not in up to 6 hours
      $smNow = [string](Get-Service -Name "Sysmon64", "Sysmon", "Sysmon64a" -ErrorAction SilentlyContinue | Select-Object -First 1 -ExpandProperty Status)
      if ($null -ne $script:SysmonState -and $smNow -ne $script:SysmonState) { $script:NextHealth = Get-Date }
      $script:SysmonState = $smNow
      if (-not $script:NextHealth -or (Get-Date) -ge $script:NextHealth) {
        try { Send-WardenHealth; Write-Log "Sent the health check."; $script:NextHealth = (Get-Date).AddHours(6) }
        catch { Write-Log ("Health check not sent: " + $_.Exception.Message); $script:NextHealth = (Get-Date).AddHours(1) }
      }
      $hbr = Send-Heartbeat
      if ($Remote) { Set-Content -Path (Join-Path $stateDir "last-ok.txt") -Value (Get-Date).ToUniversalTime().ToString("o") }
      $restart = $false
      if ($Remote -and $hbr -and $hbr.collector_sha256) {
        try { $restart = Update-WardenCollector ([string]$hbr.collector_sha256) } catch { Write-Log ("Collector update failed: " + $_.Exception.Message) }
      } elseif (-not $Remote -and ((Get-Date) - $script:FileChecked).TotalSeconds -ge 30) {
        # Warden's own computer: an update replaced this file. Restart once the new file is complete (same
        # fingerprint twice in a row) and is a valid script.
        $script:FileChecked = Get-Date
        $now = ""; try { $now = (Get-FileHash -Algorithm SHA256 -LiteralPath $PSCommandPath).Hash.ToLower() } catch { }
        if ($now -and $script:RunningSha -and $now -ne $script:RunningSha) {
          if ($now -eq $script:SeenSha -and (Test-WardenScript $PSCommandPath)) { Write-Log "Warden's collector was updated; restarting with it."; $restart = $true }
          $script:SeenSha = $now
        }
      }
      $since = $loopStart.AddSeconds(-5)   # small overlap; Warden ignores duplicates
      Set-Content -Path $stateFile -Value $since.ToString("o")
      if ($lastError) { Write-Log "Connection to Warden is back."; $lastError = "" }
      if ($restart) { Restart-WardenCollector }
    } catch {
      $msg = $_.Exception.Message
      if ($msg -ne $lastError) { Write-Log ("Could not reach Warden, will keep trying: " + $msg); $lastError = $msg }
    }
    Start-Sleep -Seconds $IntervalSeconds
  }
}

# ---- One-shot mode ----------------------------------------------------------------------
if ($Remote -and -not $OutFile) {   # check the connection first, even when there is nothing to send yet
  try { Send-Heartbeat | Out-Null; Write-Host ("Reached Warden at " + $script:RemoteBest + ".") -ForegroundColor Green }
  catch { Write-Host ("Could not send to Warden: " + $_.Exception.Message) -ForegroundColor Red; exit 2 }
}
$start = (Get-Date).AddHours(-$Hours)
$records = @(Get-WardenRecords $start)
Write-Host ("Found " + $records.Count + " security events from the last " + $Hours + " hours.")
$json = ConvertTo-WardenJson $records

if ($OutFile) {
  [IO.File]::WriteAllText((Join-Path (Get-Location) $OutFile), $json, (New-Object Text.UTF8Encoding $false))
  Write-Host "Saved to $OutFile - upload it on Warden's Sources page (type: Windows)." -ForegroundColor Green
  exit 0
}
try { Send-WardenHealth } catch { }   # one-shot runs also refresh the health check
if ($records.Count -eq 0) {
  Write-Host "Nothing to send. Tip: run once with -EnableAuditing so Windows records sign-ins." -ForegroundColor Yellow
  exit 0
}
try {
  $received = 0; $stored = 0     # in batches: a busy computer can have many thousands of events in a day
  for ($i = 0; $i -lt $records.Count; $i += 500) {
    $part = @($records[$i..([Math]::Min($i + 499, $records.Count - 1))])
    $r = Send-ToWarden (ConvertTo-WardenJson $part)
    $received += [int]$r.received; $stored += [int]$r.stored
  }
  Write-Host ("Warden received " + $received + " events (" + $stored + " new).") -ForegroundColor Green
  if (-not $Remote) { Write-Host "Open $WardenUrl to see what Warden found." }
} catch {
  if ($Remote) { Write-Host ("Could not send to Warden: " + $_.Exception.Message) -ForegroundColor Red; exit 2 }
  Write-Host ("Could not reach Warden at $WardenUrl - is it running? " + $_.Exception.Message) -ForegroundColor Red
  exit 2
}
