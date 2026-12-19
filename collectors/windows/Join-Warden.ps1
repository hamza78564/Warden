<#
.SYNOPSIS
  Makes this Windows computer report its security events to your team's Warden (on another computer).

.DESCRIPTION
  You normally don't run this by hand: Warden (Settings -> Other computers -> Add a Windows computer)
  gives you one line to paste into PowerShell opened as Administrator. That line downloads this script and
  the collector, checks both files' SHA-256, and then runs this script, which:

    1. checks it can reach your Warden, and that the certificate is exactly the one Warden showed you;
    2. turns on the Windows audit settings Warden needs;
    3. saves the settings where only Windows administrators can read them;
    4. starts a hidden background task (as SYSTEM) that sends new events every 10 seconds.

  Nothing is sent anywhere else, and nothing is changed except the audit settings.

.EXAMPLE
  .\Join-Warden.ps1 -Uninstall      # stop reporting and remove what this script added
#>
param(
  [string]$Servers = "",
  [int]$Port = 8443,
  [string]$Fingerprint = "",
  [string]$Name = $env:COMPUTERNAME,
  [string]$Key = "",
  [switch]$Uninstall
)
$ErrorActionPreference = "Stop"
$Dir = Join-Path $env:ProgramData "Warden\remote"
$Task = "Warden - report to team Warden"

function Test-Admin {
  $id = [Security.Principal.WindowsIdentity]::GetCurrent()
  return ([Security.Principal.WindowsPrincipal]$id).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
}
if (-not (Test-Admin)) {
  Write-Host "Please open PowerShell as Administrator (right-click > Run as administrator) and paste the line again." -ForegroundColor Yellow
  exit 1
}

function Stop-Reporting {
  if (Get-ScheduledTask -TaskName $Task -ErrorAction SilentlyContinue) {
    Stop-ScheduledTask -TaskName $Task -ErrorAction SilentlyContinue
    Unregister-ScheduledTask -TaskName $Task -Confirm:$false
  }
  Get-CimInstance Win32_Process -Filter "Name = 'powershell.exe'" -ErrorAction SilentlyContinue |
    Where-Object { $_.CommandLine -match "RemoteConfig" -and $_.CommandLine -match "Collect-WindowsEvents.ps1" } |
    ForEach-Object { Stop-Process -Id $_.ProcessId -Force -ErrorAction SilentlyContinue }
}

if ($Uninstall) {
  Stop-Reporting
  Remove-Item -Recurse -Force $Dir -ErrorAction SilentlyContinue
  Write-Host "Removed. This computer no longer reports to Warden." -ForegroundColor Green
  Write-Host "Also remove it in Warden (Settings -> Other computers) so its key stops working."
  exit 0
}

if (-not $Servers -or -not $Fingerprint -or -not $Key.StartsWith("wdev_")) {
  Write-Host "Something is missing. Copy the whole line from Warden again." -ForegroundColor Red
  exit 1
}
$here = Split-Path -Parent $MyInvocation.MyCommand.Path
$collectorSrc = Join-Path $here "Collect-WindowsEvents.ps1"
if (-not (Test-Path $collectorSrc)) { Write-Host "The collector file is missing next to this script." -ForegroundColor Red; exit 1 }

# ---- 1. save the settings, readable only by Windows administrators and SYSTEM ----------------------------
Stop-Reporting
New-Item -ItemType Directory -Force -Path $Dir | Out-Null
& icacls.exe $Dir /inheritance:r /grant:r "SYSTEM:(OI)(CI)F" "Administrators:(OI)(CI)F" | Out-Null
$config = Join-Path $Dir "config.json"
$cfg = [ordered]@{ servers = @($Servers.Split(",") | ForEach-Object { $_.Trim() } | Where-Object { $_ }); port = $Port
                   fingerprint = $Fingerprint.ToLower(); key = $Key; name = $Name }
[IO.File]::WriteAllText($config, (ConvertTo-Json $cfg -Compress), (New-Object Text.UTF8Encoding $false))
Copy-Item $collectorSrc (Join-Path $Dir "Collect-WindowsEvents.ps1") -Force
Copy-Item $MyInvocation.MyCommand.Path (Join-Path $Dir "Join-Warden.ps1") -Force   # kept for -Uninstall later
$collector = Join-Path $Dir "Collect-WindowsEvents.ps1"

# ---- 2. first contact + audit settings + the last 24 hours -----------------------------------------------
Write-Host "Checking that this computer can reach your Warden..."
$out = & powershell.exe -NoProfile -ExecutionPolicy Bypass -File $collector -EnableAuditing -Hours 24 -RemoteConfig $config 2>&1
$out | ForEach-Object { Write-Host $_ }
if ($LASTEXITCODE -ne 0) {
  Write-Host ""
  Write-Host "Could not connect to Warden. Check: Warden is running on the other computer, 'Let other computers send events'" -ForegroundColor Red
  Write-Host "is on in its Settings, and both computers are on the same network (set to Private in Windows)." -ForegroundColor Red
  Remove-Item -Recurse -Force $Dir -ErrorAction SilentlyContinue
  exit 2
}

# ---- 3. keep reporting in the background ----------------------------------------------------------------
$taskArgs = "-NoProfile -ExecutionPolicy Bypass -WindowStyle Hidden -File `"$collector`" -Watch -Hours 1 -RemoteConfig `"$config`""
$action = New-ScheduledTaskAction -Execute "powershell.exe" -Argument $taskArgs
$trigger = New-ScheduledTaskTrigger -AtStartup
$principal = New-ScheduledTaskPrincipal -UserId "SYSTEM" -LogonType ServiceAccount -RunLevel Highest
$settings = New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -StartWhenAvailable `
  -ExecutionTimeLimit ([TimeSpan]::Zero) -RestartCount 999 -RestartInterval (New-TimeSpan -Minutes 1)
Register-ScheduledTask -TaskName $Task -Action $action -Trigger $trigger -Principal $principal -Settings $settings -Force | Out-Null
Start-ScheduledTask -TaskName $Task

$ok = $false
for ($i = 0; $i -lt 30; $i++) {
  Start-Sleep -Seconds 1
  if (Test-Path (Join-Path $Dir "last-ok.txt")) { $ok = $true; break }
}
if ($ok) {
  Write-Host "Connected. This computer now reports to Warden every 10 seconds." -ForegroundColor Green
  Write-Host "Open Warden -> Settings -> Other computers to see it."
} else {
  Write-Host "Installed, but the background task has not reported yet. Look at $Dir\collector.log" -ForegroundColor Yellow
}
Remove-Item -Recurse -Force $here -ErrorAction SilentlyContinue
