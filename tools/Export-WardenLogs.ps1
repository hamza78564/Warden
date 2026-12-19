<#
  Copies this computer's own Windows event logs (the ones Warden reads) and turns them into Warden's replay
  format, so Warden can be checked against weeks of NORMAL use: every alert it raises on them is a false alarm
  to fix (apart from tests you ran on purpose).
  Run in PowerShell as Administrator (the Security log needs it):
    powershell -ExecutionPolicy Bypass -File .\tools\Export-WardenLogs.ps1 -Dest "C:\My_Projects\SOC\normal-logs"
  Reads the logs only; nothing is changed. The result holds your computer's activity (programs run, sign-ins),
  so keep it private and delete it when the check is done.
#>
param([Parameter(Mandatory)][string]$Dest)
$ErrorActionPreference = "Stop"
$raw = Join-Path $env:TEMP ("warden-logs-" + [guid]::NewGuid().ToString("N"))
New-Item -ItemType Directory -Force $raw | Out-Null
$logs = @("Security", "System", "Microsoft-Windows-Sysmon/Operational", "Microsoft-Windows-PowerShell/Operational",
          "Microsoft-Windows-Windows Defender/Operational")
foreach ($log in $logs) {
  $file = Join-Path $raw (($log -replace '[\\/]', '_') + ".evtx")
  wevtutil epl $log $file 2>$null
  if ($LASTEXITCODE -eq 0) { Write-Host ("Copied " + $log) } else { Write-Warning ("Could not copy " + $log + " (not on this computer, or not run as Administrator)") }
}
$host_ = $env:COMPUTERNAME
& (Join-Path $PSScriptRoot "Convert-Evtx.ps1") -Source $raw -Dest (Join-Path $Dest $host_)
Remove-Item -Recurse -Force $raw
Write-Host ("Done. Tell Claude the logs are in " + (Join-Path $Dest $host_)) -ForegroundColor Green
