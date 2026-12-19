# Stops a running Warden so its files can be replaced. Used by Warden-Setup.exe before installing or updating.
$ErrorActionPreference = "SilentlyContinue"
foreach ($t in "Warden - server", "Warden - live collector") { Stop-ScheduledTask -TaskName $t }
Get-NetTCPConnection -LocalPort 8000, 8443 -State Listen | ForEach-Object {
  $p = Get-Process -Id $_.OwningProcess
  if ($p -and $p.ProcessName -match "python") { Stop-Process -Id $p.Id -Force }
}
Get-CimInstance Win32_Process -Filter "Name = 'powershell.exe'" | Where-Object {
  ($_.CommandLine -match "Run-Warden-Server.ps1") -or
  ($_.CommandLine -match "Collect-WindowsEvents.ps1" -and $_.CommandLine -match "-Watch" -and $_.CommandLine -notmatch "RemoteConfig")
} | ForEach-Object { Stop-Process -Id $_.ProcessId -Force }
Start-Sleep -Seconds 2
exit 0
