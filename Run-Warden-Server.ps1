# Runs the Warden server (used by the "Warden - server" scheduled task; you can also run it by hand).
param(
  [string]$Python = "python",
  [int]$Port = 8000
)
$root = Split-Path -Parent $MyInvocation.MyCommand.Path
Set-Location $root
$env:PYTHONPATH = Join-Path $root "backend"
Remove-Item Env:WARDEN_DEV_MODE -ErrorAction SilentlyContinue   # sign-in is always on

# If an older Warden is still holding the port, stop it first.
Get-NetTCPConnection -LocalPort $Port -State Listen -ErrorAction SilentlyContinue | ForEach-Object {
  $p = Get-Process -Id $_.OwningProcess -ErrorAction SilentlyContinue
  if ($p -and $p.ProcessName -match "python") { Stop-Process -Id $p.Id -Force -ErrorAction SilentlyContinue; Start-Sleep -Seconds 2 }
}

# Installed with Warden-Setup.exe: the program folder is read-only, so data lives in the user's own folder.
if (Test-Path (Join-Path $root "installed.flag")) { $dataDir = Join-Path $env:LOCALAPPDATA "Warden\data" }
else { $dataDir = Join-Path $root "data" }
New-Item -ItemType Directory -Force -Path $dataDir | Out-Null
$env:WARDEN_DB = Join-Path $dataDir "warden.db"
$log = Join-Path $dataDir "server.log"
if ((Test-Path $log) -and ((Get-Item $log).Length -gt 5MB)) { Move-Item $log ($log + ".old") -Force }

& $Python -m uvicorn warden.api:app --app-dir backend --host 127.0.0.1 --port $Port --no-access-log 2>&1 |
  Out-File -FilePath $log -Append -Encoding utf8
