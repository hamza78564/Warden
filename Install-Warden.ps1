<#
.SYNOPSIS
  Makes Warden run by itself: starts when you sign in to Windows, watches security
  events live, and restarts if something stops it.

.EXAMPLE
  .\Install-Warden.ps1              # install (run as Administrator, or just double-click Install-Warden.bat)
.EXAMPLE
  .\Install-Warden.ps1 -Uninstall   # remove everything this script added
#>
param(
  [switch]$Uninstall,
  [int]$Port = 8000,
  [string]$Python = ""
)
$ErrorActionPreference = "Stop"
$root = Split-Path -Parent $MyInvocation.MyCommand.Path
$ServerTask = "Warden - server"
$CollectorTask = "Warden - live collector"
$OldTask = "Warden - send security events"
$url = "http://127.0.0.1:$Port"
$installed = Test-Path (Join-Path $root "installed.flag")      # installed with Warden-Setup.exe
if ($installed) { $dataDir = Join-Path $env:LOCALAPPDATA "Warden\data" } else { $dataDir = Join-Path $root "data" }

function Test-Admin {
  $id = [Security.Principal.WindowsIdentity]::GetCurrent()
  return ([Security.Principal.WindowsPrincipal]$id).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
}
if (-not (Test-Admin)) {
  Write-Host "Please run this as Administrator (double-click Install-Warden.bat does it for you)." -ForegroundColor Yellow
  exit 1
}

function Remove-WardenTask([string]$name) {
  if (Get-ScheduledTask -TaskName $name -ErrorAction SilentlyContinue) {
    Stop-ScheduledTask -TaskName $name -ErrorAction SilentlyContinue
    Unregister-ScheduledTask -TaskName $name -Confirm:$false
  }
}
function Stop-WardenServer {
  Get-NetTCPConnection -LocalPort $Port -State Listen -ErrorAction SilentlyContinue | ForEach-Object {
    $p = Get-Process -Id $_.OwningProcess -ErrorAction SilentlyContinue
    if ($p -and $p.ProcessName -match "python") { Stop-Process -Id $p.Id -Force -ErrorAction SilentlyContinue }
  }
  # the live collector runs inside a hidden powershell; stop that one too
  Get-CimInstance Win32_Process -Filter "Name = 'powershell.exe'" -ErrorAction SilentlyContinue |
    Where-Object { $_.CommandLine -match "Collect-WindowsEvents.ps1" -and $_.CommandLine -match "-Watch" } |
    ForEach-Object { Stop-Process -Id $_.ProcessId -Force -ErrorAction SilentlyContinue }
}

# Start menu entries for the zip version (Warden-Setup.exe makes its own)
$startDir = Join-Path $env:ProgramData "Microsoft\Windows\Start Menu\Programs\Warden"

if ($Uninstall) {
  if (-not $installed -and (Test-Path (Join-Path $startDir "zip-version.txt"))) { Remove-Item $startDir -Recurse -Force -ErrorAction SilentlyContinue }
  Remove-WardenTask $ServerTask
  Remove-WardenTask $CollectorTask
  Remove-WardenTask $OldTask
  Stop-WardenServer
  Remove-NetFirewallRule -DisplayName "Warden - other computers" -ErrorAction SilentlyContinue
  Remove-NetFirewallRule -DisplayName "Warden - team access" -ErrorAction SilentlyContinue
  Write-Host "Done. Warden no longer starts by itself. Your data in the 'data' folder was not touched." -ForegroundColor Green
  exit 0
}

# --- 1. find Python and check Warden's packages ------------------------------------------
New-Item -ItemType Directory -Force -Path $dataDir | Out-Null
# The data folder holds the database and its backups: only you, Windows (SYSTEM) and administrators may open it,
# not other people who sign in to this computer. (The installed version keeps data in your own AppData,
# which Windows already keeps private, so this is only needed for the zip version.)
if (-not $installed) {
  try {
    $owner = [Security.Principal.WindowsIdentity]::GetCurrent().Name
    # 1) the folder itself: no inherited access, three entries that its contents inherit
    & icacls.exe $dataDir /inheritance:r /grant:r "${owner}:(OI)(CI)F" "*S-1-5-18:(OI)(CI)F" "*S-1-5-32-544:(OI)(CI)F" /Q | Out-Null
    if ($LASTEXITCODE -eq 0) {
      # 2) everything inside simply inherits those (never give files folder-only flags)
      & icacls.exe (Join-Path $dataDir "*") /reset /T /C /Q | Out-Null
    }
    # 3) make sure Warden can still read its database; if not, undo everything
    $db = Join-Path $dataDir "warden.db"
    if (Test-Path $db) { [IO.File]::Open($db, 'Open', 'ReadWrite', 'ReadWrite').Close() }
  } catch {
    & icacls.exe $dataDir /reset /T /C /Q | Out-Null
    Write-Host "Could not make the data folder private (Warden still works)." -ForegroundColor Yellow
  }
}
try { Start-Transcript -Path (Join-Path $dataDir "install.log") -Append | Out-Null } catch { }
$venvPy = Join-Path $root ".venv\Scripts\python.exe"
$embedded = Join-Path $root "python\python.exe"
if ($Python) {
  $python = $Python
} elseif (Test-Path $embedded) {
  $python = $embedded
} elseif (Test-Path $venvPy) {
  $python = $venvPy
} else {
  $cmd = Get-Command python -ErrorAction SilentlyContinue
  if (-not $cmd) { Write-Host "Python was not found. Run Setup-Warden.bat instead." -ForegroundColor Red; exit 1 }
  $python = $cmd.Source
}
$env:PYTHONPATH = Join-Path $root "backend"
Set-Location $root
# the package check imports Warden: point it at a throwaway database so it never touches real data
$checkDir = Join-Path $env:TEMP ("warden-check-" + [guid]::NewGuid().ToString("N"))
$env:WARDEN_DB = Join-Path $checkDir "warden.db"
$ErrorActionPreference = "Continue"
& $python -c "import fastapi, uvicorn, warden.api" 2>$null
$pkgOk = ($LASTEXITCODE -eq 0)
Remove-Item -Recurse -Force $checkDir -ErrorAction SilentlyContinue
Remove-Item Env:WARDEN_DB -ErrorAction SilentlyContinue
$ErrorActionPreference = "Stop"
if (-not $pkgOk) {
  Write-Host "Python is missing Warden's packages. Run Setup-Warden.bat instead." -ForegroundColor Red
  exit 1
}
Write-Host "Using Python: $python"
# newer Warden versions need one more package (encrypted connections for other computers)
$ErrorActionPreference = "Continue"
& $python -c "import cryptography" 2>$null
if ($LASTEXITCODE -ne 0) {
  Write-Host "Adding the package for encrypted connections (one time)..."
  & $python -m pip install --disable-pip-version-check --quiet "cryptography>=42"
  if ($LASTEXITCODE -ne 0) { Write-Host "Could not add it. 'Other computers' will not work until it is installed." -ForegroundColor Yellow }
}
$ErrorActionPreference = "Stop"

# --- 2. clean up older versions ----------------------------------------------------------
# Moving from the zip version to the installed one: bring the existing data along (first install only).
if ($installed -and -not (Test-Path (Join-Path $dataDir "warden.db"))) {
  $old = Get-ScheduledTask -TaskName $ServerTask -ErrorAction SilentlyContinue
  if ($old) {
    $oldRoot = [string]$old.Actions[0].WorkingDirectory
    $oldData = Join-Path $oldRoot "data"
    if ($oldRoot -and ($oldRoot -ne $root) -and (Test-Path (Join-Path $oldData "warden.db"))) {
      Stop-WardenServer
      Start-Sleep -Seconds 2
      Copy-Item -Path (Join-Path $oldData "*") -Destination $dataDir -Recurse -Force
      Write-Host "Brought your existing Warden data over from $oldData" -ForegroundColor Green
    }
  }
}
Remove-WardenTask $OldTask
Remove-WardenTask $ServerTask
Remove-WardenTask $CollectorTask
Stop-WardenServer

# --- 3. server: starts when you sign in, hidden, restarts if it stops ---------------------
$me = [Security.Principal.WindowsIdentity]::GetCurrent().Name
$serverArgs = "`"" + (Join-Path $root "Run-Warden-Hidden.vbs") + "`" `"$python`" $Port"
$serverAction = New-ScheduledTaskAction -Execute "wscript.exe" -Argument $serverArgs -WorkingDirectory $root
$serverTrigger = New-ScheduledTaskTrigger -AtLogOn -User $me
$serverPrincipal = New-ScheduledTaskPrincipal -UserId $me -LogonType Interactive -RunLevel Limited
$taskSettings = New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -StartWhenAvailable `
  -ExecutionTimeLimit ([TimeSpan]::Zero) -RestartCount 5 -RestartInterval (New-TimeSpan -Minutes 1)
Register-ScheduledTask -TaskName $ServerTask -Action $serverAction -Trigger $serverTrigger `
  -Principal $serverPrincipal -Settings $taskSettings -Force | Out-Null
Write-Host "Installed: Warden starts automatically when you sign in." -ForegroundColor Green

# --- 3b. a private key so only the collector (running as SYSTEM) can send data in ---------
$keyDir = Join-Path $env:ProgramData "Warden"
$keyFile = Join-Path $keyDir "collector.key"
New-Item -ItemType Directory -Force -Path $keyDir | Out-Null
& $python -m warden.cli --db (Join-Path $dataDir "warden.db") collector-key --tenant demo --out $keyFile | Out-Null
if ($LASTEXITCODE -ne 0 -or -not (Test-Path $keyFile)) { Write-Host "Could not create the collector key." -ForegroundColor Red; exit 1 }
& icacls.exe $keyFile /inheritance:r /grant:r "SYSTEM:(R)" "Administrators:(F)" | Out-Null   # nobody else can read it
Write-Host "Created the collector's private key (readable only by Windows administrators)." -ForegroundColor Green

# --- 3c. let other computers on a PRIVATE network reach the entrance (only used when turned on in Settings)
$FwRule = "Warden - other computers"
Remove-NetFirewallRule -DisplayName $FwRule -ErrorAction SilentlyContinue
New-NetFirewallRule -DisplayName $FwRule -Direction Inbound -Action Allow -Protocol TCP -LocalPort 8443 `
  -Program $python -Profile Private -Description "Warden: events from your other computers (encrypted)." | Out-Null
# ... and let colleagues open the dashboard (only answers when 'Team access' is turned on in Settings)
$TeamRule = "Warden - team access"
Remove-NetFirewallRule -DisplayName $TeamRule -ErrorAction SilentlyContinue
New-NetFirewallRule -DisplayName $TeamRule -Direction Inbound -Action Allow -Protocol TCP -LocalPort 8444 `
  -Program $python -Profile Private -Description "Warden: your team opens Warden from their computers (encrypted)." | Out-Null

# --- 4. start the server now and wait until it answers -----------------------------------
Start-ScheduledTask -TaskName $ServerTask
$up = $false
for ($i = 0; $i -lt 40; $i++) {
  Start-Sleep -Seconds 1
  try { Invoke-RestMethod -Uri "$url/healthz" -TimeoutSec 2 | Out-Null; $up = $true; break } catch { }
}
if (-not $up) {
  Write-Host ("Warden did not answer after 40 seconds. Look at " + (Join-Path $dataDir "server.log") + " for the reason.") -ForegroundColor Red
  exit 1
}
Write-Host "Warden is running at $url" -ForegroundColor Green

# --- 5. turn on Windows auditing and send the last 24 hours once -------------------------
$collector = Join-Path $root "collectors\windows\Collect-WindowsEvents.ps1"
& $collector -EnableAuditing -Hours 24 -WardenUrl $url

# --- 6. live collector: starts with Windows, reads events every few seconds ---------------
$colArgs = "-NoProfile -ExecutionPolicy Bypass -WindowStyle Hidden -File `"$collector`" -Watch -WardenUrl `"$url`""
$colAction = New-ScheduledTaskAction -Execute "powershell.exe" -Argument $colArgs
$colTrigger = New-ScheduledTaskTrigger -AtStartup
$colPrincipal = New-ScheduledTaskPrincipal -UserId "SYSTEM" -LogonType ServiceAccount -RunLevel Highest
Register-ScheduledTask -TaskName $CollectorTask -Action $colAction -Trigger $colTrigger `
  -Principal $colPrincipal -Settings $taskSettings -Force | Out-Null
Start-ScheduledTask -TaskName $CollectorTask
Write-Host "Installed: the live collector watches this computer all the time." -ForegroundColor Green

# --- 7. Start menu: "Warden" and "Reset a forgotten password" -----------------------------
if (-not $installed) {
  try {
    New-Item -ItemType Directory -Force -Path $startDir | Out-Null
    Set-Content -Path (Join-Path $startDir "zip-version.txt") -Value $root
    Set-Content -Path (Join-Path $startDir "Warden.url") -Value "[InternetShortcut]`r`nURL=$url/"
    $sh = New-Object -ComObject WScript.Shell
    $lnk = $sh.CreateShortcut((Join-Path $startDir "Reset a forgotten password.lnk"))
    $lnk.TargetPath = Join-Path $root "Reset-Password.bat"
    $lnk.WorkingDirectory = $root
    $lnk.Description = "Set a new password for a Warden account"
    $lnk.Save()
    Write-Host "Added to the Start menu: Warden, and Reset a forgotten password." -ForegroundColor Green
  } catch { Write-Host "Could not add Start menu entries (not needed to run Warden)." }
}

Write-Host ""
Write-Host "All set. Open $url - in Settings you will see 'watching live' within a few seconds." -ForegroundColor Green
if ($installed) { Write-Host "To remove Warden later: Windows Settings > Apps > Warden > Uninstall (your data stays in $dataDir)." }
else { Write-Host "To remove everything later: double-click Uninstall-Warden.bat" }
try { Stop-Transcript | Out-Null } catch { }
exit 0
