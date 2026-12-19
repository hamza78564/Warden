<#
.SYNOPSIS
  Installs Microsoft Sysmon with Warden's settings, so Warden can see much more (optional).

.DESCRIPTION
  Sysmon (System Monitor) is a free tool from Microsoft Sysinternals. It makes Windows record details that
  its normal logs leave out: programs reading password memory, code pushed into other programs, programs set to
  start by themselves, and more. Warden's settings (sysmon-warden.xml) record only what Warden uses, so the log
  stays small and the computer fast.

  What this script does:
    1. uses Sysmon.zip if you already downloaded it (Downloads folder or -SysmonZip), otherwise downloads it from
       Microsoft (https://download.sysinternals.com/files/Sysmon.zip);
    2. checks the program is signed by Microsoft, and stops if not;
    3. installs Sysmon with Warden's settings, or, if Sysmon is already installed, switches it to Warden's settings.

  Run in PowerShell opened as Administrator. Undo any time with -Uninstall.

.EXAMPLE
  .\Install-Sysmon.ps1
.EXAMPLE
  .\Install-Sysmon.ps1 -SysmonZip C:\Users\me\Downloads\Sysmon.zip
.EXAMPLE
  .\Install-Sysmon.ps1 -Uninstall
#>
param(
  [string]$SysmonZip = "",
  [switch]$Yes,
  [switch]$Uninstall
)
$ErrorActionPreference = "Stop"
$Dir = Join-Path $env:ProgramData "Warden\sysmon"
$Config = Join-Path $PSScriptRoot "sysmon-warden.xml"
$Marker = Join-Path $Dir "config.sha256"

function Say([string]$m, [string]$c = "Gray") { Write-Host $m -ForegroundColor $c }

$admin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
if (-not $admin) { Say "Please open PowerShell as Administrator (right-click > Run as administrator) and run this again." "Red"; exit 1 }

function Get-SysmonService { Get-Service -Name "Sysmon64", "Sysmon", "Sysmon64a" -ErrorAction SilentlyContinue | Select-Object -First 1 }

if ($Uninstall) {
  $svc = Get-SysmonService
  if (-not $svc) { Say "Sysmon is not installed. Nothing to do." "Green"; exit 0 }
  $exe = Join-Path $env:windir ($svc.Name + ".exe")
  if (-not (Test-Path $exe)) { $exe = Get-ChildItem $Dir -Filter "Sysmon*.exe" -ErrorAction SilentlyContinue | Select-Object -First 1 -ExpandProperty FullName }
  if (-not $exe) { Say "Could not find Sysmon's program to remove it. Run: sc.exe delete $($svc.Name)" "Red"; exit 2 }
  & $exe -u | Out-Null
  Remove-Item $Marker -ErrorAction SilentlyContinue
  foreach ($t in "Warden - live collector", "Warden - report to team Warden") {
    if (Get-ScheduledTask -TaskName $t -ErrorAction SilentlyContinue) {
      Stop-ScheduledTask -TaskName $t -ErrorAction SilentlyContinue; Start-ScheduledTask -TaskName $t -ErrorAction SilentlyContinue
    }
  }
  Say "Sysmon was removed. Warden keeps working with Windows' normal logs." "Green"
  exit 0
}

if (-not (Test-Path $Config)) { Say "Warden's Sysmon settings (sysmon-warden.xml) are missing next to this script." "Red"; exit 2 }

Say ""
Say "Sysmon is a free tool made by Microsoft (Sysinternals). It lets Warden see much more of what programs do." "Cyan"
Say "By installing it you accept Microsoft's Sysinternals license: https://learn.microsoft.com/sysinternals/license-terms"
Say "It installs a small driver and a service. You can remove it any time with: .\Install-Sysmon.ps1 -Uninstall"
if (-not $Yes) {
  $answer = Read-Host "Install Sysmon with Warden's settings? Type Y and press Enter"
  if ($answer -notmatch "^(y|yes)$") { Say "Nothing was changed." "Yellow"; exit 0 }
}

New-Item -ItemType Directory -Force -Path $Dir | Out-Null
$arch = $env:PROCESSOR_ARCHITECTURE
$exeName = if ($arch -eq "ARM64") { "Sysmon64a.exe" } elseif ([Environment]::Is64BitOperatingSystem) { "Sysmon64.exe" } else { "Sysmon.exe" }
$exe = Join-Path $Dir $exeName

if (-not $SysmonZip) {
  foreach ($p in @((Join-Path $env:USERPROFILE "Downloads\Sysmon.zip"), (Join-Path $env:PUBLIC "Downloads\Sysmon.zip"))) {
    if (Test-Path $p) { $SysmonZip = $p; break }
  }
}
if (-not $SysmonZip) {
  Say "Downloading Sysmon from Microsoft..."
  $SysmonZip = Join-Path $env:TEMP "Sysmon.zip"
  [Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12
  try {
    Invoke-WebRequest -UseBasicParsing -Uri "https://download.sysinternals.com/files/Sysmon.zip" -OutFile $SysmonZip
  } catch {
    Say ("Could not download Sysmon: " + $_.Exception.Message) "Red"
    Say "Download Sysmon.zip yourself from https://learn.microsoft.com/sysinternals/downloads/sysmon, put it in your Downloads folder, and run this again."
    exit 2
  }
}
Say ("Using " + $SysmonZip)
$unpack = Join-Path $env:TEMP ("warden-sysmon-" + [guid]::NewGuid().ToString("N"))
Expand-Archive -Path $SysmonZip -DestinationPath $unpack -Force
$found = Get-ChildItem $unpack -Recurse -Filter $exeName | Select-Object -First 1
if (-not $found) { Say "$exeName is not inside $SysmonZip. Is it the real Sysmon.zip from Microsoft?" "Red"; exit 2 }

# Only a program signed by Microsoft gets installed
$sig = Get-AuthenticodeSignature $found.FullName
if ($sig.Status -ne "Valid" -or $sig.SignerCertificate.Subject -notmatch "O=Microsoft Corporation") {
  Say ("Stopped: $exeName is not signed by Microsoft (" + $sig.Status + "). Nothing was installed.") "Red"
  Remove-Item $unpack -Recurse -Force -ErrorAction SilentlyContinue
  exit 3
}
Copy-Item $found.FullName $exe -Force
Copy-Item $Config (Join-Path $Dir "sysmon-warden.xml") -Force
Remove-Item $unpack -Recurse -Force -ErrorAction SilentlyContinue
$cfg = Join-Path $Dir "sysmon-warden.xml"

$svc = Get-SysmonService
if ($svc) {
  Say "Sysmon is already installed; switching it to Warden's settings..."
  $installed = Join-Path $env:windir ($svc.Name + ".exe")     # the installed copy changes its own settings
  if (-not (Test-Path $installed)) { $installed = $exe }
  & $installed -c $cfg | Out-Null
} else {
  Say "Installing Sysmon..."
  & $exe -accepteula -i $cfg | Out-Null
}
if ($LASTEXITCODE -ne 0) { Say ("Sysmon reported an error (code " + $LASTEXITCODE + "). Nothing else was changed.") "Red"; exit 4 }

(Get-FileHash $Config -Algorithm SHA256).Hash | Set-Content -Path $Marker
# Let Warden's health check notice the change now instead of in up to 6 hours
foreach ($t in "Warden - live collector", "Warden - report to team Warden") {
  if (Get-ScheduledTask -TaskName $t -ErrorAction SilentlyContinue) {
    Stop-ScheduledTask -TaskName $t -ErrorAction SilentlyContinue; Start-ScheduledTask -TaskName $t -ErrorAction SilentlyContinue
  }
}
$svc = Get-SysmonService
if ($svc -and $svc.Status -eq "Running") {
  Say "Done. Sysmon is running with Warden's settings. Warden starts reading it within a minute." "Green"
} else {
  Say "Sysmon was installed but is not running yet. Restart the computer, or run: Start-Service $($svc.Name)" "Yellow"
}
