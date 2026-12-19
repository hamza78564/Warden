<#
.SYNOPSIS
  One-step setup for a normal computer: installs what Warden needs, then makes it run by itself.
  Double-click Setup-Warden.bat instead of running this by hand.
#>
$ErrorActionPreference = "Stop"
$root = Split-Path -Parent $MyInvocation.MyCommand.Path
Set-Location $root

function Write-Step([string]$n, [string]$text) { Write-Host ""; Write-Host ("[" + $n + "] " + $text) -ForegroundColor Cyan }

function Test-Py([string]$exe) {
  $old = $ErrorActionPreference; $ErrorActionPreference = "Continue"
  try {
    $v = & $exe -c "import sys; print(sys.version_info[0]*100+sys.version_info[1])" 2>$null
    return ([int]$v -ge 310)
  } catch { return $false } finally { $ErrorActionPreference = $old }
}
function Find-Python {
  $list = @()
  $cmd = Get-Command python -ErrorAction SilentlyContinue
  if ($cmd -and ($cmd.Source -notmatch "WindowsApps")) { $list += $cmd.Source }
  foreach ($d in @("$env:ProgramFiles\Python312", "$env:ProgramFiles\Python313", "$env:LOCALAPPDATA\Programs\Python\Python312",
                   "$env:LOCALAPPDATA\Programs\Python\Python313", "$env:LOCALAPPDATA\Programs\Python\Python311")) {
    $e = Join-Path $d "python.exe"
    if (Test-Path $e) { $list += $e }
  }
  foreach ($e in $list) { if (Test-Py $e) { return $e } }
  return $null
}

Write-Host "Warden setup" -ForegroundColor Green
Write-Host "This takes a few minutes the first time. Please keep this window open."

# 1. Python
Write-Step "1/4" "Looking for Python"
$py = Find-Python
if (-not $py) {
  Write-Host "Python 3.10 or newer was not found. Installing Python 3.12 ..."
  $winget = Get-Command winget -ErrorAction SilentlyContinue
  if (-not $winget) {
    Write-Host "Windows' installer tool (winget) is not available on this computer." -ForegroundColor Red
    Write-Host "Install Python from https://www.python.org/downloads/ (tick 'Add python.exe to PATH'), then run Setup-Warden.bat again."
    exit 1
  }
  $ErrorActionPreference = "Continue"
  & winget install --id Python.Python.3.12 -e --silent --accept-package-agreements --accept-source-agreements
  $ErrorActionPreference = "Stop"
  $py = Find-Python
  if (-not $py) {
    Write-Host "Python was installed but could not be found yet. Close this window and run Setup-Warden.bat once more." -ForegroundColor Yellow
    exit 1
  }
}
Write-Host ("Using Python: " + $py) -ForegroundColor Green

# 2. isolated environment (does not touch anything else on this computer)
Write-Step "2/4" "Preparing Warden's own environment"
$venv = Join-Path $root ".venv"
$venvPy = Join-Path $venv "Scripts\python.exe"
if (-not (Test-Path $venvPy)) {
  & $py -m venv $venv
  if ($LASTEXITCODE -ne 0) { Write-Host "Could not create the environment." -ForegroundColor Red; exit 1 }
}

# 3. packages
Write-Step "3/4" "Installing Warden's packages (needs internet, about 1-3 minutes)"
$ErrorActionPreference = "Continue"
& $venvPy -m pip install --disable-pip-version-check --upgrade pip 2>&1 | Out-Null
& $venvPy -m pip install --disable-pip-version-check -r (Join-Path $root "requirements.txt")
$pipOk = ($LASTEXITCODE -eq 0)
$ErrorActionPreference = "Stop"
if (-not $pipOk) {
  Write-Host "Installing the packages failed. Check the internet connection and run Setup-Warden.bat again." -ForegroundColor Red
  exit 1
}

# 4. run by itself + live collector
Write-Step "4/4" "Making Warden start by itself and watch this computer"
$global:LASTEXITCODE = 0
& (Join-Path $root "Install-Warden.ps1")
if ($LASTEXITCODE -ne 0) { Write-Host "Setup stopped. See the message above." -ForegroundColor Red; exit $LASTEXITCODE }

Start-Process "http://127.0.0.1:8000"
Write-Host ""
Write-Host "Done. Warden is open in your browser." -ForegroundColor Green
