<#
.SYNOPSIS
  Builds Warden-Setup-<version>.exe: one file that installs Warden with its own Python, no setup needed.

.DESCRIPTION
  Run on Windows, from anywhere:
    powershell -ExecutionPolicy Bypass -File tools\Build-Installer.ps1

  It needs internet once (Python and packages are downloaded into build\cache) and Inno Setup 6
  (free: winget install JRSoftware.InnoSetup). The result is in the dist folder.

  For automatic updates, add where releases will be published (see docs\INSTALLER_AR.md):
    -UpdateFeed   https://github.com/<you>/warden-releases/releases/latest/download/latest.json
    -DownloadBase https://github.com/<you>/warden-releases/releases/download/v{version}
    -SigningKey   $HOME\.warden\release-signing-key.pem     (made once with tools\release\make_signing_key.py)
#>
param(
  [string]$PythonVersion = "",
  [string]$UpdateFeed = "",
  [string]$DownloadBase = "",
  [string]$SigningKey = "",
  [string]$Notes = ""
)
$ErrorActionPreference = "Stop"
$ProgressPreference = "SilentlyContinue"     # Invoke-WebRequest is much faster without the progress bar
$root = Split-Path -Parent (Split-Path -Parent $MyInvocation.MyCommand.Path)
$build = Join-Path $root "build"
$stage = Join-Path $build "Warden"
$cache = Join-Path $build "cache"
$dist = Join-Path $root "dist"
function Step([string]$m) { Write-Host ""; Write-Host "== $m" -ForegroundColor Cyan }
function Check([string]$what) { if ($LASTEXITCODE -ne 0) { throw "$what failed (exit code $LASTEXITCODE)." } }

$version = (Select-String -Path (Join-Path $root "backend\warden\__init__.py") -Pattern '__version__ = "(.+)"').Matches[0].Groups[1].Value
Write-Host "Building Warden $version" -ForegroundColor Green

# ---- 1. which Python to bundle ---------------------------------------------------------------------------
if (-not $PythonVersion) {
  try { $PythonVersion = (& python -c "import platform; print(platform.python_version())") } catch { $PythonVersion = "" }
  if (-not $PythonVersion) { throw "Python was not found. Pass -PythonVersion 3.14.0 (any version python.org offers as an 'embeddable package')." }
  $PythonVersion = $PythonVersion.Trim()
}
if ($PythonVersion -notmatch '^\d+\.\d+\.\d+$') { throw "Use a plain Python version like 3.14.0 (got '$PythonVersion')." }
$short = ($PythonVersion.Split('.')[0..1] -join '')

# ---- 2. stage Warden's files ---------------------------------------------------------------------------------
Step "Copying Warden"
Remove-Item -Recurse -Force $stage -ErrorAction SilentlyContinue
New-Item -ItemType Directory -Force -Path $stage, $cache, $dist | Out-Null
if (-not (Test-Path (Join-Path $root "frontend\dist\index.html"))) { throw "frontend\dist is missing." }
foreach ($i in "backend", "collectors", "docs", "sample_data", "Install-Warden.ps1", "Run-Warden-Server.ps1", "Run-Warden-Hidden.vbs",
               "Reset-Password.bat", "Stop-Warden.ps1", "README.md", "requirements.txt") {
  Copy-Item (Join-Path $root $i) $stage -Recurse -Force
}
New-Item -ItemType Directory -Force -Path (Join-Path $stage "frontend") | Out-Null
Copy-Item (Join-Path $root "frontend\dist") (Join-Path $stage "frontend\dist") -Recurse -Force
Remove-Item -Recurse -Force (Join-Path $stage "backend\tests") -ErrorAction SilentlyContinue
Get-ChildItem $stage -Recurse -Directory -Filter "__pycache__" | Remove-Item -Recurse -Force
Set-Content (Join-Path $stage "installed.flag") "Installed with Warden-Setup.exe. Data lives in %LOCALAPPDATA%\Warden\data."

# ---- 3. Python, without installing it on the computer ----------------------------------------------------
Step "Adding Python $PythonVersion"
$zip = Join-Path $cache "python-$PythonVersion-embed-amd64.zip"
if (-not (Test-Path $zip)) {
  Invoke-WebRequest "https://www.python.org/ftp/python/$PythonVersion/python-$PythonVersion-embed-amd64.zip" -OutFile $zip -UseBasicParsing
}
Write-Host ("Python package SHA-256: " + (Get-FileHash $zip -Algorithm SHA256).Hash)
Expand-Archive $zip -DestinationPath (Join-Path $stage "python") -Force
$pth = Get-ChildItem (Join-Path $stage "python") -Filter "python*._pth" | Select-Object -First 1
if (-not $pth) { throw "The Python package has no ._pth file; is this an embeddable package?" }
# what Python may import: its own library, installed packages, and Warden itself
Set-Content $pth.FullName @("python$short.zip", ".", "Lib\site-packages", "..\backend", "import site") -Encoding ascii
$py = Join-Path $stage "python\python.exe"

# ---- 4. Warden's packages ---------------------------------------------------------------------------------------
Step "Adding packages (this takes a few minutes the first time)"
$getpip = Join-Path $cache "get-pip.py"
if (-not (Test-Path $getpip)) { Invoke-WebRequest "https://bootstrap.pypa.io/get-pip.py" -OutFile $getpip -UseBasicParsing }
& $py $getpip --no-warn-script-location --disable-pip-version-check --quiet; Check "Installing pip"
$req = Join-Path $build "requirements-app.txt"
Get-Content (Join-Path $root "requirements.txt") | Where-Object { $_ -notmatch '^\s*pytest' } | Set-Content $req
& $py -m pip install --no-warn-script-location --disable-pip-version-check --quiet -r $req; Check "Installing packages"
& $py -c "import fastapi, uvicorn, numpy, sklearn, reportlab, cryptography; import warden.gateway, warden.updates; print('packages OK')"
Check "Checking packages"
& $py -m compileall -q (Join-Path $stage "backend") (Join-Path $stage "python\Lib\site-packages") | Out-Null   # faster first start

# ---- 5. automatic updates --------------------------------------------------------------------------------------
Step "Automatic updates"
$pubFile = Join-Path $root "installer\release-public-key.txt"
if ($UpdateFeed -and (Test-Path $pubFile)) {
  if (-not $UpdateFeed.StartsWith("https://")) { throw "-UpdateFeed must start with https://" }
  $cfg = [ordered]@{ feed = $UpdateFeed; public_key = (Get-Content $pubFile -Raw).Trim() }
  [IO.File]::WriteAllText((Join-Path $stage "update.json"), (ConvertTo-Json $cfg), (New-Object Text.UTF8Encoding $false))
  Write-Host "On: this build checks $UpdateFeed"
} else {
  Write-Host "Off in this build (needs -UpdateFeed and installer\release-public-key.txt)." -ForegroundColor Yellow
}

# ---- 6. the installer ------------------------------------------------------------------------------------------
Step "Making the installer"
$iscc = @("${env:ProgramFiles(x86)}\Inno Setup 6\ISCC.exe", "$env:ProgramFiles\Inno Setup 6\ISCC.exe",
          "$env:LOCALAPPDATA\Programs\Inno Setup 6\ISCC.exe") | Where-Object { Test-Path $_ } | Select-Object -First 1
if (-not $iscc) {
  Write-Host "Inno Setup 6 is needed. Install it with:  winget install JRSoftware.InnoSetup" -ForegroundColor Yellow
  Write-Host "(or from https://jrsoftware.org/isdl.php), then run this script again. Everything so far is kept in build\." -ForegroundColor Yellow
  exit 1
}
& $iscc /Q "/DAppVersion=$version" "/DSourceDir=$stage" "/DOutputDir=$dist" (Join-Path $root "installer\Warden.iss"); Check "Inno Setup"
$exe = Join-Path $dist "Warden-Setup-$version.exe"
Write-Host ("Installer: $exe  (" + [math]::Round((Get-Item $exe).Length / 1MB) + " MB)") -ForegroundColor Green

# ---- 7. the signed release file (only when publishing) ---------------------------------------------------
if ($SigningKey -and $DownloadBase) {
  Step "Signing the release"
  $url = ($DownloadBase -replace '\{version\}', $version).TrimEnd('/') + "/Warden-Setup-$version.exe"
  & $py (Join-Path $root "tools\release\sign_release.py") --installer $exe --version $version --url $url `
        --key $SigningKey --notes $Notes --out (Join-Path $dist "latest.json"); Check "Signing"
  Write-Host "Upload BOTH files from dist\ to a release named v$version : Warden-Setup-$version.exe and latest.json" -ForegroundColor Green
}
Write-Host ""
Write-Host "Done. Test it in Windows Sandbox or a Windows virtual machine before giving it to anyone." -ForegroundColor Green
