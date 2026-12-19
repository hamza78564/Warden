<#
.SYNOPSIS
  Safe attack drill: creates REAL Windows events that look like an attack, then checks what Warden did.

.DESCRIPTION
  Scenario A (harmless): one wrong password, then a correct sign-in.   -> Warden should stay quiet.
  Scenario B (attack):   wrong passwords, a sign-in, a new administrator,
                         a program set to start from Users\Public, and an encoded PowerShell command.
                                                                        -> Warden should raise an urgent incident.
  Everything is removed at the end (test accounts, test service). Nothing is installed or started.
  Your own account and your Security log are never touched.

  Run as Administrator, with Warden and the live collector running (Install-Warden.bat).
#>
param(
  [string]$WardenUrl = "http://127.0.0.1:8000",
  [int]$Attempts = 8,
  [int]$WaitSeconds = 150,
  [switch]$Yes
)
$ErrorActionPreference = "Stop"

function Test-Admin {
  $id = [Security.Principal.WindowsIdentity]::GetCurrent()
  return ([Security.Principal.WindowsPrincipal]$id).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
}
if (-not (Test-Admin)) { Write-Host "Please run this as Administrator (use Test-Warden-Attacks.bat)." -ForegroundColor Yellow; exit 1 }

$UserBenign = "warden_ok"
$UserAttack = "warden_test"
$SvcName = "WardenTestSvc"

Write-Host ""
Write-Host "WARDEN ATTACK DRILL" -ForegroundColor Cyan
Write-Host "This will, for about a minute:"
Write-Host "  - create two temporary local accounts ($UserBenign, $UserAttack) and sign in to them with wrong/right passwords"
Write-Host "  - make $UserAttack an administrator for a few seconds"
Write-Host "  - register (never start) a fake service named $SvcName"
Write-Host "  - run one harmless encoded PowerShell command"
Write-Host "Then it deletes all of it. It does not touch your own account or your Security log."
if (-not $Yes) {
  $a = Read-Host "Type YES to start"
  if ($a -ne "YES") { Write-Host "Cancelled."; exit 0 }
}

# --- is Warden up, is the collector live, what is the baseline? ---------------------------
$ApiKey = ""
$keyFile = Join-Path $env:ProgramData "Warden\collector.key"
if (Test-Path $keyFile) { $ApiKey = (Get-Content $keyFile -Raw).Trim() }
if (-not $ApiKey) { Write-Host "No collector key found. Run Install-Warden.bat first." -ForegroundColor Red; exit 1 }
$Auth = @{ "X-API-Key" = $ApiKey }
try { $health = Invoke-RestMethod -Uri "$WardenUrl/healthz" -TimeoutSec 5 }
catch { Write-Host "Warden is not answering at $WardenUrl. Start it first (Install-Warden.bat)." -ForegroundColor Red; exit 1 }
$sys = Invoke-RestMethod -Uri "$WardenUrl/api/v1/system" -Headers $Auth -TimeoutSec 5
$live = $false
foreach ($c in @($sys.collectors)) {
  if ($c.host -eq $env:COMPUTERNAME -and (([datetime]::UtcNow - ([datetime]$c.last_seen).ToUniversalTime()).TotalSeconds -lt 90)) { $live = $true }
}
if (-not $live) {
  Write-Host "The live collector is not reporting. Run Install-Warden.bat first, then try again." -ForegroundColor Red
  exit 1
}
# --- helpers --------------------------------------------------------------------------------
Add-Type -TypeDefinition @"
using System;
using System.Runtime.InteropServices;
public class WardenLogon {
  [DllImport("advapi32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
  public static extern bool LogonUser(string user, string domain, string password, int logonType, int provider, out IntPtr token);
  [DllImport("kernel32.dll")] public static extern bool CloseHandle(IntPtr handle);
}
"@
function Try-Logon([string]$user, [string]$password) {
  $tok = [IntPtr]::Zero
  $ok = [WardenLogon]::LogonUser($user, ".", $password, 3, 0, [ref]$tok)
  if ($ok) { [void][WardenLogon]::CloseHandle($tok) }
  return $ok
}
function Get-Incidents {
  # Windows PowerShell 5.1 hands a JSON list back as ONE object; this makes it a normal list.
  # read the bytes ourselves as UTF-8 (Windows PowerShell 5.1 would guess Latin-1 and garble quotes)
  $resp = Invoke-WebRequest -UseBasicParsing -Uri "$WardenUrl/api/v1/incidents" -Headers $Auth -TimeoutSec 10
  $text = [Text.Encoding]::UTF8.GetString($resp.RawContentStream.ToArray())
  $r = ConvertFrom-Json -InputObject $text
  return @($r)
}
$Rank = @{ critical = 5; high = 4; medium = 3; low = 2; false_positive = 1 }
function Best([object[]]$list) {
  if (-not $list -or $list.Count -eq 0) { return $null }
  return ($list | Sort-Object { $Rank[[string]$_.severity] } -Descending | Select-Object -First 1)
}
function Quiet([scriptblock]$b) {
  $old = $ErrorActionPreference; $ErrorActionPreference = "Continue"
  try { & $b 2>&1 | Out-Null } finally { $ErrorActionPreference = $old }
}
function New-Pass { return ([guid]::NewGuid().ToString("N").Substring(0, 12) + "Aa1!x") }

$before = @(Get-Incidents)
$beforeIds = @($before | ForEach-Object { $_.id })
$openBefore = @($before | Where-Object { $_.status -eq "open" }).Count
Write-Host ("Baseline: Warden currently shows " + $openBefore + " incident(s) needing a decision.")

# Windows may lock an account after a few wrong passwords; stay below that.
$threshold = 0
$old = $ErrorActionPreference; $ErrorActionPreference = "Continue"
$na = (& net accounts 2>&1 | Out-String)
$ErrorActionPreference = $old
if ($na -match "(?im)^[^\r\n]*threshold[^\r\n]*?(\d+)\s*$") { $threshold = [int]$Matches[1] }
if ($threshold -gt 0 -and $Attempts -ge $threshold) {
  $Attempts = [Math]::Max(2, $threshold - 1)
  Write-Host ("Windows locks accounts after " + $threshold + " wrong passwords, so the drill will use " + $Attempts + " wrong passwords.") -ForegroundColor Yellow
  if ($Attempts -lt 5) { Write-Host "That is too few to look like password guessing, so the attack may be judged milder than a real one." -ForegroundColor Yellow }
}

$pwOk = New-Pass
$pwAtk = New-Pass
$tStart = (Get-Date).ToUniversalTime()
$done = @()

try {
  # ---- Scenario A: harmless typo ------------------------------------------------------
  Write-Host ""; Write-Host "Scenario A (harmless): one typo, then correct sign-in" -ForegroundColor Cyan
  Quiet { net user $UserBenign $pwOk /add }
  [void](Try-Logon $UserBenign "wrong-password-1")
  Start-Sleep -Seconds 1
  $okA = Try-Logon $UserBenign $pwOk
  Write-Host ("  correct sign-in worked: " + $okA)
  $done += "A"

  # ---- Scenario B: attack chain ---------------------------------------------------------
  Write-Host ""; Write-Host "Scenario B (attack): guessing, sign-in, new administrator, odd service, encoded command" -ForegroundColor Cyan
  Quiet { net user $UserAttack $pwAtk /add }
  for ($i = 1; $i -le $Attempts; $i++) { [void](Try-Logon $UserAttack ("guess-" + $i)); Start-Sleep -Milliseconds 400 }
  Write-Host ("  " + $Attempts + " wrong passwords sent")
  $okB = Try-Logon $UserAttack $pwAtk
  Write-Host ("  correct sign-in worked: " + $okB)
  Quiet { net localgroup Administrators $UserAttack /add }
  Write-Host "  made $UserAttack an administrator"
  Quiet { sc.exe create $SvcName binPath= "C:\Users\Public\WardenTest\updater.exe" start= demand }
  Write-Host "  registered fake service (not started)"
  $enc = [Convert]::ToBase64String([Text.Encoding]::Unicode.GetBytes("Write-Output 'warden drill - harmless'"))
  Quiet { powershell.exe -NoProfile -EncodedCommand $enc }
  Write-Host "  ran one encoded PowerShell command"
  $done += "B"
}
finally {
  Write-Host ""; Write-Host "Cleaning up ..." -ForegroundColor Cyan
  Quiet { net localgroup Administrators $UserAttack /delete }
  Quiet { net user $UserAttack /delete }
  Quiet { net user $UserBenign /delete }
  Quiet { sc.exe delete $SvcName }
  Write-Host "  test accounts and test service removed" -ForegroundColor Green
}
$tEnd = (Get-Date)

# --- wait for Warden --------------------------------------------------------------------------
Write-Host ""
Write-Host ("Waiting for Warden (up to " + $WaitSeconds + " s) ...") -ForegroundColor Cyan
$attackInc = $null
$benignInc = $null
$sw = [Diagnostics.Stopwatch]::StartNew()
$seenAt = $null
$settledAt = $null
while ($sw.Elapsed.TotalSeconds -lt $WaitSeconds) {
  try { $now = @(Get-Incidents) } catch { Start-Sleep -Seconds 2; continue }
  $fresh = @($now | Where-Object { ([datetime]$_.updated_at).ToUniversalTime() -ge $tStart.AddSeconds(-2) })
  $a = Best @($fresh | Where-Object { ($_.title + " " + $_.summary) -match $UserAttack })
  $b = Best @($fresh | Where-Object { $_.title -match $UserBenign -and (-not $a -or $_.id -ne $a.id) })
  if ($a) { $attackInc = $a; if (-not $seenAt) { $seenAt = $sw.Elapsed.TotalSeconds } }
  if ($b) { $benignInc = $b }
  # the story can still grow while the collector delivers the last events: once it is critical, give it a moment to settle
  if ($attackInc -and $attackInc.severity -eq "critical") {
    if (-not $settledAt) { $settledAt = $sw.Elapsed.TotalSeconds }
    if (($sw.Elapsed.TotalSeconds - $settledAt) -ge 12) { break }
  }
  Start-Sleep -Seconds 2
}
$latency = [Math]::Round([double]$seenAt, 0)

# --- report -------------------------------------------------------------------------------------
Write-Host ""
Write-Host "================ RESULT ================" -ForegroundColor Cyan
$pass = 0; $total = 2

Write-Host ""
Write-Host "A. Harmless typo (should NOT bother you)"
if ($benignInc -and ($benignInc.status -eq "auto_closed" -or $benignInc.severity -eq "low")) {
  Write-Host ("   PASS - Warden closed it by itself: " + $benignInc.title) -ForegroundColor Green; $pass++
} elseif ($benignInc) {
  Write-Host ("   FALSE ALARM - Warden raised: " + $benignInc.title + " [" + $benignInc.severity + "]") -ForegroundColor Red
} else {
  Write-Host "   PASS - Warden did not raise anything." -ForegroundColor Green; $pass++
}

Write-Host ""
Write-Host "B. Attack chain (SHOULD be urgent)"
if ($attackInc -and $attackInc.severity -in @("critical", "high")) {
  Write-Host ("   PASS - " + ([string]$attackInc.severity).ToUpper() + ": " + $attackInc.title) -ForegroundColor Green
  Write-Host ("   " + $attackInc.summary)
  $pass++
} elseif ($attackInc) {
  Write-Host ("   TOO WEAK - Warden saw it but called it " + $attackInc.severity + ": " + $attackInc.title) -ForegroundColor Red
  Write-Host ("   " + $attackInc.summary)
} else {
  Write-Host "   MISSED - Warden did not report the attack within the time limit." -ForegroundColor Red
  Write-Host "   Check: is the live collector running? (Settings page shows 'watching live')"
}

Write-Host ""
if ($attackInc) {
  if ($latency -le 3) { Write-Host "Speed: Warden had already caught it by the time the drill finished (the live collector sends every 10 seconds)." }
  else { Write-Host ("Speed: the attack showed up in Warden about " + $latency + " seconds after the last step.") }
  Write-Host ("If Telegram is set up, check your phone: the message should arrive about now (" + (Get-Date).ToString("HH:mm:ss") + ").")
}
Write-Host ("Score: " + $pass + " / " + $total) -ForegroundColor $(if ($pass -eq $total) { "Green" } else { "Yellow" })
Write-Host "Open $WardenUrl to see the incidents. You can delete the drill incidents there (trash icon)."
exit 0
