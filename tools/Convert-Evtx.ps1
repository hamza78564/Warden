<#
  Turns a folder of Windows event log files (.evtx) into the format Warden's replay test reads
  (tools/replay_datasets.py), so public attack recordings can be checked against Warden.
  Example:
    powershell -ExecutionPolicy Bypass -File .\tools\Convert-Evtx.ps1 -Source "$HOME\Downloads\EVTX-ATTACK-SAMPLES-master" -Dest "C:\My_Projects\SOC\evtx-json"
  Reads the files only; nothing is run or changed on this computer.
  Each event is written base64-encoded (.b64l): the recordings hold real attack commands as text, and Defender
  would otherwise quarantine the converted files (they are only text, but they match its patterns).
#>
param([Parameter(Mandatory)][string]$Source, [Parameter(Mandatory)][string]$Dest)
$ErrorActionPreference = "Stop"
$Source = (Resolve-Path $Source).Path.TrimEnd("\")
$work = $Dest
New-Item -ItemType Directory -Force $work | Out-Null
$files = @(Get-ChildItem -LiteralPath $Source -Recurse -Filter *.evtx)
$i = 0; $ok = 0
foreach ($file in $files) {
  $i++
  Write-Progress -Activity "Converting event logs" -Status $file.Name -PercentComplete (100 * $i / [Math]::Max(1, $files.Count))
  $rel = $file.FullName.Substring($Source.Length).TrimStart("\")
  $out = Join-Path $work ($rel -replace '\.evtx$', '.b64l')
  New-Item -ItemType Directory -Force (Split-Path $out) | Out-Null
  $sw = New-Object IO.StreamWriter($out, $false, (New-Object Text.UTF8Encoding($false)))
  try {
    foreach ($e in @(Get-WinEvent -Path $file.FullName -Oldest -ErrorAction Stop)) {
      $x = [xml]$e.ToXml()
      $d = [ordered]@{ Channel = [string]$e.LogName; EventID = [int]$e.Id; Hostname = [string]$e.MachineName
                       TimeCreated = $e.TimeCreated.ToUniversalTime().ToString("o"); Level = [int]$e.Level }
      if ($x.Event.EventData) { foreach ($n in @($x.Event.EventData.Data)) { if ($n -and $n.Name) { $d[[string]$n.Name] = [string]$n.InnerText } } }
      if ($x.Event.UserData) { foreach ($n in @($x.Event.UserData.FirstChild.ChildNodes)) { if ($n.LocalName) { $d[[string]$n.LocalName] = [string]$n.InnerText } } }
      $sw.WriteLine([Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes((ConvertTo-Json -Compress $d))))
    }
    $ok++
  } catch { Write-Warning ("Skipped " + $rel + ": " + $_.Exception.Message) } finally { $sw.Close() }
}
Write-Host ("Converted " + $ok + " of " + $files.Count + " files into " + $Dest) -ForegroundColor Green
