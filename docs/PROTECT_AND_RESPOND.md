# Protect and respond (0.8.0)

Warden does not build its own antivirus engine. It switches on and watches Microsoft Defender's own extra
protections, and it can do a fixed set of response steps itself when the owner presses "Do it for me".

## Defender's extra protections (Health → "Extra attack and ransomware protection")

* "Turn on Defender's extra protections" switches on Microsoft's three standard-protection attack surface
  reduction (ASR) rules (vulnerable signed drivers, credential theft from LSASS, WMI persistence) in block mode,
  puts 14 more ASR rules and Controlled Folder Access in audit (test) mode, and turns on PUA protection and
  network protection. Rules someone already switched on are never weakened.
* Defender logs what test mode would have stopped (events 1122 and 1124). Warden counts them per computer for
  7 days. "Switch the tested protections on" switches on only the rules that would not have stopped anything.
* Blocks (1121, 1123, 1126) become one calm incident: "Defender stopped something risky", with "Stop it and
  have Defender check it" and "Let this program work" (an ASR-only and folder-access exclusion).
* Someone switching a protection off (Defender event 5007 going from on/test to off) is a high incident, and the
  health check turns bad if Warden had switched the protections on.
* Only works when Defender is the active antivirus; otherwise the check is shown as optional.

## Do it for me (incident steps)

The collector on the computer does the step; the server only names the step and its one checked parameter.
Steps: cut the computer off the network (firewall block rules that keep Warden reachable, undone automatically
if Warden can no longer be reached; "Reconnect" undoes it), full Defender scan, stop a program and have Defender
check its file, let a program work, remove a Defender exclusion, delete a scheduled task, take admin rights
away, turn an account off, switch Defender's real-time protection or extra protections back on. Programs in
C:\Windows, Warden and Python are refused. Every request and result is in the activity log.

## Detection fixes in this version

* Sysmon program-start events (ID 1) were never judged (they looped back into the Sysmon path). Fixed; when
  Windows (4688) records the same start, it counts once.
* Command rules missed commands whose program path was in quotes ("C:\...\netsh.exe" advfirewall ...). Fixed.
* New rule (from Sigma's "Suspicious Program Location Whitelisted In Firewall Via Netsh.EXE").
* Replay: 74 of 115 attack recordings caught with Sysmon (was 72), 50 without (was 49).
