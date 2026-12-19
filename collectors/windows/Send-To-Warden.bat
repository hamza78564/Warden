@echo off
rem Double-click: asks for admin rights, turns on the needed audit settings,
rem and sends the last 24 hours of security events to Warden on this computer.
powershell -NoProfile -ExecutionPolicy Bypass -Command "Start-Process powershell -Verb RunAs -ArgumentList '-NoProfile -ExecutionPolicy Bypass -NoExit -File \"%~dp0Collect-WindowsEvents.ps1\" -EnableAuditing'"
