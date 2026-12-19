@echo off
rem Double-click: runs the safe attack drill against your own Warden.
net session >nul 2>&1
if %errorlevel% neq 0 (
  powershell -NoProfile -Command "Start-Process -FilePath '%~f0' -Verb RunAs"
  exit /b
)
powershell -NoProfile -ExecutionPolicy Bypass -File "%~dp0Test-Warden-Attacks.ps1"
echo.
pause
