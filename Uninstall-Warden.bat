@echo off
rem Double-click: stops Warden from starting by itself. Your data is kept.
net session >nul 2>&1
if %errorlevel% neq 0 (
  powershell -NoProfile -Command "Start-Process -FilePath '%~f0' -Verb RunAs"
  exit /b
)
powershell -NoProfile -ExecutionPolicy Bypass -File "%~dp0Install-Warden.ps1" -Uninstall
echo.
pause
