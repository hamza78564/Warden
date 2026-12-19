@echo off
cd /d "%~dp0"
echo.
echo  Warden - reset a forgotten password
echo  -----------------------------------
set "PY=python"
if exist "%~dp0.venv\Scripts\python.exe" set "PY=%~dp0.venv\Scripts\python.exe"
if exist "%~dp0python\python.exe" set "PY=%~dp0python\python.exe"
set "DB=%~dp0data\warden.db"
if exist "%~dp0installed.flag" set "DB=%LOCALAPPDATA%\Warden\data\warden.db"
set "PYTHONPATH=%~dp0backend"
"%PY%" -m warden.cli --db "%DB%" reset-password
echo.
pause
