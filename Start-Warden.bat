@echo off
rem Double-click to start Warden on http://127.0.0.1:8000
cd /d "%~dp0"
set PYTHONPATH=%~dp0backend
set WARDEN_DEV_MODE=

rem If an older Warden (python) is still using port 8000, stop it first.
for /f "tokens=5" %%p in ('netstat -ano ^| findstr /r /c:"127.0.0.1:8000 .*LISTENING"') do (
  tasklist /fi "PID eq %%p" | findstr /i "python uvicorn" >/dev/null && (
    echo Stopping the older Warden that is still running ^(PID %%p^)...
    taskkill /PID %%p /F >nul
    timeout /t 2 /nobreak >nul
  ) || (
    echo Port 8000 is used by another program ^(PID %%p^), not Warden. Close it and try again.
    pause
    exit /b 1
  )
)

echo Starting Warden... open http://127.0.0.1:8000 in your browser. Close this window to stop it.
python -m uvicorn warden.api:app --app-dir backend --host 127.0.0.1 --port 8000
echo.
echo Warden stopped. If you see an error above, send a screenshot.
pause
