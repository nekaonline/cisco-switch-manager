@echo off
rem ===========================================================
rem  Cisco Switch Manager - Windows launcher
rem
rem  This file is intentionally ASCII-only: Windows CMD does not
rem  render UTF-8 batch files reliably on every version.
rem  All messages and logic live in run.ps1 which handles UTF-8
rem  correctly. This launcher only bootstraps PowerShell.
rem ===========================================================
setlocal
cd /d "%~dp0"

if "%CSM_PORT%"=="" set "CSM_PORT=8080"
if "%CSM_HOST%"=="" set "CSM_HOST=127.0.0.1"

rem ---- locate PowerShell (pwsh 7+ preferred, else Windows PowerShell)
set "PS="
where pwsh >nul 2>&1 && set "PS=pwsh"
if not defined PS (
  where powershell >nul 2>&1 && set "PS=powershell"
)

if defined PS (
  "%PS%" -NoProfile -ExecutionPolicy Bypass -File "%~dp0run.ps1" -Port %CSM_PORT% -BindHost %CSM_HOST% %*
  goto :end
)

rem ======================================================================
rem  Fallback: PowerShell not available - run directly from batch
rem ======================================================================
echo.
echo   Cisco Switch Manager
echo   ====================
echo.

set "PY="
where py >nul 2>&1 && set "PY=py -3"
if not defined PY (
  where python >nul 2>&1 && set "PY=python"
)
if not defined PY (
  echo   [ERROR] Python was not found on this system.
  echo.
  echo   Install Python 3.10 or newer from:
  echo       https://www.python.org/downloads/windows/
  echo   Make sure you tick "Add python.exe to PATH" during setup.
  echo.
  pause
  exit /b 1
)

%PY% -c "import sys; sys.exit(0 if sys.version_info >= (3,10) else 1)" >nul 2>&1
if errorlevel 1 (
  echo   [ERROR] Python is too old. Version 3.10 or newer is required.
  %PY% --version
  pause
  exit /b 1
)

if not exist ".venv\Scripts\python.exe" (
  echo   [1/3] Creating virtual environment ^(first run takes a few minutes^)...
  %PY% -m venv .venv
  if errorlevel 1 (
    echo   [ERROR] Could not create the virtual environment.
    pause
    exit /b 1
  )
) else (
  echo   [1/3] Virtual environment found.
)

set "VPY=.venv\Scripts\python.exe"

"%VPY%" -c "import fastapi, uvicorn, netmiko, passlib, bcrypt, cryptography" >nul 2>&1
if errorlevel 1 (
  echo   [2/3] Installing dependencies ^(internet required^)...
  "%VPY%" -m pip install --upgrade pip --quiet --disable-pip-version-check
  "%VPY%" -m pip install -r requirements.txt --quiet --disable-pip-version-check
  if errorlevel 1 (
    echo.
    echo   [ERROR] Dependency installation failed.
    echo   Behind a proxy? Run this first:
    echo       set HTTPS_PROXY=http://proxy:8080
    echo.
    pause
    exit /b 1
  )
) else (
  echo   [2/3] Dependencies already installed.
)

echo   [3/3] Starting ...
echo.
echo   ------------------------------------------------------
echo     Open:  http://localhost:%CSM_PORT%
echo     Stop:  press Ctrl+C
echo   ------------------------------------------------------
echo.

start "" /b cmd /c "timeout /t 4 >nul & start http://localhost:%CSM_PORT%"
"%VPY%" -m uvicorn app.main:app --host %CSM_HOST% --port %CSM_PORT% --no-server-header

echo.
echo   Stopped.
pause

:end
endlocal
