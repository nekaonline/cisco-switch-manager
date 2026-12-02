@echo off
rem ===========================================================
rem  Cisco Switch Manager - Windows launcher
rem
rem  ASCII-only on purpose: Windows CMD does not render UTF-8
rem  batch files reliably. All localized text lives in run.ps1
rem  (saved as UTF-8 with BOM so Windows PowerShell 5.1 reads it
rem  correctly).
rem
rem  This window never closes silently: every failure path ends
rem  with an explanation and a pause.
rem ===========================================================
setlocal EnableExtensions
cd /d "%~dp0"

if "%CSM_PORT%"=="" set "CSM_PORT=8080"
if "%CSM_HOST%"=="" set "CSM_HOST=127.0.0.1"
set "LOGFILE=%~dp0data\launcher-error.log"

echo.
echo   Cisco Switch Manager
echo   ====================
echo.

rem ---- sanity: are we in the right folder?
if not exist "%~dp0app\main.py" (
  echo   [ERROR] This file must stay inside the project folder.
  echo   Expected to find: %~dp0app\main.py
  echo.
  echo   If you downloaded a ZIP, extract it completely first,
  echo   then run run.bat from the extracted folder.
  goto :fail
)

rem ---- locate PowerShell (pwsh 7+ preferred, else Windows PowerShell)
set "PS="
where pwsh >nul 2>&1 && set "PS=pwsh"
if not defined PS (
  where powershell >nul 2>&1 && set "PS=powershell"
)

if not defined PS goto :batchmode
if not exist "%~dp0run.ps1" goto :batchmode

echo   Starting via PowerShell ...
echo.
"%PS%" -NoProfile -ExecutionPolicy Bypass -NoLogo -File "%~dp0run.ps1" -Port %CSM_PORT% -BindHost %CSM_HOST%
set "RC=%ERRORLEVEL%"

if "%RC%"=="0" goto :done

echo.
echo   ----------------------------------------------------------
echo   [ERROR] The PowerShell launcher exited with code %RC%.
echo   ----------------------------------------------------------
echo.
echo   Capturing details, please wait ...
if not exist "%~dp0data" mkdir "%~dp0data" >nul 2>&1
"%PS%" -NoProfile -ExecutionPolicy Bypass -NoLogo -Command ^
  "$ErrorActionPreference='Continue'; try { & '%~dp0run.ps1' -Port %CSM_PORT% -BindHost %CSM_HOST% -NoBrowser } catch { $_ | Out-String } " > "%LOGFILE%" 2>&1
echo.
echo   Last lines of the error log:
echo   ----------------------------------------------------------
powershell -NoProfile -Command "Get-Content '%LOGFILE%' -Tail 20" 2>nul
echo   ----------------------------------------------------------
echo   Full log saved to: %LOGFILE%
echo.
echo   Falling back to the built-in launcher ...
echo.

rem ======================================================================
rem  Fallback: run everything from batch (English messages only)
rem ======================================================================
:batchmode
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
  echo.
  echo   IMPORTANT: tick "Add python.exe to PATH" during setup,
  echo   then close this window, open a NEW one and try again.
  goto :fail
)

%PY% -c "import sys; sys.exit(0 if sys.version_info >= (3,10) else 1)" >nul 2>&1
if errorlevel 1 (
  echo   [ERROR] Python is too old. Version 3.10 or newer is required.
  echo   Installed version:
  %PY% --version
  goto :fail
)

for /f "delims=" %%v in ('%PY% --version 2^>^&1') do echo   [1/3] %%v

if not exist ".venv\Scripts\python.exe" (
  echo   [2/3] Creating virtual environment ^(first run takes a few minutes^)...
  %PY% -m venv .venv
  if errorlevel 1 (
    echo   [ERROR] Could not create the virtual environment.
    echo   Try running:  %PY% -m venv .venv
    goto :fail
  )
) else (
  echo   [2/3] Virtual environment found.
)

set "VPY=%~dp0.venv\Scripts\python.exe"
if not exist "%VPY%" (
  echo   [ERROR] Virtual environment looks broken.
  echo   Delete the .venv folder and run this file again.
  goto :fail
)

"%VPY%" -c "import fastapi, uvicorn, netmiko, passlib, bcrypt, cryptography" >nul 2>&1
if errorlevel 1 (
  echo   [3/3] Installing dependencies ^(internet required^)...
  "%VPY%" -m pip install --upgrade pip --quiet --disable-pip-version-check
  "%VPY%" -m pip install -r requirements.txt --disable-pip-version-check
  if errorlevel 1 (
    echo.
    echo   [ERROR] Dependency installation failed.
    echo   Behind a corporate proxy? Run these first:
    echo       set HTTP_PROXY=http://proxy:8080
    echo       set HTTPS_PROXY=http://proxy:8080
    goto :fail
  )
) else (
  echo   [3/3] Dependencies already installed.
)

echo.
echo   ------------------------------------------------------
echo     Open:  http://localhost:%CSM_PORT%
echo     Stop:  press Ctrl+C
echo   ------------------------------------------------------
echo.

start "" /b cmd /c "timeout /t 4 >nul & start http://localhost:%CSM_PORT%"
"%VPY%" -m uvicorn app.main:app --host %CSM_HOST% --port %CSM_PORT% --no-server-header
set "RC=%ERRORLEVEL%"

if not "%RC%"=="0" (
  echo.
  echo   [ERROR] The server exited with code %RC%.
  echo   If the port is already in use, try:  set CSM_PORT=9000 ^&^& run.bat
  goto :fail
)

:done
echo.
echo   Stopped.
echo.
pause
endlocal
exit /b 0

:fail
echo.
echo   ==========================================================
echo    Startup failed. The window stays open so you can read
echo    the message above.
echo.
echo    Need help? Run  diagnose.bat  and send us its output.
echo   ==========================================================
echo.
pause
endlocal
exit /b 1
