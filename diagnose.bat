@echo off
rem ===========================================================
rem  Cisco Switch Manager - Windows diagnostic tool
rem  Collects everything needed to troubleshoot a failed start.
rem  ASCII-only, never closes without pausing.
rem ===========================================================
setlocal EnableExtensions
cd /d "%~dp0"
set "REPORT=%~dp0diagnose-report.txt"

echo. > "%REPORT%"
call :log "=========================================================="
call :log " Cisco Switch Manager - diagnostic report"
call :log "=========================================================="
call :log ""

call :log "[Date]"
call :logcmd "date /t"
call :logcmd "time /t"
call :log ""

call :log "[Windows]"
call :logcmd "ver"
for /f "tokens=2 delims==" %%i in ('wmic os get Caption /value 2^>nul ^| find "="') do call :log "  %%i"
call :log ""

call :log "[Project folder]"
call :log "  %~dp0"
if exist "%~dp0app\main.py"      (call :log "  app\main.py        : OK") else (call :log "  app\main.py        : MISSING  <-- extract the ZIP fully")
if exist "%~dp0requirements.txt" (call :log "  requirements.txt   : OK") else (call :log "  requirements.txt   : MISSING")
if exist "%~dp0run.ps1"          (call :log "  run.ps1            : OK") else (call :log "  run.ps1            : MISSING")
if exist "%~dp0.venv\Scripts\python.exe" (call :log "  .venv              : OK") else (call :log "  .venv              : not created yet")
call :log ""

call :log "[run.ps1 encoding]"
powershell -NoProfile -Command ^
  "$p='%~dp0run.ps1'; if (Test-Path $p) { $b=[System.IO.File]::ReadAllBytes($p); $bom = ($b.Length -ge 3 -and $b[0] -eq 0xEF -and $b[1] -eq 0xBB -and $b[2] -eq 0xBF); Write-Output ('  UTF-8 BOM present : ' + $bom); if (-not $bom) { Write-Output '  >> PowerShell 5.1 will MISREAD this file. Re-download the project.' } }" >> "%REPORT%" 2>&1
call :log ""

call :log "[Python]"
where py >nul 2>&1 && (call :log "  py launcher        : found" ^& call :logcmd "py -3 --version") || call :log "  py launcher        : not found"
where python >nul 2>&1 && (call :log "  python             : found" ^& call :logcmd "python --version" ^& call :logcmd "where python") || call :log "  python             : NOT FOUND  <-- install Python and tick 'Add to PATH'"
call :log ""

call :log "[PowerShell]"
where pwsh >nul 2>&1 && (call :log "  pwsh (7+)          : found") || call :log "  pwsh (7+)          : not installed (fine)"
where powershell >nul 2>&1 && (call :log "  powershell (5.1)   : found") || call :log "  powershell (5.1)   : NOT FOUND"
powershell -NoProfile -Command "Write-Output ('  version            : ' + $PSVersionTable.PSVersion); Write-Output ('  execution policy   : ' + (Get-ExecutionPolicy))" >> "%REPORT%" 2>&1
call :log ""

call :log "[run.ps1 syntax check]"
powershell -NoProfile -Command ^
  "$e=$null; $null=[System.Management.Automation.Language.Parser]::ParseFile('%~dp0run.ps1',[ref]$null,[ref]$e); if ($e -and $e.Count) { Write-Output ('  PARSE ERRORS: ' + $e.Count); $e | Select-Object -First 5 | ForEach-Object { Write-Output ('   line ' + $_.Extent.StartLineNumber + ': ' + $_.Message) } } else { Write-Output '  syntax OK' }" >> "%REPORT%" 2>&1
call :log ""

call :log "[Port 8080]"
netstat -ano | findstr /r /c:":8080 .*LISTENING" >> "%REPORT%" 2>&1
if errorlevel 1 (call :log "  free") else (call :log "  IN USE - see PID above; try: set CSM_PORT=9000 ^&^& run.bat")
call :log ""

call :log "[Dependencies inside .venv]"
if exist "%~dp0.venv\Scripts\python.exe" (
  "%~dp0.venv\Scripts\python.exe" -c "import fastapi,uvicorn,netmiko,passlib,bcrypt,cryptography;print('  all imports OK')" >> "%REPORT%" 2>&1
  if errorlevel 1 call :log "  >> some packages are missing. Delete .venv and run run.bat again."
) else (
  call :log "  .venv not created yet"
)
call :log ""

call :log "[Trying to start the app directly - 10 s]"
if exist "%~dp0.venv\Scripts\python.exe" (
  powershell -NoProfile -Command ^
    "$p = Start-Process -FilePath '%~dp0.venv\Scripts\python.exe' -ArgumentList '-m','uvicorn','app.main:app','--host','127.0.0.1','--port','8089' -WorkingDirectory '%~dp0' -PassThru -NoNewWindow -RedirectStandardError '%~dp0data\diag-stderr.txt' -RedirectStandardOutput '%~dp0data\diag-stdout.txt'; Start-Sleep -Seconds 8; try { $r = Invoke-WebRequest 'http://127.0.0.1:8089/healthz' -UseBasicParsing -TimeoutSec 5; Write-Output ('  HTTP ' + $r.StatusCode + ' - the application starts correctly') } catch { Write-Output ('  FAILED: ' + $_.Exception.Message) }; Stop-Process -Id $p.Id -Force -ErrorAction SilentlyContinue" >> "%REPORT%" 2>&1
  if exist "%~dp0data\diag-stderr.txt" (
    call :log ""
    call :log "  --- stderr from the application ---"
    powershell -NoProfile -Command "Get-Content '%~dp0data\diag-stderr.txt' -Tail 25" >> "%REPORT%" 2>&1
  )
) else (
  call :log "  skipped - no virtual environment"
)

call :log ""
call :log "=========================================================="
call :log " End of report"
call :log "=========================================================="

cls
type "%REPORT%"
echo.
echo   ==========================================================
echo    Report saved to:
echo    %REPORT%
echo.
echo    Send this file to get help.
echo   ==========================================================
echo.
pause
endlocal
exit /b 0

:log
echo %~1>> "%REPORT%"
exit /b 0

:logcmd
for /f "delims=" %%a in ('%~1 2^>^&1') do echo   %%a>> "%REPORT%"
exit /b 0
