<#
.SYNOPSIS
    اجرای سامانه هوشمند پیکربندی سوییچ سیسکو روی ویندوز.

.DESCRIPTION
    پایتون را پیدا می‌کند، محیط مجازی می‌سازد، وابستگی‌ها را نصب می‌کند و سامانه را
    بالا می‌آورد. بار اول چند دقیقه طول می‌کشد؛ دفعات بعد بلافاصله اجرا می‌شود.

    نکته فنی مهم:
    Windows PowerShell 5.1 هر خروجی stderr از یک برنامه بومی را — وقتی
    $ErrorActionPreference روی Stop باشد — به خطای کشنده تبدیل می‌کند. پایتون
    هنگام بررسی نبودِ وابستگی‌ها و uvicorn برای تمام لاگ‌هایش از stderr استفاده
    می‌کنند. به همین دلیل اینجا هرگز از EAP=Stop استفاده نمی‌شود و همه فراخوانی‌های
    بومی از تابع Invoke-Native عبور می‌کنند که خودش کد خروج را برمی‌گرداند.

.PARAMETER Port
    پورت شنود. پیش‌فرض 8080.

.PARAMETER BindHost
    نشانی شنود. پیش‌فرض 127.0.0.1 (فقط همین رایانه).
    برای دسترسی از رایانه‌های دیگر شبکه 0.0.0.0 بگذارید.

.PARAMETER ReadOnly
    حالت فقط-خواندن: هیچ دستوری روی سوییچ‌ها اعمال نمی‌شود. مناسب تمرین.

.PARAMETER NoBrowser
    مرورگر به‌صورت خودکار باز نشود.

.PARAMETER Reinstall
    محیط مجازی پاک و از نو ساخته شود.

.PARAMETER NoPause
    در پایان یا هنگام خطا منتظر فشردن کلید نماند (برای اجرای خودکار).

.EXAMPLE
    .\run.ps1
.EXAMPLE
    .\run.ps1 -Port 9000 -BindHost 0.0.0.0
.EXAMPLE
    .\run.ps1 -ReadOnly
#>
[CmdletBinding()]
param(
    [int]$Port = 8080,
    [string]$BindHost = '127.0.0.1',
    [switch]$ReadOnly,
    [switch]$NoBrowser,
    [switch]$Reinstall,
    [switch]$NoPause
)

# هرگز Stop نگذارید — توضیح در بخش .DESCRIPTION
$ErrorActionPreference = 'Continue'
# PowerShell 7.3 به بعد: کد خروج ناصفر را به خطا تبدیل نکن
if (Test-Path Variable:\PSNativeCommandUseErrorActionPreference) {
    $PSNativeCommandUseErrorActionPreference = $false
}
try { [Console]::OutputEncoding = [System.Text.Encoding]::UTF8 } catch { }
Set-Location -Path $PSScriptRoot

function Write-Step { param($n, $t) Write-Host "  [$n] $t" -ForegroundColor Cyan }
function Write-Ok   { param($t) Write-Host "  [ok] $t"   -ForegroundColor Green }
function Write-Err  { param($t) Write-Host "  [خطا] $t"  -ForegroundColor Red }
function Write-Warn { param($t) Write-Host "  [هشدار] $t" -ForegroundColor Yellow }

function Stop-WithError {
    param([string]$Message, [string[]]$Hints = @())
    Write-Host ''
    Write-Err $Message
    foreach ($h in $Hints) { Write-Host "      $h" -ForegroundColor Yellow }
    Write-Host ''
    Write-Host '  برای تشخیص دقیق مشکل، فایل diagnose.bat را اجرا کنید.' -ForegroundColor DarkGray
    Write-Host ''
    if (-not $NoPause) { Read-Host '  برای بستن Enter بزنید' | Out-Null }
    exit 1
}

<#
  اجرای امن یک برنامه بومی.
  خروجی stdout و stderr را با هم می‌گیرد و فقط کد خروج را برمی‌گرداند؛
  هیچ‌وقت استثنا پرتاب نمی‌کند.
#>
function Invoke-Native {
    param(
        [Parameter(Mandatory)][string]$Exe,
        [string[]]$Arguments = @(),
        [switch]$Passthru      # خروجی را روی صفحه هم نشان بده
    )
    $lines = @()
    try {
        if ($Passthru) {
            & $Exe @Arguments 2>&1 | ForEach-Object {
                $text = "$_"
                $lines += $text
                Write-Host $text
            }
        } else {
            & $Exe @Arguments 2>&1 | ForEach-Object { $lines += "$_" }
        }
    } catch {
        return [pscustomobject]@{ ExitCode = 1; Output = "$_" }
    }
    $code = if ($null -ne $LASTEXITCODE) { $LASTEXITCODE } else { 0 }
    return [pscustomobject]@{ ExitCode = $code; Output = ($lines -join [Environment]::NewLine) }
}

Write-Host ''
Write-Host '  ============================================================' -ForegroundColor DarkCyan
Write-Host '    Cisco Switch Manager  |  سامانه پیکربندی سوییچ سیسکو' -ForegroundColor White
Write-Host '  ============================================================' -ForegroundColor DarkCyan
Write-Host ''

# ------------------------------------------------- ۰) بررسی پوشه پروژه
if (-not (Test-Path (Join-Path $PSScriptRoot 'app\main.py'))) {
    Stop-WithError 'این اسکریپت باید داخل پوشه پروژه اجرا شود.' @(
        "مسیر فعلی: $PSScriptRoot",
        'اگر فایل ZIP را دانلود کرده‌اید، ابتدا آن را کامل Extract کنید.')
}

# ------------------------------------------------------------ ۱) پایتون
$pythonCmd = $null
foreach ($candidate in @('py -3', 'python', 'python3')) {
    $parts = $candidate.Split(' ')
    if (Get-Command $parts[0] -ErrorAction SilentlyContinue) { $pythonCmd = $candidate; break }
}
if (-not $pythonCmd) {
    Stop-WithError 'پایتون روی این سیستم پیدا نشد.' @(
        'پایتون 3.10 یا بالاتر را نصب کنید:',
        '    https://www.python.org/downloads/windows/',
        'هنگام نصب حتما گزینه "Add python.exe to PATH" را تیک بزنید،',
        'سپس این پنجره را ببندید و یک پنجره تازه باز کنید.',
        'یا با یک دستور:  winget install Python.Python.3.12')
}

$pyParts = $pythonCmd.Split(' ')
$pyExe = $pyParts[0]
$pyArgs = @()
if ($pyParts.Count -gt 1) { $pyArgs = $pyParts[1..($pyParts.Count - 1)] }

$check = Invoke-Native $pyExe ($pyArgs + @('-c', 'import sys; print(1 if sys.version_info >= (3,10) else 0)'))
if ($check.ExitCode -ne 0 -or $check.Output.Trim() -ne '1') {
    $ver = (Invoke-Native $pyExe ($pyArgs + @('--version'))).Output.Trim()
    Stop-WithError "نسخه پایتون کافی نیست (یافت‌شده: $ver). حداقل 3.10 لازم است." @(
        'نسخه جدید را از https://www.python.org/downloads/windows/ نصب کنید.')
}
$ver = (Invoke-Native $pyExe ($pyArgs + @('--version'))).Output.Trim()
Write-Step 1 "پایتون: $ver"

# ------------------------------------------------------ ۲) محیط مجازی
$venvPython = Join-Path $PSScriptRoot '.venv\Scripts\python.exe'
if ($Reinstall -and (Test-Path '.venv')) {
    Write-Step 2 'حذف محیط مجازی قبلی ...'
    Remove-Item '.venv' -Recurse -Force -ErrorAction SilentlyContinue
}
if (-not (Test-Path $venvPython)) {
    Write-Step 2 'ساخت محیط مجازی ... (بار اول چند دقیقه طول می‌کشد)'
    $r = Invoke-Native $pyExe ($pyArgs + @('-m', 'venv', '.venv'))
    if ($r.ExitCode -ne 0 -or -not (Test-Path $venvPython)) {
        Stop-WithError 'ساخت محیط مجازی ناموفق بود.' @(
            'خروجی دستور:', $r.Output,
            'به‌صورت دستی امتحان کنید:  ' + $pythonCmd + ' -m venv .venv')
    }
} else {
    Write-Step 2 'محیط مجازی موجود است.'
}

# ----------------------------------------------------- ۳) وابستگی‌ها
# این بررسی در اجرای اول عمداً شکست می‌خورد؛ پایتون خطا را روی stderr می‌نویسد
# و به همین دلیل باید از Invoke-Native عبور کند تا اسکریپت متوقف نشود.
$probe = Invoke-Native $venvPython @('-c', 'import fastapi, uvicorn, netmiko, passlib, bcrypt, cryptography')
if ($probe.ExitCode -ne 0) {
    Write-Step 3 'نصب وابستگی‌ها ... (نیازمند اینترنت — چند دقیقه طول می‌کشد)'
    $null = Invoke-Native $venvPython @('-m', 'pip', 'install', '--upgrade', 'pip',
                                        '--quiet', '--disable-pip-version-check')
    $install = Invoke-Native $venvPython @('-m', 'pip', 'install', '-r', 'requirements.txt',
                                           '--disable-pip-version-check') -Passthru
    $verify = Invoke-Native $venvPython @('-c', 'import fastapi, uvicorn, netmiko, passlib, bcrypt, cryptography')
    if ($verify.ExitCode -ne 0) {
        Stop-WithError 'نصب وابستگی‌ها ناموفق بود.' @(
            'اگر پشت پراکسی سازمانی هستید، پیش از اجرا تنظیم کنید:',
            '    $env:HTTP_PROXY  = "http://proxy:8080"',
            '    $env:HTTPS_PROXY = "http://proxy:8080"',
            'آخرین خطا:', ($install.Output -split "`n" | Select-Object -Last 5) -join "`n")
    }
    Write-Ok 'وابستگی‌ها نصب شد.'
} else {
    Write-Step 3 'وابستگی‌ها از قبل نصب شده‌اند.'
}

# -------------------------------------------------------- ۴) بررسی پورت
# Get-NetTCPConnection فقط روی ویندوز هست؛ روی PowerShell Core نادیده گرفته می‌شود
$busy = $null
if (Get-Command Get-NetTCPConnection -ErrorAction SilentlyContinue) {
    $busy = Get-NetTCPConnection -LocalPort $Port -State Listen -ErrorAction SilentlyContinue
}
if ($busy) {
    Write-Warn "پورت $Port مشغول است."
    if ($NoPause) { exit 1 }
    $answer = Read-Host '  با همین پورت ادامه بدهم؟ (y/n)'
    if ($answer -ne 'y') {
        Write-Host '  مثال اجرا با پورت دیگر:  .\run.ps1 -Port 9000' -ForegroundColor Yellow
        exit 1
    }
}

# ------------------------------------------------- ۵) متغیرهای محیطی
if ($ReadOnly) {
    $env:CSM_READ_ONLY = '1'
    Write-Warn 'حالت فقط-خواندن فعال است: هیچ تغییری روی سوییچ‌ها اعمال نمی‌شود.'
}
if ($BindHost -eq '0.0.0.0') {
    Write-Warn 'سامانه روی تمام کارت‌های شبکه شنود می‌کند. فقط در شبکه مدیریتی امن استفاده کنید.'
}

Write-Step 4 'راه‌اندازی سامانه ...'
Write-Host ''
Write-Host '  ------------------------------------------------------------' -ForegroundColor DarkGray
Write-Host "    آدرس سامانه:  http://localhost:$Port" -ForegroundColor Green
Write-Host '    برای توقف:    کلیدهای Ctrl+C را بزنید' -ForegroundColor DarkGray
Write-Host '  ------------------------------------------------------------' -ForegroundColor DarkGray
Write-Host ''

if (-not $NoBrowser) {
    Start-Job -ScriptBlock {
        param($p)
        Start-Sleep -Seconds 5
        Start-Process "http://localhost:$p"
    } -ArgumentList $Port | Out-Null
}

# uvicorn تمام لاگ‌هایش را روی stderr می‌نویسد؛ با 2>&1 به جریان خروجی
# منتقل می‌شود تا در PowerShell 5.1 به خطای کشنده تبدیل نشود.
& $venvPython -m uvicorn app.main:app --host $BindHost --port $Port --no-server-header 2>&1 |
    ForEach-Object { Write-Host "$_" }
$serverExit = $LASTEXITCODE

Get-Job -ErrorAction SilentlyContinue | Remove-Job -Force -ErrorAction SilentlyContinue

if ($serverExit -and $serverExit -ne 0) {
    Stop-WithError "سامانه با کد $serverExit متوقف شد." @(
        "اگر پورت مشغول است:  .\run.ps1 -Port 9000")
}

Write-Host ''
Write-Host '  سامانه متوقف شد.' -ForegroundColor DarkGray
if (-not $NoPause) { Read-Host '  برای بستن Enter بزنید' | Out-Null }
