<#
.SYNOPSIS
    اجرای سامانه هوشمند پیکربندی سوییچ سیسکو روی ویندوز.

.DESCRIPTION
    پایتون را پیدا می‌کند، محیط مجازی می‌سازد، وابستگی‌ها را نصب می‌کند و سامانه را
    بالا می‌آورد. بار اول چند دقیقه طول می‌کشد؛ دفعات بعد بلافاصله اجرا می‌شود.

.PARAMETER Port
    پورت شنود. پیش‌فرض 8080.

.PARAMETER Host
    نشانی شنود. پیش‌فرض 127.0.0.1 (فقط همین رایانه).
    برای دسترسی از رایانه‌های دیگر شبکه 0.0.0.0 بگذارید.

.PARAMETER ReadOnly
    حالت فقط-خواندن: هیچ دستوری روی سوییچ‌ها اعمال نمی‌شود. مناسب تمرین.

.PARAMETER NoBrowser
    مرورگر به‌صورت خودکار باز نشود.

.PARAMETER Reinstall
    محیط مجازی پاک و از نو ساخته شود.

.EXAMPLE
    .\run.ps1
.EXAMPLE
    .\run.ps1 -Port 9000 -Host 0.0.0.0
.EXAMPLE
    .\run.ps1 -ReadOnly
#>
[CmdletBinding()]
param(
    [int]$Port = 8080,
    [string]$BindHost = '127.0.0.1',
    [switch]$ReadOnly,
    [switch]$NoBrowser,
    [switch]$Reinstall
)

$ErrorActionPreference = 'Stop'
[Console]::OutputEncoding = [System.Text.Encoding]::UTF8
Set-Location -Path $PSScriptRoot

function Write-Step { param($n, $t) Write-Host "  [$n] $t" -ForegroundColor Cyan }
function Write-Ok   { param($t) Write-Host "  [ok] $t" -ForegroundColor Green }
function Write-Err  { param($t) Write-Host "  [خطا] $t" -ForegroundColor Red }
function Write-Warn { param($t) Write-Host "  [هشدار] $t" -ForegroundColor Yellow }

Write-Host ''
Write-Host '  ============================================================' -ForegroundColor DarkCyan
Write-Host '    Cisco Switch Manager  |  سامانه پیکربندی سوییچ سیسکو' -ForegroundColor White
Write-Host '  ============================================================' -ForegroundColor DarkCyan
Write-Host ''

# ------------------------------------------------------------ ۱) پایتون
$pythonCmd = $null
foreach ($candidate in @('py -3', 'python', 'python3')) {
    $parts = $candidate.Split(' ')
    if (Get-Command $parts[0] -ErrorAction SilentlyContinue) {
        $pythonCmd = $candidate
        break
    }
}
if (-not $pythonCmd) {
    Write-Err 'پایتون روی این سیستم پیدا نشد.'
    Write-Host ''
    Write-Host '  پایتون 3.10 یا بالاتر را از این آدرس نصب کنید:' -ForegroundColor Yellow
    Write-Host '      https://www.python.org/downloads/windows/'
    Write-Host '  هنگام نصب حتما گزینه "Add python.exe to PATH" را تیک بزنید.' -ForegroundColor Yellow
    Write-Host ''
    Write-Host '  یا از فروشگاه ویندوز:  winget install Python.Python.3.12'
    Write-Host ''
    Read-Host '  برای بستن Enter بزنید'
    exit 1
}

$pyParts = $pythonCmd.Split(' ')
$pyExe = $pyParts[0]
$pyArgs = @()
if ($pyParts.Count -gt 1) { $pyArgs = $pyParts[1..($pyParts.Count - 1)] }

$versionOk = & $pyExe @pyArgs -c "import sys; print(1 if sys.version_info >= (3,10) else 0)" 2>$null
if ($versionOk -ne '1') {
    $ver = & $pyExe @pyArgs --version 2>&1
    Write-Err "نسخه پایتون قدیمی است ($ver). حداقل 3.10 لازم است."
    Read-Host '  برای بستن Enter بزنید'
    exit 1
}
$ver = & $pyExe @pyArgs --version 2>&1
Write-Step 1 "پایتون: $ver"

# ------------------------------------------------------ ۲) محیط مجازی
$venvPython = Join-Path $PSScriptRoot '.venv\Scripts\python.exe'
if ($Reinstall -and (Test-Path '.venv')) {
    Write-Step 2 'حذف محیط مجازی قبلی ...'
    Remove-Item '.venv' -Recurse -Force
}
if (-not (Test-Path $venvPython)) {
    Write-Step 2 'ساخت محیط مجازی ... (بار اول چند دقیقه طول می‌کشد)'
    & $pyExe @pyArgs -m venv .venv
    if ($LASTEXITCODE -ne 0) { Write-Err 'ساخت محیط مجازی ناموفق بود.'; Read-Host; exit 1 }
} else {
    Write-Step 2 'محیط مجازی موجود است.'
}

# ----------------------------------------------------- ۳) وابستگی‌ها
& $venvPython -c "import fastapi, uvicorn, netmiko, passlib, bcrypt, cryptography" 2>$null
if ($LASTEXITCODE -ne 0) {
    Write-Step 3 'نصب وابستگی‌ها ... (نیازمند اینترنت)'
    & $venvPython -m pip install --upgrade pip --quiet --disable-pip-version-check
    & $venvPython -m pip install -r requirements.txt --quiet --disable-pip-version-check
    if ($LASTEXITCODE -ne 0) {
        Write-Err 'نصب وابستگی‌ها ناموفق بود.'
        Write-Host ''
        Write-Host '  اگر پشت پراکسی هستید، پیش از اجرا این را تنظیم کنید:' -ForegroundColor Yellow
        Write-Host '      $env:HTTPS_PROXY = "http://proxy.corp.local:8080"'
        Write-Host ''
        Read-Host '  برای بستن Enter بزنید'
        exit 1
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
        Start-Sleep -Seconds 4
        Start-Process "http://localhost:$p"
    } -ArgumentList $Port | Out-Null
}

& $venvPython -m uvicorn app.main:app --host $BindHost --port $Port --no-server-header

Write-Host ''
Write-Host '  سامانه متوقف شد.' -ForegroundColor DarkGray
Get-Job | Remove-Job -Force -ErrorAction SilentlyContinue
