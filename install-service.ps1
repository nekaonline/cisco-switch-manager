<#
.SYNOPSIS
    نصب سامانه به‌عنوان سرویس خودکار ویندوز با Task Scheduler.

.DESCRIPTION
    یک وظیفه زمان‌بندی‌شده می‌سازد که سامانه را هنگام روشن شدن رایانه، بدون نیاز
    به ورود کاربر و بدون پنجره، اجرا می‌کند. اگر فرایند متوقف شود دوباره بالا می‌آید.

    باید با دسترسی Administrator اجرا شود.

.PARAMETER Port
    پورت شنود. پیش‌فرض 8080.

.PARAMETER BindHost
    نشانی شنود. برای دسترسی از رایانه‌های دیگر 0.0.0.0 بگذارید.

.PARAMETER MasterKey
    کلید اصلی رمزنگاری اسرار. اگر ندهید، سامانه خودش یک کلید در پوشه data می‌سازد.

.PARAMETER Remove
    حذف سرویس به‌جای نصب.

.EXAMPLE
    .\install-service.ps1
.EXAMPLE
    .\install-service.ps1 -Port 8080 -BindHost 0.0.0.0 -MasterKey "یک-عبارت-قوی"
.EXAMPLE
    .\install-service.ps1 -Remove
#>
[CmdletBinding()]
param(
    [int]$Port = 8080,
    [string]$BindHost = '127.0.0.1',
    [string]$MasterKey = '',
    [switch]$Remove
)

# اینجا Stop بی‌خطر است چون فقط cmdlet فراخوانی می‌شود، نه برنامه بومی.
# اگر روزی فراخوانی بومی اضافه شد، باید مانند run.ps1 به Continue تغییر کند.
$ErrorActionPreference = 'Stop'
[Console]::OutputEncoding = [System.Text.Encoding]::UTF8
Set-Location -Path $PSScriptRoot

$TaskName = 'CiscoSwitchManager'

function Assert-Admin {
    $id = [Security.Principal.WindowsIdentity]::GetCurrent()
    $principal = New-Object Security.Principal.WindowsPrincipal($id)
    if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
        Write-Host '  [خطا] این اسکریپت باید با دسترسی Administrator اجرا شود.' -ForegroundColor Red
        Write-Host '  روی PowerShell راست‌کلیک کنید و "Run as Administrator" را بزنید.' -ForegroundColor Yellow
        exit 1
    }
}

Assert-Admin

# ----------------------------------------------------------------- حذف
if ($Remove) {
    if (Get-ScheduledTask -TaskName $TaskName -ErrorAction SilentlyContinue) {
        Stop-ScheduledTask -TaskName $TaskName -ErrorAction SilentlyContinue
        Unregister-ScheduledTask -TaskName $TaskName -Confirm:$false
        Write-Host '  سرویس حذف شد.' -ForegroundColor Green
    } else {
        Write-Host '  سرویسی با این نام وجود ندارد.' -ForegroundColor Yellow
    }
    Get-NetFirewallRule -DisplayName 'Cisco Switch Manager' -ErrorAction SilentlyContinue |
        Remove-NetFirewallRule -ErrorAction SilentlyContinue
    exit 0
}

# ------------------------------------------------------- پیش‌نیاز: محیط مجازی
$venvPython = Join-Path $PSScriptRoot '.venv\Scripts\python.exe'
if (-not (Test-Path $venvPython)) {
    Write-Host '  محیط مجازی ساخته نشده است. ابتدا یک‌بار run.ps1 را اجرا کنید.' -ForegroundColor Yellow
    exit 1
}

# ------------------------------------------------------------ ساخت وظیفه
$logDir = Join-Path $PSScriptRoot 'data'
New-Item -ItemType Directory -Force -Path $logDir | Out-Null

$arguments = "-m uvicorn app.main:app --host $BindHost --port $Port --no-server-header"
$action = New-ScheduledTaskAction -Execute $venvPython -Argument $arguments `
    -WorkingDirectory $PSScriptRoot

$trigger = New-ScheduledTaskTrigger -AtStartup
$principal = New-ScheduledTaskPrincipal -UserId 'SYSTEM' -LogonType ServiceAccount `
    -RunLevel Highest
$settings = New-ScheduledTaskSettingsSet `
    -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries `
    -StartWhenAvailable -RestartCount 999 -RestartInterval (New-TimeSpan -Minutes 1) `
    -ExecutionTimeLimit (New-TimeSpan -Seconds 0)

if (Get-ScheduledTask -TaskName $TaskName -ErrorAction SilentlyContinue) {
    Unregister-ScheduledTask -TaskName $TaskName -Confirm:$false
}

Register-ScheduledTask -TaskName $TaskName -Action $action -Trigger $trigger `
    -Principal $principal -Settings $settings `
    -Description 'سامانه هوشمند پیکربندی سوییچ سیسکو' | Out-Null

# --------------------------------------------------- متغیرهای محیطی سیستمی
if ($MasterKey) {
    [Environment]::SetEnvironmentVariable('CSM_MASTER_KEY', $MasterKey, 'Machine')
    Write-Host '  کلید اصلی رمزنگاری در متغیرهای محیطی سیستم ثبت شد.' -ForegroundColor Green
}

# ---------------------------------------------------------------- فایروال
if ($BindHost -eq '0.0.0.0') {
    Get-NetFirewallRule -DisplayName 'Cisco Switch Manager' -ErrorAction SilentlyContinue |
        Remove-NetFirewallRule -ErrorAction SilentlyContinue
    New-NetFirewallRule -DisplayName 'Cisco Switch Manager' -Direction Inbound `
        -Protocol TCP -LocalPort $Port -Action Allow -Profile Domain,Private | Out-Null
    Write-Host "  قاعده فایروال برای پورت $Port روی شبکه‌های Domain و Private افزوده شد." -ForegroundColor Green
    Write-Host '  [هشدار] سامانه از شبکه قابل دسترسی است؛ آن را در شبکه مدیریتی امن نگه دارید.' -ForegroundColor Yellow
}

Start-ScheduledTask -TaskName $TaskName
Start-Sleep -Seconds 5

$state = (Get-ScheduledTask -TaskName $TaskName).State
Write-Host ''
Write-Host '  ============================================================' -ForegroundColor DarkCyan
Write-Host "    سرویس نصب شد.  وضعیت: $state" -ForegroundColor Green
Write-Host "    آدرس سامانه:  http://localhost:$Port" -ForegroundColor Green
Write-Host '  ============================================================' -ForegroundColor DarkCyan
Write-Host ''
Write-Host '  دستورهای مدیریت سرویس:' -ForegroundColor DarkGray
Write-Host "      Start-ScheduledTask   -TaskName $TaskName"
Write-Host "      Stop-ScheduledTask    -TaskName $TaskName"
Write-Host "      Get-ScheduledTask     -TaskName $TaskName"
Write-Host "      .\install-service.ps1 -Remove"
Write-Host ''
