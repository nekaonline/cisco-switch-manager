<div dir="rtl">

# راهنمای اجرا روی ویندوز

این راهنما برای ویندوز ۱۰، ۱۱ و Windows Server 2016 به بالا نوشته شده است.

---

## فهرست

- [روش سریع — فقط دو کلیک](#روش-سریع--فقط-دو-کلیک)
- [گام ۱ — نصب پایتون](#گام-۱--نصب-پایتون)
- [گام ۲ — دریافت کد سامانه](#گام-۲--دریافت-کد-سامانه)
- [گام ۳ — اجرا](#گام-۳--اجرا)
- [گام ۴ — نخستین ورود](#گام-۴--نخستین-ورود)
- [اجرای خودکار با روشن شدن ویندوز](#اجرای-خودکار-با-روشن-شدن-ویندوز)
- [دسترسی از رایانه‌های دیگر شبکه](#دسترسی-از-رایانههای-دیگر-شبکه)
- [گزینه‌های اجرا](#گزینههای-اجرا)
- [پشتیبان‌گیری روی ویندوز](#پشتیبانگیری-روی-ویندوز)
- [رفع اشکال](#رفع-اشکال)
- [تفاوت‌های ویندوز و لینوکس](#تفاوتهای-ویندوز-و-لینوکس)

---

## روش سریع — فقط دو کلیک

۱. پایتون را نصب کنید (راهنمای کامل در [گام ۱](#گام-۱--نصب-پایتون))
۲. روی فایل **`run.bat`** دوبار کلیک کنید

همین. اسکریپت خودش محیط مجازی می‌سازد، وابستگی‌ها را نصب می‌کند، سامانه را بالا
می‌آورد و مرورگر را باز می‌کند.

> بار اول ۲ تا ۵ دقیقه طول می‌کشد (دانلود وابستگی‌ها). دفعات بعد چند ثانیه.

---

## گام ۱ — نصب پایتون

### روش الف: نصب‌کننده رسمی (ساده‌ترین)

۱. به https://www.python.org/downloads/windows/ بروید
۲. آخرین نسخه **Python 3.12** یا **3.13** را دانلود کنید (Windows installer 64-bit)
۳. نصب‌کننده را اجرا کنید

> ⚠️ **مهم‌ترین نکته:** در صفحه اول نصب، حتماً تیک
> **«Add python.exe to PATH»** را بزنید. بدون این، `run.bat` پایتون را پیدا نمی‌کند.

۴. روی **Install Now** بزنید

### روش ب: با winget (ویندوز ۱۰ به بالا)

PowerShell را باز کنید و بزنید:

</div>

```powershell
winget install Python.Python.3.12
```

<div dir="rtl">

### بررسی نصب

پنجره **جدید** PowerShell یا CMD باز کنید و بزنید:

</div>

```powershell
python --version
```

<div dir="rtl">

باید چیزی شبیه `Python 3.12.7` ببینید. اگر پیام «python is not recognized» گرفتید،
یعنی تیک PATH را نزده‌اید؛ پایتون را حذف و دوباره با تیک PATH نصب کنید.

---

## گام ۲ — دریافت کد سامانه

### روش الف: دانلود ZIP (بدون نیاز به Git)

۱. به https://github.com/nekaonline/cisco-switch-manager بروید
۲. دکمه سبز **Code** ← **Download ZIP**
۳. فایل را در مسیری **بدون فاصله و حروف فارسی** باز کنید، مثلاً:
   `C:\csm\cisco-switch-manager`

> از مسیرهایی مثل `C:\Users\علی\Desktop\سامانه جدید` پرهیز کنید؛ برخی ابزارها با
> حروف فارسی و فاصله مشکل دارند.

### روش ب: با Git

</div>

```powershell
cd C:\
mkdir csm
cd csm
git clone https://github.com/nekaonline/cisco-switch-manager.git
cd cisco-switch-manager
```

<div dir="rtl">

> برای دریافت به‌روزرسانی‌های بعدی فقط کافی است در همین پوشه `git pull` بزنید.

---

## گام ۳ — اجرا

### روش الف: فایل `run.bat` (ساده‌ترین)

روی **`run.bat`** دوبار کلیک کنید. پنجره‌ای باز می‌شود و مراحل را نشان می‌دهد:

</div>

```
  ============================================================
    Cisco Switch Manager  |  سامانه پیکربندی سوییچ سیسکو
  ============================================================

  [1] پایتون: Python 3.12.7
  [2] ساخت محیط مجازی ... (بار اول چند دقیقه طول می‌کشد)
  [3] نصب وابستگی‌ها ... (نیازمند اینترنت)
  [4] راه‌اندازی سامانه ...

  ------------------------------------------------------------
    آدرس سامانه:  http://localhost:8080
    برای توقف:    کلیدهای Ctrl+C را بزنید
  ------------------------------------------------------------
```

<div dir="rtl">

> **نکته فنی:** `run.bat` فقط یک راه‌انداز کوچک انگلیسی است که `run.ps1` را با
> `-ExecutionPolicy Bypass` اجرا می‌کند — بنابراین **نیازی به تغییر تنظیمات
> امنیتی ویندوز ندارید**. اگر PowerShell روی سیستم نباشد (بسیار نادر)، خودش
> به‌صورت مستقل کار می‌کند.

<div dir="rtl">

مرورگر خودکار باز می‌شود. **پنجره مشکی را نبندید** — تا وقتی باز است، سامانه بالاست.

### روش ب: PowerShell (گزینه‌های بیشتر)

PowerShell را در پوشه پروژه باز کنید (در نوار آدرس پوشه بنویسید `powershell` و Enter):

</div>

```powershell
.\run.ps1
```

<div dir="rtl">

اگر پیام خطای **«running scripts is disabled»** گرفتید، دو راه دارید:

**راه ساده:** به‌جای این، روی `run.bat` دوبار کلیک کنید — خودش این محدودیت را
دور می‌زند بدون اینکه تنظیمات سیستم را تغییر دهد.

**راه دیگر:** یک‌بار این را اجرا کنید:

</div>

```powershell
Set-ExecutionPolicy -Scope CurrentUser -ExecutionPolicy RemoteSigned
```

<div dir="rtl">

> این دستور فقط برای حساب کاربری شما اجرای اسکریپت‌های محلی را مجاز می‌کند و
> تنظیم امنیتی کل سیستم را تغییر نمی‌دهد.

### روش ج: دستی

</div>

```powershell
python -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -r requirements.txt
python -m uvicorn app.main:app --host 127.0.0.1 --port 8080
```

<div dir="rtl">

---

## گام ۴ — نخستین ورود

۱. مرورگر: `http://localhost:8080`
۲. صفحه **راه‌اندازی اولیه** باز می‌شود (فقط بار اول)
۳. حساب مدیر را بسازید:

| فیلد | نکته |
|---|---|
| نام کاربری | فقط حروف انگلیسی و عدد — مثلاً `admin` |
| نام کامل | فارسی مجاز است |
| گذرواژه | حداقل ۱۰ کاراکتر، شامل سه مورد از: حرف کوچک، حرف بزرگ، عدد، نماد |

۴. **ایجاد حساب و ورود**

از اینجا به بعد، ادامه کار مطابق **[docs/INSTALL.md](INSTALL.md)** است (ثبت دستگاه،
بازخوانی پیکربندی، ویزارد و…).

---

## اجرای خودکار با روشن شدن ویندوز

اگر می‌خواهید سامانه همیشه بالا باشد و با راه‌اندازی مجدد ویندوز خودکار اجرا شود:

۱. PowerShell را **با دسترسی Administrator** باز کنید
   (دکمه Start ← تایپ `powershell` ← راست‌کلیک ← **Run as Administrator**)
۲. به پوشه پروژه بروید و بزنید:

</div>

```powershell
cd C:\csm\cisco-switch-manager
.\install-service.ps1
```

<div dir="rtl">

این اسکریپت یک وظیفه زمان‌بندی‌شده می‌سازد که:

- هنگام **روشن شدن ویندوز** و **بدون نیاز به ورود کاربر** اجرا می‌شود
- بدون پنجره در پس‌زمینه کار می‌کند
- اگر متوقف شود، هر دقیقه دوباره تلاش می‌کند

### مدیریت سرویس

</div>

```powershell
Get-ScheduledTask   -TaskName CiscoSwitchManager      # وضعیت
Stop-ScheduledTask  -TaskName CiscoSwitchManager      # توقف
Start-ScheduledTask -TaskName CiscoSwitchManager      # شروع
.\install-service.ps1 -Remove                         # حذف کامل
```

<div dir="rtl">

### نصب با کلید رمزنگاری اختصاصی (توصیه‌شده برای محیط عملیاتی)

</div>

```powershell
.\install-service.ps1 -MasterKey "یک-عبارت-عبور-قوی-و-یکتا-که-جایی-امن-نگه-می‌دارید"
```

<div dir="rtl">

کلید در متغیرهای محیطی سیستم ثبت می‌شود و گذرواژه دستگاه‌ها با آن رمزنگاری
می‌گردد. **این کلید را در جای امنی نگه دارید** — بدون آن، پس از انتقال سامانه به
رایانه دیگر، اعتبارنامه دستگاه‌ها قابل بازیابی نیستند.

---

## دسترسی از رایانه‌های دیگر شبکه

به‌صورت پیش‌فرض سامانه فقط روی `127.0.0.1` شنود می‌کند یعنی **فقط از همین رایانه**
در دسترس است. برای باز کردن آن به شبکه:

</div>

```powershell
.\run.ps1 -BindHost 0.0.0.0
```

<div dir="rtl">

یا با `run.bat`:

</div>

```cmd
set CSM_HOST=0.0.0.0 && run.bat
```

<div dir="rtl">

سپس قاعده فایروال اضافه کنید (PowerShell با دسترسی Administrator):

</div>

```powershell
New-NetFirewallRule -DisplayName "Cisco Switch Manager" -Direction Inbound `
  -Protocol TCP -LocalPort 8080 -Action Allow -Profile Domain,Private
```

<div dir="rtl">

> ⚠️ **سامانه اعتبارنامه تجهیزات شبکه را نگه می‌دارد و می‌تواند آن‌ها را تغییر دهد.**
> آن را فقط در **شبکه مدیریتی ایزوله** باز کنید، هرگز روی اینترنت.
> اگر از بیرون لازم دارید، از VPN استفاده کنید نه Port Forwarding.

برای رمزنگاری ارتباط، سامانه را پشت IIS یا Nginx با گواهی TLS قرار دهید و این
متغیرها را تنظیم کنید:

</div>

```powershell
[Environment]::SetEnvironmentVariable('CSM_COOKIE_SECURE', '1', 'Machine')
[Environment]::SetEnvironmentVariable('CSM_FRAME_ANCESTORS', "'none'", 'Machine')
```

<div dir="rtl">

---

## گزینه‌های اجرا

### `run.ps1`

| گزینه | کاربرد | نمونه |
|---|---|---|
| `-Port` | تغییر پورت | `.\run.ps1 -Port 9000` |
| `-BindHost` | نشانی شنود | `.\run.ps1 -BindHost 0.0.0.0` |
| `-ReadOnly` | حالت فقط-خواندن (تمرین بدون ریسک) | `.\run.ps1 -ReadOnly` |
| `-NoBrowser` | باز نکردن مرورگر | `.\run.ps1 -NoBrowser` |
| `-Reinstall` | ساخت دوباره محیط مجازی | `.\run.ps1 -Reinstall` |

### `run.bat` با متغیر محیطی

</div>

```cmd
set CSM_PORT=9000 && run.bat
set CSM_READ_ONLY=1 && run.bat
```

<div dir="rtl">

### 🎓 پیشنهاد برای شروع بدون ریسک

</div>

```powershell
.\run.ps1 -ReadOnly
```

<div dir="rtl">

در این حالت همه قابلیت‌ها کار می‌کنند اما **هیچ دستوری روی سوییچ اعمال نمی‌شود**.
فایل نمونه `docs\samples\insecure-switch.cfg` را در بخش «بارگذاری متن/فایل» بدهید
و ببینید اسکن امنیتی چه یافته‌هایی تولید می‌کند.

---

## پشتیبان‌گیری روی ویندوز

تمام داده‌ها (پایگاه داده، کلید رمزنگاری، نسخه‌های پیکربندی) در پوشه **`data`**
داخل پوشه پروژه است.

</div>

```powershell
# توقف سرویس، تهیه پشتیبان، شروع دوباره
Stop-ScheduledTask -TaskName CiscoSwitchManager
$stamp = Get-Date -Format 'yyyy-MM-dd'
Compress-Archive -Path .\data\* -DestinationPath "C:\backup\csm-$stamp.zip" -Force
Start-ScheduledTask -TaskName CiscoSwitchManager
```

<div dir="rtl">

> پوشه `data` شامل **کلید رمزنگاری** است؛ فایل پشتیبان را رمزگذاری‌شده نگه دارید.

برای پشتیبان‌گیری خودکار روزانه، همین دستورها را در یک فایل `.ps1` بگذارید و با
Task Scheduler زمان‌بندی کنید.

---

## رفع اشکال

| پیام / نشانه | علت و راه‌حل |
|---|---|
| `'python' is not recognized` | تیک «Add python.exe to PATH» هنگام نصب زده نشده. پایتون را حذف و دوباره نصب کنید. |
| `running scripts is disabled on this system` | `Set-ExecutionPolicy -Scope CurrentUser -ExecutionPolicy RemoteSigned` |
| پنجره `run.bat` فوراً بسته می‌شود | CMD را باز کنید، به پوشه بروید و `run.bat` را تایپ کنید تا پیام خطا را ببینید. |
| `نصب وابستگی‌ها ناموفق بود` | اینترنت یا پراکسی. پیش از اجرا: `set HTTPS_PROXY=http://proxy:8080` |
| `پورت 8080 مشغول است` | `.\run.ps1 -Port 9000` یا برنامه اشغال‌کننده را ببندید: `netstat -ano \| findstr :8080` |
| صفحه در مرورگر باز نمی‌شود | چند ثانیه صبر کنید؛ آدرس را دستی بزنید: `http://localhost:8080` |
| فونت فارسی درست نمایش داده نمی‌شود | فونت وزیرمتن همراه پروژه است و نیازی به نصب ندارد؛ مرورگر را به‌روز کنید. |
| ستون MAC در سابقه ورود خالی است | طبیعی است وقتی کاربر از همان رایانه (`127.0.0.1`) یا از پشت مسیریاب وصل می‌شود. |
| `SSL: CERTIFICATE_VERIFY_FAILED` هنگام pip | پراکسی سازمانی با گواهی داخلی. گواهی ریشه سازمان را به ویندوز اضافه کنید. |
| اتصال SSH به سوییچ برقرار نمی‌شود | فایروال ویندوز خروجی پورت ۲۲ را بررسی کنید؛ از خود ویندوز تست کنید: `ssh netadmin@10.99.0.2` |
| `no matching key exchange method` | سوییچ قدیمی است. روی سوییچ: `ip ssh server algorithm kex diffie-hellman-group14-sha1` |

### دیدن لاگ سرویس

وقتی به‌صورت سرویس اجرا می‌شود، خروجی در Event Viewer نیست. برای عیب‌یابی، سرویس را
متوقف و دستی اجرا کنید تا پیام‌ها را ببینید:

</div>

```powershell
Stop-ScheduledTask -TaskName CiscoSwitchManager
.\run.ps1
```

<div dir="rtl">

### بازنشانی کامل

اگر چیزی خراب شد و می‌خواهید از نو شروع کنید:

</div>

```powershell
# حذف محیط مجازی (داده‌ها دست‌نخورده می‌ماند)
Remove-Item .venv -Recurse -Force
.\run.ps1

# حذف کامل داده‌ها (گذرواژه فراموش‌شده، شروع از صفر) — برگشت‌ناپذیر!
Rename-Item .\data\csm.db "csm.db.old"
```

<div dir="rtl">

---

## تفاوت‌های ویندوز و لینوکس

| مورد | ویندوز | لینوکس |
|---|---|---|
| اسکریپت اجرا | `run.bat` / `run.ps1` | `run.sh` |
| اجرای خودکار | Task Scheduler (`install-service.ps1`) | systemd |
| محافظت فایل کلید | ACL با `icacls` | `chmod 0600` |
| تشخیص MAC کاربر | `arp -a` | `/proc/net/arp` |
| مسیر داده | `.\data\` | `./data/` |

همه قابلیت‌های سامانه روی هر دو سیستم‌عامل یکسان کار می‌کنند؛ تفاوت‌ها فقط در
لایه سیستم‌عامل است و سامانه خودش آن‌ها را تشخیص می‌دهد.

---

## به‌روزرسانی سامانه

</div>

```powershell
Stop-ScheduledTask -TaskName CiscoSwitchManager -ErrorAction SilentlyContinue

# اگر با Git گرفته‌اید
git pull

# اگر ZIP دانلود کرده‌اید: نسخه جدید را باز کنید و پوشه data را از نسخه قبلی کپی کنید

.\.venv\Scripts\python.exe -m pip install -r requirements.txt --quiet
Start-ScheduledTask -TaskName CiscoSwitchManager
```

<div dir="rtl">

پایگاه داده به‌صورت خودکار مهاجرت می‌کند؛ نیازی به کار دستی نیست.

</div>
