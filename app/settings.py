"""تنظیمات پایه سامانه مدیریت و پیکربندی سوئیچ سیسکو."""
from __future__ import annotations

import os
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent.parent
DATA_DIR = Path(os.environ.get("CSM_DATA_DIR", BASE_DIR / "data"))
WEB_DIR = BASE_DIR / "web"
DB_PATH = DATA_DIR / "csm.db"
KEY_PATH = DATA_DIR / "secret.key"
BACKUP_DIR = DATA_DIR / "backups"

APP_NAME = "سامانه هوشمند پیکربندی سوئیچ سیسکو"
APP_VERSION = "1.0.0"

# --- امنیت نشست ---
SESSION_COOKIE = "csm_session"
SESSION_TTL_SECONDS = int(os.environ.get("CSM_SESSION_TTL", 8 * 3600))
SESSION_IDLE_SECONDS = int(os.environ.get("CSM_SESSION_IDLE", 45 * 60))
# وقتی سامانه پشت HTTPS اجرا می‌شود این مقدار را 1 بگذارید
COOKIE_SECURE = os.environ.get("CSM_COOKIE_SECURE", "0") == "1"
# strict امن‌ترین حالت است؛ اگر سامانه داخل iframe سرویس دیگری نمایش داده می‌شود
# باید none باشد و همزمان COOKIE_SECURE نیز فعال شود.
COOKIE_SAMESITE = os.environ.get("CSM_COOKIE_SAMESITE", "strict").lower()
if COOKIE_SAMESITE not in ("strict", "lax", "none"):
    COOKIE_SAMESITE = "strict"
# در استقرار عملیاتی مقدار 'none' را بگذارید تا جاسازی در iframe مسدود شود.
FRAME_ANCESTORS = os.environ.get("CSM_FRAME_ANCESTORS", "'self'")

# --- محدودسازی تلاش ورود ---
LOGIN_MAX_ATTEMPTS = int(os.environ.get("CSM_LOGIN_MAX_ATTEMPTS", 5))
LOGIN_WINDOW_SECONDS = int(os.environ.get("CSM_LOGIN_WINDOW", 300))
LOGIN_LOCK_SECONDS = int(os.environ.get("CSM_LOGIN_LOCK", 900))

# --- اعتماد به سرآیند X-Forwarded-For ---
# فقط وقتی سامانه پشت reverse proxy (nginx و…) است این مقدار را 1 بگذارید؛
# در حالت پیش‌فرض (0) آدرس واقعی اتصال استفاده می‌شود تا قابل جعل نباشد.
TRUST_PROXY = os.environ.get("CSM_TRUST_PROXY", "0") == "1"

# --- سقف حجم بدنهٔ JSON درخواست‌های API (بایت) ---
MAX_JSON_BODY = int(os.environ.get("CSM_MAX_JSON_BODY", 8 * 1024 * 1024))

# --- ارتباط با دستگاه ---
SSH_TIMEOUT = int(os.environ.get("CSM_SSH_TIMEOUT", 25))
SSH_CONN_TIMEOUT = int(os.environ.get("CSM_SSH_CONN_TIMEOUT", 12))
# حالت فقط-خواندنی سراسری: هیچ دستوری روی دستگاه اعمال نمی‌شود
READ_ONLY_MODE = os.environ.get("CSM_READ_ONLY", "0") == "1"

MIN_PASSWORD_LENGTH = 10

for _d in (DATA_DIR, BACKUP_DIR):
    _d.mkdir(parents=True, exist_ok=True)
