"""رمزنگاری اطلاعات حساس (گذرواژه دستگاه‌ها، کلیدهای RADIUS/SNMP) در حالت ذخیره‌سازی.

کلید اصلی یا از متغیر محیطی CSM_MASTER_KEY خوانده می‌شود یا یک‌بار تولید و
با دسترسی 0600 در مسیر داده ذخیره می‌گردد.
"""
from __future__ import annotations

import base64
import contextlib
import hashlib
import os
import stat
import subprocess

from cryptography.fernet import Fernet, InvalidToken

from .settings import KEY_PATH

IS_WINDOWS = os.name == "nt"


def _restrict_permissions() -> None:
    """محدودسازی دسترسی فایل کلید به کاربر جاری.

    روی لینوکس/مک با chmod 0600 و روی ویندوز با فهرست کنترل دسترسی (ACL) انجام
    می‌شود؛ chmod روی ویندوز عملاً بی‌اثر است و فقط پرچم فقط-خواندنی را تغییر می‌دهد.
    """
    if not IS_WINDOWS:
        with contextlib.suppress(OSError):
            KEY_PATH.chmod(stat.S_IRUSR | stat.S_IWUSR)  # 0600
        return
    user = os.environ.get("USERNAME") or ""
    if not user:
        return
    with contextlib.suppress(OSError, subprocess.SubprocessError):
        # حذف ارث‌بری و دادن دسترسی کامل فقط به کاربر جاری
        subprocess.run(["icacls", str(KEY_PATH), "/inheritance:r",
                        "/grant:r", f"{user}:(F)"],
                       capture_output=True, timeout=10, check=False,
                       creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0))


def _load_key() -> bytes:
    env_key = os.environ.get("CSM_MASTER_KEY")
    if env_key:
        digest = hashlib.sha256(env_key.encode("utf-8")).digest()
        return base64.urlsafe_b64encode(digest)

    if KEY_PATH.exists():
        return KEY_PATH.read_bytes().strip()

    key = Fernet.generate_key()
    KEY_PATH.write_bytes(key)
    _restrict_permissions()
    return key


_FERNET = Fernet(_load_key())

PREFIX = "enc:v1:"


def encrypt(value: str | None) -> str:
    """رمزگذاری یک رشته. مقدار خالی بدون تغییر برمی‌گردد."""
    if not value:
        return ""
    if value.startswith(PREFIX):
        return value
    return PREFIX + _FERNET.encrypt(value.encode("utf-8")).decode("ascii")


def decrypt(value: str | None) -> str:
    """رمزگشایی. در صورت نامعتبر بودن، رشته خالی برمی‌گردد."""
    if not value:
        return ""
    if not value.startswith(PREFIX):
        return value
    try:
        return _FERNET.decrypt(value[len(PREFIX):].encode("ascii")).decode("utf-8")
    except (InvalidToken, ValueError):
        return ""


def mask(value: str | None, keep: int = 0) -> str:
    """نمایش پوشانده‌شده برای رابط کاربری."""
    if not value:
        return ""
    if keep <= 0:
        return "••••••••"
    return value[:keep] + "••••••"
