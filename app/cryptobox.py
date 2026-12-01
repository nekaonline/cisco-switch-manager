"""رمزنگاری اطلاعات حساس (گذرواژه دستگاه‌ها، کلیدهای RADIUS/SNMP) در حالت ذخیره‌سازی.

کلید اصلی یا از متغیر محیطی CSM_MASTER_KEY خوانده می‌شود یا یک‌بار تولید و
با دسترسی 0600 در مسیر داده ذخیره می‌گردد.
"""
from __future__ import annotations

import contextlib
import base64
import hashlib
import os
import stat

from cryptography.fernet import Fernet, InvalidToken

from .settings import KEY_PATH


def _load_key() -> bytes:
    env_key = os.environ.get("CSM_MASTER_KEY")
    if env_key:
        digest = hashlib.sha256(env_key.encode("utf-8")).digest()
        return base64.urlsafe_b64encode(digest)

    if KEY_PATH.exists():
        return KEY_PATH.read_bytes().strip()

    key = Fernet.generate_key()
    KEY_PATH.write_bytes(key)
    with contextlib.suppress(OSError):  # فایل‌سیستم‌های بدون پشتیبانی از chmod
        KEY_PATH.chmod(stat.S_IRUSR | stat.S_IWUSR)  # 0600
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
