"""احراز هویت، نشست و کنترل دسترسی سامانه."""
from __future__ import annotations

import hmac
import re
import secrets
import subprocess
import time
from typing import Any

from fastapi import HTTPException, Request
from passlib.context import CryptContext

from . import db
from .settings import (
    LOGIN_LOCK_SECONDS,
    LOGIN_MAX_ATTEMPTS,
    LOGIN_WINDOW_SECONDS,
    SESSION_COOKIE,
    SESSION_IDLE_SECONDS,
    SESSION_TTL_SECONDS,
)

pwd_context = CryptContext(schemes=["bcrypt"], deprecated="auto", bcrypt__rounds=12)

ROLE_LEVEL = {"viewer": 1, "operator": 2, "admin": 3}


def hash_password(password: str) -> str:
    return pwd_context.hash(password)


def verify_password(password: str, hashed: str) -> bool:
    try:
        return pwd_context.verify(password, hashed)
    except Exception:
        return False


def client_ip(request: Request) -> str:
    fwd = request.headers.get("x-forwarded-for", "")
    if fwd:
        return fwd.split(",")[0].strip()[:45]
    return (request.client.host if request.client else "")[:45]


_ARP_LINE = re.compile(
    r"^\S*\s*\(?(\d{1,3}(?:\.\d{1,3}){3})\)?\s.*?\b([0-9a-fA-F]{2}(?::[0-9a-fA-F]{2}){5})\b")
_MAC_CACHE: dict[str, tuple[str, float]] = {}
_MAC_TTL = 120.0


def client_mac(ip: str) -> str:
    """آدرس MAC کاربر از جدول ARP سیستم‌عامل سرور.

    تنها زمانی مقدار دارد که کاربر در همان شبکه محلیِ سرور باشد؛ اگر ترافیک از
    مسیریاب یا پراکسی عبور کرده باشد، MAC واقعی کاربر در دسترس نیست و رشته
    خالی برمی‌گردد. این یک محدودیت ذاتی شبکه است، نه نقص سامانه.
    """
    if not ip or ip in ("127.0.0.1", "::1", ""):
        return ""
    now = time.monotonic()
    cached = _MAC_CACHE.get(ip)
    if cached and now - cached[1] < _MAC_TTL:
        return cached[0]

    mac = ""
    try:
        with open("/proc/net/arp", encoding="utf-8") as fh:
            next(fh, None)  # سرآیند
            for line in fh:
                parts = line.split()
                if len(parts) >= 4 and parts[0] == ip and parts[3] != "00:00:00:00:00:00":
                    mac = parts[3].lower()
                    break
    except OSError:
        pass

    if not mac:
        try:
            out = subprocess.run(["arp", "-n", ip], capture_output=True, text=True,
                                 timeout=1.5, check=False).stdout
            for line in out.splitlines():
                m = _ARP_LINE.match(line.strip())
                if m and m.group(1) == ip:
                    mac = m.group(2).lower()
                    break
        except (OSError, subprocess.SubprocessError):
            pass

    _MAC_CACHE[ip] = (mac, now)
    if len(_MAC_CACHE) > 512:
        _MAC_CACHE.clear()
    return mac


def client_fingerprint(request: Request) -> dict[str, str]:
    """مجموعه شناسه‌های کاربر برای ثبت در سابقه ورود و حسابرسی."""
    ip = client_ip(request)
    return {
        "ip": ip,
        "mac": client_mac(ip),
        "user_agent": (request.headers.get("user-agent") or "")[:250],
    }


# --------------------------------------------------------- محدودسازی ورود
def is_locked(ip: str, username: str) -> int:
    """در صورت قفل بودن، تعداد ثانیه باقی‌مانده را برمی‌گرداند."""
    since = db.now() - LOGIN_WINDOW_SECONDS
    row = db.query_one(
        "SELECT COUNT(*) AS c, MAX(ts) AS last FROM login_attempts "
        "WHERE ok=0 AND ts>? AND (ip=? OR username=?)",
        (since, ip, username),
    )
    if row and row["c"] >= LOGIN_MAX_ATTEMPTS:
        elapsed = db.now() - (row["last"] or 0)
        remaining = LOGIN_LOCK_SECONDS - elapsed
        if remaining > 0:
            return remaining
    return 0


def record_attempt(username: str, ok: bool, fingerprint: dict[str, str],
                   reason: str = "") -> None:
    db.execute(
        "INSERT INTO login_attempts(username, ip, mac, hostname, user_agent, reason, "
        "ok, ts) VALUES(?,?,?,?,?,?,?,?)",
        (username[:64], fingerprint.get("ip", ""), fingerprint.get("mac", ""),
         fingerprint.get("hostname", ""), fingerprint.get("user_agent", ""),
         reason[:120], 1 if ok else 0, db.now()))
    db.execute("DELETE FROM login_attempts WHERE ts < ?", (db.now() - 90 * 86400,))


def login_history(limit: int = 200, username: str = "") -> list[dict[str, Any]]:
    if username:
        rows = db.query(
            "SELECT * FROM login_attempts WHERE username=? ORDER BY ts DESC LIMIT ?",
            (username, limit))
    else:
        rows = db.query("SELECT * FROM login_attempts ORDER BY ts DESC LIMIT ?",
                        (limit,))
    return db.rows_to_list(rows)


# -------------------------------------------------------------------- نشست
def create_session(user_id: int, ip: str, user_agent: str) -> tuple[str, str]:
    token = secrets.token_urlsafe(48)
    csrf = secrets.token_urlsafe(32)
    now = db.now()
    db.execute(
        "INSERT INTO sessions(token, user_id, csrf, created_at, last_seen, ip, user_agent) "
        "VALUES(?,?,?,?,?,?,?)",
        (token, user_id, csrf, now, now, ip, user_agent[:200]),
    )
    db.execute("DELETE FROM sessions WHERE created_at < ?", (now - SESSION_TTL_SECONDS,))
    return token, csrf


def destroy_session(token: str) -> None:
    db.execute("DELETE FROM sessions WHERE token=?", (token,))


def current_user(request: Request) -> dict[str, Any] | None:
    token = request.cookies.get(SESSION_COOKIE)
    if not token:
        return None
    row = db.query_one(
        "SELECT s.token, s.csrf, s.created_at, s.last_seen, u.id, u.username, "
        "u.full_name, u.role, u.is_active "
        "FROM sessions s JOIN users u ON u.id = s.user_id WHERE s.token=?",
        (token,),
    )
    if not row:
        return None
    now = db.now()
    if now - row["created_at"] > SESSION_TTL_SECONDS or now - row["last_seen"] > SESSION_IDLE_SECONDS:
        destroy_session(token)
        return None
    if not row["is_active"]:
        destroy_session(token)
        return None
    db.execute("UPDATE sessions SET last_seen=? WHERE token=?", (now, token))
    return {
        "id": row["id"], "username": row["username"], "full_name": row["full_name"],
        "role": row["role"], "csrf": row["csrf"], "token": row["token"],
    }


def require_user(request: Request) -> dict[str, Any]:
    user = current_user(request)
    if not user:
        raise HTTPException(status_code=401, detail="برای ادامه باید وارد سامانه شوید.")
    return user


def require_role(request: Request, minimum: str) -> dict[str, Any]:
    user = require_user(request)
    if ROLE_LEVEL.get(user["role"], 0) < ROLE_LEVEL[minimum]:
        raise HTTPException(status_code=403, detail="سطح دسترسی شما برای این عملیات کافی نیست.")
    return user


def verify_csrf(request: Request, user: dict[str, Any]) -> None:
    sent = request.headers.get("x-csrf-token", "")
    if not sent or not hmac.compare_digest(sent, user["csrf"]):
        raise HTTPException(status_code=403, detail="نشانه CSRF نامعتبر است؛ صفحه را تازه کنید.")


def has_any_user() -> bool:
    row = db.query_one("SELECT COUNT(*) AS c FROM users")
    return bool(row and row["c"] > 0)


def create_user(username: str, password: str, full_name: str = "",
                role: str = "admin") -> int:
    if role not in ROLE_LEVEL:
        role = "viewer"
    return db.execute(
        "INSERT INTO users(username, password_hash, full_name, role, is_active, created_at) "
        "VALUES(?,?,?,?,1,?)",
        (username, hash_password(password), full_name, role, db.now()),
    )


def authenticate(username: str, password: str) -> dict[str, Any] | None:
    row = db.query_one("SELECT * FROM users WHERE username=? AND is_active=1", (username,))
    if not row:
        # مقایسه ساختگی برای یکسان‌سازی زمان پاسخ
        pwd_context.dummy_verify() if hasattr(pwd_context, "dummy_verify") else \
            verify_password(password, "$2b$12$" + "x" * 53)
        return None
    if not verify_password(password, row["password_hash"]):
        return None
    db.execute("UPDATE users SET last_login=? WHERE id=?", (db.now(), row["id"]))
    return dict(row)
