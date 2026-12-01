"""احراز هویت، نشست و کنترل دسترسی سامانه."""
from __future__ import annotations

import hmac
import secrets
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


def record_attempt(username: str, ip: str, ok: bool) -> None:
    db.execute("INSERT INTO login_attempts(username, ip, ok, ts) VALUES(?,?,?,?)",
               (username[:64], ip, 1 if ok else 0, db.now()))
    db.execute("DELETE FROM login_attempts WHERE ts < ?", (db.now() - 7 * 86400,))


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
