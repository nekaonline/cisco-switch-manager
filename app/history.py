"""تاریخچه ویرایش پیکربندی در سامانه (مدل نیت).

هر بار که کاربر بخشی از پیکربندی را ذخیره می‌کند، تفاوت دقیق مقدار قبلی و بعدی
محاسبه و با نام کاربر و زمان ثبت می‌شود. برخلاف «نسخه‌های پشتیبان» که عکس کامل
پیکربندی دستگاه هستند، این تاریخچه نشان می‌دهد **چه کسی چه فیلدی را چگونه
تغییر داده** است.
"""
from __future__ import annotations

import json
from typing import Any

from . import db
from .schema import SECTIONS

SECTION_TITLES = dict(SECTIONS)

# فیلدهایی که مقدارشان هرگز نباید در تاریخچه ثبت شود
SECRET_KEYS = {
    "secret", "enable_secret", "key", "auth_key", "priv_key", "password",
    "password_enc", "secret_enc", "shared_secret",
}

MAX_VALUE_LEN = 200
MAX_CHANGES = 400


def _is_secret(path: str) -> bool:
    last = path.rsplit(".", 1)[-1]
    return last in SECRET_KEYS


# مقداری که به‌جای رمز واقعی برای نقش «بیننده» نمایش داده می‌شود — به‌اندازه
# کافی طولانی که از هر اعتبارسنج رمز (V.secret) با موفقیت عبور کند و موتور
# تولید پیکربندی هشدار کاذب «رمز تعیین نشده» ندهد.
MASK_PLACEHOLDER = "REDACTED-VIEWER-0000"


def mask_secret_fields(value: Any) -> Any:
    """جایگزینی بازگشتی مقادیر حساس مدل نیت با یک مقدار پوششی یکسان.

    برای نمایش پیکربندی (یا پیش‌نمایش تولیدشده از آن) به کاربرانی با نقش
    «بیننده» استفاده می‌شود که نباید رمز enable، کلید RADIUS/SNMP/NTP یا
    گذرواژه کاربران محلی را به‌صورت متن‌باز ببینند، اما باید بتوانند ساختار
    کلی پیکربندی را مرور کنند. رمز خالی («تعیین نشده») خالی باقی می‌ماند تا
    هشدارهای مرتبط با نبود رمز هم‌چنان درست نمایش داده شوند.
    """
    if isinstance(value, dict):
        out = {}
        for k, v in value.items():
            if k in SECRET_KEYS and isinstance(v, str) and v:
                out[k] = MASK_PLACEHOLDER
            else:
                out[k] = mask_secret_fields(v)
        return out
    if isinstance(value, list):
        return [mask_secret_fields(v) for v in value]
    return value


def _fmt(value: Any) -> str:
    if value is None:
        return "—"
    if isinstance(value, bool):
        return "فعال" if value else "غیرفعال"
    if isinstance(value, (int, float)):
        return str(value)
    if isinstance(value, str):
        return (value[:MAX_VALUE_LEN] + "…") if len(value) > MAX_VALUE_LEN else (value or "—")
    if isinstance(value, list):
        return f"فهرست با {len(value)} مورد"
    if isinstance(value, dict):
        return f"شیء با {len(value)} کلید"
    return str(value)[:MAX_VALUE_LEN]


def diff_intent(before: dict | None, after: dict,
                prefix: str = "") -> list[dict[str, str]]:
    """تفاوت بازگشتی دو سند نیت؛ مقادیر حساس پوشانده می‌شوند."""
    changes: list[dict[str, str]] = []
    before = before or {}

    def walk(old: Any, new: Any, path: str) -> None:
        if len(changes) >= MAX_CHANGES:
            return
        if isinstance(new, dict) and isinstance(old, dict):
            for key in sorted(set(old) | set(new)):
                walk(old.get(key), new.get(key), f"{path}.{key}" if path else key)
            return
        if isinstance(new, list) and isinstance(old, list):
            if len(old) != len(new):
                changes.append({"path": path,
                                "before": f"{len(old)} مورد",
                                "after": f"{len(new)} مورد"})
                return
            for idx, (o, n) in enumerate(zip(old, new, strict=False)):
                walk(o, n, f"{path}[{idx}]")
            return
        if old != new:
            if _is_secret(path):
                changes.append({"path": path, "before": "••••••", "after": "••••••",
                                "secret": "1"})
            else:
                changes.append({"path": path, "before": _fmt(old), "after": _fmt(new)})

    walk(before, after, prefix)
    return changes


def summarize(changes: list[dict[str, str]], sections: list[str]) -> str:
    """خلاصه فارسی کوتاه از تغییرات."""
    if not changes:
        return "بدون تغییر مؤثر"
    names = "، ".join(SECTION_TITLES.get(s, s) for s in sections[:4])
    more = f" و {len(sections) - 4} بخش دیگر" if len(sections) > 4 else ""
    secret_count = sum(1 for c in changes if c.get("secret"))
    extra = f" (شامل {secret_count} مقدار محرمانه)" if secret_count else ""
    return f"{len(changes)} تغییر در {names}{more}{extra}"


def sections_from_changes(changes: list[dict[str, str]]) -> list[str]:
    """بخش‌های واقعاً تغییریافته را از مسیر تغییرها استخراج می‌کند."""
    found: list[str] = []
    for change in changes:
        top = change["path"].split(".", 1)[0].split("[", 1)[0]
        if top and top not in found:
            found.append(top)
    return found


def record(device_id: int, before: dict | None, after: dict,
           sections: list[str] | None, username: str) -> int | None:
    """ثبت یک ویرایش. اگر تغییری نبود، چیزی ثبت نمی‌شود.

    فهرست بخش‌ها از خودِ تغییرها استخراج می‌شود تا فقط بخش‌هایی که واقعاً عوض
    شده‌اند ثبت گردند، نه هر بخشی که در درخواست ذخیره آمده است.
    """
    changes = diff_intent(before, after)
    if not changes:
        return None
    touched = sections_from_changes(changes)
    if sections:
        ordered = [s for s in sections if s in touched]
        touched = ordered + [s for s in touched if s not in ordered]
    return db.execute(
        "INSERT INTO intent_history(device_id, sections, summary, changes, payload, "
        "created_at, created_by) VALUES(?,?,?,?,?,?,?)",
        (device_id, ",".join(touched), summarize(changes, touched),
         json.dumps(changes, ensure_ascii=False),
         json.dumps(after, ensure_ascii=False), db.now(), username))


def list_history(device_id: int, limit: int = 100) -> list[dict[str, Any]]:
    rows = db.query(
        "SELECT id, sections, summary, created_at, created_by, "
        "       length(changes) AS size FROM intent_history "
        "WHERE device_id=? ORDER BY created_at DESC, id DESC LIMIT ?",
        (device_id, limit))
    items = db.rows_to_list(rows)
    for item in items:
        keys = [s for s in (item["sections"] or "").split(",") if s]
        item["section_titles"] = [SECTION_TITLES.get(k, k) for k in keys]
    return items


def get_entry(entry_id: int) -> dict[str, Any] | None:
    row = db.query_one("SELECT * FROM intent_history WHERE id=?", (entry_id,))
    if not row:
        return None
    out = dict(row)
    try:
        out["changes"] = json.loads(out["changes"])
    except json.JSONDecodeError:
        out["changes"] = []
    try:
        out["payload"] = json.loads(out["payload"])
    except json.JSONDecodeError:
        out["payload"] = {}
    keys = [s for s in (out["sections"] or "").split(",") if s]
    out["section_titles"] = [SECTION_TITLES.get(k, k) for k in keys]
    return out


def prune(device_id: int, keep: int = 200) -> int:
    keep = max(20, int(keep or 200))
    rows = db.query(
        "SELECT id FROM intent_history WHERE device_id=? "
        "ORDER BY created_at DESC, id DESC LIMIT -1 OFFSET ?", (device_id, keep))
    for row in rows:
        db.execute("DELETE FROM intent_history WHERE id=?", (row["id"],))
    return len(rows)
