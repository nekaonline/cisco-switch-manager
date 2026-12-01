"""مدیریت نقش دستگاه متصل به پورت (POS، رادیولوژی، دوربین و …).

این نقش‌ها مستقل از «نقش فنی پورت» (دسترسی/ترانک/آپلینک) هستند و مشخص می‌کنند
چه نوع دستگاهی پشت پورت است. هر نقش رنگ، VLAN پیشنهادی، سیاست Zero-Trust و
تنظیم استثنای DHCP دارد و در نمای کلی پورت‌ها با همان رنگ نمایش داده می‌شود.
"""
from __future__ import annotations

import re
from typing import Any

from . import db
from . import validators as V

COLOR_RE = re.compile(r"^#[0-9a-fA-F]{6}$")

# نقش‌های پیش‌فرض که در نخستین اجرا ساخته می‌شوند
BUILTIN_ROLES: list[dict[str, Any]] = [
    {"key": "workstation", "title": "ایستگاه کاری", "color": "#4f7cff", "icon": "💻",
     "description": "رایانه کاربران عادی", "ps_maximum": 3, "sort_order": 10},
    {"key": "ip-phone", "title": "تلفن IP", "color": "#22d3ee", "icon": "☎️",
     "description": "تلفن تحت شبکه با VLAN صوت", "ps_maximum": 3, "sort_order": 20},
    {"key": "printer", "title": "چاپگر", "color": "#f59e0b", "icon": "🖨️",
     "description": "چاپگر شبکه با MAC ثابت", "ps_maximum": 1,
     "zt_policy": "internal-only", "sort_order": 30},
    {"key": "pos", "title": "دستگاه POS", "color": "#16a34a", "icon": "💳",
     "description": "پایانه فروش — فقط ارتباط با سرور پرداخت", "ps_maximum": 1,
     "zt_policy": "restricted", "sort_order": 40},
    {"key": "medical", "title": "تجهیزات پزشکی", "color": "#ec4899", "icon": "🩺",
     "description": "دستگاه‌های پزشکی عمومی", "ps_maximum": 1,
     "zt_policy": "restricted", "sort_order": 50},
    {"key": "radiology", "title": "دستگاه رادیولوژی", "color": "#a855f7", "icon": "🩻",
     "description": "تجهیزات تصویربرداری و PACS — ترافیک حجیم و حساس",
     "ps_maximum": 1, "zt_policy": "restricted", "sort_order": 60},
    {"key": "cctv", "title": "دوربین مداربسته", "color": "#ef4444", "icon": "📹",
     "description": "دوربین IP — بدون دسترسی به شبکه داخلی", "ps_maximum": 1,
     "zt_policy": "restricted", "dhcp_exclude": 0, "sort_order": 70},
    {"key": "server", "title": "سرور", "color": "#14b8a6", "icon": "🖥️",
     "description": "سرور با آدرس ثابت", "ps_maximum": 0,
     "dhcp_exclude": 1, "sort_order": 80},
    {"key": "ap", "title": "اکسس‌پوینت", "color": "#8b5cf6", "icon": "📶",
     "description": "نقطه دسترسی بی‌سیم", "ps_maximum": 0, "sort_order": 90},
    {"key": "guest", "title": "مهمان", "color": "#64748b", "icon": "🌍",
     "description": "دستگاه مهمان — فقط اینترنت", "ps_maximum": 2,
     "zt_policy": "internet-only", "sort_order": 100},
    {"key": "iot", "title": "تجهیز IoT", "color": "#eab308", "icon": "🔌",
     "description": "سنسور، کنترلر و تجهیزات هوشمند", "ps_maximum": 1,
     "zt_policy": "restricted", "sort_order": 110},
    {"key": "unassigned", "title": "تعیین‌نشده", "color": "#475569", "icon": "❔",
     "description": "هنوز نقشی برای این پورت مشخص نشده", "sort_order": 999},
]


def seed_builtin() -> int:
    """ساخت نقش‌های پیش‌فرض در نخستین اجرا (بدون بازنویسی تغییرات کاربر)."""
    existing = {r["key"] for r in db.query("SELECT key FROM port_roles")}
    added = 0
    for role in BUILTIN_ROLES:
        if role["key"] in existing:
            continue
        db.execute(
            "INSERT INTO port_roles(key, title, color, icon, description, vlan, "
            "zt_policy, ps_maximum, dhcp_exclude, builtin, sort_order, created_at, "
            "created_by) VALUES(?,?,?,?,?,?,?,?,?,1,?,?,'سامانه')",
            (role["key"], role["title"], role["color"], role.get("icon", ""),
             role.get("description", ""), role.get("vlan", 0),
             role.get("zt_policy", ""), role.get("ps_maximum", 0),
             role.get("dhcp_exclude", 0), role.get("sort_order", 100), db.now()))
        added += 1
    return added


def list_roles() -> list[dict[str, Any]]:
    rows = db.query("SELECT * FROM port_roles ORDER BY sort_order, title COLLATE NOCASE")
    return db.rows_to_list(rows)


def role_map() -> dict[str, dict[str, Any]]:
    return {r["key"]: r for r in list_roles()}


def get(key: str) -> dict[str, Any] | None:
    row = db.query_one("SELECT * FROM port_roles WHERE key=?", (key,))
    return dict(row) if row else None


def _validate(data: dict[str, Any], key_required: bool = True) -> dict[str, Any]:
    out: dict[str, Any] = {}
    if key_required:
        out["key"] = V.name(data.get("key"), "شناسه نقش").lower()
    out["title"] = V.safe_text(data.get("title"), "عنوان نقش", 60, allow_empty=False)
    color = str(data.get("color") or "#4f7cff").strip()
    if not COLOR_RE.match(color):
        raise V.ValidationError("رنگ", "قالب رنگ باید مانند #4f7cff باشد")
    out["color"] = color.lower()
    icon = str(data.get("icon") or "").strip()
    if len(icon) > 8:
        raise V.ValidationError("نماد", "نماد باید حداکثر چند کاراکتر باشد")
    # نماد در رابط کاربری نمایش داده می‌شود؛ کاراکترهای ساختاری HTML ممنوع‌اند
    if any(ch in icon for ch in "<>&\"'\\/`="):
        raise V.ValidationError("نماد", "نماد نباید شامل کاراکترهای HTML باشد")
    out["icon"] = icon
    out["description"] = V.safe_text(data.get("description"), "توضیح", 200)
    out["vlan"] = V.integer(data.get("vlan", 0), "VLAN پیشنهادی", 0, 4094, 0)
    out["zt_policy"] = V.choice(
        data.get("zt_policy", ""), "سیاست Zero-Trust",
        ["", "full-access", "internet-only", "internal-only", "restricted",
         "quarantine", "isolated"], "")
    out["ps_maximum"] = V.integer(data.get("ps_maximum", 0), "حداکثر MAC", 0, 132, 0)
    out["dhcp_exclude"] = 1 if V.boolean(data.get("dhcp_exclude"), False) else 0
    out["sort_order"] = V.integer(data.get("sort_order", 100), "ترتیب", 0, 9999, 100)
    return out


def create(data: dict[str, Any], username: str) -> int:
    fields = _validate(data)
    if get(fields["key"]):
        raise V.ValidationError("شناسه نقش", "این شناسه قبلاً استفاده شده است")
    return db.execute(
        "INSERT INTO port_roles(key, title, color, icon, description, vlan, zt_policy, "
        "ps_maximum, dhcp_exclude, builtin, sort_order, created_at, created_by) "
        "VALUES(?,?,?,?,?,?,?,?,?,0,?,?,?)",
        (fields["key"], fields["title"], fields["color"], fields["icon"],
         fields["description"], fields["vlan"], fields["zt_policy"],
         fields["ps_maximum"], fields["dhcp_exclude"], fields["sort_order"],
         db.now(), username))


def update(key: str, data: dict[str, Any]) -> None:
    role = get(key)
    if not role:
        raise V.ValidationError("نقش", "نقش موردنظر یافت نشد")
    fields = _validate(data, key_required=False)
    db.execute(
        "UPDATE port_roles SET title=?, color=?, icon=?, description=?, vlan=?, "
        "zt_policy=?, ps_maximum=?, dhcp_exclude=?, sort_order=? WHERE key=?",
        (fields["title"], fields["color"], fields["icon"], fields["description"],
         fields["vlan"], fields["zt_policy"], fields["ps_maximum"],
         fields["dhcp_exclude"], fields["sort_order"], key))


def delete(key: str) -> None:
    role = get(key)
    if not role:
        raise V.ValidationError("نقش", "نقش موردنظر یافت نشد")
    if role["builtin"]:
        raise V.ValidationError("نقش", "نقش‌های پیش‌فرض سامانه قابل حذف نیستند")
    db.execute("DELETE FROM port_roles WHERE key=?", (key,))


def usage_counts(intents: list[dict[str, Any]]) -> dict[str, int]:
    """شمارش استفاده از هر نقش در میان پیکربندی دستگاه‌ها."""
    counts: dict[str, int] = {}
    for intent in intents:
        for port in (intent.get("interfaces", {}) or {}).get("list", []) or []:
            key = port.get("device_role") or ""
            if key:
                counts[key] = counts.get(key, 0) + 1
    return counts
