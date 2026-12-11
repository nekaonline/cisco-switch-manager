"""موتور مانیتورینگ هوشمند و هشدار (آلارم).

هر «قاعده» شرطی فنی یا امنیتی را روی داده‌های موجود در پایگاه داده بررسی
می‌کند — بدون نیاز به اتصال زنده به دستگاه — و در صورت نقض، یک رکورد در جدول
`alerts` ثبت می‌کند. ارزیابی هر چند دقیقه یک‌بار توسط `scheduler.py` در
پس‌زمینه تکرار می‌شود (نگاه کنید به `evaluate_all`).

دو نوع قاعده داریم:

* **state (وضعیتی):** شرطی که در هر لحظه یا برقرار است یا نیست — مثل «پورت در
  حالت Err-Disabled است» یا «امتیاز امنیتی زیر آستانه است». وقتی شرط دیگر
  برقرار نباشد، هشدار **خودکار برطرف (resolved)** می‌شود.
* **event (رویدادی):** یک اتفاق مشخص که یک‌بار رخ می‌دهد — مثل «افت ناگهانی
  امتیاز امنیتی» یا «یافته بحرانی جدید». این‌ها فقط یک‌بار ثبت می‌شوند و تا
  تأیید یا برطرف‌سازی دستی توسط کاربر باقی می‌مانند.

هر قاعده با `key` یکتا در جدول `alert_rules` قابل فعال/غیرفعال کردن و تنظیم
آستانه است؛ در نبود رکورد تنظیمات، مقادیر پیش‌فرض خود قاعده استفاده می‌شود.

استثنا: قاعده «port_device_fanout» در صورت فعال بودن پارامتر `auto_disable`،
علاوه بر ثبت هشدار، با یک اتصال SSH کوتاه پورت متخلف را خاموش می‌کند (نگاه
کنید به `_auto_disable_port`). این تنها قاعده‌ای است که به دستگاه زنده متصل
می‌شود؛ بقیه قواعد کاملاً بر پایه داده‌های از پیش ذخیره‌شده عمل می‌کنند.
"""
from __future__ import annotations

import json
from collections.abc import Callable
from dataclasses import dataclass, field
from typing import Any

from . import db, platforms
from . import device as dev
from . import validators as V
from .cryptobox import decrypt

SEVERITY_FA = {"critical": "بحرانی", "high": "بالا", "medium": "متوسط", "low": "پایین"}
CATEGORY_FA = {
    "link": "سلامت لینک", "device": "دسترس‌پذیری دستگاه", "security": "امنیت",
    "auth": "احراز هویت", "backup": "پشتیبان‌گیری", "config": "یکپارچگی پیکربندی",
    "hardware": "سلامت سخت‌افزار",
}

# نقش‌های فنی پورت که ذاتاً یا به‌عمد چند دستگاه پشت آن‌ها وجود دارد و باید از
# هشدار «تعداد دستگاه غیرمجاز» مستثنی باشند.
FANOUT_EXEMPT_ROLES = frozenset({
    "trunk", "uplink", "access-ap", "access-voice", "routed", "unused", "access-switch",
})
CISCO_ONLY_ALERT_RULES = frozenset({
    "low_security_score", "security_score_drop", "new_critical_finding",
    "port_security_violation",
})


@dataclass
class Finding:
    """یک نمونه نقض‌شده از یک قاعده."""
    fingerprint: str
    title: str
    detail: str
    device_id: int | None = None
    severity: str | None = None  # None = شدت پیش‌فرض قاعده استفاده شود
    context: dict[str, Any] = field(default_factory=dict)


@dataclass
class RuleMeta:
    key: str
    title: str
    description: str
    category: str
    severity: str
    kind: str  # state | event | external
    params: dict[str, dict[str, Any]]
    fn: Callable[[dict[str, Any]], list[Finding]] | None = None


RULES: dict[str, RuleMeta] = {}


def rule(key: str, title: str, description: str, category: str, severity: str,
        kind: str = "state", params: dict[str, dict[str, Any]] | None = None):
    """ثبت یک قاعده هشدار (دکوراتور)."""
    def wrapper(fn: Callable[[dict[str, Any]], list[Finding]]):
        RULES[key] = RuleMeta(key, title, description, category, severity, kind,
                              params or {}, fn)
        return fn
    return wrapper


def register_external(key: str, title: str, description: str, category: str,
                      severity: str) -> None:
    """ثبت یک قاعده «رویداد خارجی» که توسط ماژول دیگری صدا زده می‌شود
    (مثل شکست پشتیبان‌گیری که از scheduler.py اعلام می‌شود)، نه در چرخه ارزیابی."""
    RULES[key] = RuleMeta(key, title, description, category, severity, "external", {})


def _ago_fa(ts: int) -> str:
    if not ts:
        return "هرگز"
    s = db.now() - ts
    if s < 60:
        return "لحظاتی پیش"
    if s < 3600:
        return f"{s // 60} دقیقه پیش"
    if s < 86400:
        return f"{s // 3600} ساعت پیش"
    return f"{s // 86400} روز پیش"


def _safe_iface(name: str) -> str:
    try:
        return V.short_interface(name)
    except Exception:  # pragma: no cover - نام غیرمنتظره
        return name


# =================================================================== قواعد
@rule(
    "link_flapping", "پرش مکرر لینک (Flapping)",
    "تعداد تغییر وضعیت (بالا/پایین) یک پورت در بازه زمانی مشخص بیش از حد نرمال است؛"
    " معمولاً نشانه کابل یا SFP معیوب، حلقه شبکه یا تجهیز ناپایدار در سمت کاربر است.",
    "link", "high",
    params={
        "window_minutes": {"label": "بازه بررسی", "unit": "دقیقه", "type": "int",
                           "min": 5, "max": 1440, "default": 15},
        "max_transitions": {"label": "حداکثر تغییر وضعیت مجاز", "unit": "بار",
                            "type": "int", "min": 2, "max": 200, "default": 6},
    })
def r_link_flapping(params: dict) -> list[Finding]:
    window = V.integer(params.get("window_minutes", 15), "بازه", 1, 10080, 15)
    threshold = V.integer(params.get("max_transitions", 6), "آستانه", 1, 10000, 6)
    since = db.now() - window * 60
    rows = db.query(
        "SELECT le.device_id, le.interface, COUNT(*) c, d.name AS device_name "
        "FROM link_events le JOIN devices d ON d.id = le.device_id "
        "WHERE le.ts > ? GROUP BY le.device_id, le.interface HAVING c >= ?",
        (since, threshold))
    return [
        Finding(
            fingerprint=f"link_flapping:{r['device_id']}:{r['interface']}",
            title=f"پرش مکرر لینک روی {_safe_iface(r['interface'])}",
            detail=(f"پورت {r['interface']} دستگاه «{r['device_name']}» در "
                   f"{window} دقیقه گذشته {r['c']} بار تغییر وضعیت داده "
                   f"(آستانه: {threshold})."),
            device_id=r["device_id"],
            context={"interface": r["interface"], "count": r["c"], "window_minutes": window},
        )
        for r in rows
    ]


@rule(
    "port_errdisabled", "پورت در وضعیت Err-Disabled",
    "پورتی به‌دلیل نقض یکی از محافظت‌ها (BPDU Guard، Port-Security و…) خودکار"
    " خاموش شده است.",
    "link", "high")
def r_port_errdisabled(_params: dict) -> list[Finding]:
    rows = db.query(
        "SELECT ls.device_id, ls.interface, ls.since, d.name AS device_name "
        "FROM link_state ls JOIN devices d ON d.id = ls.device_id "
        "WHERE ls.state='err-disabled'")
    return [
        Finding(
            fingerprint=f"port_errdisabled:{r['device_id']}:{r['interface']}",
            title=f"پورت {_safe_iface(r['interface'])} در وضعیت Err-Disabled",
            detail=(f"پورت {r['interface']} دستگاه «{r['device_name']}» از "
                   f"{_ago_fa(r['since'])} در حالت Err-Disabled است."),
            device_id=r["device_id"], context={"interface": r["interface"]},
        )
        for r in rows
    ]


@rule(
    "device_unreachable", "دستگاه در دسترس نیست",
    "آخرین تلاش برای اتصال SSH یا پشتیبان‌گیری خودکار از این دستگاه ناموفق بوده است.",
    "device", "critical")
def r_device_unreachable(_params: dict) -> list[Finding]:
    rows = db.query("SELECT id, name, host FROM devices "
                    "WHERE last_status='unreachable' AND host != ''")
    return [
        Finding(
            fingerprint=f"device_unreachable:{r['id']}",
            title=f"دستگاه «{r['name']}» در دسترس نیست",
            detail=f"آخرین تلاش اتصال به {r['host']} ناموفق بوده است.",
            device_id=r["id"], context={"host": r["host"]},
        )
        for r in rows
    ]


@rule(
    "low_security_score", "امتیاز امنیتی پایین",
    "امتیاز ارزیابی امنیتی دستگاه زیر آستانه قابل‌قبول قرار دارد.",
    "security", "medium",
    params={"threshold": {"label": "حداقل امتیاز قابل‌قبول", "unit": "از ۱۰۰",
                          "type": "int", "min": 0, "max": 100, "default": 60}})
def r_low_security_score(params: dict) -> list[Finding]:
    threshold = V.integer(params.get("threshold", 60), "آستانه", 0, 100, 60)
    rows = db.query("SELECT id, name, device_type, risk_score FROM devices "
                    "WHERE risk_score >= 0 AND risk_score < ?", (threshold,))
    return [
        Finding(
            fingerprint=f"low_security_score:{r['id']}",
            title=f"امتیاز امنیتی «{r['name']}» پایین است",
            detail=f"امتیاز فعلی {r['risk_score']} است؛ کمتر از آستانه {threshold}.",
            device_id=r["id"],
            context={"score": r["risk_score"], "threshold": threshold},
        )
        for r in rows if platforms.is_cisco(r["device_type"])
    ]


@rule(
    "security_score_drop", "افت ناگهانی امتیاز امنیتی",
    "امتیاز امنیتی یک دستگاه نسبت به اسکن قبلی به‌مقدار قابل‌توجهی کاهش یافته"
    " است — معمولاً نشانه یک تغییر ناامن در پیکربندی.",
    "security", "high", kind="event",
    params={"min_drop": {"label": "حداقل افت قابل‌توجه", "unit": "واحد",
                         "type": "int", "min": 1, "max": 100, "default": 15}})
def r_security_score_drop(params: dict) -> list[Finding]:
    min_drop = V.integer(params.get("min_drop", 15), "آستانه", 1, 100, 15)
    out: list[Finding] = []
    for d in db.query("SELECT id, name, device_type FROM devices"):
        if not platforms.is_cisco(d["device_type"]):
            continue
        scans = db.query(
            "SELECT id, score FROM scans WHERE device_id=? "
            "ORDER BY created_at DESC, id DESC LIMIT 2", (d["id"],))
        if len(scans) < 2:
            continue
        latest, prev = scans[0], scans[1]
        drop = prev["score"] - latest["score"]
        if drop >= min_drop:
            out.append(Finding(
                fingerprint=f"security_score_drop:{d['id']}:{latest['id']}",
                title=f"افت ناگهانی امتیاز امنیتی «{d['name']}»",
                detail=(f"امتیاز امنیتی از {prev['score']} به {latest['score']} "
                       f"کاهش یافت (افت {drop} واحد نسبت به اسکن قبلی)."),
                device_id=d["id"],
                context={"from": prev["score"], "to": latest["score"], "drop": drop}))
    return out


@rule(
    "new_critical_finding", "یافته امنیتی بحرانی یا بالا — تازه",
    "در آخرین اسکن امنیتی، یافته‌ای با شدت بحرانی یا بالا ظاهر شده که در اسکن"
    " قبلی وجود نداشت.",
    "security", "critical", kind="event")
def r_new_critical_finding(_params: dict) -> list[Finding]:
    out: list[Finding] = []
    for d in db.query("SELECT id, name, device_type FROM devices"):
        if not platforms.is_cisco(d["device_type"]):
            continue
        scans = db.query(
            "SELECT id, findings FROM scans WHERE device_id=? "
            "ORDER BY created_at DESC, id DESC LIMIT 2", (d["id"],))
        if len(scans) < 2:
            continue
        latest, prev = scans[0], scans[1]
        try:
            latest_f = json.loads(latest["findings"])
            prev_ids = {f["rule_id"] for f in json.loads(prev["findings"])}
        except (json.JSONDecodeError, TypeError, KeyError):
            continue
        for f in latest_f:
            if f.get("rule_id") in prev_ids or f.get("severity") not in ("critical", "high"):
                continue
            out.append(Finding(
                fingerprint=f"new_critical_finding:{d['id']}:{latest['id']}:{f['rule_id']}",
                title=f"یافته امنیتی جدید در «{d['name']}»: {f['title']}",
                detail=f"قاعده {f['rule_id']} در آخرین اسکن ظاهر شد: {f['detail']}",
                device_id=d["id"], severity=f["severity"],
                context={"rule_id": f["rule_id"], "scan_id": latest["id"]}))
    return out


@rule(
    "login_brute_force", "تلاش مشکوک برای ورود (احتمال حمله Brute-Force)",
    "تعداد تلاش‌های ناموفق ورود از یک آدرس IP در بازه کوتاه، بیش از حد نرمال است.",
    "auth", "high",
    params={
        "window_minutes": {"label": "بازه بررسی", "unit": "دقیقه", "type": "int",
                           "min": 1, "max": 1440, "default": 10},
        "max_failed": {"label": "حداکثر تلاش ناموفق مجاز", "unit": "بار",
                      "type": "int", "min": 2, "max": 1000, "default": 5},
    })
def r_login_brute_force(params: dict) -> list[Finding]:
    window = V.integer(params.get("window_minutes", 10), "بازه", 1, 10080, 10)
    threshold = V.integer(params.get("max_failed", 5), "آستانه", 1, 10000, 5)
    since = db.now() - window * 60
    rows = db.query(
        "SELECT ip, COUNT(*) c FROM login_attempts "
        "WHERE ok=0 AND ts > ? AND ip != '' GROUP BY ip HAVING c >= ?",
        (since, threshold))
    return [
        Finding(
            fingerprint=f"login_brute_force:{r['ip']}",
            title=f"تلاش مشکوک ورود از {r['ip']}",
            detail=(f"{r['c']} تلاش ناموفق ورود از آدرس {r['ip']} در {window} "
                   f"دقیقه گذشته ثبت شده است."),
            device_id=None, context={"ip": r["ip"], "count": r["c"]},
        )
        for r in rows
    ]


@rule(
    "config_drift", "تغییر پیکربندی خارج از سامانه",
    "پیکربندی یک دستگاه نسبت به آخرین نسخه خوانده‌شده تغییر کرده، بدون اینکه"
    " این تغییر از طریق این سامانه (اعمال یا بازگردانی) ثبت شده باشد.",
    "config", "medium", kind="event")
def r_config_drift(_params: dict) -> list[Finding]:
    out: list[Finding] = []
    for d in db.query("SELECT id, name FROM devices WHERE host != ''"):
        snaps = db.query(
            "SELECT id, checksum, created_at FROM snapshots WHERE device_id=? "
            "AND source IN ('ssh','schedule') AND kind='running' "
            "ORDER BY created_at DESC, id DESC LIMIT 2", (d["id"],))
        if len(snaps) < 2:
            continue
        latest, prev = snaps[0], snaps[1]
        if not latest["checksum"] or not prev["checksum"]:
            continue
        if latest["checksum"] == prev["checksum"]:
            continue
        applied = db.query_one(
            "SELECT id FROM changes WHERE device_id=? AND mode='apply' AND status='ok' "
            "AND created_at BETWEEN ? AND ?",
            (d["id"], prev["created_at"], latest["created_at"]))
        restored = db.query_one(
            "SELECT id FROM restores WHERE device_id=? AND status='ok' "
            "AND created_at BETWEEN ? AND ?",
            (d["id"], prev["created_at"], latest["created_at"]))
        if applied or restored:
            continue
        out.append(Finding(
            fingerprint=f"config_drift:{d['id']}:{latest['id']}",
            title=f"تغییر پیکربندی خارج از سامانه در «{d['name']}»",
            detail=("پیکربندی این دستگاه بدون استفاده از این سامانه تغییر کرده "
                   "است. بررسی کنید چه کسی مستقیماً روی دستگاه تغییر داده."),
            device_id=d["id"],
            context={"before_snapshot": prev["id"], "after_snapshot": latest["id"]}))
    return out


@rule(
    "backup_stale", "پشتیبان قدیمی یا ناموجود",
    "از آخرین پشتیبان‌گیری موفق این دستگاه مدت زیادی گذشته است.",
    "backup", "low",
    params={"max_age_days": {"label": "حداکثر عمر پشتیبان", "unit": "روز",
                             "type": "int", "min": 1, "max": 365, "default": 3}})
def r_backup_stale(params: dict) -> list[Finding]:
    max_days = V.integer(params.get("max_age_days", 3), "آستانه", 1, 3650, 3)
    cutoff = db.now() - max_days * 86400
    out: list[Finding] = []
    for d in db.query("SELECT id, name, created_at FROM devices WHERE host != ''"):
        if d["created_at"] > cutoff:
            continue  # دستگاه تازه اضافه شده، هنوز مهلت دارد
        last = db.query_one(
            "SELECT MAX(created_at) ts FROM snapshots WHERE device_id=? AND kind='running'",
            (d["id"],))
        last_ts = (last["ts"] if last else 0) or 0
        if last_ts >= cutoff:
            continue
        out.append(Finding(
            fingerprint=f"backup_stale:{d['id']}",
            title=f"پشتیبان قدیمی برای «{d['name']}»",
            detail=(f"آخرین پشتیبان این دستگاه "
                   f"{_ago_fa(last_ts) if last_ts else 'هرگز گرفته نشده'} است "
                   f"(بیش از {max_days} روز)."),
            device_id=d["id"], context={"last_backup": last_ts}))
    return out


@rule(
    "port_security_violation", "نقض Port-Security",
    "پورتی به‌دلیل اتصال تعداد غیرمجاز آدرس MAC، نقض Port-Security ثبت کرده —"
    " می‌تواند نشانه اتصال دستگاه غیرمجاز یا حمله MAC Flooding باشد.",
    "security", "high")
def r_port_security_violation(_params: dict) -> list[Finding]:
    rows = db.query(
        "SELECT ps.device_id, ps.interface, ps.violations, ps.max_mac, ps.current_mac, "
        "       d.name AS device_name, d.device_type "
        "FROM port_security_state ps JOIN devices d ON d.id = ps.device_id "
        "WHERE ps.violations > 0")
    return [
        Finding(
            fingerprint=f"port_security_violation:{r['device_id']}:{r['interface']}",
            title=f"نقض Port-Security روی {_safe_iface(r['interface'])}",
            detail=(f"پورت {r['interface']} دستگاه «{r['device_name']}» "
                   f"{r['violations']} بار نقض Port-Security داشته (حداکثر مجاز: "
                   f"{r['max_mac']}، تعداد فعلی: {r['current_mac']})."),
            device_id=r["device_id"],
            context={"interface": r["interface"], "violations": r["violations"]},
        )
        for r in rows if platforms.is_cisco(r["device_type"])
    ]


@rule(
    "port_device_fanout", "تعداد دستگاه غیرمجاز روی یک پورت",
    "روی یک پورت دسترسی معمولی، تعداد دستگاه (MAC) بیش از حداکثر مجاز همان پورت"
    " دیده شده — نشانه اتصال یک سوئیچ، هاب یا روتر غیرمجاز که چند نفر از یک"
    " پورت استفاده می‌کنند. پورت‌های ترانک، آپلینک، اکسس‌پوینت، تلفن و «سوئیچ/هاب"
    " مجاز» از این بررسی مستثنی‌اند.",
    "security", "high",
    params={
        "auto_disable": {"label": "غیرفعال‌سازی خودکار پورت هنگام نقض", "type": "bool",
                         "default": False},
    })
def r_port_device_fanout(_params: dict) -> list[Finding]:
    out: list[Finding] = []
    for intent_row in db.query(
            "SELECT i.device_id, i.payload, d.name AS device_name "
            "FROM intents i JOIN devices d ON d.id = i.device_id"):
        try:
            intent = json.loads(intent_row["payload"])
        except (json.JSONDecodeError, TypeError):
            continue
        ports = {p.get("name"): p for p in
                (intent.get("interfaces", {}) or {}).get("list", []) or [] if p.get("name")}
        if not ports:
            continue
        default_max = (intent.get("interfaces", {}) or {}).get("defaults", {}) \
            .get("access", {}).get("ps_maximum")

        link_rows = db.query(
            "SELECT interface, device_count FROM link_state "
            "WHERE device_id=? AND state='up' AND device_count > 1",
            (intent_row["device_id"],))
        for r in link_rows:
            port = ports.get(r["interface"])
            if not port or port.get("role", "access-user") in FANOUT_EXEMPT_ROLES:
                continue
            threshold = V.integer(port.get("ps_maximum") or default_max or 3,
                                  "حداکثر دستگاه مجاز", 1, 200, 3)
            if r["device_count"] <= threshold:
                continue
            out.append(Finding(
                fingerprint=f"port_device_fanout:{intent_row['device_id']}:{r['interface']}",
                title=f"تعداد دستگاه غیرمجاز روی {_safe_iface(r['interface'])}",
                detail=(f"روی پورت {r['interface']} دستگاه «{intent_row['device_name']}»، "
                       f"{r['device_count']} دستگاه (MAC) متفاوت دیده شده؛ بیشتر از حد "
                       f"مجاز این پورت ({threshold}). احتمال اتصال یک سوئیچ، هاب یا روتر "
                       f"غیرمجاز وجود دارد."),
                device_id=intent_row["device_id"],
                context={"interface": r["interface"], "count": r["device_count"],
                         "max_allowed": threshold,
                         "device_role": port.get("device_role", "")}))
    return out


def _auto_disable_port(finding: Finding) -> None:
    """خاموش‌کردن خودکار پورت متخلف از طریق SSH (فقط برای port_device_fanout)."""
    iface = finding.context.get("interface", "")
    device = db.query_one("SELECT * FROM devices WHERE id=?", (finding.device_id,)) \
        if finding.device_id else None
    if not device or not iface:
        return
    vendor = platforms.vendor_for_device_type(device["device_type"])
    if vendor != "cisco":
        reason = (
            "غیرفعال‌سازی خودکار برای Huawei VRP تا تأیید فرمان و نسخه سخت‌افزار پشتیبانی نمی‌شود."
            if vendor == "huawei" else
            "غیرفعال‌سازی خودکار برای پلتفرم ناشناخته پشتیبانی نمی‌شود.")
        finding.detail += f" ({reason})"
        finding.context["auto_disabled"] = False
        return
    if not device["host"] or not device["username"] or not device["password_enc"]:
        finding.detail += " (دستگاه آدرس یا اعتبارنامه ندارد؛ غیرفعال‌سازی خودکار ممکن نشد.)"
        return
    try:
        iface_name = V.interface_name(iface)
        with dev.SwitchSession(device, decrypt(device["password_enc"]),
                               decrypt(device["secret_enc"])) as sess:
            result = sess.apply([f"interface {iface_name}", " shutdown"], save=True)
        db.execute(
            "INSERT INTO changes(device_id, commands, output, mode, status, created_at, "
            "created_by) VALUES(?,?,?,?,?,?,?)",
            (finding.device_id, f"interface {iface_name}\n shutdown",
             result.get("output", ""), "apply", "ok", db.now(), "سامانه (هشدار خودکار)"))
        db.log_action(
            "سامانه", "", "غیرفعال‌سازی خودکار پورت به‌دلیل هشدار",
            f"{device['name']} / {iface_name}",
            "تعداد دستگاه روی این پورت بیش از حد مجاز بود.", "warning")
        finding.detail += " ⚠️ این پورت به‌صورت خودکار غیرفعال (shutdown) شد."
        finding.context["auto_disabled"] = True
    except (dev.DeviceError, V.ValidationError) as exc:
        finding.detail += f" (تلاش برای غیرفعال‌سازی خودکار ناموفق بود: {exc})"


@rule(
    "uplink_down", "قطعی پورت آپلینک",
    "یک پورت با نقش ترانک/آپلینک که باید روشن باشد در وضعیت پایین است — "
    "ممکن است یک سوئیچ یا بخشی از شبکه قطع شده باشد.",
    "link", "critical")
def r_uplink_down(_params: dict) -> list[Finding]:
    out: list[Finding] = []
    for intent_row in db.query(
            "SELECT i.device_id, i.payload, d.name AS device_name "
            "FROM intents i JOIN devices d ON d.id = i.device_id"):
        try:
            intent = json.loads(intent_row["payload"])
        except (json.JSONDecodeError, TypeError):
            continue
        ports = (intent.get("interfaces", {}) or {}).get("list", []) or []
        uplink_ifaces = {p["name"] for p in ports
                         if p.get("name") and p.get("role") in ("uplink", "trunk")
                         and p.get("enabled", True)}
        if not uplink_ifaces:
            continue
        link_rows = db.query(
            "SELECT interface, state FROM link_state WHERE device_id=?",
            (intent_row["device_id"],))
        for r in link_rows:
            if r["interface"] not in uplink_ifaces or r["state"] == "up":
                continue
            out.append(Finding(
                fingerprint=f"uplink_down:{intent_row['device_id']}:{r['interface']}",
                title=f"پورت آپلینک {_safe_iface(r['interface'])} قطع است",
                detail=(f"پورت آپلینک/ترانک {r['interface']} دستگاه «{intent_row['device_name']}» "
                       f"در وضعیت {r['state']} است؛ ممکن است اتصال به سوئیچ بالادست یا "
                       f"بخشی از شبکه قطع شده باشد."),
                device_id=intent_row["device_id"],
                context={"interface": r["interface"], "state": r["state"]}))
    return out


@rule(
    "mac_flapping_loop", "احتمال حلقه در شبکه (جابه‌جایی MAC بین پورت‌ها)",
    "یک آدرس MAC هم‌زمان روی چند پورت دسترسی این دستگاه دیده شده — نشانه"
    " کلاسیک وجود یک حلقه فیزیکی در شبکه (مثلاً دو سر یک کابل که به‌اشتباه به"
    " دو پورت وصل شده) یا جعل/جابه‌جایی مشکوک آدرس MAC.",
    "link", "critical",
    params={"window_minutes": {"label": "بازه بررسی", "unit": "دقیقه", "type": "int",
                               "min": 2, "max": 1440, "default": 10}})
def r_mac_flapping_loop(params: dict) -> list[Finding]:
    window = V.integer(params.get("window_minutes", 10), "بازه", 2, 1440, 10)
    since = db.now() - window * 60
    out: list[Finding] = []
    intents_by_device: dict[int, tuple[dict, str]] = {}
    for intent_row in db.query(
            "SELECT i.device_id, i.payload, d.name AS device_name "
            "FROM intents i JOIN devices d ON d.id = i.device_id"):
        try:
            intent = json.loads(intent_row["payload"])
        except (json.JSONDecodeError, TypeError):
            continue
        ports = {p.get("name"): p for p in
                (intent.get("interfaces", {}) or {}).get("list", []) or [] if p.get("name")}
        intents_by_device[intent_row["device_id"]] = (ports, intent_row["device_name"])

    rows = db.query(
        "SELECT device_id, mac, GROUP_CONCAT(DISTINCT interface) ifaces, "
        "COUNT(DISTINCT interface) c FROM endpoints "
        "WHERE last_seen > ? AND mac != '' GROUP BY device_id, mac HAVING c > 1",
        (since,))
    for r in rows:
        ports, device_name = intents_by_device.get(r["device_id"], ({}, ""))
        ifaces = [i for i in (r["ifaces"] or "").split(",") if i]
        suspicious = [i for i in ifaces
                     if (ports.get(i) or {}).get("role", "access-user") not in FANOUT_EXEMPT_ROLES]
        if len(suspicious) < 2:
            continue
        out.append(Finding(
            fingerprint=f"mac_flapping_loop:{r['device_id']}:{r['mac']}",
            title=f"احتمال حلقه — MAC {r['mac']} روی چند پورت دیده شد",
            detail=(f"آدرس MAC {r['mac']} روی دستگاه «{device_name}» هم‌زمان روی پورت‌های "
                   f"{'، '.join(_safe_iface(i) for i in suspicious)} دیده شده؛ این الگوی "
                   f"کلاسیک وجود یک حلقه شبکه یا جابه‌جایی مشکوک دستگاه است."),
            device_id=r["device_id"],
            context={"mac": r["mac"], "interfaces": suspicious}))
    return out


@rule(
    "high_cpu", "اشغال بالای پردازنده (CPU)",
    "میانگین پنج‌دقیقه‌ای اشغال CPU دستگاه از آستانه مجاز بیشتر است — می‌تواند"
    " نشانه بار غیرعادی، حمله یا نیاز به ارتقای سخت‌افزار باشد.",
    "hardware", "high",
    params={"threshold_pct": {"label": "آستانه اشغال CPU", "unit": "درصد", "type": "int",
                              "min": 50, "max": 100, "default": 85}})
def r_high_cpu(params: dict) -> list[Finding]:
    threshold = V.integer(params.get("threshold_pct", 85), "آستانه", 50, 100, 85)
    out: list[Finding] = []
    for d in db.query("SELECT id, name FROM devices"):
        row = db.query_one(
            "SELECT cpu_5m, ts FROM device_health WHERE device_id=? "
            "ORDER BY ts DESC, id DESC LIMIT 1", (d["id"],))
        if not row or row["cpu_5m"] < threshold:
            continue
        out.append(Finding(
            fingerprint=f"high_cpu:{d['id']}",
            title=f"اشغال بالای CPU روی «{d['name']}»",
            detail=(f"میانگین پنج‌دقیقه‌ای اشغال پردازنده {row['cpu_5m']}٪ است؛ بیشتر از "
                   f"آستانه {threshold}٪."),
            device_id=d["id"], context={"cpu_5m": row["cpu_5m"], "threshold": threshold}))
    return out


@rule(
    "high_memory", "اشغال بالای حافظه",
    "درصد استفاده از حافظه Processor دستگاه از آستانه مجاز بیشتر است.",
    "hardware", "medium",
    params={"threshold_pct": {"label": "آستانه اشغال حافظه", "unit": "درصد", "type": "int",
                              "min": 50, "max": 100, "default": 90}})
def r_high_memory(params: dict) -> list[Finding]:
    threshold = V.integer(params.get("threshold_pct", 90), "آستانه", 50, 100, 90)
    out: list[Finding] = []
    for d in db.query("SELECT id, name FROM devices"):
        row = db.query_one(
            "SELECT mem_used_pct FROM device_health WHERE device_id=? AND mem_used_pct > 0 "
            "ORDER BY ts DESC, id DESC LIMIT 1", (d["id"],))
        if not row or row["mem_used_pct"] < threshold:
            continue
        out.append(Finding(
            fingerprint=f"high_memory:{d['id']}",
            title=f"اشغال بالای حافظه روی «{d['name']}»",
            detail=(f"میزان استفاده از حافظه {row['mem_used_pct']}٪ است؛ بیشتر از "
                   f"آستانه {threshold}٪."),
            device_id=d["id"],
            context={"mem_used_pct": row["mem_used_pct"], "threshold": threshold}))
    return out


@rule(
    "high_temperature", "دمای بالای دستگاه",
    "دمای گزارش‌شده توسط حسگرهای داخلی دستگاه از آستانه ایمن بیشتر است.",
    "hardware", "high",
    params={"threshold_c": {"label": "آستانه دما", "unit": "درجه سانتی‌گراد", "type": "int",
                            "min": 40, "max": 95, "default": 70}})
def r_high_temperature(params: dict) -> list[Finding]:
    threshold = V.integer(params.get("threshold_c", 70), "آستانه", 40, 95, 70)
    out: list[Finding] = []
    for d in db.query("SELECT id, name FROM devices"):
        row = db.query_one(
            "SELECT temp_celsius FROM device_health WHERE device_id=? "
            "AND temp_celsius IS NOT NULL ORDER BY ts DESC, id DESC LIMIT 1", (d["id"],))
        if not row or row["temp_celsius"] < threshold:
            continue
        out.append(Finding(
            fingerprint=f"high_temperature:{d['id']}",
            title=f"دمای بالا روی «{d['name']}»",
            detail=(f"دمای گزارش‌شده {row['temp_celsius']} درجه سانتی‌گراد است؛ بیشتر از "
                   f"آستانه {threshold}."),
            device_id=d["id"],
            context={"temp_celsius": row["temp_celsius"], "threshold": threshold}))
    return out


@rule(
    "sfp_rx_power_low", "توان دریافتی ضعیف فرستنده‌گیرنده نوری (SFP)",
    "توان نوری دریافتی (Rx Power) یک SFP کمتر از آستانه هشدار است — نشانه"
    " افت کیفیت فیبر، کانکتور کثیف یا نزدیک‌شدن به پایان عمر ماژول.",
    "link", "medium",
    params={"threshold_dbm": {"label": "آستانه توان دریافتی", "unit": "dBm", "type": "int",
                              "min": -40, "max": 0, "default": -15}})
def r_sfp_rx_power_low(params: dict) -> list[Finding]:
    threshold = V.integer(params.get("threshold_dbm", -15), "آستانه", -40, 0, -15)
    rows = db.query(
        "SELECT ts.device_id, ts.interface, ts.rx_dbm, d.name AS device_name "
        "FROM transceiver_state ts JOIN devices d ON d.id = ts.device_id "
        "WHERE ts.rx_dbm IS NOT NULL AND ts.rx_dbm < ?", (threshold,))
    return [
        Finding(
            fingerprint=f"sfp_rx_power_low:{r['device_id']}:{r['interface']}",
            title=f"توان دریافتی ضعیف روی {_safe_iface(r['interface'])}",
            detail=(f"توان نوری دریافتی پورت {r['interface']} دستگاه «{r['device_name']}» "
                   f"برابر {r['rx_dbm']} dBm است؛ کمتر از آستانه {threshold} dBm. فیبر، "
                   f"کانکتور یا خود ماژول SFP را بررسی کنید."),
            device_id=r["device_id"],
            context={"interface": r["interface"], "rx_dbm": r["rx_dbm"], "threshold": threshold})
        for r in rows
    ]


@rule(
    "sfp_overheating", "دمای بالای فرستنده‌گیرنده نوری (SFP)",
    "دمای داخلی یک ماژول SFP از آستانه هشدار بیشتر است.",
    "link", "medium",
    params={"threshold_c": {"label": "آستانه دما", "unit": "درجه سانتی‌گراد", "type": "int",
                            "min": 50, "max": 95, "default": 70}})
def r_sfp_overheating(params: dict) -> list[Finding]:
    threshold = V.integer(params.get("threshold_c", 70), "آستانه", 50, 95, 70)
    rows = db.query(
        "SELECT ts.device_id, ts.interface, ts.temp_c, d.name AS device_name "
        "FROM transceiver_state ts JOIN devices d ON d.id = ts.device_id "
        "WHERE ts.temp_c IS NOT NULL AND ts.temp_c > ?", (threshold,))
    return [
        Finding(
            fingerprint=f"sfp_overheating:{r['device_id']}:{r['interface']}",
            title=f"دمای بالای SFP روی {_safe_iface(r['interface'])}",
            detail=(f"دمای ماژول SFP پورت {r['interface']} دستگاه «{r['device_name']}» "
                   f"{r['temp_c']} درجه است؛ بیشتر از آستانه {threshold}."),
            device_id=r["device_id"],
            context={"interface": r["interface"], "temp_c": r["temp_c"], "threshold": threshold})
        for r in rows
    ]


@rule(
    "ios_version_mismatch", "عدم یکسانی نسخه IOS با نسخه مرجع",
    "نسخه IOS این دستگاه با «نسخه مرجع» تعیین‌شده در تنظیمات یکسان نیست."
    " این قاعده فقط زمانی فعال است که یک نسخه مرجع در تنظیمات مشخص شده باشد.",
    "config", "low")
def r_ios_version_mismatch(_params: dict) -> list[Finding]:
    reference = (db.get_setting("ios_reference_version", "") or "").strip()
    if not reference:
        return []
    rows = db.query(
        "SELECT id, name, ios_version FROM devices WHERE host != '' AND ios_version != ''")
    return [
        Finding(
            fingerprint=f"ios_version_mismatch:{r['id']}",
            title=f"نسخه IOS متفاوت روی «{r['name']}»",
            detail=(f"نسخه IOS این دستگاه «{r['ios_version']}» است، در حالی که نسخه مرجع "
                   f"تنظیم‌شده «{reference}» است."),
            device_id=r["id"],
            context={"version": r["ios_version"], "reference": reference})
        for r in rows if r["ios_version"] != reference
    ]


register_external(
    "backup_failed", "شکست پشتیبان‌گیری خودکار",
    "اتصال برای پشتیبان‌گیری زمان‌بندی‌شده به دستگاه ناموفق بوده است.",
    "backup", "medium")


# ============================================================ تنظیمات قواعد
def seed_defaults() -> int:
    """ساخت رکورد تنظیمات پیش‌فرض برای قواعدی که هنوز ردیفی ندارند."""
    existing = {r["key"] for r in db.query("SELECT key FROM alert_rules")}
    added = 0
    for key in RULES:
        if key in existing:
            continue
        db.execute(
            "INSERT INTO alert_rules(key, enabled, params, updated_at, updated_by) "
            "VALUES(?,1,'{}',?,'سامانه')", (key, db.now()))
        added += 1
    return added


def _rule_row(key: str) -> dict[str, Any]:
    row = db.query_one("SELECT * FROM alert_rules WHERE key=?", (key,))
    if not row:
        db.execute(
            "INSERT INTO alert_rules(key, enabled, params, updated_at, updated_by) "
            "VALUES(?,1,'{}',?,'سامانه')", (key, db.now()))
        row = db.query_one("SELECT * FROM alert_rules WHERE key=?", (key,))
    out = dict(row)
    try:
        out["params"] = json.loads(out["params"])
    except json.JSONDecodeError:
        out["params"] = {}
    return out


def effective_params(key: str) -> dict[str, Any]:
    """مقادیر مؤثر پارامترهای یک قاعده (پیش‌فرض قاعده + تنظیمات کاربر)."""
    meta = RULES.get(key)
    if not meta:
        return {}
    row = _rule_row(key)
    effective = {p: cfg["default"] for p, cfg in meta.params.items()}
    effective.update({k: v for k, v in row["params"].items() if k in meta.params})
    return effective


def list_rules() -> list[dict[str, Any]]:
    """فهرست همه قواعد به‌همراه وضعیت فعال/غیرفعال و مقادیر مؤثر."""
    out = []
    for key, meta in RULES.items():
        row = _rule_row(key)
        effective = effective_params(key)
        active_count = db.query_one(
            "SELECT COUNT(*) c FROM alerts WHERE rule_key=? AND status != 'resolved'",
            (key,))["c"]
        out.append({
            "key": key, "title": meta.title, "description": meta.description,
            "category": meta.category, "category_fa": CATEGORY_FA.get(meta.category, meta.category),
            "severity": meta.severity, "severity_fa": SEVERITY_FA.get(meta.severity, meta.severity),
            "kind": meta.kind, "enabled": bool(row["enabled"]),
            "param_schema": meta.params, "params": effective,
            "active_count": active_count,
        })
    out.sort(key=lambda r: (r["category"], r["key"]))
    return out


def update_rule(key: str, enabled: bool | None, params: dict[str, Any] | None,
                username: str) -> dict[str, Any]:
    meta = RULES.get(key)
    if not meta:
        raise V.ValidationError("قاعده", "قاعده هشدار یافت نشد")
    row = _rule_row(key)
    new_enabled = row["enabled"] if enabled is None else (1 if enabled else 0)
    new_params = dict(row["params"])
    if params:
        for p, value in params.items():
            schema = meta.params.get(p)
            if not schema:
                continue
            if schema.get("type") == "bool":
                new_params[p] = V.boolean(value, schema.get("default", False))
            else:
                new_params[p] = V.integer(value, schema["label"], schema["min"],
                                          schema["max"], schema["default"])
    db.execute(
        "UPDATE alert_rules SET enabled=?, params=?, updated_at=?, updated_by=? WHERE key=?",
        (new_enabled, json.dumps(new_params, ensure_ascii=False), db.now(), username, key))
    return _rule_row(key)


# ============================================================= هسته ارزیابی
def _severity_of(meta: RuleMeta, finding: Finding) -> str:
    return finding.severity or meta.severity


def _reconcile_state(meta: RuleMeta, findings: list[Finding]) -> tuple[int, int]:
    """برای قواعد وضعیتی: ایجاد/به‌روزرسانی موارد فعال و برطرف‌سازی خودکار بقیه."""
    now = db.now()
    current = {f.fingerprint: f for f in findings}
    existing_rows = db.query(
        "SELECT id, fingerprint FROM alerts WHERE rule_key=? AND status != 'resolved'",
        (meta.key,))
    existing = {r["fingerprint"]: r["id"] for r in existing_rows}

    fired = 0
    for fp, finding in current.items():
        if fp in existing:
            db.execute(
                "UPDATE alerts SET detail=?, context=?, updated_at=? WHERE id=?",
                (finding.detail, json.dumps(finding.context, ensure_ascii=False),
                 now, existing[fp]))
        else:
            db.execute(
                "INSERT INTO alerts(rule_key, device_id, severity, title, detail, "
                "context, fingerprint, status, repeat_count, created_at, updated_at) "
                "VALUES(?,?,?,?,?,?,?,'active',1,?,?)",
                (meta.key, finding.device_id, _severity_of(meta, finding), finding.title,
                 finding.detail, json.dumps(finding.context, ensure_ascii=False),
                 fp, now, now))
            fired += 1

    resolved = 0
    for fp, alert_id in existing.items():
        if fp not in current:
            db.execute(
                "UPDATE alerts SET status='resolved', resolved_at=?, updated_at=? WHERE id=?",
                (now, now, alert_id))
            resolved += 1
    return fired, resolved


def _reconcile_event(meta: RuleMeta, findings: list[Finding]) -> tuple[int, int]:
    """برای قواعد رویدادی: هر رویداد فقط یک‌بار ثبت می‌شود."""
    now = db.now()
    fired = 0
    for finding in findings:
        exists = db.query_one("SELECT id FROM alerts WHERE fingerprint=?", (finding.fingerprint,))
        if exists:
            continue
        db.execute(
            "INSERT INTO alerts(rule_key, device_id, severity, title, detail, context, "
            "fingerprint, status, repeat_count, created_at, updated_at) "
            "VALUES(?,?,?,?,?,?,?,'active',1,?,?)",
            (meta.key, finding.device_id, _severity_of(meta, finding), finding.title,
             finding.detail, json.dumps(finding.context, ensure_ascii=False),
             finding.fingerprint, now, now))
        fired += 1
    return fired, 0


def evaluate_all() -> dict[str, Any]:
    """اجرای همه قواعد فعال و هم‌گام‌سازی جدول هشدارها. امن در برابر خطای هر قاعده."""
    seed_defaults()
    total_fired = total_resolved = 0
    errors: list[str] = []
    for key, meta in RULES.items():
        if meta.kind == "external" or meta.fn is None:
            continue
        row = _rule_row(key)
        if not row["enabled"]:
            continue
        try:
            findings = meta.fn(row["params"])
        except Exception as exc:  # pragma: no cover - نباید کل ارزیابی را متوقف کند
            errors.append(f"{key}: {exc}")
            continue
        if key == "port_device_fanout" and row["params"].get("auto_disable") and findings:
            already_active = {r["fingerprint"] for r in db.query(
                "SELECT fingerprint FROM alerts WHERE rule_key=? AND status != 'resolved'",
                (key,))}
            for finding in findings:
                if finding.fingerprint not in already_active:
                    try:
                        _auto_disable_port(finding)
                    except Exception as exc:  # pragma: no cover - نباید ارزیابی را متوقف کند
                        errors.append(f"{key} (اقدام خودکار): {exc}")
        if meta.kind == "state":
            fired, resolved = _reconcile_state(meta, findings)
        else:
            fired, resolved = _reconcile_event(meta, findings)
        total_fired += fired
        total_resolved += resolved
    db.set_setting("alert_eval_last_run", db.now())
    return {"fired": total_fired, "resolved": total_resolved, "errors": errors}


def record_event(key: str, device_id: int | None, fingerprint: str, title: str,
                 detail: str, context: dict[str, Any] | None = None) -> int | None:
    """ثبت مستقیم یک رویداد از بیرون از چرخه ارزیابی (مثل شکست پشتیبان‌گیری)."""
    meta = RULES.get(key)
    if not meta:
        return None
    row = _rule_row(key)
    if not row["enabled"]:
        return None
    if db.query_one("SELECT id FROM alerts WHERE fingerprint=?", (fingerprint,)):
        return None
    now = db.now()
    return db.execute(
        "INSERT INTO alerts(rule_key, device_id, severity, title, detail, context, "
        "fingerprint, status, repeat_count, created_at, updated_at) "
        "VALUES(?,?,?,?,?,?,?,'active',1,?,?)",
        (key, device_id, meta.severity, title, detail,
         json.dumps(context or {}, ensure_ascii=False), fingerprint, now, now))


# ==================================================================== CRUD
def list_alerts(status: str = "", severity: str = "", device_id: int | None = None,
                limit: int = 200) -> list[dict[str, Any]]:
    status_filter = status or None
    severity_filter = severity or None
    device_filter = device_id if device_id else None
    rows = db.query(
        "SELECT a.*, d.name AS device_name FROM alerts a "
        "LEFT JOIN devices d ON d.id = a.device_id "
        "WHERE (? IS NULL OR a.status=?) AND (? IS NULL OR a.severity=?) "
        "AND (? IS NULL OR a.device_id=?) "
        "AND (a.rule_key NOT IN ('low_security_score','security_score_drop',"
        "'new_critical_finding','port_security_violation') OR "
        "(d.id IS NOT NULL AND (d.device_type IS NULL OR d.device_type='' OR "
        "d.device_type IN ('cisco_ios','cisco_xe','cisco_nxos','cisco_s300')))) "
        "ORDER BY a.status='resolved' ASC, a.created_at DESC LIMIT ?",
        (status_filter, status_filter, severity_filter, severity_filter,
         device_filter, device_filter, limit))
    out = []
    for r in rows:
        item = dict(r)
        try:
            item["context"] = json.loads(item["context"])
        except json.JSONDecodeError:
            item["context"] = {}
        item["severity_fa"] = SEVERITY_FA.get(item["severity"], item["severity"])
        meta = RULES.get(item["rule_key"])
        item["category_fa"] = CATEGORY_FA.get(meta.category, "") if meta else ""
        out.append(item)
    return out


def summary() -> dict[str, Any]:
    rows = db.query(
        "SELECT a.severity, COUNT(*) c FROM alerts a "
        "LEFT JOIN devices d ON d.id=a.device_id "
        "WHERE a.status='active' AND "
        "(a.rule_key NOT IN ('low_security_score','security_score_drop',"
        "'new_critical_finding','port_security_violation') OR "
        "(d.id IS NOT NULL AND (d.device_type IS NULL OR d.device_type='' OR "
        "d.device_type IN ('cisco_ios','cisco_xe','cisco_nxos','cisco_s300')))) "
        "GROUP BY a.severity")
    counts = dict.fromkeys(SEVERITY_FA, 0)
    for r in rows:
        counts[r["severity"]] = r["c"]
    total_active = sum(counts.values())
    total_ack = db.query_one(
        "SELECT COUNT(*) c FROM alerts a LEFT JOIN devices d ON d.id=a.device_id "
        "WHERE a.status='acknowledged' AND "
        "(a.rule_key NOT IN ('low_security_score','security_score_drop',"
        "'new_critical_finding','port_security_violation') OR "
        "(d.id IS NOT NULL AND (d.device_type IS NULL OR d.device_type='' OR "
        "d.device_type IN ('cisco_ios','cisco_xe','cisco_nxos','cisco_s300'))))")["c"]
    return {"counts": counts, "active": total_active, "acknowledged": total_ack,
            "total": total_active + total_ack}


def acknowledge(alert_id: int, username: str) -> None:
    now = db.now()
    db.execute(
        "UPDATE alerts SET status='acknowledged', acknowledged_by=?, acknowledged_at=?, "
        "updated_at=? WHERE id=? AND status='active'", (username, now, now, alert_id))


def resolve(alert_id: int, username: str) -> None:
    now = db.now()
    db.execute(
        "UPDATE alerts SET status='resolved', resolved_at=?, updated_at=?, "
        "acknowledged_by=COALESCE(NULLIF(acknowledged_by,''), ?) WHERE id=?",
        (now, now, username, alert_id))
