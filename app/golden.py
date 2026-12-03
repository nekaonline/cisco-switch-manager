"""مقایسه پیکربندی دستگاه‌ها با یک «پیکربندی طلایی» مرجع برای یافتن انحراف.

یکی از دستگاه‌های ثبت‌شده به‌عنوان مرجع انتخاب می‌شود؛ سپس بخش‌های سیاستی
(سخت‌سازی، AAA، DHCP Snooping، STP، لاگ و پایش و…) آن با همان بخش‌ها در هر
دستگاه دیگر مقایسه می‌شود. مقادیر مختص هر دستگاه (نام میزبان، VLAN، آدرس
پورت‌ها و مسیریابی) عمداً از مقایسه خارج‌اند چون طبیعتاً باید متفاوت باشند.
"""
from __future__ import annotations

from typing import Any, Callable

from . import db
from . import history

# مسیرهای «باید یکسان باشد در کل ناوگان» — سیاست‌های سخت‌سازی و امنیتی
GOLDEN_PATHS: list[str] = [
    "system.service_password_encryption",
    "system.no_ip_domain_lookup",
    "system.secret_algorithm",
    "system.password_min_length",
    "system.tcp_keepalives",
    "system.no_service_pad",
    "system.http_server",
    "system.https_server",
    "system.ntp",
    "system.timezone",
    "management.ssh",
    "management.telnet_enabled",
    "management.aux_disabled",
    "management.console",
    "management.vty.exec_timeout",
    "management.vty.logging_synchronous",
    "management.vty.allowed_sources",
    "security",
    "aaa",
    "stp.mode",
    "stp.extend_system_id",
    "stp.portfast_default",
    "stp.bpduguard_default",
    "stp.loopguard_default",
    "stp.bpdufilter_default",
    "stp.udld",
    "stp.errdisable_recovery",
    "dhcp.snooping",
    "dhcp.arp_inspection",
    "dhcp.ip_source_guard",
    "monitoring",
]


def _get_path(d: dict, path: str) -> Any:
    cur: Any = d
    for part in path.split("."):
        if not isinstance(cur, dict):
            return None
        cur = cur.get(part)
    return cur


def _set_path(d: dict, path: str, value: Any) -> None:
    parts = path.split(".")
    cur = d
    for part in parts[:-1]:
        cur = cur.setdefault(part, {})
    cur[parts[-1]] = value


def extract_subset(intent: dict) -> dict[str, Any]:
    """ساخت زیرسندی که فقط شامل مسیرهای قابل‌مقایسه (GOLDEN_PATHS) است."""
    out: dict[str, Any] = {}
    for path in GOLDEN_PATHS:
        value = _get_path(intent, path)
        if value is not None:
            _set_path(out, path, value)
    return out


def set_golden_device(device_id: int | None, username: str) -> None:
    db.set_setting("golden_device_id", device_id or 0)
    db.set_setting("golden_device_set_by", username)
    db.set_setting("golden_device_set_at", db.now())


def get_golden_device_id() -> int | None:
    val = db.get_setting("golden_device_id", 0)
    val = int(val) if val else 0
    return val or None


def compare(golden_intent: dict, device_intent: dict) -> list[dict[str, str]]:
    """تفاوت‌های یک دستگاه نسبت به پیکربندی طلایی (رمزها پوشانده می‌شوند)."""
    return history.diff_intent(extract_subset(golden_intent), extract_subset(device_intent))


def fleet_report(devices: list[dict[str, Any]], golden_device_id: int,
                 load_intent_fn: Callable[[int], dict]) -> dict[str, Any]:
    """گزارش انطباق همه دستگاه‌ها (به‌جز خود دستگاه طلایی) با پیکربندی طلایی."""
    golden_intent = load_intent_fn(golden_device_id)
    items = []
    compliant = 0
    for d in devices:
        if d["id"] == golden_device_id:
            continue
        diffs = compare(golden_intent, load_intent_fn(d["id"]))
        if not diffs:
            compliant += 1
        items.append({
            "device_id": d["id"], "device_name": d["name"],
            "diff_count": len(diffs), "diffs": diffs, "compliant": not diffs,
        })
    items.sort(key=lambda x: (-x["diff_count"], x["device_name"]))
    return {"golden_device_id": golden_device_id, "total": len(items),
            "compliant": compliant, "non_compliant": len(items) - compliant,
            "items": items}
