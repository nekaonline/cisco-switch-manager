"""زمان‌بند پشتیبان‌گیری خودکار، ارزیابی دوره‌ای هشدارها و پایش تله‌متری.

یک رشته پس‌زمینه سبک که در بازه‌های تعیین‌شده از همه دستگاه‌های دارای اعتبارنامه
پشتیبان می‌گیرد (پیش‌فرض خاموش، از بخش «تنظیمات» فعال می‌شود)، موتور هشدار را
در فاصله‌های کوتاه‌تر اجرا می‌کند (نگاه کنید به `app.alerts`)، و در صورت فعال
بودن پایش خودکار، ترافیک پورت و توپولوژی همسایگان را دوره‌ای جمع‌آوری می‌کند
(نگاه کنید به `app.telemetry`).
"""
from __future__ import annotations

import logging
import threading
from typing import Any

from . import alerts, backup, db, platforms, telemetry
from . import audit as audit_engine
from . import device as dev
from .cryptobox import decrypt

ALERT_CHECK_INTERVAL = 120  # هر دو دقیقه، مستقل از بازه پشتیبان‌گیری
TELEMETRY_MIN_INTERVAL_MINUTES = 5  # حداقل فاصله مجاز، برای جلوگیری از فشار به دستگاه‌ها
RETENTION_CLEANUP_INTERVAL = 86400  # یک‌بار در روز، پاک‌سازی سابقه قدیمی

# خطاهای حلقهٔ پس‌زمینه بی‌صدا بلعیده نمی‌شوند؛ در لاگ uvicorn دیده می‌شوند.
_log = logging.getLogger("csm.scheduler")

_thread: threading.Thread | None = None
_stop = threading.Event()
_state: dict[str, Any] = {"last_run": 0, "last_result": "", "running": False}

CHECK_INTERVAL = 60  # هر دقیقه بررسی می‌شود که آیا زمان اجرای بعدی رسیده است


def status() -> dict[str, Any]:
    return {
        "enabled": bool(db.get_setting("auto_backup_enabled", False)),
        "interval_hours": int(db.get_setting("auto_backup_hours", 24) or 24),
        "alive": bool(_thread and _thread.is_alive()),
        "last_run": db.get_setting("auto_backup_last_run", 0),
        "last_result": db.get_setting("auto_backup_last_result", ""),
        "next_run": _next_run(),
        "running_now": _state["running"],
    }


def _next_run() -> int:
    if not db.get_setting("auto_backup_enabled", False):
        return 0
    last = int(db.get_setting("auto_backup_last_run", 0) or 0)
    hours = int(db.get_setting("auto_backup_hours", 24) or 24)
    return (last or db.now()) + hours * 3600


def run_once(trigger: str = "schedule") -> dict[str, Any]:
    """یک دور پشتیبان‌گیری از همه دستگاه‌های واجد شرایط."""
    _state["running"] = True
    ok, failed, skipped, limited = 0, 0, 0, 0
    details: list[str] = []
    try:
        devices = db.rows_to_list(db.query("SELECT * FROM devices ORDER BY id"))
        retention = db.get_setting("snapshot_retention", 50)
        for device in devices:
            if not device.get("host") or not device.get("username") \
                    or not device.get("password_enc"):
                skipped += 1
                continue
            vendor = platforms.vendor_for_device_type(device.get("device_type"))
            if vendor == "unknown":
                skipped += 1
                details.append(f"{device['name']}: نوع پلتفرم ناشناخته است؛ عملیات اجرا نشد")
                continue
            try:
                result = backup.take_backup(
                    device, decrypt(device["password_enc"]),
                    decrypt(device["secret_enc"]), f"سامانه ({trigger})",
                    "پشتیبان خودکار", include_startup=True, source="schedule")
                backup.enforce_retention(device["id"], retention)
                facts_vendor = result["parsed"]["facts"].get("vendor", "unknown")
                if vendor != "cisco" or facts_vendor != "cisco":
                    # CIS IOS rules are not valid for Huawei, mixed, or
                    # unrecognized source configurations.
                    db.execute(
                        "UPDATE devices SET last_sync=?, last_status='online', "
                        "risk_score=-1 WHERE id=?", (db.now(), device["id"]))
                    limited += 1
                    details.append(
                        f"{device['name']}: پشتیبان موفق؛ فروشنده تأیید نشد و امتیاز CIS ساخته نشد")
                else:
                    scan = audit_engine.run_scan(result["parsed"]["facts"])
                    db.execute(
                        "UPDATE devices SET last_sync=?, last_status='online', "
                        "risk_score=? WHERE id=?",
                        (db.now(), scan["score"], device["id"]))
                ok += 1
            except dev.DeviceError as exc:
                failed += 1
                details.append(f"{device['name']}: {exc}")
                db.execute("UPDATE devices SET last_status='unreachable' WHERE id=?",
                           (device["id"],))
                day_bucket = db.now() // 86400
                alerts.record_event(
                    "backup_failed", device["id"],
                    f"backup_failed:{device['id']}:{day_bucket}",
                    f"شکست پشتیبان‌گیری خودکار از «{device['name']}»",
                    f"تلاش برای پشتیبان‌گیری زمان‌بندی‌شده ناموفق بود: {exc}")
            except Exception as exc:  # pragma: no cover - خطای غیرمنتظره
                failed += 1
                details.append(f"{device['name']}: خطای غیرمنتظره — {exc}")

        summary = f"{ok} موفق، {limited} بدون امتیاز CIS، {failed} ناموفق، {skipped} رد شده"
        db.set_setting("auto_backup_last_run", db.now())
        db.set_setting("auto_backup_last_result", summary)
        db.log_action("سامانه", "-", "پشتیبان‌گیری خودکار", "",
                      summary + ((" | " + " ؛ ".join(details[:5])) if details else ""),
                      "warning" if failed or limited else "info")
        return {"ok": ok, "limited": limited, "failed": failed, "skipped": skipped,
                "summary": summary, "details": details}
    finally:
        _state["running"] = False


def telemetry_status() -> dict[str, Any]:
    enabled = bool(db.get_setting("telemetry_auto_enabled", False))
    interval = max(TELEMETRY_MIN_INTERVAL_MINUTES,
                   int(db.get_setting("telemetry_auto_interval_minutes", 15) or 15))
    last = int(db.get_setting("telemetry_auto_last_run", 0) or 0)
    return {
        "enabled": enabled, "interval_minutes": interval,
        "last_run": last,
        "last_result": db.get_setting("telemetry_auto_last_result", ""),
        "next_run": (last or db.now()) + interval * 60 if enabled else 0,
    }


def run_telemetry_once() -> dict[str, Any]:
    """یک دور پایش تله‌متری (ترافیک، توپولوژی، لینک) از همه دستگاه‌های واجد شرایط."""
    ok, failed, skipped, limited = 0, 0, 0, 0
    details: list[str] = []
    devices = db.rows_to_list(db.query("SELECT * FROM devices ORDER BY id"))
    for device in devices:
        if not device.get("host") or not device.get("username") \
                or not device.get("password_enc"):
            skipped += 1
            continue
        if platforms.vendor_for_device_type(device.get("device_type")) == "unknown":
            skipped += 1
            details.append(f"{device['name']}: نوع پلتفرم ناشناخته است؛ پایش اجرا نشد")
            continue
        try:
            result = telemetry.collect(
                device, decrypt(device["password_enc"]), decrypt(device["secret_enc"]),
                db.get_setting("telemetry_resolve_dns", False))
            if result.get("not_collected_operations") or result.get("failed_operations"):
                limited += 1
                details.append(f"{device['name']}: تله‌متری محدود؛ برخی معیارها جمع‌آوری نشدند")
            ok += 1
        except dev.DeviceError as exc:
            failed += 1
            details.append(f"{device['name']}: {exc}")
        except Exception as exc:  # pragma: no cover - خطای غیرمنتظره
            failed += 1
            details.append(f"{device['name']}: خطای غیرمنتظره — {exc}")
    summary = f"{ok} موفق، {limited} محدود، {failed} ناموفق، {skipped} رد شده"
    db.set_setting("telemetry_auto_last_run", db.now())
    db.set_setting("telemetry_auto_last_result", summary)
    return {"ok": ok, "limited": limited, "failed": failed, "skipped": skipped,
            "summary": summary, "details": details}


def _run_retention_cleanup() -> None:
    link_days = int(db.get_setting("link_history_days", 180) or 180)
    telemetry.prune(link_days)
    telemetry.prune_traffic(max(1, min(link_days, 30)))
    telemetry.prune_health(max(1, min(link_days, 30)))
    db.set_setting("retention_cleanup_last_run", db.now())


def _loop() -> None:  # pragma: no cover - رشته پس‌زمینه
    while not _stop.is_set():
        try:
            if db.get_setting("auto_backup_enabled", False):
                hours = int(db.get_setting("auto_backup_hours", 24) or 24)
                last = int(db.get_setting("auto_backup_last_run", 0) or 0)
                if db.now() - last >= hours * 3600:
                    run_once("زمان‌بندی")
        except Exception:
            _log.exception("خطا در بخش پشتیبان‌گیری زمان‌بند")
        try:
            if db.get_setting("alerts_enabled", True):
                interval = int(db.get_setting("alert_eval_interval", ALERT_CHECK_INTERVAL)
                               or ALERT_CHECK_INTERVAL)
                last_eval = int(db.get_setting("alert_eval_last_run", 0) or 0)
                if db.now() - last_eval >= interval:
                    alerts.evaluate_all()
        except Exception:
            _log.exception("خطا در بخش ارزیابی هشدارها")
        try:
            if db.get_setting("telemetry_auto_enabled", False):
                interval = max(TELEMETRY_MIN_INTERVAL_MINUTES,
                              int(db.get_setting("telemetry_auto_interval_minutes", 15)
                                  or 15)) * 60
                last_tel = int(db.get_setting("telemetry_auto_last_run", 0) or 0)
                if db.now() - last_tel >= interval:
                    run_telemetry_once()
        except Exception:
            _log.exception("خطا در بخش پایش تله‌متری")
        try:
            last_cleanup = int(db.get_setting("retention_cleanup_last_run", 0) or 0)
            if db.now() - last_cleanup >= RETENTION_CLEANUP_INTERVAL:
                _run_retention_cleanup()
        except Exception:
            _log.exception("خطا در بخش پاک‌سازی نگهداری داده‌ها")
        _stop.wait(CHECK_INTERVAL)


def start() -> None:
    global _thread
    if _thread and _thread.is_alive():
        return
    _stop.clear()
    _thread = threading.Thread(target=_loop, name="csm-backup-scheduler", daemon=True)
    _thread.start()


def stop() -> None:
    _stop.set()
    if _thread and _thread.is_alive():
        _thread.join(timeout=3)
