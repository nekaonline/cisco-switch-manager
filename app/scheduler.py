"""زمان‌بند پشتیبان‌گیری خودکار و ارزیابی دوره‌ای هشدارها.

یک رشته پس‌زمینه سبک که در بازه‌های تعیین‌شده از همه دستگاه‌های دارای اعتبارنامه
پشتیبان می‌گیرد (پیش‌فرض خاموش، از بخش «تنظیمات» فعال می‌شود) و هم‌زمان موتور
هشدار را در فاصله‌های کوتاه‌تر اجرا می‌کند (نگاه کنید به `app.alerts`).
"""
from __future__ import annotations

import threading
from typing import Any

from . import alerts
from . import audit as audit_engine
from . import backup, db
from . import device as dev
from .cryptobox import decrypt

ALERT_CHECK_INTERVAL = 120  # هر دو دقیقه، مستقل از بازه پشتیبان‌گیری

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
    ok, failed, skipped = 0, 0, 0
    details: list[str] = []
    try:
        devices = db.rows_to_list(db.query("SELECT * FROM devices ORDER BY id"))
        retention = db.get_setting("snapshot_retention", 50)
        for device in devices:
            if not device.get("host") or not device.get("username") \
                    or not device.get("password_enc"):
                skipped += 1
                continue
            try:
                result = backup.take_backup(
                    device, decrypt(device["password_enc"]),
                    decrypt(device["secret_enc"]), f"سامانه ({trigger})",
                    "پشتیبان خودکار", include_startup=True, source="schedule")
                backup.enforce_retention(device["id"], retention)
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

        summary = f"{ok} موفق، {failed} ناموفق، {skipped} رد شده"
        db.set_setting("auto_backup_last_run", db.now())
        db.set_setting("auto_backup_last_result", summary)
        db.log_action("سامانه", "-", "پشتیبان‌گیری خودکار", "",
                      summary + ((" | " + " ؛ ".join(details[:5])) if details else ""),
                      "warning" if failed else "info")
        return {"ok": ok, "failed": failed, "skipped": skipped,
                "summary": summary, "details": details}
    finally:
        _state["running"] = False


def _loop() -> None:  # pragma: no cover - رشته پس‌زمینه
    while not _stop.is_set():
        try:
            if db.get_setting("auto_backup_enabled", False):
                hours = int(db.get_setting("auto_backup_hours", 24) or 24)
                last = int(db.get_setting("auto_backup_last_run", 0) or 0)
                if db.now() - last >= hours * 3600:
                    run_once("زمان‌بندی")
        except Exception:
            pass
        try:
            if db.get_setting("alerts_enabled", True):
                interval = int(db.get_setting("alert_eval_interval", ALERT_CHECK_INTERVAL)
                               or ALERT_CHECK_INTERVAL)
                last_eval = int(db.get_setting("alert_eval_last_run", 0) or 0)
                if db.now() - last_eval >= interval:
                    alerts.evaluate_all()
        except Exception:
            pass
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
