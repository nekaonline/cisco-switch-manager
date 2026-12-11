"""پشتیبان‌گیری از پیکربندی و بازگردانی آن روی دستگاه.

سه لایه حفاظت پیاده‌سازی شده است:
1. هر پشتیبان با اثرانگشت SHA-256 ذخیره می‌شود تا دستکاری یا خرابی قابل تشخیص باشد.
2. پیش از هر بازگردانی، نسخه فعلی دستگاه به‌صورت خودکار ذخیره می‌گردد (rollback).
3. بازگردانی با شبکه ایمن `reload in N` انجام می‌شود تا قطع ارتباط، دستگاه را
   به پیکربندی ذخیره‌شده قبلی برگرداند.
"""
from __future__ import annotations

import contextlib
import hashlib
import io
import json
import re
import zipfile
from typing import Any

from . import db, parser, platforms
from . import device as dev
from . import validators as V

BUNDLE_VERSION = 1
BUNDLE_MANIFEST = "manifest.json"

SOURCE_FA = {
    "ssh": "بازخوانی SSH",
    "backup": "پشتیبان دستی",
    "schedule": "پشتیبان خودکار",
    "upload": "بارگذاری فایل",
    "paste": "بارگذاری متن",
    "import": "درون‌ریزی بسته",
    "pre-apply": "قبل از اعمال",
    "post-apply": "پس از اعمال",
    "pre-restore": "قبل از بازگردانی",
    "manual": "دستی",
}
KIND_FA = {"running": "پیکربندی جاری", "startup": "پیکربندی راه‌اندازی"}


def checksum(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8", "replace")).hexdigest()


def short_checksum(text: str) -> str:
    return checksum(text)[:12]


# ------------------------------------------------------------------ ذخیره
def store(device_id: int, raw: str, source: str, username: str,
          label: str = "", kind: str = "running", pinned: bool = False,
          note: str = "") -> tuple[int, dict[str, Any]]:
    """ذخیره یک نسخه پیکربندی به‌همراه تحلیل آن."""
    parsed = parser.parse_config(raw)
    snap_id = db.execute(
        "INSERT INTO snapshots(device_id, label, source, kind, raw_config, parsed, "
        "checksum, byte_size, pinned, note, created_at, created_by) "
        "VALUES(?,?,?,?,?,?,?,?,?,?,?,?)",
        (device_id, label[:120], source, kind, raw,
         json.dumps(parsed, ensure_ascii=False), checksum(raw),
         len(raw.encode("utf-8")), 1 if pinned else 0, note[:300],
         db.now(), username),
    )
    return snap_id, parsed


def enforce_retention(device_id: int, keep: int) -> int:
    """حذف نسخه‌های قدیمی مازاد. نسخه‌های سنجاق‌شده هرگز حذف نمی‌شوند.

    مرتب‌سازی با `id` هم انجام می‌شود؛ چند نسخه ممکن است در یک ثانیه ساخته شوند
    (مثلاً running و startup در یک پشتیبان‌گیری) و مرتب‌سازی صرفاً زمانی مبهم است.
    """
    keep = max(5, int(keep or 50))
    rows = db.query(
        "SELECT id FROM snapshots WHERE device_id=? AND pinned=0 "
        "ORDER BY created_at DESC, id DESC LIMIT -1 OFFSET ?", (device_id, keep))
    removed = 0
    for row in rows:
        db.execute("DELETE FROM snapshots WHERE id=?", (row["id"],))
        removed += 1
    return removed


def verify(snapshot: dict[str, Any]) -> dict[str, Any]:
    """بررسی سلامت یک نسخه با مقایسه اثرانگشت ذخیره‌شده."""
    stored = snapshot.get("checksum") or ""
    actual = checksum(snapshot.get("raw_config") or "")
    if not stored:
        return {"ok": True, "status": "unknown",
                "message": "این نسخه پیش از افزودن اثرانگشت ذخیره شده است."}
    if stored == actual:
        return {"ok": True, "status": "valid", "message": "اثرانگشت تأیید شد."}
    return {"ok": False, "status": "mismatch",
            "message": "اثرانگشت نسخه با محتوای آن همخوانی ندارد؛ فایل دستکاری یا خراب شده است."}


# -------------------------------------------------------------- پشتیبان‌گیری
def take_backup(device_row: dict[str, Any], password: str, secret: str,
                username: str, label: str = "", include_startup: bool = True,
                source: str = "backup") -> dict[str, Any]:
    """اتصال به دستگاه و گرفتن پشتیبان از running-config و startup-config."""
    device_id = device_row["id"]
    created: list[dict[str, Any]] = []
    with dev.SwitchSession(device_row, password, secret) as sess:
        running = sess.running_config()
        facts = sess.facts()
        startup = ""
        if include_startup:
            try:
                startup = sess.saved_config()
            except dev.DeviceError:
                startup = ""

    if not running or len(running.strip()) < 20:
        raise dev.DeviceError("پیکربندی دریافتی خالی یا ناقص است؛ پشتیبان ذخیره نشد.")
    target_vendor = platforms.vendor_for_device_type(device_row.get("device_type"))
    config_vendor = platforms.detect_vendor(running)
    if config_vendor == "mixed" or (
            config_vendor in ("cisco", "huawei") and config_vendor != target_vendor):
        raise dev.DeviceError(
            "فروشندهٔ پیکربندی دریافتی با نوع دستگاه هم‌خوان نیست؛ پشتیبان ذخیره نشد.")

    snap_id, parsed = store(device_id, running, source, username,
                            label or "پشتیبان کامل", "running")
    created.append({"id": snap_id, "kind": "running",
                    "lines": len(running.splitlines()),
                    "checksum": short_checksum(running)})

    if startup and "Invalid input" not in startup and len(startup.strip()) > 20:
        s_id, _ = store(device_id, startup, source, username,
                        label or "پشتیبان کامل", "startup")
        created.append({"id": s_id, "kind": "startup",
                        "lines": len(startup.splitlines()),
                        "checksum": short_checksum(startup)})

    return {"snapshots": created, "facts": facts, "parsed": parsed,
            "running": running}


# ---------------------------------------------------------------- بازگردانی
# خطوطی که هرگز نباید در بازگردانی ارسال شوند
_SKIP_LINE = re.compile(
    r"^\s*(?:!|#|end$|return$|Building configuration|Current configuration|"
    r"version\s|boot-start-marker|boot-end-marker|Using\s+\d+\s+out)",
    re.IGNORECASE,
)
# دستورهایی که در پیکربندی ذخیره‌شده به‌صورت هش شده‌اند و دوباره‌فرستادنشان بی‌ضرر است
_ENCRYPTED_HINT = re.compile(r"\s(?:5|7|8|9)\s+\$?[\w$./]{10,}")


def restore_commands(raw_config: str) -> list[str]:
    """تبدیل یک نسخه پشتیبان به فهرست دستورهای قابل ارسال در حالت پیکربندی."""
    out: list[str] = []
    in_banner = False
    delim = ""
    for line in (raw_config or "").replace("\r\n", "\n").split("\n"):
        stripped = line.rstrip()
        if in_banner:
            out.append(stripped)
            if delim and delim in stripped:
                in_banner = False
            continue
        if not stripped.strip():
            continue
        if _SKIP_LINE.match(stripped):
            continue
        m = re.match(r"^banner\s+\w+\s+(\S)", stripped.strip())
        if m:
            delim = m.group(1)
            in_banner = stripped.strip().count(delim) < 2
            out.append(stripped)
            continue
        out.append(stripped)
    return out


def restore_preview(raw_config: str) -> dict[str, Any]:
    """خلاصه‌ای از آنچه در بازگردانی ارسال خواهد شد، پیش از اجرا."""
    commands = restore_commands(raw_config)
    blocked = dev.check_commands(commands)
    encrypted = [c for c in commands if _ENCRYPTED_HINT.search(c)]
    interfaces = sorted({m.group(1) for m in
                         (re.match(r"^interface\s+(\S+)", c) for c in commands) if m})
    return {
        "total": len(commands),
        "commands": commands,
        "blocked": blocked,
        "interfaces": interfaces,
        "encrypted_count": len(encrypted),
        "warnings": _restore_warnings(commands, blocked, encrypted),
    }


def _restore_warnings(commands: list[str], blocked: list[str],
                      encrypted: list[str]) -> list[str]:
    warnings: list[str] = []
    if blocked:
        warnings.append(
            f"{len(blocked)} دستور پرخطر از مجموعه حذف شد و ارسال نمی‌شود: "
            + "، ".join(blocked[:3]))
    if encrypted:
        warnings.append(
            f"{len(encrypted)} دستور حاوی رمز هش‌شده است. این مقادیر عیناً بازگردانده "
            "می‌شوند و روی همان دستگاه کار می‌کنند، اما روی دستگاه دیگر ممکن است "
            "پذیرفته نشوند.")
    if any(re.match(r"^\s*(no\s+)?ip access-list|^access-list", c) for c in commands):
        warnings.append(
            "پیکربندی شامل لیست دسترسی است. در حالت «ادغام»، سطرهای قدیمی ACL حذف "
            "نمی‌شوند و ممکن است با سطرهای جدید ترکیب شوند.")
    if any("access-class" in c or "transport input" in c for c in commands):
        warnings.append(
            "این پشتیبان تنظیمات دسترسی مدیریتی (VTY) را تغییر می‌دهد؛ اگر مبدأ شما "
            "در فهرست مجاز نباشد، ارتباط SSH شما قطع خواهد شد.")
    return warnings


def restore(device_row: dict[str, Any], password: str, secret: str,
            snapshot: dict[str, Any], username: str, mode: str = "merge",
            safety_reload: int = 5, save: bool = True) -> dict[str, Any]:
    """بازگردانی یک نسخه پشتیبان روی دستگاه.

    mode = merge   : دستورهای پشتیبان در حالت پیکربندی ارسال می‌شوند (افزایشی).
    mode = replace : فایل با SCP روی دستگاه کپی و `configure replace` اجرا می‌شود
                     (نیازمند `ip scp server enable` روی سوئیچ).
    """
    device_id = device_row["id"]
    integrity = verify(snapshot)
    if not integrity["ok"]:
        raise dev.DeviceError(integrity["message"])

    source_vendor = platforms.detect_vendor(snapshot.get("raw_config") or "")
    if source_vendor == "unknown":
        try:
            parsed = snapshot.get("parsed") or {}
            if isinstance(parsed, str):
                parsed = json.loads(parsed)
            facts = parsed.get("facts") if isinstance(parsed, dict) else {}
            stored_vendor = (facts or {}).get("vendor") if isinstance(facts, dict) else ""
            if stored_vendor in ("cisco", "huawei"):
                source_vendor = stored_vendor
        except (json.JSONDecodeError, TypeError):
            pass
    target_vendor = platforms.vendor_for_device_type(device_row.get("device_type"))
    if source_vendor not in ("cisco", "huawei"):
        raise dev.DeviceError(
            "فروشندهٔ نسخه نامشخص یا مختلط است؛ بازگردانی خام متوقف شد.")
    if source_vendor != target_vendor:
        raise dev.DeviceError(
            "بازگردانی خام بین Cisco و Huawei مسدود است؛ ابتدا خروجی تبدیل‌شده را "
            "به‌صورت دستی بازبینی کنید.")
    if target_vendor == "huawei":
        raise dev.DeviceError(
            "بازگردانی خام VRP تا تأیید نسخه و مسیر rollback روی سخت‌افزار هدف غیرفعال است.")

    preview = restore_preview(snapshot["raw_config"])
    commands = [c for c in preview["commands"] if c not in preview["blocked"]]
    if not commands:
        raise dev.DeviceError("این نسخه هیچ دستور قابل اعمالی ندارد.")

    with dev.SwitchSession(device_row, password, secret) as sess:
        before = sess.running_config()
        current_vendor = platforms.detect_vendor(before)
        if current_vendor != target_vendor:
            raise dev.DeviceError(
                "فروشندهٔ پیکربندی فعلی با دستگاه ثبت‌شده هم‌خوان/قابل تشخیص نیست؛ "
                "بازگردانی پیش از ارسال هر دستور متوقف شد.")
        rollback_id, _ = store(device_id, before, "pre-restore", username,
                               f"قبل از بازگردانی نسخه #{snapshot['id']}",
                               "running", pinned=True)
        if mode == "replace":
            outcome = _restore_replace(sess, snapshot["raw_config"], safety_reload, save)
        else:
            outcome = sess.apply(commands, save=save,
                                 safety_reload_minutes=safety_reload)
        after = sess.running_config()

    post_id, parsed = store(device_id, after, "post-apply", username,
                            f"پس از بازگردانی نسخه #{snapshot['id']}", "running")
    status = "failed" if outcome.get("errors") else "ok"
    db.execute(
        "INSERT INTO restores(device_id, snapshot_id, rollback_id, mode, status, "
        "commands, output, created_at, created_by) VALUES(?,?,?,?,?,?,?,?,?)",
        (device_id, snapshot["id"], rollback_id, mode, status, len(commands),
         (outcome.get("output") or "")[:100000], db.now(), username))

    return {
        "ok": status == "ok",
        "mode": mode,
        "commands": len(commands),
        "errors": outcome.get("errors", []),
        "output": (outcome.get("output") or "")[:20000],
        "saved": outcome.get("saved", False),
        "rollback_snapshot_id": rollback_id,
        "post_snapshot_id": post_id,
        "warnings": preview["warnings"],
        "parsed": parsed,
    }


def _restore_replace(sess: dev.SwitchSession, raw_config: str,
                     safety_reload: int, save: bool) -> dict[str, Any]:
    """جایگزینی کامل Cisco با `configure replace` از طریق انتقال فایل با SCP."""
    if getattr(sess, "is_huawei", False):
        raise dev.DeviceError("configure replace و SCP restore برای Huawei VRP پشتیبانی نمی‌شود.")
    try:
        from netmiko import file_transfer
    except Exception as exc:  # pragma: no cover
        raise dev.DeviceError(
            "انتقال فایل در این نصب در دسترس نیست؛ از حالت «ادغام» استفاده کنید.") from exc

    import tempfile
    from pathlib import Path

    remote_name = "csm-restore.cfg"
    tmp_dir = Path(tempfile.mkdtemp(prefix="csm-restore-"))
    local_path = tmp_dir / remote_name
    local_path.write_text(
        raw_config if raw_config.endswith("\n") else raw_config + "\n",
        encoding="utf-8")

    output = ""
    try:
        result = file_transfer(
            sess.conn, source_file=str(local_path), dest_file=remote_name,
            file_system="flash:", direction="put", overwrite_file=True,
        )
        if not result.get("file_transferred") and not result.get("file_exists"):
            raise dev.DeviceError(
                "انتقال فایل پیکربندی به دستگاه ناموفق بود. روی سوئیچ دستور "
                "`ip scp server enable` را فعال کنید یا از حالت «ادغام» استفاده کنید.")
        if safety_reload:
            output += sess._arm_safety_reload(safety_reload) + "\n"
        output += sess.conn.send_command_timing(
            f"configure replace flash:/{remote_name} force", read_timeout=300)
        if safety_reload:
            output += "\n" + sess.conn.send_command_timing("reload cancel", read_timeout=30)
        if save:
            output += "\n" + sess.conn.save_config()
        sess.conn.send_command_timing(f"delete /force flash:/{remote_name}",
                                      read_timeout=60)
    except dev.DeviceError:
        raise
    except Exception as exc:
        raise dev.DeviceError(f"بازگردانی جایگزینی ناموفق بود: {exc}") from exc
    finally:
        with contextlib.suppress(OSError):  # پاک‌سازی فایل موقت
            local_path.unlink()
            tmp_dir.rmdir()

    return {"output": output, "saved": save,
            "errors": dev.extract_cli_errors(output)}


# ------------------------------------------------------- برون‌بری / درون‌ریزی
def _safe_name(text: str, fallback: str = "item") -> str:
    cleaned = re.sub(r"[^A-Za-z0-9._\-]", "-", str(text or "")).strip("-")
    return cleaned[:60] or fallback


def export_bundle(devices: list[dict[str, Any]],
                  snapshots_by_device: dict[int, list[dict[str, Any]]],
                  intents: dict[int, dict[str, Any]] | None = None) -> bytes:
    """ساخت بسته ZIP از پشتیبان‌ها. اعتبارنامه دستگاه‌ها در بسته قرار نمی‌گیرد."""
    buf = io.BytesIO()
    manifest: dict[str, Any] = {
        "version": BUNDLE_VERSION,
        "created_at": db.now(),
        "devices": [],
    }
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED, compresslevel=6) as zf:
        for device in devices:
            did = device["id"]
            folder = f"{_safe_name(device.get('name'), f'device-{did}')}-{did}"
            snaps = snapshots_by_device.get(did, [])
            entry: dict[str, Any] = {
                "id": did,
                "name": device.get("name"),
                "host": device.get("host"),
                "site": device.get("site"),
                "model": device.get("model"),
                "ios_version": device.get("ios_version"),
                "folder": folder,
                "snapshots": [],
            }
            for snap in snaps:
                fname = (f"{folder}/{snap['created_at']}-{snap['kind']}"
                         f"-{snap['id']}.cfg")
                zf.writestr(fname, snap["raw_config"])
                entry["snapshots"].append({
                    "id": snap["id"], "file": fname, "label": snap.get("label", ""),
                    "source": snap.get("source", ""), "kind": snap.get("kind", "running"),
                    "pinned": bool(snap.get("pinned")),
                    "note": snap.get("note", ""),
                    "checksum": snap.get("checksum") or checksum(snap["raw_config"]),
                    "created_at": snap["created_at"],
                    "created_by": snap.get("created_by", ""),
                })
            if intents and did in intents:
                iname = f"{folder}/intent.json"
                zf.writestr(iname, json.dumps(intents[did], ensure_ascii=False, indent=2))
                entry["intent_file"] = iname
            manifest["devices"].append(entry)
        zf.writestr(BUNDLE_MANIFEST, json.dumps(manifest, ensure_ascii=False, indent=2))
        zf.writestr("README.txt",
                    "بسته پشتیبان سامانه هوشمند پیکربندی سوئیچ سیسکو\n"
                    "این بسته شامل فایل‌های پیکربندی و فراداده آن‌هاست.\n"
                    "اعتبارنامه دستگاه‌ها (گذرواژه SSH و کلیدها) در بسته قرار ندارد.\n")
    return buf.getvalue()


def read_bundle(data: bytes) -> dict[str, Any]:
    """خواندن و اعتبارسنجی یک بسته پشتیبان."""
    try:
        zf = zipfile.ZipFile(io.BytesIO(data))
    except zipfile.BadZipFile:
        raise V.ValidationError("فایل بسته", "فایل یک آرشیو ZIP معتبر نیست") from None
    if BUNDLE_MANIFEST not in zf.namelist():
        raise V.ValidationError("فایل بسته", "فایل manifest.json در بسته یافت نشد")
    try:
        manifest = json.loads(zf.read(BUNDLE_MANIFEST).decode("utf-8"))
    except (json.JSONDecodeError, UnicodeDecodeError):
        raise V.ValidationError("فایل بسته", "manifest.json خوانا نیست") from None
    if int(manifest.get("version", 0)) > BUNDLE_VERSION:
        raise V.ValidationError(
            "فایل بسته", "این بسته با نسخه جدیدتری از سامانه ساخته شده است")
    return {"zip": zf, "manifest": manifest}


def import_bundle(data: bytes, target_device_id: int, username: str,
                  import_intent: bool = False) -> dict[str, Any]:
    """درون‌ریزی نسخه‌های یک بسته برای یک دستگاه مشخص."""
    parsed_bundle = read_bundle(data)
    zf: zipfile.ZipFile = parsed_bundle["zip"]
    manifest = parsed_bundle["manifest"]

    imported = 0
    skipped = 0
    corrupted = 0
    intent_payload: dict[str, Any] | None = None

    existing = {row["checksum"] for row in
                db.query("SELECT checksum FROM snapshots WHERE device_id=?",
                         (target_device_id,)) if row["checksum"]}

    for entry in manifest.get("devices", []):
        for snap in entry.get("snapshots", []):
            name = snap.get("file")
            if not name or name not in zf.namelist():
                skipped += 1
                continue
            try:
                raw = zf.read(name).decode("utf-8", "replace")
            except KeyError:
                skipped += 1
                continue
            expected = snap.get("checksum") or ""
            actual = checksum(raw)
            if expected and expected != actual:
                corrupted += 1
                continue
            if actual in existing:
                skipped += 1
                continue
            store(target_device_id, raw, "import", username,
                  snap.get("label") or "درون‌ریزی‌شده",
                  snap.get("kind", "running"),
                  pinned=bool(snap.get("pinned")),
                  note=snap.get("note", ""))
            existing.add(actual)
            imported += 1
        if import_intent and entry.get("intent_file") in zf.namelist():
            try:
                intent_payload = json.loads(
                    zf.read(entry["intent_file"]).decode("utf-8"))
            except (json.JSONDecodeError, UnicodeDecodeError, KeyError):
                intent_payload = None

    return {"imported": imported, "skipped": skipped, "corrupted": corrupted,
            "intent": intent_payload,
            "devices_in_bundle": len(manifest.get("devices", []))}
