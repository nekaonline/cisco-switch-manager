"""نقطه ورود سامانه هوشمند پیکربندی سوئیچ سیسکو."""
from __future__ import annotations

import json
import time
from contextlib import asynccontextmanager
from typing import Any

from fastapi import FastAPI, HTTPException, Request, Response, UploadFile
from fastapi.responses import (
    FileResponse,
    HTMLResponse,
    JSONResponse,
    PlainTextResponse,
)
from fastapi.staticfiles import StaticFiles

from . import (
    alerts,
    auth,
    backup,
    conversion,
    db,
    generator,
    golden,
    history,
    huawei_generator,
    parser,
    platforms,
    portroles,
    reports,
    scheduler,
    telemetry,
)
from . import audit as audit_engine
from . import device as dev
from . import validators as V
from .cryptobox import decrypt, encrypt
from .schema import (
    INTERFACE_ROLES,
    PORT_BULK_FIELDS,
    PORT_POLICY_TEMPLATES,
    SECTIONS,
    SECURITY_PACKAGES,
    deep_merge,
    new_intent,
    normalize,
)
from .settings import (
    APP_NAME,
    APP_VERSION,
    COOKIE_SAMESITE,
    COOKIE_SECURE,
    FRAME_ANCESTORS,
    MAX_JSON_BODY,
    READ_ONLY_MODE,
    SESSION_COOKIE,
    WEB_DIR,
)


@asynccontextmanager
async def lifespan(_app: FastAPI):
    """راه‌اندازی و پایان‌کار سامانه (جایگزین on_event منسوخ‌شده)."""
    db.init_db()
    portroles.seed_builtin()
    alerts.seed_defaults()
    scheduler.start()
    yield
    scheduler.stop()


app = FastAPI(title=APP_NAME, version=APP_VERSION, docs_url=None, redoc_url=None,
              lifespan=lifespan)


# ------------------------------------------------------------ میان‌افزارها
CSP = (
    "default-src 'self'; "
    "script-src 'self'; "
    "style-src 'self' 'unsafe-inline'; "
    "img-src 'self' data: blob:; "
    "font-src 'self' data:; "
    "connect-src 'self'; "
    f"frame-ancestors {FRAME_ANCESTORS}; "
    "base-uri 'none'; "
    "form-action 'self'; "
    "object-src 'none'"
)


@app.middleware("http")
async def security_headers(request: Request, call_next):
    response = await call_next(request)
    response.headers["X-Content-Type-Options"] = "nosniff"
    if FRAME_ANCESTORS in ("'none'", "'self'"):
        response.headers["X-Frame-Options"] = (
            "DENY" if FRAME_ANCESTORS == "'none'" else "SAMEORIGIN")
    response.headers["Referrer-Policy"] = "no-referrer"
    response.headers["Permissions-Policy"] = "geolocation=(), microphone=(), camera=()"
    response.headers["Content-Security-Policy"] = CSP
    response.headers["Cache-Control"] = "no-store"
    return response


@app.exception_handler(V.ValidationError)
async def _validation_handler(_request: Request, exc: V.ValidationError):
    return JSONResponse(status_code=400,
                        content={"detail": f"{exc.field}: {exc.message}",
                                 "field": exc.field})


@app.exception_handler(dev.DeviceError)
async def _device_handler(_request: Request, exc: dev.DeviceError):
    return JSONResponse(status_code=502, content={"detail": str(exc)})


# ---------------------------------------------------------------- کمکی‌ها
async def body_json(request: Request) -> dict[str, Any]:
    """خواندن بدنهٔ JSON با سقف حجم (هرم content-length و خواندن جریانی)."""
    declared = request.headers.get("content-length", "")
    if declared.isdigit() and int(declared) > MAX_JSON_BODY:
        raise HTTPException(status_code=413, detail="حجم درخواست بیش از حد مجاز است.")
    buf = bytearray()
    try:
        async for chunk in request.stream():
            buf += chunk
            if len(buf) > MAX_JSON_BODY:
                raise HTTPException(status_code=413,
                                    detail="حجم درخواست بیش از حد مجاز است.")
    except HTTPException:
        raise
    except Exception as exc:
        raise HTTPException(
            status_code=400,
            detail="بدنه درخواست باید JSON معتبر باشد.") from exc
    try:
        data = json.loads(bytes(buf))
    except Exception as exc:
        raise HTTPException(
            status_code=400,
            detail="بدنه درخواست باید JSON معتبر باشد.") from exc
    if not isinstance(data, dict):
        raise HTTPException(status_code=400, detail="ساختار درخواست نامعتبر است.")
    return data


def guard(request: Request, minimum: str = "viewer", csrf: bool = False) -> dict[str, Any]:
    user = auth.require_role(request, minimum)
    if csrf:
        auth.verify_csrf(request, user)
    return user


def log(user: dict, request: Request, action: str, target: str = "",
        detail: str = "", severity: str = "info") -> None:
    ip = auth.client_ip(request)
    db.log_action(user.get("username", "-"), ip, action, target, detail,
                  severity, auth.client_mac(ip))


def get_device(device_id: int, allow_unknown_platform: bool = False) -> dict[str, Any]:
    row = db.query_one("SELECT * FROM devices WHERE id=?", (device_id,))
    if not row:
        raise HTTPException(status_code=404, detail="دستگاه یافت نشد.")
    device = dict(row)
    if (not allow_unknown_platform
            and platforms.vendor_for_device_type(device.get("device_type")) == "unknown"):
        raise HTTPException(
            status_code=409,
            detail="نوع پلتفرم این دستگاه ناشناخته است؛ پیش از هر عملیات، نوع دستگاه را اصلاح کنید.")
    return device


def public_device(row: dict[str, Any]) -> dict[str, Any]:
    out = {k: v for k, v in row.items() if not k.endswith("_enc")}
    out["has_password"] = bool(row.get("password_enc"))
    out["has_secret"] = bool(row.get("secret_enc"))
    return out


def load_intent(device_id: int) -> dict[str, Any]:
    row = db.query_one("SELECT payload FROM intents WHERE device_id=?", (device_id,))
    if not row:
        return new_intent()
    try:
        return normalize(json.loads(row["payload"]))
    except json.JSONDecodeError:
        return new_intent()


def save_intent(device_id: int, intent: dict, username: str,
                sections: list[str] | None = None, track: bool = True) -> int | None:
    """ذخیره مدل نیت و ثبت تفاوت آن در تاریخچه ویرایش."""
    before = load_intent(device_id) if track else None
    db.execute(
        "INSERT INTO intents(device_id, payload, updated_at, updated_by) VALUES(?,?,?,?) "
        "ON CONFLICT(device_id) DO UPDATE SET payload=excluded.payload, "
        "updated_at=excluded.updated_at, updated_by=excluded.updated_by",
        (device_id, json.dumps(intent, ensure_ascii=False), db.now(), username),
    )
    if not track:
        return None
    keys = sections or [k for k in intent if k not in ("meta",)]
    entry_id = history.record(device_id, before, intent, keys, username)
    if entry_id:
        history.prune(device_id, db.get_setting("history_retention", 200))
    return entry_id


def _safe_hostname(raw: str, fallback: str = "SW-01") -> str:
    """ساخت نام میزبان معتبر IOS از نام نمایشی (که می‌تواند فارسی باشد)."""
    import re as _re
    candidate = _re.sub(r"[^A-Za-z0-9\-]", "-", str(raw or "")).strip("-")
    candidate = _re.sub(r"-{2,}", "-", candidate)[:60]
    if not candidate or not candidate[0].isalnum():
        return fallback
    try:
        return V.hostname(candidate)
    except V.ValidationError:
        return fallback


def latest_snapshot(device_id: int, kind: str = "running") -> dict[str, Any] | None:
    row = db.query_one(
        "SELECT * FROM snapshots WHERE device_id=? AND kind=? "
        "ORDER BY created_at DESC, id DESC LIMIT 1", (device_id, kind))
    if not row:
        row = db.query_one(
            "SELECT * FROM snapshots WHERE device_id=? ORDER BY created_at DESC, id DESC LIMIT 1",
            (device_id,))
    return dict(row) if row else None


def store_snapshot(device_id: int, raw: str, source: str, username: str,
                   label: str = "", kind: str = "running",
                   pinned: bool = False) -> tuple[int, dict]:
    """ذخیره نسخه + اعمال سیاست نگه‌داری."""
    snap_id, parsed = backup.store(device_id, raw, source, username,
                                   label, kind, pinned)
    backup.enforce_retention(device_id, db.get_setting("snapshot_retention", 50))
    return snap_id, parsed


def record_scan(device_id: int, snapshot_id: int | None, facts: dict[str, Any],
                username: str, update_device: bool = True) -> tuple[int | None, dict[str, Any]]:
    """اجرای اسکن امنیتی، ثبت نتیجه و به‌روزرسانی امتیاز دستگاه.

    این مسیر از چند نقطه (بازخوانی، بارگذاری، اعمال، بازگردانی) فراخوانی می‌شود
    و در یک تابع متمرکز شده تا رفتار همه‌جا یکسان بماند. قواعد CIS موجود برای
    IOS هستند؛ امتیاز آن‌ها برای VRP گزارش یا به‌عنوان ریسک Huawei ذخیره نمی‌شود.
    """
    device = db.query_one("SELECT device_type FROM devices WHERE id=?", (device_id,))
    vendor = platforms.vendor_for_device_type(device["device_type"]) if device else "unknown"
    facts_vendor = facts.get("vendor", "unknown")
    if vendor != "cisco" or facts_vendor != "cisco":
        if vendor == "huawei":
            message = "اسکن CIS Cisco IOS برای Huawei VRP معتبر نیست؛ هیچ امتیاز امنیتی ساخته نشد."
        elif vendor != "cisco":
            message = "پلتفرم دستگاه ناشناخته است؛ اسکن Cisco اجرا نشد و امتیازی ساخته نشد."
        else:
            message = (
                "فروشندهٔ پیکربندی با Cisco هم‌خوان/قابل تشخیص نیست؛ هیچ اسکن یا امتیازی ساخته نشد.")
        if update_device and device:
            db.execute("UPDATE devices SET risk_score=-1 WHERE id=?", (device_id,))
        return None, {
            "supported": False, "score": None, "grade": "N/A", "counts": {},
            "total": 0, "by_category": {}, "findings": [], "checks_run": 0,
            "passed": 0, "message": message,
        }
    scan = audit_engine.run_scan(facts)
    scan_id = db.execute(
        "INSERT INTO scans(device_id, snapshot_id, score, grade, counts, findings, "
        "created_at, created_by) VALUES(?,?,?,?,?,?,?,?)",
        (device_id, snapshot_id, scan["score"], scan["grade"],
         json.dumps(scan["counts"]), json.dumps(scan["findings"], ensure_ascii=False),
         db.now(), username))
    if update_device:
        db.execute("UPDATE devices SET risk_score=?, last_sync=? WHERE id=?",
                   (scan["score"], db.now(), device_id))
    return scan_id, scan


def get_snapshot(snapshot_id: int) -> dict[str, Any]:
    row = db.query_one("SELECT * FROM snapshots WHERE id=?", (snapshot_id,))
    if not row:
        raise HTTPException(status_code=404, detail="نسخه پیکربندی یافت نشد.")
    return dict(row)


def snapshot_vendor(snapshot: dict[str, Any], device_row: dict[str, Any]) -> str:
    """فروشنده را از نحو خام snapshot تشخیص بده؛ نوع فعلی دستگاه حدس نمی‌شود."""
    detected = platforms.detect_vendor(snapshot.get("raw_config") or "")
    if detected in ("cisco", "huawei", "mixed"):
        return detected
    try:
        parsed = json.loads(snapshot.get("parsed") or "{}")
    except (json.JSONDecodeError, TypeError):
        parsed = {}
    facts = parsed.get("facts") if isinstance(parsed, dict) else {}
    vendor = (facts or {}).get("vendor") if isinstance(facts, dict) else ""
    if vendor in ("cisco", "huawei"):
        return vendor
    # Unknown is intentionally not replaced with the current device type: a
    # manually uploaded file could belong to another platform.
    return "unknown"


def scan_is_cisco(scan_row: dict[str, Any], device_row: dict[str, Any]) -> bool:
    """اعتبار Cisco یک scan را هم از دستگاه و هم از snapshot مبدأ بررسی کن."""
    if not platforms.is_cisco(device_row.get("device_type")):
        return False
    snapshot_id = scan_row["snapshot_id"]
    if not snapshot_id:
        # Legacy scans from generated Intent have no raw snapshot to inspect.
        return True
    snapshot = db.query_one(
        "SELECT id, device_id, substr(raw_config,1,65536) AS raw_config, parsed "
        "FROM snapshots WHERE id=?", (snapshot_id,))
    return bool(snapshot and snapshot_vendor(dict(snapshot), device_row) == "cisco")


def validate_import_vendor(raw_config: str, device_row: dict[str, Any]) -> None:
    """جلوگیری از دورزدن preview تبدیل از مسیر paste/upload آفلاین."""
    source_vendor = platforms.detect_vendor(raw_config)
    target_vendor = platforms.vendor_for_device_type(device_row.get("device_type"))
    if source_vendor == "mixed":
        raise HTTPException(
            status_code=400,
            detail="ورودی شامل نحو چند فروشنده است؛ ابتدا آن را جدا کنید و از پیش‌نمایش تبدیل استفاده کنید.")
    if source_vendor == "unknown":
        raise HTTPException(
            status_code=400,
            detail="فروشندهٔ پیکربندی با اطمینان تشخیص داده نشد؛ برای جلوگیری از "
                   "تبدیل اشتباه، snapshot و Intent ذخیره نشدند.")
    if source_vendor != target_vendor:
        raise HTTPException(
            status_code=400,
            detail="بارگذاری پیکربندی بین Cisco و Huawei به‌عنوان intent مسدود است؛ "
                   "از پیش‌نمایش تبدیل بین‌فروشنده‌ای استفاده کنید.")


def device_credentials(row: dict[str, Any]) -> tuple[str, str]:
    return decrypt(row["password_enc"]), decrypt(row["secret_enc"])


def intent_for_role(intent: dict[str, Any], user: dict[str, Any]) -> dict[str, Any]:
    """نقش «بیننده» نباید رمز enable، کلید RADIUS/SNMP/NTP یا گذرواژه کاربران
    محلی را — چه در مدل نیت خام و چه در متن پیکربندی تولیدشده — به‌صورت
    متن‌باز ببیند؛ این دسترسی فقط برای اپراتور/مدیری که واقعاً قرار است
    پیکربندی را اعمال کند لازم است."""
    return history.mask_secret_fields(intent) if user["role"] == "viewer" else intent


def generate_for_device(device_row: dict[str, Any], intent: dict[str, Any],
                        sections: list[str] | None = None) -> dict[str, Any]:
    """انتخاب مولد CLI بر اساس پلتفرم ثبت‌شده دستگاه."""
    try:
        platform = platforms.get_platform(device_row.get("device_type"))
    except ValueError as exc:
        return {
            "sections": [], "config": "", "warnings": [],
            "errors": [{"section": "platform", "field": "نوع دستگاه",
                        "message": str(exc)}],
            "safe_to_apply": False,
        }
    if platform.vendor == "huawei":
        return huawei_generator.generate(
            intent, sections, target_version=device_row.get("ios_version", ""))
    return generator.generate(intent, sections)


# ================================================================== صفحات
@app.get("/", response_class=HTMLResponse)
def index() -> FileResponse:
    return FileResponse(WEB_DIR / "index.html", media_type="text/html")


@app.get("/favicon.svg")
def favicon() -> FileResponse:
    return FileResponse(WEB_DIR / "img" / "favicon.svg", media_type="image/svg+xml")


@app.get("/healthz", response_class=PlainTextResponse)
def healthz() -> str:
    return "ok"


# ================================================================= راه‌اندازی
@app.get("/api/bootstrap")
def api_bootstrap(request: Request) -> dict[str, Any]:
    user = auth.current_user(request)
    return {
        "app": {"name": APP_NAME, "version": APP_VERSION, "read_only": READ_ONLY_MODE},
        "needs_setup": not auth.has_any_user(),
        "user": ({"username": user["username"], "full_name": user["full_name"],
                  "role": user["role"], "csrf": user["csrf"]} if user else None),
    }


@app.post("/api/setup")
async def api_setup(request: Request) -> dict[str, Any]:
    if auth.has_any_user():
        raise HTTPException(status_code=409, detail="سامانه قبلاً راه‌اندازی شده است.")
    data = await body_json(request)
    username = V.name(data.get("username"), "نام کاربری")
    password = str(data.get("password") or "")
    ok, msg = V.password_strength(password)
    if not ok:
        raise HTTPException(status_code=400, detail=msg)
    full_name = V.safe_text(data.get("full_name"), "نام کامل", 80)
    user_id = auth.create_user(username, password, full_name, "admin")
    fp = auth.client_fingerprint(request)
    token, csrf = auth.create_session(user_id, fp["ip"], fp["user_agent"])
    auth.record_attempt(username, True, fp, "راه‌اندازی اولیه")
    db.log_action(username, fp["ip"], "راه‌اندازی اولیه سامانه",
                  username, "ایجاد حساب مدیر", "info", fp["mac"])
    response = JSONResponse({"ok": True, "user": {"username": username,
                                                  "role": "admin", "csrf": csrf}})
    _set_cookie(response, token)
    return response


def _set_cookie(response: Response, token: str) -> None:
    response.set_cookie(SESSION_COOKIE, token, httponly=True,
                        samesite=COOKIE_SAMESITE,
                        secure=COOKIE_SECURE or COOKIE_SAMESITE == "none", path="/")


@app.post("/api/login")
async def api_login(request: Request):
    data = await body_json(request)
    username = str(data.get("username") or "")[:64]
    password = str(data.get("password") or "")
    fp = auth.client_fingerprint(request)
    ip = fp["ip"]

    locked = auth.is_locked(ip, username)
    if locked:
        # ثبت در تاریخچه با نشان blocked تا نه قفل را تمدید کند و نه از سابقه حذف شود
        auth.record_attempt(username, False, fp, "تلاش در حین قفل مسدود است",
                            blocked=True)
        raise HTTPException(status_code=429,
                            detail=f"به دلیل تلاش‌های ناموفق، ورود تا {locked // 60 + 1} دقیقه دیگر مسدود است.")

    user = auth.authenticate(username, password)
    auth.record_attempt(username, bool(user), fp,
                        "" if user else "نام کاربری یا گذرواژه نادرست")
    if not user:
        db.log_action(username, ip, "ورود ناموفق", username,
                      f"عامل کاربری: {fp['user_agent'][:80]}", "warning", fp["mac"])
        raise HTTPException(status_code=401, detail="نام کاربری یا گذرواژه نادرست است.")

    token, csrf = auth.create_session(user["id"], ip, fp["user_agent"])
    db.log_action(username, ip, "ورود موفق", username,
                  f"عامل کاربری: {fp['user_agent'][:80]}", "info", fp["mac"])
    response = JSONResponse({"ok": True, "user": {"username": user["username"],
                                                  "full_name": user["full_name"],
                                                  "role": user["role"], "csrf": csrf}})
    _set_cookie(response, token)
    return response


@app.post("/api/logout")
def api_logout(request: Request):
    user = guard(request, "viewer", csrf=True)
    auth.destroy_session(user["token"])
    db.log_action(user["username"], auth.client_ip(request), "خروج", "", "", "info")
    response = JSONResponse({"ok": True})
    response.delete_cookie(SESSION_COOKIE, path="/")
    return response


@app.post("/api/change-password")
async def api_change_password(request: Request) -> dict[str, Any]:
    user = guard(request, "viewer", csrf=True)
    data = await body_json(request)
    current = str(data.get("current") or "")
    new = str(data.get("new") or "")
    if not auth.authenticate(user["username"], current):
        raise HTTPException(status_code=403, detail="گذرواژه فعلی نادرست است.")
    ok, msg = V.password_strength(new)
    if not ok:
        raise HTTPException(status_code=400, detail=msg)
    db.execute("UPDATE users SET password_hash=? WHERE id=?",
               (auth.hash_password(new), user["id"]))
    log(user, request, "تغییر گذرواژه", user["username"], severity="warning")
    return {"ok": True}


# ================================================================= فراداده
@app.get("/api/meta")
def api_meta(request: Request) -> dict[str, Any]:
    guard(request)
    return {
        "sections": [{"key": k, "title": t} for k, t in SECTIONS],
        "packages": [{"id": k, **{kk: vv for kk, vv in v.items() if kk != "patch"}}
                     for k, v in SECURITY_PACKAGES.items()],
        "port_policies": PORT_POLICY_TEMPLATES,
        "interface_roles": INTERFACE_ROLES,
        "defaults": new_intent(),
        "rules_count": len(audit_engine.RULES),
    }


def _trunk_compliance() -> dict[int, dict[str, Any]]:
    """برای هر دستگاه بررسی می‌کند پورت‌هایی که طبق نقشه توپولوژی واقعی به یک
    سوئیچ دیگر متصل‌اند، در مدل نیت با نقش trunk/uplink تعریف شده باشند یا نه."""
    intents_by_device = _intent_port_roles()

    result: dict[int, dict[str, Any]] = {}
    links = db.query(
        "SELECT device_id, local_interface, neighbor_name FROM topology_links "
        "WHERE neighbor_device_id IS NOT NULL")
    for link in links:
        role = intents_by_device.get(link["device_id"], {}).get(
            link["local_interface"], "")
        entry = result.setdefault(link["device_id"], {"trunk_ok": True, "non_compliant": []})
        if role not in ("trunk", "uplink"):
            entry["trunk_ok"] = False
            entry["non_compliant"].append({
                "interface": link["local_interface"],
                "neighbor": link["neighbor_name"],
                "role": role or "نامشخص"})
    return result


# ================================================================ دستگاه‌ها
@app.get("/api/devices")
def api_devices(request: Request) -> dict[str, Any]:
    guard(request)
    rows = db.query("SELECT * FROM devices ORDER BY name COLLATE NOCASE")
    compliance = _trunk_compliance()
    items = []
    for r in rows:
        d = public_device(dict(r))
        c = compliance.get(d["id"])
        d["trunk_ok"] = c["trunk_ok"] if c else None
        items.append(d)
    return {"items": items}


@app.post("/api/devices")
async def api_device_create(request: Request) -> dict[str, Any]:
    user = guard(request, "operator", csrf=True)
    data = await body_json(request)
    name = V.safe_text(data.get("name"), "نام دستگاه", 64, allow_empty=False)
    host = str(data.get("host") or "").strip()
    if host:
        host = V.ipv4(host, "آدرس دستگاه") if host[0].isdigit() else V.domain(host, "آدرس دستگاه")
    now = db.now()
    device_type = V.choice(data.get("device_type", "cisco_ios"), "نوع دستگاه",
                            list(platforms.PLATFORMS), "cisco_ios")
    device_id = db.execute(
        "INSERT INTO devices(name, host, port, username, password_enc, secret_enc, "
        "device_type, site, tags, notes, created_at, updated_at) "
        "VALUES(?,?,?,?,?,?,?,?,?,?,?,?)",
        (name, host, V.integer(data.get("port", 22), "پورت SSH", 1, 65535, 22),
         V.safe_text(data.get("username"), "نام کاربری دستگاه", 64),
         encrypt(str(data.get("password") or "")),
         encrypt(str(data.get("secret") or "")),
         device_type,
         V.safe_text(data.get("site"), "سایت", 64),
         V.safe_text(data.get("tags"), "برچسب‌ها", 120),
         V.safe_text(data.get("notes"), "یادداشت", 500), now, now))
    intent = new_intent()
    intent["meta"]["platform"] = platforms.get_platform(device_type).intent_platform
    intent["system"]["hostname"] = _safe_hostname(data.get("hostname") or name)
    save_intent(device_id, intent, user["username"])
    log(user, request, "افزودن دستگاه", name, f"آدرس: {host or 'برون‌خط'}")
    return {"ok": True, "id": device_id}


@app.put("/api/devices/{device_id}")
async def api_device_update(device_id: int, request: Request) -> dict[str, Any]:
    user = guard(request, "operator", csrf=True)
    row = get_device(device_id, allow_unknown_platform=True)
    data = await body_json(request)
    if platforms.vendor_for_device_type(row.get("device_type")) == "unknown":
        replacement_type = data.get("device_type")
        if not isinstance(replacement_type, str) or replacement_type not in platforms.PLATFORMS:
            raise HTTPException(
                status_code=400,
                detail="نوع دستگاه فعلی ناشناخته است؛ برای اصلاح آن، device_type معتبر ارسال کنید.")
    host = str(data.get("host", row["host"]) or "").strip()
    if host:
        host = V.ipv4(host, "آدرس دستگاه") if host[0].isdigit() else V.domain(host, "آدرس دستگاه")
    device_type = V.choice(data.get("device_type", row["device_type"]), "نوع دستگاه",
                            list(platforms.PLATFORMS), row["device_type"])
    password = data.get("password")
    secret = data.get("secret")
    db.execute(
        "UPDATE devices SET name=?, host=?, port=?, username=?, device_type=?, "
        "site=?, tags=?, notes=?, updated_at=?, "
        "password_enc=COALESCE(?, password_enc), secret_enc=COALESCE(?, secret_enc) "
        "WHERE id=?",
        (V.safe_text(data.get("name", row["name"]), "نام دستگاه", 64, allow_empty=False),
         host,
         V.integer(data.get("port", row["port"]), "پورت SSH", 1, 65535, 22),
         V.safe_text(data.get("username", row["username"]), "نام کاربری دستگاه", 64),
         device_type,
         V.safe_text(data.get("site", row["site"]), "سایت", 64),
         V.safe_text(data.get("tags", row["tags"]), "برچسب‌ها", 120),
         V.safe_text(data.get("notes", row["notes"]), "یادداشت", 500),
         db.now(),
         encrypt(str(password)) if password is not None else None,
         encrypt(str(secret)) if secret is not None else None,
         device_id))
    if device_type != row.get("device_type"):
        intent = load_intent(device_id)
        intent["meta"]["platform"] = platforms.get_platform(device_type).intent_platform
        save_intent(device_id, intent, user["username"])
        if platforms.vendor_for_device_type(device_type) != platforms.vendor_for_device_type(
                row.get("device_type")):
            # Do not carry an old Cisco score over to a different vendor.
            db.execute("UPDATE devices SET risk_score=-1 WHERE id=?", (device_id,))
    log(user, request, "ویرایش دستگاه", row["name"],
        f"نوع دستگاه: {row.get('device_type')} → {device_type}")
    return {"ok": True}


@app.delete("/api/devices/{device_id}")
def api_device_delete(device_id: int, request: Request) -> dict[str, Any]:
    user = guard(request, "admin", csrf=True)
    row = get_device(device_id, allow_unknown_platform=True)
    db.execute("DELETE FROM devices WHERE id=?", (device_id,))
    log(user, request, "حذف دستگاه", row["name"], severity="warning")
    return {"ok": True}


@app.post("/api/devices/{device_id}/test")
def api_device_test(device_id: int, request: Request) -> dict[str, Any]:
    user = guard(request, "operator", csrf=True)
    row = get_device(device_id)
    info = dev.test_connection(row, *device_credentials(row))
    db.execute("UPDATE devices SET last_status='online', model=?, ios_version=?, "
               "serial=?, last_sync=? WHERE id=?",
               (info.get("model", ""), info.get("version", ""), info.get("serial", ""),
                db.now(), device_id))
    log(user, request, "تست اتصال دستگاه", row["name"], json.dumps(info, ensure_ascii=False))
    return {"ok": True, **info}


@app.post("/api/devices/{device_id}/pull")
def api_device_pull(device_id: int, request: Request) -> dict[str, Any]:
    """بازخوانی پیکربندی فعلی از دستگاه، تحلیل و بارگذاری در ویزارد."""
    user = guard(request, "operator", csrf=True)
    row = get_device(device_id)
    with dev.SwitchSession(row, *device_credentials(row)) as sess:
        raw = sess.running_config()
        facts_hw = sess.facts()
    validate_import_vendor(raw, row)
    snap_id, parsed = store_snapshot(device_id, raw, "ssh", user["username"],
                                     "بازخوانی از دستگاه")
    parsed["intent"]["meta"]["platform"] = platforms.get_platform(
        row.get("device_type")).intent_platform
    save_intent(device_id, parsed["intent"], user["username"])
    scan_id, scan = record_scan(device_id, snap_id, parsed["facts"], user["username"])
    db.execute("UPDATE devices SET last_status='online', model=?, ios_version=?, "
               "serial=? WHERE id=?",
               (facts_hw.get("model", ""), facts_hw.get("version", ""),
                facts_hw.get("serial", ""), device_id))
    scan_note = (f"امتیاز امنیتی: {scan['score']}" if scan.get("supported", True)
                 else "امتیاز امنیتی ثبت نشد؛ قواعد Cisco برای Huawei VRP معتبر نیستند")
    log(user, request, "بازخوانی پیکربندی از دستگاه", row["name"],
        f"{len(raw.splitlines())} خط دریافت شد؛ {scan_note}")
    return {"ok": True, "snapshot_id": snap_id, "scan_id": scan_id,
            "lines": len(raw.splitlines()), "scan": scan,
            "intent": parsed["intent"], "facts": parsed["facts"]}


@app.post("/api/devices/{device_id}/import")
async def api_device_import(device_id: int, request: Request) -> dict[str, Any]:
    """بارگذاری پیکربندی از متن چسبانده‌شده (حالت برون‌خط)."""
    user = guard(request, "operator", csrf=True)
    row = get_device(device_id)
    data = await body_json(request)
    raw = str(data.get("config") or "")
    if len(raw.strip()) < 20:
        raise HTTPException(status_code=400, detail="متن پیکربندی خالی یا بسیار کوتاه است.")
    if len(raw) > 4_000_000:
        raise HTTPException(status_code=413, detail="حجم پیکربندی بیش از حد مجاز است.")
    validate_import_vendor(raw, row)
    snap_id, parsed = store_snapshot(device_id, raw, "paste", user["username"],
                                     V.safe_text(data.get("label"), "برچسب", 80) or "بارگذاری دستی")
    parsed["intent"]["meta"]["platform"] = platforms.get_platform(
        row.get("device_type")).intent_platform
    save_intent(device_id, parsed["intent"], user["username"])
    _, scan = record_scan(device_id, snap_id, parsed["facts"], user["username"])
    log(user, request, "بارگذاری پیکربندی", row["name"], f"{len(raw.splitlines())} خط")
    return {"ok": True, "snapshot_id": snap_id, "scan": scan,
            "intent": parsed["intent"], "facts": parsed["facts"]}


@app.post("/api/devices/{device_id}/upload")
async def api_device_upload(device_id: int, request: Request, file: UploadFile) -> dict[str, Any]:
    user = guard(request, "operator", csrf=True)
    row = get_device(device_id)
    content = (await file.read(4_000_000)).decode("utf-8", errors="replace")
    if len(content.strip()) < 20:
        raise HTTPException(status_code=400, detail="فایل خالی یا نامعتبر است.")
    validate_import_vendor(content, row)
    snap_id, parsed = store_snapshot(device_id, content, "upload", user["username"],
                                     (file.filename or "upload")[:80])
    parsed["intent"]["meta"]["platform"] = platforms.get_platform(
        row.get("device_type")).intent_platform
    save_intent(device_id, parsed["intent"], user["username"])
    _, scan = record_scan(device_id, snap_id, parsed["facts"], user["username"])
    log(user, request, "بارگذاری فایل پیکربندی", row["name"], file.filename or "")
    return {"ok": True, "snapshot_id": snap_id, "scan": scan, "intent": parsed["intent"]}


@app.get("/api/devices/{device_id}/live")
def api_device_live(device_id: int, request: Request) -> dict[str, Any]:
    """دریافت وضعیت زنده پورت‌ها، VLANها و همسایه‌ها."""
    guard(request, "viewer")
    row = get_device(device_id)
    is_huawei = platforms.is_huawei(row.get("device_type"))
    with dev.SwitchSession(row, *device_credentials(row)) as sess:
        status = sess.interface_status()
        vlans = sess.vlan_brief()
        macs = sess.mac_table()
        if is_huawei:
            # The Cisco parsers for port-security and interface counters have no
            # VRP fixture; omit these commands rather than show false zeroes.
            psec = errors = ""
        else:
            try:
                psec = sess.port_security_status()
            except dev.DeviceError:
                psec = ""
        try:
            cdp = sess.cdp_neighbors()
        except dev.DeviceError:
            cdp = ""
        if not is_huawei:
            try:
                errors = sess.interface_counters()
            except dev.DeviceError:
                errors = ""
    db.execute("UPDATE devices SET last_status='online', last_sync=? WHERE id=?",
               (db.now(), device_id))
    result = {
        "ports": parser.parse_interface_status(status),
        "vlans": dev.parse_vlan_brief(vlans),
        "macs": parser.parse_mac_table(macs)[:800],
        "port_security": dev.parse_port_security_table(psec),
        "neighbors": dev.parse_cdp_neighbors(cdp),
        "errors": dev.parse_interface_errors(errors),
        "unsupported_operations": (["port_security", "interface_counters"]
                                   if is_huawei else []),
    }
    if is_huawei:
        result["warnings"] = [
            ("وضعیت زنده Huawei محدود به interface brief، VLAN، MAC و LLDP است؛ "
             "Port-Security و شمارنده‌های خطای IOS جمع‌آوری نمی‌شوند.")]
    return result


# ================================================================ مدل نیت
@app.get("/api/devices/{device_id}/intent")
def api_intent_get(device_id: int, request: Request) -> dict[str, Any]:
    user = guard(request)
    get_device(device_id)
    row = db.query_one("SELECT updated_at, updated_by FROM intents WHERE device_id=?",
                       (device_id,))
    return {"intent": intent_for_role(load_intent(device_id), user),
            "updated_at": row["updated_at"] if row else None,
            "updated_by": row["updated_by"] if row else ""}


@app.put("/api/devices/{device_id}/intent")
async def api_intent_put(device_id: int, request: Request) -> dict[str, Any]:
    user = guard(request, "operator", csrf=True)
    row = get_device(device_id)
    data = await body_json(request)
    patch = data.get("patch")
    if not isinstance(patch, dict):
        raise HTTPException(status_code=400, detail="بخش patch باید یک شیء باشد.")
    intent = deep_merge(load_intent(device_id), patch)
    intent["meta"]["platform"] = platforms.get_platform(
        row.get("device_type")).intent_platform
    # اعتبارسنجی زودهنگام: تولید آزمایشی بدون ذخیره خروجی
    result = generate_for_device(row, intent)
    if result["errors"]:
        first = result["errors"][0]
        raise HTTPException(status_code=400,
                            detail=f"{first['field']}: {first['message']}")
    save_intent(device_id, intent, user["username"])
    log(user, request, "ویرایش پیکربندی", row["name"],
        "بخش‌ها: " + "، ".join(patch.keys()))
    return {"ok": True, "intent": intent, "warnings": result["warnings"]}


@app.post("/api/devices/{device_id}/intent/package")
async def api_intent_package(device_id: int, request: Request) -> dict[str, Any]:
    """اعمال یک بسته امنیتی آماده روی مدل نیت."""
    user = guard(request, "operator", csrf=True)
    row = get_device(device_id)
    data = await body_json(request)
    pkg_id = str(data.get("package") or "")
    pkg = SECURITY_PACKAGES.get(pkg_id)
    if not pkg:
        raise HTTPException(status_code=400, detail="بسته امنیتی نامعتبر است.")
    intent = deep_merge(load_intent(device_id), pkg["patch"])
    intent["meta"]["profile"] = pkg_id
    save_intent(device_id, intent, user["username"])
    log(user, request, "اعمال بسته امنیتی", row["name"], pkg["title"])
    return {"ok": True, "intent": intent, "package": pkg["title"]}


@app.post("/api/devices/{device_id}/intent/reset")
def api_intent_reset(device_id: int, request: Request) -> dict[str, Any]:
    user = guard(request, "operator", csrf=True)
    row = get_device(device_id)
    intent = new_intent()
    intent["meta"]["platform"] = platforms.get_platform(row.get("device_type")).intent_platform
    intent["system"]["hostname"] = _safe_hostname(row["name"])
    save_intent(device_id, intent, user["username"])
    log(user, request, "بازنشانی پیکربندی به پیش‌فرض", row["name"], severity="warning")
    return {"ok": True, "intent": intent}


@app.post("/api/devices/{device_id}/intent/ports/bulk")
async def api_ports_bulk(device_id: int, request: Request) -> dict[str, Any]:
    """اعمال گروهی تنظیمات روی چند پورت."""
    user = guard(request, "operator", csrf=True)
    row = get_device(device_id)
    data = await body_json(request)
    names = [V.interface_name(n) for n in (data.get("interfaces") or [])]
    changes = data.get("changes") or {}
    if not names:
        raise HTTPException(status_code=400, detail="هیچ پورتی انتخاب نشده است.")
    if not isinstance(changes, dict):
        raise HTTPException(status_code=400, detail="ساختار تغییرات نامعتبر است.")
    invalid = sorted(k for k in changes if k not in PORT_BULK_FIELDS)
    if invalid:
        raise HTTPException(status_code=400,
                            detail="کلید نامعتبر در ویرایش گروهی: " + ", ".join(invalid))
    intent = load_intent(device_id)
    existing = {p["name"]: p for p in intent["interfaces"]["list"]}
    for name in names:
        port = existing.get(name, {"name": name, "role": "access-user", "enabled": True})
        for key, value in changes.items():
            port[key] = value
        existing[name] = port
    intent["interfaces"]["list"] = list(existing.values())
    result = generate_for_device(row, intent, ["interfaces"])
    if result["errors"]:
        first = result["errors"][0]
        raise HTTPException(status_code=400, detail=f"{first['field']}: {first['message']}")
    save_intent(device_id, intent, user["username"])
    log(user, request, "ویرایش گروهی پورت‌ها", row["name"], f"{len(names)} پورت")
    return {"ok": True, "count": len(names), "intent": intent}


@app.post("/api/devices/{device_id}/intent/ports/generate")
async def api_ports_generate(device_id: int, request: Request) -> dict[str, Any]:
    """ساخت خودکار فهرست پورت‌ها بر اساس تعداد عضو استک و پورت."""
    user = guard(request, "operator", csrf=True)
    row = get_device(device_id)
    if platforms.is_huawei(row.get("device_type")):
        raise HTTPException(status_code=501,
                            detail="تولید خودکار پورت به شماره‌گذاری مدل Cisco متکی است؛ "
                                   "برای Huawei S5735/S5736 نام دقیق پورت‌ها را دستی ثبت کنید.")
    data = await body_json(request)
    members = V.integer(data.get("members", 1), "تعداد عضو استک", 1, 9, 1)
    per_member = V.integer(data.get("ports_per_member", 24), "تعداد پورت", 1, 56, 24)
    prefix = V.choice(data.get("prefix", "GigabitEthernet"), "نوع پورت",
                      ["GigabitEthernet", "FastEthernet", "TenGigabitEthernet"],
                      "GigabitEthernet")
    uplinks = V.integer(data.get("uplinks", 2), "تعداد آپلینک", 0, 8, 2)
    default_vlan = V.integer(data.get("access_vlan", 0), "VLAN پیش‌فرض", 0, 4094, 0)

    intent = load_intent(device_id)
    existing = {p["name"]: p for p in intent["interfaces"]["list"]}
    ports: list[dict[str, Any]] = []
    for m in range(1, members + 1):
        for p in range(1, per_member + 1):
            name = f"{prefix}{m}/0/{p}"
            if name in existing:
                ports.append(existing[name])
                continue
            is_uplink = p > per_member - uplinks
            ports.append({
                "name": name,
                "role": "uplink" if is_uplink else "access-user",
                "description": f"UPLINK-{m}-{p}" if is_uplink else "",
                "enabled": True,
                "access_vlan": 0 if is_uplink else default_vlan,
                "voice_vlan": 0, "native_vlan": 0, "allowed_vlans": "",
                "port_security": not is_uplink, "ps_maximum": 3,
                "ps_violation": "restrict", "ps_sticky": True,
                "portfast": not is_uplink, "bpduguard": not is_uplink,
                "storm_control": not is_uplink,
                "dhcp_snoop_trust": is_uplink, "arp_inspect_trust": is_uplink,
                "ip_source_guard": not is_uplink, "zt_policy": "",
            })
    intent["interfaces"]["list"] = ports
    intent["interfaces"]["stack_members"] = members
    intent["interfaces"]["ports_per_member"] = per_member
    save_intent(device_id, intent, user["username"])
    return {"ok": True, "count": len(ports), "intent": intent}


# ============================================================ تولید و اعمال
@app.post("/api/devices/{device_id}/generate")
async def api_generate(device_id: int, request: Request) -> dict[str, Any]:
    user = guard(request, csrf=True)
    row = get_device(device_id)
    data = await body_json(request)
    sections = data.get("sections") or None
    if sections is not None and not isinstance(sections, list):
        raise HTTPException(status_code=400, detail="فهرست بخش‌ها نامعتبر است.")
    intent = load_intent(device_id)
    if isinstance(data.get("intent"), dict):
        intent = normalize(deep_merge(intent, data["intent"]))
    result = generate_for_device(row, intent_for_role(intent, user), sections)
    result.setdefault("target_vendor", platforms.vendor_for_device_type(row.get("device_type")))
    result["delta_is_preview_only"] = platforms.is_huawei(row.get("device_type"))
    snap = latest_snapshot(device_id)
    if snap and snapshot_vendor(snap, row) == platforms.vendor_for_device_type(row.get("device_type")):
        result["diff"] = generator.diff_configs(snap["raw_config"], result["config"])
        result["delta"] = (result["commands"] if platforms.is_huawei(row.get("device_type"))
                           else generator.delta_commands(snap["raw_config"], result["config"]))
        if platforms.is_huawei(row.get("device_type")):
            result["warnings"].append(
                "در حالت Huawei، delta خودکار محاسبه/اعمال نمی‌شود؛ فهرست بالا فقط subset تولیدشده است.")
    else:
        result["diff"] = []
        result["delta"] = result["commands"]
        if snap:
            result["warnings"].append(
                "فروشندهٔ snapshot با دستگاه فعلی هم‌خوان نیست یا قابل تشخیص نیست؛ diff پنهان شد.")
    return result


@app.post("/api/devices/{device_id}/apply")
async def api_apply(device_id: int, request: Request) -> dict[str, Any]:
    """اعمال پیکربندی روی دستگاه (نیازمند تأیید صریح)."""
    user = guard(request, "operator", csrf=True)
    row = get_device(device_id)
    if platforms.is_huawei(row.get("device_type")):
        raise HTTPException(status_code=501,
                            detail="اعمال پیکربندی Huawei هنوز غیرفعال است؛ نسخه دقیق VRP و "
                                   "سخت‌افزار S5735/S5736 باید در محیط آزمایشگاهی تأیید شود.")
    data = await body_json(request)
    if data.get("confirm") is not True:
        raise HTTPException(status_code=400, detail="برای اعمال، تأیید صریح لازم است.")
    if READ_ONLY_MODE:
        raise HTTPException(status_code=403, detail="سامانه در حالت فقط-خواندن است.")

    sections = data.get("sections") or None
    mode = V.choice(data.get("mode", "delta"), "حالت اعمال", ["delta", "full"], "delta")
    save = bool(data.get("save", True))
    safety = V.integer(data.get("safety_reload", 0), "بازگشت ایمن", 0, 60, 0)

    intent = load_intent(device_id)
    result = generator.generate(intent, sections)
    if result["errors"]:
        first = result["errors"][0]
        raise HTTPException(status_code=400, detail=f"{first['field']}: {first['message']}")

    snap = latest_snapshot(device_id)
    if mode == "delta" and snap and snapshot_vendor(snap, row) != "cisco":
        raise HTTPException(
            status_code=400,
            detail="نسخهٔ مبنا Cisco نیست یا فروشنده‌اش نامشخص است؛ پیش از اعمال تفاضلی، "
                   "پیکربندی Cisco را بازخوانی و تأیید کنید.")
    commands = (generator.delta_commands(snap["raw_config"], result["config"])
                if (mode == "delta" and snap) else result["commands"])
    if not commands:
        return {"ok": True, "applied": 0, "message": "تفاوتی با پیکربندی فعلی یافت نشد."}

    blocked = dev.check_commands(commands)
    if blocked:
        raise HTTPException(status_code=400,
                            detail="دستورهای مسدودشده: " + "، ".join(blocked[:3]))

    password, secret = device_credentials(row)
    with dev.SwitchSession(row, password, secret) as sess:
        before = sess.running_config()
        validate_import_vendor(before, row)
        store_snapshot(device_id, before, "pre-apply", user["username"], "قبل از اعمال")
        outcome = sess.apply(commands, save=save, safety_reload_minutes=safety)
        after = sess.running_config()
    snap_id, parsed = store_snapshot(device_id, after, "post-apply", user["username"],
                                     "پس از اعمال")
    _, scan = record_scan(device_id, snap_id, parsed["facts"], user["username"])
    status = "failed" if outcome.get("errors") else "ok"
    db.execute("INSERT INTO changes(device_id, commands, output, mode, status, "
               "created_at, created_by) VALUES(?,?,?,?,?,?,?)",
               (device_id, "\n".join(commands), outcome.get("output", "")[:200000],
                "apply", status, db.now(), user["username"]))
    db.execute("UPDATE devices SET risk_score=?, last_sync=?, last_status='online' WHERE id=?",
               (scan["score"], db.now(), device_id))
    log(user, request, "اعمال پیکربندی روی دستگاه", row["name"],
        f"{len(commands)} دستور – نتیجه: {status}",
        "warning" if status == "failed" else "info")
    return {"ok": status == "ok", "applied": len(commands),
            "errors": outcome.get("errors", []), "saved": outcome.get("saved"),
            "output": outcome.get("output", "")[:20000], "scan": scan,
            "snapshot_id": snap_id}


@app.post("/api/devices/{device_id}/dry-run")
async def api_dry_run(device_id: int, request: Request) -> dict[str, Any]:
    user = guard(request, "viewer", csrf=True)
    row = get_device(device_id)
    data = await body_json(request)
    sections = data.get("sections") or None
    if sections is not None and not isinstance(sections, list):
        raise HTTPException(status_code=400, detail="فهرست بخش‌ها نامعتبر است.")
    intent = load_intent(device_id)
    result = generate_for_device(row, intent_for_role(intent, user), sections)
    snap = latest_snapshot(device_id)
    same_vendor = bool(snap and snapshot_vendor(snap, row) ==
                       platforms.vendor_for_device_type(row.get("device_type")))
    commands = (result["commands"] if platforms.is_huawei(row.get("device_type"))
                else generator.delta_commands(snap["raw_config"], result["config"])
                if same_vendor else result["commands"])
    if snap and not same_vendor:
        result["warnings"].append(
            "فروشندهٔ snapshot با دستگاه فعلی هم‌خوان نیست یا قابل تشخیص نیست؛ "
            "پیش‌نمایش از intent کامل ساخته شد و diff ساخته نشد.")
    db.execute("INSERT INTO changes(device_id, commands, output, mode, status, "
               "created_at, created_by) VALUES(?,?,?,?,?,?,?)",
               (device_id, "\n".join(commands), "", "dry-run", "ok",
                db.now(), user["username"]))
    log(user, request, "شبیه‌سازی اعمال", row["name"], f"{len(commands)} دستور")
    return {"ok": True, "commands": commands, "warnings": result["warnings"],
            "errors": result["errors"], "config": result["config"],
            "target_vendor": result.get("target_vendor",
                                         platforms.vendor_for_device_type(row.get("device_type"))),
            "target_version": result.get("target_version", ""),
            "safe_to_apply": result.get("safe_to_apply", True)}


# ================================================= پشتیبان‌گیری و بازگردانی
@app.get("/api/devices/{device_id}/snapshots")
def api_snapshots(device_id: int, request: Request) -> dict[str, Any]:
    guard(request)
    get_device(device_id)
    rows = db.query(
        "SELECT id, label, source, kind, pinned, note, checksum, created_at, "
        "created_by, parsed, substr(raw_config,1,65536) AS raw_sample, "
        "COALESCE(NULLIF(byte_size,0), length(raw_config)) AS size "
        "FROM snapshots WHERE device_id=? ORDER BY created_at DESC, id DESC LIMIT 200",
        (device_id,))
    items = db.rows_to_list(rows)
    for item in items:
        try:
            parsed = json.loads(item.pop("parsed") or "{}")
        except (json.JSONDecodeError, TypeError):
            parsed = {}
        facts = parsed.get("facts") if isinstance(parsed, dict) else {}
        detected = platforms.detect_vendor(item.pop("raw_sample", "") or "")
        fact_vendor = (facts or {}).get("vendor") if isinstance(facts, dict) else ""
        if detected == "mixed" or fact_vendor == "mixed":
            vendor = "unknown"
        elif detected in ("cisco", "huawei"):
            vendor = detected if fact_vendor in ("", "unknown", detected) else "unknown"
        elif fact_vendor in ("cisco", "huawei"):
            vendor = fact_vendor
        else:
            vendor = "unknown"
        item["source_vendor"] = vendor if vendor in ("cisco", "huawei") else "unknown"
        item["source_fa"] = backup.SOURCE_FA.get(item["source"], item["source"])
        item["kind_fa"] = backup.KIND_FA.get(item["kind"], item["kind"])
        item["checksum_short"] = (item.get("checksum") or "")[:12]
    restores = db.rows_to_list(db.query(
        "SELECT id, snapshot_id, rollback_id, mode, status, commands, created_at, "
        "created_by FROM restores WHERE device_id=? ORDER BY created_at DESC LIMIT 30",
        (device_id,)))
    return {
        "items": items,
        "restores": restores,
        "retention": db.get_setting("snapshot_retention", 50),
        "total_bytes": sum(i["size"] or 0 for i in items),
        "pinned_count": sum(1 for i in items if i["pinned"]),
    }


@app.post("/api/devices/{device_id}/backup")
async def api_backup_now(device_id: int, request: Request) -> dict[str, Any]:
    """پشتیبان‌گیری فوری از دستگاه (running-config و در صورت امکان startup-config)."""
    user = guard(request, "operator", csrf=True)
    row = get_device(device_id)
    if not row["host"]:
        raise HTTPException(status_code=400,
                            detail="این دستگاه آدرس شبکه ندارد؛ از بارگذاری دستی استفاده کنید.")
    data = await body_json(request)
    label = V.safe_text(data.get("label"), "برچسب", 120) or "پشتیبان دستی"
    include_startup = V.boolean(data.get("include_startup", True), True)

    password, secret = device_credentials(row)
    result = backup.take_backup(row, password, secret, user["username"],
                                label, include_startup)
    for snap in result["snapshots"]:
        if V.boolean(data.get("pinned"), False):
            db.execute("UPDATE snapshots SET pinned=1 WHERE id=?", (snap["id"],))
    removed = backup.enforce_retention(device_id, db.get_setting("snapshot_retention", 50))

    _, scan = record_scan(device_id, result["snapshots"][0]["id"],
                          result["parsed"]["facts"], user["username"])
    db.execute("UPDATE devices SET last_status='online', model=?, ios_version=?, "
               "serial=? WHERE id=?",
               (result["facts"].get("model", ""), result["facts"].get("version", ""),
                result["facts"].get("serial", ""), device_id))
    log(user, request, "پشتیبان‌گیری از دستگاه", row["name"],
        f"{len(result['snapshots'])} نسخه ذخیره شد؛ {removed} نسخه قدیمی پاک شد")
    return {"ok": True, "snapshots": result["snapshots"], "removed": removed,
            "scan": scan}


@app.get("/api/snapshots/{snapshot_id}")
def api_snapshot(snapshot_id: int, request: Request) -> dict[str, Any]:
    guard(request)
    out = get_snapshot(snapshot_id)
    try:
        out["parsed"] = json.loads(out["parsed"])
    except json.JSONDecodeError:
        out["parsed"] = {}
    out["integrity"] = backup.verify(out)
    out["source_fa"] = backup.SOURCE_FA.get(out["source"], out["source"])
    out["kind_fa"] = backup.KIND_FA.get(out["kind"], out["kind"])
    return out


@app.post("/api/snapshots/{snapshot_id}/convert")
async def api_snapshot_convert(snapshot_id: int, request: Request) -> dict[str, Any]:
    """پیش‌نمایش تبدیل snapshot بین Cisco و Huawei؛ هرگز خودکار اعمال نمی‌شود."""
    user = guard(request, "operator", csrf=True)
    snapshot = get_snapshot(snapshot_id)
    integrity = backup.verify(snapshot)
    if not integrity["ok"]:
        raise HTTPException(status_code=400, detail=integrity["message"])
    source_device = get_device(snapshot["device_id"])
    data = await body_json(request)
    target_type = V.choice(data.get("target_device_type"), "پلتفرم مقصد",
                           sorted(conversion.SUPPORTED_TARGETS))
    interface_map = data.get("interface_map") or {}
    if not isinstance(interface_map, dict):
        raise HTTPException(status_code=400,
                            detail="interface_map باید یک شیء JSON از نام مبدأ به مقصد باشد.")
    target_version = V.safe_text(data.get("target_version"), "نسخه مقصد", 80)
    result = conversion.convert_config(snapshot["raw_config"], target_type,
                                       interface_map, target_version)
    result.update({
        "snapshot_id": snapshot_id,
        "snapshot_checksum": snapshot.get("checksum", ""),
        "source_device": source_device["name"],
        "source_device_type": source_device.get("device_type", "cisco_ios"),
        "source_model": source_device.get("model", ""),
        "source_version": source_device.get("ios_version", ""),
        "integrity": integrity,
    })
    log(user, request, "پیش‌نمایش تبدیل پیکربندی", source_device["name"],
        f"snapshot #{snapshot_id} → {target_type} · {result.get('loss_count', 0)} مورد خارج از subset")
    return result


@app.post("/api/snapshots/{snapshot_id}/load")
def api_snapshot_load(snapshot_id: int, request: Request) -> dict[str, Any]:
    """بارگذاری یک نسخه قدیمی در ویزارد برای ویرایش مجدد."""
    user = guard(request, "operator", csrf=True)
    row = get_snapshot(snapshot_id)
    device = get_device(row["device_id"])
    if snapshot_vendor(row, device) != platforms.vendor_for_device_type(device.get("device_type")):
        raise HTTPException(status_code=400,
                            detail="این نسخه از فروشنده دیگری است؛ برای تبدیل بین‌فروشنده‌ای "
                                   "از پیش‌نمایش تبدیل استفاده کنید.")
    parsed = parser.parse_config(row["raw_config"])
    parsed["intent"]["meta"]["platform"] = platforms.get_platform(
        device.get("device_type")).intent_platform
    save_intent(row["device_id"], parsed["intent"], user["username"])
    log(user, request, "بارگذاری نسخه در ویزارد", str(row["device_id"]),
        f"نسخه #{snapshot_id}")
    return {"ok": True, "intent": parsed["intent"], "facts": parsed["facts"]}


@app.post("/api/snapshots/{snapshot_id}/restore/preview")
def api_restore_preview(snapshot_id: int, request: Request) -> dict[str, Any]:
    """پیش‌نمایش بازگردانی: چه دستورهایی ارسال می‌شود و چه ریسکی دارد."""
    guard(request, csrf=True)
    row = get_snapshot(snapshot_id)
    device = get_device(row["device_id"])
    if snapshot_vendor(row, device) != platforms.vendor_for_device_type(device.get("device_type")):
        raise HTTPException(status_code=400,
                            detail="بازگردانی خام بین Cisco و Huawei مسدود است؛ ابتدا "
                                   "پیش‌نمایش تبدیل و خروجی مقصد را بازبینی کنید.")
    preview = backup.restore_preview(row["raw_config"])
    current = latest_snapshot(row["device_id"])
    preview["integrity"] = backup.verify(row)
    preview["can_restore"] = (
        not platforms.is_huawei(device.get("device_type")) and preview["integrity"]["ok"])
    if platforms.is_huawei(device.get("device_type")):
        preview["warnings"].append(
            "Huawei VRP: بازگردانی خام تا تأیید نسخه، روش rollback و سخت‌افزار هدف "
            "غیرفعال است؛ این صفحه فقط پیش‌نمایش می‌دهد.")
    preview["diff"] = (generator.diff_configs(current["raw_config"], row["raw_config"])
                       if current and current["id"] != snapshot_id else [])
    preview["commands"] = preview["commands"][:2000]
    return preview


@app.post("/api/snapshots/{snapshot_id}/restore")
async def api_restore(snapshot_id: int, request: Request) -> dict[str, Any]:
    """بازگردانی یک نسخه پشتیبان روی دستگاه (نیازمند تأیید صریح)."""
    user = guard(request, "operator", csrf=True)
    row = get_snapshot(snapshot_id)
    device = get_device(row["device_id"])
    if snapshot_vendor(row, device) != platforms.vendor_for_device_type(device.get("device_type")):
        raise HTTPException(status_code=400,
                            detail="بازگردانی خام بین Cisco و Huawei مسدود است؛ از مسیر "
                                   "پیش‌نمایش تبدیل استفاده کنید.")
    if platforms.is_huawei(device.get("device_type")):
        raise HTTPException(status_code=501,
                            detail="بازگردانی خام Huawei تا تأیید نسخه VRP و مسیر rollback "
                                   "روی سخت‌افزار هدف غیرفعال است.")
    data = await body_json(request)

    if data.get("confirm") is not True:
        raise HTTPException(status_code=400, detail="برای بازگردانی، تأیید صریح لازم است.")
    if READ_ONLY_MODE:
        raise HTTPException(status_code=403, detail="سامانه در حالت فقط-خواندن است.")
    if not device["host"]:
        raise HTTPException(status_code=400, detail="این دستگاه آدرس شبکه ندارد.")

    mode = V.choice(data.get("mode", "merge"), "حالت بازگردانی",
                    ["merge", "replace"], "merge")
    safety = V.integer(data.get("safety_reload", 5), "شبکه ایمن", 0, 60, 5)
    save = V.boolean(data.get("save", True), True)

    password, secret = device_credentials(device)
    result = backup.restore(device, password, secret, row, user["username"],
                            mode=mode, safety_reload=safety, save=save)

    _, scan = record_scan(device["id"], result["post_snapshot_id"],
                          result["parsed"]["facts"], user["username"])
    log(user, request, "بازگردانی پیکربندی روی دستگاه", device["name"],
        f"نسخه #{snapshot_id} · حالت {mode} · {result['commands']} دستور · "
        f"نتیجه {'موفق' if result['ok'] else 'ناموفق'}",
        "warning" if not result["ok"] else "info")
    result["scan"] = scan
    result.pop("parsed", None)
    return result


@app.post("/api/snapshots/{snapshot_id}/pin")
async def api_snapshot_pin(snapshot_id: int, request: Request) -> dict[str, Any]:
    """سنجاق‌کردن نسخه تا در پاک‌سازی خودکار حذف نشود."""
    user = guard(request, "operator", csrf=True)
    row = get_snapshot(snapshot_id)
    data = await body_json(request)
    pinned = 1 if V.boolean(data.get("pinned", not row["pinned"]), True) else 0
    note = V.safe_text(data.get("note", row.get("note")), "یادداشت", 300)
    db.execute("UPDATE snapshots SET pinned=?, note=? WHERE id=?",
               (pinned, note, snapshot_id))
    log(user, request, "سنجاق نسخه پیکربندی" if pinned else "برداشتن سنجاق نسخه",
        str(snapshot_id))
    return {"ok": True, "pinned": bool(pinned)}


@app.get("/api/snapshots/{snapshot_id}/download")
def api_snapshot_download(snapshot_id: int, request: Request):
    guard(request)
    row = get_snapshot(snapshot_id)
    device = db.query_one("SELECT name FROM devices WHERE id=?", (row["device_id"],))
    name = _safe_hostname(device["name"] if device else "device", "device")
    # نام فایل باید ASCII باشد؛ ارقام شمسی در هدر HTTP (latin-1) خطای ۵۰۰ می‌دهد.
    stamp = time.strftime("%Y%m%d-%H%M%S", time.gmtime(row["created_at"] or 0))
    return PlainTextResponse(
        row["raw_config"], media_type="text/plain; charset=utf-8",
        headers={"Content-Disposition":
                 f'attachment; filename="{name}-{row["kind"]}-{stamp}-{snapshot_id}.cfg"'})


@app.delete("/api/snapshots/{snapshot_id}")
def api_snapshot_delete(snapshot_id: int, request: Request) -> dict[str, Any]:
    user = guard(request, "admin", csrf=True)
    row = get_snapshot(snapshot_id)
    if row["pinned"]:
        raise HTTPException(
            status_code=400,
            detail="این نسخه سنجاق‌شده است؛ ابتدا سنجاق آن را بردارید.")
    db.execute("DELETE FROM snapshots WHERE id=?", (snapshot_id,))
    log(user, request, "حذف نسخه پیکربندی", str(snapshot_id), severity="warning")
    return {"ok": True}


# ------------------------------------------------------ بسته‌های پشتیبان
@app.get("/api/devices/{device_id}/backup/export")
def api_backup_export_device(device_id: int, request: Request, intent: int = 1):
    """برون‌بری تمام نسخه‌های یک دستگاه در قالب یک بسته ZIP."""
    user = guard(request)
    row = get_device(device_id)
    snaps = db.rows_to_list(db.query(
        "SELECT * FROM snapshots WHERE device_id=? ORDER BY created_at, id", (device_id,)))
    if not snaps:
        raise HTTPException(status_code=404, detail="برای این دستگاه نسخه‌ای ذخیره نشده است.")
    intents = ({device_id: intent_for_role(load_intent(device_id), user)}
               if intent else None)
    data = backup.export_bundle([row], {device_id: snaps}, intents)
    log(user, request, "برون‌بری بسته پشتیبان", row["name"], f"{len(snaps)} نسخه")
    name = _safe_hostname(row["name"], "device")
    return Response(
        content=data, media_type="application/zip",
        headers={"Content-Disposition": f'attachment; filename="backup-{name}.zip"'})


@app.get("/api/backup/export-all")
def api_backup_export_all(request: Request, intent: int = 1):
    """برون‌بری پشتیبان کامل همه دستگاه‌ها (بدون اعتبارنامه‌ها)."""
    user = guard(request, "admin")
    devices = db.rows_to_list(db.query("SELECT * FROM devices ORDER BY id"))
    if not devices:
        raise HTTPException(status_code=404, detail="هیچ دستگاهی ثبت نشده است.")
    by_device: dict[int, list[dict[str, Any]]] = {}
    intents: dict[int, dict[str, Any]] = {}
    for device in devices:
        by_device[device["id"]] = db.rows_to_list(db.query(
            "SELECT * FROM snapshots WHERE device_id=? ORDER BY created_at, id",
            (device["id"],)))
        if intent:
            intents[device["id"]] = intent_for_role(load_intent(device["id"]), user)
    data = backup.export_bundle(devices, by_device, intents if intent else None)
    total = sum(len(v) for v in by_device.values())
    log(user, request, "برون‌بری پشتیبان کامل سامانه", "",
        f"{len(devices)} دستگاه · {total} نسخه", "warning")
    return Response(
        content=data, media_type="application/zip",
        headers={"Content-Disposition": 'attachment; filename="csm-backup-all.zip"'})


@app.post("/api/devices/{device_id}/backup/import")
async def api_backup_import(device_id: int, request: Request,
                            file: UploadFile) -> dict[str, Any]:
    """درون‌ریزی یک بسته ZIP پشتیبان برای دستگاه انتخاب‌شده."""
    user = guard(request, "operator", csrf=True)
    row = get_device(device_id)
    raw = await file.read(80 * 1024 * 1024)
    if not raw:
        raise HTTPException(status_code=400, detail="فایل خالی است.")
    result = backup.import_bundle(raw, device_id, user["username"],
                                  import_intent=False)
    backup.enforce_retention(device_id, db.get_setting("snapshot_retention", 50))
    log(user, request, "درون‌ریزی بسته پشتیبان", row["name"],
        f"{result['imported']} نسخه افزوده شد، {result['skipped']} تکراری، "
        f"{result['corrupted']} خراب")
    return {"ok": True, **result}


@app.post("/api/devices/{device_id}/snapshots/compare")
async def api_snapshot_compare(device_id: int, request: Request) -> dict[str, Any]:
    """مقایسه دو نسخه پشتیبان با یکدیگر."""
    guard(request, csrf=True)
    get_device(device_id)
    data = await body_json(request)
    left = get_snapshot(V.integer(data.get("left"), "نسخه مبدأ", 1, 10**9))
    right = get_snapshot(V.integer(data.get("right"), "نسخه مقصد", 1, 10**9))
    diff = generator.diff_configs(left["raw_config"], right["raw_config"])
    changed = [d for d in diff if d["type"] != "same"]
    return {
        "left": {"id": left["id"], "label": left["label"], "kind": left["kind"],
                 "created_at": left["created_at"],
                 "lines": len(left["raw_config"].splitlines())},
        "right": {"id": right["id"], "label": right["label"], "kind": right["kind"],
                  "created_at": right["created_at"],
                  "lines": len(right["raw_config"].splitlines())},
        "identical": not changed,
        "added": sum(1 for d in changed if d["type"] == "added"),
        "removed": sum(1 for d in changed if d["type"] == "removed"),
        "diff": changed[:1500],
    }


@app.post("/api/devices/{device_id}/diff")
async def api_diff(device_id: int, request: Request) -> dict[str, Any]:
    user = guard(request, csrf=True)
    row = get_device(device_id)
    data = await body_json(request)

    def _as_id(value: Any) -> int | None:
        if value in (None, ""):
            return None
        try:
            return int(value)
        except (TypeError, ValueError):
            raise HTTPException(status_code=400, detail="شناسه نسخه نامعتبر است.")

    left_id = _as_id(data.get("left"))
    right_id = _as_id(data.get("right"))
    left = (db.query_one("SELECT raw_config FROM snapshots WHERE id=?", (left_id,))
            if left_id else None)
    if right_id:
        right_row = db.query_one("SELECT raw_config FROM snapshots WHERE id=?",
                                 (right_id,))
        right = right_row["raw_config"] if right_row else ""
    else:
        right = generate_for_device(row, intent_for_role(load_intent(device_id), user))["config"]
    return {"diff": generator.diff_configs(left["raw_config"] if left else "", right)}


# =============================================================== اسکن امنیتی
@app.post("/api/devices/{device_id}/scan")
async def api_scan(device_id: int, request: Request) -> dict[str, Any]:
    user = guard(request, "viewer", csrf=True)
    row = get_device(device_id)
    if platforms.is_huawei(row.get("device_type")):
        raise HTTPException(
            status_code=501,
            detail="اسکن امنیتی Huawei در دسترس نیست؛ قواعد فعلی CIS فقط برای Cisco IOS هستند.")
    data = await body_json(request)
    source = V.choice(data.get("source", "latest"), "منبع اسکن",
                      ["latest", "live", "intent"], "latest")

    if source == "live":
        with dev.SwitchSession(row, *device_credentials(row)) as sess:
            raw = sess.running_config()
        validate_import_vendor(raw, row)
        snap_id, parsed = store_snapshot(device_id, raw, "ssh", user["username"], "اسکن زنده")
    elif source == "intent":
        config = generate_for_device(row, load_intent(device_id))["config"]
        parsed = parser.parse_config(config)
        snap_id = None
    else:
        snap = latest_snapshot(device_id)
        if not snap:
            raise HTTPException(status_code=400,
                                detail="هیچ نسخه‌ای از پیکربندی موجود نیست؛ ابتدا بازخوانی کنید.")
        validate_import_vendor(snap["raw_config"], row)
        parsed = parser.parse_config(snap["raw_config"])
        snap_id = snap["id"]

    scan_id, scan = record_scan(device_id, snap_id, parsed["facts"], user["username"])
    log(user, request, "اجرای اسکن امنیتی", row["name"],
        f"امتیاز {scan['score']} / رتبه {scan['grade']} / {scan['total']} یافته")
    return {"ok": True, "scan_id": scan_id, **scan}


@app.get("/api/devices/{device_id}/scans")
def api_scans(device_id: int, request: Request) -> dict[str, Any]:
    guard(request)
    device = get_device(device_id)
    if platforms.is_huawei(device.get("device_type")):
        return {"items": [], "supported": False,
                "message": "قواعد اسکن موجود برای Huawei VRP معتبر نیستند؛ هیچ رتبه‌ای نمایش داده نمی‌شود."}
    rows = db.query("SELECT id, snapshot_id, score, grade, counts, created_at, created_by FROM scans "
                    "WHERE device_id=? ORDER BY created_at DESC LIMIT 60", (device_id,))
    items = []
    for r in rows:
        if not scan_is_cisco(r, device):
            continue
        item = dict(r)
        item.pop("snapshot_id", None)
        try:
            item["counts"] = json.loads(item["counts"])
        except json.JSONDecodeError:
            item["counts"] = {}
        items.append(item)
    return {"items": items}


@app.get("/api/scans/{scan_id}")
def api_scan_detail(scan_id: int, request: Request) -> dict[str, Any]:
    guard(request)
    row = db.query_one("SELECT * FROM scans WHERE id=?", (scan_id,))
    if not row:
        raise HTTPException(status_code=404, detail="اسکن یافت نشد.")
    device = get_device(row["device_id"])
    if not scan_is_cisco(row, device):
        raise HTTPException(status_code=409,
                            detail="این نتیجه اسکن Cisco برای پلتفرم/نسخه مبدأ معتبر نیست.")
    out = dict(row)
    out["findings"] = json.loads(out["findings"])
    out["counts"] = json.loads(out["counts"])
    return out


@app.post("/api/scans/{scan_id}/remediation")
async def api_remediation(scan_id: int, request: Request) -> dict[str, Any]:
    guard(request, "viewer", csrf=True)
    row = db.query_one("SELECT * FROM scans WHERE id=?", (scan_id,))
    if not row:
        raise HTTPException(status_code=404, detail="اسکن یافت نشد.")
    device = get_device(row["device_id"])
    if not scan_is_cisco(row, device):
        status = 501 if platforms.is_huawei(device.get("device_type")) else 409
        raise HTTPException(status_code=status,
                            detail="قواعد CIS Cisco برای این دستگاه/پیکربندی معتبر نیستند؛ "
                                   "اسکریپت اصلاح تولید نمی‌شود.")
    data = await body_json(request)
    only = data.get("rule_ids") if isinstance(data.get("rule_ids"), list) else None
    findings = json.loads(row["findings"])
    script = audit_engine.remediation_script(findings, only)
    return {"ok": True, "commands": script, "text": "\n".join(script)}


# ================================================================== گزارش‌ها
@app.get("/api/devices/{device_id}/report/{kind}")
def api_report(device_id: int, kind: str, request: Request,
               format: str = "html", source: str = "device"):
    """source=device → آخرین نسخه خوانده‌شده از دستگاه، source=intent → پیکربندی در حال ویرایش."""
    user = guard(request)
    row = get_device(device_id)
    if platforms.is_huawei(row.get("device_type")) and kind in ("security", "compliance"):
        raise HTTPException(
            status_code=501,
            detail="گزارش CIS امنیتی/انطباق برای Huawei VRP ارائه نمی‌شود؛ قواعد فعلی Ciscoمحورند.")
    intent = intent_for_role(load_intent(device_id), user)
    snap = latest_snapshot(device_id)
    facts = {}
    if snap and source != "intent":
        try:
            facts = json.loads(snap["parsed"]).get("facts", {})
        except json.JSONDecodeError:
            facts = {}

    scan_row = db.query_one("SELECT * FROM scans WHERE device_id=? "
                            "ORDER BY created_at DESC LIMIT 1", (device_id,))
    if (kind in ("security", "compliance") and source != "intent" and snap
            and snapshot_vendor(snap, row) != "cisco"):
        raise HTTPException(status_code=409,
                            detail="snapshot اخیر Cisco نیست یا فروشنده‌اش نامشخص است؛ "
                                   "گزارش CIS ساخته نمی‌شود.")
    if (kind in ("security", "compliance") and scan_row
            and not scan_is_cisco(scan_row, row)):
        raise HTTPException(status_code=409,
                            detail="نتیجه اسکن اخیر به snapshot Cisco معتبر تعلق ندارد.")
    scan = {}
    if scan_row:
        scan = {"score": scan_row["score"], "grade": scan_row["grade"],
                "counts": json.loads(scan_row["counts"]),
                "findings": json.loads(scan_row["findings"])}
        scan["total"] = len(scan["findings"])
        scan["checks_run"] = len(audit_engine.RULES)
        scan["passed"] = scan["checks_run"] - scan["total"]
        by_cat: dict[str, int] = {}
        for f in scan["findings"]:
            by_cat[f["category_fa"]] = by_cat.get(f["category_fa"], 0) + 1
        scan["by_category"] = by_cat

    ports = [p for p in facts.get("interfaces", [])
             if not p["name"].startswith(("Vlan", "Loopback", "Null", "Tunnel"))] or [
        {"name": p["name"], "short": V.short_interface(p["name"]),
         "description": p.get("description", ""),
         "mode": ("trunk" if p.get("role") in ("trunk", "uplink", "access-ap")
                  else "routed" if p.get("role") == "routed" else "access"),
         "access_vlan": p.get("access_vlan"), "voice_vlan": p.get("voice_vlan"),
         "shutdown": not p.get("enabled", True) or p.get("role") == "unused",
         "port_security": p.get("port_security"), "bpduguard": p.get("bpduguard"),
         "dhcp_snoop_trust": p.get("dhcp_snoop_trust"),
         "ip_source_guard": p.get("ip_source_guard"), "dot1x": p.get("dot1x"),
         "ps_maximum": p.get("ps_maximum")}
        for p in intent["interfaces"]["list"]]

    def _changes_payload() -> tuple[list[dict], list[dict]]:
        return (
            db.rows_to_list(db.query(
                "SELECT * FROM changes WHERE device_id=? "
                "ORDER BY created_at DESC LIMIT 100", (device_id,))),
            db.rows_to_list(db.query(
                "SELECT * FROM audit_log WHERE target=? "
                "ORDER BY ts DESC LIMIT 120", (row["name"],))))

    builders = {
        "security": lambda: reports.security_report_html(row, scan or {"findings": [], "counts": {}}),
        "ports": lambda: reports.ports_report_html(row, ports),
        "vlans": lambda: reports.vlan_report_html(row, intent),
        "compliance": lambda: reports.compliance_report_html(row, scan or {"findings": []}),
        "changes": lambda: reports.changes_report_html(row, *_changes_payload()),
    }
    if kind not in builders:
        raise HTTPException(status_code=404, detail="نوع گزارش نامعتبر است.")

    if format == "xlsx":
        if kind == "ports":
            sheets = [("پورت‌ها", reports.PORTS_XLSX_COLS,
                       reports.ports_report_rows(ports))]
        elif kind in ("security", "compliance"):
            sheets = [("یافته‌ها", reports.FINDINGS_XLSX_COLS,
                       reports.findings_report_rows(scan.get("findings", [])))]
        elif kind == "vlans":
            sheets = [("VLANها", reports.VLANS_XLSX_COLS,
                       reports.vlan_report_rows(intent))]
        else:  # changes — دو برگه: تغییرات پیکربندی + رویدادهای حسابرسی
            chg, aud = _changes_payload()
            sheets = [("تغییرات", reports.CHANGES_XLSX_COLS,
                       reports.changes_report_rows(chg)),
                      ("حسابرسی", reports.AUDIT_XLSX_COLS,
                       reports.audit_report_rows(aud))]
        content = reports.xlsx_bytes(f"گزارش {kind}", sheets)
        stamp = time.strftime("%Y%m%d-%H%M%S", time.gmtime())
        return Response(content, media_type=reports.XLSX_MEDIA,
                        headers={"Content-Disposition":
                                 f'attachment; filename="report-{kind}-'
                                 f'{device_id}-{stamp}.xlsx"'})
    if format == "csv":
        if kind == "ports":
            content = reports.ports_csv(ports)
        elif kind in ("security", "compliance"):
            content = reports.findings_csv(scan.get("findings", []))
        else:
            raise HTTPException(status_code=400, detail="خروجی CSV برای این گزارش موجود نیست.")
        return PlainTextResponse(content, media_type="text/csv; charset=utf-8",
                                 headers={"Content-Disposition":
                                          f'attachment; filename="{kind}-{device_id}.csv"'})
    if format == "json":
        payload = {"device": public_device(row), "kind": kind,
                   "scan": scan, "ports": ports, "intent": intent}
        return PlainTextResponse(reports.json_export(payload),
                                 media_type="application/json; charset=utf-8")

    return HTMLResponse(builders[kind]())


@app.get("/api/devices/{device_id}/export")
def api_export_config(device_id: int, request: Request):
    user = guard(request)
    row = get_device(device_id)
    config = generate_for_device(row, intent_for_role(load_intent(device_id), user))["config"]
    return PlainTextResponse(
        config, media_type="text/plain; charset=utf-8",
        headers={"Content-Disposition": f'attachment; filename="switch-{device_id}.cfg"'})


# ================================================================= داشبورد
@app.get("/api/dashboard")
def api_dashboard(request: Request) -> dict[str, Any]:
    guard(request)
    devices = db.rows_to_list(db.query("SELECT * FROM devices"))
    latest_snapshots = {
        row["device_id"]: row for row in db.rows_to_list(db.query(
            "SELECT s.device_id, s.id AS snapshot_id, "
            "substr(s.raw_config,1,65536) AS raw_config, s.parsed "
            "FROM snapshots s JOIN ("
            "SELECT id, ROW_NUMBER() OVER (PARTITION BY device_id ORDER BY "
            "CASE WHEN kind='running' THEN 0 ELSE 1 END, created_at DESC, id DESC) AS rn "
            "FROM snapshots) latest ON latest.id=s.id WHERE latest.rn=1"))
    }
    latest_scans = {
        row["device_id"]: row for row in db.rows_to_list(db.query(
            "SELECT s.device_id, s.snapshot_id, s.counts, "
            "substr(p.raw_config,1,65536) AS raw_config, p.parsed "
            "FROM scans s JOIN ("
            "SELECT id, ROW_NUMBER() OVER (PARTITION BY device_id "
            "ORDER BY created_at DESC, id DESC) AS rn FROM scans) latest "
            "ON latest.id=s.id LEFT JOIN snapshots p ON p.id=s.snapshot_id "
            "WHERE latest.rn=1"))
    }
    snapshot_vendor_cache: dict[int, str] = {}

    def cached_snapshot_vendor(snapshot_id: int, snapshot: dict[str, Any],
                              device: dict[str, Any]) -> str:
        if snapshot_id not in snapshot_vendor_cache:
            snapshot_vendor_cache[snapshot_id] = snapshot_vendor(snapshot, device)
        return snapshot_vendor_cache[snapshot_id]

    vlan_rows_by_device: dict[int, list[dict[str, Any]]] = {}
    for row in db.query("SELECT device_id, payload FROM intents"):
        try:
            payload = json.loads(row["payload"])
        except json.JSONDecodeError:
            continue
        vlan_section = payload.get("vlans", {}) if isinstance(payload, dict) else {}
        vlan_rows = vlan_section.get("list", []) if isinstance(vlan_section, dict) else []
        vlan_rows_by_device[row["device_id"]] = (
            vlan_rows if isinstance(vlan_rows, list) else [])
    link_map: dict[int, dict[str, int]] = {
        row["device_id"]: {"total": row["total"] or 0, "up": row["up"] or 0}
        for row in db.query(
            "SELECT device_id, COUNT(*) AS total, SUM(state='up') AS up "
            "FROM link_state GROUP BY device_id")
    }

    scored = []
    for device in devices:
        if (not platforms.is_cisco(device.get("device_type"))
                or device.get("risk_score") is None or device["risk_score"] < 0):
            continue
        latest = latest_snapshots.get(device["id"])
        if (latest and cached_snapshot_vendor(
                latest["snapshot_id"], latest, device) != "cisco"):
            continue
        scored.append(device)
    avg = round(sum(d["risk_score"] for d in scored) / len(scored)) if scored else None

    severity_totals = {"critical": 0, "high": 0, "medium": 0, "low": 0, "info": 0}
    for device in devices:
        if not platforms.is_cisco(device.get("device_type")):
            continue
        scan = latest_scans.get(device["id"])
        if not scan:
            continue
        if scan["snapshot_id"]:
            source = {"raw_config": scan["raw_config"] or "", "parsed": scan["parsed"] or "{}"}
            if cached_snapshot_vendor(scan["snapshot_id"], source, device) != "cisco":
                continue
        try:
            for key, value in json.loads(scan["counts"]).items():
                severity_totals[key] = severity_totals.get(key, 0) + value
        except json.JSONDecodeError:
            pass

    # VLANهای هر دستگاه از روی مدل نیت؛ payload کامل برای این نما لازم نیست.
    vlan_map: dict[int, list[dict[str, Any]]] = {}
    for device in devices:
        vlan_map[device["id"]] = [
            {"id": vlan.get("id"), "name": vlan.get("name", ""),
             "type": vlan.get("type", "data")}
            for vlan in vlan_rows_by_device.get(device["id"], [])
            if isinstance(vlan, dict) and vlan.get("id")
        ]

    recent_changes = db.rows_to_list(db.query(
        "SELECT c.id, c.mode, c.status, c.created_at, c.created_by, d.name AS device "
        "FROM changes c LEFT JOIN devices d ON d.id=c.device_id "
        "ORDER BY c.created_at DESC LIMIT 12"))
    recent_audit = db.rows_to_list(db.query(
        "SELECT * FROM audit_log ORDER BY ts DESC LIMIT 15"))
    # Only explicit Cisco registry entries are eligible; Huawei/unknown rows
    # must never leak legacy Cisco scores into the dashboard trend.
    trend: list[dict[str, Any]] = []
    trend_cursor: tuple[int, int] | None = None
    while len(trend) < 30:
        cursor_time = trend_cursor[0] if trend_cursor else None
        cursor_id = trend_cursor[1] if trend_cursor else None
        trend_rows = db.rows_to_list(db.query(
            "SELECT s.created_at, s.score, s.snapshot_id, s.id, "
            "substr(p.raw_config,1,65536) AS raw_config, p.parsed "
            "FROM scans s JOIN devices d ON d.id=s.device_id "
            "LEFT JOIN snapshots p ON p.id=s.snapshot_id "
            "WHERE d.device_type IN ('cisco_ios','cisco_xe','cisco_nxos','cisco_s300') "
            "AND (? IS NULL OR s.created_at < ? "
            "OR (s.created_at = ? AND s.id < ?)) "
            "ORDER BY s.created_at DESC, s.id DESC LIMIT 30",
            (cursor_time, cursor_time, cursor_time, cursor_id)))
        if not trend_rows:
            break
        for scan in trend_rows:
            if scan["snapshot_id"] and cached_snapshot_vendor(
                    scan["snapshot_id"],
                    {"raw_config": scan["raw_config"] or "", "parsed": scan["parsed"] or "{}"},
                    {"device_type": "cisco_ios"}) != "cisco":
                continue
            trend.append({"created_at": scan["created_at"], "score": scan["score"]})
            if len(trend) == 30:
                break
        last = trend_rows[-1]
        trend_cursor = (last["created_at"], last["id"])

    enriched = []
    for d in devices:
        item = public_device(d)
        item["vlans"] = vlan_map.get(d["id"], [])
        item["links"] = link_map.get(d["id"], {"total": 0, "up": 0})
        enriched.append(item)

    all_vlans: dict[int, dict[str, Any]] = {}
    for vlans in vlan_map.values():
        for v in vlans:
            slot = all_vlans.setdefault(v["id"], {"id": v["id"], "name": v["name"],
                                                  "devices": 0})
            slot["devices"] += 1

    return {
        "devices_total": len(devices),
        "devices_online": sum(1 for d in devices if d.get("last_status") == "online"),
        "avg_score": avg,
        "severity_totals": severity_totals,
        "devices": enriched,
        "vlan_matrix": sorted(all_vlans.values(), key=lambda x: x["id"]),
        "recent_changes": recent_changes,
        "recent_audit": recent_audit,
        "trend": list(reversed(trend)),
        "snapshots_total": (db.query_one("SELECT COUNT(*) c FROM snapshots") or {"c": 0})["c"],
        "rules_count": len(audit_engine.RULES),
    }


@app.get("/api/audit")
def api_audit(request: Request, limit: int = 200, q: str = "") -> dict[str, Any]:
    guard(request)
    limit = max(1, min(limit, 1000))
    if q:
        pattern = f"%{q[:60]}%"
        rows = db.query("SELECT * FROM audit_log WHERE action LIKE ? OR username LIKE ? "
                        "OR target LIKE ? ORDER BY ts DESC LIMIT ?",
                        (pattern, pattern, pattern, limit))
    else:
        rows = db.query("SELECT * FROM audit_log ORDER BY ts DESC LIMIT ?", (limit,))
    return {"items": db.rows_to_list(rows)}


@app.get("/api/login-history")
def api_login_history(request: Request, limit: int = 200,
                      username: str = "") -> dict[str, Any]:
    """سابقه ورود موفق و ناموفق به‌همراه آدرس IP، MAC و عامل کاربری."""
    user = guard(request)
    target = V.name(username, "نام کاربری", allow_empty=True)
    # کاربر غیرمدیر فقط سابقه خودش را می‌بیند
    if user["role"] != "admin":
        target = user["username"]
    items = auth.login_history(max(1, min(limit, 1000)), target)
    total = len(items)
    failed = sum(1 for i in items if not i["ok"])
    return {
        "items": items,
        "total": total,
        "failed": failed,
        "succeeded": total - failed,
        "unique_ips": len({i["ip"] for i in items if i["ip"]}),
        "scope": "self" if user["role"] != "admin" else "all",
        "mac_note": ("آدرس MAC تنها زمانی ثبت می‌شود که کاربر در همان شبکه محلی "
                     "سرور باشد؛ در صورت عبور از مسیریاب یا پراکسی قابل دریافت نیست."),
    }


# ==================================================== نقش دستگاه روی پورت
@app.get("/api/port-roles")
def api_port_roles(request: Request) -> dict[str, Any]:
    guard(request)
    intents = []
    for row in db.query("SELECT device_id FROM intents"):
        intents.append(load_intent(row["device_id"]))
    usage = portroles.usage_counts(intents)
    items = portroles.list_roles()
    for item in items:
        item["usage"] = usage.get(item["key"], 0)
    return {"items": items}


@app.post("/api/port-roles")
async def api_port_role_create(request: Request) -> dict[str, Any]:
    user = guard(request, "admin", csrf=True)
    data = await body_json(request)
    new_id = portroles.create(data, user["username"])
    log(user, request, "افزودن نقش دستگاه", str(data.get("key")),
        V.safe_text(data.get("title"), "عنوان", 60))
    return {"ok": True, "id": new_id}


@app.put("/api/port-roles/{key}")
async def api_port_role_update(key: str, request: Request) -> dict[str, Any]:
    user = guard(request, "admin", csrf=True)
    data = await body_json(request)
    portroles.update(V.name(key, "شناسه نقش"), data)
    log(user, request, "ویرایش نقش دستگاه", key)
    return {"ok": True}


@app.delete("/api/port-roles/{key}")
def api_port_role_delete(key: str, request: Request) -> dict[str, Any]:
    user = guard(request, "admin", csrf=True)
    safe_key = V.name(key, "شناسه نقش")
    portroles.delete(safe_key)
    # پاک‌سازی ارجاع‌ها در پیکربندی دستگاه‌ها
    cleaned = 0
    for row in db.query("SELECT device_id FROM intents"):
        intent = load_intent(row["device_id"])
        touched = False
        for port in intent["interfaces"].get("list", []):
            if port.get("device_role") == safe_key:
                port["device_role"] = ""
                touched = True
        if touched:
            save_intent(row["device_id"], intent, user["username"],
                        ["interfaces"], track=False)
            cleaned += 1
    log(user, request, "حذف نقش دستگاه", safe_key,
        f"ارجاع در {cleaned} دستگاه پاک شد", "warning")
    return {"ok": True, "cleaned_devices": cleaned}


# ============================================ سابقه لینک و دستگاه‌های متصل
@app.post("/api/devices/{device_id}/telemetry/collect")
async def api_telemetry_collect(device_id: int, request: Request) -> dict[str, Any]:
    """خواندن وضعیت پورت‌ها از دستگاه و ثبت تغییرات لینک."""
    user = guard(request, "operator", csrf=True)
    row = get_device(device_id)
    if not row["host"]:
        raise HTTPException(status_code=400, detail="این دستگاه آدرس شبکه ندارد.")
    data = await body_json(request)
    resolve = V.boolean(data.get("resolve_dns"), False)
    password, secret = device_credentials(row)
    result = telemetry.collect(row, password, secret, resolve)
    db.execute("UPDATE devices SET last_status='online', last_sync=? WHERE id=?",
               (db.now(), device_id))
    log(user, request, "پایش وضعیت لینک‌ها", row["name"],
        f"{result['ports']} پورت · {result['up']} فعال · {result['events']} تغییر")
    return {"ok": True, **result}


@app.get("/api/devices/{device_id}/telemetry")
def api_telemetry(device_id: int, request: Request,
                  interface: str = "", limit: int = 300) -> dict[str, Any]:
    guard(request)
    get_device(device_id)
    iface = V.interface_name(interface) if interface else ""
    limit = max(1, min(limit, 2000))
    return {
        "summary": telemetry.port_summary(device_id),
        "events": telemetry.port_history(device_id, iface or None, limit),
        "endpoints": telemetry.endpoint_list(device_id),
    }


@app.get("/api/devices/{device_id}/telemetry/export")
def api_telemetry_export(device_id: int, request: Request):
    """خروجی CSV از سابقه لینک‌ها و دستگاه‌های متصل."""
    guard(request)
    row = get_device(device_id)
    content = reports.link_history_csv(telemetry.port_history(device_id, None, 5000))
    name = _safe_hostname(row["name"], "device")
    return PlainTextResponse(
        content, media_type="text/csv; charset=utf-8",
        headers={"Content-Disposition": f'attachment; filename="links-{name}.csv"'})


@app.get("/api/devices/{device_id}/telemetry/traffic-interfaces")
def api_traffic_interfaces(device_id: int, request: Request) -> dict[str, Any]:
    guard(request)
    get_device(device_id)
    return {"items": telemetry.traffic_interfaces(device_id)}


@app.get("/api/devices/{device_id}/telemetry/traffic")
def api_traffic_history(device_id: int, request: Request, interface: str,
                        hours: int = 24) -> dict[str, Any]:
    guard(request)
    get_device(device_id)
    iface = V.interface_name(interface)
    hours = max(1, min(hours, 24 * 30))
    since = db.now() - hours * 3600
    return {"interface": iface, "hours": hours,
            "points": telemetry.traffic_history(device_id, iface, since)}


@app.get("/api/devices/{device_id}/health")
def api_device_health(device_id: int, request: Request, hours: int = 24) -> dict[str, Any]:
    """آخرین و سابقه سلامت سخت‌افزار (CPU، حافظه، دما) یک دستگاه."""
    guard(request)
    get_device(device_id)
    hours = max(1, min(hours, 24 * 30))
    since = db.now() - hours * 3600
    return {"hours": hours, "latest": telemetry.latest_health(device_id),
            "history": telemetry.health_history(device_id, since)}


@app.get("/api/devices/{device_id}/transceivers")
def api_device_transceivers(device_id: int, request: Request) -> dict[str, Any]:
    """آخرین وضعیت DOM فرستنده‌گیرنده‌های نوری (SFP) یک دستگاه."""
    guard(request)
    get_device(device_id)
    return {"items": telemetry.transceiver_list(device_id)}


@app.get("/api/telemetry/schedule")
def api_telemetry_schedule(request: Request) -> dict[str, Any]:
    guard(request)
    return scheduler.telemetry_status()


@app.post("/api/telemetry/run-now")
def api_telemetry_run_now(request: Request) -> dict[str, Any]:
    """اجرای فوری یک دور پایش تله‌متری (ترافیک و توپولوژی) از همه دستگاه‌ها."""
    user = guard(request, "operator", csrf=True)
    result = scheduler.run_telemetry_once()
    log(user, request, "اجرای دستی پایش گروهی", "", result["summary"])
    return {"ok": True, **result}


# ============================================================ نقشه توپولوژی
@app.get("/api/topology")
def api_topology(request: Request) -> dict[str, Any]:
    guard(request)
    devices = db.rows_to_list(db.query(
        "SELECT id, name, host, last_status, risk_score FROM devices "
        "ORDER BY name COLLATE NOCASE"))
    links = db.rows_to_list(db.query("SELECT * FROM topology_links"))

    nodes = [{"id": f"dev-{d['id']}", "label": d["name"], "type": "managed",
             "device_id": d["id"], "status": d["last_status"],
             "risk_score": d["risk_score"]} for d in devices]
    by_device_pair: dict[tuple, dict] = {}
    external_nodes: dict[str, dict[str, Any]] = {}
    edges = []
    for link in links:
        if link["neighbor_device_id"]:
            pair = tuple(sorted([link["device_id"], link["neighbor_device_id"]]))
            edge = by_device_pair.setdefault(pair, {
                "source": f"dev-{pair[0]}", "target": f"dev-{pair[1]}",
                "source_if": "", "target_if": ""})
            if link["device_id"] == pair[0]:
                edge["source_if"] = link["local_interface"]
            else:
                edge["target_if"] = link["local_interface"]
        else:
            ext_key = link["neighbor_ip"] or link["neighbor_name"]
            if not ext_key:
                continue
            node_id = f"ext-{ext_key}"
            if node_id not in external_nodes:
                external_nodes[node_id] = {
                    "id": node_id, "label": link["neighbor_name"] or link["neighbor_ip"],
                    "type": "external", "platform": link["neighbor_platform"]}
            edges.append({"source": f"dev-{link['device_id']}", "target": node_id,
                          "source_if": link["local_interface"],
                          "target_if": link["neighbor_interface"]})
    edges.extend(by_device_pair.values())
    nodes.extend(external_nodes.values())
    return {"nodes": nodes, "edges": edges}


# ============================================================ گزارش‌های مدیریتی
def _intent_port_roles() -> dict[int, dict[str, str]]:
    """نقش (role) هر پورت در نیت هر دستگاه، برای گزارش‌ها و بررسی‌های لینک."""
    out: dict[int, dict[str, str]] = {}
    for row in db.query("SELECT device_id, payload FROM intents"):
        try:
            intent = json.loads(row["payload"])
        except (json.JSONDecodeError, TypeError):
            continue
        out[row["device_id"]] = {
            p.get("name"): p.get("role", "")
            for p in (intent.get("interfaces", {}) or {}).get("list", []) or []
            if p.get("name")}
    return out


def _trunk_compliance_report() -> dict[str, Any]:
    """دادهٔ گزارش انطباق پورت‌های متصل بین سوئیچ‌ها با نقش trunk/uplink."""
    compliance = _trunk_compliance()
    devices = db.rows_to_list(
        db.query("SELECT id, name FROM devices ORDER BY name COLLATE NOCASE"))
    items = []
    for d in devices:
        c = compliance.get(d["id"])
        if not c:
            continue
        items.append({"device_id": d["id"], "device_name": d["name"],
                      "trunk_ok": c["trunk_ok"], "non_compliant": c["non_compliant"]})
    items.sort(key=lambda x: (x["trunk_ok"], x["device_name"]))
    return {"total": len(items),
            "non_compliant_count": sum(1 for i in items if not i["trunk_ok"]),
            "items": items}


def _firmware_report() -> dict[str, Any]:
    """دادهٔ گزارش موجودی نسخه IOS/firmware و یکسانی با نسخه مرجع."""
    rows = db.rows_to_list(db.query(
        "SELECT id, name, ios_version FROM devices WHERE host != '' "
        "ORDER BY name COLLATE NOCASE"))
    groups: dict[str, list[dict]] = {}
    for r in rows:
        version = r["ios_version"] or "نامشخص"
        groups.setdefault(version, []).append({"device_id": r["id"], "device_name": r["name"]})
    reference = db.get_setting("ios_reference_version", "")
    items = [{"version": v, "count": len(devs), "devices": devs,
             "is_reference": bool(reference) and v == reference}
            for v, devs in groups.items()]
    items.sort(key=lambda x: -x["count"])
    return {"reference_version": reference, "distinct_versions": len(items), "items": items}


def _hardware_health_report() -> dict[str, Any]:
    """دادهٔ گزارش آخرین وضعیت CPU، حافظه و دمای همه دستگاه‌ها."""
    devices = db.rows_to_list(
        db.query("SELECT id, name FROM devices ORDER BY name COLLATE NOCASE"))
    items = []
    for d in devices:
        health = telemetry.latest_health(d["id"])
        if not health:
            continue
        items.append({"device_id": d["id"], "device_name": d["name"],
                      "cpu_5m": health["cpu_5m"], "mem_used_pct": health["mem_used_pct"],
                      "temp_celsius": health["temp_celsius"], "ts": health["ts"]})
    items.sort(key=lambda x: -x["cpu_5m"])
    return {"items": items}


def _sfp_report() -> dict[str, Any]:
    """دادهٔ گزارش وضعیت فرستنده‌گیرنده‌های نوری (SFP) با آستانه‌های هشدار."""
    rx_threshold = alerts.effective_params("sfp_rx_power_low").get("threshold_dbm", -15)
    temp_threshold = alerts.effective_params("sfp_overheating").get("threshold_c", 70)
    rows = db.rows_to_list(db.query(
        "SELECT ts.device_id, ts.interface, ts.temp_c, ts.voltage, ts.current_ma, "
        "ts.tx_dbm, ts.rx_dbm, ts.updated_at, d.name AS device_name "
        "FROM transceiver_state ts JOIN devices d ON d.id = ts.device_id "
        "ORDER BY d.name COLLATE NOCASE, ts.interface"))
    items = []
    for r in rows:
        issues = []
        if r["rx_dbm"] is not None and r["rx_dbm"] < rx_threshold:
            issues.append("توان دریافتی پایین")
        if r["temp_c"] is not None and r["temp_c"] > temp_threshold:
            issues.append("دمای بالا")
        items.append({**r, "healthy": not issues, "issues": issues})
    return {"total": len(items),
            "warning_count": sum(1 for i in items if not i["healthy"]),
            "rx_threshold": rx_threshold, "temp_threshold": temp_threshold,
            "items": items}


def _loops_report() -> dict[str, Any]:
    """دادهٔ گزارش تشخیص حلقه: چرخه‌های توپولوژی CDP + هشدارهای فعال حلقه."""
    cycles = telemetry.find_topology_cycles()
    names = {r["id"]: r["name"]
             for r in db.query("SELECT id, name FROM devices")}
    items = [{"size": len(cycle),
              "devices": [names.get(i, f"دستگاه #{i}") for i in cycle]}
             for cycle in cycles]
    loop_alerts = [a for a in alerts.list_alerts(limit=500)
                   if a["rule_key"] == "mac_flapping_loop" and a["status"] != "resolved"]
    return {"cycle_count": len(items), "active_loop_alerts": len(loop_alerts),
            "items": items, "alerts": loop_alerts}


def _links_report() -> dict[str, Any]:
    """دادهٔ گزارش وضعیت لینک پورت‌های ترانک/آپلینک + رویدادهای ۲۴ ساعت اخیر."""
    roles = _intent_port_roles()
    rows = db.rows_to_list(db.query(
        "SELECT ls.device_id, ls.interface, ls.state, ls.since, ls.last_up, "
        "ls.last_down, d.name AS device_name FROM link_state ls "
        "JOIN devices d ON d.id = ls.device_id "
        "ORDER BY d.name COLLATE NOCASE, ls.interface"))
    items = []
    for r in rows:
        role = roles.get(r["device_id"], {}).get(r["interface"], "")
        if role not in ("uplink", "trunk"):
            continue
        items.append({**r, "role": role, "is_down": r["state"] != "up"})
    events_24h = sum(
        row["c"] for row in db.query(
            "SELECT COUNT(*) AS c FROM link_events WHERE ts >= ?",
            (db.now() - 86400,)))
    down = [i for i in items if i["is_down"]]
    return {"summary": {"uplinks": len(items), "up": len(items) - len(down),
                        "down": len(down), "events_24h": events_24h,
                        "devices_with_down": len({i["device_id"] for i in down})},
            "items": items}


def _alerts_report() -> dict[str, Any]:
    """دادهٔ گزارش هشدارهای فعال/تأییدشده (برطرف‌نشده)."""
    items = [a for a in alerts.list_alerts(limit=500) if a["status"] != "resolved"]
    counts = {sev: 0 for sev in alerts.SEVERITY_FA}
    for a in items:
        counts[a["severity"]] = counts.get(a["severity"], 0) + 1
    return {"summary": counts, "total": len(items),
            "active": sum(1 for a in items if a["status"] == "active"),
            "acknowledged": sum(1 for a in items if a["status"] == "acknowledged"),
            "items": items}


_FLEET_REPORTS: dict[str, tuple[str, Any]] = {
    "trunk-compliance": ("گزارش انطباق ترانک آپلینک‌ها", _trunk_compliance_report),
    "firmware": ("گزارش موجودی نسخه IOS / Firmware", _firmware_report),
    "hardware-health": ("گزارش سلامت سخت‌افزار ناوگان", _hardware_health_report),
    "sfp": ("گزارش وضعیت فرستنده‌گیرنده‌های نوری (SFP)", _sfp_report),
    "loops": ("گزارش تشخیص حلقه شبکه", _loops_report),
    "links": ("گزارش وضعیت لینک و آپلینک‌ها", _links_report),
    "alerts": ("گزارش هشدارهای فعال", _alerts_report),
}

_LINK_STATE_FA = {"up": "بالا", "down": "پایین", "err-disabled": "Err-Disabled"}
_ALERT_STATUS_FA = {"active": "فعال", "acknowledged": "تأییدشده",
                    "resolved": "برطرف‌شده"}


def _fleet_xlsx_sheets(kind: str, p: dict[str, Any]
                       ) -> list[tuple[str, list[str], list[list[Any]]]]:
    """تبدیل دادهٔ خام یک گزارش ناوگان به برگه‌های XLSX (ستون‌های فارسی)."""
    if kind == "trunk-compliance":
        rows = [[i["device_name"], "منطبق" if i["trunk_ok"] else "غیرمنطبق",
                 "، ".join(f"{n['interface']} ← {n.get('neighbor') or '—'} "
                           f"(نقش: {n['role']})" for n in i["non_compliant"]) or "—"]
                for i in p["items"]]
        return [("ترانک آپلینک", ["دستگاه", "وضعیت", "پورت‌های غیرمنطبق"], rows)]
    if kind == "firmware":
        rows = [[g["version"], g["count"],
                 "، ".join(d["device_name"] for d in g["devices"]),
                 "بله" if g["is_reference"] else "خیر"] for g in p["items"]]
        return [("نسخه IOS", ["نسخه IOS", "تعداد دستگاه", "دستگاه‌ها", "نسخه مرجع"], rows)]
    if kind == "hardware-health":
        rows = [[h["device_name"], h["cpu_5m"], h["mem_used_pct"],
                 "" if h["temp_celsius"] is None else h["temp_celsius"],
                 reports.jalali_datetime(h["ts"]) if h["ts"] else ""]
                for h in p["items"]]
        return [("سلامت سخت‌افزار",
                 ["دستگاه", "CPU پنج‌دقیقه‌ای (%)", "حافظه (%)", "دما (°C)",
                  "آخرین نمونه"], rows)]
    if kind == "sfp":
        rows = [[i["device_name"], i["interface"],
                 "" if i["temp_c"] is None else i["temp_c"],
                 "" if i["voltage"] is None else i["voltage"],
                 "" if i["current_ma"] is None else i["current_ma"],
                 "" if i["tx_dbm"] is None else i["tx_dbm"],
                 "" if i["rx_dbm"] is None else i["rx_dbm"],
                 "سالم" if i["healthy"] else "هشدار",
                 "؛ ".join(i["issues"]) or "—",
                 reports.jalali_datetime(i["updated_at"])] for i in p["items"]]
        return [("SFP", ["دستگاه", "پورت", "دما (°C)", "ولتاژ (V)", "جریان (mA)",
                         "Tx (dBm)", "Rx (dBm)", "وضعیت", "ملاحظات",
                         "آخرین به‌روزرسانی"], rows)]
    if kind == "loops":
        sheets: list[tuple[str, list[str], list[list[Any]]]] = [(
            "حلقه‌های توپولوژی",
            ["شماره", "تعداد دستگاه", "مسیر حلقه"],
            [[idx, c["size"], " ← ".join(c["devices"])]
             for idx, c in enumerate(p["items"], 1)])]
        if p["alerts"]:
            sheets.append((
                "هشدارهای حلقه",
                ["شدت", "عنوان", "دستگاه", "وضعیت", "زمان", "توضیح"],
                [[a["severity_fa"], a["title"], a.get("device_name") or "—",
                  _ALERT_STATUS_FA.get(a["status"], a["status"]),
                  reports.jalali_datetime(a["created_at"]), a.get("detail", "")]
                 for a in p["alerts"]]))
        return sheets
    if kind == "links":
        rows = [[i["device_name"], i["interface"], i["role"],
                 _LINK_STATE_FA.get(i["state"], i["state"]),
                 reports.jalali_datetime(i["since"]) if i.get("since") else "",
                 reports.jalali_datetime(i["last_up"]) if i.get("last_up") else "",
                 reports.jalali_datetime(i["last_down"]) if i.get("last_down") else ""]
                for i in p["items"]]
        return [("وضعیت لینک", ["دستگاه", "پورت", "نقش", "وضعیت", "از",
                                "آخرین روشن", "آخرین خاموش"], rows)]
    if kind == "alerts":
        rows = [[a["severity_fa"], a["title"], a.get("device_name") or "—",
                 a.get("category_fa", ""),
                 _ALERT_STATUS_FA.get(a["status"], a["status"]),
                 reports.jalali_datetime(a["created_at"]), a.get("detail", "")]
                for a in p["items"]]
        return [("هشدارها", ["شدت", "عنوان", "دستگاه", "دسته", "وضعیت", "زمان",
                             "توضیح"], rows)]
    return []


@app.get("/api/reports/trunk-compliance")
def api_report_trunk_compliance(request: Request) -> dict[str, Any]:
    """گزارش انطباق پورت‌های متصل بین سوئیچ‌ها با نقش trunk/uplink."""
    guard(request)
    return _trunk_compliance_report()


@app.get("/api/reports/firmware")
def api_report_firmware(request: Request) -> dict[str, Any]:
    """گزارش موجودی نسخه IOS/firmware دستگاه‌ها و یکسانی با نسخه مرجع."""
    guard(request)
    return _firmware_report()


@app.get("/api/reports/hardware-health")
def api_report_hardware_health(request: Request) -> dict[str, Any]:
    """گزارش آخرین وضعیت CPU، حافظه و دمای همه دستگاه‌های دارای داده سلامت."""
    guard(request)
    return _hardware_health_report()


@app.get("/api/reports/sfp")
def api_report_sfp(request: Request) -> dict[str, Any]:
    """گزارش وضعیت فرستنده‌گیرنده‌های نوری (SFP) و لینک‌های فیبر ناوگان."""
    guard(request)
    return _sfp_report()


@app.get("/api/reports/loops")
def api_report_loops(request: Request) -> dict[str, Any]:
    """گزارش تشخیص حلقه در نقشه توپولوژی و هشدارهای فعال حلقه."""
    guard(request)
    return _loops_report()


@app.get("/api/reports/links")
def api_report_links(request: Request) -> dict[str, Any]:
    """گزارش وضعیت لینک پورت‌های ترانک/آپلینک و رویدادهای ۲۴ ساعت اخیر."""
    guard(request)
    return _links_report()


@app.get("/api/reports/alerts")
def api_report_alerts(request: Request) -> dict[str, Any]:
    """گزارش هشدارهای برطرف‌نشده (فعال و تأییدشده) به تفکیک شدت."""
    guard(request)
    return _alerts_report()


@app.get("/api/reports/{kind}/xlsx")
def api_report_fleet_xlsx(kind: str, request: Request) -> Response:
    """خروجی XLSX هر یک از گزارش‌های ناوگان (هدر استایل‌دار، راست‌چین، فیلتردار)."""
    guard(request)
    entry = _FLEET_REPORTS.get(kind)
    if not entry:
        raise HTTPException(status_code=404, detail="نوع گزارش نامعتبر است.")
    title, data_fn = entry
    content = reports.xlsx_bytes(title, _fleet_xlsx_sheets(kind, data_fn()))
    stamp = time.strftime("%Y%m%d-%H%M%S", time.gmtime())
    return Response(content, media_type=reports.XLSX_MEDIA,
                    headers={"Content-Disposition":
                             f'attachment; filename="report-{kind}-{stamp}.xlsx"'})


# ====================================================== پیکربندی طلایی
@app.get("/api/golden")
def api_golden_get(request: Request) -> dict[str, Any]:
    guard(request)
    gid = golden.get_golden_device_id()
    device = None
    if gid:
        row = db.query_one("SELECT id, name FROM devices WHERE id=?", (gid,))
        device = dict(row) if row else None
        if not device:
            gid = None  # دستگاه مرجع حذف شده؛ دیگر معتبر نیست
    return {"golden_device_id": gid, "golden_device": device}


@app.put("/api/golden")
async def api_golden_set(request: Request) -> dict[str, Any]:
    user = guard(request, "admin", csrf=True)
    data = await body_json(request)
    raw_id = data.get("device_id")
    device_id = V.integer(raw_id, "دستگاه طلایی", 1, 10**9) if raw_id else None
    if device_id:
        get_device(device_id)
    golden.set_golden_device(device_id, user["username"])
    log(user, request, "تنظیم پیکربندی طلایی",
        str(device_id) if device_id else "حذف", "")
    return {"ok": True}


@app.get("/api/golden/report")
def api_golden_report(request: Request) -> dict[str, Any]:
    guard(request)
    gid = golden.get_golden_device_id()
    if not gid:
        raise HTTPException(status_code=400, detail="ابتدا یک دستگاه طلایی انتخاب کنید.")
    get_device(gid)
    devices = db.rows_to_list(
        db.query("SELECT id, name FROM devices ORDER BY name COLLATE NOCASE"))
    return golden.fleet_report(devices, gid, load_intent)


# ============================================= تاریخچه ویرایش پیکربندی
@app.get("/api/devices/{device_id}/history")
def api_intent_history(device_id: int, request: Request,
                       limit: int = 100) -> dict[str, Any]:
    guard(request)
    get_device(device_id)
    return {"items": history.list_history(device_id, max(1, min(limit, 500)))}


@app.get("/api/history/{entry_id}")
def api_history_entry(entry_id: int, request: Request) -> dict[str, Any]:
    user = guard(request)
    entry = history.get_entry(entry_id)
    if not entry:
        raise HTTPException(status_code=404, detail="رکورد تاریخچه یافت نشد.")
    entry["payload"] = intent_for_role(entry["payload"], user)
    return entry


@app.post("/api/history/{entry_id}/revert")
def api_history_revert(entry_id: int, request: Request) -> dict[str, Any]:
    """بازگرداندن پیکربندی سامانه به وضعیت ثبت‌شده در این رکورد."""
    user = guard(request, "operator", csrf=True)
    entry = history.get_entry(entry_id)
    if not entry:
        raise HTTPException(status_code=404, detail="رکورد تاریخچه یافت نشد.")
    device = get_device(entry["device_id"])
    intent = normalize(entry["payload"])
    intent["meta"]["platform"] = platforms.get_platform(
        device.get("device_type")).intent_platform
    result = generate_for_device(device, intent)
    if result["errors"]:
        first = result["errors"][0]
        raise HTTPException(status_code=400,
                            detail=f"{first['field']}: {first['message']}")
    save_intent(entry["device_id"], intent, user["username"])
    log(user, request, "بازگرداندن ویرایش پیکربندی", device["name"],
        f"رکورد #{entry_id} — {entry['summary']}", "warning")
    return {"ok": True, "intent": intent}


# ================================================================= کاربران
@app.get("/api/users")
def api_users(request: Request) -> dict[str, Any]:
    guard(request, "admin")
    rows = db.query("SELECT id, username, full_name, role, is_active, created_at, "
                    "last_login FROM users ORDER BY id")
    return {"items": db.rows_to_list(rows)}


@app.post("/api/users")
async def api_user_create(request: Request) -> dict[str, Any]:
    user = guard(request, "admin", csrf=True)
    data = await body_json(request)
    username = V.name(data.get("username"), "نام کاربری")
    if db.query_one("SELECT id FROM users WHERE username=?", (username,)):
        raise HTTPException(status_code=409, detail="این نام کاربری قبلاً ثبت شده است.")
    password = str(data.get("password") or "")
    ok, msg = V.password_strength(password)
    if not ok:
        raise HTTPException(status_code=400, detail=msg)
    role = V.choice(data.get("role", "viewer"), "نقش", ["admin", "operator", "viewer"], "viewer")
    new_id = auth.create_user(username, password,
                              V.safe_text(data.get("full_name"), "نام کامل", 80), role)
    log(user, request, "ایجاد کاربر", username, f"نقش: {role}", "warning")
    return {"ok": True, "id": new_id}


@app.put("/api/users/{user_id}")
async def api_user_update(user_id: int, request: Request) -> dict[str, Any]:
    admin = guard(request, "admin", csrf=True)
    row = db.query_one("SELECT * FROM users WHERE id=?", (user_id,))
    if not row:
        raise HTTPException(status_code=404, detail="کاربر یافت نشد.")
    data = await body_json(request)
    role = V.choice(data.get("role", row["role"]), "نقش",
                    ["admin", "operator", "viewer"], row["role"])
    active = 1 if V.boolean(data.get("is_active", bool(row["is_active"])), True) else 0
    if row["id"] == admin["id"] and (role != "admin" or not active):
        raise HTTPException(status_code=400, detail="نمی‌توانید دسترسی حساب خود را سلب کنید.")
    db.execute("UPDATE users SET full_name=?, role=?, is_active=? WHERE id=?",
               (V.safe_text(data.get("full_name", row["full_name"]), "نام کامل", 80),
                role, active, user_id))
    if data.get("password"):
        ok, msg = V.password_strength(str(data["password"]))
        if not ok:
            raise HTTPException(status_code=400, detail=msg)
        db.execute("UPDATE users SET password_hash=? WHERE id=?",
                   (auth.hash_password(str(data["password"])), user_id))
        db.execute("DELETE FROM sessions WHERE user_id=?", (user_id,))
    log(admin, request, "ویرایش کاربر", row["username"], f"نقش: {role}", "warning")
    return {"ok": True}


@app.delete("/api/users/{user_id}")
def api_user_delete(user_id: int, request: Request) -> dict[str, Any]:
    admin = guard(request, "admin", csrf=True)
    if admin["id"] == user_id:
        raise HTTPException(status_code=400, detail="حذف حساب خودتان ممکن نیست.")
    row = db.query_one("SELECT username FROM users WHERE id=?", (user_id,))
    if not row:
        raise HTTPException(status_code=404, detail="کاربر یافت نشد.")
    db.execute("DELETE FROM users WHERE id=?", (user_id,))
    log(admin, request, "حذف کاربر", row["username"], severity="warning")
    return {"ok": True}


# ================================================================= تنظیمات
SETTING_KEYS = {
    "default_package": "hardened",
    "require_safety_reload": False,
    "default_safety_minutes": 5,
    "auto_scan_after_apply": True,
    "snapshot_retention": 50,
    "theme": "dark",
    # پشتیبان‌گیری خودکار
    "auto_backup_enabled": False,
    "auto_backup_hours": 24,
    "backup_include_startup": True,
    # سابقه ویرایش و پایش لینک
    "history_retention": 200,
    "link_history_days": 180,
    "telemetry_resolve_dns": False,
    # مانیتورینگ هوشمند و هشدار
    "alerts_enabled": True,
    "alert_eval_interval": 120,
    # پایش خودکار ترافیک پورت و توپولوژی
    "telemetry_auto_enabled": False,
    "telemetry_auto_interval_minutes": 15,
    # مدیریت نسخه IOS/firmware
    "ios_reference_version": "",
}


# ============================================== مانیتورینگ هوشمند و هشدار
@app.get("/api/alert-rules")
def api_alert_rules(request: Request) -> dict[str, Any]:
    guard(request)
    return {"items": alerts.list_rules(),
            "alerts_enabled": db.get_setting("alerts_enabled", True),
            "eval_interval": db.get_setting("alert_eval_interval", 120)}


@app.put("/api/alert-rules/{key}")
async def api_alert_rule_update(key: str, request: Request) -> dict[str, Any]:
    user = guard(request, "admin", csrf=True)
    data = await body_json(request)
    safe_key = V.name(key, "شناسه قاعده")
    enabled = data.get("enabled")
    row = alerts.update_rule(
        safe_key, None if enabled is None else V.boolean(enabled, True),
        data.get("params") if isinstance(data.get("params"), dict) else None,
        user["username"])
    log(user, request, "تغییر تنظیم قاعده هشدار", safe_key,
        f"فعال={bool(row['enabled'])}")
    return {"ok": True, "rule": row}


@app.get("/api/alerts")
def api_alerts_list(request: Request, status: str = "", severity: str = "",
                    device_id: int = 0, limit: int = 200) -> dict[str, Any]:
    guard(request)
    status = V.choice(status, "وضعیت", ["", "active", "acknowledged", "resolved"], "")
    severity = V.choice(severity, "شدت", ["", "critical", "high", "medium", "low"], "")
    items = alerts.list_alerts(status, severity, device_id or None,
                               max(1, min(limit, 1000)))
    return {"items": items}


@app.get("/api/alerts/summary")
def api_alerts_summary(request: Request) -> dict[str, Any]:
    guard(request)
    return alerts.summary()


@app.post("/api/alerts/evaluate-now")
def api_alerts_evaluate_now(request: Request) -> dict[str, Any]:
    user = guard(request, "operator", csrf=True)
    result = alerts.evaluate_all()
    log(user, request, "اجرای دستی ارزیابی هشدارها", "",
        f"{result['fired']} هشدار جدید، {result['resolved']} برطرف‌شده")
    return {"ok": True, **result}


@app.post("/api/alerts/{alert_id}/acknowledge")
def api_alert_acknowledge(alert_id: int, request: Request) -> dict[str, Any]:
    user = guard(request, "operator", csrf=True)
    alerts.acknowledge(alert_id, user["username"])
    log(user, request, "تأیید مشاهده هشدار", str(alert_id))
    return {"ok": True}


@app.post("/api/alerts/{alert_id}/resolve")
def api_alert_resolve(alert_id: int, request: Request) -> dict[str, Any]:
    user = guard(request, "operator", csrf=True)
    alerts.resolve(alert_id, user["username"])
    log(user, request, "برطرف‌سازی دستی هشدار", str(alert_id))
    return {"ok": True}


@app.get("/api/backup/schedule")
def api_backup_schedule(request: Request) -> dict[str, Any]:
    guard(request)
    return scheduler.status()


@app.post("/api/backup/run-now")
def api_backup_run_now(request: Request) -> dict[str, Any]:
    """اجرای فوری پشتیبان‌گیری از همه دستگاه‌ها."""
    user = guard(request, "operator", csrf=True)
    result = scheduler.run_once(f"دستی توسط {user['username']}")
    log(user, request, "اجرای دستی پشتیبان‌گیری گروهی", "", result["summary"])
    return {"ok": True, **result}


@app.get("/api/settings")
def api_settings_get(request: Request) -> dict[str, Any]:
    guard(request)
    return {k: db.get_setting(k, v) for k, v in SETTING_KEYS.items()}


@app.put("/api/settings")
async def api_settings_put(request: Request) -> dict[str, Any]:
    user = guard(request, "admin", csrf=True)
    data = await body_json(request)
    for key, default in SETTING_KEYS.items():
        if key in data:
            value = data[key]
            if isinstance(default, bool):
                value = V.boolean(value, default)
            elif isinstance(default, int):
                value = V.integer(value, key, 0, 100000, default)
            else:
                value = V.safe_text(value, key, 40)
            db.set_setting(key, value)
    log(user, request, "تغییر تنظیمات سامانه", "", json.dumps(data, ensure_ascii=False)[:300])
    return {"ok": True}


# -------------------------------------------------- فایل‌های ایستا (آخرین مسیر)
app.mount("/static", StaticFiles(directory=WEB_DIR), name="static")
