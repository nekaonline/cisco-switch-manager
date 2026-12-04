"""لایه داده مبتنی بر SQLite (بدون ORM، با کوئری‌های پارامتری)."""
from __future__ import annotations

import json
import sqlite3
import threading
import time
from contextlib import contextmanager
from typing import Any, Iterable

from .settings import DB_PATH

_local = threading.local()

SCHEMA = """
PRAGMA journal_mode=WAL;
PRAGMA foreign_keys=ON;

CREATE TABLE IF NOT EXISTS users (
    id            INTEGER PRIMARY KEY AUTOINCREMENT,
    username      TEXT UNIQUE NOT NULL,
    password_hash TEXT NOT NULL,
    full_name     TEXT DEFAULT '',
    role          TEXT NOT NULL DEFAULT 'admin',   -- admin | operator | viewer
    is_active     INTEGER NOT NULL DEFAULT 1,
    created_at    INTEGER NOT NULL,
    last_login    INTEGER
);

CREATE TABLE IF NOT EXISTS sessions (
    token       TEXT PRIMARY KEY,
    user_id     INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    csrf        TEXT NOT NULL,
    created_at  INTEGER NOT NULL,
    last_seen   INTEGER NOT NULL,
    ip          TEXT DEFAULT '',
    user_agent  TEXT DEFAULT ''
);

CREATE TABLE IF NOT EXISTS devices (
    id            INTEGER PRIMARY KEY AUTOINCREMENT,
    name          TEXT NOT NULL,
    host          TEXT NOT NULL,
    port          INTEGER NOT NULL DEFAULT 22,
    username      TEXT NOT NULL DEFAULT '',
    password_enc  TEXT NOT NULL DEFAULT '',
    secret_enc    TEXT NOT NULL DEFAULT '',
    device_type   TEXT NOT NULL DEFAULT 'cisco_ios',
    model         TEXT DEFAULT '',
    ios_version   TEXT DEFAULT '',
    serial        TEXT DEFAULT '',
    site          TEXT DEFAULT '',
    tags          TEXT DEFAULT '',
    notes         TEXT DEFAULT '',
    last_sync     INTEGER,
    last_status   TEXT DEFAULT 'unknown',
    risk_score    INTEGER DEFAULT -1,
    created_at    INTEGER NOT NULL,
    updated_at    INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS intents (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    device_id   INTEGER REFERENCES devices(id) ON DELETE CASCADE,
    payload     TEXT NOT NULL,
    updated_at  INTEGER NOT NULL,
    updated_by  TEXT DEFAULT ''
);
CREATE UNIQUE INDEX IF NOT EXISTS idx_intents_device ON intents(device_id);

CREATE TABLE IF NOT EXISTS snapshots (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    device_id   INTEGER REFERENCES devices(id) ON DELETE CASCADE,
    label       TEXT DEFAULT '',
    source      TEXT NOT NULL DEFAULT 'manual',  -- ssh | upload | paste | backup |
                                                 -- pre-apply | post-apply | pre-restore | import
    kind        TEXT NOT NULL DEFAULT 'running', -- running | startup
    raw_config  TEXT NOT NULL,
    parsed      TEXT NOT NULL DEFAULT '{}',
    checksum    TEXT DEFAULT '',
    byte_size   INTEGER DEFAULT 0,
    pinned      INTEGER NOT NULL DEFAULT 0,       -- نسخه سنجاق‌شده هرگز خودکار حذف نمی‌شود
    note        TEXT DEFAULT '',
    created_at  INTEGER NOT NULL,
    created_by  TEXT DEFAULT ''
);
CREATE INDEX IF NOT EXISTS idx_snap_device ON snapshots(device_id, created_at DESC);

CREATE TABLE IF NOT EXISTS restores (
    id           INTEGER PRIMARY KEY AUTOINCREMENT,
    device_id    INTEGER REFERENCES devices(id) ON DELETE CASCADE,
    snapshot_id  INTEGER,
    rollback_id  INTEGER,          -- نسخه گرفته‌شده بلافاصله پیش از بازگردانی
    mode         TEXT NOT NULL DEFAULT 'merge',   -- merge | replace
    status       TEXT NOT NULL DEFAULT 'ok',      -- ok | failed
    commands     INTEGER DEFAULT 0,
    output       TEXT DEFAULT '',
    created_at   INTEGER NOT NULL,
    created_by   TEXT DEFAULT ''
);
CREATE INDEX IF NOT EXISTS idx_restore_device ON restores(device_id, created_at DESC);

CREATE TABLE IF NOT EXISTS scans (
    id           INTEGER PRIMARY KEY AUTOINCREMENT,
    device_id    INTEGER REFERENCES devices(id) ON DELETE CASCADE,
    snapshot_id  INTEGER,
    score        INTEGER NOT NULL,
    grade        TEXT NOT NULL,
    counts       TEXT NOT NULL DEFAULT '{}',
    findings     TEXT NOT NULL DEFAULT '[]',
    created_at   INTEGER NOT NULL,
    created_by   TEXT DEFAULT ''
);
CREATE INDEX IF NOT EXISTS idx_scan_device ON scans(device_id, created_at DESC);

CREATE TABLE IF NOT EXISTS changes (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    device_id   INTEGER REFERENCES devices(id) ON DELETE CASCADE,
    commands    TEXT NOT NULL,
    output      TEXT DEFAULT '',
    mode        TEXT NOT NULL DEFAULT 'dry-run',  -- dry-run | apply
    status      TEXT NOT NULL DEFAULT 'pending',  -- ok | failed | rolled-back
    created_at  INTEGER NOT NULL,
    created_by  TEXT DEFAULT ''
);
CREATE INDEX IF NOT EXISTS idx_change_device ON changes(device_id, created_at DESC);

CREATE TABLE IF NOT EXISTS audit_log (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    ts          INTEGER NOT NULL,
    username    TEXT DEFAULT '',
    ip          TEXT DEFAULT '',
    mac         TEXT DEFAULT '',
    action      TEXT NOT NULL,
    target      TEXT DEFAULT '',
    detail      TEXT DEFAULT '',
    severity    TEXT DEFAULT 'info'
);
CREATE INDEX IF NOT EXISTS idx_audit_ts ON audit_log(ts DESC);

CREATE TABLE IF NOT EXISTS login_attempts (
    id         INTEGER PRIMARY KEY AUTOINCREMENT,
    username   TEXT NOT NULL,
    ip         TEXT NOT NULL,
    mac        TEXT DEFAULT '',        -- فقط اگر کاربر در همان شبکه محلی سرور باشد
    hostname   TEXT DEFAULT '',
    user_agent TEXT DEFAULT '',
    reason     TEXT DEFAULT '',        -- دلیل ناموفق بودن
    ok         INTEGER NOT NULL,
    ts         INTEGER NOT NULL,
    blocked    INTEGER NOT NULL DEFAULT 0  -- تلاش انجام‌شده در حین قفل ( تمدید نمی‌دهد)
);
CREATE INDEX IF NOT EXISTS idx_attempt ON login_attempts(ip, ts DESC);
CREATE INDEX IF NOT EXISTS idx_attempt_user ON login_attempts(username, ts DESC);

-- نقش‌های دستگاه متصل به پورت (POS، رادیولوژی، دوربین و …) با رنگ اختصاصی
CREATE TABLE IF NOT EXISTS port_roles (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    key         TEXT UNIQUE NOT NULL,
    title       TEXT NOT NULL,
    color       TEXT NOT NULL DEFAULT '#4f7cff',
    icon        TEXT DEFAULT '',
    description TEXT DEFAULT '',
    vlan        INTEGER DEFAULT 0,          -- VLAN پیشنهادی
    zt_policy   TEXT DEFAULT '',            -- سیاست Zero-Trust پیشنهادی
    ps_maximum  INTEGER DEFAULT 0,          -- حداکثر MAC پیشنهادی (۰ = پیش‌فرض)
    dhcp_exclude INTEGER NOT NULL DEFAULT 0,
    builtin     INTEGER NOT NULL DEFAULT 0,
    sort_order  INTEGER NOT NULL DEFAULT 100,
    created_at  INTEGER NOT NULL,
    created_by  TEXT DEFAULT ''
);

-- رویدادهای بالا/پایین شدن لینک پورت‌ها
CREATE TABLE IF NOT EXISTS link_events (
    id         INTEGER PRIMARY KEY AUTOINCREMENT,
    device_id  INTEGER NOT NULL REFERENCES devices(id) ON DELETE CASCADE,
    interface  TEXT NOT NULL,
    state      TEXT NOT NULL,            -- up | down | err-disabled
    vlan       TEXT DEFAULT '',
    speed      TEXT DEFAULT '',
    duplex     TEXT DEFAULT '',
    mac        TEXT DEFAULT '',
    ip         TEXT DEFAULT '',
    hostname   TEXT DEFAULT '',
    vendor     TEXT DEFAULT '',
    note       TEXT DEFAULT '',
    ts         INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_link_dev ON link_events(device_id, ts DESC);
CREATE INDEX IF NOT EXISTS idx_link_if ON link_events(device_id, interface, ts DESC);

-- شناسنامه دستگاه‌های متصل (آخرین وضعیت هر پورت)
CREATE TABLE IF NOT EXISTS endpoints (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    device_id   INTEGER NOT NULL REFERENCES devices(id) ON DELETE CASCADE,
    interface   TEXT NOT NULL,
    mac         TEXT DEFAULT '',
    ip          TEXT DEFAULT '',
    hostname    TEXT DEFAULT '',
    vendor      TEXT DEFAULT '',
    vlan        TEXT DEFAULT '',
    source      TEXT DEFAULT '',        -- mac-table | dhcp-snooping | arp | cdp | lldp
    first_seen  INTEGER NOT NULL,
    last_seen   INTEGER NOT NULL,
    seen_count  INTEGER NOT NULL DEFAULT 1
);
CREATE UNIQUE INDEX IF NOT EXISTS idx_ep_uniq ON endpoints(device_id, interface, mac);
CREATE INDEX IF NOT EXISTS idx_ep_dev ON endpoints(device_id, last_seen DESC);

-- وضعیت آخرین پایش لینک‌ها برای تشخیص تغییر
CREATE TABLE IF NOT EXISTS link_state (
    device_id  INTEGER NOT NULL REFERENCES devices(id) ON DELETE CASCADE,
    interface  TEXT NOT NULL,
    state      TEXT NOT NULL,
    since      INTEGER NOT NULL,
    last_up    INTEGER DEFAULT 0,
    last_down  INTEGER DEFAULT 0,
    updated_at INTEGER NOT NULL,
    PRIMARY KEY (device_id, interface)
);

-- آخرین وضعیت Port-Security خوانده‌شده از دستگاه (برای تشخیص نقض)
CREATE TABLE IF NOT EXISTS port_security_state (
    device_id   INTEGER NOT NULL REFERENCES devices(id) ON DELETE CASCADE,
    interface   TEXT NOT NULL,
    max_mac     INTEGER DEFAULT 0,
    current_mac INTEGER DEFAULT 0,
    violations  INTEGER DEFAULT 0,
    action      TEXT DEFAULT '',
    updated_at  INTEGER NOT NULL,
    PRIMARY KEY (device_id, interface)
);

-- نمونه‌های دوره‌ای نرخ ترافیک هر پورت (برای نمودار پهنای باند)
CREATE TABLE IF NOT EXISTS interface_traffic (
    id         INTEGER PRIMARY KEY AUTOINCREMENT,
    device_id  INTEGER NOT NULL REFERENCES devices(id) ON DELETE CASCADE,
    interface  TEXT NOT NULL,
    in_bps     INTEGER DEFAULT 0,
    out_bps    INTEGER DEFAULT 0,
    in_bytes   INTEGER DEFAULT 0,
    out_bytes  INTEGER DEFAULT 0,
    ts         INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_traffic_dev_if ON interface_traffic(device_id, interface, ts DESC);

-- همسایه‌های CDP شناسایی‌شده — مبنای نقشه توپولوژی شبکه
CREATE TABLE IF NOT EXISTS topology_links (
    id                 INTEGER PRIMARY KEY AUTOINCREMENT,
    device_id          INTEGER NOT NULL REFERENCES devices(id) ON DELETE CASCADE,
    local_interface    TEXT NOT NULL,
    neighbor_device_id INTEGER REFERENCES devices(id) ON DELETE SET NULL,
    neighbor_name      TEXT DEFAULT '',
    neighbor_ip        TEXT DEFAULT '',
    neighbor_interface TEXT DEFAULT '',
    neighbor_platform  TEXT DEFAULT '',
    updated_at         INTEGER NOT NULL,
    UNIQUE(device_id, local_interface)
);
CREATE INDEX IF NOT EXISTS idx_topo_device ON topology_links(device_id);
CREATE INDEX IF NOT EXISTS idx_topo_neighbor ON topology_links(neighbor_device_id);

-- نمونه‌های دوره‌ای سلامت سخت‌افزار دستگاه (CPU، حافظه، دما) — پایه نمودار و هشدار
CREATE TABLE IF NOT EXISTS device_health (
    id           INTEGER PRIMARY KEY AUTOINCREMENT,
    device_id    INTEGER NOT NULL REFERENCES devices(id) ON DELETE CASCADE,
    cpu_5s       INTEGER DEFAULT 0,
    cpu_1m       INTEGER DEFAULT 0,
    cpu_5m       INTEGER DEFAULT 0,
    mem_used_pct INTEGER DEFAULT 0,
    temp_celsius INTEGER,
    ts           INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_health_dev ON device_health(device_id, ts DESC);

-- آخرین وضعیت DOM فرستنده‌گیرنده نوری (SFP) هر پورت
CREATE TABLE IF NOT EXISTS transceiver_state (
    device_id  INTEGER NOT NULL REFERENCES devices(id) ON DELETE CASCADE,
    interface  TEXT NOT NULL,
    present    INTEGER DEFAULT 1,
    temp_c     REAL,
    voltage    REAL,
    current_ma REAL,
    tx_dbm     REAL,
    rx_dbm     REAL,
    updated_at INTEGER NOT NULL,
    PRIMARY KEY (device_id, interface)
);

-- تنظیمات هر قاعده هشدار (فعال/غیرفعال و آستانه‌ها)
CREATE TABLE IF NOT EXISTS alert_rules (
    key         TEXT PRIMARY KEY,
    enabled     INTEGER NOT NULL DEFAULT 1,
    params      TEXT NOT NULL DEFAULT '{}',
    updated_at  INTEGER NOT NULL,
    updated_by  TEXT DEFAULT ''
);

-- هشدارهای صادرشده (فنی و امنیتی)
CREATE TABLE IF NOT EXISTS alerts (
    id              INTEGER PRIMARY KEY AUTOINCREMENT,
    rule_key        TEXT NOT NULL,
    device_id       INTEGER REFERENCES devices(id) ON DELETE CASCADE,
    severity        TEXT NOT NULL,          -- critical | high | medium | low
    title           TEXT NOT NULL,
    detail          TEXT DEFAULT '',
    context         TEXT DEFAULT '{}',
    fingerprint     TEXT NOT NULL,          -- کلید یکتا برای جلوگیری از تکرار
    status          TEXT NOT NULL DEFAULT 'active',  -- active | acknowledged | resolved
    repeat_count    INTEGER NOT NULL DEFAULT 1,
    created_at      INTEGER NOT NULL,
    updated_at      INTEGER NOT NULL,
    acknowledged_by TEXT DEFAULT '',
    acknowledged_at INTEGER,
    resolved_at     INTEGER
);
CREATE INDEX IF NOT EXISTS idx_alerts_status ON alerts(status, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_alerts_fingerprint ON alerts(fingerprint, status);
CREATE INDEX IF NOT EXISTS idx_alerts_device ON alerts(device_id, created_at DESC);

-- تاریخچه ویرایش پیکربندی در سامانه (مدل نیت)
CREATE TABLE IF NOT EXISTS intent_history (
    id         INTEGER PRIMARY KEY AUTOINCREMENT,
    device_id  INTEGER NOT NULL REFERENCES devices(id) ON DELETE CASCADE,
    sections   TEXT DEFAULT '',          -- بخش‌های تغییریافته
    summary    TEXT DEFAULT '',          -- خلاصه فارسی تغییرات
    changes    TEXT DEFAULT '[]',        -- [{path, before, after}]
    payload    TEXT NOT NULL,            -- نسخه کامل پس از تغییر
    created_at INTEGER NOT NULL,
    created_by TEXT DEFAULT ''
);
CREATE INDEX IF NOT EXISTS idx_ih_dev ON intent_history(device_id, created_at DESC);

CREATE TABLE IF NOT EXISTS app_settings (
    key    TEXT PRIMARY KEY,
    value  TEXT NOT NULL
);
"""


def get_conn() -> sqlite3.Connection:
    conn = getattr(_local, "conn", None)
    if conn is None:
        conn = sqlite3.connect(DB_PATH, timeout=20, check_same_thread=False)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA foreign_keys=ON")
        _local.conn = conn
    return conn


@contextmanager
def tx():
    conn = get_conn()
    try:
        yield conn
        conn.commit()
    except Exception:
        conn.rollback()
        raise


# ستون‌هایی که در نسخه‌های بعدی اضافه شده‌اند؛ روی پایگاه داده موجود مهاجرت می‌شوند
MIGRATIONS: list[tuple[str, str, str]] = [
    ("snapshots", "kind", "TEXT NOT NULL DEFAULT 'running'"),
    ("snapshots", "checksum", "TEXT DEFAULT ''"),
    ("snapshots", "byte_size", "INTEGER DEFAULT 0"),
    ("snapshots", "pinned", "INTEGER NOT NULL DEFAULT 0"),
    ("snapshots", "note", "TEXT DEFAULT ''"),
    ("login_attempts", "mac", "TEXT DEFAULT ''"),
    ("login_attempts", "hostname", "TEXT DEFAULT ''"),
    ("login_attempts", "user_agent", "TEXT DEFAULT ''"),
    ("login_attempts", "reason", "TEXT DEFAULT ''"),
    ("login_attempts", "blocked", "INTEGER DEFAULT 0"),
    ("audit_log", "mac", "TEXT DEFAULT ''"),
    ("link_state", "device_count", "INTEGER DEFAULT 0"),
]


def _columns(conn: sqlite3.Connection, table: str) -> set[str]:
    try:
        return {r["name"] for r in conn.execute(f"PRAGMA table_info({table})")}
    except sqlite3.Error:
        return set()


def init_db() -> None:
    conn = get_conn()
    conn.executescript(SCHEMA)
    for table, column, ddl in MIGRATIONS:
        existing = _columns(conn, table)
        if existing and column not in existing:
            conn.execute(f"ALTER TABLE {table} ADD COLUMN {column} {ddl}")
    # پر کردن مقادیر ستون‌های تازه برای رکوردهای قدیمی
    if _columns(conn, "snapshots"):
        conn.execute("UPDATE snapshots SET byte_size = length(raw_config) "
                     "WHERE byte_size IS NULL OR byte_size = 0")
    conn.commit()


def query(sql: str, params: Iterable[Any] = ()) -> list[sqlite3.Row]:
    return get_conn().execute(sql, tuple(params)).fetchall()


def query_one(sql: str, params: Iterable[Any] = ()) -> sqlite3.Row | None:
    return get_conn().execute(sql, tuple(params)).fetchone()


def execute(sql: str, params: Iterable[Any] = ()) -> int:
    with tx() as conn:
        cur = conn.execute(sql, tuple(params))
        return cur.lastrowid or cur.rowcount


def now() -> int:
    return int(time.time())


def row_to_dict(row: sqlite3.Row | None) -> dict[str, Any]:
    return dict(row) if row is not None else {}


def rows_to_list(rows: Iterable[sqlite3.Row]) -> list[dict[str, Any]]:
    return [dict(r) for r in rows]


# ---------------------------------------------------------------- app settings
def set_setting(key: str, value: Any) -> None:
    execute(
        "INSERT INTO app_settings(key, value) VALUES(?,?) "
        "ON CONFLICT(key) DO UPDATE SET value=excluded.value",
        (key, json.dumps(value, ensure_ascii=False)),
    )


def get_setting(key: str, default: Any = None) -> Any:
    row = query_one("SELECT value FROM app_settings WHERE key=?", (key,))
    if not row:
        return default
    try:
        return json.loads(row["value"])
    except json.JSONDecodeError:
        return default


# ------------------------------------------------------------------ audit log
def log_action(
    username: str,
    ip: str,
    action: str,
    target: str = "",
    detail: str = "",
    severity: str = "info",
    mac: str = "",
) -> None:
    execute(
        "INSERT INTO audit_log(ts, username, ip, mac, action, target, detail, severity) "
        "VALUES(?,?,?,?,?,?,?,?)",
        (now(), username, ip, mac, action, target, detail[:4000], severity),
    )
