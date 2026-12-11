"""جمع‌آوری سابقه بالا/پایین شدن لینک و شناسایی دستگاه متصل به هر پورت.

منابع شناسایی به‌ترتیب اعتبار:
1. `show ip dhcp snooping binding` → MAC + IP + VLAN (معتبرترین)
2. `show ip device tracking all`   → MAC + IP (روی IOS-XE)
3. `show arp` روی SVI              → MAC + IP
4. `show mac address-table`        → MAC + VLAN (بدون IP)
5. `show cdp/lldp neighbors detail`→ نام دستگاه (برای تلفن، AP و سوئیچ)

نام رایانه کاربر عادی روی سوئیچ در دسترس نیست؛ فقط اگر دستگاه از LLDP/CDP
پشتیبانی کند یا نام از DNS معکوس به‌دست آید ثبت می‌شود.
"""
from __future__ import annotations

import ipaddress
import re
import socket
from typing import Any

from . import db, platforms
from . import device as dev
from . import validators as V

MAC_RE = re.compile(r"\b([0-9a-fA-F]{4}\.[0-9a-fA-F]{4}\.[0-9a-fA-F]{4})\b")
IPV4_RE = re.compile(r"\b(\d{1,3}(?:\.\d{1,3}){3})\b")

# پیشوند OUI چند سازنده پرکاربرد برای تشخیص نوع دستگاه
OUI_VENDORS = {
    "0000.0c": "Cisco", "0001.42": "Cisco", "0023.04": "Cisco",
    "00e0.4c": "Realtek", "0050.56": "VMware", "000c.29": "VMware",
    "0003.ff": "Microsoft", "001d.d8": "Microsoft",
    "b827.eb": "Raspberry Pi", "dca6.32": "Raspberry Pi",
    "0004.f2": "Polycom", "0060.b9": "NEC", "001b.54": "Cisco",
    "00d0.2b": "Jungo", "0090.7f": "WatchGuard",
    "0019.b9": "Dell", "00a0.c9": "Intel", "001e.c9": "Dell",
    "3c2a.f4": "Brother", "0080.77": "Brother", "0000.48": "Epson",
    "0021.b7": "Lexmark", "0000.aa": "Xerox", "0004.00": "Lexmark",
    "00bb.c1": "Canon", "0022.19": "Dell", "e4e7.49": "Dell",
    "0017.08": "HP", "0019.bb": "HP", "3464.a9": "HP",
    "0007.4d": "Zebra", "0015.70": "Zebra",
    "001c.42": "Parallels", "5254.00": "QEMU/KVM",
    "0011.32": "Synology", "0008.9b": "ICP Electronics",
    "00c0.b7": "American Power Conversion",
}


def vendor_of(mac: str) -> str:
    key = (mac or "").lower()[:7]
    return OUI_VENDORS.get(key, "")


def normalize_mac(raw: str) -> str:
    try:
        return V.mac_address(raw)
    except V.ValidationError:
        return ""


# ------------------------------------------------- تحلیل خروجی‌های دستگاه
def parse_dhcp_snooping_binding(text: str) -> list[dict[str, str]]:
    """MacAddress IpAddress Lease(sec) Type VLAN Interface"""
    out = []
    for line in (text or "").splitlines():
        m = re.match(
            r"^\s*([0-9A-Fa-f:.]{12,17})\s+(\d{1,3}(?:\.\d{1,3}){3})\s+\S+\s+\S+\s+"
            r"(\d+)\s+(\S+)", line)
        if m:
            mac = normalize_mac(m.group(1))
            if mac:
                out.append({"mac": mac, "ip": m.group(2), "vlan": m.group(3),
                            "interface": m.group(4), "source": "dhcp-snooping"})
    return out


def parse_device_tracking(text: str) -> list[dict[str, str]]:
    """خروجی `show ip device tracking all` یا `show device-tracking database`."""
    out = []
    for line in (text or "").splitlines():
        m = re.match(
            r"^\s*(?:\S+\s+)?(\d{1,3}(?:\.\d{1,3}){3})\s+([0-9A-Fa-f:.]{12,17})\s+"
            r"(\S+)\s+(\d+)", line)
        if m:
            mac = normalize_mac(m.group(2))
            if mac:
                out.append({"ip": m.group(1), "mac": mac,
                            "interface": m.group(3), "vlan": m.group(4),
                            "source": "device-tracking"})
    return out


def parse_arp(text: str) -> list[dict[str, str]]:
    """`show ip arp` → Protocol Address Age Hardware Addr Type Interface"""
    out = []
    for line in (text or "").splitlines():
        m = re.match(
            r"^Internet\s+(\d{1,3}(?:\.\d{1,3}){3})\s+\S+\s+([0-9A-Fa-f.]{14})\s+\S+\s+(\S+)",
            line.strip())
        if m:
            mac = normalize_mac(m.group(2))
            if mac:
                out.append({"ip": m.group(1), "mac": mac,
                            "interface": m.group(3), "source": "arp"})
    return out


def build_endpoint_index(device_outputs: dict[str, str]) -> dict[str, list[dict[str, Any]]]:
    """ترکیب همه منابع و ساخت نقشه «اینترفیس → فهرست دستگاه‌های متصل».

    هر پورت می‌تواند بیش از یک دستگاه متمایز (MAC) داشته باشد — مثلاً وقتی یک
    سوئیچ، هاب یا روتر غیرمجاز پشت پورت وصل شده. بنابراین نتیجه برای هر
    اینترفیس یک فهرست است، نه یک دستگاه تکی.
    """
    from .device import parse_cdp_neighbors
    from .parser import parse_mac_table

    by_mac: dict[str, dict[str, Any]] = {}
    cdp_by_iface: dict[str, dict[str, Any]] = {}

    def merge(entry: dict[str, Any]) -> None:
        mac = entry.get("mac") or ""
        if not mac:
            return
        slot = by_mac.setdefault(mac, {"mac": mac, "vendor": vendor_of(mac)})
        for field in ("ip", "vlan", "interface", "hostname", "source"):
            if entry.get(field) and not slot.get(field):
                slot[field] = entry[field]

    # ترتیب اهمیت: اول منابع دقیق‌تر
    for entry in parse_dhcp_snooping_binding(device_outputs.get("dhcp_binding", "")):
        merge(entry)
    for entry in parse_device_tracking(device_outputs.get("device_tracking", "")):
        merge(entry)
    for entry in parse_arp(device_outputs.get("arp", "")):
        merge(entry)
    for row in parse_mac_table(device_outputs.get("mac_table", "")):
        mac = normalize_mac(row.get("mac", ""))
        if mac:
            merge({"mac": mac, "vlan": row.get("vlan"), "interface": row.get("port"),
                   "source": "mac-table"})

    # نام دستگاه از CDP/LLDP (برای غنی‌سازی دستگاه‌های همان پورت)
    for n in parse_cdp_neighbors(device_outputs.get("cdp", "")):
        iface = V.expand_interface_abbrev(n.get("local_port", ""))
        if not iface:
            continue
        slot = cdp_by_iface.setdefault(iface, {})
        slot.setdefault("hostname", n.get("device", ""))
        if n.get("ip"):
            slot.setdefault("ip", n["ip"])
        if n.get("platform"):
            slot.setdefault("vendor", n["platform"][:40])

    by_iface: dict[str, list[dict[str, Any]]] = {}
    for entry in by_mac.values():
        iface = V.expand_interface_abbrev(entry.get("interface", ""))
        if not iface:
            continue
        merged = dict(entry)
        cdp = cdp_by_iface.get(iface, {})
        for field in ("hostname", "ip", "vendor"):
            if cdp.get(field) and not merged.get(field):
                merged[field] = cdp[field]
        by_iface.setdefault(iface, []).append(merged)
    return by_iface


def reverse_dns(ip: str, timeout: float = 0.4) -> str:
    """تلاش برای یافتن نام میزبان از DNS معکوس (در صورت در دسترس بودن)."""
    if not ip:
        return ""
    try:
        ipaddress.IPv4Address(ip)
    except ValueError:
        return ""
    old = socket.getdefaulttimeout()
    try:
        socket.setdefaulttimeout(timeout)
        return socket.gethostbyaddr(ip)[0][:80]
    except Exception:
        return ""
    finally:
        socket.setdefaulttimeout(old)


# ------------------------------------------------------------- جمع‌آوری
CISCO_TELEMETRY_OPERATIONS = (
    "status", "mac_table", "dhcp_binding", "device_tracking", "arp", "cdp",
    "port_security", "interfaces", "cpu", "memory", "environment",
    "transceivers", "version",
)
# On Huawei, collect only operations that have a platform-specific dispatch and
# a parser fixture. These fixtures are not evidence of compatibility with an
# unverified VRP release or physical S5735/S5736 hardware.
HUAWEI_TELEMETRY_OPERATIONS = ("status", "mac_table", "cdp", "version")


def collect(device_row: dict[str, Any], password: str, secret: str,
            resolve_dns: bool = False) -> dict[str, Any]:
    """اتصال به دستگاه، خواندن وضعیت پورت‌ها و ثبت تغییرات لینک.

    برای Huawei عمداً فقط وضعیت اینترفیس، جدول MAC، همسایه‌های LLDP و نسخه
    خوانده می‌شوند؛ parserهای باقی‌مانده Ciscoمحورند و دادهٔ VRP را معتبر
    تفسیر نمی‌کنند. عملیات کنارگذاشته‌شده به caller گزارش می‌شود.
    """
    vendor = platforms.vendor_for_device_type(device_row.get("device_type"))
    if vendor not in ("cisco", "huawei"):
        raise dev.DeviceError("نوع پلتفرم دستگاه ناشناخته است؛ فرمانی ارسال نشد.")
    is_huawei = vendor == "huawei"
    operations = HUAWEI_TELEMETRY_OPERATIONS if is_huawei else CISCO_TELEMETRY_OPERATIONS
    not_collected = ([key for key in CISCO_TELEMETRY_OPERATIONS if key not in operations]
                     if is_huawei else [])
    outputs: dict[str, str] = {}
    failed: list[str] = []
    with dev.SwitchSession(device_row, password, secret) as sess:
        for key in operations:
            try:
                outputs[key] = sess.send_for(key, read_timeout=120)
            except dev.DeviceError:
                # Do not turn a rejected/failed optional CLI command into a
                # success claim; preserve an empty parser input and report it.
                outputs[key] = ""
                failed.append(key)
    result = ingest(device_row["id"], outputs, resolve_dns)
    result["not_collected_operations"] = not_collected
    result["failed_operations"] = failed
    warnings = []
    if not_collected:
        warnings.append(
            "برای Huawei فقط وضعیت اینترفیس، جدول MAC، LLDP و نسخه جمع‌آوری شد؛ "
            "سایر معیارها تا تأیید نسخه VRP و parser سازگار عمداً کنار گذاشته شدند.")
    if failed:
        warnings.append(
            "برخی فرمان‌های خواندنی پذیرفته نشدند یا ناموفق بودند؛ دادهٔ مربوط به آن‌ها ثبت نشد.")
    result["warnings"] = warnings
    return result


def ingest(device_id: int, outputs: dict[str, str],
           resolve_dns: bool = False) -> dict[str, Any]:
    """پردازش خروجی‌ها، به‌روزرسانی شناسنامه و ثبت رویدادهای لینک."""
    from .parser import parse_interface_status

    rows = parse_interface_status(outputs.get("status", ""))
    endpoints = build_endpoint_index(outputs)
    now = db.now()

    previous = {r["interface"]: dict(r) for r in
                db.query("SELECT * FROM link_state WHERE device_id=?", (device_id,))}

    events = 0
    seen_now = 0
    for row in rows:
        iface = V.expand_interface_abbrev(row["port"])
        state = "up" if row["status"] == "connected" else (
            "err-disabled" if row["status"] == "err-disabled" else "down")
        devices_here = endpoints.get(iface, [])
        device_count = len(devices_here)
        # دستگاه با IP شناخته‌شده (قابل اعتمادتر) به‌عنوان نماینده پورت انتخاب می‌شود
        info = next((d for d in devices_here if d.get("ip")), devices_here[0] if devices_here else {})
        if state == "up" and devices_here:
            seen_now += 1
            for ep in devices_here:
                _upsert_endpoint(device_id, iface, ep, now, resolve_dns)

        prev = previous.get(iface)
        changed = prev is None or prev["state"] != state
        if changed:
            events += 1
            db.execute(
                "INSERT INTO link_events(device_id, interface, state, vlan, speed, "
                "duplex, mac, ip, hostname, vendor, note, ts) "
                "VALUES(?,?,?,?,?,?,?,?,?,?,?,?)",
                (device_id, iface, state, row.get("vlan", ""), row.get("speed", ""),
                 row.get("duplex", ""), info.get("mac", ""), info.get("ip", ""),
                 info.get("hostname", ""), info.get("vendor", ""),
                 row.get("name", "")[:120], now))
        last_up = now if state == "up" else (prev or {}).get("last_up", 0) or 0
        last_down = now if state != "up" else (prev or {}).get("last_down", 0) or 0
        since = now if changed else (prev or {}).get("since", now)
        db.execute(
            "INSERT INTO link_state(device_id, interface, state, since, last_up, "
            "last_down, updated_at, device_count) VALUES(?,?,?,?,?,?,?,?) "
            "ON CONFLICT(device_id, interface) DO UPDATE SET state=excluded.state, "
            "since=excluded.since, last_up=excluded.last_up, "
            "last_down=excluded.last_down, updated_at=excluded.updated_at, "
            "device_count=excluded.device_count",
            (device_id, iface, state, since, last_up, last_down, now, device_count))

    psec_count = _ingest_port_security(device_id, outputs.get("port_security", ""))
    traffic_count = _ingest_interface_traffic(device_id, outputs.get("interfaces", ""))
    topology_count = _ingest_topology(device_id, outputs.get("cdp", ""))
    health_logged = _ingest_health(device_id, outputs)
    trans_count = _ingest_transceivers(device_id, outputs.get("transceivers", ""))
    version_logged = _ingest_version(device_id, outputs.get("version", ""))

    return {"ports": len(rows), "events": events, "endpoints": seen_now,
            "up": sum(1 for r in rows if r["status"] == "connected"),
            "port_security_rows": psec_count, "traffic_rows": traffic_count,
            "topology_links": topology_count, "health_logged": health_logged,
            "transceiver_rows": trans_count, "version_logged": version_logged}


def _ingest_version(device_id: int, raw: str) -> bool:
    """به‌روزرسانی نسخه IOS و مدل دستگاه از خروجی «show version».

    فقط وقتی خروجی واقعی و حاوی نسخه باشد دستگاه به‌روزرسانی می‌شود تا
    داده‌های قبلی (مثلاً در دستگاه‌های آفلاین) از بین نروند.
    """
    if not raw:
        return False
    from .parser import parse_version
    info = parse_version(raw)
    if not info.get("version"):
        return False
    db.execute(
        "UPDATE devices SET ios_version=?, "
        "model=CASE WHEN model IS NULL OR model='' THEN ? ELSE model END "
        "WHERE id=?", (info["version"], info.get("model", ""), device_id))
    return True


def find_topology_cycles(max_cycles: int = 50) -> list[list[int]]:
    """تشخیص حلقه‌های ساده در گراف توپولوژی (CDP بین دستگاه‌های تحت مدیریت).

    هر حقه یک‌بار و تنها وقتی ثبت می‌شود که کوچک‌ترین شناسهٔ گره‌هایش نقطهٔ
    شروع DFS باشد؛ بنابراین جفت‌های دوطرفهٔ عادی (A↔B) حلقه محسوب نمی‌شوند
    و هیچ حلقه‌ای دوبار گزارش نمی‌شود. خروجی: فهرست مسیرها (شناسه دستگاه‌ها).
    """
    adj: dict[int, set[int]] = {}
    for link in db.query(
            "SELECT device_id, neighbor_device_id FROM topology_links "
            "WHERE neighbor_device_id IS NOT NULL"):
        a, b = link["device_id"], link["neighbor_device_id"]
        if a == b:
            continue
        adj.setdefault(a, set()).add(b)
        adj.setdefault(b, set()).add(a)

    cycles: list[list[int]] = []
    seen: set[frozenset[int]] = set()

    def dfs(start: int, node: int, path: list[int]) -> None:
        if len(cycles) >= max_cycles:
            return
        for nb in adj.get(node, ()):
            if nb < start:
                continue
            if nb == start:
                if len(path) >= 3:
                    key = frozenset(path)
                    if key not in seen:
                        seen.add(key)
                        cycles.append(list(path))
            elif nb not in path:
                dfs(start, nb, path + [nb])
                if len(cycles) >= max_cycles:
                    return

    for start in sorted(adj):
        dfs(start, start, [start])
        if len(cycles) >= max_cycles:
            break
    return cycles


def _ingest_port_security(device_id: int, raw: str) -> int:
    """ذخیره آخرین وضعیت Port-Security هر پورت برای استفاده موتور هشدار.

    فقط وقتی خروجی واقعی دریافت شده (نه خالی به‌دلیل شکست دستور) جدول
    به‌روزرسانی می‌شود؛ در غیر این صورت مقادیر قبلی دست‌نخورده می‌مانند تا یک
    خطای موقت اتصال باعث پاک شدن اشتباه وضعیت نشود.
    """
    if not raw:
        return 0
    rows = dev.parse_port_security_table(raw)
    now = db.now()
    db.execute("DELETE FROM port_security_state WHERE device_id=?", (device_id,))
    for row in rows:
        iface = V.expand_interface_abbrev(row["port"])
        db.execute(
            "INSERT INTO port_security_state(device_id, interface, max_mac, "
            "current_mac, violations, action, updated_at) VALUES(?,?,?,?,?,?,?)",
            (device_id, iface, row["max"], row["current"], row["violations"],
             row["action"], now))
    return len(rows)


def _ingest_interface_traffic(device_id: int, raw: str) -> int:
    """ثبت یک نمونه از نرخ ترافیک هر پورت — مبنای نمودار پهنای باند."""
    if not raw:
        return 0
    rows = dev.parse_interface_traffic(raw)
    now = db.now()
    for row in rows:
        iface = V.expand_interface_abbrev(row["port"])
        db.execute(
            "INSERT INTO interface_traffic(device_id, interface, in_bps, out_bps, "
            "in_bytes, out_bytes, ts) VALUES(?,?,?,?,?,?,?)",
            (device_id, iface, row["in_bps"], row["out_bps"],
             row["in_bytes"], row["out_bytes"], now))
    return len(rows)


def traffic_interfaces(device_id: int) -> list[str]:
    """فهرست پورت‌هایی که دست‌کم یک نمونه ترافیک ثبت‌شده دارند."""
    rows = db.query(
        "SELECT DISTINCT interface FROM interface_traffic WHERE device_id=? "
        "ORDER BY interface", (device_id,))
    return [r["interface"] for r in rows]


def traffic_history(device_id: int, interface: str, since: int,
                    limit: int = 500) -> list[dict[str, Any]]:
    rows = db.query(
        "SELECT ts, in_bps, out_bps, in_bytes, out_bytes FROM interface_traffic "
        "WHERE device_id=? AND interface=? AND ts >= ? ORDER BY ts ASC LIMIT ?",
        (device_id, interface, since, limit))
    return db.rows_to_list(rows)


def prune_traffic(days: int = 14) -> int:
    cutoff = db.now() - days * 86400
    before = db.query_one("SELECT COUNT(*) c FROM interface_traffic WHERE ts < ?",
                          (cutoff,))
    db.execute("DELETE FROM interface_traffic WHERE ts < ?", (cutoff,))
    return before["c"] if before else 0


def _match_registered_device(ip: str, hostname: str) -> int | None:
    """تطبیق همسایه CDP با یکی از دستگاه‌های ثبت‌شده (بر اساس آدرس یا نام)."""
    if ip:
        row = db.query_one("SELECT id FROM devices WHERE host=? ORDER BY id LIMIT 1", (ip,))
        if row:
            return row["id"]
    if hostname:
        short = hostname.split(".")[0]
        row = db.query_one(
            "SELECT id FROM devices WHERE name=? COLLATE NOCASE ORDER BY id LIMIT 1", (short,))
        if row:
            return row["id"]
    return None


def _ingest_topology(device_id: int, raw: str) -> int:
    """ذخیره همسایه‌های CDP این دستگاه — مبنای نقشه توپولوژی شبکه."""
    if not raw:
        return 0
    from .device import parse_cdp_neighbors

    neighbors = parse_cdp_neighbors(raw)
    now = db.now()
    db.execute("DELETE FROM topology_links WHERE device_id=?", (device_id,))
    count = 0
    for n in neighbors:
        local_iface = V.expand_interface_abbrev(n.get("local_port", ""))
        if not local_iface:
            continue
        neighbor_id = _match_registered_device(n.get("ip", ""), n.get("device", ""))
        db.execute(
            "INSERT INTO topology_links(device_id, local_interface, neighbor_device_id, "
            "neighbor_name, neighbor_ip, neighbor_interface, neighbor_platform, "
            "updated_at) VALUES(?,?,?,?,?,?,?,?)",
            (device_id, local_iface, neighbor_id, n.get("device", ""), n.get("ip", ""),
             V.expand_interface_abbrev(n.get("remote_port", "")), n.get("platform", ""), now))
        count += 1
    return count


def _ingest_health(device_id: int, outputs: dict[str, str]) -> bool:
    """ثبت یک نمونه سلامت سخت‌افزار (CPU، حافظه، دما) در صورت دریافت هرکدام."""
    cpu = dev.parse_cpu_utilization(outputs.get("cpu", ""))
    mem = dev.parse_memory_statistics(outputs.get("memory", ""))
    temp = dev.parse_environment_temperature(outputs.get("environment", ""))
    if cpu is None and mem is None and temp is None:
        return False
    db.execute(
        "INSERT INTO device_health(device_id, cpu_5s, cpu_1m, cpu_5m, mem_used_pct, "
        "temp_celsius, ts) VALUES(?,?,?,?,?,?,?)",
        (device_id, (cpu or {}).get("five_sec", 0), (cpu or {}).get("one_min", 0),
         (cpu or {}).get("five_min", 0), (mem or {}).get("used_pct", 0), temp, db.now()))
    return True


def latest_health(device_id: int) -> dict[str, Any] | None:
    row = db.query_one(
        "SELECT * FROM device_health WHERE device_id=? ORDER BY ts DESC, id DESC LIMIT 1",
        (device_id,))
    return dict(row) if row else None


def health_history(device_id: int, since: int, limit: int = 500) -> list[dict[str, Any]]:
    rows = db.query(
        "SELECT ts, cpu_5s, cpu_1m, cpu_5m, mem_used_pct, temp_celsius FROM device_health "
        "WHERE device_id=? AND ts >= ? ORDER BY ts ASC LIMIT ?", (device_id, since, limit))
    return db.rows_to_list(rows)


def prune_health(days: int = 30) -> int:
    cutoff = db.now() - days * 86400
    before = db.query_one("SELECT COUNT(*) c FROM device_health WHERE ts < ?", (cutoff,))
    db.execute("DELETE FROM device_health WHERE ts < ?", (cutoff,))
    return before["c"] if before else 0


def _ingest_transceivers(device_id: int, raw: str) -> int:
    """ذخیره آخرین وضعیت DOM فرستنده‌گیرنده‌های نوری (SFP) هر پورت.

    فقط وقتی خروجی واقعی دریافت شده جدول به‌روزرسانی می‌شود؛ در غیر این صورت
    مقادیر قبلی دست‌نخورده می‌مانند (مشابه الگوی _ingest_port_security).
    """
    if not raw:
        return 0
    rows = dev.parse_transceivers(raw)
    now = db.now()
    db.execute("DELETE FROM transceiver_state WHERE device_id=?", (device_id,))
    count = 0
    for row in rows:
        if not row["present"]:
            continue
        iface = V.expand_interface_abbrev(row["port"])
        db.execute(
            "INSERT INTO transceiver_state(device_id, interface, present, temp_c, "
            "voltage, current_ma, tx_dbm, rx_dbm, updated_at) VALUES(?,?,1,?,?,?,?,?,?)",
            (device_id, iface, row["temp_c"], row["voltage"], row["current_ma"],
             row["tx_dbm"], row["rx_dbm"], now))
        count += 1
    return count


def transceiver_list(device_id: int) -> list[dict[str, Any]]:
    rows = db.query(
        "SELECT * FROM transceiver_state WHERE device_id=? ORDER BY interface", (device_id,))
    return db.rows_to_list(rows)


def _upsert_endpoint(device_id: int, iface: str, info: dict[str, Any],
                     now: int, resolve_dns: bool) -> None:
    mac = info.get("mac", "")
    hostname = info.get("hostname", "")
    if not hostname and resolve_dns and info.get("ip"):
        hostname = reverse_dns(info["ip"])
    existing = db.query_one(
        "SELECT id, hostname FROM endpoints WHERE device_id=? AND interface=? AND mac=?",
        (device_id, iface, mac))
    if existing:
        db.execute(
            "UPDATE endpoints SET ip=COALESCE(NULLIF(?, ''), ip), "
            "hostname=COALESCE(NULLIF(?, ''), hostname), "
            "vendor=COALESCE(NULLIF(?, ''), vendor), "
            "vlan=COALESCE(NULLIF(?, ''), vlan), source=?, last_seen=?, "
            "seen_count=seen_count+1 WHERE id=?",
            (info.get("ip", ""), hostname, info.get("vendor", ""),
             str(info.get("vlan", "")), info.get("source", ""), now, existing["id"]))
    else:
        db.execute(
            "INSERT INTO endpoints(device_id, interface, mac, ip, hostname, vendor, "
            "vlan, source, first_seen, last_seen, seen_count) "
            "VALUES(?,?,?,?,?,?,?,?,?,?,1)",
            (device_id, iface, mac, info.get("ip", ""), hostname,
             info.get("vendor", ""), str(info.get("vlan", "")),
             info.get("source", ""), now, now))


# ------------------------------------------------------------- گزارش‌گیری
def port_history(device_id: int, interface: str | None = None,
                 limit: int = 300) -> list[dict[str, Any]]:
    if interface:
        rows = db.query(
            "SELECT * FROM link_events WHERE device_id=? AND interface=? "
            "ORDER BY ts DESC, id DESC LIMIT ?", (device_id, interface, limit))
    else:
        rows = db.query(
            "SELECT * FROM link_events WHERE device_id=? ORDER BY ts DESC, id DESC "
            "LIMIT ?", (device_id, limit))
    return db.rows_to_list(rows)


def port_summary(device_id: int) -> list[dict[str, Any]]:
    """وضعیت فعلی هر پورت + آخرین زمان بالا بودن + دستگاه متصل."""
    rows = db.query(
        "SELECT ls.interface, ls.state, ls.since, ls.last_up, ls.last_down, "
        "       ls.device_count, "
        "       e.mac, e.ip, e.hostname, e.vendor, e.vlan, e.source, e.last_seen, "
        "       e.first_seen, e.seen_count "
        "FROM link_state ls "
        "LEFT JOIN endpoints e ON e.device_id = ls.device_id "
        "     AND e.interface = ls.interface "
        "     AND e.last_seen = (SELECT MAX(last_seen) FROM endpoints e2 "
        "                        WHERE e2.device_id = ls.device_id "
        "                          AND e2.interface = ls.interface) "
        "WHERE ls.device_id=? ORDER BY ls.interface", (device_id,))
    return db.rows_to_list(rows)


def endpoint_list(device_id: int, limit: int = 1000) -> list[dict[str, Any]]:
    rows = db.query(
        "SELECT * FROM endpoints WHERE device_id=? ORDER BY last_seen DESC LIMIT ?",
        (device_id, limit))
    return db.rows_to_list(rows)


def prune(days: int = 180) -> int:
    cutoff = db.now() - days * 86400
    before = db.query_one("SELECT COUNT(*) c FROM link_events WHERE ts < ?", (cutoff,))
    db.execute("DELETE FROM link_events WHERE ts < ?", (cutoff,))
    return before["c"] if before else 0
