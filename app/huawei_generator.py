"""تولید پیش‌نمایش محدود Huawei VRP برای سوئیچ‌های S5735/S5736.

این مولد عمداً فقط ویژگی‌هایی را می‌نویسد که به دستورهای VRP مشخص نگاشت شده‌اند.
خروجی برای S5735/S5736 و release دقیق هنوز باید در آزمایشگاه اعتبارسنجی شود؛
مسیر اعمال خودکار Huawei در API تا زمان آن تأیید مسدود می‌ماند.
"""
from __future__ import annotations

import re
from typing import Any

from . import generator as ios_generator
from . import validators as V
from .schema import SECTIONS, normalize

SECTION_ORDER = [key for key, _title in SECTIONS]
SECTION_TITLES = dict(SECTIONS)
SUPPORTED = {"system", "management", "vlans", "interfaces", "stp", "routing", "monitoring"}


def _sections(intent: dict[str, Any], key: str) -> list[str]:
    return intent.get(key, []) if isinstance(intent.get(key), list) else []


def _warn_unsupported(sec: ios_generator.Section, message: str) -> None:
    if message not in sec.warnings:
        sec.warn(message)


def _gen_system(intent: dict[str, Any]) -> ios_generator.Section:
    sec = ios_generator.Section("system", "پایه سیستم Huawei VRP")
    cfg = intent["system"]
    sec.add(f"sysname {V.hostname(cfg.get('hostname'))}")
    sec.add("undo dns resolve" if cfg.get("no_ip_domain_lookup", True) else "dns resolve")

    if cfg.get("domain_name"):
        _warn_unsupported(sec, "نام دامنه DNS و جست‌وجوی suffix در این subset تولید نمی‌شود.")
    if cfg.get("users") or cfg.get("enable_secret"):
        _warn_unsupported(sec, "کاربران محلی و رمزها عمداً تولید/کپی نمی‌شوند؛ آن‌ها را جداگانه و امن provision کنید.")
    if any(cfg.get(k) for k in ("banner_login", "banner_motd", "banner_exec")):
        _warn_unsupported(sec, "بنرهای IOS به نحو header در VRP تبدیل نشده‌اند.")
    if cfg.get("http_server") or cfg.get("https_server"):
        _warn_unsupported(sec, "فعال‌سازی وب مدیریتی به دلیل تفاوت نسخه/مدل خودکار تولید نمی‌شود.")
    if any(cfg.get(k) for k in ("service_password_encryption", "service_timestamps",
                                "tcp_keepalives", "no_service_pad", "disable_unused_services")):
        _warn_unsupported(sec, "سخت‌سازی سرویس‌های Cisco-specific در VRP معادل‌سازی نشده است.")

    ntp = cfg.get("ntp", {}) or {}
    if ntp.get("enabled"):
        if ntp.get("authenticate") or ntp.get("key"):
            _warn_unsupported(sec, "احراز هویت NTP و کلیدهای آن به‌صورت خودکار نگاشت نمی‌شوند.")
        for server in ntp.get("servers", []) or []:
            if not isinstance(server, dict) or not server.get("ip"):
                continue
            ip = V.ipv4(server.get("ip"), "سرور NTP")
            sec.add(f"ntp-service unicast-server {ip}")
            if server.get("key_id") or server.get("prefer"):
                _warn_unsupported(sec, "پارامترهای NTP key-id/prefer در subset VRP تولید نمی‌شوند.")
        if ntp.get("source_interface"):
            _warn_unsupported(sec, "اینترفیس مبدأ NTP در این subset تولید نمی‌شود.")
    return sec


def _gen_management(intent: dict[str, Any]) -> ios_generator.Section:
    sec = ios_generator.Section("management", "دسترسی مدیریتی Huawei VRP")
    cfg = intent["management"]
    ssh = cfg.get("ssh", {}) or {}
    if ssh.get("enabled", True):
        sec.add("stelnet server enable")
        if ssh.get("version", 2) != 2:
            _warn_unsupported(sec, "الزام نسخه SSH در VRP به‌صورت نسخه‌محور تنظیم نشده است.")
    else:
        _warn_unsupported(sec, "غیرفعال‌سازی SSH برای جلوگیری از قطع دسترسی به‌صورت خودکار تولید نمی‌شود.")

    if cfg.get("telnet_enabled"):
        sec.add("telnet server enable")
        _warn_unsupported(sec, "Telnet ناامن است؛ فعال‌سازی آن در خروجی فقط به‌عنوان درخواست صریح کاربر آمده است.")
    else:
        sec.add("undo telnet server enable")

    vty = cfg.get("vty", {}) or {}
    lines = str(vty.get("lines") or "0 15")
    match = re.fullmatch(r"\s*(\d+)\s+(\d+)\s*", lines)
    if not match:
        raise V.ValidationError("محدوده VTY", "قالب باید دو عدد مانند 0 4 باشد")
    first, last = int(match.group(1)), int(match.group(2))
    if first > last or last > 15 or first > 14:
        raise V.ValidationError("محدوده VTY", "برای Huawei بازه‌ای مانند 0 4 یا 0 14 وارد کنید")
    if last == 15:
        last = 14
        _warn_unsupported(sec, "بازه Cisco 0 15 به حداکثر بازه VRP یعنی 0 14 محدود شد.")
    sec.add(f"user-interface vty {first} {last}")
    sec.add(" authentication-mode aaa")
    sec.add(" protocol inbound all" if cfg.get("telnet_enabled") else " protocol inbound ssh")
    timeout = V.integer(vty.get("exec_timeout", 10), "مهلت نشست VTY", 0, 65535, 10)
    sec.add(f" idle-timeout {timeout} 0", " quit")

    if (vty.get("allowed_sources") or []):
        _warn_unsupported(sec, "ACL محدودکننده مبدأ VTY در این نسخه از مولد ترجمه نمی‌شود.")
    if cfg.get("default_gateway"):
        gateway = V.ipv4(cfg["default_gateway"], "دروازه پیش‌فرض")
        sec.add(f"ip route-static 0.0.0.0 0.0.0.0 {gateway}")
    if cfg.get("oob_ip"):
        _warn_unsupported(sec, "پورت OOB و نام اینترفیس مدیریت خارج از subset فعلی هستند.")
    return sec


def _vlan_row(row: dict[str, Any]) -> tuple[int, str]:
    vid = V.integer(row.get("id"), "شناسه VLAN", 1, 4094)
    name = V.safe_text(row.get("name", ""), "نام VLAN", 32)
    if name and not re.fullmatch(r"[A-Za-z0-9_.-]+", name):
        raise V.ValidationError("نام VLAN", "فقط حروف لاتین، رقم، نقطه، خط تیره و زیرخط پذیرفته می‌شود")
    return vid, name


def _gen_vlans(intent: dict[str, Any]) -> ios_generator.Section:
    sec = ios_generator.Section("vlans", "VLAN و رابط‌های مجازی Huawei VRP")
    cfg = intent["vlans"]
    rows: dict[int, tuple[str, dict[str, Any]]] = {}
    for row in cfg.get("list", []) or []:
        if not isinstance(row, dict):
            continue
        vid, name = _vlan_row(row)
        rows[vid] = (name, row)
        if row.get("type", "data") != "data":
            _warn_unsupported(sec, "VLANهای voice/guest/IoT و policy-specific بدون semantics مخصوص Huawei تولید نمی‌شوند.")
    mgmt = intent["management"]
    if mgmt.get("mgmt_ip"):
        vid = V.integer(mgmt.get("mgmt_vlan", 99), "VLAN مدیریتی", 1, 4094)
        rows.setdefault(vid, ("", {}))

    if rows:
        sec.add("vlan batch " + " ".join(str(v) for v in sorted(rows)))
    svi_by_vlan: dict[int, dict[str, Any]] = {}
    for vid, (name, row) in sorted(rows.items()):
        sec.add(f"vlan {vid}")
        if name:
            sec.add(f" name {name}")
        sec.add(" quit")
        svi = row.get("svi", {}) if isinstance(row, dict) else {}
        if svi.get("enabled"):
            svi_by_vlan[vid] = svi

    if mgmt.get("mgmt_ip"):
        vid = V.integer(mgmt.get("mgmt_vlan", 99), "VLAN مدیریتی", 1, 4094)
        svi_by_vlan[vid] = {
            "enabled": True, "ip": mgmt.get("mgmt_ip"),
            "mask": mgmt.get("mgmt_mask", "255.255.255.0"),
            "description": mgmt.get("mgmt_description", "MANAGEMENT"),
        }
    for vid, svi in sorted(svi_by_vlan.items()):
        ip = V.ipv4(svi.get("ip"), f"IP رابط VLAN {vid}")
        mask = V.ipv4_mask(svi.get("mask", "255.255.255.0"), f"ماسک VLAN {vid}")
        sec.add(f"interface Vlanif{vid}")
        desc = V.safe_text(svi.get("description", ""), "توضیح SVI", 200)
        if desc:
            sec.add(f" description {desc}")
        sec.add(f" ip address {ip} {mask}", " undo shutdown", " quit")

    if cfg.get("vtp_mode") not in (None, "transparent", "off") or cfg.get("vtp_domain"):
        _warn_unsupported(sec, "VTP Cisco در Huawei VRP وجود ندارد و منتقل نشده است.")
    if cfg.get("shutdown_vlan1"):
        _warn_unsupported(sec, "مدیریت VLAN 1 به‌صورت پیش‌فرض در این مولد تغییر داده نمی‌شود.")
    return sec


def _gen_interfaces(intent: dict[str, Any]) -> ios_generator.Section:
    sec = ios_generator.Section("interfaces", "پورت‌های لایه ۲ Huawei VRP")
    ports = intent["interfaces"].get("list", []) or []
    bpdu_protection = False
    for port in ports:
        if not isinstance(port, dict):
            continue
        name = V.interface_name(port.get("name"))
        if not re.match(r"^(?:GigabitEthernet|TenGigabitEthernet|FastEthernet|Ethernet)\d+(?:/\d+){1,3}$",
                        name, re.IGNORECASE):
            raise V.ValidationError("پورت Huawei", "فقط اینترفیس فیزیکی کامل پشتیبانی می‌شود")
        role = str(port.get("role") or "access-user")
        if role in ("trunk", "uplink", "access-ap", "access-switch", "access-voice"):
            mode = "trunk" if role in ("trunk", "uplink") else "access"
        elif role in ("access-user", "access-server", "access-printer", "unused"):
            mode = "access"
        else:
            _warn_unsupported(sec, f"نقش پورت «{role}» در subset Huawei تولید نمی‌شود.")
            continue
        if port.get("channel_group"):
            _warn_unsupported(sec, "Port-channel/Eth-Trunk در مولد فعلی ترجمه نمی‌شود.")
            continue
        if port.get("voice_vlan"):
            _warn_unsupported(sec, f"Voice VLAN روی {name} به‌صورت خودکار تولید نمی‌شود.")
        if any(port.get(k) for k in ("acl_in", "acl_out", "dot1x", "mab", "storm_control",
                                     "arp_inspect_trust", "ip_source_guard", "zt_policy")):
            _warn_unsupported(sec, f"ACL/802.1X/DAI/IPSG/Storm-Control روی {name} خارج از subset است.")
        sec.add(f"interface {name}")
        desc = V.safe_text(port.get("description", ""), "توضیح پورت", 200)
        if desc:
            sec.add(f" description {desc}")
        if mode == "access":
            vid = V.integer(port.get("access_vlan") or 1, "VLAN دسترسی", 1, 4094)
            sec.add(" port link-type access", f" port default vlan {vid}")
        else:
            sec.add(" port link-type trunk")
            native = V.integer(port.get("native_vlan") or 1, "VLAN بومی", 1, 4094)
            if native != 1:
                sec.add(f" port trunk pvid vlan {native}")
            allowed_text = str(port.get("allowed_vlans") or "").strip()
            if not allowed_text or allowed_text.lower() == "all":
                raise V.ValidationError(
                    f"VLANهای trunk {name}", "فهرست مجاز باید صریح و محدود باشد؛ `all` پذیرفته نیست")
            allowed = V.vlan_list(allowed_text, f"VLANهای trunk {name}")
            sec.add(" port trunk allow-pass vlan " + " ".join(map(str, allowed)))
        if port.get("portfast"):
            sec.add(" stp edged-port enable")
        if port.get("bpduguard"):
            bpdu_protection = True
        if port.get("port_security"):
            maximum = V.integer(port.get("ps_maximum", 3), "حداکثر MAC", 1, 4096, 3)
            action = V.choice(port.get("ps_violation", "restrict"), "سیاست Port-Security",
                              ["protect", "restrict", "shutdown"], "restrict")
            sec.add(" port-security enable", f" port-security max-mac-num {maximum}",
                    f" port-security protect-action {action}")
            if port.get("ps_sticky"):
                sec.add(" port-security mac-address sticky")
        if port.get("dhcp_snoop_trust"):
            sec.add(" dhcp snooping trusted")
        sec.add(" undo shutdown" if port.get("enabled", True) else " shutdown", " quit")
    if bpdu_protection:
        sec.add("stp bpdu-protection")
    return sec


def _gen_stp(intent: dict[str, Any]) -> ios_generator.Section:
    sec = ios_generator.Section("stp", "STP Huawei VRP")
    cfg = intent["stp"]
    modes = {"rapid-pvst": "rstp", "pvst": "stp", "mst": "mstp"}
    mode = str(cfg.get("mode", "rapid-pvst"))
    if mode not in modes:
        raise V.ValidationError("حالت STP", "حالت نامعتبر است")
    sec.add(f"stp mode {modes[mode]}")
    if mode != "mst":
        _warn_unsupported(sec, "Rapid-PVST/PVST Cisco معادل یک‌به‌یک VRP نیست؛ نقش ریشه و VLANها را جداگانه بررسی کنید.")
    if cfg.get("priority", 32768) != 32768:
        priority = V.integer(cfg.get("priority"), "اولویت STP", 0, 61440)
        if priority % 4096:
            raise V.ValidationError("اولویت STP", "مقدار باید مضربی از 4096 باشد")
        sec.add(f"stp priority {priority}")
    if cfg.get("bpduguard_default"):
        sec.add("stp bpdu-protection")
    if cfg.get("role") not in (None, "access"):
        _warn_unsupported(sec, "نقش root-primary/root-secondary به اولویت و توپولوژی وابسته است و خودکار تنظیم نمی‌شود.")
    if cfg.get("loopguard_default") or cfg.get("bpdufilter_default"):
        _warn_unsupported(sec, "Loop Guard و BPDU Filter از Cisco به این subset نگاشت نشده‌اند.")
    if cfg.get("udld", {}).get("enabled"):
        _warn_unsupported(sec, "UDLD Cisco-specific در VRP معادل‌سازی نشده است.")
    return sec


def _gen_routing(intent: dict[str, Any]) -> ios_generator.Section:
    sec = ios_generator.Section("routing", "مسیریابی ایستای Huawei VRP")
    cfg = intent["routing"]
    for route in cfg.get("static_routes", []) or []:
        network = V.ipv4(route.get("network"), "شبکه مسیر")
        mask = V.ipv4_mask(route.get("mask"), "ماسک مسیر")
        next_hop = V.ipv4(route.get("next_hop"), "دروازه بعدی")
        distance = V.integer(route.get("distance", 60), "اولویت مسیر", 1, 255, 60)
        suffix = f" {distance}" if distance != 60 else ""
        sec.add(f"ip route-static {network} {mask} {next_hop}{suffix}")
    ospf = cfg.get("ospf", {}) or {}
    if ospf.get("enabled") or cfg.get("hsrp", {}).get("enabled") or cfg.get("acls"):
        _warn_unsupported(sec, "OSPF، HSRP و ACLهای Cisco در مولد Huawei فعلی تولید نمی‌شوند.")
    return sec


def _gen_monitoring(intent: dict[str, Any]) -> ios_generator.Section:
    sec = ios_generator.Section("monitoring", "لاگ و پایش Huawei VRP")
    cfg = intent["monitoring"]
    logging_cfg = cfg.get("logging", {}) or {}
    if logging_cfg.get("enabled", True):
        for host in logging_cfg.get("hosts", []) or []:
            ip = V.ipv4(host.get("ip"), "میزبان Syslog")
            sec.add(f"info-center loghost {ip}")
    if cfg.get("archive", {}).get("enabled"):
        _warn_unsupported(sec, "Archive configuration Cisco-specific به‌صورت VRP command تولید نشده است.")
    if any(((cfg.get("netflow", {}) or {}).get("enabled"),
            (cfg.get("span", {}) or {}).get("enabled"),
            (cfg.get("ip_sla", {}) or {}).get("enabled"))):
        _warn_unsupported(sec, "NetFlow/SPAN/IP-SLA خارج از subset فعلی Huawei هستند.")
    return sec


def _unsupported_section(intent: dict[str, Any], key: str) -> ios_generator.Section:
    sec = ios_generator.Section(key, SECTION_TITLES.get(key, key))
    cfg = intent.get(key, {}) or {}
    active = False
    if key == "dhcp":
        active = bool(cfg.get("server_enabled") or cfg.get("pools") or
                      cfg.get("snooping", {}).get("enabled") or
                      cfg.get("arp_inspection", {}).get("enabled") or
                      cfg.get("ip_source_guard", {}).get("enabled"))
    elif key == "security":
        active = any(bool(cfg.get(k)) for k in (
            "dhcp_snooping", "dynamic_arp_inspection", "ip_source_guard", "port_security",
            "storm_control", "control_plane_policing", "dot1x", "macsec",
            "unused_ports_shutdown", "ipv6_hardening"))
    elif key == "aaa":
        active = bool(cfg.get("enabled") or cfg.get("radius_servers") or cfg.get("tacacs_servers"))
    elif key == "portchannels":
        active = bool(cfg.get("list"))
    elif key == "zero_trust":
        active = bool(cfg.get("enabled"))
    elif key == "external_access":
        active = bool(cfg.get("enabled") or cfg.get("sources"))
    elif key == "qos":
        active = bool(cfg.get("enabled"))
    if active:
        sec.warn("این بخش در مولد Huawei فعلی پشتیبانی نمی‌شود؛ تنظیمات Cisco آن کپی نشده است.")
    return sec


def generate(intent: dict[str, Any], sections: list[str] | None = None,
             target_version: str = "") -> dict[str, Any]:
    """تولید پیش‌نمایش VRP محدود با فهرست صریح هشدارها و خطاها."""
    data = normalize(intent)
    wanted = sections or SECTION_ORDER
    errors: list[dict[str, str]] = []
    warnings = [
        "خروجی Huawei فقط پیش‌نمایش است؛ اعمال خودکار Huawei در این build مسدود است.",
        "سری S5735/S5736 بدون مدل/نسخه دقیق VRP روی سخت‌افزار واقعی اعتبارسنجی نشده است.",
    ]
    if target_version:
        try:
            target_version = V.safe_text(target_version, "نسخه VRP", 80)
        except V.ValidationError as exc:
            errors.append({"section": "system", "field": exc.field, "message": exc.message})
    else:
        warnings.append("نسخه دقیق VRP مقصد ثبت نشده است؛ نحوهای وابسته به release تأیید نشده‌اند.")

    unknown = [key for key in wanted if key not in SECTION_ORDER]
    for key in unknown:
        errors.append({"section": key, "field": "بخش", "message": "بخش پیکربندی نامعتبر است."})
    out_sections: list[dict[str, Any]] = []
    for key in SECTION_ORDER:
        if key not in wanted:
            continue
        try:
            if key == "system":
                sec = _gen_system(data)
            elif key == "management":
                sec = _gen_management(data)
            elif key == "vlans":
                sec = _gen_vlans(data)
            elif key == "interfaces":
                sec = _gen_interfaces(data)
            elif key == "stp":
                sec = _gen_stp(data)
            elif key == "routing":
                sec = _gen_routing(data)
            elif key == "monitoring":
                sec = _gen_monitoring(data)
            else:
                sec = _unsupported_section(data, key)
            out_sections.append(sec.to_dict())
            warnings.extend(f"[{sec.title}] {warning}" for warning in sec.warnings)
        except V.ValidationError as exc:
            errors.append({"section": key, "field": exc.field, "message": exc.message})
            out_sections.append(ios_generator.Section(key, SECTION_TITLES.get(key, key)).to_dict())

    body = [
        "# پیش‌نمایش Huawei VRP برای سری S5735/S5736",
        "# خروجی محدود است؛ پیش از هر استفاده با نسخه دقیق مقصد بازبینی شود.",
    ]
    for sec in out_sections:
        body.append("#")
        body.append(f"# {sec['title']}")
        body.extend(sec["lines"])
    body.extend(["#", "return"])
    config = "\n".join(body) + "\n"
    commands = [line for line in body if line and not line.startswith("#") and line != "return"]
    return {
        "sections": out_sections,
        "config": config,
        "commands": commands,
        "warnings": warnings,
        "errors": errors,
        "target_vendor": "huawei",
        "target_device_type": "huawei_vrp",
        "target_version": target_version,
        "safe_to_apply": False,
    }
