"""تولیدکننده پیکربندی Cisco IOS / IOS-XE از روی مدل نیت.

هر بخش به‌صورت مستقل تولید می‌شود تا کاربر بتواند فقط یک بخش را بازتولید و
اعمال کند. تمام مقادیر پیش از تبدیل به فرمان از اعتبارسنج عبور می‌کنند.
"""
from __future__ import annotations

import ipaddress
from typing import Any

from . import validators as V
from .schema import normalize

BANNER_DELIM = "^"


class Section:
    """یک بخش از خروجی پیکربندی."""

    def __init__(self, key: str, title: str):
        self.key = key
        self.title = title
        self.lines: list[str] = []
        self.warnings: list[str] = []

    def add(self, *lines: str) -> None:
        for line in lines:
            if line is not None:
                self.lines.append(line)

    def comment(self, text: str) -> None:
        self.lines.append(f"! {text}")

    def blank(self) -> None:
        if self.lines and self.lines[-1] != "!":
            self.lines.append("!")

    def warn(self, text: str) -> None:
        self.warnings.append(text)

    @property
    def is_empty(self) -> bool:
        return not [line for line in self.lines
                    if line and not line.startswith("!")]

    def to_dict(self) -> dict[str, Any]:
        return {"key": self.key, "title": self.title,
                "lines": self.lines, "warnings": self.warnings,
                "text": "\n".join(self.lines)}


def _wildcard(mask: str) -> str:
    octets = [255 - int(o) for o in mask.split(".")]
    return ".".join(str(o) for o in octets)


def _net_wildcard(cidr: str) -> tuple[str, str]:
    net = ipaddress.IPv4Network(cidr, strict=False)
    return str(net.network_address), _wildcard(str(net.netmask))


# =============================================================== بخش: سیستم
def gen_system(intent: dict) -> Section:
    s = Section("system", "پیکربندی پایه سیستم و هویت")
    c = intent["system"]

    s.comment("=== هویت دستگاه ===")
    s.add(f"hostname {V.hostname(c['hostname'])}")
    domain = V.domain(c.get("domain_name"))
    if domain:
        s.add(f"ip domain name {domain}")
    if c.get("no_ip_domain_lookup", True):
        s.add("no ip domain lookup")
    s.blank()

    s.comment("=== سرویس‌های پایه و سخت‌سازی ===")
    if c.get("service_password_encryption", True):
        s.add("service password-encryption")
    if c.get("service_timestamps", True):
        s.add("service timestamps debug datetime msec localtime show-timezone",
              "service timestamps log datetime msec localtime show-timezone")
    if c.get("tcp_keepalives", True):
        s.add("service tcp-keepalives-in", "service tcp-keepalives-out")
    if c.get("no_service_pad", True):
        s.add("no service pad")
    minlen = V.integer(c.get("password_min_length", 10), "حداقل طول گذرواژه", 0, 32, 10)
    if minlen:
        s.add(f"security passwords min-length {minlen}")
    s.add("security authentication failure rate 3 log")
    s.blank()

    s.comment("=== احراز هویت محلی ===")
    algo = V.choice(c.get("secret_algorithm", "sha256"), "الگوریتم رمز",
                    ["sha256", "scrypt", "md5"], "sha256")
    enable_secret = V.secret(c.get("enable_secret"), "رمز enable", min_len=10)
    if enable_secret:
        if algo == "md5":
            s.add(f"enable secret {enable_secret}")
            s.warn("الگوریتم MD5 (type 5) منسوخ است؛ sha256 یا scrypt را انتخاب کنید.")
        else:
            s.add(f"enable algorithm-type {algo} secret {enable_secret}")
    else:
        s.comment("! رمز enable تعیین نشده است — پیش از اعمال حتماً مقداردهی شود")
        s.warn("رمز enable تنظیم نشده است.")
    s.add("no enable password")

    for user in c.get("users", []):
        uname = V.name(user.get("username"), "نام کاربری")
        priv = V.integer(user.get("privilege", 15), "سطح دسترسی", 0, 15, 15)
        usecret = V.secret(user.get("secret"), f"رمز کاربر {uname}", min_len=10)
        ualgo = V.choice(user.get("algorithm", algo), "الگوریتم رمز کاربر",
                         ["sha256", "scrypt", "md5"], algo)
        if usecret:
            if ualgo == "md5":
                s.add(f"username {uname} privilege {priv} secret {usecret}")
            else:
                s.add(f"username {uname} privilege {priv} algorithm-type {ualgo} secret {usecret}")
        elif user.get("existing"):
            s.comment(f"کاربر موجود «{uname}» بدون تغییر رمز حفظ می‌شود")
        else:
            s.warn(f"برای کاربر «{uname}» رمزی تعیین نشده است.")
    s.blank()

    tz = c.get("timezone") or {}
    if tz.get("name"):
        s.comment("=== ساعت و همگام‌سازی زمان ===")
        tzname = V.name(tz.get("name", "UTC"), "نام منطقه زمانی")
        hours = V.integer(tz.get("hours", 0), "اختلاف ساعت", -23, 23, 0)
        minutes = V.integer(tz.get("minutes", 0), "اختلاف دقیقه", 0, 59, 0)
        s.add(f"clock timezone {tzname} {hours} {minutes}" if minutes
              else f"clock timezone {tzname} {hours}")

    ntp = c.get("ntp") or {}
    if ntp.get("enabled") and ntp.get("servers"):
        key_id = V.integer(ntp.get("key_id", 1), "شناسه کلید NTP", 1, 65535, 1)
        ntp_key = V.secret(ntp.get("key"), "کلید NTP", min_len=8)
        if ntp.get("authenticate") and ntp_key:
            s.add(f"ntp authentication-key {key_id} md5 {ntp_key}",
                  "ntp authenticate",
                  f"ntp trusted-key {key_id}")
        elif ntp.get("authenticate"):
            s.warn("احراز هویت NTP فعال است اما کلیدی وارد نشده؛ بدون احراز هویت تولید شد.")
        for srv in ntp["servers"]:
            ip = V.ipv4(srv.get("ip"), "آدرس سرور NTP")
            parts = [f"ntp server {ip}"]
            if ntp.get("authenticate") and ntp_key:
                parts.append(f"key {key_id}")
            if srv.get("prefer"):
                parts.append("prefer")
            s.add(" ".join(parts))
        src = c.get("ntp", {}).get("source_interface") or ""
        if src:
            s.add(f"ntp source {V.interface_name(src)}")
        s.add("ntp access-group peer 99") if ntp.get("restrict") else None
    s.blank()

    s.comment("=== بنرهای قانونی ===")
    for kind, key in (("login", "banner_login"), ("motd", "banner_motd"), ("exec", "banner_exec")):
        text = V.banner_text(c.get(key))
        if text:
            if any(ord(ch) > 127 for ch in text):
                s.warn(f"بنر «{kind}» شامل حروف غیرانگلیسی است؛ IOSهای قدیمی ممکن است "
                       "آن را درست نمایش ندهند. در صورت بروز مشکل، متن انگلیسی را نگه دارید.")
            s.add(f"banner {kind} {BANNER_DELIM}")
            s.add(*text.split("\n"))
            s.add(BANNER_DELIM)
    s.blank()

    s.comment("=== سرویس‌های مدیریتی وب ===")
    if c.get("http_server"):
        s.add("ip http server")
        s.warn("سرویس HTTP بدون رمزنگاری فعال شده است؛ توصیه می‌شود غیرفعال شود.")
    else:
        s.add("no ip http server")
    if c.get("https_server"):
        s.add("ip http secure-server",
              "ip http authentication local",
              "ip http secure-ciphersuite aes-128-cbc-sha aes-256-cbc-sha",
              "ip http max-connections 5",
              "ip http timeout-policy idle 60 life 300 requests 50")
    else:
        s.add("no ip http secure-server")
    return s


# =============================================================== بخش: مدیریت
def gen_management(intent: dict) -> Section:
    s = Section("management", "دسترسی مدیریتی و SSH")
    c = intent["management"]
    ssh = c.get("ssh") or {}

    if ssh.get("enabled", True):
        s.comment("=== SSH (تنها روش دسترسی مجاز) ===")
        modulus = V.integer(ssh.get("key_modulus", 4096), "طول کلید RSA", 1024, 4096, 4096)
        if modulus < 2048:
            s.warn("طول کلید RSA کمتر از ۲۰۴۸ بیت امن نیست.")
        keyname = V.name(ssh.get("keypair_name", "SSH-KEY"), "نام کلید")
        s.comment(f"ساخت کلید RSA {modulus} بیتی (در صورت وجود، دوباره ساخته نمی‌شود)")
        s.add(f"crypto key generate rsa modulus {modulus} label {keyname}")
        s.add(f"ip ssh rsa keypair-name {keyname}")
        s.add("ip ssh version 2")
        s.add(f"ip ssh time-out {V.integer(ssh.get('timeout', 60), 'مهلت SSH', 10, 120, 60)}")
        s.add("ip ssh authentication-retries "
              f"{V.integer(ssh.get('auth_retries', 3), 'تعداد تلاش SSH', 1, 5, 3)}")
        s.add("ip ssh maxstartups 5")
        if ssh.get("strong_ciphers", True):
            s.add("ip ssh server algorithm encryption aes256-gcm aes256-ctr aes192-ctr aes128-ctr",
                  "ip ssh server algorithm mac hmac-sha2-512 hmac-sha2-256",
                  "ip ssh server algorithm kex ecdh-sha2-nistp521 ecdh-sha2-nistp384 "
                  "diffie-hellman-group14-sha1",
                  "ip ssh server algorithm hostkey rsa-sha2-512 rsa-sha2-256")
        s.add(f"ip ssh dh min size {V.integer(ssh.get('dh_min_size', 2048), 'DH', 1024, 4096, 2048)}")
        s.add("ip ssh logging events")
    s.blank()

    vty = c.get("vty") or {}
    acl_name = V.name(vty.get("acl_name", "ACL-MGMT-ACCESS"), "نام ACL مدیریتی")
    sources = vty.get("allowed_sources") or []
    if sources:
        s.comment("=== ACL محدودسازی مبدأ دسترسی مدیریتی ===")
        s.add(f"no ip access-list standard {acl_name}")
        s.add(f"ip access-list standard {acl_name}")
        s.add(" remark === فقط شبکه‌های مدیریتی مجاز به اتصال هستند ===")
        for idx, src in enumerate(sources, start=1):
            cidr = V.ipv4_or_cidr(src, "مبدأ مجاز مدیریتی")
            if "/" in cidr:
                net, wc = _net_wildcard(cidr)
                s.add(f" {idx * 10} permit {net} {wc}")
            else:
                s.add(f" {idx * 10} permit host {cidr}")
        s.add(" deny   any log")
        s.blank()
    else:
        s.warn("هیچ محدودیت مبدأیی برای دسترسی مدیریتی تعریف نشده است.")

    s.comment("=== خطوط دسترسی ===")
    con = c.get("console") or {}
    s.add("line con 0",
          f" exec-timeout {V.integer(con.get('exec_timeout', 10), 'Exec timeout کنسول', 1, 60, 10)} 0",
          " logging synchronous" if con.get("logging_synchronous", True) else None,
          " login local",
          " transport preferred none")
    if c.get("aux_disabled", True):
        s.add("line aux 0", " no exec", " transport input none", " transport output none")

    vty_lines = V.safe_text(vty.get("lines", "0 15"), "شماره خطوط VTY", 16) or "0 15"
    if not all(p.isdigit() for p in vty_lines.split()):
        vty_lines = "0 15"
    s.add(f"line vty {vty_lines}",
          f" exec-timeout {V.integer(vty.get('exec_timeout', 10), 'Exec timeout', 1, 60, 10)} 0",
          " logging synchronous" if vty.get("logging_synchronous", True) else None,
          " login local",
          " transport input ssh" if not c.get("telnet_enabled") else " transport input ssh telnet",
          " transport output ssh",
          f" access-class {acl_name} in" if sources else None)
    if c.get("telnet_enabled"):
        s.warn("Telnet فعال است؛ ترافیک آن رمزنگاری نمی‌شود و باید غیرفعال گردد.")
    s.blank()

    if c.get("mgmt_ip"):
        s.comment("=== اینترفیس مدیریتی ===")
        vlan_id = V.vlan_id(c.get("mgmt_vlan", 99), "VLAN مدیریتی")
        ip = V.ipv4(c["mgmt_ip"], "آدرس IP مدیریتی")
        mask = V.ipv4_mask(c.get("mgmt_mask", "255.255.255.0"), "ماسک مدیریتی")
        s.add(f"interface Vlan{vlan_id}",
              f" description {V.safe_text(c.get('mgmt_description', 'MANAGEMENT'), 'توضیح', 60) or 'MANAGEMENT'}",
              f" ip address {ip} {mask}",
              " no ip redirects", " no ip proxy-arp", " no ip unreachables",
              " no shutdown")
        gw = V.ipv4(c.get("default_gateway"), "دروازه پیش‌فرض", allow_empty=True)
        if gw:
            if intent.get("routing", {}).get("ip_routing"):
                s.add(f"ip route 0.0.0.0 0.0.0.0 {gw}")
            else:
                s.add(f"ip default-gateway {gw}")
    return s


# ================================================================= بخش: VLAN
def gen_vlans(intent: dict) -> Section:
    s = Section("vlans", "شبکه‌های مجازی (VLAN)")
    c = intent["vlans"]

    mode = V.choice(c.get("vtp_mode", "transparent"), "حالت VTP",
                    ["transparent", "off", "server", "client"], "transparent")
    s.comment("=== VTP ===")
    if mode in ("transparent", "off"):
        s.add(f"vtp mode {mode}")
        s.comment("حالت transparent/off از انتشار ناخواسته پایگاه VLAN جلوگیری می‌کند")
    else:
        s.add(f"vtp mode {mode}")
        if c.get("vtp_domain"):
            s.add(f"vtp domain {V.name(c['vtp_domain'], 'دامنه VTP')}")
        s.add("vtp version 3")
        s.warn("حالت VTP server/client ریسک بازنویسی پایگاه VLAN را دارد؛ transparent امن‌تر است.")
    s.blank()

    s.comment("=== تعریف VLANها ===")
    seen: set[int] = set()
    for vlan in c.get("list", []):
        vid = V.vlan_id(vlan.get("id"), "شناسه VLAN")
        if vid in seen:
            continue
        seen.add(vid)
        vname = V.name(vlan.get("name") or f"VLAN{vid:04d}", "نام VLAN")
        s.add(f"vlan {vid}", f" name {vname}")

    native = V.vlan_id(c.get("native_vlan", 1000), "VLAN بومی")
    blackhole = V.vlan_id(c.get("blackhole_vlan", 999), "VLAN سیاه‌چاله")
    if native not in seen:
        s.add(f"vlan {native}", " name NATIVE-UNUSED")
    if blackhole not in seen:
        s.add(f"vlan {blackhole}", " name BLACKHOLE-PARKING")
    s.blank()

    s.comment("=== اینترفیس‌های مجازی (SVI) ===")
    for vlan in c.get("list", []):
        svi = vlan.get("svi") or {}
        if not svi.get("enabled") or not svi.get("ip"):
            continue
        vid = V.vlan_id(vlan.get("id"), "شناسه VLAN")
        s.add(f"interface Vlan{vid}",
              f" description {V.safe_text(svi.get('description') or vlan.get('name', ''), 'توضیح SVI', 60)}",
              f" ip address {V.ipv4(svi['ip'], 'آدرس SVI')} "
              f"{V.ipv4_mask(svi.get('mask', '255.255.255.0'), 'ماسک SVI')}",
              " no ip redirects", " no ip proxy-arp", " no ip unreachables",
              " no shutdown")
    s.blank()

    s.comment("=== VLAN پیش‌فرض و بومی ===")
    s.add(f"interface Vlan{native}", " description NATIVE-VLAN-UNUSED", " shutdown")
    s.add(f"interface Vlan{blackhole}", " description BLACKHOLE-UNUSED-PORTS", " shutdown")
    if c.get("shutdown_vlan1", True):
        s.add("interface Vlan1", " description *** UNUSED-DEFAULT-VLAN ***",
              " no ip address", " shutdown")
    return s


# ============================================================ بخش: اینترفیس‌ها
def _iface_defaults(intent: dict, kind: str) -> dict:
    return (intent["interfaces"].get("defaults") or {}).get(kind, {})


def gen_interfaces(intent: dict) -> Section:
    s = Section("interfaces", "پورت‌ها و اینترفیس‌ها")
    ic = intent["interfaces"]
    vlans = intent["vlans"]
    sec = intent["security"]
    dhcp = intent["dhcp"]
    acc_def = _iface_defaults(intent, "access")
    trk_def = _iface_defaults(intent, "trunk")
    native = V.vlan_id(vlans.get("native_vlan", 1000), "VLAN بومی")
    blackhole = V.vlan_id(sec.get("unused_ports_vlan") or vlans.get("blackhole_vlan", 999),
                          "VLAN سیاه‌چاله")
    allowed_all = sorted({V.vlan_id(v["id"], "VLAN") for v in vlans.get("list", [])} | {native})

    if not ic.get("list"):
        s.comment("هیچ پورتی تعریف نشده است.")
        s.comment("از بخش «پورت‌ها و اینترفیس‌ها» دکمه «ساخت خودکار پورت‌ها» را بزنید،")
        s.comment("یا پیکربندی فعلی دستگاه را بازخوانی کنید.")
        s.warn("فهرست پورت‌ها خالی است؛ هیچ دستوری برای اینترفیس‌ها تولید نشد.")
        return s

    unused: list[str] = []
    for port in ic.get("list", []):
        role = V.choice(port.get("role", "access-user"), "نقش پورت",
                        ["access-user", "access-voice", "access-server", "access-printer",
                         "access-ap", "access-switch", "trunk", "uplink", "routed", "unused"],
                        "access-user")
        ifname = V.interface_name(port.get("name"))
        if role == "unused":
            unused.append(ifname)
            continue

        s.add(f"interface {ifname}")
        desc = V.safe_text(port.get("description"), "توضیح پورت", 180)
        device_role = V.name(port.get("device_role"), "نقش دستگاه", allow_empty=True)
        if device_role and device_role != "unassigned":
            tag = f"[{device_role}]"
            desc = f"{tag} {desc}".strip() if tag not in desc else desc
            desc = V.safe_text(desc, "توضیح پورت", 180)
        if desc:
            s.add(f" description {desc}")

        if role == "routed":
            s.add(" no switchport")
            if port.get("ip_address"):
                s.add(f" ip address {V.ipv4(port['ip_address'], 'آدرس پورت')} "
                      f"{V.ipv4_mask(port.get('ip_mask', '255.255.255.252'), 'ماسک پورت')}")
            s.add(" no ip redirects", " no ip proxy-arp")
        elif role in ("trunk", "uplink", "access-ap"):
            _gen_trunk_port(s, port, trk_def, native, allowed_all, role, dhcp)
        else:
            _gen_access_port(s, port, acc_def, sec, dhcp, role, intent)

        if port.get("channel_group"):
            cg = V.integer(port["channel_group"], "شماره پورت‌چنل", 1, 128)
            s.add(f" channel-group {cg} mode active")

        s.add(" no shutdown" if port.get("enabled", True) else " shutdown")
        s.blank()

    if unused and sec.get("unused_ports_shutdown", True):
        s.comment("=== پورت‌های بلااستفاده: انتقال به VLAN سیاه‌چاله و خاموش‌سازی ===")
        for ifname in unused:
            s.add(f"interface {ifname}",
                  " description *** UNUSED - ADMINISTRATIVELY DISABLED ***",
                  " switchport mode access",
                  f" switchport access vlan {blackhole}",
                  " switchport nonegotiate",
                  " no cdp enable",
                  " no lldp transmit", " no lldp receive",
                  " shutdown")
        s.blank()
    return s


def _gen_access_port(s: Section, port: dict, d: dict, sec: dict,
                     dhcp: dict, role: str, intent: dict) -> None:
    s.add(" switchport mode access")
    avlan = V.integer(port.get("access_vlan", 0), "VLAN دسترسی", 0, 4094, 0)
    if avlan:
        s.add(f" switchport access vlan {V.vlan_id(avlan)}")
    else:
        s.warn(f"برای پورت {port.get('name')} هیچ VLAN دسترسی تعیین نشده است.")
    vvlan = V.integer(port.get("voice_vlan", 0), "VLAN صوت", 0, 4094, 0)
    if role == "access-voice" and vvlan:
        s.add(f" switchport voice vlan {V.vlan_id(vvlan)}")
    if d.get("nonegotiate", True):
        s.add(" switchport nonegotiate")

    # --- Port-Security
    ps_enabled = port.get("port_security", d.get("port_security", True))
    if ps_enabled and sec.get("port_security", True) and role != "access-server":
        maximum = V.integer(port.get("ps_maximum") or d.get("ps_maximum", 3),
                            "حداکثر MAC", 1, 132, 3)
        if role == "access-voice":
            maximum = max(maximum, 3)
        violation = V.choice(port.get("ps_violation") or d.get("ps_violation", "restrict"),
                             "سیاست تخلف", ["shutdown", "restrict", "protect"], "restrict")
        s.add(" switchport port-security",
              f" switchport port-security maximum {maximum}",
              f" switchport port-security violation {violation}")
        if role == "access-voice":
            s.add(" switchport port-security maximum 2 vlan access",
                  " switchport port-security maximum 1 vlan voice")
        if port.get("ps_sticky", d.get("ps_sticky", True)):
            s.add(" switchport port-security mac-address sticky")
        for mac in port.get("ps_static_macs", []) or []:
            s.add(f" switchport port-security mac-address {V.mac_address(mac)}")
        aging = V.integer(d.get("ps_aging_time", 10), "زمان کهنگی", 0, 1440, 10)
        if aging:
            s.add(f" switchport port-security aging time {aging}",
                  f" switchport port-security aging type "
                  f"{V.choice(d.get('ps_aging_type', 'inactivity'), 'نوع کهنگی', ['absolute', 'inactivity'], 'inactivity')}")

    # --- STP لبه
    if port.get("portfast", d.get("portfast", True)):
        s.add(" spanning-tree portfast")
    if port.get("bpduguard", d.get("bpduguard", True)):
        s.add(" spanning-tree bpduguard enable")
    if sec.get("root_guard_on_access", True):
        s.add(" spanning-tree guard root")

    # --- Storm Control
    if port.get("storm_control", d.get("storm_control", True)) and sec.get("storm_control", True):
        b = float(d.get("storm_broadcast", 1.0))
        m = float(d.get("storm_multicast", 1.0))
        s.add(f" storm-control broadcast level {b:.2f}",
              f" storm-control multicast level {m:.2f}",
              f" storm-control action {V.choice(d.get('storm_action', 'trap'), 'اقدام Storm', ['trap', 'shutdown'], 'trap')}")

    # --- حفاظت لایه ۲
    if dhcp.get("snooping", {}).get("enabled", True):
        rate = V.integer(d.get("dhcp_snoop_rate", 15), "نرخ DHCP", 1, 2048, 15)
        s.add(f" ip dhcp snooping limit rate {rate}")
    if dhcp.get("arp_inspection", {}).get("enabled", True):
        limit = V.integer(dhcp["arp_inspection"].get("rate_limit", 15), "نرخ ARP", 1, 2048, 15)
        s.add(f" ip arp inspection limit rate {limit}")
    if dhcp.get("ip_source_guard", {}).get("enabled", True):
        s.add(" ip verify source" + (" port-security"
                                     if dhcp["ip_source_guard"].get("port_security_mode") else ""))

    # --- کشف همسایه
    if not d.get("cdp", False):
        s.add(" no cdp enable")
    if not d.get("lldp", False):
        s.add(" no lldp transmit", " no lldp receive")

    # --- 802.1X
    if intent["aaa"].get("dot1x", {}).get("enabled") and port.get("dot1x", True):
        _gen_dot1x_port(s, intent)

    # --- سیاست Zero-Trust
    policy = port.get("zt_policy") or ""
    if policy and intent["zero_trust"].get("enabled"):
        acl = f"ACL-ZT-{policy.upper()}"
        if policy == "isolated":
            s.add(" switchport protected")
        else:
            s.add(f" ip access-group {acl} in")
    if port.get("protected"):
        s.add(" switchport protected")


def _gen_trunk_port(s: Section, port: dict, d: dict, native: int,
                    allowed_all: list[int], role: str, dhcp: dict) -> None:
    s.add(" switchport trunk encapsulation dot1q", " switchport mode trunk")
    s.add(f" switchport trunk native vlan {native}")
    try:
        allowed = V.vlan_list(port.get("allowed_vlans") or allowed_all)
    except V.ValidationError:
        allowed = allowed_all
    if allowed:
        s.add(f" switchport trunk allowed vlan {V.compact_vlan_list(allowed)}")
    else:
        s.warn(f"ترانک {port.get('name')} هیچ VLAN مجازی ندارد.")
    if d.get("nonegotiate", True):
        s.add(" switchport nonegotiate")
    if role in ("uplink", "trunk") and d.get("dhcp_snoop_trust", True):
        if dhcp.get("snooping", {}).get("enabled", True):
            s.add(" ip dhcp snooping trust")
        if dhcp.get("arp_inspection", {}).get("enabled", True):
            s.add(" ip arp inspection trust")
    guard = V.choice(d.get("stp_guard", "loop"), "محافظ STP", ["loop", "root", "none"], "loop")
    if guard != "none":
        s.add(f" spanning-tree guard {guard}")
    if role == "access-ap":
        s.add(" spanning-tree bpduguard enable")


def _gen_dot1x_port(s: Section, intent: dict) -> None:
    aaa = intent["aaa"]
    dot1x = aaa.get("dot1x", {})
    host_mode = V.choice(dot1x.get("host_mode", "multi-domain"), "حالت میزبان",
                         ["single-host", "multi-domain", "multi-auth", "multi-host"],
                         "multi-domain")
    if aaa.get("method", "ibns2") == "ibns2":
        s.add(" access-session closed" if dot1x.get("closed_mode", True) else None,
              " access-session port-control auto",
              f" access-session host-mode {host_mode}",
              " authentication periodic",
              f" authentication timer reauthenticate "
              f"{V.integer(dot1x.get('reauth_timer', 7200), 'بازه احراز مجدد', 60, 65535, 7200)}",
              " mab" if dot1x.get("mab", True) else None,
              " dot1x pae authenticator",
              f" dot1x timeout tx-period {V.integer(dot1x.get('tx_period', 7), 'tx-period', 1, 65535, 7)}",
              f" dot1x max-reauth-req {V.integer(dot1x.get('max_reauth', 2), 'max-reauth', 1, 10, 2)}",
              " service-policy type control subscriber POLICY-DOT1X-MAB")
    else:
        s.add(" authentication port-control auto",
              f" authentication host-mode {host_mode}",
              f" authentication order {V.choice(dot1x.get('order', 'dot1x mab'), 'ترتیب', ['dot1x mab', 'mab dot1x'], 'dot1x mab')}",
              " authentication priority dot1x mab",
              " authentication periodic",
              " authentication violation restrict",
              " mab" if dot1x.get("mab", True) else None,
              " dot1x pae authenticator")


# ============================================================= بخش: پورت‌چنل
def gen_portchannels(intent: dict) -> Section:
    s = Section("portchannels", "پورت‌چنل (EtherChannel)")
    if not intent.get("portchannels", {}).get("list"):
        s.comment("هیچ پورت‌چنلی تعریف نشده است.")
        return s
    for pc in intent.get("portchannels", {}).get("list", []):
        num = V.integer(pc.get("id"), "شماره پورت‌چنل", 1, 128)
        s.add(f"interface Port-channel{num}")
        desc = V.safe_text(pc.get("description"), "توضیح", 180)
        if desc:
            s.add(f" description {desc}")
        if pc.get("mode", "trunk") == "trunk":
            allowed = V.vlan_list(pc.get("allowed_vlans") or [])
            s.add(" switchport trunk encapsulation dot1q", " switchport mode trunk",
                  f" switchport trunk native vlan {V.vlan_id(intent['vlans'].get('native_vlan', 1000))}")
            if allowed:
                s.add(f" switchport trunk allowed vlan {V.compact_vlan_list(allowed)}")
            s.add(" switchport nonegotiate", " ip dhcp snooping trust",
                  " ip arp inspection trust", " spanning-tree guard loop")
        else:
            s.add(" switchport mode access",
                  f" switchport access vlan {V.vlan_id(pc.get('access_vlan', 1))}")
        s.add(" no shutdown")
        protocol = V.choice(pc.get("protocol", "lacp"), "پروتکل", ["lacp", "pagp", "on"], "lacp")
        mode = {"lacp": "active", "pagp": "desirable", "on": "on"}[protocol]
        for member in pc.get("members", []):
            s.add(f"interface {V.interface_name(member)}",
                  f" channel-protocol {protocol}" if protocol != "on" else None,
                  f" channel-group {num} mode {mode}",
                  " no shutdown")
        s.blank()
    return s


# ================================================================= بخش: DHCP
def gen_dhcp(intent: dict) -> Section:
    s = Section("dhcp", "سرویس و حفاظت DHCP")
    c = intent["dhcp"]

    snoop = c.get("snooping") or {}
    if snoop.get("enabled", True):
        s.comment("=== DHCP Snooping ===")
        s.add("ip dhcp snooping")
        vlans = V.vlan_list(snoop.get("vlans") or
                            [v["id"] for v in intent["vlans"].get("list", [])])
        if vlans:
            s.add(f"ip dhcp snooping vlan {V.compact_vlan_list(vlans)}")
        else:
            s.warn("DHCP Snooping فعال است اما هیچ VLANی برای آن انتخاب نشده.")
        if snoop.get("option82"):
            s.add("ip dhcp snooping information option",
                  "ip dhcp snooping information option allow-untrusted")
            s.warn("Option-82 روی پورت‌های نامطمئن فعال است؛ در سوئیچ دسترسی معمولاً باید خاموش باشد.")
        else:
            s.add("no ip dhcp snooping information option")
        if snoop.get("verify_mac", True):
            s.add("ip dhcp snooping verify mac-address")
        db = V.device_path(snoop.get("database"), "مسیر پایگاه Snooping")
        if db:
            s.add(f"ip dhcp snooping database {db}",
                  f"ip dhcp snooping database write-delay "
                  f"{V.integer(snoop.get('database_timeout', 300), 'تأخیر نوشتن', 15, 86400, 300)}")
        s.blank()

    arp = c.get("arp_inspection") or {}
    if arp.get("enabled", True):
        s.comment("=== Dynamic ARP Inspection ===")
        vlans = V.vlan_list(arp.get("vlans") or
                            [v["id"] for v in intent["vlans"].get("list", [])])
        if vlans:
            s.add(f"ip arp inspection vlan {V.compact_vlan_list(vlans)}")
        validate = [v for v in (arp.get("validate") or [])
                    if v in ("src-mac", "dst-mac", "ip")]
        if validate:
            order = [v for v in ("src-mac", "dst-mac", "ip") if v in validate]
            s.add(f"ip arp inspection validate {' '.join(order)}")
        s.add("ip arp inspection log-buffer entries 256",
              "ip arp inspection log-buffer logs 10 interval 10")
        s.blank()

    if c.get("ip_source_guard", {}).get("enabled", True):
        s.comment("=== IP Source Guard روی پورت‌های دسترسی فعال شده است ===")
        s.blank()

    if c.get("server_enabled") and c.get("pools"):
        s.comment("=== سرور DHCP داخلی ===")
        s.add("ip dhcp bootp ignore")
        for ex in c.get("excluded", []):
            start = V.ipv4(ex.get("start"), "ابتدای بازه مستثنی")
            end = V.ipv4(ex.get("end") or ex.get("start"), "انتهای بازه مستثنی")
            s.add(f"ip dhcp excluded-address {start}" if start == end
                  else f"ip dhcp excluded-address {start} {end}")
        for pool in c["pools"]:
            pname = V.name(pool.get("name"), "نام Pool")
            net = V.ipv4_network(pool.get("network"), pool.get("mask"), f"شبکه Pool {pname}")
            s.add(f"ip dhcp pool {pname}",
                  f" network {net.network_address} {net.netmask}")
            gw = V.ipv4(pool.get("gateway"), "دروازه Pool", allow_empty=True)
            if gw:
                if ipaddress.IPv4Address(gw) not in net:
                    s.warn(f"دروازه {gw} داخل شبکه {net} نیست.")
                s.add(f" default-router {gw}")
            dns = [V.ipv4(d, "DNS") for d in (pool.get("dns") or []) if d]
            if dns:
                s.add(f" dns-server {' '.join(dns[:8])}")
            dom = V.domain(pool.get("domain"))
            if dom:
                s.add(f" domain-name {dom}")
            days = V.integer(pool.get("lease_days", 0), "روز اجاره", 0, 365, 0)
            hours = V.integer(pool.get("lease_hours", 8), "ساعت اجاره", 0, 23, 8)
            mins = V.integer(pool.get("lease_minutes", 0), "دقیقه اجاره", 0, 59, 0)
            s.add(" lease infinite" if pool.get("lease_infinite") else f" lease {days} {hours} {mins}")
            opt150 = [V.ipv4(o, "Option 150") for o in (pool.get("option150") or []) if o]
            if opt150:
                s.add(f" option 150 ip {' '.join(opt150[:4])}")
            if pool.get("option43"):
                s.add(f" option 43 hex {V.name(pool['option43'], 'Option 43')}")
            s.blank()

    excluded_ports = [p for p in (c.get("excluded_ports") or []) if p]
    if excluded_ports:
        acl = V.name(c.get("exclude_acl_name") or "ACL-NO-DHCP", "نام ACL استثنای DHCP")
        s.comment("=== پورت‌های مستثنی از DHCP ===")
        s.comment("درخواست DHCP از این پورت‌ها مسدود و نرخ آن صفر می‌شود")
        s.add(f"no ip access-list extended {acl}",
              f"ip access-list extended {acl}",
              " remark === مسدودسازی DHCP روی پورت‌های با آدرس ثابت ===",
              " deny   udp any eq bootpc any eq bootps log-input",
              " deny   udp any eq bootps any eq bootpc log-input",
              " permit ip any any")
        for ifname in excluded_ports:
            s.add(f"interface {V.interface_name(ifname)}",
                  f" ip access-group {acl} in")
            if (c.get("snooping") or {}).get("enabled", True):
                s.add(" ip dhcp snooping limit rate 0")
        s.blank()

    relay = c.get("relay") or {}
    if relay.get("enabled") and relay.get("helpers"):
        s.comment("=== DHCP Relay ===")
        helpers = [V.ipv4(h, "آدرس Helper") for h in relay["helpers"]]
        per_vlan = relay.get("per_vlan") or {}
        targets = per_vlan.keys() if per_vlan else [
            str(v["id"]) for v in intent["vlans"].get("list", [])
            if (v.get("svi") or {}).get("enabled")
        ]
        for vid in targets:
            s.add(f"interface Vlan{V.vlan_id(vid)}")
            for h in (per_vlan.get(vid) or helpers):
                s.add(f" ip helper-address {V.ipv4(h, 'Helper')}")
        s.add("ip dhcp relay information trust-all" if relay.get("trust_all") else None)
    return s


# ================================================================== بخش: STP
def gen_stp(intent: dict) -> Section:
    s = Section("stp", "درخت پوشا (Spanning-Tree)")
    c = intent["stp"]
    mode = V.choice(c.get("mode", "rapid-pvst"), "حالت STP",
                    ["rapid-pvst", "mst", "pvst"], "rapid-pvst")
    s.comment("=== حالت و اولویت ===")
    s.add(f"spanning-tree mode {mode}")
    if mode == "pvst":
        s.warn("حالت PVST کند است؛ rapid-pvst یا mst توصیه می‌شود.")
    if c.get("extend_system_id", True):
        s.add("spanning-tree extend system-id")

    role = V.choice(c.get("role", "access"), "نقش STP",
                    ["root-primary", "root-secondary", "access"], "access")
    vlan_range = V.safe_text(c.get("root_vlans", "1-4094"), "محدوده VLAN", 64) or "1-4094"
    if mode == "mst":
        s.add("spanning-tree mst configuration",
              f" name {V.name(c.get('mst', {}).get('name', 'REGION1'), 'نام MST')}",
              f" revision {V.integer(c.get('mst', {}).get('revision', 1), 'ویرایش MST', 0, 65535, 1)}")
        for inst in c.get("mst", {}).get("instances", []):
            iid = V.integer(inst.get("id"), "نمونه MST", 0, 4094)
            vl = V.vlan_list(inst.get("vlans") or [])
            if vl:
                s.add(f" instance {iid} vlan {V.compact_vlan_list(vl)}")
        if role == "root-primary":
            s.add("spanning-tree mst 0 root primary")
        elif role == "root-secondary":
            s.add("spanning-tree mst 0 root secondary")
    else:
        if role == "root-primary":
            s.add(f"spanning-tree vlan {vlan_range} root primary")
        elif role == "root-secondary":
            s.add(f"spanning-tree vlan {vlan_range} root secondary")
        else:
            prio = V.integer(c.get("priority", 32768), "اولویت STP", 0, 61440, 32768)
            prio = (prio // 4096) * 4096
            s.add(f"spanning-tree vlan {vlan_range} priority {prio}")
    s.blank()

    s.comment("=== محافظ‌های STP ===")
    if c.get("portfast_default"):
        s.add("spanning-tree portfast default")
        s.warn("PortFast سراسری فعال است؛ فقط در صورتی که هیچ سوئیچی به پورت‌های دسترسی وصل نیست.")
    if c.get("bpduguard_default", True):
        s.add("spanning-tree portfast bpduguard default")
    if c.get("loopguard_default", True):
        s.add("spanning-tree loopguard default")
    if c.get("bpdufilter_default"):
        s.add("spanning-tree portfast bpdufilter default")
        s.warn("BPDU Filter سراسری خطرناک است و می‌تواند حلقه ایجاد کند.")
    s.blank()

    udld = c.get("udld") or {}
    if udld.get("enabled", True):
        s.comment("=== UDLD ===")
        s.add(f"udld {V.choice(udld.get('mode', 'aggressive'), 'حالت UDLD', ['enable', 'aggressive'], 'aggressive')}")
    s.blank()

    err = c.get("errdisable_recovery") or {}
    if err.get("enabled", True):
        s.comment("=== بازیابی خودکار Errdisable ===")
        valid = {"bpduguard", "psecure-violation", "link-flap", "dhcp-rate-limit",
                 "arp-inspection", "storm-control", "udld", "loopback", "security-violation",
                 "channel-misconfig", "pagp-flap", "dtp-flap", "gbic-invalid", "l2ptguard",
                 "mac-limit", "port-mode-failure", "sfp-config-mismatch", "unicast-flood",
                 "vmps", "inline-power"}
        for cause in err.get("causes", []):
            if cause in valid:
                s.add(f"errdisable recovery cause {cause}")
        s.add(f"errdisable recovery interval "
              f"{V.integer(err.get('interval', 300), 'بازه بازیابی', 30, 86400, 300)}")
    return s


# ================================================================ بخش: امنیت
def gen_security(intent: dict) -> Section:
    s = Section("security", "سخت‌سازی امنیتی")
    c = intent["security"]

    s.comment("=== غیرفعال‌سازی سرویس‌های پرخطر ===")
    disable_map = {
        "service finger": "no service finger",
        "ip bootp server": "no ip bootp server",
        "ip source-route": "no ip source-route",
        "ip gratuitous-arps": "no ip gratuitous-arps",
        "service config": "no service config",
        "ip identd": "no ip identd",
        "boot network": "no boot network",
    }
    for item in c.get("disable_services", []):
        if item in disable_map:
            s.add(disable_map[item])
    s.add("no ip finger", "no service dhcp" if c.get("disable_dhcp_service") else None)
    s.blank()

    s.comment("=== پروتکل‌های کشف همسایه ===")
    if c.get("disable_cdp_global"):
        s.add("no cdp run")
    else:
        s.add("cdp run")
        s.comment("CDP فقط روی پورت‌های آپلینک فعال می‌ماند (روی پورت‌های دسترسی خاموش است)")
    if c.get("disable_lldp_global"):
        s.add("no lldp run")
    else:
        s.add("lldp run")
    s.blank()

    lb = c.get("login_block") or {}
    if lb.get("enabled", True):
        s.comment("=== محافظت در برابر حملات حدس گذرواژه ===")
        s.add(f"login block-for {V.integer(lb.get('block_for', 300), 'مدت قفل', 1, 65535, 300)} "
              f"attempts {V.integer(lb.get('attempts', 3), 'تعداد تلاش', 1, 65535, 3)} "
              f"within {V.integer(lb.get('within', 60), 'بازه', 1, 65535, 60)}",
              "login delay 3", "login on-failure log", "login on-success log")
    s.blank()

    if c.get("control_plane_policing", True):
        s.comment("=== حفاظت از Control-Plane ===")
        s.add("ip access-list extended ACL-CoPP-MGMT",
              " remark ترافیک مدیریتی مجاز به سمت CPU",
              " permit tcp any any eq 22",
              " permit udp any any eq snmp",
              " permit udp any any eq ntp",
              " permit icmp any any echo",
              " permit icmp any any echo-reply",
              "class-map match-all CM-CoPP-MGMT",
              " match access-group name ACL-CoPP-MGMT",
              "policy-map PM-CoPP",
              " class CM-CoPP-MGMT",
              "  police 512000 conform-action transmit exceed-action drop",
              " class class-default",
              "  police 128000 conform-action transmit exceed-action drop",
              "control-plane",
              " service-policy input PM-CoPP")
        s.blank()

    if c.get("ipv6_hardening", True):
        s.comment("=== سخت‌سازی IPv6 ===")
        s.add("ipv6 nd raguard policy POLICY-RA-GUARD",
              " device-role host",
              "vlan configuration 1-4094",
              " ipv6 nd raguard attach-policy POLICY-RA-GUARD",
              " ipv6 dhcp guard attach-policy default")
        s.blank()

    snmp = c.get("snmp") or {}
    if snmp.get("enabled"):
        s.comment("=== SNMP ===")
        if snmp.get("disable_v1v2", True):
            s.comment("حذف community‌های نسخه ۱ و ۲c (در صورت وجود)")
            s.add("no snmp-server community public", "no snmp-server community private")
        version = V.choice(snmp.get("version", "v3"), "نسخه SNMP", ["v3", "v2c"], "v3")
        acl = V.name(snmp.get("acl_name", "ACL-SNMP"), "نام ACL SNMP")
        if snmp.get("allowed_sources"):
            s.add(f"no ip access-list standard {acl}", f"ip access-list standard {acl}")
            for idx, src in enumerate(snmp["allowed_sources"], start=1):
                cidr = V.ipv4_or_cidr(src, "مبدأ SNMP")
                if "/" in cidr:
                    net, wc = _net_wildcard(cidr)
                    s.add(f" {idx * 10} permit {net} {wc}")
                else:
                    s.add(f" {idx * 10} permit host {cidr}")
            s.add(" deny   any log")
        if version == "v3":
            view = V.name(snmp.get("view", "SNMP-VIEW"), "نام View")
            group = V.name(snmp.get("v3_group", "SNMP-RO-GROUP"), "نام گروه")
            user = V.name(snmp.get("v3_user", "snmpmon"), "کاربر SNMP")
            auth_key = V.secret(snmp.get("auth_key"), "کلید احراز هویت SNMP", min_len=8)
            priv_key = V.secret(snmp.get("priv_key"), "کلید رمزنگاری SNMP", min_len=8)
            s.add(f"snmp-server view {view} iso included",
                  f"snmp-server view {view} internet included",
                  f"snmp-server group {group} v3 priv read {view}"
                  + (f" access {acl}" if snmp.get("allowed_sources") else ""))
            if auth_key and priv_key:
                auth = V.choice(snmp.get("auth_proto", "sha"), "پروتکل احراز", ["sha", "md5"], "sha")
                priv = V.choice(snmp.get("priv_proto", "aes 128"), "پروتکل رمز",
                                ["aes 128", "aes 192", "aes 256", "des", "3des"], "aes 128")
                s.add(f"snmp-server user {user} {group} v3 auth {auth} {auth_key} priv {priv} {priv_key}")
            else:
                s.warn("کاربر SNMPv3 بدون کلید احراز هویت/رمزنگاری ساخته نشد.")
        else:
            s.warn("SNMP نسخه 2c رمزنگاری ندارد؛ استفاده از v3 اکیداً توصیه می‌شود.")
        for host in snmp.get("trap_hosts", []):
            hip = V.ipv4(host.get("ip"), "آدرس Trap")
            s.add(f"snmp-server host {hip} version 3 priv "
                  f"{V.name(snmp.get('v3_user', 'snmpmon'), 'کاربر')}")
        s.add("snmp-server enable traps snmp authentication coldstart warmstart linkdown linkup",
              "snmp-server enable traps port-security",
              "snmp-server enable traps errdisable",
              "snmp-server enable traps config",
              "snmp-server enable traps dhcp-snooping",
              "snmp-server trap-source " + V.interface_name(snmp["source_interface"])
              if snmp.get("source_interface") else None)
        if snmp.get("location"):
            s.add(f"snmp-server location {V.safe_text(snmp['location'], 'مکان', 60)}")
        if snmp.get("contact"):
            s.add(f"snmp-server contact {V.safe_text(snmp['contact'], 'تماس', 60)}")
    else:
        s.comment("=== SNMP غیرفعال ===")
        s.add("no snmp-server")
    return s


# ============================================================ بخش: AAA/802.1X
def gen_aaa(intent: dict) -> Section:
    s = Section("aaa", "AAA، RADIUS و 802.1X")
    c = intent["aaa"]
    if not c.get("enabled"):
        s.comment("AAA متمرکز غیرفعال است؛ احراز هویت محلی استفاده می‌شود.")
        return s

    group = V.name(c.get("group_name", "RADIUS-SRV"), "نام گروه RADIUS")
    servers = c.get("radius_servers") or []
    s.comment("=== سرورهای RADIUS ===")
    for srv in servers:
        sname = V.name(srv.get("name") or "RAD", "نام سرور")
        sip = V.ipv4(srv.get("ip"), "آدرس سرور RADIUS")
        akey = V.secret(srv.get("key"), f"کلید سرور {sname}", min_len=10)
        s.add(f"radius server {sname}",
              f" address ipv4 {sip} auth-port {V.integer(srv.get('auth_port', 1812), 'پورت احراز', 1, 65535, 1812)} "
              f"acct-port {V.integer(srv.get('acct_port', 1813), 'پورت حسابداری', 1, 65535, 1813)}",
              " timeout 5", " retransmit 2",
              f" key {akey}" if akey else None,
              " automate-tester username radius-probe probe-on" if srv.get("probe") else None)
        if not akey:
            s.warn(f"سرور RADIUS «{sname}» بدون کلید مشترک تنظیم شد.")
    if servers:
        s.add(f"aaa group server radius {group}")
        for srv in servers:
            s.add(f" server name {V.name(srv.get('name') or 'RAD', 'نام سرور')}")
        s.add(" deadtime 15")
        src = c.get("source_interface")
        if src:
            s.add(f" ip radius source-interface {V.interface_name(src)}")
    else:
        s.warn("هیچ سرور RADIUS تعریف نشده است.")
    s.add("radius-server dead-criteria time 10 tries 3",
          "radius-server attribute 6 on-for-login-auth",
          "radius-server attribute 8 include-in-access-req",
          "radius-server attribute 25 access-request include")
    s.blank()

    s.comment("=== مدل AAA ===")
    fallback = " local" if c.get("fallback_local", True) else ""
    s.add("aaa new-model",
          f"aaa authentication login default group {group}{fallback}",
          f"aaa authentication enable default group {group} enable",
          f"aaa authorization exec default group {group}{fallback}",
          f"aaa authorization network default group {group}",
          f"aaa accounting exec default start-stop group {group}",
          f"aaa accounting system default start-stop group {group}",
          "aaa session-id common")
    if c.get("dot1x", {}).get("enabled"):
        s.add(f"aaa authentication dot1x default group {group}",
              f"aaa accounting dot1x default start-stop group {group}")
    s.blank()

    coa = c.get("coa") or {}
    if coa.get("enabled", True) and servers:
        s.comment("=== Change of Authorization (قرنطینه آنی) ===")
        s.add("aaa server radius dynamic-author")
        for srv in servers:
            sip = V.ipv4(srv.get("ip"), "آدرس سرور")
            akey = V.secret(srv.get("key"), "کلید", min_len=10)
            s.add(f" client {sip}" + (f" server-key {akey}" if akey else ""))
        s.add(f" port {V.integer(coa.get('port', 1700), 'پورت CoA', 1, 65535, 1700)}",
              " auth-type any")
        s.blank()

    dot1x = c.get("dot1x") or {}
    if dot1x.get("enabled"):
        s.comment("=== 802.1X سراسری ===")
        s.add("dot1x system-auth-control", "dot1x critical eapol",
              "authentication critical recovery delay 2000")
        if c.get("method", "ibns2") == "ibns2":
            s.add("authentication convert-to new-style forced")
            s.blank()
            _gen_ibns2(s, intent)
        else:
            s.warn("مدل legacy منسوخ است؛ IBNS 2.0 روش توصیه‌شده سیسکو است.")
    return s


def _gen_ibns2(s: Section, intent: dict) -> None:
    dot1x = intent["aaa"]["dot1x"]
    s.comment("=== معماری IBNS 2.0 (روش مدرن سیسکو) ===")
    s.add("class-map type control subscriber match-all CM-DOT1X",
          " match method dot1x",
          "class-map type control subscriber match-all CM-DOT1X-FAILED",
          " match method dot1x",
          " match result-type method dot1x authoritative",
          "class-map type control subscriber match-all CM-DOT1X-NO-RESP",
          " match method dot1x",
          " match result-type method dot1x agent-not-found",
          "class-map type control subscriber match-all CM-MAB",
          " match method mab",
          "class-map type control subscriber match-all CM-MAB-FAILED",
          " match method mab",
          " match result-type method mab authoritative",
          "class-map type control subscriber match-any CM-AAA-DOWN",
          " match result-type aaa-timeout")
    s.blank()
    s.add("policy-map type control subscriber POLICY-DOT1X-MAB",
          " event session-started match-all",
          "  10 class always do-until-failure",
          "   10 authenticate using dot1x priority 10",
          " event authentication-failure match-first",
          "  5 class CM-AAA-DOWN do-until-failure",
          "   10 authorize",
          "   20 activate service-template CRITICAL-ACCESS",
          "   30 terminate dot1x",
          "   40 terminate mab",
          "  10 class CM-DOT1X-NO-RESP do-until-failure",
          "   10 terminate dot1x",
          "   20 authenticate using mab priority 20",
          "  20 class CM-MAB-FAILED do-until-failure",
          "   10 terminate mab",
          "   20 authentication-restart 60")
    if dot1x.get("auth_fail_vlan"):
        s.add("  30 class CM-DOT1X-FAILED do-until-failure",
              "   10 terminate dot1x",
              "   20 activate service-template AUTH-FAIL-ACCESS",
              "   30 authentication-restart 60")
    s.add(" event agent-found match-all",
          "  10 class always do-until-failure",
          "   10 terminate mab",
          "   20 authenticate using dot1x priority 10",
          " event authentication-success match-all",
          "  10 class always do-until-failure",
          "   10 activate service-template DEFAULT-ACCESS",
          " event violation match-all",
          "  10 class always do-all",
          "   10 restrict")
    s.blank()
    s.comment("=== Service Templateها ===")
    s.add("service-template DEFAULT-ACCESS",
          f" inactivity-timer {V.integer(dot1x.get('inactivity_timer', 300), 'تایمر بی‌کاری', 1, 65535, 300)}")
    if dot1x.get("critical_vlan"):
        s.add("service-template CRITICAL-ACCESS",
              f" vlan {V.vlan_id(dot1x['critical_vlan'], 'VLAN بحرانی')}")
    else:
        s.add("service-template CRITICAL-ACCESS", " voice vlan")
    if dot1x.get("auth_fail_vlan"):
        s.add("service-template AUTH-FAIL-ACCESS",
              f" vlan {V.vlan_id(dot1x['auth_fail_vlan'], 'VLAN شکست احراز')}")
    if dot1x.get("guest_vlan"):
        s.add("service-template GUEST-ACCESS",
              f" vlan {V.vlan_id(dot1x['guest_vlan'], 'VLAN مهمان')}")
    s.blank()
    s.comment("=== Template قابل استفاده روی پورت‌های دسترسی ===")
    s.add("template TEMPLATE-DOT1X-ACCESS",
          " dot1x pae authenticator",
          " mab",
          " access-session closed" if dot1x.get("closed_mode", True) else None,
          " access-session port-control auto",
          f" access-session host-mode {dot1x.get('host_mode', 'multi-domain')}",
          " service-policy type control subscriber POLICY-DOT1X-MAB")


# =========================================================== بخش: Zero-Trust
ZT_DESCRIPTIONS = {
    "full-access": "دسترسی کامل",
    "internet-only": "فقط اینترنت – مسدودسازی شبکه داخلی",
    "internal-only": "فقط شبکه داخلی – بدون اینترنت",
    "restricted": "محدود به مقصدهای مشخص",
    "quarantine": "قرنطینه",
    "isolated": "ایزوله پورت‌به‌پورت",
}


def gen_zero_trust(intent: dict) -> Section:
    s = Section("zero_trust", "سیاست‌های دسترسی Zero-Trust")
    c = intent["zero_trust"]
    if not c.get("enabled"):
        s.comment("سیاست Zero-Trust غیرفعال است.")
        return s

    internal = c.get("internal_networks") or ["10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16"]
    dns = [V.ipv4(d, "DNS") for d in (c.get("dns_servers") or []) if d]
    used_policies = {a.get("policy") for a in c.get("assignments", []) if a.get("policy")}
    used_policies |= {p.get("type") for p in c.get("policies", []) if p.get("type")}

    s.comment("=== لیست‌های دسترسی سیاست‌محور ===")

    if "internet-only" in used_policies:
        name = "ACL-ZT-INTERNET-ONLY"
        s.add(f"no ip access-list extended {name}", f"ip access-list extended {name}",
              " remark === Zero-Trust: دسترسی باز به اینترنت، مسدودسازی کامل شبکه داخلی ===",
              " permit udp any eq bootpc any eq bootps")
        for d in dns:
            s.add(f" permit udp any host {d} eq domain", f" permit tcp any host {d} eq domain")
        for net in internal:
            cidr = V.ipv4_or_cidr(net, "شبکه داخلی")
            if "/" in cidr:
                n, wc = _net_wildcard(cidr)
                s.add(f" deny   ip any {n} {wc} log-input")
            else:
                s.add(f" deny   ip any host {cidr} log-input")
        s.add(" permit ip any any")
        s.blank()

    if "internal-only" in used_policies:
        name = "ACL-ZT-INTERNAL-ONLY"
        s.add(f"no ip access-list extended {name}", f"ip access-list extended {name}",
              " remark === Zero-Trust: فقط منابع داخلی، بدون اینترنت ===",
              " permit udp any eq bootpc any eq bootps")
        for d in dns:
            s.add(f" permit udp any host {d} eq domain")
        for net in internal:
            cidr = V.ipv4_or_cidr(net, "شبکه داخلی")
            if "/" in cidr:
                n, wc = _net_wildcard(cidr)
                s.add(f" permit ip any {n} {wc}")
            else:
                s.add(f" permit ip any host {cidr}")
        s.add(" deny   ip any any log-input")
        s.blank()

    if "quarantine" in used_policies:
        name = "ACL-ZT-QUARANTINE"
        s.add(f"no ip access-list extended {name}", f"ip access-list extended {name}",
              " remark === Zero-Trust: قرنطینه – فقط DHCP و سرور اصلاح ===",
              " permit udp any eq bootpc any eq bootps")
        for d in dns:
            s.add(f" permit udp any host {d} eq domain")
        for host in (c.get("remediation_hosts") or []):
            s.add(f" permit ip any host {V.ipv4(host, 'سرور اصلاح')}")
        s.add(" deny   ip any any log-input")
        s.blank()

    if "full-access" in used_policies:
        s.add("no ip access-list extended ACL-ZT-FULL-ACCESS",
              "ip access-list extended ACL-ZT-FULL-ACCESS",
              " remark === دسترسی کامل با ثبت ترافیک مشکوک ===",
              " deny   ip any any fragments log-input",
              " permit ip any any")
        s.blank()

    for pol in c.get("policies", []):
        if pol.get("type") != "restricted":
            continue
        pname = V.name(pol.get("name") or "CUSTOM", "نام سیاست").upper()
        aclname = f"ACL-ZT-{pname}"
        s.add(f"no ip access-list extended {aclname}", f"ip access-list extended {aclname}",
              f" remark === سیاست محدود: {V.safe_text(pol.get('description'), 'توضیح', 80)} ===",
              " permit udp any eq bootpc any eq bootps")
        for d in dns:
            s.add(f" permit udp any host {d} eq domain")
        for rule in pol.get("rules", []):
            proto = V.choice(rule.get("protocol", "ip"), "پروتکل",
                             ["ip", "tcp", "udp", "icmp"], "ip")
            dst = V.ipv4_or_cidr(rule.get("destination", "0.0.0.0/0"), "مقصد")
            if "/" in dst:
                n, wc = _net_wildcard(dst)
                dst_part = "any" if n == "0.0.0.0" and wc == "255.255.255.255" else f"{n} {wc}"
            else:
                dst_part = f"host {dst}"
            port = rule.get("port")
            port_part = ""
            if port and proto in ("tcp", "udp"):
                port_part = f" eq {V.integer(port, 'پورت مقصد', 1, 65535)}"
            action = V.choice(rule.get("action", "permit"), "اقدام", ["permit", "deny"], "permit")
            s.add(f" {action} {proto} any {dst_part}{port_part}")
        s.add(" deny   ip any any log-input")
        s.blank()

    s.comment("=== اعمال سیاست روی پورت‌ها ===")
    for assign in c.get("assignments", []):
        ifname = V.interface_name(assign.get("interface"))
        policy = V.choice(assign.get("policy", "isolated"), "سیاست",
                          ["full-access", "internet-only", "internal-only",
                           "restricted", "quarantine", "isolated"], "isolated")
        s.add(f"interface {ifname}",
              f" description ZT:{policy} - {ZT_DESCRIPTIONS.get(policy, '')}")
        if policy == "isolated":
            s.add(" switchport protected")
        elif policy == "restricted":
            custom = assign.get("acl") or "ACL-ZT-CUSTOM"
            s.add(f" ip access-group {V.name(custom, 'نام ACL')} in")
        else:
            s.add(f" ip access-group ACL-ZT-{policy.upper().replace('_', '-')} in")

    for ifname in c.get("protected_ports", []):
        s.add(f"interface {V.interface_name(ifname)}", " switchport protected")

    if c.get("isolation_vlan"):
        s.blank()
        s.comment("=== VLAN ایزوله ===")
        vid = V.vlan_id(c["isolation_vlan"], "VLAN ایزوله")
        s.add(f"vlan {vid}", " name ZT-ISOLATION")
    return s


# ================================================ بخش: دسترسی از خارج شبکه
def gen_external_access(intent: dict) -> Section:
    """فهرست آدرس‌های مجاز برای ورود از خارج از شبکه‌های این سوئیچ."""
    s = Section("external_access", "دسترسی از خارج از شبکه")
    c = intent.get("external_access") or {}
    if not c.get("enabled"):
        s.comment("کنترل دسترسی از خارج غیرفعال است.")
        return s

    acl = V.name(c.get("acl_name") or "ACL-EXTERNAL-IN", "نام ACL دسترسی خارجی")
    sources = [src for src in (c.get("sources") or [])
               if src.get("cidr") and src.get("enabled", True)]
    if not sources:
        s.warn("کنترل دسترسی خارجی فعال است اما هیچ آدرس مجازی تعریف نشده؛ "
               "با رفتار پیش‌فرض «مسدود»، تمام ترافیک ورودی بسته می‌شود.")

    s.comment("=== فهرست آدرس‌های مجاز از خارج از شبکه ===")
    s.add(f"no ip access-list extended {acl}", f"ip access-list extended {acl}")
    seq = 0

    if c.get("allow_established", True):
        seq += 10
        s.add(f" {seq} remark پاسخ ارتباط‌هایی که از داخل آغاز شده‌اند",
              f" {seq + 1} permit tcp any any established")
    if c.get("allow_icmp_echo_reply", True):
        seq += 10
        s.add(f" {seq} permit icmp any any echo-reply",
              f" {seq + 1} permit icmp any any unreachable",
              f" {seq + 2} permit icmp any any time-exceeded")

    for src in sources:
        seq += 10
        cidr = V.ipv4_or_cidr(src.get("cidr"), "آدرس مجاز خارجی")
        desc = V.safe_text(src.get("description"), "توضیح", 80)
        proto = V.choice(src.get("protocol", "ip"), "پروتکل",
                         ["ip", "tcp", "udp", "icmp"], "ip")
        action = V.choice(src.get("action", "permit"), "اقدام",
                          ["permit", "deny"], "permit")
        if "/" in cidr:
            net, wc = _net_wildcard(cidr)
            src_part = "any" if net == "0.0.0.0" and wc == "255.255.255.255" else f"{net} {wc}"
        else:
            src_part = f"host {cidr}"

        dst = src.get("destination") or ""
        if dst:
            dst_cidr = V.ipv4_or_cidr(dst, "مقصد مجاز")
            if "/" in dst_cidr:
                dnet, dwc = _net_wildcard(dst_cidr)
                dst_part = "any" if dnet == "0.0.0.0" and dwc == "255.255.255.255" else f"{dnet} {dwc}"
            else:
                dst_part = f"host {dst_cidr}"
        else:
            dst_part = "any"

        port_part = ""
        if proto in ("tcp", "udp") and src.get("port"):
            raw_ports = str(src["port"]).replace(",", " ").split()
            nums = [V.integer(p, "پورت مقصد", 1, 65535) for p in raw_ports[:8]]
            if len(nums) == 1:
                port_part = f" eq {nums[0]}"
            elif nums:
                port_part = " eq " + " ".join(str(n) for n in nums)

        if desc:
            s.add(f" {seq} remark {desc}")
            seq += 1
        s.add(f" {seq} {action} {proto} {src_part} {dst_part}{port_part}")

    if V.choice(c.get("default_action", "deny"), "رفتار پیش‌فرض",
                ["deny", "permit"], "deny") == "deny":
        s.add(" deny   ip any any log-input" if c.get("log_denied", True)
              else " deny   ip any any")
    else:
        s.add(" permit ip any any")
        s.warn("رفتار پیش‌فرض روی «اجازه» است؛ این یعنی فهرست مجاز عملاً بی‌اثر می‌شود.")
    s.blank()

    apply_to = V.choice(c.get("apply_to", "uplink"), "محل اعمال",
                        ["uplink", "svi", "both"], "uplink")
    s.comment("=== اعمال روی مرز شبکه ===")
    applied = False
    if apply_to in ("uplink", "both"):
        uplinks = [p["name"] for p in intent["interfaces"].get("list", [])
                   if p.get("role") in ("uplink", "routed")]
        for ifname in uplinks:
            s.add(f"interface {V.interface_name(ifname)}",
                  f" ip access-group {acl} in")
            applied = True
        if not uplinks:
            s.warn("هیچ پورت آپلینک یا لایه ۳ یافت نشد؛ ACL روی اینترفیسی اعمال نشد.")
    if apply_to in ("svi", "both"):
        vlans = V.vlan_list(c.get("svi_vlans") or [])
        for vid in vlans:
            s.add(f"interface Vlan{vid}", f" ip access-group {acl} in")
            applied = True
        if not vlans:
            s.warn("هیچ VLANی برای اعمال ACL انتخاب نشده است.")
    if not applied:
        s.comment("ACL ساخته شد اما روی هیچ اینترفیسی اعمال نشد")
    return s


# ============================================================ بخش: مسیریابی
def gen_routing(intent: dict) -> Section:
    s = Section("routing", "مسیریابی لایه ۳ و ACL")
    c = intent["routing"]
    if c.get("ip_routing"):
        s.comment("=== مسیریابی IPv4 ===")
        s.add("ip routing")
    else:
        s.comment("مسیریابی غیرفعال است (سوئیچ لایه ۲).")

    for route in c.get("static_routes", []):
        net = V.ipv4(route.get("network"), "شبکه مقصد")
        mask = V.ipv4_mask(route.get("mask", "255.255.255.0"), "ماسک مقصد")
        nh = V.ipv4(route.get("next_hop"), "گام بعدی")
        dist = V.integer(route.get("distance", 1), "فاصله اداری", 1, 255, 1)
        rname = V.name(route.get("name"), "نام مسیر", allow_empty=True)
        s.add(f"ip route {net} {mask} {nh}"
              + (f" {dist}" if dist != 1 else "")
              + (f" name {rname}" if rname else ""))

    ospf = c.get("ospf") or {}
    if ospf.get("enabled"):
        s.blank()
        s.comment("=== OSPF ===")
        pid = V.integer(ospf.get("process_id", 1), "شناسه فرایند OSPF", 1, 65535, 1)
        s.add(f"router ospf {pid}")
        rid = V.ipv4(ospf.get("router_id"), "Router-ID", allow_empty=True)
        if rid:
            s.add(f" router-id {rid}")
        if ospf.get("passive_default", True):
            s.add(" passive-interface default")
        for ifname in ospf.get("active_interfaces", []):
            s.add(f" no passive-interface {V.interface_name(ifname)}")
        area = V.safe_text(ospf.get("area", "0"), "ناحیه", 16) or "0"
        for net in ospf.get("networks", []):
            cidr = V.ipv4_or_cidr(net, "شبکه OSPF")
            if "/" in cidr:
                n, wc = _net_wildcard(cidr)
                s.add(f" network {n} {wc} area {area}")
        auth = ospf.get("auth") or {}
        if auth.get("enabled", True):
            s.add(f" area {area} authentication message-digest")
            key = V.secret(auth.get("key"), "کلید OSPF", min_len=8)
            kid = V.integer(auth.get("key_id", 1), "شناسه کلید", 1, 255, 1)
            if key:
                for ifname in ospf.get("active_interfaces", []):
                    s.add(f"interface {V.interface_name(ifname)}",
                          f" ip ospf message-digest-key {kid} md5 {key}",
                          " ip ospf authentication message-digest")
            else:
                s.warn("احراز هویت OSPF فعال است اما کلید وارد نشده.")
        s.add(" log-adjacency-changes detail", " auto-cost reference-bandwidth 100000")

    acls = c.get("acls") or []
    if acls:
        s.blank()
        s.comment("=== لیست‌های دسترسی سفارشی ===")
        for acl in acls:
            aname = V.name(acl.get("name"), "نام ACL")
            atype = V.choice(acl.get("type", "extended"), "نوع ACL",
                             ["standard", "extended", "numbered"], "extended")
            if atype == "numbered":
                continue
            s.add(f"ip access-list {atype} {aname}")
            for entry in acl.get("entries", []):
                raw = entry.get("raw") if isinstance(entry, dict) else str(entry)
                clean = V.safe_text(raw, "سطر ACL", 190)
                if clean:
                    s.add(f" {clean}")
    return s


# ================================================================= بخش: پایش
def gen_monitoring(intent: dict) -> Section:
    s = Section("monitoring", "ثبت رویداد و پایش")
    c = intent["monitoring"]
    log = c.get("logging") or {}
    levels = ["emergencies", "alerts", "critical", "errors", "warnings",
              "notifications", "informational", "debugging"]

    if log.get("enabled", True):
        s.comment("=== Syslog ===")
        s.add("logging on",
              f"logging buffered {V.integer(log.get('buffered_size', 65536), 'اندازه بافر', 4096, 2147483647, 65536)} "
              f"{V.choice(log.get('buffered_level', 'informational'), 'سطح بافر', levels, 'informational')}",
              f"logging console {V.choice(log.get('console_level', 'critical'), 'سطح کنسول', levels, 'critical')}",
              f"logging monitor {V.choice(log.get('monitor_level', 'warnings'), 'سطح مانیتور', levels, 'warnings')}",
              f"logging trap {V.choice(log.get('trap_level', 'informational'), 'سطح Trap', levels, 'informational')}",
              "logging facility local6",
              f"logging origin-id {V.choice(log.get('origin_id', 'hostname'), 'شناسه مبدأ', ['hostname', 'ip', 'ipv6'], 'hostname')}")
        for host in log.get("hosts", []):
            hip = V.ipv4(host.get("ip"), "آدرس Syslog")
            transport = V.choice(host.get("transport", "udp"), "پروتکل", ["udp", "tcp"], "udp")
            port = V.integer(host.get("port", 514), "پورت Syslog", 1, 65535, 514)
            s.add(f"logging host {hip} transport {transport} port {port}")
        if not log.get("hosts"):
            s.warn("هیچ سرور Syslog تعریف نشده است؛ رویدادها خارج از دستگاه نگه‌داری نمی‌شوند.")
        src = log.get("source_interface")
        if src:
            s.add(f"logging source-interface {V.interface_name(src)}")
        if log.get("rate_limit"):
            s.add(f"logging rate-limit {V.integer(log['rate_limit'], 'نرخ لاگ', 1, 10000, 100)} except errors")
        s.add("logging userinfo")
        s.blank()

    arch = c.get("archive") or {}
    if arch.get("enabled", True):
        s.comment("=== بایگانی و ردیابی تغییرات پیکربندی ===")
        s.add("archive",
              f" path {V.device_path(arch.get('path'), 'مسیر بایگانی', 'flash:/archive/$h-config')}",
              f" maximum {V.integer(arch.get('max_versions', 10), 'حداکثر نسخه', 1, 14, 10)}",
              f" time-period {V.integer(arch.get('time_period', 1440), 'بازه زمانی', 1, 525600, 1440)}",
              " write-memory",
              " log config",
              "  logging enable",
              "  hidekeys" if arch.get("hidekeys", True) else None,
              "  notify syslog contenttype plaintext" if arch.get("notify_syslog", True) else None,
              "  logging size 1000")
        s.blank()

    nf = c.get("netflow") or {}
    if nf.get("enabled") and nf.get("collector"):
        s.comment("=== Flexible NetFlow ===")
        col = V.ipv4(nf["collector"], "آدرس Collector")
        port = V.integer(nf.get("port", 2055), "پورت Collector", 1, 65535, 2055)
        s.add("flow record FR-IPV4",
              " match ipv4 source address", " match ipv4 destination address",
              " match ipv4 protocol", " match transport source-port",
              " match transport destination-port", " match ipv4 tos",
              " collect interface input", " collect interface output",
              " collect counter bytes long", " collect counter packets long",
              " collect timestamp absolute first", " collect timestamp absolute last",
              "flow exporter FE-COLLECTOR",
              f" destination {col}", f" transport udp {port}",
              " export-protocol netflow-v9", " template data timeout 60",
              "flow monitor FM-IPV4",
              " exporter FE-COLLECTOR", " record FR-IPV4", " cache timeout active 60")
        s.blank()

    span = c.get("span") or {}
    if span.get("enabled"):
        s.comment("=== جلسات SPAN ===")
        for sess in span.get("sessions", []):
            sid = V.integer(sess.get("id", 1), "شماره جلسه", 1, 66, 1)
            for src in sess.get("sources", []):
                direction = V.choice(sess.get("direction", "both"), "جهت",
                                     ["rx", "tx", "both"], "both")
                s.add(f"monitor session {sid} source interface {V.interface_name(src)} {direction}")
            if sess.get("destination"):
                s.add(f"monitor session {sid} destination interface "
                      f"{V.interface_name(sess['destination'])}")
    return s


# ================================================================== بخش: QoS
def gen_qos(intent: dict) -> Section:
    s = Section("qos", "کیفیت سرویس (QoS)")
    c = intent.get("qos") or {}
    if not c.get("enabled"):
        s.comment("QoS غیرفعال است.")
        return s
    s.comment("=== اعتماد به علامت‌گذاری ===")
    trust = V.choice(c.get("trust_mode", "dscp"), "حالت اعتماد", ["dscp", "cos", "none"], "dscp")
    s.add("class-map match-any CM-VOICE", " match dscp ef",
          "class-map match-any CM-SIGNALING", " match dscp cs3 af31",
          f"policy-map {V.name(c.get('policy_name', 'QOS-VOICE'), 'نام Policy')}",
          " class CM-VOICE", "  priority level 1", "  police rate percent 10",
          " class CM-SIGNALING", "  bandwidth remaining percent 10",
          " class class-default", "  bandwidth remaining percent 90")
    for ifname in c.get("voice_ports", []):
        s.add(f"interface {V.interface_name(ifname)}",
              " auto qos voip cisco-phone" if c.get("auto_qos", True) else None,
              " trust device cisco-phone" if trust != "none" else None,
              f" service-policy output {V.name(c.get('policy_name', 'QOS-VOICE'), 'نام Policy')}")
    return s


# ============================================================= خروجی نهایی
GENERATORS = {
    "system": gen_system,
    "management": gen_management,
    "vlans": gen_vlans,
    "interfaces": gen_interfaces,
    "portchannels": gen_portchannels,
    "dhcp": gen_dhcp,
    "stp": gen_stp,
    "security": gen_security,
    "aaa": gen_aaa,
    "zero_trust": gen_zero_trust,
    "external_access": gen_external_access,
    "routing": gen_routing,
    "monitoring": gen_monitoring,
    "qos": gen_qos,
}

SECTION_ORDER = [
    "system", "management", "stp", "vlans", "security", "aaa",
    "dhcp", "routing", "zero_trust", "portchannels", "interfaces",
    "external_access", "monitoring", "qos",
]


def generate(intent: dict, sections: list[str] | None = None) -> dict[str, Any]:
    """تولید پیکربندی کامل یا بخشی.

    خروجی: {'sections': [...], 'config': 'متن کامل', 'warnings': [...], 'errors': [...]}
    """
    intent = normalize(intent)
    wanted = sections or SECTION_ORDER
    out_sections: list[dict[str, Any]] = []
    warnings: list[str] = []
    errors: list[dict[str, str]] = []

    for key in SECTION_ORDER:
        if key not in wanted:
            continue
        gen = GENERATORS[key]
        try:
            sec = gen(intent)
        except V.ValidationError as exc:
            errors.append({"section": key, "field": exc.field, "message": exc.message})
            continue
        except Exception as exc:  # pragma: no cover - خطای غیرمنتظره
            errors.append({"section": key, "field": "-", "message": f"خطای تولید: {exc}"})
            continue
        out_sections.append(sec.to_dict())
        warnings.extend(f"[{sec.title}] {w}" for w in sec.warnings)

    header = _header(intent)
    body: list[str] = list(header)
    for sec in out_sections:
        body.append("!")
        body.append(f"!{'=' * 68}")
        body.append(f"! {sec['title']}")
        body.append(f"!{'=' * 68}")
        body.extend(sec["lines"])
    body.append("!")
    body.append("end")

    return {
        "sections": out_sections,
        "config": "\n".join(body),
        "commands": [line for line in body
                     if line and not line.startswith("!") and line != "end"],
        "warnings": warnings,
        "errors": errors,
    }


def _header(intent: dict) -> list[str]:
    meta = intent.get("meta", {})
    return [
        f"!{'=' * 68}",
        "! پیکربندی تولیدشده توسط سامانه هوشمند پیکربندی سوئیچ سیسکو",
        f"! دستگاه    : {intent['system'].get('hostname', '')}",
        f"! پروفایل   : {meta.get('profile', 'hardened')}",
        f"! پلتفرم    : {meta.get('platform', 'ios')}",
        "! پیش از اعمال، پیکربندی را در محیط آزمایشی بررسی کنید.",
        f"!{'=' * 68}",
    ]


# ------------------------------------------------------------------- تفاضل
def diff_configs(old: str, new: str) -> list[dict[str, Any]]:
    """تفاضل خط‌به‌خط دو پیکربندی برای نمایش در رابط کاربری."""
    import difflib

    old_lines = [line.rstrip() for line in (old or "").splitlines()]
    new_lines = [line.rstrip() for line in (new or "").splitlines()]
    out: list[dict[str, Any]] = []
    matcher = difflib.SequenceMatcher(None, old_lines, new_lines, autojunk=False)
    for tag, i1, i2, j1, j2 in matcher.get_opcodes():
        if tag == "equal":
            for idx in range(i1, i2):
                out.append({"type": "same", "old": old_lines[idx], "new": old_lines[idx]})
        elif tag == "delete":
            for idx in range(i1, i2):
                out.append({"type": "removed", "old": old_lines[idx], "new": ""})
        elif tag == "insert":
            for idx in range(j1, j2):
                out.append({"type": "added", "old": "", "new": new_lines[idx]})
        else:
            for idx in range(i1, i2):
                out.append({"type": "removed", "old": old_lines[idx], "new": ""})
            for idx in range(j1, j2):
                out.append({"type": "added", "old": "", "new": new_lines[idx]})
    return out


def delta_commands(current_config: str, desired_config: str) -> list[str]:
    """فقط دستورهایی که در پیکربندی فعلی وجود ندارند (تقریبی و محافظه‌کارانه).

    بلوک‌های اینترفیس/ACL به‌صورت کامل بازارسال می‌شوند تا ترتیب حفظ شود.
    """
    current = {line.strip() for line in (current_config or "").splitlines()
               if line.strip()}
    out: list[str] = []
    in_block = False
    block_buffer: list[str] = []
    block_needed = False

    for raw in desired_config.splitlines():
        line = raw.rstrip()
        if not line or line.startswith("!") or line == "end":
            continue
        is_child = line.startswith(" ")
        if not is_child:
            if in_block and block_needed:
                out.extend(block_buffer)
            block_buffer, block_needed, in_block = [], False, True
            block_buffer.append(line)
            if line.strip() not in current:
                block_needed = True
        else:
            block_buffer.append(line)
            if line.strip() not in current:
                block_needed = True
    if in_block and block_needed:
        out.extend(block_buffer)
    return out
