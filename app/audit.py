"""موتور اسکن امنیتی و ارزیابی ریسک سوئیچ سیسکو.

هر قاعده روی «حقایق» استخراج‌شده از running-config اجرا می‌شود و در صورت
نقض، یک یافته با شدت، توضیح فارسی، مرجع استاندارد و دستور اصلاح تولید می‌کند.
مراجع: CIS Cisco IOS Benchmark، NIST SP 800-53، توصیه‌های سخت‌سازی سیسکو.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Callable

SEVERITY_WEIGHT = {"critical": 25, "high": 14, "medium": 7, "low": 3, "info": 0}
SEVERITY_FA = {
    "critical": "بحرانی", "high": "بالا", "medium": "متوسط",
    "low": "پایین", "info": "اطلاعاتی",
}
CATEGORY_FA = {
    "access": "دسترسی مدیریتی",
    "auth": "احراز هویت و گذرواژه",
    "l2": "امنیت لایه ۲",
    "services": "سرویس‌های غیرضروری",
    "logging": "ثبت رویداد و پایش",
    "snmp": "SNMP",
    "stp": "درخت پوشا",
    "dhcp": "DHCP و ARP",
    "hygiene": "بهداشت پیکربندی",
    "zerotrust": "اعتماد صفر",
}


@dataclass
class Finding:
    rule_id: str
    title: str
    severity: str
    category: str
    detail: str
    remediation: list[str] = field(default_factory=list)
    reference: str = ""
    affected: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "rule_id": self.rule_id,
            "title": self.title,
            "severity": self.severity,
            "severity_fa": SEVERITY_FA.get(self.severity, self.severity),
            "category": self.category,
            "category_fa": CATEGORY_FA.get(self.category, self.category),
            "detail": self.detail,
            "remediation": self.remediation,
            "reference": self.reference,
            "affected": self.affected[:60],
            "affected_count": len(self.affected),
        }


Rule = Callable[[dict], Finding | None]
RULES: list[tuple[str, Rule]] = []


def rule(rule_id: str):
    def wrapper(fn: Rule):
        RULES.append((rule_id, fn))
        return fn
    return wrapper


def _access_ports(f: dict) -> list[dict]:
    """پورت‌های دسترسی فعال؛ پورت خاموش‌شده نیازی به حفاظت لایه ۲ ندارد."""
    return [i for i in f.get("interfaces", [])
            if i.get("mode") == "access" and not i.get("shutdown")
            and not i["name"].startswith(("Vlan", "Loopback"))]


def _physical_ports(f: dict) -> list[dict]:
    return [i for i in f.get("interfaces", [])
            if not i["name"].startswith(("Vlan", "Loopback", "Port-channel", "Null"))]


# ======================================================= دسترسی مدیریتی
@rule("ACC-001")
def r_telnet(f):
    bad = [ln["name"] for ln in f.get("lines", [])
           if ln["name"].startswith("line vty")
           and ("telnet" in (ln.get("transport_input") or "") or ln.get("transport_input") == "all")]
    if bad:
        return Finding(
            "ACC-001", "Telnet روی خطوط VTY فعال است", "critical", "access",
            "Telnet اطلاعات را بدون رمزنگاری منتقل می‌کند و نام کاربری و گذرواژه "
            "با شنود ساده ترافیک قابل استخراج است.",
            ["line vty 0 15", " transport input ssh", " transport output ssh"],
            "CIS 1.5.2 / NIST AC-17", bad)
    return None


@rule("ACC-002")
def r_no_transport_restrict(f):
    bad = [ln["name"] for ln in f.get("lines", [])
           if ln["name"].startswith("line vty") and not ln.get("transport_input")]
    if bad:
        return Finding(
            "ACC-002", "محدودیت پروتکل ورودی روی VTY تعریف نشده", "high", "access",
            "در نبود دستور transport input، همه پروتکل‌ها (از جمله Telnet) پذیرفته می‌شوند.",
            ["line vty 0 15", " transport input ssh"],
            "CIS 1.5.2", bad)
    return None


@rule("ACC-003")
def r_ssh_version(f):
    if f.get("ssh_version") != 2:
        return Finding(
            "ACC-003", "SSH نسخه ۲ اجباری نشده است", "high", "access",
            "SSHv1 دارای ضعف‌های رمزنگاری شناخته‌شده است و باید کاملاً غیرفعال شود.",
            ["ip ssh version 2"], "CIS 1.5.3")
    return None


@rule("ACC-004")
def r_vty_acl(f):
    vty = [ln for ln in f.get("lines", []) if ln["name"].startswith("line vty")]
    bad = [ln["name"] for ln in vty if not ln.get("access_class")]
    if vty and bad:
        return Finding(
            "ACC-004", "دسترسی مدیریتی به شبکه‌های مشخص محدود نشده", "high", "access",
            "بدون access-class، هر آدرسی در شبکه می‌تواند به سوئیچ متصل شود. "
            "محدودسازی مبدأ، سطح حمله را به‌شدت کاهش می‌دهد.",
            ["ip access-list standard ACL-MGMT-ACCESS",
             " permit 10.99.0.0 0.0.0.255", " deny any log",
             "line vty 0 15", " access-class ACL-MGMT-ACCESS in"],
            "CIS 1.5.1 / NIST SC-7", bad)
    return None


@rule("ACC-005")
def r_exec_timeout(f):
    bad = [ln["name"] for ln in f.get("lines", [])
           if not ln.get("no_exec")
           and (ln.get("exec_timeout") in (None, 0) or (ln.get("exec_timeout") or 0) > 900)]
    if bad:
        return Finding(
            "ACC-005", "Exec-timeout تنظیم نشده یا بیش از حد طولانی است", "medium", "access",
            "نشست رهاشده روی کنسول یا VTY می‌تواند توسط فرد غیرمجاز ادامه یابد.",
            ["line con 0", " exec-timeout 10 0", "line vty 0 15", " exec-timeout 10 0"],
            "CIS 1.5.5", bad)
    return None


@rule("ACC-006")
def r_http_server(f):
    if f.get("http_server"):
        return Finding(
            "ACC-006", "سرور HTTP مدیریتی فعال است", "high", "services",
            "رابط وب بدون TLS، اعتبارنامه‌ها را به‌صورت متن ساده منتقل می‌کند.",
            ["no ip http server"], "CIS 1.2.1")
    return None


@rule("ACC-007")
def r_aux(f):
    aux = [ln for ln in f.get("lines", []) if ln["name"].startswith("line aux")]
    if aux and not any("none" in (ln.get("transport_input") or "") for ln in aux):
        return Finding(
            "ACC-007", "پورت AUX غیرفعال نشده است", "medium", "access",
            "پورت AUX یک مسیر دسترسی فیزیکی فراموش‌شده و بدون پایش است.",
            ["line aux 0", " no exec", " transport input none"], "CIS 1.5.4")
    return None


@rule("ACC-008")
def r_login_block(f):
    if not f.get("login_block"):
        return Finding(
            "ACC-008", "محافظت در برابر حمله حدس گذرواژه فعال نیست", "medium", "access",
            "بدون login block-for، مهاجم می‌تواند بدون محدودیت گذرواژه‌ها را امتحان کند.",
            ["login block-for 300 attempts 3 within 60",
             "login delay 3", "login on-failure log", "login on-success log"],
            "CIS 1.1.1 / NIST AC-7")
    return None


@rule("ACC-009")
def r_ssh_ciphers(f):
    if not f.get("ssh_strong_ciphers"):
        return Finding(
            "ACC-009", "الگوریتم‌های رمزنگاری SSH محدود نشده‌اند", "medium", "access",
            "در حالت پیش‌فرض، الگوریتم‌های ضعیف مانند 3DES و HMAC-SHA1 نیز پذیرفته می‌شوند.",
            ["ip ssh server algorithm encryption aes256-gcm aes256-ctr aes192-ctr aes128-ctr",
             "ip ssh server algorithm mac hmac-sha2-512 hmac-sha2-256"],
            "Cisco Hardening Guide")
    return None


@rule("ACC-010")
def r_rsa_modulus(f):
    mod = f.get("rsa_modulus", 0)
    if mod and mod < 2048:
        return Finding(
            "ACC-010", f"طول کلید RSA برابر {mod} بیت است", "high", "access",
            "کلید کمتر از ۲۰۴۸ بیت در برابر تحلیل رمز امروزی مقاوم نیست.",
            ["crypto key zeroize rsa", "crypto key generate rsa modulus 4096"],
            "CIS 1.5.3")
    return None


# ======================================================== احراز هویت
@rule("AUT-001")
def r_enable_secret(f):
    if not f.get("has_enable_secret"):
        return Finding(
            "AUT-001", "رمز enable تعریف نشده است", "critical", "auth",
            "بدون enable secret، ورود به حالت امتیازی ممکن است بدون احراز هویت انجام شود.",
            ["enable algorithm-type sha256 secret <رمز-قوی>"], "CIS 1.1.2")
    stype = f.get("enable_secret_type", -1)
    if stype in (0, 5, 7):
        return Finding(
            "AUT-001", "رمز enable با الگوریتم ضعیف ذخیره شده است", "high", "auth",
            f"نوع رمز فعلی {stype} است. نوع ۷ قابل بازگشت و نوع ۵ (MD5) قابل شکستن سریع است؛ "
            "نوع ۸ (PBKDF2-SHA256) یا ۹ (scrypt) توصیه می‌شود.",
            ["enable algorithm-type sha256 secret <رمز-قوی>"], "CIS 1.1.2")
    return None


@rule("AUT-002")
def r_enable_password(f):
    if f.get("has_enable_password"):
        return Finding(
            "AUT-002", "دستور enable password منسوخ هنوز وجود دارد", "high", "auth",
            "این دستور رمز را با الگوریتم برگشت‌پذیر نوع ۷ ذخیره می‌کند.",
            ["no enable password"], "CIS 1.1.2")
    return None


@rule("AUT-003")
def r_weak_user_secrets(f):
    bad = [u["username"] for u in f.get("users", [])
           if u.get("type") in (0, 7) or (u.get("type") == 5 and not u.get("is_secret"))]
    if bad:
        return Finding(
            "AUT-003", "کاربر محلی با گذرواژه ضعیف یا متن‌ساده", "critical", "auth",
            "گذرواژه نوع ۰ (متن ساده) و نوع ۷ (رمزگذاری برگشت‌پذیر) در چند ثانیه بازیابی می‌شوند.",
            ["username <نام> privilege 15 algorithm-type sha256 secret <رمز-قوی>"],
            "CIS 1.1.3", bad)
    return None


@rule("AUT-004")
def r_default_users(f):
    risky = {"cisco", "admin", "root", "test", "guest", "user", "default"}
    bad = [u["username"] for u in f.get("users", []) if u["username"].lower() in risky]
    if bad:
        return Finding(
            "AUT-004", "نام کاربری پیش‌فرض یا قابل حدس", "high", "auth",
            "نام‌های متداول اولین گزینه حملات فهرست‌محور هستند.",
            ["no username cisco", "username <نام-اختصاصی> privilege 15 algorithm-type sha256 secret <رمز>"],
            "NIST IA-5", bad)
    return None


@rule("AUT-005")
def r_password_encryption(f):
    if not f.get("service_password_encryption"):
        return Finding(
            "AUT-005", "service password-encryption غیرفعال است", "medium", "auth",
            "گذرواژه‌های باقی‌مانده در پیکربندی به‌صورت متن ساده قابل مشاهده‌اند.",
            ["service password-encryption"], "CIS 1.1.4")
    return None


@rule("AUT-006")
def r_min_length(f):
    if f.get("password_min_length", 0) < 10:
        return Finding(
            "AUT-006", "حداقل طول گذرواژه تعریف نشده یا کم است", "low", "auth",
            "حداقل ۱۰ کاراکتر برای مقاومت در برابر حملات brute-force لازم است.",
            ["security passwords min-length 10"], "CIS 1.1.5")
    return None


@rule("AUT-007")
def r_no_local_user(f):
    if not f.get("users"):
        return Finding(
            "AUT-007", "هیچ کاربر محلی تعریف نشده است", "high", "auth",
            "در صورت قطع ارتباط با سرور AAA، هیچ مسیر بازگشتی برای ورود وجود نخواهد داشت.",
            ["username netadmin privilege 15 algorithm-type sha256 secret <رمز-قوی>",
             "line vty 0 15", " login local"], "NIST IA-2")
    return None


@rule("AUT-008")
def r_aaa_no_radius_key(f):
    bad = [r["name"] for r in f.get("radius_servers", []) if not r.get("has_key")]
    if bad:
        return Finding(
            "AUT-008", "سرور RADIUS بدون کلید مشترک", "high", "auth",
            "بدون کلید مشترک، بسته‌های RADIUS قابل جعل هستند.",
            ["radius server <نام>", " key <کلید-قوی>"], "NIST IA-3", bad)
    return None


@rule("AUT-009")
def r_banner(f):
    if not (f.get("banner_login") or f.get("banner_motd")):
        return Finding(
            "AUT-009", "بنر هشدار قانونی تنظیم نشده است", "low", "auth",
            "وجود بنر هشدار، پیش‌شرط حقوقی پیگیری دسترسی غیرمجاز در بسیاری از چارچوب‌هاست.",
            ["banner login ^", "ورود غیرمجاز ممنوع است. تمام فعالیت‌ها ثبت می‌شود.", "^"],
            "CIS 1.4.1 / NIST AC-8")
    return None


# ========================================================== امنیت لایه ۲
@rule("L2-001")
def r_port_security(f):
    ports = _access_ports(f)
    bad = [i["name"] for i in ports if not i.get("port_security")]
    if ports and bad:
        return Finding(
            "L2-001", "Port-Security روی پورت‌های دسترسی فعال نیست", "high", "l2",
            "بدون Port-Security، اتصال سوئیچ غیرمجاز یا حمله سرریز جدول MAC "
            "(MAC flooding) امکان‌پذیر است.",
            ["interface range <پورت‌ها>", " switchport port-security",
             " switchport port-security maximum 3",
             " switchport port-security violation restrict",
             " switchport port-security mac-address sticky"],
            "CIS 2.1 / Cisco L2 Hardening", bad)
    return None


@rule("L2-002")
def r_ps_violation_shutdown(f):
    bad = [i["name"] for i in _access_ports(f)
           if i.get("port_security") and i.get("ps_violation") == "protect"]
    if bad:
        return Finding(
            "L2-002", "سیاست تخلف Port-Security روی protect تنظیم شده", "medium", "l2",
            "حالت protect بسته‌ها را بی‌صدا دور می‌ریزد و هیچ هشداری ثبت نمی‌کند؛ "
            "restrict یا shutdown قابل پایش است.",
            ["interface range <پورت‌ها>", " switchport port-security violation restrict"],
            "Cisco L2 Hardening", bad)
    return None


@rule("L2-003")
def r_dtp(f):
    bad = [i["name"] for i in _physical_ports(f)
           if i.get("mode") in ("access", "trunk") and not i.get("nonegotiate")]
    if bad:
        return Finding(
            "L2-003", "مذاکره خودکار ترانک (DTP) غیرفعال نشده است", "high", "l2",
            "مهاجم می‌تواند با جعل DTP پورت دسترسی را به ترانک تبدیل کند و به تمام "
            "VLANها دست یابد (VLAN Hopping).",
            ["interface range <پورت‌ها>", " switchport nonegotiate"],
            "CIS 2.3 / Cisco VLAN Hopping", bad)
    return None


@rule("L2-004")
def r_native_vlan1(f):
    bad = [i["name"] for i in f.get("interfaces", [])
           if i.get("mode") == "trunk" and i.get("native_vlan") in (0, 1)]
    if bad:
        return Finding(
            "L2-004", "VLAN بومی ترانک روی VLAN 1 است", "high", "l2",
            "VLAN بومی پیش‌فرض بستر حمله Double-Tagging است و باید به VLAN "
            "بلااستفاده و اختصاصی تغییر کند.",
            ["interface <ترانک>", " switchport trunk native vlan 1000"],
            "CIS 2.4", bad)
    return None


@rule("L2-005")
def r_trunk_allowed_all(f):
    bad = [i["name"] for i in f.get("interfaces", [])
           if i.get("mode") == "trunk" and not i.get("allowed_vlans")]
    if bad:
        return Finding(
            "L2-005", "ترانک بدون محدودسازی VLANهای مجاز", "medium", "l2",
            "در حالت پیش‌فرض تمام ۴۰۹۴ VLAN روی ترانک عبور می‌کنند؛ دامنه انتشار و "
            "سطح حمله باید محدود شود.",
            ["interface <ترانک>", " switchport trunk allowed vlan 10,20,99"],
            "CIS 2.5", bad)
    return None


@rule("L2-006")
def r_unused_ports(f):
    ports = _physical_ports(f)
    bad = [i["name"] for i in ports
           if not i.get("shutdown") and not i.get("description")
           and i.get("mode") == "access" and i.get("access_vlan") in (0, 1)]
    if bad:
        return Finding(
            "L2-006", "پورت‌های بلااستفاده روشن و در VLAN پیش‌فرض هستند", "high", "l2",
            "هر پورت فعال بدون کاربرد، یک نقطه ورود فیزیکی به شبکه است.",
            ["interface range <پورت‌های بلااستفاده>",
             " description *** UNUSED ***", " switchport access vlan 999", " shutdown"],
            "CIS 2.2", bad)
    return None


@rule("L2-007")
def r_bpduguard(f):
    if not f.get("stp_bpduguard_default"):
        ports = _access_ports(f)
        bad = [i["name"] for i in ports if i.get("portfast") and not i.get("bpduguard")]
        if ports:
            return Finding(
                "L2-007", "BPDU Guard روی پورت‌های لبه فعال نیست", "high", "stp",
                "بدون BPDU Guard، اتصال یک سوئیچ غیرمجاز می‌تواند توپولوژی STP را "
                "تغییر داده و ترافیک را به سمت مهاجم بکشاند.",
                ["spanning-tree portfast bpduguard default"],
                "CIS 3.2", bad or ["سراسری"])
    return None


@rule("L2-008")
def r_bpdufilter(f):
    bad = [i["name"] for i in f.get("interfaces", []) if i.get("bpdufilter")]
    if bad:
        return Finding(
            "L2-008", "BPDU Filter روی پورت فعال است", "high", "stp",
            "BPDU Filter عملاً STP را روی پورت خاموش می‌کند و می‌تواند حلقه پایدار "
            "و قطعی سراسری ایجاد کند.",
            ["interface <پورت>", " no spanning-tree bpdufilter enable"],
            "Cisco STP Best Practice", bad)
    return None


@rule("L2-009")
def r_loopguard(f):
    if not f.get("stp_loopguard_default"):
        return Finding(
            "L2-009", "Loop Guard سراسری فعال نیست", "medium", "stp",
            "در صورت قطع یک‌طرفه لینک، Loop Guard از تبدیل پورت مسدود به ارسال‌کننده "
            "و ایجاد حلقه جلوگیری می‌کند.",
            ["spanning-tree loopguard default"], "Cisco STP Best Practice")
    return None


@rule("L2-010")
def r_root_guard(f):
    ports = _access_ports(f)
    bad = [i["name"] for i in ports if not i.get("root_guard")]
    if ports and len(bad) == len(ports):
        return Finding(
            "L2-010", "Root Guard روی پورت‌های دسترسی اعمال نشده", "medium", "stp",
            "Root Guard مانع از آن می‌شود که دستگاهی روی پورت دسترسی نقش ریشه STP را بگیرد.",
            ["interface range <پورت‌های دسترسی>", " spanning-tree guard root"],
            "Cisco STP Best Practice", bad)
    return None


@rule("L2-011")
def r_stp_mode(f):
    if f.get("stp_mode") == "pvst":
        return Finding(
            "L2-011", "حالت STP روی PVST قدیمی است", "low", "stp",
            "همگرایی PVST کند است؛ rapid-pvst یا mst زمان قطعی را به چند ثانیه کاهش می‌دهد.",
            ["spanning-tree mode rapid-pvst"], "Cisco STP Best Practice")
    return None


@rule("L2-012")
def r_storm_control(f):
    ports = _access_ports(f)
    bad = [i["name"] for i in ports if not i.get("storm_control")]
    if ports and bad:
        return Finding(
            "L2-012", "Storm-Control روی پورت‌های دسترسی تنظیم نشده", "medium", "l2",
            "طوفان پخش همگانی (broadcast storm) می‌تواند کل دامنه لایه ۲ را از کار بیندازد.",
            ["interface range <پورت‌ها>",
             " storm-control broadcast level 1.00",
             " storm-control multicast level 1.00",
             " storm-control action trap"], "Cisco L2 Hardening", bad)
    return None


@rule("L2-013")
def r_udld(f):
    if not f.get("udld"):
        return Finding(
            "L2-013", "UDLD فعال نیست", "low", "l2",
            "UDLD لینک‌های یک‌طرفه فیبر را شناسایی و پیش از ایجاد حلقه، پورت را خاموش می‌کند.",
            ["udld aggressive"], "Cisco L2 Hardening")
    return None


@rule("L2-014")
def r_errdisable(f):
    if not f.get("errdisable_recovery"):
        return Finding(
            "L2-014", "بازیابی خودکار Errdisable تنظیم نشده", "low", "l2",
            "بدون بازیابی خودکار، یک تخلف موقت پورت را تا مداخله دستی خاموش نگه می‌دارد.",
            ["errdisable recovery cause bpduguard",
             "errdisable recovery cause psecure-violation",
             "errdisable recovery interval 300"], "Cisco L2 Hardening")
    return None


@rule("L2-015")
def r_vtp(f):
    if f.get("vtp_mode") in ("server", "client"):
        return Finding(
            "L2-015", f"حالت VTP روی {f['vtp_mode']} است", "medium", "l2",
            "اتصال سوئیچی با شماره ویرایش بالاتر می‌تواند پایگاه VLAN کل دامنه را پاک کند.",
            ["vtp mode transparent"], "Cisco VLAN Best Practice")
    return None


@rule("L2-016")
def r_vlan1_in_use(f):
    bad = [i["name"] for i in _access_ports(f) if i.get("access_vlan") == 1]
    if bad:
        return Finding(
            "L2-016", "پورت کاربری در VLAN 1 قرار دارد", "medium", "l2",
            "VLAN 1 حامل ترافیک کنترلی (CDP/VTP/STP) است و نباید برای کاربران استفاده شود.",
            ["interface range <پورت‌ها>", " switchport access vlan <VLAN-اختصاصی>"],
            "CIS 2.6", bad)
    return None


@rule("L2-017")
def r_cdp_on_access(f):
    bad = [i["name"] for i in _access_ports(f) if not i.get("cdp_disabled")]
    if f.get("cdp_run") and bad:
        return Finding(
            "L2-017", "CDP روی پورت‌های دسترسی فعال است", "low", "services",
            "CDP مدل دستگاه، نسخه IOS و VLAN بومی را برای هر دستگاه متصل افشا می‌کند.",
            ["interface range <پورت‌های کاربری>", " no cdp enable"],
            "CIS 1.3.1", bad)
    return None


# ============================================================ DHCP و ARP
@rule("DHC-001")
def r_dhcp_snooping(f):
    if not f.get("dhcp_snooping"):
        return Finding(
            "DHC-001", "DHCP Snooping فعال نیست", "high", "dhcp",
            "بدون DHCP Snooping، یک سرور DHCP جعلی می‌تواند دروازه پیش‌فرض کاربران را "
            "تغییر داده و ترافیک را شنود کند (حمله مرد میانی).",
            ["ip dhcp snooping", "ip dhcp snooping vlan 10,20,99",
             "no ip dhcp snooping information option",
             "interface <آپلینک>", " ip dhcp snooping trust"],
            "CIS 2.7 / Cisco L2 Hardening")
    return None


@rule("DHC-002")
def r_dhcp_snooping_no_vlan(f):
    if f.get("dhcp_snooping") and not f.get("dhcp_snooping_vlans"):
        return Finding(
            "DHC-002", "DHCP Snooping روی هیچ VLANی اعمال نشده", "high", "dhcp",
            "فعال‌سازی سراسری بدون تعیین VLAN هیچ محافظتی ایجاد نمی‌کند.",
            ["ip dhcp snooping vlan 10,20,99"], "Cisco L2 Hardening")
    return None


@rule("DHC-003")
def r_dhcp_trust_missing(f):
    if f.get("dhcp_snooping"):
        trunks = [i for i in f.get("interfaces", []) if i.get("mode") == "trunk"]
        bad = [i["name"] for i in trunks if not i.get("dhcp_snoop_trust")]
        if trunks and bad:
            return Finding(
                "DHC-003", "پورت آپلینک به‌عنوان مورد اعتماد DHCP معرفی نشده", "medium", "dhcp",
                "پاسخ‌های DHCP سرور معتبر از این مسیر دور ریخته می‌شوند و سرویس مختل می‌گردد.",
                ["interface <آپلینک>", " ip dhcp snooping trust"],
                "Cisco L2 Hardening", bad)
    return None


@rule("DHC-004")
def r_dai(f):
    if not f.get("arp_inspection"):
        return Finding(
            "DHC-004", "Dynamic ARP Inspection فعال نیست", "high", "dhcp",
            "بدون DAI، حمله ARP Spoofing امکان شنود و دستکاری ترافیک تمام کاربران "
            "همان VLAN را فراهم می‌کند.",
            ["ip arp inspection vlan 10,20,99",
             "ip arp inspection validate src-mac dst-mac ip",
             "interface <آپلینک>", " ip arp inspection trust"],
            "CIS 2.8 / Cisco L2 Hardening")
    return None


@rule("DHC-005")
def r_dai_validate(f):
    if f.get("arp_inspection") and not f.get("arp_validate"):
        return Finding(
            "DHC-005", "اعتبارسنجی تکمیلی DAI تنظیم نشده", "low", "dhcp",
            "بدون validate، بسته‌های ARP با MAC ناسازگار در سرآیند اترنت عبور می‌کنند.",
            ["ip arp inspection validate src-mac dst-mac ip"], "Cisco L2 Hardening")
    return None


@rule("DHC-006")
def r_ipsg(f):
    ports = _access_ports(f)
    bad = [i["name"] for i in ports if not i.get("ip_source_guard")]
    if ports and bad and f.get("dhcp_snooping"):
        return Finding(
            "DHC-006", "IP Source Guard روی پورت‌های دسترسی فعال نیست", "medium", "dhcp",
            "IP Source Guard جعل آدرس IP مبدأ توسط ایستگاه کاربر را مسدود می‌کند.",
            ["interface range <پورت‌ها>", " ip verify source"],
            "Cisco L2 Hardening", bad)
    return None


@rule("DHC-007")
def r_dhcp_rate_limit(f):
    if f.get("dhcp_snooping"):
        ports = _access_ports(f)
        bad = [i["name"] for i in ports if not i.get("dhcp_snoop_limit")]
        if ports and bad:
            return Finding(
                "DHC-007", "محدودیت نرخ DHCP روی پورت‌ها تنظیم نشده", "low", "dhcp",
                "حمله DHCP Starvation با ارسال انبوه درخواست، کل محدوده آدرس را مصرف می‌کند.",
                ["interface range <پورت‌ها>", " ip dhcp snooping limit rate 15"],
                "Cisco L2 Hardening", bad)
    return None


@rule("DHC-008")
def r_opt82_untrusted(f):
    if f.get("dhcp_snooping") and f.get("dhcp_snooping_opt82"):
        return Finding(
            "DHC-008", "Option-82 در DHCP Snooping فعال است", "low", "dhcp",
            "روی سوئیچ دسترسی بدون پیکربندی مکمل روی رله، بسته‌های دارای Option-82 "
            "از پورت‌های نامطمئن دور ریخته می‌شوند و DHCP کاربران قطع می‌شود.",
            ["no ip dhcp snooping information option"], "Cisco L2 Hardening")
    return None


# ================================================== سرویس‌های غیرضروری
@rule("SRV-001")
def r_source_route(f):
    if f.get("source_route"):
        return Finding(
            "SRV-001", "IP Source Routing غیرفعال نشده است", "medium", "services",
            "مسیریابی مبدأ به مهاجم اجازه می‌دهد مسیر بسته را تعیین و کنترل‌های "
            "مسیریابی را دور بزند.",
            ["no ip source-route"], "CIS 1.2.2")
    return None


@rule("SRV-002")
def r_bootp(f):
    if f.get("bootp"):
        return Finding(
            "SRV-002", "سرویس BOOTP فعال است", "low", "services",
            "سرویس بلااستفاده‌ای که سطح حمله را افزایش می‌دهد.",
            ["no ip bootp server"], "CIS 1.2.3")
    return None


@rule("SRV-003")
def r_finger(f):
    if f.get("finger"):
        return Finding(
            "SRV-003", "سرویس Finger فعال است", "medium", "services",
            "اطلاعات کاربران متصل را بدون احراز هویت افشا می‌کند.",
            ["no service finger", "no ip finger"], "CIS 1.2.4")
    return None


@rule("SRV-004")
def r_domain_lookup(f):
    if f.get("ip_domain_lookup") and not f.get("domain_name"):
        return Finding(
            "SRV-004", "جست‌وجوی DNS بدون تعریف سرور DNS فعال است", "low", "hygiene",
            "هر دستور اشتباه باعث تلاش DNS و تأخیر چندده‌ثانیه‌ای در کنسول می‌شود.",
            ["no ip domain lookup"], "Cisco Hardening Guide")
    return None


@rule("SRV-005")
def r_timestamps(f):
    if not f.get("service_timestamps"):
        return Finding(
            "SRV-005", "برچسب زمانی روی لاگ‌ها فعال نیست", "medium", "logging",
            "بدون زمان دقیق، همبسته‌سازی رویدادها در بررسی حادثه ناممکن است.",
            ["service timestamps debug datetime msec localtime show-timezone",
             "service timestamps log datetime msec localtime show-timezone"],
            "CIS 1.6.1 / NIST AU-8")
    return None


# ================================================================== SNMP
@rule("SNM-001")
def r_snmp_default_community(f):
    bad = [c["community"] for c in f.get("snmp_communities", [])
           if c["community"].lower() in ("public", "private", "cisco", "community")]
    if bad:
        return Finding(
            "SNM-001", "Community پیش‌فرض SNMP در پیکربندی وجود دارد", "critical", "snmp",
            "community پیش‌فرض عملاً یعنی دسترسی بدون احراز هویت به اطلاعات دستگاه؛ "
            "در حالت RW امکان تغییر کامل پیکربندی فراهم است.",
            ["no snmp-server community public", "no snmp-server community private",
             "snmp-server group SNMP-RO-GROUP v3 priv read SNMP-VIEW"],
            "CIS 1.7.1", bad)
    return None


@rule("SNM-002")
def r_snmp_rw(f):
    bad = [c["community"] for c in f.get("snmp_communities", []) if c["access"] == "RW"]
    if bad:
        return Finding(
            "SNM-002", "Community با دسترسی نوشتن (RW) تعریف شده", "critical", "snmp",
            "با community نوشتنی می‌توان پیکربندی سوئیچ را بدون ورود به CLI تغییر داد.",
            ["no snmp-server community <نام> RW",
             "snmp-server group SNMP-RO-GROUP v3 priv read SNMP-VIEW"],
            "CIS 1.7.2", bad)
    return None


@rule("SNM-003")
def r_snmp_v2(f):
    if f.get("snmp_communities") and not f.get("snmp_v3_users"):
        return Finding(
            "SNM-003", "فقط SNMP نسخه ۱/۲c پیکربندی شده است", "high", "snmp",
            "در این نسخه‌ها community به‌صورت متن ساده روی شبکه منتقل می‌شود.",
            ["snmp-server view SNMP-VIEW iso included",
             "snmp-server group SNMP-RO-GROUP v3 priv read SNMP-VIEW",
             "snmp-server user snmpmon SNMP-RO-GROUP v3 auth sha <کلید> priv aes 128 <کلید>"],
            "CIS 1.7.3")
    return None


@rule("SNM-004")
def r_snmp_no_acl(f):
    bad = [c["community"] for c in f.get("snmp_communities", []) if not c["acl"]]
    if bad:
        return Finding(
            "SNM-004", "دسترسی SNMP به مبدأ خاصی محدود نشده", "high", "snmp",
            "هر آدرسی در شبکه می‌تواند SNMP را پرس‌وجو کند.",
            ["ip access-list standard ACL-SNMP", " permit 10.99.0.0 0.0.0.255",
             " deny any log", "snmp-server community <نام> RO ACL-SNMP"],
            "CIS 1.7.4", bad)
    return None


# ========================================================= ثبت و پایش
@rule("LOG-001")
def r_syslog_host(f):
    if not f.get("logging_hosts"):
        return Finding(
            "LOG-001", "هیچ سرور Syslog تعریف نشده است", "high", "logging",
            "لاگ محلی با راه‌اندازی مجدد یا توسط مهاجم پاک می‌شود؛ ارسال به سرور "
            "بیرونی برای بررسی حادثه ضروری است.",
            ["logging host 10.99.0.50 transport udp port 514",
             "logging trap informational", "logging facility local6"],
            "CIS 1.6.2 / NIST AU-9")
    return None


@rule("LOG-002")
def r_logging_buffer(f):
    if f.get("logging_buffered", 0) < 16384:
        return Finding(
            "LOG-002", "بافر لاگ محلی کوچک یا تعریف‌نشده است", "low", "logging",
            "بافر کوچک باعث از دست رفتن سریع رویدادهای مهم می‌شود.",
            ["logging buffered 65536 informational"], "CIS 1.6.3")
    return None


@rule("LOG-003")
def r_archive(f):
    if not f.get("archive_log_config"):
        return Finding(
            "LOG-003", "ثبت تغییرات پیکربندی (Config Archive) فعال نیست", "medium", "logging",
            "بدون archive، هیچ ردی از این‌که چه کسی چه دستوری را تغییر داده باقی نمی‌ماند.",
            ["archive", " log config", "  logging enable", "  hidekeys",
             "  notify syslog contenttype plaintext"],
            "CIS 1.6.4 / NIST AU-2")
    return None


@rule("LOG-004")
def r_archive_hidekeys(f):
    if f.get("archive_log_config") and not f.get("archive_hidekeys"):
        return Finding(
            "LOG-004", "گزینه hidekeys در بایگانی پیکربندی فعال نیست", "medium", "logging",
            "گذرواژه‌های واردشده در CLI به‌صورت متن ساده در لاگ تغییرات ثبت می‌شوند.",
            ["archive", " log config", "  hidekeys"], "CIS 1.6.4")
    return None


@rule("LOG-005")
def r_ntp(f):
    if not f.get("ntp_servers"):
        return Finding(
            "LOG-005", "هیچ سرور NTP تعریف نشده است", "medium", "logging",
            "بدون زمان همگام، برچسب زمانی لاگ‌ها بی‌اعتبار و تحلیل حادثه غیرممکن است.",
            ["ntp server 10.99.0.10 prefer", "clock timezone IRST 3 30"],
            "CIS 1.8.1 / NIST AU-8")
    return None


@rule("LOG-006")
def r_ntp_auth(f):
    if f.get("ntp_servers") and not f.get("ntp_authenticate"):
        return Finding(
            "LOG-006", "احراز هویت NTP فعال نیست", "low", "logging",
            "سرور NTP جعلی می‌تواند زمان دستگاه را تغییر داده و اعتبار لاگ‌ها و "
            "گواهی‌ها را مخدوش کند.",
            ["ntp authentication-key 1 md5 <کلید>", "ntp authenticate",
             "ntp trusted-key 1", "ntp server 10.99.0.10 key 1 prefer"],
            "CIS 1.8.2")
    return None


@rule("LOG-007")
def r_timezone(f):
    if not f.get("timezone"):
        return Finding(
            "LOG-007", "منطقه زمانی تنظیم نشده است", "low", "hygiene",
            "زمان UTC بدون اعلام منطقه، تطبیق لاگ با رویدادهای محلی را دشوار می‌کند.",
            ["clock timezone IRST 3 30"], "CIS 1.8.3")
    return None


# ============================================================ اعتماد صفر
@rule("ZT-001")
def r_dot1x(f):
    if not f.get("dot1x_system_auth"):
        return Finding(
            "ZT-001", "احراز هویت 802.1X روی سوئیچ فعال نیست", "medium", "zerotrust",
            "بدون 802.1X هر دستگاهی که به پریز شبکه متصل شود بلافاصله به VLAN "
            "دسترسی پیدا می‌کند؛ این پایه‌ای‌ترین اصل اعتماد صفر است.",
            ["aaa new-model", "dot1x system-auth-control",
             "interface range <پورت‌های کاربری>", " access-session port-control auto",
             " dot1x pae authenticator", " mab"],
            "NIST AC-3 / Cisco IBNS 2.0")
    return None


@rule("ZT-002")
def r_ibns_legacy(f):
    if f.get("dot1x_system_auth") and not f.get("ibns2"):
        return Finding(
            "ZT-002", "802.1X با مدل قدیمی (legacy) پیاده‌سازی شده", "low", "zerotrust",
            "مدل IBNS 2.0 مبتنی بر policy-map کنترل اشتراک، انعطاف و قابلیت "
            "پشتیبان‌گیری هنگام قطع RADIUS را فراهم می‌کند.",
            ["authentication convert-to new-style forced"], "Cisco IBNS 2.0")
    return None


@rule("ZT-003")
def r_aaa_new_model(f):
    if not f.get("aaa_new_model"):
        return Finding(
            "ZT-003", "مدل AAA فعال نیست", "low", "auth",
            "بدون aaa new-model امکان احراز هویت متمرکز، تفکیک نقش و حسابداری "
            "دستورات وجود ندارد.",
            ["aaa new-model", "aaa authentication login default local",
             "aaa authorization exec default local"], "NIST AC-2")
    return None


@rule("ZT-004")
def r_cpp(f):
    if not f.get("cpp"):
        return Finding(
            "ZT-004", "حفاظت از Control-Plane تنظیم نشده", "low", "l2",
            "بدون CoPP، سیل ترافیک به سمت CPU می‌تواند مدیریت سوئیچ را از دسترس خارج کند.",
            ["policy-map PM-CoPP", " class class-default",
             "  police 128000 conform-action transmit exceed-action drop",
             "control-plane", " service-policy input PM-CoPP"],
            "Cisco Hardening Guide")
    return None


# ========================================================== بهداشت پیکربندی
@rule("HYG-001")
def r_no_hostname(f):
    if not f.get("hostname") or f["hostname"].lower() in ("switch", "router", "cisco"):
        return Finding(
            "HYG-001", "نام میزبان پیش‌فرض یا تعریف‌نشده", "low", "hygiene",
            "نام پیش‌فرض باعث سردرگمی در لاگ‌ها و خطای عملیاتی هنگام تغییر پیکربندی می‌شود.",
            ["hostname SW-ACCESS-01"], "Cisco Best Practice")
    return None


@rule("HYG-002")
def r_no_description(f):
    ports = _physical_ports(f)
    bad = [i["name"] for i in ports if not i.get("description")]
    if ports and len(bad) > len(ports) * 0.5:
        return Finding(
            "HYG-002", "بیشتر پورت‌ها توضیح (description) ندارند", "info", "hygiene",
            "نبود توضیح، ریشه‌یابی خطا و تشخیص پورت بلااستفاده را دشوار می‌کند.",
            ["interface <پورت>", " description <کاربرد پورت>"],
            "Cisco Best Practice", bad)
    return None


@rule("HYG-003")
def r_mgmt_ip(f):
    svis = [i for i in f.get("interfaces", []) if i["name"].startswith("Vlan") and i.get("ip_address")]
    if any(i["name"] == "Vlan1" for i in svis):
        return Finding(
            "HYG-003", "آدرس مدیریتی روی VLAN 1 تنظیم شده است", "medium", "l2",
            "VLAN مدیریتی باید از VLAN پیش‌فرض و از ترافیک کاربران جدا باشد.",
            ["interface Vlan1", " no ip address", " shutdown",
             "interface Vlan99", " description MANAGEMENT",
             " ip address 10.99.0.2 255.255.255.0"], "CIS 2.9")
    return None


@rule("HYG-004")
def r_password_recovery(f):
    if f.get("password_recovery", True):
        return Finding(
            "HYG-004", "بازیابی گذرواژه فیزیکی فعال است", "info", "hygiene",
            "در محیط‌هایی که دسترسی فیزیکی کنترل نشده، فرد با دسترسی به دستگاه می‌تواند "
            "گذرواژه را بازنشانی کند. غیرفعال‌سازی فقط در صورت وجود رویه بازیابی امن توصیه می‌شود.",
            ["no service password-recovery"], "CIS 1.1.6")
    return None


# ===================================================================== اجرا
def run_scan(facts: dict) -> dict[str, Any]:
    """اجرای تمام قواعد و محاسبه امتیاز ریسک."""
    findings: list[dict[str, Any]] = []
    for rule_id, fn in RULES:
        try:
            result = fn(facts)
        except Exception as exc:  # pragma: no cover
            result = Finding(rule_id, f"خطا در اجرای قاعده {rule_id}", "info",
                             "hygiene", str(exc))
        if result:
            findings.append(result.to_dict())

    counts = dict.fromkeys(SEVERITY_WEIGHT, 0)
    penalty = 0
    for item in findings:
        counts[item["severity"]] += 1
        penalty += SEVERITY_WEIGHT[item["severity"]]

    score = max(0, 100 - penalty)
    grade = ("A" if score >= 90 else "B" if score >= 75 else
             "C" if score >= 60 else "D" if score >= 40 else "F")

    severity_order = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}
    findings.sort(key=lambda x: (severity_order[x["severity"]], x["rule_id"]))

    by_category: dict[str, int] = {}
    for item in findings:
        by_category[item["category_fa"]] = by_category.get(item["category_fa"], 0) + 1

    return {
        "score": score,
        "grade": grade,
        "counts": counts,
        "total": len(findings),
        "by_category": by_category,
        "findings": findings,
        "checks_run": len(RULES),
        "passed": len(RULES) - len(findings),
    }


def remediation_script(findings: list[dict], only: list[str] | None = None) -> list[str]:
    """ساخت اسکریپت اصلاح از یافته‌های انتخاب‌شده."""
    out: list[str] = ["! اسکریپت اصلاح تولیدشده توسط سامانه — پیش از اجرا بازبینی کنید"]
    for item in findings:
        if only and item["rule_id"] not in only:
            continue
        if not item.get("remediation"):
            continue
        out.append("!")
        out.append(f"! [{item['rule_id']}] {item['title']} — شدت: {item['severity_fa']}")
        out.extend(item["remediation"])
    return out
