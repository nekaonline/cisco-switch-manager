"""مدل مرکزی پیکربندی (Intent Model).

کل نیت پیکربندی یک سوئیچ در قالب یک سند JSON نگه‌داری می‌شود؛ تولیدکننده
(generator) این سند را به دستورات IOS و تحلیل‌گر امنیتی آن را به یافته‌های
ریسک تبدیل می‌کند.
"""
from __future__ import annotations

import copy
from typing import Any

SECTIONS = [
    ("system", "سیستم و هویت"),
    ("management", "مدیریت و دسترسی"),
    ("vlans", "شبکه‌های مجازی (VLAN)"),
    ("interfaces", "پورت‌ها و اینترفیس‌ها"),
    ("portchannels", "پورت‌چنل (EtherChannel)"),
    ("dhcp", "سرویس DHCP"),
    ("stp", "درخت پوشا (STP)"),
    ("security", "سخت‌سازی امنیتی"),
    ("aaa", "AAA و 802.1X"),
    ("zero_trust", "سیاست‌های Zero-Trust"),
    ("routing", "مسیریابی لایه ۳"),
    ("monitoring", "لاگ و پایش"),
    ("qos", "کیفیت سرویس (QoS)"),
]

DEFAULT_INTENT: dict[str, Any] = {
    "meta": {
        "profile": "hardened",          # baseline | hardened | zero-trust
        "platform": "cat9k",            # cat9k | cat3850 | cat2960x | ios-generic
        "notes": "",
    },
    # ------------------------------------------------------------------ سیستم
    "system": {
        "hostname": "SW-ACCESS-01",
        "domain_name": "corp.local",
        "no_ip_domain_lookup": True,
        "service_password_encryption": True,
        "service_timestamps": True,
        "tcp_keepalives": True,
        "no_service_pad": True,
        "password_min_length": 10,
        "enable_secret": "",
        "secret_algorithm": "sha256",   # sha256 | scrypt | md5
        "users": [
            {"username": "netadmin", "privilege": 15, "secret": "", "algorithm": "sha256"}
        ],
        "timezone": {"name": "IRST", "hours": 3, "minutes": 30},
        "ntp": {
            "enabled": True,
            "authenticate": True,
            "key_id": 1,
            "key": "",
            "servers": [],
            "source_interface": "",
        },
        "banner_login": (
            "ورود غیرمجاز ممنوع است. تمامی فعالیت‌ها ثبت و پایش می‌شود.\n"
            "AUTHORIZED ACCESS ONLY - All activity is logged and monitored."
        ),
        "banner_motd": "",
        "banner_exec": "",
        "http_server": False,
        "https_server": False,
        "disable_unused_services": True,
    },
    # ----------------------------------------------------------------- مدیریت
    "management": {
        "mgmt_vlan": 99,
        "mgmt_ip": "",
        "mgmt_mask": "255.255.255.0",
        "mgmt_description": "MANAGEMENT",
        "default_gateway": "",
        "use_oob_port": False,
        "oob_ip": "",
        "oob_mask": "255.255.255.0",
        "ssh": {
            "enabled": True,
            "version": 2,
            "key_modulus": 4096,
            "keypair_name": "SSH-KEY",
            "timeout": 60,
            "auth_retries": 3,
            "strong_ciphers": True,
            "dh_min_size": 2048,
        },
        "telnet_enabled": False,
        "vty": {
            "lines": "0 15",
            "exec_timeout": 10,
            "logging_synchronous": True,
            "acl_name": "ACL-MGMT-ACCESS",
            "allowed_sources": [],          # ["10.99.0.0/24", "192.168.50.10"]
        },
        "console": {"exec_timeout": 10, "logging_synchronous": True},
        "aux_disabled": True,
    },
    # ------------------------------------------------------------------- VLAN
    "vlans": {
        "vtp_mode": "transparent",       # transparent | off | server | client
        "vtp_domain": "",
        "native_vlan": 1000,
        "blackhole_vlan": 999,
        "shutdown_vlan1": True,
        "list": [],                      # [{id,name,type,svi,...}]
    },
    # -------------------------------------------------------------- اینترفیس‌ها
    "interfaces": {
        "stack_members": 1,
        "ports_per_member": 24,
        "uplink_ports": [],
        "list": [],                      # [{name, role, ...}]
        "defaults": {
            "access": {
                "portfast": True,
                "bpduguard": True,
                "port_security": True,
                "ps_maximum": 3,
                "ps_violation": "restrict",
                "ps_sticky": True,
                "ps_aging_time": 10,
                "ps_aging_type": "inactivity",
                "storm_control": True,
                "storm_broadcast": 1.0,
                "storm_multicast": 1.0,
                "storm_action": "trap",
                "dhcp_snoop_rate": 15,
                "nonegotiate": True,
                "cdp": False,
                "lldp": False,
            },
            "trunk": {
                "nonegotiate": True,
                "dhcp_snoop_trust": True,
                "arp_inspect_trust": True,
                "stp_guard": "loop",
                "cdp": True,
                "lldp": True,
            },
        },
    },
    "portchannels": {"list": []},
    # ------------------------------------------------------------------- DHCP
    "dhcp": {
        "server_enabled": False,
        "pools": [],                     # [{name, network, mask, gateway, dns, ...}]
        "excluded": [],                  # [{start, end}]
        "relay": {"enabled": False, "helpers": [], "per_vlan": {}},
        "snooping": {
            "enabled": True,
            "vlans": [],
            "option82": False,
            "verify_mac": True,
            "database": "flash:/dhcp-snooping.db",
            "database_timeout": 300,
        },
        "arp_inspection": {
            "enabled": True,
            "vlans": [],
            "validate": ["src-mac", "dst-mac", "ip"],
            "rate_limit": 15,
        },
        "ip_source_guard": {"enabled": True, "port_security_mode": False},
    },
    # -------------------------------------------------------------------- STP
    "stp": {
        "mode": "rapid-pvst",            # rapid-pvst | mst | pvst
        "role": "access",                # root-primary | root-secondary | access
        "priority": 32768,
        "extend_system_id": True,
        "portfast_default": False,
        "bpduguard_default": True,
        "loopguard_default": True,
        "bpdufilter_default": False,
        "root_vlans": "1-4094",
        "mst": {"name": "REGION1", "revision": 1, "instances": []},
        "udld": {"enabled": True, "mode": "aggressive"},
        "errdisable_recovery": {
            "enabled": True,
            "interval": 300,
            "causes": [
                "bpduguard", "psecure-violation", "link-flap",
                "dhcp-rate-limit", "arp-inspection", "storm-control", "udld",
            ],
        },
    },
    # ----------------------------------------------------------------- امنیت
    "security": {
        "package": "hardened",           # baseline | hardened | zero-trust | custom
        "disable_cdp_global": False,
        "disable_lldp_global": False,
        "cpu_protection": True,
        "control_plane_policing": True,
        "dhcp_snooping": True,
        "dynamic_arp_inspection": True,
        "ip_source_guard": True,
        "bpdu_guard": True,
        "root_guard_on_access": True,
        "storm_control": True,
        "port_security": True,
        "unused_ports_shutdown": True,
        "unused_ports_vlan": 999,
        "dot1x": False,
        "macsec": False,
        "disable_services": [
            "service finger", "ip bootp server", "ip source-route",
            "ip gratuitous-arps", "service config", "ip identd", "boot network",
        ],
        "snmp": {
            "enabled": False,
            "version": "v3",
            "disable_v1v2": True,
            "v3_group": "SNMP-RO-GROUP",
            "v3_user": "snmpmon",
            "auth_proto": "sha",
            "auth_key": "",
            "priv_proto": "aes 128",
            "priv_key": "",
            "view": "SNMP-VIEW",
            "acl_name": "ACL-SNMP",
            "allowed_sources": [],
            "trap_hosts": [],
            "location": "",
            "contact": "",
        },
        "ssh_source_restrict": True,
        "login_block": {"enabled": True, "attempts": 3, "within": 60, "block_for": 300},
        "ipv6_hardening": True,
    },
    # -------------------------------------------------------------- AAA/802.1X
    "aaa": {
        "enabled": False,
        "new_model": False,
        "method": "ibns2",               # ibns2 | legacy
        "radius_servers": [],            # [{name, ip, auth_port, acct_port, key}]
        "group_name": "RADIUS-SRV",
        "source_interface": "",
        "fallback_local": True,
        "dot1x": {
            "enabled": False,
            "host_mode": "multi-domain",  # single-host | multi-domain | multi-auth | multi-host
            "mab": True,
            "order": "dot1x mab",
            "tx_period": 7,
            "max_reauth": 2,
            "reauth_timer": 7200,
            "closed_mode": True,
            "critical_vlan": 0,
            "guest_vlan": 0,
            "auth_fail_vlan": 0,
            "inactivity_timer": 300,
        },
        "coa": {"enabled": True, "port": 1700},
        "tacacs": {"enabled": False, "servers": [], "group_name": "TACACS-SRV"},
    },
    # ------------------------------------------------------------- Zero-Trust
    "zero_trust": {
        "enabled": False,
        "default_action": "deny",        # deny | permit
        "internal_networks": ["10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16"],
        "dns_servers": [],
        "policies": [],                  # [{name, type, ...}]
        "assignments": [],               # [{interface, policy}]
        "protected_ports": [],
        "isolation_vlan": 0,
    },
    # ------------------------------------------------------------- مسیریابی
    "routing": {
        "ip_routing": False,
        "static_routes": [],             # [{network, mask, next_hop, distance, name}]
        "ospf": {
            "enabled": False, "process_id": 1, "router_id": "", "area": "0",
            "networks": [], "passive_default": True, "active_interfaces": [],
            "auth": {"enabled": True, "type": "md5", "key_id": 1, "key": ""},
        },
        "hsrp": {"enabled": False, "groups": []},
        "acls": [],                      # [{name, type, entries:[...]}]
    },
    # ----------------------------------------------------------------- پایش
    "monitoring": {
        "logging": {
            "enabled": True,
            "buffered_size": 65536,
            "buffered_level": "informational",
            "console_level": "critical",
            "monitor_level": "warnings",
            "trap_level": "informational",
            "hosts": [],
            "source_interface": "",
            "origin_id": "hostname",
            "rate_limit": 0,
        },
        "archive": {
            "enabled": True,
            "log_config": True,
            "hidekeys": True,
            "notify_syslog": True,
            "path": "flash:/archive/$h-config",
            "max_versions": 10,
            "time_period": 1440,
        },
        "netflow": {"enabled": False, "collector": "", "port": 2055},
        "span": {"enabled": False, "sessions": []},
        "ip_sla": {"enabled": False, "entries": []},
        "ntp_logging": True,
    },
    # ------------------------------------------------------------------- QoS
    "qos": {
        "enabled": False,
        "trust_mode": "dscp",            # dscp | cos | none
        "auto_qos": True,
        "voice_ports": [],
        "policy_name": "QOS-VOICE",
    },
}


def new_intent() -> dict[str, Any]:
    """یک سند نیت تازه با مقادیر پیش‌فرض امن."""
    return copy.deepcopy(DEFAULT_INTENT)


def deep_merge(base: dict, patch: dict) -> dict:
    """ادغام بازگشتی patch در base (لیست‌ها جایگزین می‌شوند)."""
    out = copy.deepcopy(base)
    for key, value in patch.items():
        if key in out and isinstance(out[key], dict) and isinstance(value, dict):
            out[key] = deep_merge(out[key], value)
        else:
            out[key] = copy.deepcopy(value)
    return out


def normalize(intent: dict | None) -> dict:
    """تکمیل کلیدهای غایب با پیش‌فرض‌ها تا نسخه‌های قدیمی هم کار کنند."""
    return deep_merge(DEFAULT_INTENT, intent or {})


# ------------------------------------------------------------ بسته‌های امنیتی
SECURITY_PACKAGES: dict[str, dict[str, Any]] = {
    "baseline": {
        "title": "پایه (Baseline)",
        "subtitle": "حداقل سخت‌سازی موردنیاز هر سوئیچ عملیاتی",
        "color": "#3b82f6",
        "features": [
            "SSH نسخه ۲ و غیرفعال‌سازی Telnet",
            "رمز enable با الگوریتم SHA-256",
            "رمزگذاری گذرواژه‌ها و حداقل طول ۱۰ کاراکتر",
            "بنر هشدار قانونی و Exec-timeout",
            "غیرفعال‌سازی سرویس‌های بلااستفاده و HTTP",
            "ارسال لاگ به Syslog و Archive پیکربندی",
            "BPDU Guard روی پورت‌های دسترسی",
        ],
        "patch": {
            "system": {
                "service_password_encryption": True, "service_timestamps": True,
                "password_min_length": 10, "secret_algorithm": "sha256",
                "http_server": False, "https_server": False,
                "no_ip_domain_lookup": True, "tcp_keepalives": True,
            },
            "management": {
                "telnet_enabled": False,
                "ssh": {"enabled": True, "version": 2, "key_modulus": 2048,
                        "strong_ciphers": True},
                "vty": {"exec_timeout": 10}, "console": {"exec_timeout": 10},
                "aux_disabled": True,
            },
            "stp": {"mode": "rapid-pvst", "bpduguard_default": True},
            "monitoring": {"logging": {"enabled": True},
                           "archive": {"enabled": True, "hidekeys": True}},
            "security": {
                "package": "baseline", "dhcp_snooping": False,
                "dynamic_arp_inspection": False, "ip_source_guard": False,
                "port_security": False, "storm_control": False,
                "control_plane_policing": False, "dot1x": False,
                "login_block": {"enabled": True},
            },
            "dhcp": {
                "snooping": {"enabled": False},
                "arp_inspection": {"enabled": False},
                "ip_source_guard": {"enabled": False},
            },
            "aaa": {"enabled": False, "dot1x": {"enabled": False}},
            "zero_trust": {"enabled": False},
        },
    },
    "hardened": {
        "title": "سخت‌شده (Hardened)",
        "subtitle": "توصیه‌شده برای شبکه‌های سازمانی – مطابق CIS Benchmark",
        "color": "#8b5cf6",
        "features": [
            "همه موارد بسته پایه",
            "DHCP Snooping + Dynamic ARP Inspection + IP Source Guard",
            "Port-Security با MAC چسبنده و سیاست Restrict",
            "Storm-Control و Errdisable Recovery",
            "محدودسازی VTY با ACL مدیریتی",
            "SNMPv3 با رمزنگاری AES و غیرفعال‌سازی v1/v2c",
            "NTP احرازهویت‌شده و Control-Plane Policing",
            "خاموش‌سازی پورت‌های بلااستفاده در VLAN سیاه‌چاله",
        ],
        "patch": {
            "system": {
                "service_password_encryption": True, "service_timestamps": True,
                "password_min_length": 10, "secret_algorithm": "sha256",
                "http_server": False, "https_server": False,
                "no_ip_domain_lookup": True, "tcp_keepalives": True,
                "no_service_pad": True,
                "ntp": {"enabled": True, "authenticate": True},
            },
            "management": {
                "telnet_enabled": False,
                "ssh": {"enabled": True, "version": 2, "key_modulus": 4096,
                        "strong_ciphers": True, "dh_min_size": 2048},
                "vty": {"exec_timeout": 10}, "console": {"exec_timeout": 10},
                "aux_disabled": True,
            },
            "vlans": {"vtp_mode": "transparent", "shutdown_vlan1": True},
            "stp": {
                "mode": "rapid-pvst", "bpduguard_default": True,
                "loopguard_default": True, "bpdufilter_default": False,
                "udld": {"enabled": True, "mode": "aggressive"},
                "errdisable_recovery": {"enabled": True},
            },
            "monitoring": {"logging": {"enabled": True},
                           "archive": {"enabled": True, "hidekeys": True,
                                       "notify_syslog": True}},
            "security": {
                "package": "hardened", "dhcp_snooping": True,
                "dynamic_arp_inspection": True, "ip_source_guard": True,
                "port_security": True, "storm_control": True,
                "control_plane_policing": True, "unused_ports_shutdown": True,
                "ipv6_hardening": True, "dot1x": False,
                "login_block": {"enabled": True},
                "snmp": {"version": "v3", "disable_v1v2": True},
            },
            "dhcp": {
                "snooping": {"enabled": True, "option82": False, "verify_mac": True},
                "arp_inspection": {"enabled": True},
                "ip_source_guard": {"enabled": True},
            },
            "aaa": {"enabled": False, "dot1x": {"enabled": False}},
            "zero_trust": {"enabled": False},
        },
    },
    "zero-trust": {
        "title": "اعتماد صفر (Zero-Trust)",
        "subtitle": "بالاترین سطح – احراز هویت هر پورت پیش از دسترسی",
        "color": "#ef4444",
        "features": [
            "همه موارد بسته سخت‌شده",
            "802.1X با معماری مدرن IBNS 2.0 و MAB",
            "حالت Closed: هیچ ترافیکی پیش از احراز هویت عبور نمی‌کند",
            "VLAN مهمان، VLAN بحرانی و VLAN شکست احراز هویت",
            "سیاست دسترسی به‌ازای هر پورت (ایزوله / فقط اینترنت / کامل)",
            "Change of Authorization (CoA) برای قرنطینه آنی",
            "پورت‌های محافظت‌شده و جداسازی ترافیک کاربران",
            "ثبت کامل رویدادهای احراز هویت",
        ],
        "patch": {
            "system": {
                "service_password_encryption": True, "service_timestamps": True,
                "password_min_length": 12, "secret_algorithm": "scrypt",
                "http_server": False, "https_server": False,
                "no_ip_domain_lookup": True, "tcp_keepalives": True,
                "no_service_pad": True,
                "ntp": {"enabled": True, "authenticate": True},
            },
            "management": {
                "telnet_enabled": False,
                "ssh": {"enabled": True, "version": 2, "key_modulus": 4096,
                        "strong_ciphers": True, "dh_min_size": 2048,
                        "auth_retries": 2},
                "vty": {"exec_timeout": 5}, "console": {"exec_timeout": 5},
                "aux_disabled": True,
            },
            "vlans": {"vtp_mode": "transparent", "shutdown_vlan1": True},
            "stp": {
                "mode": "rapid-pvst", "bpduguard_default": True,
                "loopguard_default": True, "bpdufilter_default": False,
                "udld": {"enabled": True, "mode": "aggressive"},
                "errdisable_recovery": {"enabled": True},
            },
            "monitoring": {"logging": {"enabled": True},
                           "archive": {"enabled": True, "hidekeys": True,
                                       "notify_syslog": True}},
            "security": {
                "package": "zero-trust", "dhcp_snooping": True,
                "dynamic_arp_inspection": True, "ip_source_guard": True,
                "port_security": True, "storm_control": True,
                "control_plane_policing": True, "unused_ports_shutdown": True,
                "ipv6_hardening": True, "dot1x": True,
                "root_guard_on_access": True,
                "login_block": {"enabled": True, "attempts": 3, "block_for": 600},
                "snmp": {"version": "v3", "disable_v1v2": True},
            },
            "dhcp": {
                "snooping": {"enabled": True, "option82": False, "verify_mac": True},
                "arp_inspection": {"enabled": True},
                "ip_source_guard": {"enabled": True},
            },
            "aaa": {
                "enabled": True, "new_model": True, "method": "ibns2",
                "fallback_local": True, "coa": {"enabled": True},
                "dot1x": {"enabled": True, "closed_mode": True, "mab": True,
                          "host_mode": "multi-domain"},
            },
            "zero_trust": {"enabled": True, "default_action": "deny"},
        },
    },
}

# قالب‌های آماده سیاست دسترسی پورت (Zero-Trust)
PORT_POLICY_TEMPLATES = [
    {
        "id": "full-access",
        "title": "دسترسی کامل",
        "desc": "دسترسی بدون محدودیت به شبکه داخلی و اینترنت (پورت‌های مدیریتی و سرور)",
        "icon": "shield-check",
        "risk": "high",
    },
    {
        "id": "internet-only",
        "title": "فقط اینترنت",
        "desc": "دسترسی باز به اینترنت، مسدودسازی کامل شبکه‌های داخلی (مهمان / IoT)",
        "icon": "globe",
        "risk": "low",
    },
    {
        "id": "internal-only",
        "title": "فقط شبکه داخلی",
        "desc": "دسترسی به منابع داخلی، بدون اینترنت (ایستگاه‌های حساس)",
        "icon": "server",
        "risk": "low",
    },
    {
        "id": "restricted",
        "title": "محدود به مقصد مشخص",
        "desc": "فقط ارتباط با آدرس‌ها و پورت‌های تعریف‌شده (دوربین، POS، PLC)",
        "icon": "lock",
        "risk": "lowest",
    },
    {
        "id": "quarantine",
        "title": "قرنطینه",
        "desc": "ایزوله کامل؛ فقط DHCP و دسترسی به سرور اصلاح‌کننده",
        "icon": "alert",
        "risk": "lowest",
    },
    {
        "id": "isolated",
        "title": "ایزوله (Protected Port)",
        "desc": "قطع ارتباط پورت‌به‌پورت در همان VLAN",
        "icon": "split",
        "risk": "low",
    },
]

INTERFACE_ROLES = [
    {"id": "access-user", "title": "دسترسی کاربر", "desc": "ایستگاه کاری کاربر با سخت‌سازی کامل"},
    {"id": "access-voice", "title": "کاربر + تلفن IP", "desc": "VLAN داده و VLAN صوت روی یک پورت"},
    {"id": "access-server", "title": "سرور", "desc": "پورت سرور بدون Port-Security سخت‌گیرانه"},
    {"id": "access-printer", "title": "چاپگر / IoT", "desc": "دستگاه ثابت با MAC مشخص"},
    {"id": "access-ap", "title": "اکسس‌پوینت", "desc": "ترانک محدود برای AP بی‌سیم"},
    {"id": "trunk", "title": "ترانک", "desc": "اتصال به سوئیچ یا روتر دیگر"},
    {"id": "uplink", "title": "آپلینک", "desc": "اتصال به لایه بالاتر، مورد اعتماد DHCP/ARP"},
    {"id": "routed", "title": "لایه ۳ (Routed)", "desc": "پورت مسیریابی‌شده با آدرس IP"},
    {"id": "unused", "title": "بلااستفاده", "desc": "خاموش و منتقل‌شده به VLAN سیاه‌چاله"},
]
