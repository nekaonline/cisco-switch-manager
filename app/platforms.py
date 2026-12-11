"""شناسه‌های پلتفرم و قابلیت‌های کلی دستگاه.

این ماژول منبع واحد نام‌های قابل انتخاب است؛ تصمیم‌های CLI و تحلیل نحوی
در مبدل‌ها و آداپتورهای هر فروشنده باقی می‌مانند.
"""
from __future__ import annotations

import re
from dataclasses import dataclass

_HUAWEI_MARKERS = re.compile(
    r"(?im)^\s*(?:sysname\s+|vlan\s+batch\s+|port\s+link-type\s+|"
    r"port\s+default\s+vlan\s+|ip\s+route-static\s+|ntp-service\s+|stp\s+mode\s+|"
    r"info-center\s+loghost\s+|user-interface\s+vty\s+|interface\s+Vlanif\d+\b|"
    r"interface\s+(?:GE|XGE|10GE|FE|Eth-Trunk)\d+(?:/\d+){1,3}\b|"
    r"stelnet\s+server\s+enable\b|undo\s+(?:dns\s+resolve|shutdown|telnet)\b)")
_CISCO_MARKERS = re.compile(
    r"(?im)^\s*(?:hostname\s+|switchport\s+|ip\s+route\s+|"
    r"spanning-tree\s+mode\s+|line\s+vty\s+|ip\s+access-list\s+|"
    r"no\s+ip\s+domain\s+lookup\b|interface\s+Vlan\d+\b)")
# Substrings that every marker above must contain. They cheaply skip an
# expensive multiline regex search when a platform's syntax cannot be present.
_HUAWEI_PROBES = (
    "sysname", "batch", "link-type", "default", "route-static", "ntp-service",
    "stp", "info-center", "user-interface", "vlanif", "interface", "stelnet", "undo",
)
_CISCO_PROBES = (
    "hostname", "switchport", "route", "spanning-tree", "vty", "access-list",
    "domain", "vlan",
)


@dataclass(frozen=True)
class Platform:
    device_type: str
    vendor: str
    label: str
    intent_platform: str
    netmiko_type: str


PLATFORMS = {
    "cisco_ios": Platform("cisco_ios", "cisco", "Cisco IOS", "cat9k", "cisco_ios"),
    "cisco_xe": Platform("cisco_xe", "cisco", "Cisco IOS-XE", "cat9k", "cisco_xe"),
    "cisco_nxos": Platform("cisco_nxos", "cisco", "Cisco NX-OS", "ios-generic", "cisco_nxos"),
    "cisco_s300": Platform("cisco_s300", "cisco", "Cisco Small Business", "ios-generic", "cisco_s300"),
    # S5735/S5736 use Huawei VRP. The release is discovered at connection time;
    # do not silently assume a specific V200R/V600R syntax family.
    "huawei_vrp": Platform(
        "huawei_vrp", "huawei", "Huawei VRP (S5735/S5736)", "huawei_s57xx", "huawei_vrpv8"),
}


def get_platform(device_type: str | None) -> Platform:
    """بازگرداندن پلتفرم معتبر؛ فقط داده‌های قدیمیِ خالی به Cisco IOS می‌روند.

    شناسهٔ ناشناخته هرگز به Cisco fall back نمی‌شود، چون ممکن است باعث ارسال
    فرمان یا ارائهٔ ارزیابی امنیتی برای فروشندهٔ اشتباه شود.
    """
    key = str(device_type or "").strip()
    if not key:
        return PLATFORMS["cisco_ios"]
    try:
        return PLATFORMS[key]
    except KeyError as exc:
        raise ValueError(f"نوع دستگاه پشتیبانی نمی‌شود: {key}") from exc


def vendor_for_device_type(device_type: str | None) -> str:
    try:
        return get_platform(device_type).vendor
    except ValueError:
        return "unknown"


def is_huawei(device_type: str | None) -> bool:
    return vendor_for_device_type(device_type) == "huawei"


def is_cisco(device_type: str | None) -> bool:
    return vendor_for_device_type(device_type) == "cisco"


def detect_vendor(config: str) -> str:
    """تشخیص محافظه‌کارانهٔ فروشنده بر پایه نحو پیکربندی، نه نام فایل."""
    text = config or ""
    lowered = text.casefold()
    has_huawei = (any(probe in lowered for probe in _HUAWEI_PROBES)
                  and bool(_HUAWEI_MARKERS.search(text)))
    has_cisco = (any(probe in lowered for probe in _CISCO_PROBES)
                 and bool(_CISCO_MARKERS.search(text)))
    if has_huawei and has_cisco:
        # Mixed input is deliberately not guessed; callers must label it or
        # treat the unrecognized lines as losses during conversion.
        return "mixed"
    if has_huawei:
        return "huawei"
    if has_cisco:
        return "cisco"
    return "unknown"
