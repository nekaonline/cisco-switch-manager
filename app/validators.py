"""اعتبارسنجی سخت‌گیرانه ورودی‌ها.

هر مقداری که قرار است به خط فرمان IOS تبدیل شود باید از این ماژول عبور کند.
هدف: جلوگیری از تزریق فرمان (Command Injection) و تولید پیکربندی نامعتبر.
"""
from __future__ import annotations

import ipaddress
import re

# کاراکترهایی که می‌توانند در CLI سیسکو باعث شکستن خط یا تزریق شوند
_FORBIDDEN = re.compile(r"[\r\n\x00-\x08\x0b-\x1f\x7f|;`$]")

NAME_RE = re.compile(r"^[A-Za-z0-9](?:[A-Za-z0-9._\-]{0,62})$")
# مسیر فایل روی دستگاه: flash:/archive/$h-config — کاراکتر $ فقط در همین زمینه مجاز است
DEVICE_PATH_RE = re.compile(r"^[A-Za-z0-9]+:[A-Za-z0-9/._$\-]{0,120}$")
HOSTNAME_RE = re.compile(r"^[A-Za-z0-9](?:[A-Za-z0-9\-]{0,62})$")
DOMAIN_RE = re.compile(r"^[A-Za-z0-9](?:[A-Za-z0-9.\-]{0,126})[A-Za-z0-9]$")
IFNAME_RE = re.compile(
    r"^(?:GigabitEthernet|TenGigabitEthernet|TwentyFiveGigE|FortyGigabitEthernet|"
    r"HundredGigE|FastEthernet|Ethernet|Port-channel|Vlan|Loopback|AppGigabitEthernet)"
    r"[0-9]+(?:/[0-9]+){0,3}(?:\.[0-9]{1,4})?$"
)
MAC_RE = re.compile(r"^(?:[0-9a-fA-F]{4}\.){2}[0-9a-fA-F]{4}$")
DESC_RE = re.compile(r"^[^\r\n\x00-\x1f\x7f|;`$?]{0,200}$")
SECRET_RE = re.compile(r"^[A-Za-z0-9!@#%^&*()_+\-=\[\]{}:,./<>~]{1,127}$")


class ValidationError(ValueError):
    """خطای اعتبارسنجی با پیام فارسی."""

    def __init__(self, field: str, message: str):
        self.field = field
        self.message = message
        super().__init__(f"{field}: {message}")


def _clean(value: object) -> str:
    text = "" if value is None else str(value).strip()
    if _FORBIDDEN.search(text):
        raise ValidationError("ورودی", "کاراکتر غیرمجاز در مقدار یافت شد")
    return text


def safe_text(value: object, field: str, max_len: int = 200, allow_empty: bool = True) -> str:
    text = _clean(value)
    if not text:
        if allow_empty:
            return ""
        raise ValidationError(field, "مقدار نمی‌تواند خالی باشد")
    if len(text) > max_len:
        raise ValidationError(field, f"حداکثر طول مجاز {max_len} کاراکتر است")
    if not DESC_RE.match(text):
        raise ValidationError(field, "کاراکتر غیرمجاز در متن")
    return text


def name(value: object, field: str, allow_empty: bool = False) -> str:
    text = _clean(value)
    if not text:
        if allow_empty:
            return ""
        raise ValidationError(field, "مقدار نمی‌تواند خالی باشد")
    if not NAME_RE.match(text):
        raise ValidationError(field, "فقط حروف انگلیسی، عدد، نقطه، خط تیره و زیرخط مجاز است")
    return text


def hostname(value: object, field: str = "نام دستگاه") -> str:
    text = _clean(value)
    if not HOSTNAME_RE.match(text):
        raise ValidationError(field, "نام میزبان نامعتبر است (حروف انگلیسی، عدد و خط تیره)")
    return text


def domain(value: object, field: str = "نام دامنه", allow_empty: bool = True) -> str:
    text = _clean(value)
    if not text:
        if allow_empty:
            return ""
        raise ValidationError(field, "مقدار نمی‌تواند خالی باشد")
    if not DOMAIN_RE.match(text):
        raise ValidationError(field, "نام دامنه نامعتبر است")
    return text


def ipv4(value: object, field: str, allow_empty: bool = False) -> str:
    text = _clean(value)
    if not text:
        if allow_empty:
            return ""
        raise ValidationError(field, "آدرس IP الزامی است")
    try:
        return str(ipaddress.IPv4Address(text))
    except ValueError:
        raise ValidationError(field, "آدرس IPv4 نامعتبر است") from None


def ipv4_mask(value: object, field: str) -> str:
    text = _clean(value)
    try:
        addr = ipaddress.IPv4Address(text)
    except ValueError:
        raise ValidationError(field, "ماسک نامعتبر است") from None
    bits = bin(int(addr))[2:].zfill(32)
    if "01" in bits:
        raise ValidationError(field, "ماسک باید پیوسته باشد (مثل 255.255.255.0)")
    return str(addr)


def ipv4_network(addr: object, mask: object, field: str) -> ipaddress.IPv4Network:
    a = ipv4(addr, field)
    m = ipv4_mask(mask, field + " / ماسک")
    try:
        return ipaddress.IPv4Network(f"{a}/{m}", strict=False)
    except ValueError:
        raise ValidationError(field, "شبکه نامعتبر است") from None


def ipv4_or_cidr(value: object, field: str) -> str:
    """آدرس تکی یا شبکه CIDR — برای ورودی‌های امنیتی‌حساس مثل ACL و اعتماد صفر.

    عمداً strict است: اگر بیت‌های میزبان در ماسک شبکه صفر نباشند (مثل
    ۱۰.۰.۰.۵/۲۴ به‌جای ۱۰.۰.۰.۰/۲۴)، خطا می‌دهد به‌جای آنکه بی‌صدا آن را به
    آدرس شبکه گرد کند — یک اشتباه تایپی در پیشوند شبکه نباید بی‌سروصدا دامنه
    یک قاعده ACL را گسترش دهد.
    """
    text = _clean(value)
    try:
        if "/" in text:
            return str(ipaddress.IPv4Network(text, strict=True))
        return str(ipaddress.IPv4Address(text))
    except ValueError:
        raise ValidationError(
            field, "آدرس یا شبکه IPv4 نامعتبر است (برای شبکه، آدرس باید دقیقاً "
            "آدرس شبکه باشد؛ مثال درست: 10.0.0.0/24)") from None


def integer(value: object, field: str, lo: int, hi: int, default: int | None = None) -> int:
    if value in ("", None) and default is not None:
        return default
    try:
        num = int(str(value).strip())
    except (TypeError, ValueError):
        raise ValidationError(field, "باید عدد صحیح باشد") from None
    if not lo <= num <= hi:
        raise ValidationError(field, f"باید بین {lo} تا {hi} باشد")
    return num


def vlan_id(value: object, field: str = "شناسه VLAN") -> int:
    num = integer(value, field, 1, 4094)
    if 1002 <= num <= 1005:
        raise ValidationError(field, "محدوده 1002 تا 1005 برای سیسکو رزرو شده است")
    return num


def vlan_list(value: object, field: str = "فهرست VLAN") -> list[int]:
    """پذیرش «10,20,30-35» یا لیست عددی و بازگرداندن لیست مرتب و یکتا."""
    if isinstance(value, (list, tuple, set)):
        items = [str(v) for v in value]
    else:
        items = [p for p in re.split(r"[,\s]+", _clean(value)) if p]
    out: set[int] = set()
    for item in items:
        if "-" in item:
            lo_s, _, hi_s = item.partition("-")
            lo = integer(lo_s, field, 1, 4094)
            hi = integer(hi_s, field, 1, 4094)
            if lo > hi:
                raise ValidationError(field, "ابتدای بازه بزرگ‌تر از انتهاست")
            if hi - lo > 4094:
                raise ValidationError(field, "بازه بیش از حد بزرگ است")
            out.update(range(lo, hi + 1))
        else:
            out.add(integer(item, field, 1, 4094))
    return sorted(out)


def compact_vlan_list(vlans: list[int]) -> str:
    """تبدیل [10,11,12,20] به «10-12,20» برای خروجی CLI."""
    if not vlans:
        return ""
    vlans = sorted(set(vlans))
    parts: list[str] = []
    start = prev = vlans[0]
    for v in vlans[1:]:
        if v == prev + 1:
            prev = v
            continue
        parts.append(str(start) if start == prev else f"{start}-{prev}")
        start = prev = v
    parts.append(str(start) if start == prev else f"{start}-{prev}")
    return ",".join(parts)


def interface_name(value: object, field: str = "نام اینترفیس") -> str:
    text = _clean(value)
    text = expand_interface_abbrev(text)
    if not IFNAME_RE.match(text):
        raise ValidationError(field, "نام اینترفیس نامعتبر است (مثال: GigabitEthernet1/0/1)")
    return text


_ABBREV = [
    (re.compile(r"^10GE(?=\d)", re.IGNORECASE), "TenGigabitEthernet"),
    (re.compile(r"^XGE(?=\d)", re.IGNORECASE), "TenGigabitEthernet"),
    (re.compile(r"^GE(?=\d)", re.IGNORECASE), "GigabitEthernet"),
    (re.compile(r"^FE(?=\d)", re.IGNORECASE), "FastEthernet"),
    (re.compile(r"^Vlanif(?=\d)", re.IGNORECASE), "Vlan"),
    (re.compile(r"^Eth-Trunk(?=\d)", re.IGNORECASE), "Port-channel"),
    (re.compile(r"^Te(?=\d)", re.IGNORECASE), "TenGigabitEthernet"),
    (re.compile(r"^Twe(?=\d)", re.IGNORECASE), "TwentyFiveGigE"),
    (re.compile(r"^Fo(?=\d)", re.IGNORECASE), "FortyGigabitEthernet"),
    (re.compile(r"^Hu(?=\d)", re.IGNORECASE), "HundredGigE"),
    (re.compile(r"^Gi(?=\d)", re.IGNORECASE), "GigabitEthernet"),
    (re.compile(r"^Fa(?=\d)", re.IGNORECASE), "FastEthernet"),
    (re.compile(r"^Po(?=\d)", re.IGNORECASE), "Port-channel"),
    (re.compile(r"^Vl(?=\d)", re.IGNORECASE), "Vlan"),
    (re.compile(r"^Lo(?=\d)", re.IGNORECASE), "Loopback"),
    (re.compile(r"^Ap(?=\d)", re.IGNORECASE), "AppGigabitEthernet"),
    (re.compile(r"^Eth?(?=\d)", re.IGNORECASE), "Ethernet"),
]


def expand_interface_abbrev(text: str) -> str:
    """تبدیل نام کوتاه‌شده اینترفیس به نام کامل."""
    for pattern, full in _ABBREV:
        if pattern.match(text):
            return pattern.sub(full, text, count=1)
    return text


def short_interface(text: str) -> str:
    """نام کوتاه برای نمایش در جدول‌ها."""
    mapping = {
        "TenGigabitEthernet": "Te",
        "TwentyFiveGigE": "Twe",
        "FortyGigabitEthernet": "Fo",
        "HundredGigE": "Hu",
        "GigabitEthernet": "Gi",
        "FastEthernet": "Fa",
        "Port-channel": "Po",
        "AppGigabitEthernet": "Ap",
        "Loopback": "Lo",
        "Ethernet": "Et",
    }
    for full, short in mapping.items():
        if text.startswith(full):
            return short + text[len(full):]
    return text


def mac_address(value: object, field: str = "آدرس MAC") -> str:
    text = _clean(value).lower().replace("-", "").replace(":", "")
    if len(text) == 12 and re.fullmatch(r"[0-9a-f]{12}", text):
        text = f"{text[0:4]}.{text[4:8]}.{text[8:12]}"
    if not MAC_RE.match(text):
        raise ValidationError(field, "قالب MAC نامعتبر است (مثال: 00aa.bb11.2233)")
    return text


def secret(value: object, field: str, min_len: int = 8, allow_empty: bool = True) -> str:
    text = _clean(value)
    if not text:
        if allow_empty:
            return ""
        raise ValidationError(field, "مقدار نمی‌تواند خالی باشد")
    if len(text) < min_len:
        raise ValidationError(field, f"حداقل {min_len} کاراکتر لازم است")
    if not SECRET_RE.match(text):
        raise ValidationError(field, "کاراکتر غیرمجاز در رمز (فاصله و کوتیشن مجاز نیست)")
    return text


def device_path(value: object, field: str, default: str = "") -> str:
    """مسیر فایل روی خود دستگاه، مثل flash:/archive/$h-config."""
    text = "" if value is None else str(value).strip()
    if not text:
        return default
    if _FORBIDDEN.search(text.replace("$", "")):
        raise ValidationError(field, "کاراکتر غیرمجاز در مسیر")
    if not DEVICE_PATH_RE.match(text):
        raise ValidationError(field, "مسیر نامعتبر است (نمونه: flash:/archive/$h-config)")
    return text


def choice(value: object, field: str, options: list[str], default: str | None = None) -> str:
    text = _clean(value)
    if not text and default is not None:
        return default
    if text not in options:
        raise ValidationError(field, f"مقدار مجاز: {', '.join(options)}")
    return text


def boolean(value: object, default: bool = False) -> bool:
    if isinstance(value, bool):
        return value
    if value is None or value == "":
        return default
    return str(value).strip().lower() in ("1", "true", "yes", "on", "بله")


def banner_text(value: object, field: str = "بنر") -> str:
    """بنر چندخطی مجاز است اما کاراکتر پایان‌دهنده (^) حذف می‌شود."""
    text = "" if value is None else str(value)
    text = text.replace("\r\n", "\n").replace("\r", "\n")
    text = re.sub(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f^]", "", text)
    if len(text) > 2000:
        raise ValidationError(field, "متن بنر بیش از حد طولانی است")
    return text.strip("\n")


def password_strength(password: str) -> tuple[bool, str]:
    """بررسی قدرت گذرواژه ورود به خود سامانه."""
    if len(password) < 10:
        return False, "گذرواژه باید حداقل ۱۰ کاراکتر باشد"
    checks = [
        bool(re.search(r"[a-z]", password)),
        bool(re.search(r"[A-Z]", password)),
        bool(re.search(r"[0-9]", password)),
        bool(re.search(r"[^A-Za-z0-9]", password)),
    ]
    if sum(checks) < 3:
        return False, "گذرواژه باید حداقل سه مورد از: حرف کوچک، حرف بزرگ، عدد و نماد را داشته باشد"
    weak = {"password", "cisco", "admin", "12345678", "qwerty", "switch"}
    if password.lower() in weak or password.lower().strip("0123456789") in weak:
        return False, "گذرواژه بسیار ساده و قابل حدس است"
    return True, ""
