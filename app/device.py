"""ارتباط امن با سوئیچ از طریق SSH (Netmiko).

نکات امنیتی:
* فقط SSH؛ Telnet پشتیبانی نمی‌شود.
* دستورات پیش از ارسال از فهرست سیاه عبور می‌کنند تا فرمان مخرب ارسال نشود.
* حالت «شبکه ایمن»: پیش از اعمال، reload زمان‌دار تنظیم می‌شود تا در صورت
  قطع ارتباط، دستگاه به پیکربندی قبلی بازگردد.
"""
from __future__ import annotations

import contextlib
import re
import socket
from typing import Any

from .settings import READ_ONLY_MODE, SSH_CONN_TIMEOUT, SSH_TIMEOUT

try:
    from netmiko import ConnectHandler
    from netmiko.exceptions import (
        NetmikoAuthenticationException,
        NetmikoTimeoutException,
    )
    NETMIKO_AVAILABLE = True
except Exception:  # pragma: no cover
    NETMIKO_AVAILABLE = False
    ConnectHandler = None  # type: ignore
    NetmikoAuthenticationException = NetmikoTimeoutException = Exception  # type: ignore


class DeviceError(RuntimeError):
    """خطای ارتباط یا اجرا روی دستگاه، با پیام فارسی."""


# دستورهایی که هرگز نباید از طریق سامانه ارسال شوند
FORBIDDEN_PATTERNS = [
    r"^\s*erase\b", r"^\s*format\b", r"^\s*delete\b", r"^\s*squeeze\b",
    r"^\s*write\s+erase\b", r"^\s*reload\b(?!\s+(in|at|cancel))",
    r"^\s*boot\s+system\s+flash", r"^\s*copy\s+\S+\s+(flash|bootflash|nvram)",
    r"^\s*archive\s+tar", r"^\s*test\s+", r"^\s*tclsh\b", r"^\s*event manager\b",
    r"^\s*license\s+(clear|boot)", r"^\s*upgrade\b", r"^\s*software\s+install",
    # سامانه هرگز خودش این دستورها را تولید نمی‌کند؛ مسدودسازی آن‌ها لایه دفاعی
    # اضافه در برابر بازگردانی یک پیکربندی دست‌ساز/مخرب (نه خروجی واقعی دستگاه) است
    r"^\s*crypto\s+key\s+zeroize\b", r"^\s*factory-reset\b", r"^\s*clear\s+config\b",
]
_FORBIDDEN_RE = [re.compile(p, re.I) for p in FORBIDDEN_PATTERNS]


def check_commands(commands: list[str]) -> list[str]:
    """بازگرداندن فهرست دستورهای مسدودشده."""
    blocked = []
    for cmd in commands:
        if any(rx.search(cmd) for rx in _FORBIDDEN_RE):
            blocked.append(cmd)
        if "\n" in cmd or "\r" in cmd:
            blocked.append(cmd)
    return blocked


def _conn_params(device: dict[str, Any], password: str, secret: str) -> dict[str, Any]:
    return {
        "device_type": device.get("device_type") or "cisco_ios",
        "host": device["host"],
        "port": int(device.get("port") or 22),
        "username": device.get("username") or "",
        "password": password,
        "secret": secret or password,
        "timeout": SSH_CONN_TIMEOUT,
        "conn_timeout": SSH_CONN_TIMEOUT,
        "banner_timeout": SSH_TIMEOUT,
        "auth_timeout": SSH_TIMEOUT,
        "fast_cli": False,
        "global_delay_factor": 1,
        "session_log": None,
    }


def _translate_error(exc: Exception) -> str:
    if isinstance(exc, NetmikoAuthenticationException):
        return "احراز هویت ناموفق بود؛ نام کاربری یا گذرواژه دستگاه را بررسی کنید."
    if isinstance(exc, NetmikoTimeoutException):
        return "اتصال در مهلت مقرر برقرار نشد؛ دسترسی شبکه و فعال بودن SSH را بررسی کنید."
    if isinstance(exc, socket.gaierror):
        return "نام یا آدرس میزبان قابل ترجمه نیست."
    if isinstance(exc, (ConnectionRefusedError, OSError)):
        return f"اتصال برقرار نشد: {exc}"
    return f"خطای ارتباط با دستگاه: {exc}"


class SwitchSession:
    """مدیر زمینه برای یک نشست SSH."""

    def __init__(self, device: dict[str, Any], password: str, secret: str = ""):
        if not NETMIKO_AVAILABLE:
            raise DeviceError("کتابخانه Netmiko نصب نیست؛ حالت برون‌خط را استفاده کنید.")
        if not device.get("host"):
            raise DeviceError("آدرس دستگاه تعیین نشده است.")
        if not device.get("username"):
            raise DeviceError("نام کاربری دستگاه تعیین نشده است.")
        self.device = device
        self.params = _conn_params(device, password, secret)
        self.conn = None

    def __enter__(self):
        try:
            self.conn = ConnectHandler(**self.params)
            if not self.conn.check_enable_mode():
                self.conn.enable()
        except Exception as exc:
            raise DeviceError(_translate_error(exc)) from exc
        return self

    def __exit__(self, exc_type, exc, tb):
        if self.conn:
            with contextlib.suppress(Exception):  # قطع اتصال نباید خطا بدهد
                self.conn.disconnect()
        return False

    # ------------------------------------------------------------- خواندن
    def send(self, command: str, read_timeout: int = 60) -> str:
        if check_commands([command]):
            raise DeviceError(f"دستور «{command}» به‌دلایل امنیتی مسدود است.")
        try:
            return self.conn.send_command(command, read_timeout=read_timeout)
        except Exception as exc:
            raise DeviceError(_translate_error(exc)) from exc

    def running_config(self) -> str:
        self.send("terminal length 0")
        return self.send("show running-config", read_timeout=180)

    def facts(self) -> dict[str, str]:
        from .parser import parse_version
        return parse_version(self.send("show version", read_timeout=60))

    def interface_status(self) -> str:
        return self.send("show interfaces status", read_timeout=90)

    def mac_table(self) -> str:
        return self.send("show mac address-table", read_timeout=90)

    def port_security_status(self) -> str:
        return self.send("show port-security", read_timeout=60)

    def vlan_brief(self) -> str:
        return self.send("show vlan brief", read_timeout=60)

    def cdp_neighbors(self) -> str:
        return self.send("show cdp neighbors detail", read_timeout=90)

    def dhcp_snooping(self) -> str:
        return self.send("show ip dhcp snooping", read_timeout=60)

    def interface_counters(self) -> str:
        return self.send("show interfaces counters errors", read_timeout=90)

    # ------------------------------------------------------------- نوشتن
    def apply(self, commands: list[str], save: bool = True,
              safety_reload_minutes: int = 0) -> dict[str, Any]:
        """اعمال پیکربندی با شبکه ایمن اختیاری."""
        if READ_ONLY_MODE:
            raise DeviceError("سامانه در حالت «فقط خواندن» است؛ اعمال پیکربندی مجاز نیست.")
        clean = [c for c in commands if c.strip() and not c.strip().startswith("!")]
        blocked = check_commands(clean)
        if blocked:
            raise DeviceError("دستورهای مسدودشده در مجموعه: " + "، ".join(blocked[:5]))

        result: dict[str, Any] = {"output": "", "saved": False, "safety": ""}
        try:
            # ترتیب حیاتی است: ابتدا زمان‌بندی بازگشت، سپس اعمال، سپس لغو بازگشت و
            # تنها در پایان ذخیره‌سازی. اگر پیش از لغو ذخیره کنیم، reload همان
            # پیکربندی جدید را بازمی‌گرداند و شبکه ایمن بی‌اثر می‌شود.
            if safety_reload_minutes:
                result["safety"] = self._arm_safety_reload(safety_reload_minutes)
            result["output"] = self.conn.send_config_set(
                clean, read_timeout=240, cmd_verify=False)
            if safety_reload_minutes:
                # رسیدن به این خط یعنی ارتباط پس از اعمال هنوز برقرار است
                result["output"] += "\n" + self.conn.send_command_timing(
                    "reload cancel", read_timeout=30)
                result["safety"] += " | لغو شد"
            if save:
                result["output"] += "\n" + self.conn.save_config()
                result["saved"] = True
        except Exception as exc:
            raise DeviceError(_translate_error(exc)) from exc
        result["errors"] = extract_cli_errors(result["output"])
        return result

    def _arm_safety_reload(self, minutes: int) -> str:
        """تنظیم reload زمان‌دار و پاسخ به پرسش‌های تأیید IOS.

        به پرسش «ذخیره شود؟» پاسخ no داده می‌شود تا در صورت reload، دستگاه به
        پیکربندی ذخیره‌شده قبلی برگردد.
        """
        last = self.conn.send_command_timing(f"reload in {minutes}", read_timeout=30)
        transcript = last
        # فقط آخرین پاسخ بررسی می‌شود؛ بررسی خروجی انباشته باعث ارسال
        # پاسخ‌های تکراری و بی‌مورد به دستگاه می‌شد.
        for _ in range(4):
            low = last.lower()
            if "yes/no" in low or "save?" in low or "[yes]" in low:
                reply = "no"
            elif "confirm" in low or "proceed" in low:
                reply = "\n"
            else:
                break
            last = self.conn.send_command_timing(reply, read_timeout=20)
            transcript += last
        return transcript.strip()[-500:]


def extract_cli_errors(output: str) -> list[str]:
    """استخراج پیام‌های خطای IOS از خروجی اعمال."""
    errors = []
    for line in (output or "").splitlines():
        if re.search(r"^%|Invalid input|Incomplete command|Ambiguous command|"
                     r"Command rejected|not supported|Error:", line.strip(), re.I):
            text = line.strip()
            if text and text not in errors:
                errors.append(text)
    return errors[:40]


def test_connection(device: dict[str, Any], password: str, secret: str = "") -> dict[str, Any]:
    """تست سریع اتصال و دریافت مشخصات پایه."""
    with SwitchSession(device, password, secret) as sess:
        info = sess.facts()
        prompt = sess.conn.find_prompt()
    return {"ok": True, "prompt": prompt, **info}


# ------------------------------------------- تحلیل خروجی‌های نمایشی برای UI
def parse_port_security_table(text: str) -> list[dict[str, Any]]:
    rows = []
    for line in text.splitlines():
        m = re.match(r"^\s*(\S+)\s+(\d+)\s+(\d+)\s+(\d+)\s+(\S+)\s*$", line)
        if m and not line.strip().startswith("Secure"):
            rows.append({
                "port": m.group(1), "max": int(m.group(2)),
                "current": int(m.group(3)), "violations": int(m.group(4)),
                "action": m.group(5),
            })
    return rows


def parse_vlan_brief(text: str) -> list[dict[str, Any]]:
    rows: list[dict[str, Any]] = []
    current: dict[str, Any] | None = None
    for line in text.splitlines():
        m = re.match(r"^(\d+)\s+(\S+)\s+(\S+)\s*(.*)$", line)
        if m:
            current = {"id": int(m.group(1)), "name": m.group(2),
                       "status": m.group(3),
                       "ports": [p.strip() for p in m.group(4).split(",") if p.strip()]}
            rows.append(current)
        elif current is not None and line.startswith(" " * 30):
            current["ports"].extend(p.strip() for p in line.split(",") if p.strip())
    return rows


def parse_cdp_neighbors(text: str) -> list[dict[str, str]]:
    neighbors = []
    for block in text.split("-------------------------"):
        did = re.search(r"Device ID:\s*(\S+)", block)
        lip = re.search(r"IP address:\s*(\S+)", block)
        local = re.search(r"Interface:\s*(\S+)", block)
        remote = re.search(r"Port ID \(outgoing port\):\s*(\S+)", block)
        plat = re.search(r"Platform:\s*([^,]+)", block)
        if did:
            neighbors.append({
                "device": did.group(1), "ip": lip.group(1) if lip else "",
                "local_port": local.group(1).rstrip(",") if local else "",
                "remote_port": remote.group(1) if remote else "",
                "platform": plat.group(1).strip() if plat else "",
            })
    return neighbors


def parse_interface_errors(text: str) -> list[dict[str, Any]]:
    rows = []
    for line in text.splitlines():
        m = re.match(r"^(\S+)\s+(\d+)\s+(\d+)\s+(\d+)\s+(\d+)\s+(\d+)\s+(\d+)", line)
        if m and not line.lower().startswith("port"):
            rows.append({
                "port": m.group(1), "align_err": int(m.group(2)),
                "fcs_err": int(m.group(3)), "xmit_err": int(m.group(4)),
                "rcv_err": int(m.group(5)), "undersize": int(m.group(6)),
                "single_col": int(m.group(7)),
            })
    return rows


_IFACE_HEADER_RE = re.compile(
    r"^(\S+) is (?:up|down|administratively down|deleted)", re.M)
_IN_RATE_RE = re.compile(r"\d+ minute input rate (\d+) bits/sec, (\d+) packets/sec")
_OUT_RATE_RE = re.compile(r"\d+ minute output rate (\d+) bits/sec, (\d+) packets/sec")
_IN_BYTES_RE = re.compile(r"packets input, (\d+) bytes")
_OUT_BYTES_RE = re.compile(r"packets output, (\d+) bytes")


_CPU_RE = re.compile(
    r"CPU utilization for five seconds:\s*(\d+)%/\d+%;\s*"
    r"one minute:\s*(\d+)%;\s*five minutes:\s*(\d+)%")


def parse_cpu_utilization(text: str) -> dict[str, int] | None:
    """تحلیل «show processes cpu» — نرخ اشغال پردازنده."""
    m = _CPU_RE.search(text or "")
    if not m:
        return None
    return {"five_sec": int(m.group(1)), "one_min": int(m.group(2)), "five_min": int(m.group(3))}


_MEM_RE = re.compile(r"^\s*Processor\s+\S+\s+(\d+)\s+(\d+)\s+(\d+)", re.M)


def parse_memory_statistics(text: str) -> dict[str, int] | None:
    """تحلیل «show memory statistics» — ردیف Processor (مجموع/استفاده‌شده/آزاد)."""
    m = _MEM_RE.search(text or "")
    if not m:
        return None
    total, used, free = int(m.group(1)), int(m.group(2)), int(m.group(3))
    if total <= 0:
        return None
    return {"total": total, "used": used, "free": free,
            "used_pct": round(used / total * 100)}


# دما روی پلتفرم‌های مختلف سیسکو با قالب‌های متفاوت گزارش می‌شود؛ این دو الگو
# رایج‌ترین قالب‌های «show environment»/«show env all»/«show env temperature»
# را پوشش می‌دهند. اگر چند حسگر دما وجود داشته باشد، داغ‌ترین مقدار برگردانده
# می‌شود (محافظه‌کارانه‌ترین حالت برای هشداردهی).
_TEMP_VALUE_RE = re.compile(r"Temperature Value:\s*(\d+)\s*Degree", re.I)
_TEMP_TABLE_RE = re.compile(r"Temp:?\s*\S*\s+\S+\s+\S+\s+(\d+)C\b", re.I)


def parse_environment_temperature(text: str) -> int | None:
    """تحلیل خروجی دما؛ بیشینه مقدار یافت‌شده در همه حسگرها برگردانده می‌شود."""
    text = text or ""
    values = [int(x) for x in _TEMP_VALUE_RE.findall(text)]
    values += [int(x) for x in _TEMP_TABLE_RE.findall(text)]
    return max(values) if values else None


_TRANSCEIVER_RE = re.compile(
    r"^(\S+)\s+([\d.]+|N/A)\s+([\d.]+|N/A)\s+([\d.]+|N/A)\s+"
    r"(-?[\d.]+|N/A)\s+(-?[\d.]+|N/A)\s*$", re.M)


def parse_transceivers(text: str) -> list[dict[str, Any]]:
    """تحلیل «show interfaces transceiver» — دمای SFP، ولتاژ، جریان و توان نوری."""
    out = []
    for m in _TRANSCEIVER_RE.finditer(text or ""):
        port, temp, volt, cur, tx, rx = m.groups()
        present = temp != "N/A"
        out.append({
            "port": port, "present": present,
            "temp_c": float(temp) if present else None,
            "voltage": float(volt) if volt != "N/A" else None,
            "current_ma": float(cur) if cur != "N/A" else None,
            "tx_dbm": float(tx) if tx != "N/A" else None,
            "rx_dbm": float(rx) if rx != "N/A" else None,
        })
    return out


def parse_interface_traffic(text: str) -> list[dict[str, Any]]:
    """تحلیل «show interfaces» برای نرخ و حجم ترافیک هر پورت."""
    rows: list[dict[str, Any]] = []
    headers = list(_IFACE_HEADER_RE.finditer(text))
    for idx, m in enumerate(headers):
        start = m.end()
        end = headers[idx + 1].start() if idx + 1 < len(headers) else len(text)
        block = text[start:end]
        in_rate = _IN_RATE_RE.search(block)
        out_rate = _OUT_RATE_RE.search(block)
        in_bytes = _IN_BYTES_RE.search(block)
        out_bytes = _OUT_BYTES_RE.search(block)
        rows.append({
            "port": m.group(1),
            "in_bps": int(in_rate.group(1)) if in_rate else 0,
            "in_pps": int(in_rate.group(2)) if in_rate else 0,
            "out_bps": int(out_rate.group(1)) if out_rate else 0,
            "out_pps": int(out_rate.group(2)) if out_rate else 0,
            "in_bytes": int(in_bytes.group(1)) if in_bytes else 0,
            "out_bytes": int(out_bytes.group(1)) if out_bytes else 0,
        })
    return rows
