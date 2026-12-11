"""تبدیل محافظه‌کارانهٔ subset مشترک بین Cisco IOS و Huawei VRP.

این مبدل CLI مبدأ را بازپخش یا با جایگزینی متنی تغییر نمی‌دهد. فقط hostname،
VLAN، SVI، پورت‌های L2، مسیر ثابت، NTP ساده و میزبان Syslog را از parser به
یک مدل محدود مشترک می‌برد. هر خط دیگر به‌عنوان loss گزارش می‌شود. خروجی همیشه
پیش‌نمایش است و خودکار روی دستگاه اعمال نمی‌شود.
"""
from __future__ import annotations

import ipaddress
import re
from typing import Any

from . import huawei, parser, platforms
from . import validators as V

SUPPORTED_TARGETS = {"cisco_ios", "cisco_xe", "huawei_vrp"}


def _source_scanner(raw: str, vendor: str) -> list[dict[str, Any]]:
    """خطوطی که در subset مبدل نیستند را حفظ و قابل‌مشاهده گزارش می‌کند."""
    losses: list[dict[str, Any]] = []
    context = "global"
    context_name = ""
    is_huawei = vendor == "huawei"

    def supported(line: str, ctx: str) -> bool:
        if ctx == "vlan":
            return bool(re.fullmatch(r"name\s+[A-Za-z0-9_.-]{1,32}", line, re.IGNORECASE))
        if ctx == "interface":
            common = (
                r"description\s+[^\r\n]{0,200}", r"shutdown", r"no shutdown", r"undo shutdown",
                r"ip address\s+\d+\.\d+\.\d+\.\d+\s+\d+\.\d+\.\d+\.\d+",
            )
            if is_huawei:
                patterns = common + (
                    r"port link-type (?:access|trunk)",
                    r"port default vlan \d+", r"port trunk pvid vlan \d+",
                    r"port trunk allow-pass vlan (?!all\b)[\d\s,.-]+",
                    r"stp edged-port enable", r"stp bpdu-protection",
                    r"port-security enable", r"port-security max-mac-num \d+",
                    r"port-security protect-action (?:restrict|shutdown|protect)",
                    r"port-security mac-address sticky",
                    r"dhcp snooping trusted", r"eth-trunk \d+",
                )
            else:
                patterns = common + (
                    r"switchport mode (?:access|trunk)",
                    r"switchport access vlan \d+",
                    r"switchport trunk native vlan \d+",
                    r"switchport trunk allowed vlan (?!all\b)[\d\s,.-]+",
                    r"switchport nonegotiate",
                    r"spanning-tree portfast(?: edge)?",
                    r"spanning-tree bpduguard enable",
                    r"switchport port-security",
                    r"switchport port-security maximum \d+",
                    r"switchport port-security violation (?:protect|restrict|shutdown)",
                    r"switchport port-security mac-address sticky",
                )
            return any(re.fullmatch(pattern, line, re.IGNORECASE) for pattern in patterns)
        return False

    for lineno, raw_line in enumerate((raw or "").replace("\r", "").splitlines(), 1):
        line = raw_line.strip()
        if not line:
            continue
        if line in ("!", "#"):
            context, context_name = "global", ""
            continue
        if re.match(r"^(?:end|return|quit|exit)$", line, re.IGNORECASE):
            context, context_name = "global", ""
            continue
        if re.match(r"^(?:Building configuration|Current configuration|Using\s+\d+\s+out)",
                    line, re.IGNORECASE):
            continue
        if re.match(r"^version\s+[\w.()]+$", line, re.IGNORECASE):
            continue

        # Block headers are handled before indentation, because several saved
        # VRP/IOS exports contain leading whitespace on otherwise global lines.
        m = re.match(r"^interface\s+(\S+)$", line, re.IGNORECASE)
        if m:
            context, context_name = "interface", m.group(1)
            continue
        m = re.match(r"^vlan\s+(\d+)$", line, re.IGNORECASE)
        if m:
            context, context_name = "vlan", m.group(1)
            continue

        if context in ("interface", "vlan") and raw_line[:1].isspace():
            if supported(line, context):
                continue
            losses.append({"line": lineno, "command": line,
                           "context": f"{context} {context_name}",
                           "reason": "این دستور در subset امن تبدیل پشتیبانی نمی‌شود."})
            continue

        if is_huawei:
            ok = bool(
                re.fullmatch(r"sysname\s+[A-Za-z0-9-]{1,63}", line, re.IGNORECASE)
                or re.fullmatch(r"vlan batch\s+[\d\s,.-]+", line, re.IGNORECASE)
                or re.fullmatch(r"undo dns resolve", line, re.IGNORECASE)
                or re.fullmatch(r"dns resolve", line, re.IGNORECASE)
                or re.fullmatch(r"ip route-static\s+\d+\.\d+\.\d+\.\d+\s+"
                                r"\d+\.\d+\.\d+\.\d+\s+\d+\.\d+\.\d+\.\d+",
                                line, re.IGNORECASE)
                or re.fullmatch(r"stp mode (?:rstp|mstp|stp)", line, re.IGNORECASE)
                or re.fullmatch(r"stp bpdu-protection", line, re.IGNORECASE)
                or re.fullmatch(r"ntp-service unicast-server \d+\.\d+\.\d+\.\d+", line, re.IGNORECASE)
                or re.fullmatch(r"info-center loghost \d+\.\d+\.\d+\.\d+", line, re.IGNORECASE)
            )
        else:
            ok = bool(
                re.fullmatch(r"hostname\s+[A-Za-z0-9-]{1,63}", line, re.IGNORECASE)
                or re.fullmatch(r"no ip domain lookup", line, re.IGNORECASE)
                or re.fullmatch(r"ip route\s+\d+\.\d+\.\d+\.\d+\s+"
                                r"\d+\.\d+\.\d+\.\d+\s+\d+\.\d+\.\d+\.\d+",
                                line, re.IGNORECASE)
                or re.fullmatch(r"spanning-tree mode (?:rapid-pvst|pvst|mst)", line, re.IGNORECASE)
                or re.fullmatch(r"ntp server \d+\.\d+\.\d+\.\d+", line, re.IGNORECASE)
                or re.fullmatch(r"logging (?:host )?\d+\.\d+\.\d+\.\d+", line, re.IGNORECASE)
            )
        if ok:
            continue
        losses.append({"line": lineno, "command": line, "context": "global",
                       "reason": "این دستور در subset امن تبدیل پشتیبانی نمی‌شود."})

    # Repeat/truncate safely: full count is returned separately by the caller.
    return losses


def _canonical_source_interface(name: str, vendor: str) -> str:
    if vendor == "huawei":
        return huawei.canonical_interface(name)
    return V.expand_interface_abbrev(name)


def _target_interface(name: str, target_vendor: str) -> str:
    if target_vendor == "cisco":
        return V.interface_name(name, "اینترفیس مقصد")
    value = str(name or "").strip()
    # S5735/S5736 interface syntax only; subinterfaces, Eth-Trunk, Vlanif and
    # L3-only interfaces require explicit feature work and are intentionally refused.
    if not re.fullmatch(
        r"(?:GigabitEthernet|XGigabitEthernet|TenGigabitEthernet|FastEthernet|Ethernet)"
        r"\d+(?:/\d+){1,3}", value, re.IGNORECASE):
        raise V.ValidationError("اینترفیس مقصد",
                                "برای Huawei فقط نام پورت فیزیکی کامل مانند "
                                "GigabitEthernet0/0/1 پذیرفته می‌شود")
    return value


def _ipv4_pair(address: str, mask: str, label: str) -> tuple[str, str]:
    ip = V.ipv4(address, label)
    netmask = V.ipv4_mask(mask, label)
    return ip, netmask


def _generic_vlan_id(value: object, label: str = "شناسه VLAN") -> int:
    return V.integer(value, label, 1, 4094)


def _target_vlan_id(value: object, target_vendor: str, label: str = "شناسه VLAN") -> int:
    vid = _generic_vlan_id(value, label)
    if target_vendor == "cisco" and 1002 <= vid <= 1005:
        raise V.ValidationError(label, "محدوده 1002 تا 1005 در Cisco رزرو شده است")
    return vid


def _collect_vlans(facts: dict[str, Any]) -> dict[int, str]:
    vlans: dict[int, str] = {}
    for row in facts.get("vlans", []) or []:
        try:
            vid = _generic_vlan_id(row.get("id"))
            name = V.safe_text(row.get("name", ""), "نام VLAN", 32)
            vlans[vid] = name
        except V.ValidationError:
            continue
    return vlans


def _interface_list(facts: dict[str, Any]) -> list[dict[str, Any]]:
    result = []
    for iface in facts.get("interfaces", []) or []:
        name = str(iface.get("name") or "")
        if name.lower().startswith(("vlan", "vlanif", "loopback", "null", "port-channel")):
            continue
        result.append(iface)
    return result


def _svi_list(facts: dict[str, Any]) -> list[dict[str, Any]]:
    return [i for i in facts.get("interfaces", []) or []
            if str(i.get("name") or "").lower().startswith(("vlan", "vlanif"))
            and i.get("ip_address")]


def _append_unique(target: list[dict[str, Any]], row: dict[str, Any]) -> None:
    if row not in target:
        target.append(row)


def convert_config(raw: str, target_device_type: str,
                   interface_map: dict[str, str] | None = None,
                   target_version: str = "") -> dict[str, Any]:
    """ساخت پیش‌نمایش تبدیل بین فروشنده‌ها، بدون امکان اعمال خودکار.

    برای پورت‌های فیزیکی mapping دستی الزامی است؛ نام/شماره پورت Cisco هیچ‌گاه
    به‌صورت حدسی به نام پورت Huawei (یا برعکس) کپی نمی‌شود.
    """
    raw = raw or ""
    detected = platforms.detect_vendor(raw)
    warnings: list[str] = [
        "این خروجی فقط پیش‌نمایش است؛ سامانه آن را خودکار روی دستگاه اعمال نمی‌کند.",
        "رمزها، هش‌های کاربری، ACLها و قابلیت‌های خارج از subset تبدیل‌شده کپی نمی‌شوند.",
    ]
    if target_device_type not in SUPPORTED_TARGETS:
        return {
            "ok": False, "config": "", "source_vendor": detected,
            "target_vendor": platforms.vendor_for_device_type(target_device_type),
            "target_device_type": str(target_device_type or ""),
            "errors": ["پلتفرم مقصد در مبدل فعلی پشتیبانی نمی‌شود."],
            "warnings": warnings, "losses": [], "loss_count": 0,
            "interfaces": [], "requires_interface_mapping": False,
            "ready_for_manual_review": False, "safe_to_apply": False,
        }
    target = platforms.get_platform(target_device_type)
    errors: list[str] = []
    if detected not in ("cisco", "huawei"):
        return {
            "ok": False, "config": "", "source_vendor": detected,
            "target_vendor": target.vendor, "errors": [
                "فروشنده از روی نحو پیکربندی با اطمینان تشخیص داده نشد؛ فایل کامل running-config لازم است."],
            "warnings": warnings, "losses": [], "loss_count": 0,
            "interfaces": [], "requires_interface_mapping": False,
            "ready_for_manual_review": False, "safe_to_apply": False,
        }
    if detected == target.vendor:
        errors.append("این مبدل فقط برای تبدیل بین Cisco و Huawei است؛ مبدأ و مقصد هم‌فروشنده‌اند.")

    parsed = parser.parse_config(raw)
    facts = parsed.get("facts") or {}
    source_vendor = str(facts.get("vendor") or detected)
    if source_vendor != detected:
        errors.append("فروشندهٔ تشخیص‌داده‌شده با parser هم‌خوانی ندارد؛ تبدیل متوقف شد.")
    if source_vendor not in ("cisco", "huawei"):
        errors.append("فروشنده مبدأ پشتیبانی نمی‌شود.")

    target_version = V.safe_text(target_version, "نسخه مقصد", 80)
    if target.vendor == "huawei":
        if not target_version:
            warnings.append("نسخه VRP مقصد مشخص نیست؛ نحوهای وابسته به release قابل تأیید نیستند.")
        warnings.append("تبدیل به S5735/S5736 بر اساس subset عمومی VRP است و باید با نسخه دقیق "
                        "VRP و پیکربندی آزمایشی همان مدل تطبیق داده شود.")
    else:
        warnings.append("خروجی Cisco فقط برای IOS/IOS-XE سبک است؛ این خروجی برای NX-OS یا "
                        "Cisco Small Business تأیید نشده است.")

    if not isinstance(interface_map, dict):
        interface_map = {}
    if len(interface_map) > 512:
        errors.append("تعداد نگاشت‌های اینترفیس از حد مجاز بیشتر است.")
        interface_map = {}
    normalized_map: dict[str, str] = {}
    map_errors: list[str] = []
    for source_name, target_name in interface_map.items():
        try:
            source_key = _canonical_source_interface(str(source_name), source_vendor)
            target_value = _target_interface(str(target_name), target.vendor)
            if len(source_key) > 80:
                raise V.ValidationError("اینترفیس مبدأ", "نام اینترفیس بیش از حد طولانی است")
            if target_value in normalized_map.values():
                raise V.ValidationError("نگاشت اینترفیس", "یک پورت مقصد به چند پورت مبدأ نگاشت شده است")
            normalized_map[source_key] = target_value
        except V.ValidationError as exc:
            map_errors.append(f"{exc.field}: {exc.message}")
    errors.extend(map_errors)

    interfaces = _interface_list(facts)
    interface_names = []
    for iface in interfaces:
        raw_name = str(iface.get("name") or "")
        source_name = _canonical_source_interface(raw_name, source_vendor)
        interface_names.append({
            "source": source_name,
            "raw": str(iface.get("raw_name") or raw_name),
            "mode": str(iface.get("mode") or "unknown"),
            "mapped": source_name in normalized_map,
        })

    losses = _source_scanner(raw, source_vendor)
    if len(losses) > 500:
        losses = losses[:500]
    # The parser can see interface settings even when a source export omits
    # indentation. These checks ensure important semantic fields are not dropped.
    for iface in interfaces:
        mode = str(iface.get("mode") or "unknown").lower()
        name = str(iface.get("name") or "")
        if mode in ("unknown", "hybrid"):
            _append_unique(losses, {"line": 0, "command": name,
                                    "context": "interface", "reason":
                                    "حالت پورت از پیکربندی مبدأ با اطمینان استخراج نشد."})
        if mode == "trunk":
            allowed = str(iface.get("allowed_vlans") or "").strip()
            if not allowed or allowed.lower() == "all":
                _append_unique(losses, {"line": 0, "command": name,
                                        "context": "interface", "reason":
                                        "برای trunk باید فهرست VLAN مجاز صریح و محدود باشد."})
        if mode == "routed":
            _append_unique(losses, {"line": 0, "command": name,
                                    "context": "interface", "reason":
                                    "پورت لایه ۳ در این مرحله نگاشت نمی‌شود."})
        if int(iface.get("voice_vlan") or 0):
            _append_unique(losses, {"line": 0, "command": name,
                                    "context": "interface", "reason":
                                    "Voice VLAN در این مرحله نگاشت نمی‌شود."})
        if int(iface.get("channel_group") or 0):
            _append_unique(losses, {"line": 0, "command": name,
                                    "context": "interface", "reason":
                                    "EtherChannel/Eth-Trunk به‌دلیل تفاوت پروتکل/شماره‌گذاری نگاشت نمی‌شود."})
        if iface.get("acl_in") or iface.get("acl_out") or iface.get("dot1x") or iface.get("mab"):
            _append_unique(losses, {"line": 0, "command": name,
                                    "context": "interface", "reason":
                                    "ACL/802.1X/MAB روی این پورت در subset مبدل نیست."})
        if iface.get("storm_control") or iface.get("arp_inspect_trust") or iface.get("ip_source_guard"):
            _append_unique(losses, {"line": 0, "command": name,
                                    "context": "interface", "reason":
                                    "کنترل طوفان، DAI و IP Source Guard نگاشت نشده‌اند."})
        if iface.get("port_security") and (
                int(iface.get("ps_maximum") or 0) < 1
                or str(iface.get("ps_violation") or "restrict").lower()
                not in ("restrict", "shutdown", "protect")):
            _append_unique(losses, {"line": 0, "command": name,
                                    "context": "interface", "reason":
                                    "پارامترهای Port-Security قابل نگاشت دقیق نیستند."})
        if source_name not in normalized_map:
            _append_unique(losses, {"line": 0, "command": source_name,
                                    "context": "interface", "reason":
                                    "نگاشت صریح پورت مبدأ به پورت مقصد لازم است؛ شماره‌گذاری خودکار انجام نمی‌شود."})

    # Losses from the scanner and semantic checks are intentionally exposed
    # rather than omitted. The output may still be useful as a reviewed draft.
    known_vlan_map = _collect_vlans(facts)
    physical_outputs: list[tuple[str, dict[str, Any]]] = []
    for iface in interfaces:
        source_name = _canonical_source_interface(str(iface.get("name") or ""), source_vendor)
        target_name = normalized_map.get(source_name)
        if not target_name:
            continue
        mode = str(iface.get("mode") or "unknown").lower()
        try:
            if mode not in ("access", "trunk"):
                continue
            target_name = _target_interface(target_name, target.vendor)
            for field in ("access_vlan", "native_vlan"):
                raw_vid = iface.get(field) or 0
                if raw_vid:
                    _target_vlan_id(raw_vid, target.vendor, field)
            if mode == "trunk":
                allowed_text = str(iface.get("allowed_vlans") or "").strip()
                if not allowed_text or allowed_text.lower() == "all":
                    continue
                allowed = V.vlan_list(allowed_text, "VLANهای trunk")
                for vid in allowed:
                    _target_vlan_id(vid, target.vendor, "VLANهای trunk")
            else:
                allowed = []
            if iface.get("port_security"):
                V.integer(iface.get("ps_maximum") or 3, "حداکثر MAC", 1, 4096, 3)
                V.choice(iface.get("ps_violation") or "restrict", "سیاست Port-Security",
                         ["protect", "restrict", "shutdown"], "restrict")
        except V.ValidationError as exc:
            errors.append(f"{exc.field}: {exc.message}")
            continue
        physical_outputs.append((target_name, iface))
        for field in ("access_vlan", "native_vlan"):
            try:
                vid = int(iface.get(field) or 0)
            except (TypeError, ValueError):
                vid = 0
            if 1 <= vid <= 4094:
                known_vlan_map.setdefault(vid, f"VLAN{vid}")
        for vid in allowed:
            known_vlan_map.setdefault(vid, f"VLAN{vid}")

    for vid in known_vlan_map:
        try:
            _target_vlan_id(vid, target.vendor)
        except V.ValidationError as exc:
            errors.append(f"{exc.field}: {exc.message}")

    svi_outputs: list[dict[str, Any]] = []
    for svi in _svi_list(facts):
        name = str(svi.get("name") or "")
        match = re.search(r"(\d+)$", name)
        if not match:
            _append_unique(losses, {"line": 0, "command": name, "context": "SVI",
                                    "reason": "شناسه VLAN این SVI استخراج نشد."})
            continue
        try:
            vid = _generic_vlan_id(match.group(1), "VLAN رابط مدیریتی")
            ip, mask = _ipv4_pair(str(svi.get("ip_address") or ""),
                                  str(svi.get("ip_mask") or ""), "IP رابط VLAN")
        except V.ValidationError as exc:
            errors.append(f"{exc.field}: {exc.message}")
            continue
        svi_outputs.append({"vlan": vid, "ip": ip, "mask": mask,
                            "description": str(svi.get("description") or "")})
        known_vlan_map.setdefault(vid, f"VLAN{vid}")

    routes = facts.get("static_routes") or []
    validated_routes: list[dict[str, Any]] = []
    for route in routes:
        try:
            network = V.ipv4(route.get("network"), "شبکه مسیر")
            mask = V.ipv4_mask(route.get("mask"), "ماسک مسیر")
            next_hop = V.ipv4(route.get("next_hop"), "دروازه بعدی")
            ipaddress.IPv4Network(f"{network}/{mask}", strict=False)
            validated_routes.append({"network": network, "mask": mask,
                                     "next_hop": next_hop})
        except (V.ValidationError, ValueError) as exc:
            errors.append(f"مسیر ثابت: مقدار نامعتبر ({exc}).")

    if source_vendor == "huawei":
        stp_match = re.search(r"(?im)^\s*stp\s+mode\s+(\S+)", raw)
        stp_priority_match = re.search(r"(?im)^\s*stp\s+priority\s+(\d+)", raw)
    else:
        stp_match = re.search(r"(?im)^\s*spanning-tree\s+mode\s+(\S+)", raw)
        stp_priority_match = re.search(
            r"(?im)^\s*spanning-tree\s+vlan\s+[\d,-]+\s+priority\s+\d+", raw)
    stp_mode = stp_match.group(1).lower() if stp_match else ""
    stp_mode_commands = {
        "rapid-pvst": ("rstp", "spanning-tree mode rapid-pvst"),
        "pvst": ("stp", "spanning-tree mode pvst"),
        "mst": ("mstp", "spanning-tree mode mst"),
        "rstp": ("rstp", "spanning-tree mode rapid-pvst"),
        "mstp": ("mstp", "spanning-tree mode mst"),
        "stp": ("stp", "spanning-tree mode pvst"),
    }
    stp_command = ""
    if stp_mode:
        mapped = stp_mode_commands.get(stp_mode)
        if mapped:
            stp_command = mapped[0] if target.vendor == "huawei" else mapped[1]
        losses.append({"line": 0, "command": f"STP mode: {stp_mode}",
                        "context": "STP", "reason":
                        "حالت و رفتار STP بین فروشنده‌ها یک‌به‌یک معادل نیست؛ "
                        "درخت‌های VLAN و نقش ریشه باید روی مقصد جداگانه بازبینی شوند."})
    elif interfaces:
        losses.append({"line": 0, "command": "STP default", "context": "STP",
                        "reason": "حالت پیش‌فرض STP روی مبدأ و مقصد ممکن است متفاوت باشد؛ "
                        "پیش از استفاده، توپولوژی و ریشه‌های STP را بازبینی کنید."})
    if stp_priority_match or facts.get("stp_priority"):
        losses.append({"line": 0, "command": "STP priority", "context": "STP",
                        "reason": "اولویت ریشهٔ Cisco در هر VLAN و اولویت Huawei در درخت "
                        "پوشا ممکن است متفاوت تفسیر شود و خودکار منتقل نمی‌شود."})
    if (facts.get("bpdu_protection") and target.vendor == "cisco"
            and not any(i.get("portfast") for i in interfaces)):
        # VRP global BPDU protection is represented on Cisco by per-port
        # protection only for edge ports; the mapper below emits it there.
        losses.append({"line": 0, "command": "stp bpdu-protection", "context": "STP",
                        "reason": "حفاظت BPDU سراسری Huawei بدون پورت edge متناظر "
                        "به Cisco نگاشت نمی‌شود."})
    for iface in interfaces:
        if iface.get("bpduguard") and not iface.get("portfast"):
            _append_unique(losses, {"line": 0, "command": str(iface.get("name") or ""),
                                    "context": "STP", "reason":
                                    "BPDU Guard بدون edge/PortFast معادل مستقیم ندارد."})

    # Emit only the explicitly supported common subset. No source CLI line is
    # copied verbatim, and credential-bearing commands are never serialized.
    if target.vendor == "huawei":
        lines = ["# تبدیل پیش‌نمایش‌شده از Cisco به Huawei VRP",
                 "# فقط پس از بازبینی روی مدل و نسخه دقیق مقصد استفاده شود."]
        hostname = str(facts.get("hostname") or "").strip()
        if hostname:
            try:
                lines.append(f"sysname {V.hostname(hostname)}")
            except V.ValidationError as exc:
                errors.append(f"{exc.field}: {exc.message}")
        if facts.get("ip_domain_lookup") is False:
            lines.append("undo dns resolve")
        if stp_command:
            lines.append(f"stp mode {stp_command}")
        vlan_ids = sorted(v for v in known_vlan_map if v != 1)
        if vlan_ids:
            lines.append("vlan batch " + " ".join(str(v) for v in vlan_ids))
        for vid in vlan_ids:
            name = known_vlan_map.get(vid, "")
            lines.extend([f"vlan {vid}"])
            if name and not name.upper().startswith("VLAN"):
                try:
                    lines.append(f" name {V.safe_text(name, 'نام VLAN', 32)}")
                except V.ValidationError as exc:
                    errors.append(f"{exc.field}: {exc.message}")
            lines.append(" quit")
        for svi in svi_outputs:
            lines.extend([f"interface Vlanif{svi['vlan']}"])
            if svi["description"]:
                try:
                    lines.append(f" description {V.safe_text(svi['description'], 'توضیح SVI', 200)}")
                except V.ValidationError as exc:
                    errors.append(f"{exc.field}: {exc.message}")
            lines.extend([f" ip address {svi['ip']} {svi['mask']}", " quit"])
        bpdu_protection = False
        for target_name, iface in physical_outputs:
            lines.append(f"interface {target_name}")
            description = str(iface.get("description") or "")
            if description:
                try:
                    lines.append(f" description {V.safe_text(description, 'توضیح پورت', 200)}")
                except V.ValidationError as exc:
                    errors.append(f"{exc.field}: {exc.message}")
            mode = str(iface.get("mode") or "").lower()
            if mode == "access":
                lines.append(" port link-type access")
                vid = int(iface.get("access_vlan") or 0)
                if vid:
                    lines.append(f" port default vlan {_target_vlan_id(vid, target.vendor)}")
            else:
                lines.append(" port link-type trunk")
                native = int(iface.get("native_vlan") or 0)
                if native:
                    lines.append(f" port trunk pvid vlan {_target_vlan_id(native, target.vendor)}")
                allowed_text = str(iface.get("allowed_vlans") or "").strip()
                if allowed_text and allowed_text.lower() != "all":
                    allowed_ids = V.vlan_list(allowed_text, "VLANهای trunk")
                    lines.append(" port trunk allow-pass vlan " + " ".join(map(str, allowed_ids)))
            if iface.get("portfast"):
                lines.append(" stp edged-port enable")
            if iface.get("bpduguard"):
                bpdu_protection = True
            if iface.get("port_security"):
                lines.extend([" port-security enable",
                              f" port-security max-mac-num {V.integer(iface.get('ps_maximum', 3), 'حداکثر MAC', 1, 4096, 3)}",
                              f" port-security protect-action {V.choice(iface.get('ps_violation', 'restrict'), 'سیاست Port-Security', ['protect', 'restrict', 'shutdown'], 'restrict')}"])
                if iface.get("ps_sticky"):
                    lines.append(" port-security mac-address sticky")
            if iface.get("dhcp_snoop_trust"):
                lines.append(" dhcp snooping trusted")
            lines.append(" shutdown" if iface.get("shutdown") else " undo shutdown")
            lines.append(" quit")
        if bpdu_protection:
            lines.append("stp bpdu-protection")
        for route in validated_routes:
            lines.append(f"ip route-static {route['network']} {route['mask']} {route['next_hop']}")
        for server in facts.get("ntp_servers", []) or []:
            ip = server.get("ip")
            try:
                lines.append(f"ntp-service unicast-server {V.ipv4(ip, 'سرور NTP')}")
            except V.ValidationError as exc:
                errors.append(f"{exc.field}: {exc.message}")
        for ip in facts.get("logging_hosts", []) or []:
            try:
                lines.append(f"info-center loghost {V.ipv4(ip, 'سرور Syslog')}")
            except V.ValidationError as exc:
                errors.append(f"{exc.field}: {exc.message}")
        lines.append("return")
        config = "\n".join(lines) + "\n"
    else:
        lines = ["! تبدیل پیش‌نمایش‌شده از Huawei VRP به Cisco IOS/IOS-XE",
                 "! فقط پس از بازبینی روی مدل و نسخه دقیق مقصد استفاده شود."]
        hostname = str(facts.get("hostname") or "").strip()
        if hostname:
            try:
                lines.append(f"hostname {V.hostname(hostname)}")
            except V.ValidationError as exc:
                errors.append(f"{exc.field}: {exc.message}")
        if facts.get("no_ip_domain_lookup"):
            lines.append("no ip domain lookup")
        if stp_command:
            lines.append(stp_command)
        if facts.get("bpdu_protection"):
            lines.append("spanning-tree portfast bpduguard default")
        vlan_ids = sorted(v for v in known_vlan_map if v != 1)
        for vid in vlan_ids:
            lines.append(f"vlan {vid}")
            name = known_vlan_map.get(vid, "")
            if name and not name.upper().startswith("VLAN"):
                try:
                    lines.append(f" name {V.name(name, 'نام VLAN')}")
                except V.ValidationError as exc:
                    errors.append(f"{exc.field}: {exc.message}")
            lines.append("!")
        for svi in svi_outputs:
            lines.extend([f"interface Vlan{svi['vlan']}"])
            if svi["description"]:
                try:
                    lines.append(f" description {V.safe_text(svi['description'], 'توضیح SVI', 200)}")
                except V.ValidationError as exc:
                    errors.append(f"{exc.field}: {exc.message}")
            lines.extend([f" ip address {svi['ip']} {svi['mask']}", "!"])
        for target_name, iface in physical_outputs:
            lines.append(f"interface {target_name}")
            description = str(iface.get("description") or "")
            if description:
                try:
                    lines.append(f" description {V.safe_text(description, 'توضیح پورت', 200)}")
                except V.ValidationError as exc:
                    errors.append(f"{exc.field}: {exc.message}")
            mode = str(iface.get("mode") or "").lower()
            if mode == "access":
                lines.append(" switchport mode access")
                vid = int(iface.get("access_vlan") or 0)
                if vid:
                    lines.append(f" switchport access vlan {_target_vlan_id(vid, target.vendor)}")
            else:
                lines.append(" switchport mode trunk")
                native = int(iface.get("native_vlan") or 0)
                if native:
                    lines.append(f" switchport trunk native vlan {_target_vlan_id(native, target.vendor)}")
                allowed_text = str(iface.get("allowed_vlans") or "").strip()
                if allowed_text and allowed_text.lower() != "all":
                    allowed_ids = V.vlan_list(allowed_text, "VLANهای trunk")
                    lines.append(" switchport trunk allowed vlan " +
                                 V.compact_vlan_list(allowed_ids))
            if iface.get("portfast"):
                lines.append(" spanning-tree portfast")
            if iface.get("bpduguard"):
                lines.append(" spanning-tree bpduguard enable")
            if iface.get("port_security"):
                lines.extend([" switchport port-security",
                              f" switchport port-security maximum {V.integer(iface.get('ps_maximum', 3), 'حداکثر MAC', 1, 4096, 3)}",
                              f" switchport port-security violation {V.choice(iface.get('ps_violation', 'restrict'), 'سیاست Port-Security', ['protect', 'restrict', 'shutdown'], 'restrict')}"])
                if iface.get("ps_sticky"):
                    lines.append(" switchport port-security mac-address sticky")
            lines.append(" shutdown" if iface.get("shutdown") else " no shutdown")
            lines.append("!")
        for route in validated_routes:
            lines.append(f"ip route {route['network']} {route['mask']} {route['next_hop']}")
        for server in facts.get("ntp_servers", []) or []:
            ip = server.get("ip")
            try:
                lines.append(f"ntp server {V.ipv4(ip, 'سرور NTP')}")
            except V.ValidationError as exc:
                errors.append(f"{exc.field}: {exc.message}")
        for ip in facts.get("logging_hosts", []) or []:
            try:
                lines.append(f"logging host {V.ipv4(ip, 'سرور Syslog')}")
            except V.ValidationError as exc:
                errors.append(f"{exc.field}: {exc.message}")
        lines.append("end")
        config = "\n".join(lines) + "\n"

    # Map only simple values; keys from arbitrary input are never copied to CLI.
    mapped_target_names = list(normalized_map.values())
    if len(mapped_target_names) != len(set(mapped_target_names)):
        errors.append("نگاشت مقصد دارای پورت تکراری است.")
    loss_count = len(losses)
    if loss_count:
        warnings.append(f"{loss_count} مورد از پیکربندی مبدأ در subset تبدیل نیست؛ "
                        "باید جداگانه اصلاح یا طراحی شود.")
    if interfaces and not normalized_map:
        warnings.append("هیچ نگاشت پورت فیزیکی ارائه نشده؛ هیچ پورت فیزیکی در خروجی ساخته نشد.")

    return {
        "ok": not errors,
        "source_vendor": source_vendor,
        "target_vendor": target.vendor,
        "target_device_type": target.device_type,
        "target_version": target_version,
        "source_hostname": facts.get("hostname", ""),
        "target_hostname": facts.get("hostname", ""),
        "config": config,
        "errors": errors,
        "warnings": warnings,
        "losses": losses,
        "loss_count": loss_count,
        "interfaces": interface_names,
        "requires_interface_mapping": bool(interfaces),
        "mapped_interfaces": len(physical_outputs),
        "ready_for_manual_review": not errors and loss_count == 0 and
                                   (not interfaces or len(physical_outputs) == len(interfaces)),
        # No cross-vendor conversion is auto-deployed. Review and device-specific
        # validation remain mandatory even if every line is in the portable subset.
        "safe_to_apply": False,
    }
