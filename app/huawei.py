"""تحلیل محدود و صریح پیکربندی‌های Huawei VRP برای خانواده S5735/S5736.

این parser فقط ویژگی‌هایی را که به مدل نیت مشترک نگاشت دقیق دارند، استخراج
می‌کند. متن خام هرگز به عنوان دستور Cisco بازپخش نمی‌شود؛ ویژگی‌های ناشناخته
در مرحلهٔ تبدیل جداگانه گزارش خواهند شد.
"""
from __future__ import annotations

import re
from typing import Any

from . import validators as V
from .schema import new_intent

# نام‌های کوتاه رایج در خروجی‌های Huawei به نام‌های canonical مدل مشترک تبدیل
# می‌شوند. نام خام نیز در facts نگه‌داری می‌شود تا برای mapping دستی قابل مشاهده باشد.
_IFACE_PREFIXES = (
    (re.compile(r"^XGE(?=\d)", re.IGNORECASE), "TenGigabitEthernet"),
    (re.compile(r"^10GE(?=\d)", re.IGNORECASE), "TenGigabitEthernet"),
    (re.compile(r"^GE(?=\d)", re.IGNORECASE), "GigabitEthernet"),
    (re.compile(r"^FE(?=\d)", re.IGNORECASE), "FastEthernet"),
    (re.compile(r"^Eth-Trunk(?=\d)", re.IGNORECASE), "Port-channel"),
    (re.compile(r"^Vlanif(?=\d)", re.IGNORECASE), "Vlan"),
)


def canonical_interface(raw: str) -> str:
    value = (raw or "").strip()
    for rx, full in _IFACE_PREFIXES:
        if rx.match(value):
            return rx.sub(full, value, count=1)
    return value


def looks_like_config(text: str) -> bool:
    """برای تشخیص فایل‌های Huawei از چند نشانگر نحوی مستقل استفاده می‌کند."""
    return bool(re.search(
        r"(?im)^\s*(?:sysname\s+|vlan\s+batch\s+|port\s+link-type\s+|"
        r"port\s+default\s+vlan\s+|ip\s+route-static\s+|ntp-service\s+|"
        r"info-center\s+loghost\s+|user-interface\s+vty\s+|interface\s+Vlanif\d+\b|"
        r"interface\s+(?:GE|XGE|10GE|FE|Eth-Trunk)\d+(?:/\d+){1,3}\b|"
        r"stp\s+mode\s+|stelnet\s+server\s+enable\b|"
        r"undo\s+(?:dns\s+resolve|shutdown|telnet)\b)", text or ""))


def parse_version(text: str) -> dict[str, str]:
    """استخراج مدل، نسخه VRP، سریال و uptime از `display version`."""
    raw = text or ""
    version_match = re.search(
        r"\b(V\d{3}R\d{3}(?:C\d{2})?(?:SPC\d+)?(?:\([^\r\n)]*\))?)\b", raw, re.IGNORECASE)
    model_tokens = re.findall(r"\b(?:S\d{4,5}[A-Z0-9-]*|CE\d{4,5}[A-Z0-9-]*)\b", raw, re.IGNORECASE)
    product_match = re.search(r"(?im)^\s*(?:Board\s+Type|Product\s+Name)\s*:\s*(\S+)", raw)
    model = product_match.group(1) if product_match else (
        max(model_tokens, key=len) if model_tokens else "")
    serial_match = re.search(r"(?im)^\s*(?:ESN|Serial\s+Number|SN)\s*:\s*(\S+)", raw)
    uptime_match = re.search(r"(?im)^\s*uptime\s+is\s+(.+)$", raw)
    return {
        "vendor": "huawei",
        "model": model,
        "version": version_match.group(1) if version_match else "",
        "serial": serial_match.group(1) if serial_match else "",
        "uptime": uptime_match.group(1).strip() if uptime_match else "",
    }


def _parse_vlan_tokens(value: str) -> list[int]:
    """تحلیل شناسه‌ها و بازه‌های Huawei (`10 20 to 25`)؛ بدون محدودیت Cisco."""
    text = re.sub(r"\s+to\s+", "-", value.strip(), flags=re.IGNORECASE)
    if not text:
        return []
    out: set[int] = set()
    for token in re.split(r"[,\s]+", text):
        if not token:
            continue
        if "-" in token:
            low, _, high = token.partition("-")
            start = V.integer(low, "VLANهای Huawei", 1, 4094)
            end = V.integer(high, "VLANهای Huawei", 1, 4094)
            if start > end:
                raise V.ValidationError("VLANهای Huawei", "ابتدای بازه از انتها بزرگ‌تر است")
            out.update(range(start, end + 1))
        else:
            out.add(V.integer(token, "VLANهای Huawei", 1, 4094))
    return sorted(out)


def _split_config(text: str) -> tuple[list[dict[str, Any]], list[str]]:
    blocks: list[dict[str, Any]] = []
    globals_: list[str] = []
    current: dict[str, Any] | None = None
    for raw in (text or "").replace("\r\n", "\n").replace("\r", "\n").split("\n"):
        line = raw.rstrip()
        stripped = line.strip()
        if not stripped or stripped in ("#", "!"):
            current = None
            continue
        if stripped.startswith(("<", ">")) or stripped.lower() in ("return", "quit", "exit"):
            current = None
            continue
        if line[:1].isspace():
            if current is not None:
                current["children"].append(stripped)
            else:
                globals_.append(stripped)
            continue
        if (re.match(r"^interface\s+", stripped, re.IGNORECASE)
                or re.fullmatch(r"vlan\s+\d+", stripped, re.IGNORECASE)
                or re.match(r"^user-interface\s+", stripped, re.IGNORECASE)
                or re.fullmatch(r"aaa", stripped, re.IGNORECASE)
                or re.match(r"^acl\s+\d+", stripped, re.IGNORECASE)):
            current = {"header": stripped, "children": []}
            blocks.append(current)
        else:
            current = None
            globals_.append(stripped)
    return blocks, globals_


def parse_config(config: str) -> dict[str, Any]:
    """استخراج subset پشتیبانی‌شده به مدل نیت مشترک و facts متناسب با audit."""
    blocks, globals_ = _split_config(config)
    intent = new_intent()
    intent["meta"]["platform"] = "huawei_s57xx"
    # پیش‌فرض‌های Cisco-specific نباید بی‌صدا به VRP تزریق شوند.
    intent["system"]["banner_login"] = ""
    intent["system"]["users"] = []
    intent["system"]["http_server"] = False
    intent["system"]["https_server"] = False
    intent["management"]["telnet_enabled"] = False
    intent["vlans"]["list"] = []
    intent["interfaces"]["list"] = []
    intent["interfaces"]["uplink_ports"] = []
    intent["portchannels"]["list"] = []
    intent["dhcp"]["server_enabled"] = False
    intent["dhcp"]["snooping"]["enabled"] = False
    intent["dhcp"]["arp_inspection"]["enabled"] = False
    intent["dhcp"]["ip_source_guard"]["enabled"] = False
    intent["security"].update({
        "dhcp_snooping": False, "dynamic_arp_inspection": False,
        "ip_source_guard": False, "port_security": False, "storm_control": False,
        "control_plane_policing": False, "dot1x": False,
        "unused_ports_shutdown": False, "ipv6_hardening": False,
    })
    intent["stp"].update({
        "mode": "mst", "bpduguard_default": False, "loopguard_default": False,
        "portfast_default": False, "udld": {"enabled": False, "mode": "normal"},
        "errdisable_recovery": {"enabled": False, "interval": 300, "causes": []},
    })
    intent["monitoring"]["archive"]["enabled"] = False
    intent["qos"]["enabled"] = False

    facts: dict[str, Any] = {
        "vendor": "huawei", "platform": "huawei_s57xx", "model": "", "version": "",
        "serial": "", "hostname": "", "interfaces": [], "vlans": [],
        "static_routes": [], "ntp_servers": [], "logging_hosts": [],
        "has_local_users": False, "telnet_enabled": False, "ssh_enabled": False,
        "management_acl": False, "stp_mode": "", "stp_priority": None,
        "bpdu_protection": False, "no_ip_domain_lookup": False,
        "port_security": False, "dhcp_snooping": False,
        "unparsed_huawei": [],
    }

    for line in globals_:
        m = re.match(r"^sysname\s+(\S+)", line, re.IGNORECASE)
        if m:
            facts["hostname"] = m.group(1)
            intent["system"]["hostname"] = m.group(1)
            continue
        m = re.match(r"^vlan\s+batch\s+(.+)$", line, re.IGNORECASE)
        if m:
            try:
                for vlan_id in _parse_vlan_tokens(m.group(1)):
                    facts["vlans"].append({"id": vlan_id, "name": f"VLAN{vlan_id}"})
            except V.ValidationError:
                pass
            continue
        m = re.match(r"^ip\s+route-static\s+(\S+)\s+(\S+)\s+(\S+)(?:\s+(\d+))?", line, re.IGNORECASE)
        if m:
            facts["static_routes"].append({"network": m.group(1), "mask": m.group(2),
                                            "next_hop": m.group(3),
                                            "distance": int(m.group(4) or 1)})
            continue
        m = re.match(r"^ntp-service\s+unicast-server\s+(\S+)", line, re.IGNORECASE)
        if m:
            facts["ntp_servers"].append({"ip": m.group(1)})
            continue
        m = re.match(r"^info-center\s+loghost\s+(\S+)", line, re.IGNORECASE)
        if m:
            facts["logging_hosts"].append(m.group(1))
            continue
        if re.match(r"^stelnet\s+server\s+enable\b", line, re.IGNORECASE):
            facts["ssh_enabled"] = True
        elif re.match(r"^telnet\s+server\s+enable\b", line, re.IGNORECASE):
            facts["telnet_enabled"] = True
        elif re.match(r"^undo\s+telnet\s+server\s+enable\b", line, re.IGNORECASE):
            facts["telnet_enabled"] = False
        elif re.match(r"^stp\s+mode\s+", line, re.IGNORECASE):
            facts["stp_mode"] = line.split()[-1].lower()
        elif re.match(r"^stp\s+priority\s+", line, re.IGNORECASE):
            try:
                facts["stp_priority"] = int(line.split()[-1])
                intent["stp"]["priority"] = facts["stp_priority"]
            except ValueError:
                facts["unparsed_huawei"].append(line)
        elif re.match(r"^stp\s+bpdu-protection\b", line, re.IGNORECASE):
            facts["bpdu_protection"] = True
        elif re.match(r"^(?:local-user|ssh\s+user)\s+", line, re.IGNORECASE):
            facts["has_local_users"] = True
        elif re.match(r"^undo\s+dns\s+resolve\b", line, re.IGNORECASE):
            facts["no_ip_domain_lookup"] = True
            intent["system"]["no_ip_domain_lookup"] = True
        elif re.match(r"^dns\s+resolve\b", line, re.IGNORECASE):
            facts["no_ip_domain_lookup"] = False
            intent["system"]["no_ip_domain_lookup"] = False

    vlan_by_id = {v["id"]: v for v in facts["vlans"]}
    interface_rows: list[dict[str, Any]] = []
    vlanif_rows: list[dict[str, Any]] = []
    for block in blocks:
        header = block["header"]
        children = block["children"]
        vm = re.match(r"^vlan\s+(\d+)\s*$", header, re.IGNORECASE)
        if vm:
            vid = int(vm.group(1))
            if not 1 <= vid <= 4094:
                continue
            entry = vlan_by_id.setdefault(vid, {"id": vid, "name": f"VLAN{vid}"})
            name = next((re.match(r"^name\s+(.+)$", c, re.IGNORECASE) for c in children
                         if re.match(r"^name\s+(.+)$", c, re.IGNORECASE)), None)
            if name:
                entry["name"] = name.group(1).strip('"')
            continue

        im = re.match(r"^interface\s+(\S+)", header, re.IGNORECASE)
        if not im:
            if re.match(r"^user-interface\s+vty\b", header, re.IGNORECASE):
                for child in children:
                    if re.match(r"^protocol\s+inbound\s+ssh\b", child, re.IGNORECASE):
                        facts["ssh_enabled"] = True
                    if re.match(r"^protocol\s+inbound\s+all\b", child, re.IGNORECASE):
                        facts["telnet_enabled"] = True
                    if re.match(r"^acl\s+\d+\s+inbound\b", child, re.IGNORECASE):
                        facts["management_acl"] = True
            continue

        raw_name = im.group(1)
        name = canonical_interface(raw_name)
        normalized = [c.strip() for c in children]
        if name.lower().startswith("vlanif") or raw_name.lower().startswith("vlanif"):
            address = _find(r"^ip\s+address\s+(\S+)\s+(\S+)", normalized)
            desc = _find(r"^description\s+(.+)$", normalized)
            vid_match = re.search(r"(\d+)$", raw_name)
            if vid_match:
                vlanif_rows.append({
                    "name": f"Vlan{vid_match.group(1)}",
                    "id": int(vid_match.group(1)),
                    "ip_address": address[0] if address else "",
                    "ip_mask": address[1] if address else "",
                    "description": desc[0] if desc else "",
                    "raw_name": raw_name,
                })
            continue

        link_type = _find(r"^port\s+link-type\s+(access|trunk|hybrid)\b", normalized)
        access_vlan = _find(r"^port\s+default\s+vlan\s+(\d+)", normalized)
        pvid = _find(r"^port\s+trunk\s+pvid\s+vlan\s+(\d+)", normalized)
        allowed = _find(r"^port\s+trunk\s+allow-pass\s+vlan\s+(.+)$", normalized)
        ip_address = _find(r"^ip\s+address\s+(\S+)\s+(\S+)", normalized)
        description = _find(r"^description\s+(.+)$", normalized)
        shutdown = any(re.match(r"^shutdown\b", c, re.IGNORECASE) for c in normalized)
        undo_shutdown = any(re.match(r"^undo\s+shutdown\b", c, re.IGNORECASE) for c in normalized)
        if link_type and link_type[0].lower() == "hybrid":
            mode = "hybrid"
        elif link_type and link_type[0].lower() == "trunk":
            mode = "trunk"
        elif link_type and link_type[0].lower() == "access":
            mode = "access"
        elif ip_address:
            mode = "routed"
        else:
            mode = "access"
        try:
            access_id = int(access_vlan[0]) if access_vlan else 0
            native_id = int(pvid[0]) if pvid else 0
            allowed_ids = _parse_vlan_tokens(allowed[0]) if allowed else []
        except (ValueError, V.ValidationError):
            access_id, native_id, allowed_ids = 0, 0, []
        row = {
            "name": name, "raw_name": raw_name, "description": description[0] if description else "",
            "mode": mode, "access_vlan": access_id, "native_vlan": native_id,
            "allowed_vlans": V.compact_vlan_list(allowed_ids),
            "ip_address": ip_address[0] if ip_address else "",
            "ip_mask": ip_address[1] if ip_address else "",
            "shutdown": shutdown and not undo_shutdown,
            "port_security": any(re.match(r"^port-security\s+enable\b", c, re.IGNORECASE)
                                  for c in normalized),
            "ps_maximum": int((_find(r"^port-security\s+max-mac-num\s+(\d+)", normalized) or [0])[0]),
            "ps_violation": "restrict" if any("protect-action restrict" in c.lower()
                                                for c in normalized) else "shutdown",
            "ps_sticky": any("port-security mac-address sticky" in c.lower() for c in normalized),
            "portfast": any(re.match(r"^stp\s+edged-port\s+enable\b", c, re.IGNORECASE)
                            for c in normalized),
            "bpduguard": any(re.match(r"^stp\s+bpdu-protection\b", c, re.IGNORECASE)
                             for c in normalized),
            "dhcp_snoop_trust": any(re.match(r"^dhcp\s+snooping\s+trusted\b", c, re.IGNORECASE)
                                     for c in normalized),
            "channel_group": int((_find(r"^eth-trunk\s+(\d+)", normalized) or [0])[0]),
        }
        interface_rows.append(row)

    facts["vlans"] = sorted(vlan_by_id.values(), key=lambda v: v["id"])
    facts["interfaces"].extend(vlanif_rows)
    facts["interfaces"].extend(interface_rows)
    intent["vlans"]["list"] = [
        {"id": v["id"], "name": v["name"], "type": "data",
         "svi": {"enabled": False, "ip": "", "mask": "255.255.255.0", "description": ""}}
        for v in facts["vlans"] if v["id"] != 1
    ]
    for row in vlanif_rows:
        if row["ip_address"]:
            entry = next((v for v in intent["vlans"]["list"] if v["id"] == row["id"]), None)
            if entry:
                entry["svi"] = {"enabled": True, "ip": row["ip_address"],
                                "mask": row["ip_mask"] or "255.255.255.0",
                                "description": row["description"]}
            if not intent["management"]["mgmt_ip"]:
                intent["management"].update({
                    "mgmt_vlan": row["id"], "mgmt_ip": row["ip_address"],
                    "mgmt_mask": row["ip_mask"] or "255.255.255.0",
                    "mgmt_description": row["description"] or "MANAGEMENT",
                })
    for row in interface_rows:
        if row["raw_name"].lower().startswith("eth-trunk"):
            intent["portchannels"]["list"].append({
                "id": row["raw_name"].split("Eth-Trunk", 1)[-1],
                "members": [], "mode": "lacp-active"})
            continue
        role = "trunk" if row["mode"] == "trunk" else (
            "routed" if row["mode"] == "routed" else "access-user")
        if row["dhcp_snoop_trust"] and role == "trunk":
            role = "uplink"
        intent["interfaces"]["list"].append({
            "name": row["name"], "role": role, "description": row["description"],
            "enabled": not row["shutdown"], "access_vlan": row["access_vlan"],
            "voice_vlan": 0, "native_vlan": row["native_vlan"],
            "allowed_vlans": row["allowed_vlans"], "ip_address": row["ip_address"],
            "ip_mask": row["ip_mask"], "portfast": row["portfast"],
            "bpduguard": row["bpduguard"], "port_security": row["port_security"],
            "ps_maximum": row["ps_maximum"] or 3,
            "ps_violation": row["ps_violation"], "ps_sticky": row["ps_sticky"],
            "dhcp_snoop_trust": row["dhcp_snoop_trust"],
            "channel_group": row["channel_group"],
        })
        if role in ("trunk", "uplink"):
            intent["interfaces"]["uplink_ports"].append(row["name"])
    intent["routing"]["static_routes"] = facts["static_routes"]
    if facts["stp_mode"] == "mstp":
        intent["stp"]["mode"] = "mst"
    elif facts["stp_mode"] == "rstp":
        intent["stp"]["mode"] = "rapid-pvst"
    elif facts["stp_mode"] == "stp":
        intent["stp"]["mode"] = "pvst"
    intent["stp"]["bpduguard_default"] = facts["bpdu_protection"]
    intent["system"]["ntp"]["servers"] = facts["ntp_servers"]
    intent["system"]["ntp"]["enabled"] = bool(facts["ntp_servers"])
    intent["monitoring"]["logging"]["hosts"] = [
        {"ip": ip, "transport": "udp", "port": 514} for ip in facts["logging_hosts"]]
    intent["management"]["ssh"]["enabled"] = facts["ssh_enabled"]
    intent["management"]["telnet_enabled"] = facts["telnet_enabled"]
    facts["stp_mode"] = facts["stp_mode"] or ""
    facts["ios_version"] = ""
    facts["raw_line_count"] = len((config or "").splitlines())
    return {"facts": facts, "intent": intent, "line_count": facts["raw_line_count"]}


def _find(pattern: str, lines: list[str]) -> list[str] | None:
    for line in lines:
        m = re.match(pattern, line, re.IGNORECASE)
        if m:
            return list(m.groups())
    return None
