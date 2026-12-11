"""تحلیل‌گر running-config سیسکو → مدل نیت (Intent) + حقایق دستگاه (Facts).

این ماژول خروجی `show running-config` را به ساختار داده‌ای تبدیل می‌کند که هم
برای بازخوانی و ویرایش پیکربندی قبلی و هم برای موتور اسکن امنیتی استفاده می‌شود.
"""
from __future__ import annotations

import contextlib
import re
from typing import Any

from . import validators as V
from .schema import new_intent

_INDENT_RE = re.compile(r"^(\s*)(.*)$")


# --------------------------------------------------------------------- ساختار
class Block:
    """یک بلوک پیکربندی: خط سرآیند + خطوط فرزند."""

    __slots__ = ("children", "line")

    def __init__(self, line: str):
        self.line = line
        self.children: list[str] = []

    def has(self, pattern: str) -> bool:
        return any(re.search(pattern, c) for c in self.children)

    def find(self, pattern: str) -> re.Match | None:
        for c in self.children:
            m = re.search(pattern, c)
            if m:
                return m
        return None

    def find_all(self, pattern: str) -> list[re.Match]:
        out = []
        for c in self.children:
            m = re.search(pattern, c)
            if m:
                out.append(m)
        return out

    def __repr__(self) -> str:  # pragma: no cover
        return f"<Block {self.line!r} children={len(self.children)}>"


def split_blocks(config: str) -> tuple[list[Block], list[str]]:
    """تقسیم پیکربندی به بلوک‌های سطح بالا و خطوط سراسری."""
    blocks: list[Block] = []
    globals_: list[str] = []
    current: Block | None = None
    in_banner = False
    banner_delim = ""

    for raw in config.replace("\r\n", "\n").split("\n"):
        line = raw.rstrip()
        if not line.strip():
            continue

        # بنرها چندخطی‌اند و نباید به‌عنوان فرزند تفسیر شوند
        if in_banner:
            if banner_delim and banner_delim in line:
                in_banner = False
            if current:
                current.children.append(line.strip())
            continue

        m = _INDENT_RE.match(line)
        indent, body = m.group(1), m.group(2)
        if body.startswith("!"):
            current = None
            continue

        bmatch = re.match(r"^banner\s+(\w+)\s+(\S)", body)
        if bmatch and indent == "":
            current = Block(body)
            blocks.append(current)
            banner_delim = bmatch.group(2)
            # اگر دو نشانگر در همان خط بود، بنر تک‌خطی است
            if body.count(banner_delim) < 2:
                in_banner = True
            continue

        if indent:
            if current is not None:
                current.children.append(body)
            else:
                globals_.append(body)
        else:
            current = Block(body)
            blocks.append(current)
            globals_.append(body)

    return blocks, globals_


def _blocks_matching(blocks: list[Block], pattern: str) -> list[Block]:
    return [b for b in blocks if re.match(pattern, b.line)]


def _first(blocks: list[Block], pattern: str) -> Block | None:
    for b in blocks:
        if re.match(pattern, b.line):
            return b
    return None


def _has_global(globals_: list[str], pattern: str) -> bool:
    return any(re.match(pattern, g) for g in globals_)


def _search_global(globals_: list[str], pattern: str) -> re.Match | None:
    for g in globals_:
        m = re.match(pattern, g)
        if m:
            return m
    return None


# ------------------------------------------------------------------ تحلیل کل
def parse_config(config: str) -> dict[str, Any]:
    """تحلیل Cisco IOS یا Huawei VRP به مدل نیت مشترک و حفظ تشخیص مبهم.

    برای ورودی مختلط، parser فقط یک ساختار کمکی می‌سازد و facts آن را صریحاً
    «mixed» علامت می‌زند؛ مصرف‌کننده‌های حساس (تبدیل/بازگردانی) باید fail-closed
    باشند و نباید از این خروجی به‌عنوان پیکربندی قابل اعمال استفاده کنند.
    """
    from . import huawei, platforms

    detected = platforms.detect_vendor(config)
    if detected == "huawei" or (detected == "mixed" and huawei.looks_like_config(config)):
        result = huawei.parse_config(config)
    else:
        result = _parse_ios_config(config)
    result["facts"]["vendor"] = detected
    result["facts"]["platform"] = (
        "huawei_s57xx" if detected == "huawei" else
        "cisco_ios" if detected == "cisco" else detected)
    return result


def _parse_ios_config(config: str) -> dict[str, Any]:
    """استخراج running-config از Cisco IOS/IOS-XE به facts و Intent."""
    blocks, globals_ = split_blocks(config)
    facts = _extract_facts(blocks, globals_, config)
    intent = _facts_to_intent(facts)
    return {"facts": facts, "intent": intent, "line_count": len(config.splitlines())}


# ------------------------------------------------------------------- حقایق
def _extract_facts(blocks: list[Block], globals_: list[str], raw: str) -> dict[str, Any]:
    f: dict[str, Any] = {}

    # ---- هویت سیستم
    m = _search_global(globals_, r"^hostname\s+(\S+)")
    f["hostname"] = m.group(1) if m else ""
    m = _search_global(globals_, r"^ip domain[- ]name\s+(\S+)")
    f["domain_name"] = m.group(1) if m else ""
    m = re.search(r"^version\s+([\d.]+)", raw, re.MULTILINE)
    f["ios_version"] = m.group(1) if m else ""
    f["is_iosxe"] = bool(re.search(r"IOS-XE|iosxe|boot system.*packages\.conf", raw, re.IGNORECASE))

    # ---- سرویس‌ها و پرچم‌های سراسری
    f["service_password_encryption"] = _has_global(globals_, r"^service password-encryption")
    f["service_timestamps"] = _has_global(globals_, r"^service timestamps")
    f["no_service_pad"] = _has_global(globals_, r"^no service pad")
    f["tcp_keepalives"] = _has_global(globals_, r"^service tcp-keepalives-in")
    f["ip_domain_lookup"] = not _has_global(globals_, r"^no ip domain[- ]lookup")
    f["http_server"] = _has_global(globals_, r"^ip http server")
    f["https_server"] = _has_global(globals_, r"^ip http secure-server")
    f["ip_routing"] = _has_global(globals_, r"^ip routing")
    f["source_route"] = not _has_global(globals_, r"^no ip source-route")
    f["finger"] = _has_global(globals_, r"^(service finger|ip finger)")
    f["bootp"] = not _has_global(globals_, r"^no ip bootp server")
    f["cdp_run"] = not _has_global(globals_, r"^no cdp run")
    f["lldp_run"] = _has_global(globals_, r"^lldp run")

    m = _search_global(globals_, r"^security passwords min-length\s+(\d+)")
    f["password_min_length"] = int(m.group(1)) if m else 0

    # enable secret در دو شکل: «enable secret 9 $9$…» و «enable algorithm-type sha256 secret …»
    m = _search_global(globals_, r"^enable secret\s+(?:(\d+)\s+)?(\S+)")
    m_algo = _search_global(globals_, r"^enable algorithm-type\s+(\S+)\s+secret\s+(\S+)")
    if m_algo:
        f["enable_secret_type"] = {"sha256": 8, "scrypt": 9}.get(m_algo.group(1), 5)
        f["has_enable_secret"] = True
    else:
        f["enable_secret_type"] = int(m.group(1)) if (m and m.group(1)) else (0 if m else -1)
        f["has_enable_secret"] = bool(m)
    f["has_enable_password"] = _has_global(globals_, r"^enable password")

    m = _search_global(globals_, r"^service password-recovery")
    f["password_recovery"] = not _has_global(globals_, r"^no service password-recovery")

    # ---- کاربران محلی
    users = []
    for g in globals_:
        um = re.match(r"^username\s+(\S+)", g)
        if not um:
            continue
        algo_m = re.search(r"\balgorithm-type\s+(\S+)", g)
        type_m = re.search(r"\b(?:secret|password)\s+(\d+)\s+\S+", g)
        priv_m = re.search(r"\bprivilege\s+(\d+)", g)
        if algo_m:
            stype = {"sha256": 8, "scrypt": 9}.get(algo_m.group(1), 5)
        elif type_m:
            stype = int(type_m.group(1))
        else:
            stype = 0 if re.search(r"\b(?:secret|password)\s+\S+", g) else -1
        users.append({
            "username": um.group(1),
            "privilege": int(priv_m.group(1)) if priv_m else 1,
            "type": stype,
            "is_secret": bool(re.search(r"\bsecret\s", g)),
            "algorithm": (algo_m.group(1) if algo_m else "md5"),
        })
    f["users"] = users

    # ---- بنرها
    f["banner_login"] = bool(_first(blocks, r"^banner login"))
    f["banner_motd"] = bool(_first(blocks, r"^banner motd"))
    bl = _first(blocks, r"^banner (login|motd)")
    f["banner_text"] = "\n".join(bl.children[:-1]) if bl and bl.children else ""

    # ---- NTP و ساعت
    ntp_servers = []
    for g in globals_:
        nm = re.match(r"^ntp server\s+(?:vrf\s+\S+\s+)?(\S+)(.*)$", g)
        if nm:
            ntp_servers.append({
                "ip": nm.group(1),
                "key": (re.search(r"key\s+(\d+)", nm.group(2)).group(1)
                        if re.search(r"key\s+(\d+)", nm.group(2)) else ""),
                "prefer": "prefer" in nm.group(2),
            })
    f["ntp_servers"] = ntp_servers
    f["ntp_authenticate"] = _has_global(globals_, r"^ntp authenticate")
    m = _search_global(globals_, r"^clock timezone\s+(\S+)\s+(-?\d+)(?:\s+(\d+))?")
    f["timezone"] = ({"name": m.group(1), "hours": int(m.group(2)),
                      "minutes": int(m.group(3) or 0)} if m else None)

    # ---- SSH
    m = _search_global(globals_, r"^ip ssh version\s+(\d)")
    f["ssh_version"] = int(m.group(1)) if m else 0
    m = _search_global(globals_, r"^ip ssh time-out\s+(\d+)")
    f["ssh_timeout"] = int(m.group(1)) if m else 0
    m = _search_global(globals_, r"^ip ssh authentication-retries\s+(\d+)")
    f["ssh_retries"] = int(m.group(1)) if m else 0
    f["ssh_strong_ciphers"] = _has_global(globals_, r"^ip ssh server algorithm encryption")
    m = _search_global(globals_, r"^ip ssh dh min size\s+(\d+)")
    f["ssh_dh_min"] = int(m.group(1)) if m else 0
    m = re.search(r"crypto key generate rsa .*modulus\s+(\d+)", raw)
    f["rsa_modulus"] = int(m.group(1)) if m else 0

    # ---- خطوط دسترسی (line)
    lines_info = []
    for b in _blocks_matching(blocks, r"^line "):
        li = {
            "name": b.line,
            "transport_input": "",
            "exec_timeout": None,
            "login": "",
            "access_class": "",
            "logging_sync": b.has(r"^logging synchronous"),
            "privilege15": b.has(r"^privilege level 15"),
            "no_exec": b.has(r"^no exec\s*$"),
        }
        mm = b.find(r"^transport input\s+(.*)$")
        if mm:
            li["transport_input"] = mm.group(1).strip()
        mm = b.find(r"^exec-timeout\s+(\d+)\s*(\d+)?")
        if mm:
            li["exec_timeout"] = int(mm.group(1)) * 60 + int(mm.group(2) or 0)
        mm = b.find(r"^login\s*(.*)$")
        if mm:
            li["login"] = mm.group(1).strip() or "password"
        mm = b.find(r"^access-class\s+(\S+)\s+in")
        if mm:
            li["access_class"] = mm.group(1)
        lines_info.append(li)
    f["lines"] = lines_info

    # ---- VLANها
    vlans = []
    for b in _blocks_matching(blocks, r"^vlan \d"):
        vm = re.match(r"^vlan\s+([\d,\-]+)$", b.line)
        if not vm:
            continue
        nm = b.find(r"^name\s+(\S+)")
        try:
            ids = V.vlan_list(vm.group(1))
        except V.ValidationError:
            continue
        for vid in ids:
            vlans.append({
                "id": vid,
                "name": nm.group(1) if nm and len(ids) == 1 else f"VLAN{vid:04d}",
                "shutdown": b.has(r"^shutdown"),
            })
    f["vlans"] = vlans
    m = _search_global(globals_, r"^vtp mode\s+(\S+)")
    f["vtp_mode"] = m.group(1) if m else "server"
    m = _search_global(globals_, r"^vtp domain\s+(\S+)")
    f["vtp_domain"] = m.group(1) if m else ""

    # ---- اینترفیس‌ها (بلوک‌های تکراری یک اینترفیس ادغام می‌شوند)
    merged: dict[str, Block] = {}
    order: list[str] = []
    for b in _blocks_matching(blocks, r"^interface "):
        parts = b.line.split(None, 1)
        if len(parts) < 2:
            continue
        key = V.expand_interface_abbrev(parts[1].strip())
        if key not in merged:
            merged[key] = Block(f"interface {key}")
            order.append(key)
        merged[key].children.extend(b.children)
    f["interfaces"] = [_parse_interface(merged[k]) for k in order]

    # ---- DHCP
    pools = []
    for b in _blocks_matching(blocks, r"^ip dhcp pool "):
        pm = re.match(r"^ip dhcp pool\s+(\S+)", b.line)
        net = b.find(r"^network\s+(\S+)\s+(\S+)")
        gw = b.find(r"^default-router\s+(.*)$")
        dns = b.find(r"^dns-server\s+(.*)$")
        dom = b.find(r"^domain-name\s+(\S+)")
        lease = b.find(r"^lease\s+(.*)$")
        opt = b.find(r"^option\s+150\s+ip\s+(.*)$")
        pools.append({
            "name": pm.group(1) if pm else "",
            "network": net.group(1) if net else "",
            "mask": net.group(2) if net else "",
            "gateway": gw.group(1).split()[0] if gw else "",
            "dns": dns.group(1).split() if dns else [],
            "domain": dom.group(1) if dom else "",
            "lease": lease.group(1) if lease else "",
            "option150": opt.group(1).split() if opt else [],
        })
    f["dhcp_pools"] = pools
    f["dhcp_excluded"] = [
        {"start": mm.group(1), "end": mm.group(2) or mm.group(1)}
        for mm in (re.match(r"^ip dhcp excluded-address\s+(\S+)(?:\s+(\S+))?", g)
                   for g in globals_) if mm
    ]
    f["dhcp_snooping"] = _has_global(globals_, r"^ip dhcp snooping$")
    m = _search_global(globals_, r"^ip dhcp snooping vlan\s+(.+)$")
    f["dhcp_snooping_vlans"] = m.group(1).strip() if m else ""
    f["dhcp_snooping_opt82"] = not _has_global(globals_, r"^no ip dhcp snooping information option")
    f["dhcp_snooping_verify_mac"] = _has_global(globals_, r"^ip dhcp snooping verify mac-address")
    m = _search_global(globals_, r"^ip arp inspection vlan\s+(.+)$")
    f["arp_inspection_vlans"] = m.group(1).strip() if m else ""
    f["arp_inspection"] = bool(f["arp_inspection_vlans"])
    f["arp_validate"] = bool(_search_global(globals_, r"^ip arp inspection validate"))

    # ---- STP
    m = _search_global(globals_, r"^spanning-tree mode\s+(\S+)")
    f["stp_mode"] = m.group(1) if m else "pvst"
    f["stp_bpduguard_default"] = _has_global(globals_, r"^spanning-tree portfast (edge )?bpduguard default")
    f["stp_loopguard_default"] = _has_global(globals_, r"^spanning-tree loopguard default")
    f["stp_portfast_default"] = _has_global(globals_, r"^spanning-tree portfast( edge)? default")
    f["stp_extend_system_id"] = _has_global(globals_, r"^spanning-tree extend system-id")
    f["errdisable_recovery"] = [
        mm.group(1) for mm in (re.match(r"^errdisable recovery cause\s+(\S+)", g) for g in globals_) if mm
    ]
    f["udld"] = bool(_search_global(globals_, r"^udld (enable|aggressive)"))

    # ---- AAA / RADIUS / 802.1X
    f["aaa_new_model"] = _has_global(globals_, r"^aaa new-model")
    f["dot1x_system_auth"] = _has_global(globals_, r"^dot1x system-auth-control")
    f["ibns2"] = bool(_first(blocks, r"^policy-map type control subscriber"))
    radius = []
    for b in _blocks_matching(blocks, r"^radius server "):
        rm = re.match(r"^radius server\s+(\S+)", b.line)
        am = b.find(r"^address ipv4\s+(\S+)")
        radius.append({
            "name": rm.group(1) if rm else "",
            "ip": am.group(1) if am else "",
            "has_key": b.has(r"^key "),
        })
    for g in globals_:
        om = re.match(r"^radius-server host\s+(\S+)", g)
        if om:
            radius.append({"name": "legacy", "ip": om.group(1), "has_key": "key" in g})
    f["radius_servers"] = radius
    f["aaa_auth_login"] = bool(_search_global(globals_, r"^aaa authentication login"))

    # ---- SNMP
    snmp_comm = []
    for g in globals_:
        sm = re.match(r"^snmp-server community\s+(\S+)(?:\s+(RO|RW))?(?:\s+(\S+))?", g)
        if sm:
            snmp_comm.append({"community": sm.group(1), "access": sm.group(2) or "RO",
                              "acl": sm.group(3) or ""})
    f["snmp_communities"] = snmp_comm
    f["snmp_v3_users"] = [mm.group(1) for mm in
                          (re.match(r"^snmp-server user\s+(\S+)", g) for g in globals_) if mm]
    f["snmp_v3_groups"] = [g for g in globals_ if g.startswith("snmp-server group")]
    f["snmp_enabled"] = bool(snmp_comm or f["snmp_v3_users"])

    # ---- لاگ
    f["logging_hosts"] = [mm.group(1) for mm in
                          (re.match(r"^logging (?:host )?(\d+\.\d+\.\d+\.\d+)", g) for g in globals_) if mm]
    m = _search_global(globals_, r"^logging buffered\s+(\d+)")
    f["logging_buffered"] = int(m.group(1)) if m else 0
    f["archive_log_config"] = bool(_first(blocks, r"^archive"))
    arch = _first(blocks, r"^archive")
    f["archive_hidekeys"] = bool(arch and any("hidekeys" in c for c in arch.children))

    # ---- ACL
    acls = []
    for b in _blocks_matching(blocks, r"^ip access-list "):
        am = re.match(r"^ip access-list\s+(standard|extended)\s+(\S+)", b.line)
        if am:
            acls.append({"type": am.group(1), "name": am.group(2),
                         "entries": [c for c in b.children if not c.startswith("remark")],
                         "count": len(b.children)})
    for g in globals_:
        am = re.match(r"^access-list\s+(\d+)\s+(.*)$", g)
        if am:
            existing = next((a for a in acls if a["name"] == am.group(1)), None)
            if existing:
                existing["entries"].append(am.group(2))
            else:
                acls.append({"type": "numbered", "name": am.group(1),
                             "entries": [am.group(2)], "count": 1})
    f["acls"] = acls

    # ---- مسیرها
    f["static_routes"] = [
        {"network": mm.group(1), "mask": mm.group(2), "next_hop": mm.group(3)}
        for mm in (re.match(r"^ip route\s+(\S+)\s+(\S+)\s+(\S+)", g) for g in globals_) if mm
    ]

    f["login_block"] = bool(_search_global(globals_, r"^login block-for"))
    f["cpp"] = bool(_first(blocks, r"^control-plane"))
    return f


def _parse_interface(b: Block) -> dict[str, Any]:
    name = b.line.split(None, 1)[1].strip()
    ch = b.children
    joined = "\n".join(ch)

    def g(pattern: str, idx: int = 1, default: str = "") -> str:
        m = re.search(pattern, joined, re.MULTILINE)
        return m.group(idx) if m else default

    mode = "unknown"
    if re.search(r"^ switchport mode trunk|^switchport mode trunk", joined, re.MULTILINE):
        mode = "trunk"
    elif re.search(r"^switchport mode access", joined, re.MULTILINE):
        mode = "access"
    elif re.search(r"^no switchport", joined, re.MULTILINE) or re.search(r"^ip address ", joined, re.MULTILINE):
        mode = "routed"
    elif name.startswith("Vlan"):
        mode = "svi"

    return {
        "name": name,
        "short": V.short_interface(name),
        "description": g(r"^description\s+(.*)$"),
        "mode": mode,
        "shutdown": bool(re.search(r"^shutdown\s*$", joined, re.MULTILINE)),
        "access_vlan": int(g(r"^switchport access vlan\s+(\d+)", default="0") or 0),
        "voice_vlan": int(g(r"^switchport voice vlan\s+(\d+)", default="0") or 0),
        "native_vlan": int(g(r"^switchport trunk native vlan\s+(\d+)", default="0") or 0),
        "allowed_vlans": g(r"^switchport trunk allowed vlan\s+(.*)$"),
        "ip_address": g(r"^ip address\s+(\S+)"),
        "ip_mask": g(r"^ip address\s+\S+\s+(\S+)"),
        "portfast": bool(re.search(r"^spanning-tree portfast", joined, re.MULTILINE)),
        "bpduguard": bool(re.search(r"^spanning-tree bpduguard enable", joined, re.MULTILINE)),
        "bpdufilter": bool(re.search(r"^spanning-tree bpdufilter enable", joined, re.MULTILINE)),
        "root_guard": bool(re.search(r"^spanning-tree guard root", joined, re.MULTILINE)),
        "loop_guard": bool(re.search(r"^spanning-tree guard loop", joined, re.MULTILINE)),
        "port_security": bool(re.search(r"^switchport port-security\s*$", joined, re.MULTILINE)),
        "ps_maximum": int(g(r"^switchport port-security maximum\s+(\d+)", default="0") or 0),
        "ps_violation": g(r"^switchport port-security violation\s+(\S+)"),
        "ps_sticky": bool(re.search(r"port-security mac-address sticky", joined)),
        "storm_control": bool(re.search(r"^storm-control", joined, re.MULTILINE)),
        "dhcp_snoop_trust": bool(re.search(r"^ip dhcp snooping trust", joined, re.MULTILINE)),
        "dhcp_snoop_limit": int(g(r"^ip dhcp snooping limit rate\s+(\d+)", default="0") or 0),
        "arp_inspect_trust": bool(re.search(r"^ip arp inspection trust", joined, re.MULTILINE)),
        "ip_source_guard": bool(re.search(r"^ip verify source", joined, re.MULTILINE)),
        "nonegotiate": bool(re.search(r"^switchport nonegotiate", joined, re.MULTILINE)),
        "cdp_disabled": bool(re.search(r"^no cdp enable", joined, re.MULTILINE)),
        "dot1x": bool(re.search(r"^(dot1x pae|access-session port-control|authentication port-control)", joined, re.MULTILINE)),
        "mab": bool(re.search(r"^mab", joined, re.MULTILINE)),
        "protected": bool(re.search(r"^switchport protected", joined, re.MULTILINE)),
        "acl_in": g(r"^ip access-group\s+(\S+)\s+in"),
        "acl_out": g(r"^ip access-group\s+(\S+)\s+out"),
        "channel_group": int(g(r"^channel-group\s+(\d+)", default="0") or 0),
        "raw": ch,
    }


# -------------------------------------------------- تبدیل حقایق به مدل نیت
def _facts_to_intent(f: dict[str, Any]) -> dict[str, Any]:
    intent = new_intent()

    sysc = intent["system"]
    sysc["hostname"] = f.get("hostname") or sysc["hostname"]
    sysc["domain_name"] = f.get("domain_name") or ""
    sysc["service_password_encryption"] = f.get("service_password_encryption", True)
    sysc["service_timestamps"] = f.get("service_timestamps", True)
    sysc["no_ip_domain_lookup"] = not f.get("ip_domain_lookup", True)
    sysc["tcp_keepalives"] = f.get("tcp_keepalives", False)
    sysc["no_service_pad"] = f.get("no_service_pad", False)
    sysc["password_min_length"] = f.get("password_min_length") or 0
    sysc["http_server"] = f.get("http_server", False)
    sysc["https_server"] = f.get("https_server", False)
    sysc["banner_login"] = f.get("banner_text") or sysc["banner_login"]
    if f.get("timezone"):
        sysc["timezone"] = f["timezone"]
    sysc["users"] = [
        {"username": u["username"], "privilege": u["privilege"], "secret": "",
         "algorithm": u.get("algorithm", "sha256"), "existing": True}
        for u in f.get("users", [])
    ] or sysc["users"]
    sysc["ntp"]["servers"] = [
        {"ip": s["ip"], "key_id": int(s["key"]) if s["key"] else 0, "prefer": s["prefer"]}
        for s in f.get("ntp_servers", [])
    ]
    sysc["ntp"]["enabled"] = bool(sysc["ntp"]["servers"])
    sysc["ntp"]["authenticate"] = f.get("ntp_authenticate", False)

    mgmt = intent["management"]
    mgmt["ssh"]["version"] = f.get("ssh_version") or 2
    mgmt["ssh"]["enabled"] = any("ssh" in (ln.get("transport_input") or "") for ln in f.get("lines", []))
    mgmt["telnet_enabled"] = any("telnet" in (ln.get("transport_input") or "") or
                                 (ln.get("transport_input") == "all")
                                 for ln in f.get("lines", []))
    mgmt["ssh"]["strong_ciphers"] = f.get("ssh_strong_ciphers", False)
    mgmt["ssh"]["timeout"] = f.get("ssh_timeout") or 60
    mgmt["ssh"]["auth_retries"] = f.get("ssh_retries") or 3
    vty = next((ln for ln in f.get("lines", []) if ln["name"].startswith("line vty")), None)
    if vty:
        mgmt["vty"]["exec_timeout"] = (vty["exec_timeout"] or 600) // 60
        mgmt["vty"]["acl_name"] = vty.get("access_class") or mgmt["vty"]["acl_name"]
    con = next((ln for ln in f.get("lines", []) if ln["name"].startswith("line con")), None)
    if con and con.get("exec_timeout") is not None:
        mgmt["console"]["exec_timeout"] = con["exec_timeout"] // 60

    svi = next((i for i in f.get("interfaces", []) if i["name"].startswith("Vlan") and i["ip_address"]), None)
    if svi:
        with contextlib.suppress(ValueError):
            mgmt["mgmt_vlan"] = int(svi["name"].replace("Vlan", ""))
        mgmt["mgmt_ip"] = svi["ip_address"]
        mgmt["mgmt_mask"] = svi["ip_mask"] or "255.255.255.0"
        mgmt["mgmt_description"] = svi["description"] or "MANAGEMENT"

    intent["vlans"]["vtp_mode"] = f.get("vtp_mode", "server")
    intent["vlans"]["vtp_domain"] = f.get("vtp_domain", "")
    intent["vlans"]["list"] = [
        {"id": v["id"], "name": v["name"], "type": "data",
         "svi": {"enabled": False, "ip": "", "mask": "255.255.255.0", "description": ""}}
        for v in f.get("vlans", []) if v["id"] != 1
    ]
    for v in intent["vlans"]["list"]:
        isvi = next((i for i in f.get("interfaces", [])
                     if i["name"] == f"Vlan{v['id']}"), None)
        if isvi and isvi["ip_address"]:
            v["svi"] = {"enabled": True, "ip": isvi["ip_address"],
                        "mask": isvi["ip_mask"] or "255.255.255.0",
                        "description": isvi["description"]}
    trunk_native = next((i["native_vlan"] for i in f.get("interfaces", [])
                         if i["mode"] == "trunk" and i["native_vlan"]), 0)
    if trunk_native:
        intent["vlans"]["native_vlan"] = trunk_native

    intent["interfaces"]["list"] = [
        _iface_to_intent(i) for i in f.get("interfaces", [])
        if not i["name"].startswith(("Vlan", "Loopback", "Null"))
    ]
    intent["interfaces"]["uplink_ports"] = [
        i["name"] for i in f.get("interfaces", []) if i["mode"] == "trunk"
    ]

    dhcp = intent["dhcp"]
    dhcp["pools"] = [
        {"name": p["name"], "network": p["network"], "mask": p["mask"],
         "gateway": p["gateway"], "dns": p["dns"], "domain": p["domain"],
         "lease_days": 0, "lease_hours": 8, "lease_minutes": 0,
         "option150": p["option150"], "vlan": 0}
        for p in f.get("dhcp_pools", [])
    ]
    dhcp["server_enabled"] = bool(dhcp["pools"])
    dhcp["excluded"] = f.get("dhcp_excluded", [])
    dhcp["snooping"]["enabled"] = f.get("dhcp_snooping", False)
    try:
        dhcp["snooping"]["vlans"] = V.vlan_list(f.get("dhcp_snooping_vlans") or [])
    except V.ValidationError:
        dhcp["snooping"]["vlans"] = []
    dhcp["snooping"]["option82"] = f.get("dhcp_snooping_opt82", True)
    dhcp["snooping"]["verify_mac"] = f.get("dhcp_snooping_verify_mac", False)
    dhcp["arp_inspection"]["enabled"] = f.get("arp_inspection", False)
    try:
        dhcp["arp_inspection"]["vlans"] = V.vlan_list(f.get("arp_inspection_vlans") or [])
    except V.ValidationError:
        dhcp["arp_inspection"]["vlans"] = []
    dhcp["ip_source_guard"]["enabled"] = any(i["ip_source_guard"] for i in f.get("interfaces", []))

    stp = intent["stp"]
    stp["mode"] = f.get("stp_mode", "pvst")
    stp["bpduguard_default"] = f.get("stp_bpduguard_default", False)
    stp["loopguard_default"] = f.get("stp_loopguard_default", False)
    stp["portfast_default"] = f.get("stp_portfast_default", False)
    stp["extend_system_id"] = f.get("stp_extend_system_id", True)
    if f.get("errdisable_recovery"):
        stp["errdisable_recovery"]["causes"] = f["errdisable_recovery"]
        stp["errdisable_recovery"]["enabled"] = True
    stp["udld"]["enabled"] = f.get("udld", False)

    sec = intent["security"]
    sec["dhcp_snooping"] = f.get("dhcp_snooping", False)
    sec["dynamic_arp_inspection"] = f.get("arp_inspection", False)
    sec["ip_source_guard"] = dhcp["ip_source_guard"]["enabled"]
    sec["bpdu_guard"] = f.get("stp_bpduguard_default", False)
    sec["port_security"] = any(i["port_security"] for i in f.get("interfaces", []))
    sec["storm_control"] = any(i["storm_control"] for i in f.get("interfaces", []))
    sec["disable_cdp_global"] = not f.get("cdp_run", True)
    sec["control_plane_policing"] = f.get("cpp", False)
    sec["dot1x"] = f.get("dot1x_system_auth", False)
    sec["snmp"]["enabled"] = f.get("snmp_enabled", False)
    sec["snmp"]["version"] = "v3" if f.get("snmp_v3_users") else ("v2c" if f.get("snmp_communities") else "v3")
    sec["login_block"]["enabled"] = f.get("login_block", False)

    aaa = intent["aaa"]
    aaa["enabled"] = f.get("aaa_new_model", False)
    aaa["new_model"] = f.get("aaa_new_model", False)
    aaa["method"] = "ibns2" if f.get("ibns2") else "legacy"
    aaa["radius_servers"] = [
        {"name": r["name"], "ip": r["ip"], "auth_port": 1812, "acct_port": 1813, "key": ""}
        for r in f.get("radius_servers", []) if r.get("ip")
    ]
    aaa["dot1x"]["enabled"] = f.get("dot1x_system_auth", False)

    intent["routing"]["ip_routing"] = f.get("ip_routing", False)
    intent["routing"]["static_routes"] = [
        {"network": r["network"], "mask": r["mask"], "next_hop": r["next_hop"],
         "distance": 1, "name": ""}
        for r in f.get("static_routes", [])
    ]
    intent["routing"]["acls"] = [
        {"name": a["name"], "type": a["type"],
         "entries": [{"raw": e} for e in a["entries"]]}
        for a in f.get("acls", [])
    ]

    mon = intent["monitoring"]
    mon["logging"]["hosts"] = [{"ip": h, "transport": "udp", "port": 514}
                               for h in f.get("logging_hosts", [])]
    mon["logging"]["buffered_size"] = f.get("logging_buffered") or 65536
    mon["archive"]["enabled"] = f.get("archive_log_config", False)
    mon["archive"]["hidekeys"] = f.get("archive_hidekeys", False)

    zt_ports = [i for i in f.get("interfaces", []) if i.get("acl_in") or i.get("protected")]
    intent["zero_trust"]["enabled"] = bool(zt_ports)
    intent["zero_trust"]["assignments"] = [
        {"interface": i["name"], "policy": "restricted" if i.get("acl_in") else "isolated",
         "acl": i.get("acl_in", "")}
        for i in zt_ports
    ]
    intent["zero_trust"]["protected_ports"] = [i["name"] for i in f.get("interfaces", [])
                                               if i.get("protected")]
    return intent


def _iface_to_intent(i: dict[str, Any]) -> dict[str, Any]:
    role = "unused" if i["shutdown"] and i["mode"] != "trunk" else {
        "access": "access-user", "trunk": "trunk", "routed": "routed",
    }.get(i["mode"], "access-user")
    if i["mode"] == "access" and i["voice_vlan"]:
        role = "access-voice"
    if i["dhcp_snoop_trust"] and i["mode"] == "trunk":
        role = "uplink"
    return {
        "name": i["name"],
        "role": role,
        "description": i["description"],
        "enabled": not i["shutdown"],
        "access_vlan": i["access_vlan"],
        "voice_vlan": i["voice_vlan"],
        "native_vlan": i["native_vlan"],
        "allowed_vlans": i["allowed_vlans"],
        "ip_address": i["ip_address"],
        "ip_mask": i["ip_mask"],
        "portfast": i["portfast"],
        "bpduguard": i["bpduguard"],
        "port_security": i["port_security"],
        "ps_maximum": i["ps_maximum"] or 3,
        "ps_violation": i["ps_violation"] or "restrict",
        "ps_sticky": i["ps_sticky"],
        "storm_control": i["storm_control"],
        "dhcp_snoop_trust": i["dhcp_snoop_trust"],
        "arp_inspect_trust": i["arp_inspect_trust"],
        "ip_source_guard": i["ip_source_guard"],
        "protected": i["protected"],
        "dot1x": i["dot1x"],
        "acl_in": i["acl_in"],
        "channel_group": i["channel_group"],
        "zt_policy": "",
    }


# ----------------------------------------------- تحلیل خروجی show interfaces
def parse_interface_status(text: str) -> list[dict[str, Any]]:
    """تحلیل قالب Cisco `show interfaces status` و Huawei `display interface brief`."""
    rows: list[dict[str, Any]] = []
    huawei_iface = re.compile(
        r"^(?:GE|XGE|10GE|FE|GigabitEthernet|XGigabitEthernet|"
        r"TenGigabitEthernet|FastEthernet|Ethernet|Eth-Trunk|Port-channel|"
        r"Vlanif|Vlan)\d+(?:/\d+){0,3}$", re.IGNORECASE)
    for line in text.splitlines():
        stripped = line.strip()
        m = re.match(
            r"^(\S+)\s+(.{0,19}?)\s{2,}(connected|notconnect|disabled|err-disabled|monitoring|inactive)"
            r"\s+(\S+)\s+(\S+)\s+(\S+)\s*(.*)$", stripped)
        if m:
            rows.append({
                "port": m.group(1), "name": m.group(2).strip(), "status": m.group(3),
                "vlan": m.group(4), "duplex": m.group(5), "speed": m.group(6),
                "type": m.group(7).strip(),
            })
            continue
        # VRP brief output reports physical and protocol state instead of
        # Cisco's connected/notconnect vocabulary. Keep the public row shape.
        parts = stripped.split()
        if len(parts) >= 3 and huawei_iface.fullmatch(parts[0]):
            phy = parts[1].lower()
            protocol = parts[2].lower()
            if phy not in {"up", "down", "*down"}:
                continue
            status = ("connected" if phy == "up" and protocol == "up" else
                      "disabled" if phy == "*down" else "notconnect")
            rows.append({"port": parts[0], "name": "", "status": status,
                         "vlan": "—", "duplex": "", "speed": "", "type": ""})
    return rows


def parse_mac_table(text: str) -> list[dict[str, Any]]:
    """تحلیل MAC table در قالب‌های IOS و Huawei VRP."""
    out = []
    for line in text.splitlines():
        m = re.match(r"^\s*(\d+|All)\s+([0-9a-fA-F.]{14})\s+(\S+)\s+(\S+)", line)
        if m:
            out.append({"vlan": m.group(1), "mac": m.group(2),
                        "type": m.group(3), "port": m.group(4)})
            continue
        # Common VRP format: MAC, VLAN/VSI/BD, learned-from interface, type.
        m = re.match(r"^\s*([0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4})\s+"
                     r"(\d+)\s+(\S+)\s+(\S+)", line)
        if m:
            out.append({"vlan": m.group(2), "mac": m.group(1),
                        "type": m.group(4), "port": m.group(3)})
            continue
        # Also accept VID-first VRP tables while keeping the output explicit.
        m = re.match(r"^\s*(\d+)\s+([0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4})\s+"
                     r"(\S+)\s+(\S+)", line)
        if m:
            out.append({"vlan": m.group(1), "mac": m.group(2),
                        "type": m.group(3), "port": m.group(4)})
    return out


def parse_version(text: str) -> dict[str, str]:
    """استخراج مدل، نسخه و شماره سریال Cisco یا Huawei از خروجی نسخه."""
    from . import huawei

    if re.search(r"Huawei Versatile Routing Platform|VRP \(R\)|\bV\d{3}R\d{3}",
                 text or "", re.IGNORECASE):
        return huawei.parse_version(text)
    out = {"vendor": "cisco", "model": "", "version": "", "serial": "", "uptime": ""}
    m = re.search(r"(?:Cisco IOS Software.*?Version|Version)\s+([\w.()]+)", text)
    if m:
        out["version"] = m.group(1).strip(",")
    # ترجیح به «Model Number:» سپس خط «cisco <مدل>» — با رد کردن بنر
    # «Cisco IOS Software …» که کلمه IOS را به‌اشتباه مدل می‌کرد
    m = (re.search(r"Model Number\s*:\s*(\S+)", text, re.IGNORECASE)
         or re.search(r"^cisco\s+(?!IOS\b)(\S+)", text, re.MULTILINE | re.IGNORECASE))
    if m:
        out["model"] = m.group(1)
    m = re.search(r"(?:System Serial Number|Processor board ID)\s*:?\s*(\S+)", text, re.IGNORECASE)
    if m:
        out["serial"] = m.group(1)
    m = re.search(r"uptime is (.+)", text)
    if m:
        out["uptime"] = m.group(1).strip()
    return out
