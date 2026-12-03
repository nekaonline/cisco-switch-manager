"""آزمون موتور تولید پیکربندی IOS."""
import unittest

from app import generator, schema


def base_intent() -> dict:
    it = schema.new_intent()
    it["system"]["hostname"] = "SW-TEST-01"
    it["system"]["enable_secret"] = "Str0ng!Enable2024"
    it["system"]["users"] = [
        {"username": "netadmin", "privilege": 15,
         "secret": "L0cal!Admin2024", "algorithm": "sha256"}]
    it["vlans"]["list"] = [
        {"id": 10, "name": "USERS", "type": "data",
         "svi": {"enabled": False, "ip": "", "mask": "255.255.255.0"}},
        {"id": 20, "name": "VOICE", "type": "voice", "svi": {"enabled": False}},
    ]
    return it


class TestSystemSection(unittest.TestCase):
    def test_modern_secret_algorithm(self):
        out = generator.generate(base_intent(), ["system"])
        self.assertEqual(out["errors"], [])
        self.assertIn("enable algorithm-type sha256 secret Str0ng!Enable2024", out["config"])
        self.assertIn("no enable password", out["config"])

    def test_md5_emits_warning(self):
        it = base_intent()
        it["system"]["secret_algorithm"] = "md5"
        out = generator.generate(it, ["system"])
        self.assertTrue(any("MD5" in w for w in out["warnings"]))

    def test_missing_enable_secret_warns(self):
        it = base_intent()
        it["system"]["enable_secret"] = ""
        out = generator.generate(it, ["system"])
        self.assertTrue(any("enable" in w for w in out["warnings"]))

    def test_http_server_disabled_by_default(self):
        out = generator.generate(base_intent(), ["system"])
        self.assertIn("no ip http server", out["config"])
        self.assertIn("no ip http secure-server", out["config"])


class TestManagementSection(unittest.TestCase):
    def test_ssh_only_and_acl(self):
        it = base_intent()
        it["management"]["vty"]["allowed_sources"] = ["10.99.0.0/24", "192.168.50.10"]
        out = generator.generate(it, ["management"])
        cfg = out["config"]
        self.assertIn("ip ssh version 2", cfg)
        self.assertIn(" transport input ssh", cfg)
        self.assertIn("permit 10.99.0.0 0.0.0.255", cfg)
        self.assertIn("permit host 192.168.50.10", cfg)
        self.assertIn(" access-class ACL-MGMT-ACCESS in", cfg)

    def test_weak_rsa_key_length_rejected(self):
        """کلید ۱۰۲۴ بیتی دیگر مجاز نیست؛ حداقل ۲۰۴۸ بیت باید اجباری باشد."""
        it = base_intent()
        it["management"]["ssh"]["key_modulus"] = 1024
        out = generator.generate(it, ["management"])
        self.assertTrue(out["errors"])

    def test_weak_dh_min_size_rejected(self):
        it = base_intent()
        it["management"]["ssh"]["dh_min_size"] = 1024
        out = generator.generate(it, ["management"])
        self.assertTrue(out["errors"])

    def test_mgmt_acl_with_mistyped_prefix_is_rejected_not_widened(self):
        """اگر مدیر به‌جای 10.0.0.0/24 اشتباهاً 10.0.0.5/24 بزند، سامانه نباید
        بی‌صدا کل زیرشبکه را مجاز کند — باید خطا بدهد."""
        it = base_intent()
        it["management"]["vty"]["allowed_sources"] = ["10.0.0.5/24"]
        out = generator.generate(it, ["management"])
        self.assertTrue(out["errors"])

    def test_telnet_emits_warning(self):
        it = base_intent()
        it["management"]["telnet_enabled"] = True
        out = generator.generate(it, ["management"])
        self.assertIn(" transport input ssh telnet", out["config"])
        self.assertTrue(any("Telnet" in w for w in out["warnings"]))

    def test_default_gateway_vs_static_route(self):
        it = base_intent()
        it["management"]["mgmt_ip"] = "10.99.0.2"
        it["management"]["default_gateway"] = "10.99.0.1"
        l2 = generator.generate(it, ["management"])["config"]
        self.assertIn("ip default-gateway 10.99.0.1", l2)

        it["routing"]["ip_routing"] = True
        l3 = generator.generate(it, ["management"])["config"]
        self.assertIn("ip route 0.0.0.0 0.0.0.0 10.99.0.1", l3)


class TestInterfaceSection(unittest.TestCase):
    def test_hardened_access_port(self):
        it = base_intent()
        it["interfaces"]["list"] = [{
            "name": "GigabitEthernet1/0/1", "role": "access-user", "enabled": True,
            "access_vlan": 10, "port_security": True, "ps_maximum": 3,
            "ps_violation": "restrict", "ps_sticky": True,
        }]
        cfg = generator.generate(it, ["interfaces"])["config"]
        for expected in (
            "interface GigabitEthernet1/0/1",
            " switchport mode access",
            " switchport access vlan 10",
            " switchport nonegotiate",
            " switchport port-security",
            " switchport port-security violation restrict",
            " switchport port-security mac-address sticky",
            " spanning-tree portfast",
            " spanning-tree bpduguard enable",
            " spanning-tree guard root",
            " ip verify source",
        ):
            self.assertIn(expected, cfg, expected)

    def test_voice_port_gets_voice_vlan(self):
        it = base_intent()
        it["interfaces"]["list"] = [{
            "name": "GigabitEthernet1/0/2", "role": "access-voice", "enabled": True,
            "access_vlan": 10, "voice_vlan": 20,
        }]
        cfg = generator.generate(it, ["interfaces"])["config"]
        self.assertIn(" switchport voice vlan 20", cfg)
        self.assertIn(" switchport port-security maximum 1 vlan voice", cfg)

    def test_uplink_is_trusted_for_dhcp_and_arp(self):
        it = base_intent()
        it["interfaces"]["list"] = [{
            "name": "GigabitEthernet1/0/24", "role": "uplink", "enabled": True,
            "allowed_vlans": "10,20",
        }]
        cfg = generator.generate(it, ["interfaces"])["config"]
        self.assertIn(" switchport mode trunk", cfg)
        self.assertIn(" switchport trunk native vlan 1000", cfg)
        self.assertIn(" switchport trunk allowed vlan 10,20", cfg)
        self.assertIn(" ip dhcp snooping trust", cfg)
        self.assertIn(" ip arp inspection trust", cfg)

    def test_unused_port_parked_and_shut(self):
        it = base_intent()
        it["interfaces"]["list"] = [{
            "name": "GigabitEthernet1/0/9", "role": "unused", "enabled": False}]
        cfg = generator.generate(it, ["interfaces"])["config"]
        self.assertIn(" switchport access vlan 999", cfg)
        self.assertIn(" shutdown", cfg)

    def test_access_switch_role_behaves_like_hardened_access_port(self):
        """«سوئیچ/هاب مجاز» باید مثل یک پورت دسترسی معمولی پیکربندی شود؛
        استثنای آن فقط در موتور هشدار مانیتورینگ است، نه در تولید دستور."""
        it = base_intent()
        it["interfaces"]["list"] = [{
            "name": "GigabitEthernet1/0/15", "role": "access-switch", "enabled": True,
            "access_vlan": 10, "port_security": True, "ps_maximum": 24,
            "ps_violation": "restrict",
        }]
        cfg = generator.generate(it, ["interfaces"])["config"]
        self.assertEqual(generator.generate(it, ["interfaces"])["errors"], [])
        self.assertIn("interface GigabitEthernet1/0/15", cfg)
        self.assertIn(" switchport mode access", cfg)
        self.assertIn(" switchport port-security maximum 24", cfg)

    def test_invalid_interface_name_reports_error(self):
        it = base_intent()
        it["interfaces"]["list"] = [{"name": "NotAnInterface9", "role": "access-user"}]
        out = generator.generate(it, ["interfaces"])
        self.assertTrue(out["errors"])
        self.assertEqual(out["errors"][0]["section"], "interfaces")


class TestZeroTrustSection(unittest.TestCase):
    def test_internet_only_blocks_internal_ranges(self):
        it = base_intent()
        it["zero_trust"].update({
            "enabled": True,
            "dns_servers": ["10.99.0.10"],
            "internal_networks": ["10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16"],
            "assignments": [{"interface": "GigabitEthernet1/0/5",
                             "policy": "internet-only"}],
        })
        cfg = generator.generate(it, ["zero_trust"])["config"]
        self.assertIn("ip access-list extended ACL-ZT-INTERNET-ONLY", cfg)
        self.assertIn(" permit udp any host 10.99.0.10 eq domain", cfg)
        self.assertIn(" deny   ip any 10.0.0.0 0.255.255.255 log-input", cfg)
        self.assertIn(" deny   ip any 172.16.0.0 0.15.255.255 log-input", cfg)
        self.assertIn(" permit ip any any", cfg)
        self.assertIn(" ip access-group ACL-ZT-INTERNET-ONLY in", cfg)
        # ترتیب حیاتی است: deny شبکه داخلی باید پیش از permit نهایی بیاید
        self.assertLess(cfg.index("deny   ip any 10.0.0.0"),
                        cfg.index(" permit ip any any"))

    def test_isolated_uses_protected_port(self):
        it = base_intent()
        it["zero_trust"].update({
            "enabled": True,
            "assignments": [{"interface": "GigabitEthernet1/0/6", "policy": "isolated"}],
        })
        cfg = generator.generate(it, ["zero_trust"])["config"]
        self.assertIn(" switchport protected", cfg)

    def test_disabled_produces_no_acl(self):
        cfg = generator.generate(base_intent(), ["zero_trust"])["config"]
        self.assertNotIn("ACL-ZT-", cfg)


class TestDhcpSection(unittest.TestCase):
    def test_snooping_and_dai(self):
        it = base_intent()
        it["dhcp"]["snooping"]["vlans"] = [10, 20]
        it["dhcp"]["arp_inspection"]["vlans"] = [10, 20]
        cfg = generator.generate(it, ["dhcp"])["config"]
        self.assertIn("ip dhcp snooping", cfg)
        self.assertIn("ip dhcp snooping vlan 10,20", cfg)
        self.assertIn("no ip dhcp snooping information option", cfg)
        self.assertIn("ip arp inspection vlan 10,20", cfg)
        self.assertIn("ip arp inspection validate src-mac dst-mac ip", cfg)

    def test_pool_generation(self):
        it = base_intent()
        it["dhcp"]["server_enabled"] = True
        it["dhcp"]["pools"] = [{
            "name": "POOL-USERS", "network": "10.10.10.0", "mask": "255.255.255.0",
            "gateway": "10.10.10.1", "dns": ["10.99.0.10"], "domain": "corp.local",
            "lease_days": 0, "lease_hours": 8, "lease_minutes": 0,
            "option150": ["10.99.0.11"],
        }]
        it["dhcp"]["excluded"] = [{"start": "10.10.10.1", "end": "10.10.10.20"}]
        cfg = generator.generate(it, ["dhcp"])["config"]
        self.assertIn("ip dhcp excluded-address 10.10.10.1 10.10.10.20", cfg)
        self.assertIn("ip dhcp pool POOL-USERS", cfg)
        self.assertIn(" network 10.10.10.0 255.255.255.0", cfg)
        self.assertIn(" default-router 10.10.10.1", cfg)
        self.assertIn(" option 150 ip 10.99.0.11", cfg)
        self.assertIn(" lease 0 8 0", cfg)

    def test_gateway_outside_subnet_warns(self):
        it = base_intent()
        it["dhcp"]["server_enabled"] = True
        it["dhcp"]["pools"] = [{
            "name": "P1", "network": "10.10.10.0", "mask": "255.255.255.0",
            "gateway": "10.20.20.1", "dns": [], "lease_hours": 8}]
        out = generator.generate(it, ["dhcp"])
        self.assertTrue(any("داخل شبکه" in w for w in out["warnings"]))


class TestAaaSection(unittest.TestCase):
    def test_ibns2_policy_map_generated(self):
        it = base_intent()
        it["aaa"].update({
            "enabled": True, "method": "ibns2",
            "radius_servers": [{"name": "ISE-01", "ip": "10.99.0.20",
                                "auth_port": 1812, "acct_port": 1813,
                                "key": "RadiusKey2024"}],
            "dot1x": dict(it["aaa"]["dot1x"], enabled=True),
        })
        cfg = generator.generate(it, ["aaa"])["config"]
        self.assertIn("aaa new-model", cfg)
        self.assertIn("radius server ISE-01", cfg)
        self.assertIn(" key RadiusKey2024", cfg)
        self.assertIn("dot1x system-auth-control", cfg)
        self.assertIn("policy-map type control subscriber POLICY-DOT1X-MAB", cfg)
        self.assertIn("class-map type control subscriber match-all CM-DOT1X", cfg)

    def test_radius_without_key_warns(self):
        it = base_intent()
        it["aaa"].update({
            "enabled": True,
            "radius_servers": [{"name": "ISE-01", "ip": "10.99.0.20", "key": ""}],
        })
        out = generator.generate(it, ["aaa"])
        self.assertTrue(any("کلید مشترک" in w for w in out["warnings"]))

    def test_legacy_mode_warns(self):
        it = base_intent()
        it["aaa"].update({"enabled": True, "method": "legacy",
                          "dot1x": dict(it["aaa"]["dot1x"], enabled=True)})
        out = generator.generate(it, ["aaa"])
        self.assertTrue(any("legacy" in w for w in out["warnings"]))


class TestStpSection(unittest.TestCase):
    def test_guards_enabled(self):
        cfg = generator.generate(base_intent(), ["stp"])["config"]
        self.assertIn("spanning-tree mode rapid-pvst", cfg)
        self.assertIn("spanning-tree portfast bpduguard default", cfg)
        self.assertIn("spanning-tree loopguard default", cfg)
        self.assertIn("udld aggressive", cfg)
        self.assertIn("errdisable recovery cause bpduguard", cfg)

    def test_bpdufilter_warns(self):
        it = base_intent()
        it["stp"]["bpdufilter_default"] = True
        out = generator.generate(it, ["stp"])
        self.assertTrue(any("BPDU Filter" in w for w in out["warnings"]))

    def test_priority_rounded_to_multiple_of_4096(self):
        it = base_intent()
        it["stp"]["priority"] = 5000
        cfg = generator.generate(it, ["stp"])["config"]
        self.assertIn("priority 4096", cfg)


class TestDelta(unittest.TestCase):
    def test_delta_skips_existing_lines(self):
        current = "hostname SW-TEST-01\n!\nno ip http server\n"
        desired = "hostname SW-TEST-01\n!\nno ip http server\nservice password-encryption\n"
        delta = generator.delta_commands(current, desired)
        self.assertIn("service password-encryption", delta)
        self.assertNotIn("hostname SW-TEST-01", delta)

    def test_delta_resends_whole_interface_block(self):
        current = "interface GigabitEthernet1/0/1\n switchport mode access\n"
        desired = ("interface GigabitEthernet1/0/1\n switchport mode access\n"
                   " switchport port-security\n")
        delta = generator.delta_commands(current, desired)
        self.assertEqual(delta[0], "interface GigabitEthernet1/0/1")
        self.assertIn(" switchport port-security", delta)

    def test_comments_never_sent(self):
        delta = generator.delta_commands("", "! توضیح\nhostname X\nend\n")
        self.assertEqual(delta, ["hostname X"])

    def test_diff_marks_added_and_removed(self):
        diff = generator.diff_configs("a\nb\n", "a\nc\n")
        kinds = {d["type"] for d in diff}
        self.assertIn("added", kinds)
        self.assertIn("removed", kinds)


class TestFullGeneration(unittest.TestCase):
    def test_default_intent_generates_without_errors(self):
        out = generator.generate(schema.new_intent())
        self.assertEqual(out["errors"], [])
        self.assertTrue(out["config"].rstrip().endswith("end"))

    def test_all_sections_present(self):
        out = generator.generate(base_intent())
        keys = {s["key"] for s in out["sections"]}
        self.assertEqual(keys, set(generator.SECTION_ORDER))

    def test_security_packages_apply_cleanly(self):
        for pkg_id, pkg in schema.SECURITY_PACKAGES.items():
            with self.subTest(package=pkg_id):
                it = schema.deep_merge(base_intent(), pkg["patch"])
                out = generator.generate(it)
                self.assertEqual(out["errors"], [], f"{pkg_id}: {out['errors']}")


if __name__ == "__main__":
    unittest.main()
