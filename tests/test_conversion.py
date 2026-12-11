"""آزمون تبدیل محافظه‌کارانه بین Cisco IOS و Huawei VRP."""
import unittest

from app import conversion, parser

CISCO_CONFIG = """version 17.09
hostname ACCESS-01
no ip domain lookup
!
vlan 10
 name USERS
!
interface Vlan10
 description USERS-GW
 ip address 10.10.10.1 255.255.255.0
 no shutdown
!
interface GigabitEthernet1/0/1
 description DESK-01
 switchport mode access
 switchport access vlan 10
 spanning-tree portfast
 switchport port-security
 switchport port-security maximum 2
 switchport port-security violation restrict
 switchport port-security mac-address sticky
 no shutdown
!
end
"""


HUAWEI_CONFIG = """sysname ACCESS-02
undo dns resolve
stp mode mstp
#
vlan batch 10
#
vlan 10
 name USERS
#
interface Vlanif10
 description USERS-GW
 ip address 10.10.10.2 255.255.255.0
 undo shutdown
#
interface GE0/0/1
 description DESK-02
 port link-type access
 port default vlan 10
 stp edged-port enable
 port-security enable
 port-security max-mac-num 2
 port-security protect-action restrict
 port-security mac-address sticky
 undo shutdown
#
ip route-static 0.0.0.0 0.0.0.0 10.10.10.254
ntp-service unicast-server 10.10.10.20
info-center loghost 10.10.10.30
return
"""


class TestHuaweiConfigParser(unittest.TestCase):
    def test_detects_huawei_and_extracts_common_facts(self):
        parsed = parser.parse_config(HUAWEI_CONFIG)
        facts = parsed["facts"]
        self.assertEqual(facts["vendor"], "huawei")
        self.assertEqual(facts["hostname"], "ACCESS-02")
        self.assertEqual(facts["vlans"][0]["id"], 10)
        self.assertEqual(facts["interfaces"][0]["name"], "Vlan10")
        port = next(i for i in facts["interfaces"] if i["name"].startswith("GigabitEthernet"))
        self.assertEqual(port["mode"], "access")
        self.assertTrue(port["port_security"])
        self.assertEqual(parsed["intent"]["meta"]["platform"], "huawei_s57xx")

    def test_parses_huawei_version(self):
        result = parser.parse_version(
            "Huawei Versatile Routing Platform Software\n"
            "VRP (R) software, Version 8.220 (S5735 V200R022C00SPC500)\n"
            "S5735-L24T4S-A1\nESN: 2102350ABC123456\n")
        self.assertEqual(result["vendor"], "huawei")
        self.assertEqual(result["model"], "S5735-L24T4S-A1")
        self.assertIn("V200R022C00SPC500", result["version"])
        self.assertEqual(result["serial"], "2102350ABC123456")


class TestCrossVendorPreview(unittest.TestCase):
    def test_cisco_to_huawei_requires_and_uses_explicit_port_mapping(self):
        result = conversion.convert_config(
            CISCO_CONFIG, "huawei_vrp",
            {"Gi1/0/1": "GigabitEthernet0/0/1"})
        self.assertTrue(result["ok"])
        self.assertFalse(result["safe_to_apply"])
        self.assertEqual(result["mapped_interfaces"], 1)
        self.assertIn("sysname ACCESS-01", result["config"])
        self.assertIn("interface GigabitEthernet0/0/1", result["config"])
        self.assertNotIn("interface GigabitEthernet1/0/1", result["config"])
        self.assertIn("port-security max-mac-num 2", result["config"])
        self.assertIn("vlan batch 10", result["config"])
        self.assertTrue(any("VRP مقصد مشخص نیست" in warning
                            for warning in result["warnings"]))
        # Cisco Rapid-PVST default is not guessed as an equivalent Huawei tree.
        self.assertTrue(any(item["context"] == "STP" for item in result["losses"]))

    def test_no_port_mapping_never_guesses_interface_numbers(self):
        result = conversion.convert_config(CISCO_CONFIG, "huawei_vrp")
        self.assertEqual(result["mapped_interfaces"], 0)
        self.assertNotIn("interface GigabitEthernet1/0/1", result["config"])
        self.assertTrue(any("نگاشت صریح" in item["reason"] for item in result["losses"]))
        self.assertFalse(result["ready_for_manual_review"])

    def test_huawei_to_cisco_uses_vrp_parser_and_explicit_mapping(self):
        result = conversion.convert_config(
            HUAWEI_CONFIG, "cisco_ios",
            {"GE0/0/1": "GigabitEthernet1/0/24"})
        self.assertTrue(result["ok"])
        self.assertIn("hostname ACCESS-02", result["config"])
        self.assertIn("interface GigabitEthernet1/0/24", result["config"])
        self.assertIn("switchport port-security maximum 2", result["config"])
        self.assertIn("ip route 0.0.0.0 0.0.0.0 10.10.10.254", result["config"])
        self.assertIn("ntp server 10.10.10.20", result["config"])
        self.assertIn("logging host 10.10.10.30", result["config"])
        self.assertFalse(result["safe_to_apply"])

    def test_unknown_commands_are_reported_not_copied(self):
        source = CISCO_CONFIG.replace(
            "no shutdown\n!\nend", " no ip verify source\n no shutdown\n!\nusername admin secret 5 $1$secret\nend")
        result = conversion.convert_config(
            source, "huawei_vrp", {"Gi1/0/1": "GigabitEthernet0/0/1"})
        joined = " ".join(item["command"] for item in result["losses"])
        self.assertIn("username admin", joined)
        self.assertNotIn("$1$secret", result["config"])
        self.assertNotIn("no ip verify source", result["config"])
        self.assertFalse(result["ready_for_manual_review"])

    def test_invalid_or_duplicate_interface_mapping_is_rejected(self):
        bad = conversion.convert_config(
            CISCO_CONFIG, "huawei_vrp",
            {"Gi1/0/1": "GigabitEthernet0/0/1; reboot"})
        self.assertTrue(bad["errors"])
        duplicate = conversion.convert_config(
            CISCO_CONFIG + "interface GigabitEthernet1/0/2\n"
            " switchport mode access\n switchport access vlan 10\n!\n",
            "huawei_vrp", {"Gi1/0/1": "GigabitEthernet0/0/1",
                            "Gi1/0/2": "GigabitEthernet0/0/1"})
        self.assertTrue(any("پورت مقصد" in error for error in duplicate["errors"]))

    def test_mixed_or_unknown_vendor_fails_closed(self):
        result = conversion.convert_config("hostname SW\nsysname SW\n", "huawei_vrp")
        self.assertFalse(result["ok"])
        self.assertFalse(result["config"])
        self.assertFalse(result["safe_to_apply"])

    def test_unsupported_target_never_falls_back_to_cisco_output(self):
        for target in ("future_vendor", "cisco_nxos"):
            with self.subTest(target=target):
                result = conversion.convert_config(CISCO_CONFIG, target)
                self.assertFalse(result["ok"])
                self.assertEqual(result["config"], "")
                self.assertFalse(result["safe_to_apply"])

    def test_vlan_reserved_for_cisco_is_refused_for_cisco_target(self):
        result = conversion.convert_config(
            "sysname SW\n#\nvlan batch 1002\n#\n", "cisco_ios")
        self.assertTrue(result["errors"])
        self.assertFalse(result["safe_to_apply"])


if __name__ == "__main__":
    unittest.main()
