"""آزمون تحلیل‌گر running-config و موتور اسکن امنیتی."""
import pathlib
import unittest

from app import audit, generator, parser, schema

SAMPLE = pathlib.Path(__file__).resolve().parent.parent / "docs" / "samples" / "insecure-switch.cfg"

INSECURE = SAMPLE.read_text(encoding="utf-8")


class TestParser(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.result = parser.parse_config(INSECURE)
        cls.facts = cls.result["facts"]
        cls.intent = cls.result["intent"]

    def test_basic_identity(self):
        self.assertEqual(self.facts["hostname"], "Switch")
        self.assertFalse(self.facts["service_password_encryption"])
        self.assertTrue(self.facts["http_server"])

    def test_vlans_and_interfaces(self):
        self.assertEqual({v["id"] for v in self.facts["vlans"]}, {10, 20})
        names = {i["name"] for i in self.facts["interfaces"]}
        self.assertIn("GigabitEthernet0/24", names)
        self.assertIn("Vlan1", names)

    def test_trunk_detected(self):
        trunk = next(i for i in self.facts["interfaces"]
                     if i["name"] == "GigabitEthernet0/24")
        self.assertEqual(trunk["mode"], "trunk")
        self.assertEqual(trunk["native_vlan"], 0)

    def test_weak_credentials_detected(self):
        self.assertTrue(self.facts["has_enable_password"])
        users = {u["username"]: u for u in self.facts["users"]}
        self.assertIn("admin", users)
        self.assertIn(users["admin"]["type"], (0, 7))

    def test_snmp_communities(self):
        comms = {c["community"]: c["access"] for c in self.facts["snmp_communities"]}
        self.assertEqual(comms.get("public"), "RO")
        self.assertEqual(comms.get("private"), "RW")

    def test_telnet_line_detected(self):
        vty = [ln for ln in self.facts["lines"]
               if ln["name"].startswith("line vty")]
        self.assertTrue(any(ln["transport_input"] == "all" for ln in vty))

    def test_intent_round_trip_is_editable(self):
        self.assertEqual(self.intent["system"]["hostname"], "Switch")
        self.assertTrue(self.intent["management"]["telnet_enabled"])
        self.assertEqual(self.intent["management"]["mgmt_ip"], "192.168.1.10")
        port_names = {p["name"] for p in self.intent["interfaces"]["list"]}
        self.assertIn("GigabitEthernet0/1", port_names)
        self.assertNotIn("Vlan1", port_names)  # SVI نباید در فهرست پورت‌ها باشد

    def test_duplicate_interface_blocks_merge(self):
        cfg = ("interface GigabitEthernet1/0/1\n switchport mode access\n!\n"
               "interface GigabitEthernet1/0/1\n ip access-group ACL-X in\n!\n")
        facts = parser.parse_config(cfg)["facts"]
        self.assertEqual(len(facts["interfaces"]), 1)
        self.assertEqual(facts["interfaces"][0]["mode"], "access")
        self.assertEqual(facts["interfaces"][0]["acl_in"], "ACL-X")

    def test_modern_secret_forms_recognised(self):
        cfg = ("enable algorithm-type sha256 secret Abc12345678\n"
               "username bob privilege 15 algorithm-type scrypt secret Xyz12345678\n")
        facts = parser.parse_config(cfg)["facts"]
        self.assertTrue(facts["has_enable_secret"])
        self.assertEqual(facts["enable_secret_type"], 8)
        self.assertEqual(facts["users"][0]["type"], 9)

    def test_show_commands_parsing(self):
        status = (
            "Port      Name               Status       Vlan       Duplex  Speed Type\n"
            "Gi1/0/1   USER-PC            connected    10           full   1000 10/100/1000BaseTX\n"
            "Gi1/0/2                      notconnect   20           auto   auto 10/100/1000BaseTX\n")
        rows = parser.parse_interface_status(status)
        self.assertEqual(len(rows), 2)
        self.assertEqual(rows[0]["port"], "Gi1/0/1")
        self.assertEqual(rows[0]["status"], "connected")

        version = ("Cisco IOS Software, Version 16.12.05b\n"
                   "cisco C9300-24T (X86) processor\n"
                   "System Serial Number            : FCW2140L0ABC\n")
        info = parser.parse_version(version)
        self.assertEqual(info["version"], "16.12.05b")
        self.assertEqual(info["serial"], "FCW2140L0ABC")


class TestAuditEngine(unittest.TestCase):
    def test_insecure_config_scores_badly(self):
        facts = parser.parse_config(INSECURE)["facts"]
        scan = audit.run_scan(facts)
        self.assertLessEqual(scan["score"], 20)
        self.assertEqual(scan["grade"], "F")
        found = {f["rule_id"] for f in scan["findings"]}
        for expected in ("ACC-001", "AUT-002", "SNM-001", "SNM-002",
                         "L2-001", "L2-004", "DHC-001", "DHC-004", "LOG-001"):
            self.assertIn(expected, found, expected)

    @staticmethod
    def _complete_intent(package: str) -> dict:
        """یک پیکربندی کامل و واقع‌گرایانه بر پایه بسته امنیتی داده‌شده."""
        it = schema.deep_merge(schema.new_intent(),
                               schema.SECURITY_PACKAGES[package]["patch"])
        it["system"]["enable_secret"] = "Str0ng!Enable2024"
        it["system"]["users"] = [{"username": "netadmin", "privilege": 15,
                                  "secret": "L0cal!Admin2024", "algorithm": "sha256"}]
        it["system"]["ntp"].update(
            {"key": "NtpSecret2024",
             "servers": [{"ip": "10.99.0.10", "key_id": 1, "prefer": True}]})
        it["management"]["vty"]["allowed_sources"] = ["10.99.0.0/24"]
        it["monitoring"]["logging"]["hosts"] = [
            {"ip": "10.99.0.50", "transport": "udp", "port": 514}]
        it["vlans"]["list"] = [{"id": 10, "name": "USERS", "type": "data",
                                "svi": {"enabled": False}}]
        it["interfaces"]["list"] = [
            {"name": "GigabitEthernet1/0/1", "role": "access-user", "enabled": True,
             "description": "USER", "access_vlan": 10, "port_security": True,
             "ps_maximum": 3, "ps_violation": "restrict", "ps_sticky": True},
            {"name": "GigabitEthernet1/0/24", "role": "uplink", "enabled": True,
             "description": "UPLINK", "allowed_vlans": "10"},
        ]
        return it

    def _scan_package(self, package: str) -> dict:
        cfg = generator.generate(self._complete_intent(package))["config"]
        return audit.run_scan(parser.parse_config(cfg)["facts"])

    def test_hardened_output_has_no_critical_or_high_findings(self):
        scan = self._scan_package("hardened")
        serious = [f["rule_id"] for f in scan["findings"]
                   if f["severity"] in ("critical", "high")]
        self.assertEqual(serious, [])
        # بسته سخت‌شده عمداً 802.1X ندارد؛ تنها شکاف مجاز همین است
        medium = [f["rule_id"] for f in scan["findings"] if f["severity"] == "medium"]
        self.assertEqual(medium, ["ZT-001"])
        self.assertGreaterEqual(scan["score"], 90)

    def test_zero_trust_output_scores_perfectly(self):
        it = self._complete_intent("zero-trust")
        it["aaa"]["radius_servers"] = [{"name": "ISE-01", "ip": "10.99.0.20",
                                        "auth_port": 1812, "acct_port": 1813,
                                        "key": "RadiusKey2024"}]
        cfg = generator.generate(it)["config"]
        scan = audit.run_scan(parser.parse_config(cfg)["facts"])
        serious = [f["rule_id"] for f in scan["findings"] if f["severity"] != "info"]
        self.assertEqual(serious, [], serious)
        self.assertEqual(scan["score"], 100)
        self.assertEqual(scan["grade"], "A")

    def test_shutdown_ports_are_not_flagged(self):
        cfg = ("hostname SW\ninterface GigabitEthernet1/0/9\n"
               " description *** UNUSED ***\n switchport mode access\n"
               " switchport access vlan 999\n shutdown\n")
        facts = parser.parse_config(cfg)["facts"]
        scan = audit.run_scan(facts)
        flagged = {f["rule_id"] for f in scan["findings"]}
        self.assertNotIn("L2-001", flagged)   # Port-Security روی پورت خاموش
        self.assertNotIn("L2-012", flagged)   # Storm-Control روی پورت خاموش

    def test_every_finding_is_actionable(self):
        facts = parser.parse_config(INSECURE)["facts"]
        scan = audit.run_scan(facts)
        for f in scan["findings"]:
            with self.subTest(rule=f["rule_id"]):
                self.assertTrue(f["title"])
                self.assertTrue(f["detail"])
                self.assertIn(f["severity"], audit.SEVERITY_WEIGHT)
                if f["severity"] != "info":
                    self.assertTrue(f["remediation"], f["rule_id"])

    def test_rule_ids_are_unique(self):
        ids = [rid for rid, _ in audit.RULES]
        self.assertEqual(len(ids), len(set(ids)))

    def test_remediation_script_filters_by_rule(self):
        facts = parser.parse_config(INSECURE)["facts"]
        scan = audit.run_scan(facts)
        script = audit.remediation_script(scan["findings"], only=["ACC-001"])
        text = "\n".join(script)
        self.assertIn("ACC-001", text)
        self.assertNotIn("SNM-002", text)


class TestSchema(unittest.TestCase):
    def test_normalize_fills_missing_keys(self):
        partial = {"system": {"hostname": "X"}}
        full = schema.normalize(partial)
        self.assertEqual(full["system"]["hostname"], "X")
        self.assertIn("zero_trust", full)
        self.assertIn("errdisable_recovery", full["stp"])

    def test_deep_merge_does_not_mutate_source(self):
        base = schema.new_intent()
        before = base["system"]["hostname"]
        schema.deep_merge(base, {"system": {"hostname": "CHANGED"}})
        self.assertEqual(base["system"]["hostname"], before)

    def test_packages_are_well_formed(self):
        for pkg_id, pkg in schema.SECURITY_PACKAGES.items():
            with self.subTest(package=pkg_id):
                self.assertTrue(pkg["title"])
                self.assertTrue(pkg["features"])
                self.assertIsInstance(pkg["patch"], dict)


if __name__ == "__main__":
    unittest.main()
