"""آزمون مقایسه با پیکربندی طلایی (Golden Config)."""
import os
import tempfile
import unittest

os.environ.setdefault("CSM_DATA_DIR", tempfile.mkdtemp(prefix="csm-golden-"))

from app import db, golden, schema


def make_device(name: str) -> int:
    db.execute(
        "INSERT INTO devices(name, host, port, username, created_at, updated_at) "
        "VALUES(?,?,?,?,?,?)", (name, "", 22, "n", db.now(), db.now()))
    return db.query_one("SELECT id FROM devices WHERE name=?", (name,))["id"]


class TestPathHelpers(unittest.TestCase):
    def test_get_path_nested(self):
        d = {"a": {"b": {"c": 1}}}
        self.assertEqual(golden._get_path(d, "a.b.c"), 1)

    def test_get_path_missing_returns_none(self):
        self.assertIsNone(golden._get_path({"a": {}}, "a.b.c"))
        self.assertIsNone(golden._get_path({}, "a.b"))

    def test_set_path_builds_nested_structure(self):
        d: dict = {}
        golden._set_path(d, "a.b.c", 5)
        self.assertEqual(d, {"a": {"b": {"c": 5}}})


class TestExtractSubset(unittest.TestCase):
    def test_subset_contains_only_golden_paths(self):
        it = schema.new_intent()
        it["system"]["hostname"] = "SHOULD-NOT-APPEAR"
        it["vlans"]["list"] = [{"id": 10, "name": "X"}]
        subset = golden.extract_subset(it)
        self.assertNotIn("hostname", subset.get("system", {}))
        self.assertNotIn("vlans", subset)
        self.assertNotIn("interfaces", subset)
        self.assertIn("security", subset)
        self.assertIn("aaa", subset)

    def test_identical_intents_produce_identical_subsets(self):
        it1 = schema.new_intent()
        it2 = schema.new_intent()
        it1["system"]["hostname"] = "A"
        it2["system"]["hostname"] = "B"
        self.assertEqual(golden.extract_subset(it1), golden.extract_subset(it2))


class TestCompare(unittest.TestCase):
    def test_no_diff_for_identical_policy_sections(self):
        golden_it = schema.new_intent()
        device_it = schema.new_intent()
        device_it["system"]["hostname"] = "DIFFERENT-HOSTNAME"
        self.assertEqual(golden.compare(golden_it, device_it), [])

    def test_detects_stp_mode_drift(self):
        golden_it = schema.new_intent()
        device_it = schema.new_intent()
        device_it["stp"]["mode"] = "pvst"
        diffs = golden.compare(golden_it, device_it)
        paths = [d["path"] for d in diffs]
        self.assertIn("stp.mode", paths)

    def test_detects_security_toggle_drift(self):
        golden_it = schema.new_intent()
        device_it = schema.new_intent()
        device_it["security"]["dhcp_snooping"] = False
        diffs = golden.compare(golden_it, device_it)
        paths = [d["path"] for d in diffs]
        self.assertIn("security.dhcp_snooping", paths)

    def test_radius_secret_is_masked_in_drift_report(self):
        golden_it = schema.new_intent()
        golden_it["aaa"]["enabled"] = True
        golden_it["aaa"]["radius_servers"] = [
            {"name": "R1", "ip": "10.0.0.5", "key": "GoldenKeySecret"}]
        device_it = schema.new_intent()
        device_it["aaa"]["enabled"] = True
        device_it["aaa"]["radius_servers"] = [
            {"name": "R1", "ip": "10.0.0.5", "key": "DeviceKeySecret"}]
        diffs = golden.compare(golden_it, device_it)
        dumped = str(diffs)
        self.assertNotIn("GoldenKeySecret", dumped)
        self.assertNotIn("DeviceKeySecret", dumped)

    def test_vlan_and_interface_differences_are_ignored(self):
        golden_it = schema.new_intent()
        device_it = schema.new_intent()
        device_it["vlans"]["list"] = [{"id": 99, "name": "WEIRD"}]
        device_it["interfaces"]["list"] = [{"name": "GigabitEthernet1/0/1",
                                            "role": "access-user"}]
        self.assertEqual(golden.compare(golden_it, device_it), [])


class TestGoldenDeviceSetting(unittest.TestCase):
    def setUp(self):
        db.init_db()

    def test_no_golden_device_by_default(self):
        db.execute("DELETE FROM app_settings WHERE key LIKE 'golden_device%'")
        self.assertIsNone(golden.get_golden_device_id())

    def test_set_and_get_golden_device(self):
        dev_id = make_device("GoldenRef")
        golden.set_golden_device(dev_id, "admin")
        self.assertEqual(golden.get_golden_device_id(), dev_id)

    def test_unset_golden_device(self):
        dev_id = make_device("GoldenRef2")
        golden.set_golden_device(dev_id, "admin")
        golden.set_golden_device(None, "admin")
        self.assertIsNone(golden.get_golden_device_id())


class TestFleetReport(unittest.TestCase):
    def setUp(self):
        db.init_db()
        self.intents: dict[int, dict] = {}

    def _load_intent(self, device_id: int) -> dict:
        return self.intents[device_id]

    def test_report_excludes_golden_device_itself(self):
        gid = make_device("Golden")
        self.intents[gid] = schema.new_intent()
        report = golden.fleet_report([{"id": gid, "name": "Golden"}], gid, self._load_intent)
        self.assertEqual(report["total"], 0)
        self.assertEqual(report["items"], [])

    def test_compliant_and_non_compliant_counts(self):
        gid = make_device("GoldenDev")
        compliant_id = make_device("CompliantDev")
        drift_id = make_device("DriftDev")
        self.intents[gid] = schema.new_intent()
        self.intents[compliant_id] = schema.new_intent()
        drifted = schema.new_intent()
        drifted["stp"]["mode"] = "pvst"
        self.intents[drift_id] = drifted

        devices = [{"id": gid, "name": "GoldenDev"},
                   {"id": compliant_id, "name": "CompliantDev"},
                   {"id": drift_id, "name": "DriftDev"}]
        report = golden.fleet_report(devices, gid, self._load_intent)
        self.assertEqual(report["total"], 2)
        self.assertEqual(report["compliant"], 1)
        self.assertEqual(report["non_compliant"], 1)
        by_name = {i["device_name"]: i for i in report["items"]}
        self.assertTrue(by_name["CompliantDev"]["compliant"])
        self.assertFalse(by_name["DriftDev"]["compliant"])
        self.assertEqual(by_name["DriftDev"]["diff_count"], 1)

    def test_items_sorted_by_most_drift_first(self):
        gid = make_device("G2")
        few_id = make_device("FewDrift")
        many_id = make_device("ManyDrift")
        self.intents[gid] = schema.new_intent()
        few = schema.new_intent()
        few["stp"]["mode"] = "pvst"
        self.intents[few_id] = few
        many = schema.new_intent()
        many["stp"]["mode"] = "pvst"
        many["security"]["dhcp_snooping"] = False
        many["management"]["telnet_enabled"] = True
        self.intents[many_id] = many

        devices = [{"id": gid, "name": "G2"}, {"id": few_id, "name": "FewDrift"},
                   {"id": many_id, "name": "ManyDrift"}]
        report = golden.fleet_report(devices, gid, self._load_intent)
        self.assertEqual(report["items"][0]["device_name"], "ManyDrift")
        self.assertEqual(report["items"][1]["device_name"], "FewDrift")


if __name__ == "__main__":
    unittest.main()
