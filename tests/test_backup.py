"""آزمون پشتیبان‌گیری، بازگردانی و بسته‌های برون‌بری."""
import os
import tempfile
import unittest

os.environ.setdefault("CSM_DATA_DIR", tempfile.mkdtemp(prefix="csm-test-"))

from app import backup, db
from app import validators as V

SAMPLE = """!
hostname SW-TEST
!
banner login ^
ورود غیرمجاز ممنوع است.
^
!
interface GigabitEthernet1/0/1
 description USER
 switchport mode access
 switchport access vlan 10
!
line vty 0 15
 transport input ssh
 access-class ACL-MGMT in
!
ip access-list extended ACL-X
 permit ip any any
!
username bob privilege 15 secret 9 $9$abcdefghij
!
end
"""


class TestChecksum(unittest.TestCase):
    def test_stable_and_sensitive(self):
        a = backup.checksum("hostname A\n")
        self.assertEqual(a, backup.checksum("hostname A\n"))
        self.assertNotEqual(a, backup.checksum("hostname B\n"))
        self.assertEqual(len(a), 64)
        self.assertEqual(len(backup.short_checksum("x")), 12)

    def test_verify_detects_tampering(self):
        snap = {"raw_config": SAMPLE, "checksum": backup.checksum(SAMPLE)}
        self.assertTrue(backup.verify(snap)["ok"])
        self.assertEqual(backup.verify(snap)["status"], "valid")

        snap["raw_config"] = SAMPLE + "\nno ip http server\n"
        result = backup.verify(snap)
        self.assertFalse(result["ok"])
        self.assertEqual(result["status"], "mismatch")

    def test_legacy_snapshot_without_checksum(self):
        result = backup.verify({"raw_config": SAMPLE, "checksum": ""})
        self.assertTrue(result["ok"])
        self.assertEqual(result["status"], "unknown")


class TestRestoreCommands(unittest.TestCase):
    def test_strips_noise_lines(self):
        cmds = backup.restore_commands(
            "Building configuration...\n!\nCurrent configuration : 1234 bytes\n"
            "!\nversion 16.12\nhostname SW\n!\nend\n")
        self.assertEqual(cmds, ["hostname SW"])

    def test_keeps_banner_block_intact(self):
        cmds = backup.restore_commands(SAMPLE)
        self.assertIn("banner login ^", cmds)
        self.assertIn("ورود غیرمجاز ممنوع است.", cmds)
        self.assertEqual(cmds.count("^"), 1)

    def test_keeps_interface_child_lines(self):
        cmds = backup.restore_commands(SAMPLE)
        idx = cmds.index("interface GigabitEthernet1/0/1")
        self.assertEqual(cmds[idx + 1], " description USER")
        self.assertEqual(cmds[idx + 3], " switchport access vlan 10")

    def test_no_comment_or_end_lines(self):
        cmds = backup.restore_commands(SAMPLE)
        self.assertFalse([c for c in cmds if c.strip().startswith("!")])
        self.assertNotIn("end", cmds)


class TestRestorePreview(unittest.TestCase):
    def test_reports_interfaces_and_counts(self):
        pv = backup.restore_preview(SAMPLE)
        self.assertEqual(pv["interfaces"], ["GigabitEthernet1/0/1"])
        self.assertGreater(pv["total"], 5)
        self.assertEqual(pv["blocked"], [])

    def test_warns_about_management_access(self):
        pv = backup.restore_preview(SAMPLE)
        joined = " ".join(pv["warnings"])
        self.assertIn("VTY", joined)
        self.assertIn("ACL", joined)

    def test_warns_about_hashed_secrets(self):
        pv = backup.restore_preview(SAMPLE)
        self.assertGreaterEqual(pv["encrypted_count"], 1)
        self.assertTrue(any("هش" in w for w in pv["warnings"]))

    def test_destructive_commands_are_blocked(self):
        pv = backup.restore_preview("hostname SW\nerase startup-config\nwrite erase\n")
        self.assertTrue(pv["blocked"])
        self.assertTrue(any("پرخطر" in w for w in pv["warnings"]))


class TestBundle(unittest.TestCase):
    DEVICES = [{"id": 1, "name": "سوئیچ طبقه سوم", "host": "10.99.0.2",
                "site": "مرکزی", "model": "C9300", "ios_version": "16.12"}]

    def _snaps(self):
        return {1: [
            {"id": 11, "raw_config": SAMPLE, "label": "پشتیبان اول", "source": "backup",
             "kind": "running", "pinned": 1, "note": "", "created_at": 1700000000,
             "created_by": "admin", "checksum": backup.checksum(SAMPLE)},
            {"id": 12, "raw_config": "hostname OTHER\n", "label": "دوم",
             "source": "schedule", "kind": "startup", "pinned": 0, "note": "",
             "created_at": 1700000100, "created_by": "admin",
             "checksum": backup.checksum("hostname OTHER\n")},
        ]}

    def test_export_contains_manifest_and_files(self):
        data = backup.export_bundle(self.DEVICES, self._snaps())
        parsed = backup.read_bundle(data)
        manifest = parsed["manifest"]
        self.assertEqual(manifest["version"], backup.BUNDLE_VERSION)
        self.assertEqual(len(manifest["devices"]), 1)
        self.assertEqual(len(manifest["devices"][0]["snapshots"]), 2)
        names = parsed["zip"].namelist()
        self.assertIn(backup.BUNDLE_MANIFEST, names)
        for snap in manifest["devices"][0]["snapshots"]:
            self.assertIn(snap["file"], names)

    def test_bundle_carries_no_credentials(self):
        devices = [dict(self.DEVICES[0], password_enc="enc:v1:secret",
                        secret_enc="enc:v1:other")]
        data = backup.export_bundle(devices, self._snaps())
        self.assertNotIn(b"password_enc", data)
        self.assertNotIn(b"enc:v1:", data)

    def test_export_includes_intent_when_given(self):
        data = backup.export_bundle(self.DEVICES, self._snaps(),
                                    {1: {"system": {"hostname": "X"}}})
        parsed = backup.read_bundle(data)
        self.assertTrue(parsed["manifest"]["devices"][0].get("intent_file"))

    def test_read_rejects_non_zip(self):
        with self.assertRaises(V.ValidationError):
            backup.read_bundle(b"not a zip file at all")


class TestBundleRoundTrip(unittest.TestCase):
    """درون‌ریزی واقعی با پایگاه داده موقت."""

    @classmethod
    def setUpClass(cls):
        db.init_db()
        db.execute(
            "INSERT INTO devices(name, host, port, username, created_at, updated_at) "
            "VALUES(?,?,?,?,?,?)", ("ImportTarget", "", 22, "", db.now(), db.now()))
        row = db.query_one("SELECT id FROM devices WHERE name='ImportTarget'")
        cls.device_id = row["id"]

    def test_import_skips_duplicates_and_detects_corruption(self):
        devices = [{"id": 99, "name": "src", "host": "", "site": "", "model": "",
                    "ios_version": ""}]
        snaps = {99: [{"id": 1, "raw_config": SAMPLE, "label": "L", "source": "backup",
                       "kind": "running", "pinned": 0, "note": "",
                       "created_at": 1700000000, "created_by": "u",
                       "checksum": backup.checksum(SAMPLE)}]}
        data = backup.export_bundle(devices, snaps)

        first = backup.import_bundle(data, self.device_id, "tester")
        self.assertEqual(first["imported"], 1)
        self.assertEqual(first["corrupted"], 0)

        # بار دوم باید تکراری تشخیص داده شود
        second = backup.import_bundle(data, self.device_id, "tester")
        self.assertEqual(second["imported"], 0)
        self.assertEqual(second["skipped"], 1)

    def test_corrupted_entry_is_rejected(self):
        devices = [{"id": 98, "name": "bad", "host": "", "site": "", "model": "",
                    "ios_version": ""}]
        snaps = {98: [{"id": 2, "raw_config": "hostname CORRUPT\n", "label": "",
                       "source": "backup", "kind": "running", "pinned": 0, "note": "",
                       "created_at": 1700000001, "created_by": "u",
                       "checksum": "0" * 64}]}
        data = backup.export_bundle(devices, snaps)
        result = backup.import_bundle(data, self.device_id, "tester")
        self.assertEqual(result["imported"], 0)
        self.assertEqual(result["corrupted"], 1)


class TestRetention(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        db.init_db()
        db.execute(
            "INSERT INTO devices(name, host, port, username, created_at, updated_at) "
            "VALUES(?,?,?,?,?,?)", ("RetentionDev", "", 22, "", db.now(), db.now()))
        cls.device_id = db.query_one(
            "SELECT id FROM devices WHERE name='RetentionDev'")["id"]

    def test_keeps_newest_and_never_deletes_pinned(self):
        db.execute("DELETE FROM snapshots WHERE device_id=?", (self.device_id,))
        for i in range(12):
            backup.store(self.device_id, f"hostname SW{i}\n", "backup", "t",
                         f"snap-{i}", "running", pinned=(i == 0))
        removed = backup.enforce_retention(self.device_id, 5)
        remaining = db.query(
            "SELECT label, pinned FROM snapshots WHERE device_id=? ORDER BY created_at",
            (self.device_id,))
        labels = [r["label"] for r in remaining]
        self.assertGreater(removed, 0)
        self.assertIn("snap-0", labels)          # سنجاق‌شده باقی می‌ماند
        self.assertIn("snap-11", labels)         # جدیدترین باقی می‌ماند
        self.assertEqual(sum(1 for r in remaining if not r["pinned"]), 5)

    def test_minimum_keep_is_enforced(self):
        db.execute("DELETE FROM snapshots WHERE device_id=?", (self.device_id,))
        for i in range(8):
            backup.store(self.device_id, f"hostname X{i}\n", "backup", "t", f"x{i}")
        backup.enforce_retention(self.device_id, 1)   # کمتر از حداقل ۵
        count = db.query_one("SELECT COUNT(*) c FROM snapshots WHERE device_id=?",
                             (self.device_id,))["c"]
        self.assertEqual(count, 5)


class TestStore(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        db.init_db()
        db.execute(
            "INSERT INTO devices(name, host, port, username, created_at, updated_at) "
            "VALUES(?,?,?,?,?,?)", ("StoreDev", "", 22, "", db.now(), db.now()))
        cls.device_id = db.query_one("SELECT id FROM devices WHERE name='StoreDev'")["id"]

    def test_store_records_metadata(self):
        snap_id, parsed = backup.store(self.device_id, SAMPLE, "backup", "admin",
                                       "برچسب", "startup", pinned=True, note="یادداشت")
        row = db.query_one("SELECT * FROM snapshots WHERE id=?", (snap_id,))
        self.assertEqual(row["kind"], "startup")
        self.assertEqual(row["pinned"], 1)
        self.assertEqual(row["note"], "یادداشت")
        self.assertEqual(row["checksum"], backup.checksum(SAMPLE))
        self.assertEqual(row["byte_size"], len(SAMPLE.encode("utf-8")))
        self.assertEqual(parsed["facts"]["hostname"], "SW-TEST")


if __name__ == "__main__":
    unittest.main()
