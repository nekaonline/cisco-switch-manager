"""آزمون سرتاسری چرخه پشتیبان‌گیری و بازگردانی روی یک سوئیچ شبیه‌سازی‌شده.

این آزمون بدون نیاز به سخت‌افزار واقعی، ترتیب دقیق عملیات روی دستگاه را بررسی
می‌کند: پشتیبان پیش از تغییر، زمان‌بندی reload ایمن، ارسال دستورها، لغو reload،
ذخیره در startup-config و ثبت نسخه پس از بازگردانی.
"""
import os
import tempfile
import unittest
from unittest import mock

os.environ.setdefault("CSM_DATA_DIR", tempfile.mkdtemp(prefix="csm-restore-"))

from app import backup, db  # noqa: E402
from app import device as dev  # noqa: E402

OLD_CONFIG = """!
hostname SW-OLD
!
vlan 10
 name USERS-OLD
!
interface GigabitEthernet1/0/1
 description OLD-DESC
 switchport mode access
 switchport access vlan 10
!
line vty 0 15
 transport input ssh
!
end
"""

CURRENT_CONFIG = """!
hostname SW-NEW
!
vlan 10
 name USERS-NEW
vlan 20
 name ADDED-LATER
!
interface GigabitEthernet1/0/1
 description NEW-DESC
 switchport mode access
 switchport access vlan 20
!
line vty 0 15
 transport input ssh
!
end
"""


class FakeConn:
    """جایگزین اتصال Netmiko که فقط دستورها را ثبت می‌کند."""

    def __init__(self, running: str):
        self.running = running
        self.calls: list[tuple[str, str]] = []
        self.saved = False

    # --- رابط موردنیاز SwitchSession
    def check_enable_mode(self):
        return True

    def enable(self):
        self.calls.append(("enable", ""))

    def find_prompt(self):
        return "SW#"

    def disconnect(self):
        self.calls.append(("disconnect", ""))

    def send_command(self, command, read_timeout=60):
        self.calls.append(("show", command))
        if "running-config" in command:
            return self.running
        if "startup-config" in command:
            return self.running
        if command.startswith("show version"):
            return "Cisco IOS Software, Version 16.12.05b\ncisco C9300-24T\n"
        return ""

    def send_command_timing(self, command, read_timeout=30):
        self.calls.append(("timing", command.strip()))
        if command.strip().startswith("reload in"):
            return "Proceed with reload? [confirm]"
        return ""

    def send_config_set(self, commands, read_timeout=240, cmd_verify=False):
        self.calls.append(("config_set", f"{len(commands)} commands"))
        self.applied = list(commands)
        # شبیه‌سازی: پیکربندی جاری با دستورهای ارسالی جایگزین می‌شود
        self.running = OLD_CONFIG
        return "configure terminal\n" + "\n".join(commands[:3]) + "\n...\nSW(config)#end"

    def save_config(self):
        self.saved = True
        self.calls.append(("save", "write memory"))
        return "Building configuration...\n[OK]"


class FakeSession(dev.SwitchSession):
    """نشست واقعی با اتصال ساختگی.

    تمام منطق واقعی SwitchSession (ترتیب apply، reload ایمن، ذخیره) حفظ می‌شود؛
    فقط لایه SSH جایگزین شده است.
    """

    def __init__(self, conn: FakeConn, device: dict):
        self.device = device
        self.params = {}
        self.conn = conn

    def __enter__(self):
        return self

    def __exit__(self, exc_type, exc, tb):
        return False


class RestoreFlowTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        db.init_db()
        db.execute(
            "INSERT INTO devices(name, host, port, username, created_at, updated_at) "
            "VALUES(?,?,?,?,?,?)",
            ("FlowDev", "10.0.0.1", 22, "netadmin", db.now(), db.now()))
        cls.device = dict(db.query_one("SELECT * FROM devices WHERE name='FlowDev'"))

    def setUp(self):
        db.execute("DELETE FROM snapshots WHERE device_id=?", (self.device["id"],))
        db.execute("DELETE FROM restores WHERE device_id=?", (self.device["id"],))
        self.conn = FakeConn(CURRENT_CONFIG)

    def _session(self):
        return FakeSession(self.conn, self.device)

    # ------------------------------------------------------------ پشتیبان
    def test_backup_stores_running_and_startup(self):
        with mock.patch.object(dev, "SwitchSession", return_value=self._session()):
            result = backup.take_backup(self.device, "pw", "", "tester",
                                        "پشتیبان آزمایشی", include_startup=True)
        kinds = {s["kind"] for s in result["snapshots"]}
        self.assertEqual(kinds, {"running", "startup"})
        rows = db.query("SELECT kind, checksum, pinned FROM snapshots WHERE device_id=?",
                        (self.device["id"],))
        self.assertEqual(len(rows), 2)
        for row in rows:
            self.assertEqual(len(row["checksum"]), 64)

    def test_backup_refuses_empty_config(self):
        self.conn.running = "   "
        with mock.patch.object(dev, "SwitchSession", return_value=self._session()):
            with self.assertRaises(dev.DeviceError):
                backup.take_backup(self.device, "pw", "", "tester")

    # ---------------------------------------------------------- بازگردانی
    def _stored_old_snapshot(self):
        snap_id, _ = backup.store(self.device["id"], OLD_CONFIG, "backup",
                                  "tester", "نسخه قدیمی", "running")
        return dict(db.query_one("SELECT * FROM snapshots WHERE id=?", (snap_id,)))

    def test_restore_executes_steps_in_safe_order(self):
        snapshot = self._stored_old_snapshot()
        with mock.patch.object(dev, "SwitchSession", return_value=self._session()):
            result = backup.restore(self.device, "pw", "", snapshot, "tester",
                                    mode="merge", safety_reload=5, save=True)
        self.assertTrue(result["ok"])

        kinds = [c[0] for c in self.conn.calls]
        cmds = [c[1] for c in self.conn.calls]

        # ۱) پیکربندی فعلی پیش از هر تغییر خوانده شده است
        self.assertIn("show running-config", cmds)
        first_show = cmds.index("show running-config")
        # ۲) reload ایمن پیش از ارسال دستورها تنظیم شده
        reload_in = next(i for i, c in enumerate(cmds) if c.startswith("reload in 5"))
        apply_at = kinds.index("config_set")
        self.assertLess(first_show, reload_in)
        self.assertLess(reload_in, apply_at)
        # ۳) لغو reload پس از اعمال و پیش از ذخیره
        cancel = cmds.index("reload cancel")
        save_at = kinds.index("save")
        self.assertLess(apply_at, cancel)
        self.assertLess(cancel, save_at, "ذخیره باید پس از لغو reload انجام شود")
        self.assertTrue(self.conn.saved)

    def test_restore_creates_pinned_rollback_snapshot(self):
        snapshot = self._stored_old_snapshot()
        with mock.patch.object(dev, "SwitchSession", return_value=self._session()):
            result = backup.restore(self.device, "pw", "", snapshot, "tester")
        rollback = dict(db.query_one("SELECT * FROM snapshots WHERE id=?",
                                     (result["rollback_snapshot_id"],)))
        self.assertEqual(rollback["source"], "pre-restore")
        self.assertEqual(rollback["pinned"], 1, "نسخه بازگشت باید سنجاق شود")
        self.assertIn("SW-NEW", rollback["raw_config"],
                      "نسخه بازگشت باید پیکربندی پیش از بازگردانی باشد")

    def test_restore_records_history(self):
        snapshot = self._stored_old_snapshot()
        with mock.patch.object(dev, "SwitchSession", return_value=self._session()):
            backup.restore(self.device, "pw", "", snapshot, "tester", mode="merge")
        row = db.query_one("SELECT * FROM restores WHERE device_id=? "
                           "ORDER BY id DESC LIMIT 1", (self.device["id"],))
        self.assertEqual(row["status"], "ok")
        self.assertEqual(row["mode"], "merge")
        self.assertGreater(row["commands"], 0)
        self.assertEqual(row["snapshot_id"], snapshot["id"])

    def test_restore_sends_old_config_commands(self):
        snapshot = self._stored_old_snapshot()
        with mock.patch.object(dev, "SwitchSession", return_value=self._session()):
            backup.restore(self.device, "pw", "", snapshot, "tester")
        applied = getattr(self.conn, "applied", [])
        self.assertIn("hostname SW-OLD", applied)
        self.assertIn(" name USERS-OLD", applied)
        self.assertIn(" description OLD-DESC", applied)
        self.assertNotIn("end", applied)
        self.assertFalse([c for c in applied if c.strip().startswith("!")])

    def test_restore_blocks_tampered_snapshot(self):
        snapshot = self._stored_old_snapshot()
        db.execute("UPDATE snapshots SET raw_config=? WHERE id=?",
                   (OLD_CONFIG + "\nerase startup-config\n", snapshot["id"]))
        tampered = dict(db.query_one("SELECT * FROM snapshots WHERE id=?",
                                     (snapshot["id"],)))
        with mock.patch.object(dev, "SwitchSession", return_value=self._session()):
            with self.assertRaises(dev.DeviceError) as ctx:
                backup.restore(self.device, "pw", "", tampered, "tester")
        self.assertIn("اثرانگشت", str(ctx.exception))
        self.assertNotIn("config_set", [c[0] for c in self.conn.calls])

    def test_safety_reload_answers_each_prompt_once(self):
        """پاسخ به پرسش تأیید IOS نباید تکرار شود."""
        snapshot = self._stored_old_snapshot()
        with mock.patch.object(dev, "SwitchSession", return_value=self._session()):
            backup.restore(self.device, "pw", "", snapshot, "tester", safety_reload=5)
        timing = [c[1] for c in self.conn.calls if c[0] == "timing"]
        # ترتیب مورد انتظار: reload in 5 → یک پاسخ تأیید → reload cancel
        self.assertEqual(timing[0], "reload in 5")
        self.assertEqual(timing[-1], "reload cancel")
        self.assertEqual(len(timing), 3, f"دستورهای اضافی ارسال شد: {timing}")

    def test_restore_without_safety_net_skips_reload(self):
        snapshot = self._stored_old_snapshot()
        with mock.patch.object(dev, "SwitchSession", return_value=self._session()):
            backup.restore(self.device, "pw", "", snapshot, "tester", safety_reload=0)
        cmds = [c[1] for c in self.conn.calls]
        self.assertFalse([c for c in cmds if c.startswith("reload")])

    def test_merge_mode_does_not_remove_later_additions(self):
        """هشدار مهم کاربر: حالت ادغام، پیکربندی اضافه‌شده بعدی را پاک نمی‌کند."""
        snapshot = self._stored_old_snapshot()
        with mock.patch.object(dev, "SwitchSession", return_value=self._session()):
            backup.restore(self.device, "pw", "", snapshot, "tester", mode="merge")
        applied = getattr(self.conn, "applied", [])
        # VLAN 20 در نسخه قدیمی نبوده، پس هیچ دستور "no vlan 20" تولید نمی‌شود
        self.assertFalse([c for c in applied if c.startswith("no vlan")],
                         "حالت ادغام دستور حذف تولید نمی‌کند")


if __name__ == "__main__":
    unittest.main()
