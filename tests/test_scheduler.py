"""آزمون زمان‌بند پایش خودکار تله‌متری و پاک‌سازی سابقه."""
import os
import tempfile
import unittest
from unittest.mock import patch

os.environ.setdefault("CSM_DATA_DIR", tempfile.mkdtemp(prefix="csm-sched-"))

from app import db, scheduler
from app import device as dev_module


def make_device(name: str, host: str = "", username: str = "n",
                password_enc: str = "", device_type: str = "cisco_ios") -> int:
    db.execute(
        "INSERT INTO devices(name, host, port, username, password_enc, device_type, "
        "created_at, updated_at) VALUES(?,?,?,?,?,?,?,?)",
        (name, host, 22, username, password_enc, device_type, db.now(), db.now()))
    return db.query_one("SELECT id FROM devices WHERE name=?", (name,))["id"]


class SchedulerTestCase(unittest.TestCase):
    def setUp(self):
        db.init_db()
        db.execute("DELETE FROM devices")
        db.execute("DELETE FROM app_settings WHERE key LIKE 'telemetry_auto%' "
                   "OR key = 'retention_cleanup_last_run' OR key = 'link_history_days'")


class TestTelemetryStatus(SchedulerTestCase):
    def test_disabled_by_default(self):
        status = scheduler.telemetry_status()
        self.assertFalse(status["enabled"])
        self.assertEqual(status["next_run"], 0)

    def test_enabled_reports_interval_and_next_run(self):
        db.set_setting("telemetry_auto_enabled", True)
        db.set_setting("telemetry_auto_interval_minutes", 20)
        status = scheduler.telemetry_status()
        self.assertTrue(status["enabled"])
        self.assertEqual(status["interval_minutes"], 20)
        self.assertGreater(status["next_run"], 0)

    def test_interval_cannot_go_below_minimum(self):
        db.set_setting("telemetry_auto_interval_minutes", 1)
        status = scheduler.telemetry_status()
        self.assertEqual(status["interval_minutes"], scheduler.TELEMETRY_MIN_INTERVAL_MINUTES)


class TestRunTelemetryOnce(SchedulerTestCase):
    def test_skips_devices_without_credentials(self):
        make_device("NoCreds")
        result = scheduler.run_telemetry_once()
        self.assertEqual(result["skipped"], 1)
        self.assertEqual(result["ok"], 0)

    def test_successful_collection_counts_as_ok(self):
        make_device("Reachable", host="10.88.1.1", password_enc="enc")
        with patch("app.scheduler.telemetry.collect", return_value={"ports": 1}) as m, \
                patch("app.scheduler.decrypt", return_value="secret"):
            result = scheduler.run_telemetry_once()
        m.assert_called_once()
        self.assertEqual(result["ok"], 1)
        self.assertEqual(result["failed"], 0)

    def test_limited_collection_is_reported_separately_from_full_success(self):
        make_device("Huawei partial", host="10.88.1.5", password_enc="enc",
                    device_type="huawei_vrp")
        limited = {"ports": 4, "not_collected_operations": ["cpu", "memory"],
                   "failed_operations": []}
        with (patch("app.scheduler.telemetry.collect", return_value=limited),
              patch("app.scheduler.decrypt", return_value="secret")):
            result = scheduler.run_telemetry_once()
        self.assertEqual(result["ok"], 1)
        self.assertEqual(result["limited"], 1)
        self.assertTrue(any("محدود" in detail for detail in result["details"]))

    def test_unknown_platform_is_skipped_without_cisco_telemetry(self):
        make_device("Unknown telemetry", host="10.88.1.10", password_enc="enc",
                    device_type="future_vendor")
        with patch("app.scheduler.telemetry.collect") as collect:
            result = scheduler.run_telemetry_once()
        collect.assert_not_called()
        self.assertEqual(result["skipped"], 1)
        self.assertEqual(result["failed"], 0)

    def test_device_error_counts_as_failed_but_does_not_stop_others(self):
        make_device("Bad", host="10.88.1.2", password_enc="enc")
        make_device("Good", host="10.88.1.3", password_enc="enc")

        def side_effect(device, *_a, **_kw):
            if device["name"] == "Bad":
                raise dev_module.DeviceError("اتصال ناموفق")
            return {"ports": 1}

        with patch("app.scheduler.telemetry.collect", side_effect=side_effect), \
                patch("app.scheduler.decrypt", return_value="secret"):
            result = scheduler.run_telemetry_once()
        self.assertEqual(result["ok"], 1)
        self.assertEqual(result["failed"], 1)
        self.assertTrue(any("Bad" in d for d in result["details"]))

    def test_updates_last_run_and_result_settings(self):
        make_device("X", host="10.88.1.4", password_enc="enc")
        with patch("app.scheduler.telemetry.collect", return_value={}), \
                patch("app.scheduler.decrypt", return_value="secret"):
            scheduler.run_telemetry_once()
        self.assertGreater(int(db.get_setting("telemetry_auto_last_run", 0)), 0)
        self.assertIn("موفق", db.get_setting("telemetry_auto_last_result", ""))


class TestScheduledBackup(SchedulerTestCase):
    def test_huawei_backup_does_not_run_cisco_audit_or_assign_a_score(self):
        device_id = make_device("Huawei backup", host="10.88.1.9", password_enc="enc",
                                device_type="huawei_vrp")
        db.execute("UPDATE devices SET risk_score=73 WHERE id=?", (device_id,))
        backup_result = {"snapshots": [{"id": 1}], "parsed": {"facts": {}}}
        with (patch("app.scheduler.backup.take_backup", return_value=backup_result),
              patch("app.scheduler.backup.enforce_retention"),
              patch("app.scheduler.decrypt", return_value="secret"),
              patch("app.scheduler.audit_engine.run_scan") as scan):
            result = scheduler.run_once("test")
        scan.assert_not_called()
        self.assertEqual(result["ok"], 1)
        self.assertEqual(result["limited"], 1)
        row = db.query_one("SELECT risk_score FROM devices WHERE id=?", (device_id,))
        self.assertEqual(row["risk_score"], -1)

    def test_cisco_row_with_huawei_facts_never_receives_cisco_score(self):
        device_id = make_device("Mismatched config", host="10.88.1.12", password_enc="enc",
                                device_type="cisco_ios")
        db.execute("UPDATE devices SET risk_score=73 WHERE id=?", (device_id,))
        backup_result = {"snapshots": [{"id": 1}],
                         "parsed": {"facts": {"vendor": "huawei"}}}
        with (patch("app.scheduler.backup.take_backup", return_value=backup_result),
              patch("app.scheduler.backup.enforce_retention"),
              patch("app.scheduler.decrypt", return_value="secret"),
              patch("app.scheduler.audit_engine.run_scan") as scan):
            result = scheduler.run_once("test")
        scan.assert_not_called()
        self.assertEqual(result["ok"], 1)
        self.assertEqual(result["limited"], 1)
        row = db.query_one("SELECT risk_score FROM devices WHERE id=?", (device_id,))
        self.assertEqual(row["risk_score"], -1)

    def test_unknown_platform_is_skipped_without_backup_or_cisco_scan(self):
        device_id = make_device("Unknown backup", host="10.88.1.11", password_enc="enc",
                                device_type="future_vendor")
        db.execute("UPDATE devices SET risk_score=27 WHERE id=?", (device_id,))
        with (patch("app.scheduler.backup.take_backup") as take_backup,
              patch("app.scheduler.audit_engine.run_scan") as scan):
            result = scheduler.run_once("test")
        take_backup.assert_not_called()
        scan.assert_not_called()
        self.assertEqual(result["skipped"], 1)
        self.assertEqual(result["failed"], 0)
        row = db.query_one("SELECT risk_score FROM devices WHERE id=?", (device_id,))
        self.assertEqual(row["risk_score"], 27)


class TestRetentionCleanup(SchedulerTestCase):
    def test_cleanup_calls_prune_with_configured_days(self):
        db.set_setting("link_history_days", 10)
        with patch("app.scheduler.telemetry.prune", return_value=0) as p1, \
                patch("app.scheduler.telemetry.prune_traffic", return_value=0) as p2, \
                patch("app.scheduler.telemetry.prune_health", return_value=0) as p3:
            scheduler._run_retention_cleanup()
        p1.assert_called_once_with(10)
        p2.assert_called_once_with(10)
        p3.assert_called_once_with(10)

    def test_traffic_and_health_retention_capped_at_30_days(self):
        db.set_setting("link_history_days", 365)
        with patch("app.scheduler.telemetry.prune", return_value=0), \
                patch("app.scheduler.telemetry.prune_traffic", return_value=0) as p2, \
                patch("app.scheduler.telemetry.prune_health", return_value=0) as p3:
            scheduler._run_retention_cleanup()
        p2.assert_called_once_with(30)
        p3.assert_called_once_with(30)

    def test_updates_last_run_setting(self):
        with patch("app.scheduler.telemetry.prune", return_value=0), \
                patch("app.scheduler.telemetry.prune_traffic", return_value=0), \
                patch("app.scheduler.telemetry.prune_health", return_value=0):
            scheduler._run_retention_cleanup()
        self.assertGreater(int(db.get_setting("retention_cleanup_last_run", 0)), 0)


if __name__ == "__main__":
    unittest.main()
