"""آزمون موتور مانیتورینگ هوشمند و هشدار (آلارم)."""
import json
import os
import tempfile
import unittest
from unittest.mock import MagicMock, patch

os.environ.setdefault("CSM_DATA_DIR", tempfile.mkdtemp(prefix="csm-alerts-"))

from app import alerts, db, telemetry


def make_device(name: str, host: str = "10.0.0.1", username: str = "n",
                password_enc: str = "") -> int:
    db.execute(
        "INSERT INTO devices(name, host, port, username, password_enc, created_at, "
        "updated_at) VALUES(?,?,?,?,?,?,?)",
        (name, host, 22, username, password_enc, db.now(), db.now()))
    return db.query_one("SELECT id FROM devices WHERE name=?", (name,))["id"]


def set_intent(device_id: int, ports: list, access_defaults: dict | None = None) -> None:
    payload = {"interfaces": {"list": ports,
                              "defaults": {"access": access_defaults or {}}}}
    db.execute("DELETE FROM intents WHERE device_id=?", (device_id,))
    db.execute("INSERT INTO intents(device_id, payload, updated_at) VALUES(?,?,?)",
              (device_id, json.dumps(payload), db.now()))


def set_link_state(device_id: int, interface: str, device_count: int,
                   state: str = "up") -> None:
    db.execute(
        "INSERT INTO link_state(device_id, interface, state, since, device_count, "
        "updated_at) VALUES(?,?,?,?,?,?)",
        (device_id, interface, state, db.now(), device_count, db.now()))


class AlertsTestCase(unittest.TestCase):
    """پایه مشترک: پاک‌سازی جداول مرتبط پیش از هر آزمون."""

    def setUp(self):
        db.init_db()
        for table in ("alerts", "alert_rules", "link_events", "link_state",
                      "scans", "snapshots", "changes", "restores", "intents",
                      "login_attempts", "port_security_state", "endpoints",
                      "device_health", "transceiver_state", "app_settings", "devices"):
            db.execute(f"DELETE FROM {table}")
        alerts.seed_defaults()


class TestRuleRegistry(unittest.TestCase):
    def test_all_rules_have_persian_metadata(self):
        for key, meta in alerts.RULES.items():
            with self.subTest(rule=key):
                self.assertTrue(meta.title)
                self.assertTrue(meta.description)
                self.assertIn(meta.severity, alerts.SEVERITY_FA)
                self.assertIn(meta.category, alerts.CATEGORY_FA)
                self.assertIn(meta.kind, ("state", "event", "external"))

    def test_link_flapping_is_configurable(self):
        meta = alerts.RULES["link_flapping"]
        self.assertIn("window_minutes", meta.params)
        self.assertIn("max_transitions", meta.params)


class TestSeedAndListRules(AlertsTestCase):
    def test_seed_creates_row_for_every_rule(self):
        rows = db.query("SELECT key FROM alert_rules")
        self.assertEqual({r["key"] for r in rows}, set(alerts.RULES))

    def test_seed_is_idempotent(self):
        before = db.query_one("SELECT COUNT(*) c FROM alert_rules")["c"]
        alerts.seed_defaults()
        after = db.query_one("SELECT COUNT(*) c FROM alert_rules")["c"]
        self.assertEqual(before, after)

    def test_list_rules_reports_enabled_by_default(self):
        items = alerts.list_rules()
        self.assertEqual(len(items), len(alerts.RULES))
        self.assertTrue(all(i["enabled"] for i in items))

    def test_update_rule_can_disable(self):
        alerts.update_rule("link_flapping", False, None, "tester")
        items = {i["key"]: i for i in alerts.list_rules()}
        self.assertFalse(items["link_flapping"]["enabled"])

    def test_update_rule_changes_threshold(self):
        alerts.update_rule("link_flapping", None, {"max_transitions": 20}, "tester")
        items = {i["key"]: i for i in alerts.list_rules()}
        self.assertEqual(items["link_flapping"]["params"]["max_transitions"], 20)

    def test_update_rule_rejects_out_of_range(self):
        with self.assertRaises(Exception):
            alerts.update_rule("low_security_score", None, {"threshold": 999}, "tester")

    def test_update_unknown_rule_rejected(self):
        with self.assertRaises(Exception):
            alerts.update_rule("not_a_real_rule", True, None, "tester")

    def test_disabled_rule_is_skipped_in_evaluation(self):
        dev_id = make_device("D1")
        db.execute("UPDATE devices SET risk_score=10 WHERE id=?", (dev_id,))
        alerts.update_rule("low_security_score", False, None, "tester")
        alerts.evaluate_all()
        self.assertEqual(
            db.query_one("SELECT COUNT(*) c FROM alerts WHERE rule_key='low_security_score'")["c"],
            0)


class TestLinkFlapping(AlertsTestCase):
    def test_fires_when_threshold_exceeded(self):
        dev_id = make_device("SW1")
        now = db.now()
        for i in range(8):
            db.execute(
                "INSERT INTO link_events(device_id, interface, state, ts) "
                "VALUES(?,?,?,?)", (dev_id, "GigabitEthernet1/0/1",
                                    "up" if i % 2 == 0 else "down", now - i * 60))
        findings = alerts.r_link_flapping({"window_minutes": 15, "max_transitions": 6})
        self.assertEqual(len(findings), 1)
        self.assertIn("GigabitEthernet1/0/1", findings[0].context["interface"])
        self.assertEqual(findings[0].context["count"], 8)

    def test_no_alert_below_threshold(self):
        dev_id = make_device("SW1")
        now = db.now()
        for i in range(3):
            db.execute(
                "INSERT INTO link_events(device_id, interface, state, ts) "
                "VALUES(?,?,?,?)", (dev_id, "Gi1/0/1", "up", now - i * 60))
        findings = alerts.r_link_flapping({"window_minutes": 15, "max_transitions": 6})
        self.assertEqual(findings, [])

    def test_old_events_outside_window_ignored(self):
        dev_id = make_device("SW1")
        old = db.now() - 3600
        for i in range(10):
            db.execute(
                "INSERT INTO link_events(device_id, interface, state, ts) "
                "VALUES(?,?,?,?)", (dev_id, "Gi1/0/1", "up", old - i))
        findings = alerts.r_link_flapping({"window_minutes": 15, "max_transitions": 6})
        self.assertEqual(findings, [])

    def test_auto_resolves_when_flapping_stops(self):
        dev_id = make_device("SW1")
        now = db.now()
        for i in range(8):
            db.execute(
                "INSERT INTO link_events(device_id, interface, state, ts) "
                "VALUES(?,?,?,?)", (dev_id, "Gi1/0/1", "up", now - i * 60))
        alerts.evaluate_all()
        active = db.query_one(
            "SELECT COUNT(*) c FROM alerts WHERE rule_key='link_flapping' AND status='active'")["c"]
        self.assertEqual(active, 1)

        # پاک‌کردن رویدادها یعنی دیگر پرشی در بازه وجود ندارد
        db.execute("DELETE FROM link_events WHERE device_id=?", (dev_id,))
        alerts.evaluate_all()
        row = db.query_one("SELECT status FROM alerts WHERE rule_key='link_flapping'")
        self.assertEqual(row["status"], "resolved")

    def test_custom_threshold_from_rule_params(self):
        dev_id = make_device("SW1")
        now = db.now()
        for i in range(3):
            db.execute(
                "INSERT INTO link_events(device_id, interface, state, ts) "
                "VALUES(?,?,?,?)", (dev_id, "Gi1/0/1", "up", now - i * 10))
        alerts.update_rule("link_flapping", None, {"max_transitions": 2}, "tester")
        alerts.evaluate_all()
        self.assertEqual(
            db.query_one("SELECT COUNT(*) c FROM alerts WHERE rule_key='link_flapping'")["c"], 1)


class TestPortErrDisabled(AlertsTestCase):
    def test_fires_for_errdisabled_port(self):
        dev_id = make_device("SW1")
        db.execute(
            "INSERT INTO link_state(device_id, interface, state, since, updated_at) "
            "VALUES(?,?,?,?,?)", (dev_id, "Gi1/0/5", "err-disabled", db.now(), db.now()))
        findings = alerts.r_port_errdisabled({})
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0].device_id, dev_id)

    def test_normal_port_does_not_fire(self):
        dev_id = make_device("SW1")
        db.execute(
            "INSERT INTO link_state(device_id, interface, state, since, updated_at) "
            "VALUES(?,?,?,?,?)", (dev_id, "Gi1/0/5", "up", db.now(), db.now()))
        self.assertEqual(alerts.r_port_errdisabled({}), [])


class TestDeviceUnreachable(AlertsTestCase):
    def test_fires_when_unreachable(self):
        dev_id = make_device("SW1")
        db.execute("UPDATE devices SET last_status='unreachable' WHERE id=?", (dev_id,))
        findings = alerts.r_device_unreachable({})
        self.assertEqual(len(findings), 1)

    def test_offline_device_without_host_ignored(self):
        make_device("Offline", host="")
        self.assertEqual(alerts.r_device_unreachable({}), [])

    def test_online_device_does_not_fire(self):
        dev_id = make_device("SW1")
        db.execute("UPDATE devices SET last_status='online' WHERE id=?", (dev_id,))
        self.assertEqual(alerts.r_device_unreachable({}), [])


class TestSecurityScore(AlertsTestCase):
    def test_low_score_fires(self):
        dev_id = make_device("SW1")
        db.execute("UPDATE devices SET risk_score=30 WHERE id=?", (dev_id,))
        findings = alerts.r_low_security_score({"threshold": 60})
        self.assertEqual(len(findings), 1)

    def test_high_score_does_not_fire(self):
        dev_id = make_device("SW1")
        db.execute("UPDATE devices SET risk_score=95 WHERE id=?", (dev_id,))
        self.assertEqual(alerts.r_low_security_score({"threshold": 60}), [])

    def test_unscanned_device_ignored(self):
        make_device("SW1")  # risk_score پیش‌فرض -1
        self.assertEqual(alerts.r_low_security_score({"threshold": 60}), [])

    def test_huawei_device_does_not_inherit_cisco_security_score_alert(self):
        dev_id = make_device("Huawei")
        db.execute("UPDATE devices SET device_type='huawei_vrp', risk_score=20 WHERE id=?",
                   (dev_id,))
        self.assertEqual(alerts.r_low_security_score({"threshold": 60}), [])

    def test_score_drop_detected(self):
        dev_id = make_device("SW1")
        db.execute("INSERT INTO scans(device_id, score, grade, created_at) VALUES(?,?,?,?)",
                   (dev_id, 90, "A", db.now() - 100))
        db.execute("INSERT INTO scans(device_id, score, grade, created_at) VALUES(?,?,?,?)",
                   (dev_id, 50, "D", db.now()))
        findings = alerts.r_security_score_drop({"min_drop": 15})
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0].context["drop"], 40)

    def test_small_drop_ignored(self):
        dev_id = make_device("SW1")
        db.execute("INSERT INTO scans(device_id, score, grade, created_at) VALUES(?,?,?,?)",
                   (dev_id, 90, "A", db.now() - 100))
        db.execute("INSERT INTO scans(device_id, score, grade, created_at) VALUES(?,?,?,?)",
                   (dev_id, 85, "B", db.now()))
        self.assertEqual(alerts.r_security_score_drop({"min_drop": 15}), [])

    def test_huawei_device_does_not_inherit_cisco_scan_drift_alerts(self):
        dev_id = make_device("Huawei")
        db.execute("UPDATE devices SET device_type='huawei_vrp' WHERE id=?", (dev_id,))
        db.execute("INSERT INTO scans(device_id, score, grade, created_at) VALUES(?,?,?,?)",
                   (dev_id, 90, "A", db.now() - 100))
        db.execute("INSERT INTO scans(device_id, score, grade, created_at) VALUES(?,?,?,?)",
                   (dev_id, 20, "F", db.now()))
        self.assertEqual(alerts.r_security_score_drop({"min_drop": 15}), [])

    def test_score_increase_ignored(self):
        dev_id = make_device("SW1")
        db.execute("INSERT INTO scans(device_id, score, grade, created_at) VALUES(?,?,?,?)",
                   (dev_id, 50, "D", db.now() - 100))
        db.execute("INSERT INTO scans(device_id, score, grade, created_at) VALUES(?,?,?,?)",
                   (dev_id, 95, "A", db.now()))
        self.assertEqual(alerts.r_security_score_drop({"min_drop": 15}), [])

    def test_event_not_refired_on_next_evaluation(self):
        """باگ احتمالی: اگر اسکن تازه‌ای انجام نشود، نباید دوباره هشدار بسازد."""
        dev_id = make_device("SW1")
        db.execute("INSERT INTO scans(device_id, score, grade, created_at) VALUES(?,?,?,?)",
                   (dev_id, 90, "A", db.now() - 100))
        db.execute("INSERT INTO scans(device_id, score, grade, created_at) VALUES(?,?,?,?)",
                   (dev_id, 50, "D", db.now()))
        alerts.evaluate_all()
        alerts.evaluate_all()
        count = db.query_one(
            "SELECT COUNT(*) c FROM alerts WHERE rule_key='security_score_drop'")["c"]
        self.assertEqual(count, 1)


class TestNewCriticalFinding(AlertsTestCase):
    def test_new_critical_rule_id_fires(self):
        dev_id = make_device("SW1")
        old_findings = '[{"rule_id":"ACC-001","severity":"high","title":"t","detail":"d"}]'
        new_findings = ('[{"rule_id":"ACC-001","severity":"high","title":"t","detail":"d"},'
                        '{"rule_id":"AUT-001","severity":"critical","title":"رمز نیست","detail":"جزئیات"}]')
        db.execute("INSERT INTO scans(device_id, score, grade, findings, created_at) "
                   "VALUES(?,?,?,?,?)", (dev_id, 80, "B", old_findings, db.now() - 100))
        db.execute("INSERT INTO scans(device_id, score, grade, findings, created_at) "
                   "VALUES(?,?,?,?,?)", (dev_id, 55, "D", new_findings, db.now()))
        findings = alerts.r_new_critical_finding({})
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0].context["rule_id"], "AUT-001")
        self.assertEqual(findings[0].severity, "critical")

    def test_huawei_device_does_not_inherit_cisco_critical_finding_alerts(self):
        dev_id = make_device("Huawei")
        db.execute("UPDATE devices SET device_type='huawei_vrp' WHERE id=?", (dev_id,))
        db.execute("INSERT INTO scans(device_id, score, grade, findings, created_at) "
                   "VALUES(?,?,?,?,?)", (dev_id, 90, "A", "[]", db.now() - 100))
        new = '[{"rule_id":"AUT-001","severity":"critical","title":"t","detail":"d"}]'
        db.execute("INSERT INTO scans(device_id, score, grade, findings, created_at) "
                   "VALUES(?,?,?,?,?)", (dev_id, 20, "F", new, db.now()))
        self.assertEqual(alerts.r_new_critical_finding({}), [])

    def test_repeated_finding_not_counted_as_new(self):
        dev_id = make_device("SW1")
        same = '[{"rule_id":"ACC-001","severity":"high","title":"t","detail":"d"}]'
        db.execute("INSERT INTO scans(device_id, score, grade, findings, created_at) "
                   "VALUES(?,?,?,?,?)", (dev_id, 80, "B", same, db.now() - 100))
        db.execute("INSERT INTO scans(device_id, score, grade, findings, created_at) "
                   "VALUES(?,?,?,?,?)", (dev_id, 80, "B", same, db.now()))
        self.assertEqual(alerts.r_new_critical_finding({}), [])

    def test_low_severity_new_finding_ignored(self):
        dev_id = make_device("SW1")
        old = '[]'
        new = '[{"rule_id":"HYG-001","severity":"low","title":"t","detail":"d"}]'
        db.execute("INSERT INTO scans(device_id, score, grade, findings, created_at) "
                   "VALUES(?,?,?,?,?)", (dev_id, 80, "B", old, db.now() - 100))
        db.execute("INSERT INTO scans(device_id, score, grade, findings, created_at) "
                   "VALUES(?,?,?,?,?)", (dev_id, 78, "B", new, db.now()))
        self.assertEqual(alerts.r_new_critical_finding({}), [])


class TestLoginBruteForce(AlertsTestCase):
    def test_fires_on_repeated_failures(self):
        now = db.now()
        for _ in range(6):
            db.execute("INSERT INTO login_attempts(username, ip, ok, ts) VALUES(?,?,?,?)",
                       ("admin", "203.0.113.5", 0, now))
        findings = alerts.r_login_brute_force({"window_minutes": 10, "max_failed": 5})
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0].context["ip"], "203.0.113.5")
        self.assertIsNone(findings[0].device_id)

    def test_successful_logins_not_counted(self):
        now = db.now()
        for _ in range(6):
            db.execute("INSERT INTO login_attempts(username, ip, ok, ts) VALUES(?,?,?,?)",
                       ("admin", "203.0.113.5", 1, now))
        self.assertEqual(alerts.r_login_brute_force({"window_minutes": 10, "max_failed": 5}), [])

    def test_below_threshold_ignored(self):
        now = db.now()
        for _ in range(2):
            db.execute("INSERT INTO login_attempts(username, ip, ok, ts) VALUES(?,?,?,?)",
                       ("admin", "203.0.113.5", 0, now))
        self.assertEqual(alerts.r_login_brute_force({"window_minutes": 10, "max_failed": 5}), [])


class TestBackupStale(AlertsTestCase):
    def test_fires_when_no_recent_backup(self):
        old_ts = db.now() - 10 * 86400
        db.execute("INSERT INTO devices(name, host, port, username, created_at, updated_at) "
                   "VALUES(?,?,?,?,?,?)", ("SW1", "10.0.0.1", 22, "n", old_ts, old_ts))
        findings = alerts.r_backup_stale({"max_age_days": 3})
        self.assertEqual(len(findings), 1)

    def test_recent_backup_prevents_alert(self):
        old_ts = db.now() - 10 * 86400
        db.execute("INSERT INTO devices(name, host, port, username, created_at, updated_at) "
                   "VALUES(?,?,?,?,?,?)", ("SW1", "10.0.0.1", 22, "n", old_ts, old_ts))
        dev_id = db.query_one("SELECT id FROM devices WHERE name='SW1'")["id"]
        db.execute("INSERT INTO snapshots(device_id, source, kind, raw_config, created_at) "
                   "VALUES(?,?,?,?,?)", (dev_id, "backup", "running", "x", db.now()))
        self.assertEqual(alerts.r_backup_stale({"max_age_days": 3}), [])

    def test_new_device_has_grace_period(self):
        make_device("Brand New")  # created_at = الان
        self.assertEqual(alerts.r_backup_stale({"max_age_days": 3}), [])

    def test_offline_device_ignored(self):
        old_ts = db.now() - 10 * 86400
        db.execute("INSERT INTO devices(name, host, port, username, created_at, updated_at) "
                   "VALUES(?,?,?,?,?,?)", ("Offline", "", 22, "", old_ts, old_ts))
        self.assertEqual(alerts.r_backup_stale({"max_age_days": 3}), [])


class TestConfigDrift(AlertsTestCase):
    def _two_snapshots(self, dev_id, cs1, cs2, source="ssh"):
        t1, t2 = db.now() - 200, db.now()
        db.execute("INSERT INTO snapshots(device_id, source, kind, raw_config, checksum, "
                   "created_at) VALUES(?,?,?,?,?,?)", (dev_id, source, "running", "a", cs1, t1))
        db.execute("INSERT INTO snapshots(device_id, source, kind, raw_config, checksum, "
                   "created_at) VALUES(?,?,?,?,?,?)", (dev_id, source, "running", "b", cs2, t2))
        return t1, t2

    def test_fires_when_checksum_changed_without_apply(self):
        dev_id = make_device("SW1")
        self._two_snapshots(dev_id, "aaa", "bbb")
        findings = alerts.r_config_drift({})
        self.assertEqual(len(findings), 1)

    def test_no_fire_when_checksums_match(self):
        dev_id = make_device("SW1")
        self._two_snapshots(dev_id, "aaa", "aaa")
        self.assertEqual(alerts.r_config_drift({}), [])

    def test_no_fire_when_change_was_applied_via_system(self):
        dev_id = make_device("SW1")
        t1, t2 = self._two_snapshots(dev_id, "aaa", "bbb")
        db.execute("INSERT INTO changes(device_id, commands, mode, status, created_at) "
                   "VALUES(?,?,?,?,?)", (dev_id, "x", "apply", "ok", (t1 + t2) // 2))
        self.assertEqual(alerts.r_config_drift({}), [])

    def test_no_fire_when_restored_via_system(self):
        dev_id = make_device("SW1")
        t1, t2 = self._two_snapshots(dev_id, "aaa", "bbb")
        db.execute("INSERT INTO restores(device_id, mode, status, created_at) "
                   "VALUES(?,?,?,?)", (dev_id, "merge", "ok", (t1 + t2) // 2))
        self.assertEqual(alerts.r_config_drift({}), [])

    def test_manual_paste_source_ignored(self):
        """پیکربندی دستی بارگذاری‌شده (paste/upload) معیار Drift نیست."""
        dev_id = make_device("SW1")
        self._two_snapshots(dev_id, "aaa", "bbb", source="paste")
        self.assertEqual(alerts.r_config_drift({}), [])


class TestPortSecurityViolation(AlertsTestCase):
    def test_fires_on_violation(self):
        dev_id = make_device("SW1")
        db.execute("INSERT INTO port_security_state(device_id, interface, max_mac, "
                   "current_mac, violations, action, updated_at) VALUES(?,?,?,?,?,?,?)",
                   (dev_id, "Gi1/0/3", 1, 2, 3, "restrict", db.now()))
        findings = alerts.r_port_security_violation({})
        self.assertEqual(len(findings), 1)

    def test_zero_violations_does_not_fire(self):
        dev_id = make_device("SW1")
        db.execute("INSERT INTO port_security_state(device_id, interface, max_mac, "
                   "current_mac, violations, action, updated_at) VALUES(?,?,?,?,?,?,?)",
                   (dev_id, "Gi1/0/3", 3, 1, 0, "restrict", db.now()))
        self.assertEqual(alerts.r_port_security_violation({}), [])


class TestTelemetryPortSecurityIngest(AlertsTestCase):
    SAMPLE = (
        "Secure Port  MaxSecureAddr  CurrentAddr  SecurityViolation  Security Action\n"
        "Gi1/0/3              1            2            5             Restrict\n")

    def test_ingest_populates_state_table(self):
        dev_id = make_device("SW1")
        count = telemetry._ingest_port_security(dev_id, self.SAMPLE)
        self.assertEqual(count, 1)
        row = db.query_one(
            "SELECT * FROM port_security_state WHERE device_id=? AND interface=?",
            (dev_id, "GigabitEthernet1/0/3"))
        self.assertIsNotNone(row)
        self.assertEqual(row["violations"], 5)

    def test_empty_output_does_not_wipe_previous_state(self):
        """اگر اجرای دستور شکست بخورد (خروجی خالی)، وضعیت قبلی نباید پاک شود."""
        dev_id = make_device("SW1")
        telemetry._ingest_port_security(dev_id, self.SAMPLE)
        telemetry._ingest_port_security(dev_id, "")
        row = db.query_one(
            "SELECT COUNT(*) c FROM port_security_state WHERE device_id=?", (dev_id,))
        self.assertEqual(row["c"], 1)

    def test_ingest_via_full_pipeline_feeds_alert_rule(self):
        dev_id = make_device("SW1")
        telemetry.ingest(dev_id, {"status": "", "port_security": self.SAMPLE})
        findings = alerts.r_port_security_violation({})
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0].device_id, dev_id)


class TestEvaluateAllAndReconciliation(AlertsTestCase):
    def test_full_cycle_fires_and_resolves(self):
        dev_id = make_device("SW1")
        db.execute("INSERT INTO link_state(device_id, interface, state, since, updated_at) "
                   "VALUES(?,?,?,?,?)", (dev_id, "Gi1/0/1", "err-disabled", db.now(), db.now()))
        result = alerts.evaluate_all()
        self.assertEqual(result["fired"], 1)
        self.assertEqual(result["errors"], [])

        active = alerts.list_alerts(status="active")
        self.assertEqual(len(active), 1)
        self.assertEqual(active[0]["rule_key"], "port_errdisabled")

        db.execute("UPDATE link_state SET state='up' WHERE device_id=?", (dev_id,))
        result2 = alerts.evaluate_all()
        self.assertEqual(result2["resolved"], 1)
        self.assertEqual(alerts.list_alerts(status="active"), [])

    def test_repeat_condition_does_not_duplicate_row(self):
        dev_id = make_device("SW1")
        db.execute("UPDATE devices SET risk_score=10 WHERE id=?", (dev_id,))
        alerts.evaluate_all()
        alerts.evaluate_all()
        alerts.evaluate_all()
        count = db.query_one(
            "SELECT COUNT(*) c FROM alerts WHERE rule_key='low_security_score'")["c"]
        self.assertEqual(count, 1)

    def test_one_broken_rule_does_not_block_others(self):
        """یک قاعده خراب نباید مانع اجرای بقیه قواعد شود."""
        dev_id = make_device("SW1")
        db.execute("UPDATE devices SET last_status='unreachable' WHERE id=?", (dev_id,))

        original = alerts.RULES["low_security_score"].fn

        def boom(_params):
            raise RuntimeError("خطای عمدی برای آزمون")

        alerts.RULES["low_security_score"].fn = boom
        try:
            result = alerts.evaluate_all()
        finally:
            alerts.RULES["low_security_score"].fn = original

        self.assertTrue(any("low_security_score" in e for e in result["errors"]))
        self.assertEqual(
            db.query_one(
                "SELECT COUNT(*) c FROM alerts WHERE rule_key='device_unreachable'")["c"], 1)

    def test_acknowledged_alert_is_not_recreated_but_keeps_status(self):
        dev_id = make_device("SW1")
        db.execute("UPDATE devices SET last_status='unreachable' WHERE id=?", (dev_id,))
        alerts.evaluate_all()
        alert = alerts.list_alerts()[0]
        alerts.acknowledge(alert["id"], "operator1")
        alerts.evaluate_all()  # شرط هنوز برقرار است
        row = db.query_one("SELECT status, acknowledged_by FROM alerts WHERE id=?",
                           (alert["id"],))
        self.assertEqual(row["status"], "acknowledged")
        self.assertEqual(row["acknowledged_by"], "operator1")
        self.assertEqual(
            db.query_one("SELECT COUNT(*) c FROM alerts WHERE rule_key='device_unreachable'")["c"], 1)

    def test_acknowledged_alert_auto_resolves_when_condition_clears(self):
        dev_id = make_device("SW1")
        db.execute("UPDATE devices SET last_status='unreachable' WHERE id=?", (dev_id,))
        alerts.evaluate_all()
        alert = alerts.list_alerts()[0]
        alerts.acknowledge(alert["id"], "operator1")
        db.execute("UPDATE devices SET last_status='online' WHERE id=?", (dev_id,))
        alerts.evaluate_all()
        row = db.query_one("SELECT status FROM alerts WHERE id=?", (alert["id"],))
        self.assertEqual(row["status"], "resolved")


class TestManualAcknowledgeResolve(AlertsTestCase):
    def test_acknowledge_then_resolve(self):
        dev_id = make_device("SW1")
        aid = db.execute(
            "INSERT INTO alerts(rule_key, device_id, severity, title, detail, context, "
            "fingerprint, status, repeat_count, created_at, updated_at) "
            "VALUES('x',?,'high','t','d','{}','fp','active',1,?,?)",
            (dev_id, db.now(), db.now()))
        alerts.acknowledge(aid, "bob")
        row = db.query_one("SELECT status, acknowledged_by FROM alerts WHERE id=?", (aid,))
        self.assertEqual(row["status"], "acknowledged")
        self.assertEqual(row["acknowledged_by"], "bob")

        alerts.resolve(aid, "bob")
        row = db.query_one("SELECT status, resolved_at FROM alerts WHERE id=?", (aid,))
        self.assertEqual(row["status"], "resolved")
        self.assertIsNotNone(row["resolved_at"])

    def test_resolve_keeps_original_acknowledger(self):
        dev_id = make_device("SW1")
        aid = db.execute(
            "INSERT INTO alerts(rule_key, device_id, severity, title, detail, context, "
            "fingerprint, status, repeat_count, created_at, updated_at) "
            "VALUES('x',?,'high','t','d','{}','fp','active',1,?,?)",
            (dev_id, db.now(), db.now()))
        alerts.acknowledge(aid, "alice")
        alerts.resolve(aid, "someone-else")
        row = db.query_one("SELECT acknowledged_by FROM alerts WHERE id=?", (aid,))
        self.assertEqual(row["acknowledged_by"], "alice")


class TestRecordEventExternal(AlertsTestCase):
    def test_backup_failed_records_once_per_fingerprint(self):
        dev_id = make_device("SW1")
        first = alerts.record_event("backup_failed", dev_id, "fp1", "t", "d")
        second = alerts.record_event("backup_failed", dev_id, "fp1", "t", "d")
        self.assertIsNotNone(first)
        self.assertIsNone(second)
        count = db.query_one("SELECT COUNT(*) c FROM alerts WHERE rule_key='backup_failed'")["c"]
        self.assertEqual(count, 1)

    def test_disabled_external_rule_is_not_recorded(self):
        dev_id = make_device("SW1")
        alerts.update_rule("backup_failed", False, None, "tester")
        result = alerts.record_event("backup_failed", dev_id, "fp2", "t", "d")
        self.assertIsNone(result)

    def test_unknown_rule_key_returns_none(self):
        self.assertIsNone(alerts.record_event("no_such_rule", None, "fp", "t", "d"))


class TestSummaryAndListing(AlertsTestCase):
    def test_stale_cisco_security_alerts_for_huawei_are_hidden(self):
        dev_id = make_device("Huawei")
        db.execute("UPDATE devices SET device_type='huawei_vrp' WHERE id=?", (dev_id,))
        now = db.now()
        for key, severity, status in (
                ("low_security_score", "medium", "active"),
                ("security_score_drop", "high", "acknowledged"),
                ("device_unreachable", "high", "active")):
            db.execute(
                "INSERT INTO alerts(rule_key, device_id, severity, title, detail, context, "
                "fingerprint, status, repeat_count, created_at, updated_at) "
                "VALUES(?,?,?,?,?,?,?, ?,1,?,?)",
                (key, dev_id, severity, key, "detail", "{}", f"fp-{key}",
                 status, now, now))
        visible = alerts.list_alerts()
        self.assertEqual([item["rule_key"] for item in visible], ["device_unreachable"])
        summary = alerts.summary()
        self.assertEqual(summary["active"], 1)
        self.assertEqual(summary["acknowledged"], 0)
        self.assertEqual(summary["counts"]["medium"], 0)
        self.assertEqual(summary["counts"]["high"], 1)

    def test_huawei_does_not_receive_stale_cisco_port_security_findings(self):
        dev_id = make_device("Huawei")
        db.execute("UPDATE devices SET device_type='huawei_vrp' WHERE id=?", (dev_id,))
        db.execute(
            "INSERT INTO port_security_state(device_id, interface, max_mac, current_mac, "
            "violations, action, updated_at) VALUES(?,?,?,?,?,?,?)",
            (dev_id, "GigabitEthernet0/0/1", 1, 2, 1, "restrict", db.now()))
        self.assertEqual(alerts.r_port_security_violation({}), [])

    def test_summary_counts_by_severity(self):
        dev_id = make_device("SW1")
        now = db.now()
        for sev in ("critical", "high", "high", "low"):
            db.execute(
                "INSERT INTO alerts(rule_key, device_id, severity, title, detail, context, "
                "fingerprint, status, repeat_count, created_at, updated_at) "
                "VALUES('x',?,?,'t','d','{}',?,'active',1,?,?)",
                (dev_id, sev, f"fp-{sev}-{now}-{id(sev)}", now, now))
        s = alerts.summary()
        self.assertEqual(s["counts"]["critical"], 1)
        self.assertEqual(s["counts"]["high"], 2)
        self.assertEqual(s["active"], 4)

    def test_resolved_alerts_excluded_from_active_summary(self):
        dev_id = make_device("SW1")
        aid = db.execute(
            "INSERT INTO alerts(rule_key, device_id, severity, title, detail, context, "
            "fingerprint, status, repeat_count, created_at, updated_at) "
            "VALUES('x',?,'high','t','d','{}','fp','active',1,?,?)",
            (dev_id, db.now(), db.now()))
        alerts.resolve(aid, "t")
        self.assertEqual(alerts.summary()["active"], 0)

    def test_list_alerts_filters_by_status_and_severity(self):
        dev_id = make_device("SW1")
        now = db.now()
        db.execute("INSERT INTO alerts(rule_key, device_id, severity, title, detail, "
                   "context, fingerprint, status, repeat_count, created_at, updated_at) "
                   "VALUES('x',?,'critical','a','d','{}','fp1','active',1,?,?)",
                   (dev_id, now, now))
        db.execute("INSERT INTO alerts(rule_key, device_id, severity, title, detail, "
                   "context, fingerprint, status, repeat_count, created_at, updated_at) "
                   "VALUES('x',?,'low','b','d','{}','fp2','resolved',1,?,?)",
                   (dev_id, now, now))
        self.assertEqual(len(alerts.list_alerts(status="active")), 1)
        self.assertEqual(len(alerts.list_alerts(severity="low")), 1)
        self.assertEqual(len(alerts.list_alerts(device_id=dev_id)), 2)

    def test_list_alerts_includes_device_name_and_category(self):
        dev_id = make_device("نمایشگاه")
        now = db.now()
        db.execute("INSERT INTO alerts(rule_key, device_id, severity, title, detail, "
                   "context, fingerprint, status, repeat_count, created_at, updated_at) "
                   "VALUES('port_errdisabled',?,'high','a','d','{}','fp1','active',1,?,?)",
                   (dev_id, now, now))
        item = alerts.list_alerts()[0]
        self.assertEqual(item["device_name"], "نمایشگاه")
        self.assertEqual(item["category_fa"], "سلامت لینک")


class TestPortDeviceFanout(AlertsTestCase):
    def test_fires_when_count_exceeds_port_ps_maximum(self):
        dev_id = make_device("SW1")
        set_intent(dev_id, [{"name": "Gi1/0/9", "role": "access-user", "ps_maximum": 2}])
        set_link_state(dev_id, "Gi1/0/9", device_count=5)
        findings = alerts.r_port_device_fanout({})
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0].context["count"], 5)
        self.assertEqual(findings[0].context["max_allowed"], 2)

    def test_no_fire_when_count_within_threshold(self):
        dev_id = make_device("SW1")
        set_intent(dev_id, [{"name": "Gi1/0/9", "role": "access-user", "ps_maximum": 5}])
        set_link_state(dev_id, "Gi1/0/9", device_count=3)
        self.assertEqual(alerts.r_port_device_fanout({}), [])

    def test_falls_back_to_access_defaults_ps_maximum(self):
        dev_id = make_device("SW1")
        set_intent(dev_id, [{"name": "Gi1/0/9", "role": "access-user"}],
                  access_defaults={"ps_maximum": 2})
        set_link_state(dev_id, "Gi1/0/9", device_count=4)
        findings = alerts.r_port_device_fanout({})
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0].context["max_allowed"], 2)

    def test_falls_back_to_hardcoded_default_of_three(self):
        dev_id = make_device("SW1")
        set_intent(dev_id, [{"name": "Gi1/0/9", "role": "access-user"}])
        set_link_state(dev_id, "Gi1/0/9", device_count=4)
        findings = alerts.r_port_device_fanout({})
        self.assertEqual(findings[0].context["max_allowed"], 3)

    def test_exempt_roles_never_fire(self):
        dev_id = make_device("SW1")
        for i, role in enumerate(sorted(alerts.FANOUT_EXEMPT_ROLES)):
            iface = f"Gi1/0/{i}"
            set_intent(dev_id, [{"name": iface, "role": role, "ps_maximum": 1}])
            set_link_state(dev_id, iface, device_count=50)
            self.assertEqual(alerts.r_port_device_fanout({}), [],
                             f"role={role} باید مستثنی باشد")
            db.execute("DELETE FROM link_state WHERE device_id=?", (dev_id,))

    def test_port_down_is_ignored(self):
        dev_id = make_device("SW1")
        set_intent(dev_id, [{"name": "Gi1/0/9", "role": "access-user", "ps_maximum": 1}])
        set_link_state(dev_id, "Gi1/0/9", device_count=10, state="down")
        self.assertEqual(alerts.r_port_device_fanout({}), [])

    def test_port_not_in_intent_is_skipped(self):
        dev_id = make_device("SW1")
        set_intent(dev_id, [{"name": "Gi1/0/1", "role": "access-user", "ps_maximum": 1}])
        set_link_state(dev_id, "Gi1/0/9", device_count=10)
        self.assertEqual(alerts.r_port_device_fanout({}), [])

    def test_auto_resolves_when_count_drops(self):
        dev_id = make_device("SW1")
        set_intent(dev_id, [{"name": "Gi1/0/9", "role": "access-user", "ps_maximum": 1}])
        set_link_state(dev_id, "Gi1/0/9", device_count=5)
        alerts.evaluate_all()
        self.assertEqual(db.query_one(
            "SELECT COUNT(*) c FROM alerts WHERE rule_key='port_device_fanout' "
            "AND status='active'")["c"], 1)
        db.execute("UPDATE link_state SET device_count=1 WHERE device_id=?", (dev_id,))
        alerts.evaluate_all()
        row = db.query_one("SELECT status FROM alerts WHERE rule_key='port_device_fanout'")
        self.assertEqual(row["status"], "resolved")


class TestPortDeviceFanoutAutoDisable(AlertsTestCase):
    def _mock_session(self):
        session = MagicMock()
        session.apply.return_value = {"output": "shutdown applied"}
        ctx = MagicMock()
        ctx.__enter__.return_value = session
        ctx.__exit__.return_value = False
        return ctx, session

    def test_auto_disable_issues_shutdown_and_logs_change(self):
        dev_id = make_device("SW1", password_enc="enc-pw")
        set_intent(dev_id, [{"name": "Gi1/0/9", "role": "access-user", "ps_maximum": 1}])
        set_link_state(dev_id, "Gi1/0/9", device_count=5)
        alerts.update_rule("port_device_fanout", None, {"auto_disable": True}, "tester")

        ctx, session = self._mock_session()
        with patch.object(alerts.dev, "SwitchSession", return_value=ctx) as mock_cls, \
                patch.object(alerts, "decrypt", return_value="secret"):
            alerts.evaluate_all()

        mock_cls.assert_called_once()
        session.apply.assert_called_once()
        applied_commands = session.apply.call_args[0][0]
        self.assertIn("interface GigabitEthernet1/0/9", applied_commands)
        self.assertIn(" shutdown", applied_commands)

        change = db.query_one("SELECT * FROM changes WHERE device_id=?", (dev_id,))
        self.assertIsNotNone(change)
        self.assertEqual(change["mode"], "apply")
        self.assertEqual(change["status"], "ok")

        alert = db.query_one("SELECT * FROM alerts WHERE rule_key='port_device_fanout'")
        self.assertIn("غیرفعال", alert["detail"])

    def test_auto_disable_is_refused_for_huawei(self):
        dev_id = make_device("SW-HUAWEI", password_enc="enc-pw")
        db.execute("UPDATE devices SET device_type='huawei_vrp' WHERE id=?", (dev_id,))
        set_intent(dev_id, [{"name": "GigabitEthernet0/0/1", "role": "access-user",
                             "ps_maximum": 1}])
        set_link_state(dev_id, "GigabitEthernet0/0/1", device_count=5)
        alerts.update_rule("port_device_fanout", None, {"auto_disable": True}, "tester")

        with patch.object(alerts.dev, "SwitchSession") as mock_cls:
            alerts.evaluate_all()
        mock_cls.assert_not_called()
        self.assertEqual(db.query_one("SELECT COUNT(*) c FROM changes")["c"], 0)
        alert = db.query_one("SELECT * FROM alerts WHERE rule_key='port_device_fanout'")
        self.assertIn("Huawei VRP", alert["detail"])

    def test_auto_disable_off_by_default_does_not_touch_device(self):
        dev_id = make_device("SW1", password_enc="enc-pw")
        set_intent(dev_id, [{"name": "Gi1/0/9", "role": "access-user", "ps_maximum": 1}])
        set_link_state(dev_id, "Gi1/0/9", device_count=5)

        with patch.object(alerts.dev, "SwitchSession") as mock_cls:
            alerts.evaluate_all()
        mock_cls.assert_not_called()

    def test_auto_disable_skipped_without_credentials(self):
        dev_id = make_device("SW1", password_enc="")
        set_intent(dev_id, [{"name": "Gi1/0/9", "role": "access-user", "ps_maximum": 1}])
        set_link_state(dev_id, "Gi1/0/9", device_count=5)
        alerts.update_rule("port_device_fanout", None, {"auto_disable": True}, "tester")

        with patch.object(alerts.dev, "SwitchSession") as mock_cls:
            alerts.evaluate_all()
        mock_cls.assert_not_called()
        alert = db.query_one("SELECT * FROM alerts WHERE rule_key='port_device_fanout'")
        self.assertIn("اعتبارنامه", alert["detail"])

    def test_auto_disable_not_repeated_on_next_evaluation(self):
        """نباید هر دو دقیقه دوباره فرمان shutdown ارسال شود."""
        dev_id = make_device("SW1", password_enc="enc-pw")
        set_intent(dev_id, [{"name": "Gi1/0/9", "role": "access-user", "ps_maximum": 1}])
        set_link_state(dev_id, "Gi1/0/9", device_count=5)
        alerts.update_rule("port_device_fanout", None, {"auto_disable": True}, "tester")

        ctx, session = self._mock_session()
        with patch.object(alerts.dev, "SwitchSession", return_value=ctx), \
                patch.object(alerts, "decrypt", return_value="secret"):
            alerts.evaluate_all()
            alerts.evaluate_all()
        session.apply.assert_called_once()

    def test_device_error_during_shutdown_is_recorded_in_detail(self):
        dev_id = make_device("SW1", password_enc="enc-pw")
        set_intent(dev_id, [{"name": "Gi1/0/9", "role": "access-user", "ps_maximum": 1}])
        set_link_state(dev_id, "Gi1/0/9", device_count=5)
        alerts.update_rule("port_device_fanout", None, {"auto_disable": True}, "tester")

        from app import device as dev_module
        with patch.object(alerts.dev, "SwitchSession",
                          side_effect=dev_module.DeviceError("اتصال ناموفق")), \
                patch.object(alerts, "decrypt", return_value="secret"):
            result = alerts.evaluate_all()

        self.assertEqual(result["errors"], [])
        alert = db.query_one("SELECT * FROM alerts WHERE rule_key='port_device_fanout'")
        self.assertIn("اتصال ناموفق", alert["detail"])


def set_endpoint(device_id: int, interface: str, mac: str, last_seen: int) -> None:
    db.execute(
        "INSERT INTO endpoints(device_id, interface, mac, source, first_seen, last_seen) "
        "VALUES(?,?,?,?,?,?)", (device_id, interface, mac, "mac-table", last_seen, last_seen))


def set_health(device_id: int, cpu_5m: int = 10, mem_used_pct: int = 10,
              temp_celsius: int | None = 25, ts: int | None = None) -> None:
    db.execute(
        "INSERT INTO device_health(device_id, cpu_5s, cpu_1m, cpu_5m, mem_used_pct, "
        "temp_celsius, ts) VALUES(?,?,?,?,?,?,?)",
        (device_id, cpu_5m, cpu_5m, cpu_5m, mem_used_pct, temp_celsius, ts or db.now()))


def set_transceiver(device_id: int, interface: str, temp_c: float | None = 30.0,
                    rx_dbm: float | None = -5.0) -> None:
    db.execute(
        "INSERT INTO transceiver_state(device_id, interface, present, temp_c, voltage, "
        "current_ma, tx_dbm, rx_dbm, updated_at) VALUES(?,?,1,?,?,?,?,?,?)",
        (device_id, interface, temp_c, 3.3, 10.0, -3.0, rx_dbm, db.now()))


class TestUplinkDown(AlertsTestCase):
    def test_fires_when_uplink_port_down(self):
        dev_id = make_device("SW1")
        set_intent(dev_id, [{"name": "Gi1/0/1", "role": "uplink"}])
        set_link_state(dev_id, "Gi1/0/1", device_count=0, state="down")
        findings = alerts.r_uplink_down({})
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0].device_id, dev_id)

    def test_trunk_role_also_covered(self):
        dev_id = make_device("SW1")
        set_intent(dev_id, [{"name": "Gi1/0/2", "role": "trunk"}])
        set_link_state(dev_id, "Gi1/0/2", device_count=0, state="down")
        findings = alerts.r_uplink_down({})
        self.assertEqual(len(findings), 1)

    def test_up_uplink_does_not_fire(self):
        dev_id = make_device("SW1")
        set_intent(dev_id, [{"name": "Gi1/0/1", "role": "uplink"}])
        set_link_state(dev_id, "Gi1/0/1", device_count=0, state="up")
        self.assertEqual(alerts.r_uplink_down({}), [])

    def test_non_uplink_down_port_ignored(self):
        dev_id = make_device("SW1")
        set_intent(dev_id, [{"name": "Gi1/0/9", "role": "access-user"}])
        set_link_state(dev_id, "Gi1/0/9", device_count=0, state="down")
        self.assertEqual(alerts.r_uplink_down({}), [])

    def test_auto_resolves_when_uplink_recovers(self):
        dev_id = make_device("SW1")
        set_intent(dev_id, [{"name": "Gi1/0/1", "role": "uplink"}])
        set_link_state(dev_id, "Gi1/0/1", device_count=0, state="down")
        alerts.evaluate_all()
        self.assertEqual(db.query_one(
            "SELECT COUNT(*) c FROM alerts WHERE rule_key='uplink_down' "
            "AND status='active'")["c"], 1)
        db.execute("UPDATE link_state SET state='up' WHERE device_id=?", (dev_id,))
        alerts.evaluate_all()
        row = db.query_one("SELECT status FROM alerts WHERE rule_key='uplink_down'")
        self.assertEqual(row["status"], "resolved")


class TestMacFlappingLoop(AlertsTestCase):
    def test_fires_when_mac_seen_on_two_access_ports(self):
        dev_id = make_device("SW1")
        set_intent(dev_id, [{"name": "Gi1/0/1", "role": "access-user"},
                            {"name": "Gi1/0/2", "role": "access-user"}])
        now = db.now()
        set_endpoint(dev_id, "Gi1/0/1", "aaaa.bbbb.cccc", now)
        set_endpoint(dev_id, "Gi1/0/2", "aaaa.bbbb.cccc", now)
        findings = alerts.r_mac_flapping_loop({"window_minutes": 10})
        self.assertEqual(len(findings), 1)
        self.assertEqual(set(findings[0].context["interfaces"]), {"Gi1/0/1", "Gi1/0/2"})

    def test_single_interface_does_not_fire(self):
        dev_id = make_device("SW1")
        set_intent(dev_id, [{"name": "Gi1/0/1", "role": "access-user"}])
        set_endpoint(dev_id, "Gi1/0/1", "aaaa.bbbb.cccc", db.now())
        self.assertEqual(alerts.r_mac_flapping_loop({"window_minutes": 10}), [])

    def test_exempt_role_does_not_fire(self):
        dev_id = make_device("SW1")
        set_intent(dev_id, [{"name": "Gi1/0/1", "role": "trunk"},
                            {"name": "Gi1/0/2", "role": "uplink"}])
        now = db.now()
        set_endpoint(dev_id, "Gi1/0/1", "aaaa.bbbb.cccc", now)
        set_endpoint(dev_id, "Gi1/0/2", "aaaa.bbbb.cccc", now)
        self.assertEqual(alerts.r_mac_flapping_loop({"window_minutes": 10}), [])

    def test_mixed_exempt_and_access_needs_two_suspicious_ports(self):
        dev_id = make_device("SW1")
        set_intent(dev_id, [{"name": "Gi1/0/1", "role": "trunk"},
                            {"name": "Gi1/0/2", "role": "access-user"}])
        now = db.now()
        set_endpoint(dev_id, "Gi1/0/1", "aaaa.bbbb.cccc", now)
        set_endpoint(dev_id, "Gi1/0/2", "aaaa.bbbb.cccc", now)
        self.assertEqual(alerts.r_mac_flapping_loop({"window_minutes": 10}), [])

    def test_old_endpoint_outside_window_ignored(self):
        dev_id = make_device("SW1")
        set_intent(dev_id, [{"name": "Gi1/0/1", "role": "access-user"},
                            {"name": "Gi1/0/2", "role": "access-user"}])
        now = db.now()
        set_endpoint(dev_id, "Gi1/0/1", "aaaa.bbbb.cccc", now - 3600)
        set_endpoint(dev_id, "Gi1/0/2", "aaaa.bbbb.cccc", now)
        self.assertEqual(alerts.r_mac_flapping_loop({"window_minutes": 10}), [])


class TestHardwareHealthAlerts(AlertsTestCase):
    def test_high_cpu_fires_above_threshold(self):
        dev_id = make_device("SW1")
        set_health(dev_id, cpu_5m=95)
        findings = alerts.r_high_cpu({"threshold_pct": 85})
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0].context["cpu_5m"], 95)

    def test_high_cpu_below_threshold_does_not_fire(self):
        dev_id = make_device("SW1")
        set_health(dev_id, cpu_5m=40)
        self.assertEqual(alerts.r_high_cpu({"threshold_pct": 85}), [])

    def test_high_cpu_uses_latest_sample(self):
        dev_id = make_device("SW1")
        set_health(dev_id, cpu_5m=95, ts=db.now() - 100)
        set_health(dev_id, cpu_5m=10, ts=db.now())
        self.assertEqual(alerts.r_high_cpu({"threshold_pct": 85}), [])

    def test_no_health_data_does_not_fire(self):
        make_device("SW1")
        self.assertEqual(alerts.r_high_cpu({"threshold_pct": 85}), [])

    def test_high_memory_fires_above_threshold(self):
        dev_id = make_device("SW1")
        set_health(dev_id, mem_used_pct=96)
        findings = alerts.r_high_memory({"threshold_pct": 90})
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0].device_id, dev_id)

    def test_high_memory_below_threshold_does_not_fire(self):
        dev_id = make_device("SW1")
        set_health(dev_id, mem_used_pct=50)
        self.assertEqual(alerts.r_high_memory({"threshold_pct": 90}), [])

    def test_high_temperature_fires_above_threshold(self):
        dev_id = make_device("SW1")
        set_health(dev_id, temp_celsius=80)
        findings = alerts.r_high_temperature({"threshold_c": 70})
        self.assertEqual(len(findings), 1)

    def test_high_temperature_missing_sensor_does_not_fire(self):
        dev_id = make_device("SW1")
        set_health(dev_id, temp_celsius=None)
        self.assertEqual(alerts.r_high_temperature({"threshold_c": 70}), [])

    def test_high_cpu_auto_resolves_on_next_sample(self):
        dev_id = make_device("SW1")
        set_health(dev_id, cpu_5m=95)
        alerts.evaluate_all()
        self.assertEqual(db.query_one(
            "SELECT COUNT(*) c FROM alerts WHERE rule_key='high_cpu' "
            "AND status='active'")["c"], 1)
        set_health(dev_id, cpu_5m=10)
        alerts.evaluate_all()
        row = db.query_one("SELECT status FROM alerts WHERE rule_key='high_cpu'")
        self.assertEqual(row["status"], "resolved")


class TestSfpAlerts(AlertsTestCase):
    def test_low_rx_power_fires(self):
        dev_id = make_device("SW1")
        set_transceiver(dev_id, "Gi1/0/1", rx_dbm=-20.0)
        findings = alerts.r_sfp_rx_power_low({"threshold_dbm": -15})
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0].device_id, dev_id)

    def test_healthy_rx_power_does_not_fire(self):
        dev_id = make_device("SW1")
        set_transceiver(dev_id, "Gi1/0/1", rx_dbm=-5.0)
        self.assertEqual(alerts.r_sfp_rx_power_low({"threshold_dbm": -15}), [])

    def test_missing_rx_power_does_not_fire(self):
        dev_id = make_device("SW1")
        set_transceiver(dev_id, "Gi1/0/1", rx_dbm=None)
        self.assertEqual(alerts.r_sfp_rx_power_low({"threshold_dbm": -15}), [])

    def test_overheating_fires(self):
        dev_id = make_device("SW1")
        set_transceiver(dev_id, "Gi1/0/1", temp_c=85.0)
        findings = alerts.r_sfp_overheating({"threshold_c": 70})
        self.assertEqual(len(findings), 1)

    def test_normal_temp_does_not_fire(self):
        dev_id = make_device("SW1")
        set_transceiver(dev_id, "Gi1/0/1", temp_c=30.0)
        self.assertEqual(alerts.r_sfp_overheating({"threshold_c": 70}), [])


class TestIosVersionMismatch(AlertsTestCase):
    def test_no_reference_set_means_no_findings(self):
        dev_id = make_device("SW1")
        db.execute("UPDATE devices SET ios_version='15.2(7)E3' WHERE id=?", (dev_id,))
        self.assertEqual(alerts.r_ios_version_mismatch({}), [])

    def test_mismatched_version_fires(self):
        dev_id = make_device("SW1")
        db.execute("UPDATE devices SET ios_version='15.2(7)E3' WHERE id=?", (dev_id,))
        db.set_setting("ios_reference_version", "17.9.4a")
        findings = alerts.r_ios_version_mismatch({})
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0].device_id, dev_id)

    def test_matching_version_does_not_fire(self):
        dev_id = make_device("SW1")
        db.execute("UPDATE devices SET ios_version='17.9.4a' WHERE id=?", (dev_id,))
        db.set_setting("ios_reference_version", "17.9.4a")
        self.assertEqual(alerts.r_ios_version_mismatch({}), [])

    def test_device_without_version_ignored(self):
        dev_id = make_device("SW1")
        db.execute("UPDATE devices SET ios_version='' WHERE id=?", (dev_id,))
        db.set_setting("ios_reference_version", "17.9.4a")
        self.assertEqual(alerts.r_ios_version_mismatch({}), [])


if __name__ == "__main__":
    unittest.main()
