"""آزمون‌های رگرسیون امنیتی و پایداری API.

پوشش ایرادات اصلاح‌شده:
  • پوشاندن رمز برای نقش بیننده در خروجی/گزارش/بسته پشتیبان
  • دانلود نسخه پیکربندی با هدر ASCII (بدون خطای ۵۰۰)
  • معنای قفل ورود (مدت واقعی، عدم تمدید با تلاش در حین قفل)
  • سقف حجم بدنه JSON
  • خنثی‌سازی تزریق فرمول در خروجی CSV
  • اعتماد مشروط به X-Forwarded-For
  • اعتبارسنجی کلیدهای ویرایش گروهی و شناسه‌های diff
  • الزام CSRF برای خروج
"""
import io
import json
import os
import tempfile
import unittest
import zipfile
from unittest import mock

os.environ.setdefault("CSM_DATA_DIR", tempfile.mkdtemp(prefix="csm-sec-"))

from fastapi.testclient import TestClient
from starlette.requests import Request

from app import auth, backup, db, history, platforms, reports
from app import main as main_module
from app.main import app

ADMIN_USER = "secadmin"
ADMIN_PASS = "S3cure!Admin2024"
VIEWER_USER = "secviewer"
VIEWER_PASS = "S3cure!Viewer2024"
SECRET = "Str0ng!Enable2024"
RADIUS_KEY = "RadiusKey2024"
RAW_CONFIG = "hostname SW-SEC-TEST\nend\n"

INTENT_PATCH = {
    "system": {
        "hostname": "SW-SEC-TEST",
        "enable_secret": SECRET,
        "users": [{"username": "netadmin", "privilege": 15,
                   "secret": "L0cal!Admin2024", "algorithm": "sha256"}],
    },
    "aaa": {"enabled": True, "radius_servers": [
        {"name": "ISE-01", "ip": "10.99.0.20", "auth_port": 1812,
         "acct_port": 1813, "key": RADIUS_KEY}]},
    "security": {"snmp": {"enabled": True, "version": "v3", "v3_user": "snmpmon",
                          "auth_key": "SnmpAuth2024", "priv_key": "SnmpPriv2024",
                          "allowed_sources": ["10.99.0.0/24"]}},
}


class ApiSecurityCase(unittest.TestCase):
    """پایهٔ مشترک: یک نشست آزمایشی، کاربران و دستگاه تست."""

    client: TestClient

    @classmethod
    def setUpClass(cls):
        cls._cm = TestClient(app)
        cls.client = cls._cm.__enter__()  # lifespan: init_db + seed + scheduler
        for username in (ADMIN_USER, VIEWER_USER):
            db.execute(
                "DELETE FROM sessions WHERE user_id IN "
                "(SELECT id FROM users WHERE username=?)", (username,))
            db.execute("DELETE FROM users WHERE username=?", (username,))
            db.execute("DELETE FROM login_attempts WHERE username=?", (username,))
        auth.create_user(ADMIN_USER, ADMIN_PASS, "مدیر تست", "admin")
        auth.create_user(VIEWER_USER, VIEWER_PASS, "بیننده تست", "viewer")

        admin_csrf = cls._login(ADMIN_USER, ADMIN_PASS)
        r = cls.client.post(
            "/api/devices",
            json={"name": "دستگاه تست امنیت", "host": "10.99.0.7",
                  "username": "netadmin", "password": "DevicePass123",
                  "site": "تست"},
            headers={"X-CSRF-Token": admin_csrf})
        assert r.status_code == 200, r.text
        cls.device_id = r.json()["id"]
        r = cls.client.put(
            f"/api/devices/{cls.device_id}/intent",
            json={"patch": INTENT_PATCH},
            headers={"X-CSRF-Token": admin_csrf})
        assert r.status_code == 200, r.text
        cls.snapshot_id = db.execute(
            "INSERT INTO snapshots(device_id, label, source, kind, raw_config, "
            "parsed, checksum, byte_size, pinned, note, created_at, created_by) "
            "VALUES(?,?,?,?,?,?,?,?,0,?,?,?)",
            (cls.device_id, "نسخه تست", "upload", "running", RAW_CONFIG,
             "{}", "testsum", len(RAW_CONFIG), "", db.now(), ADMIN_USER))

    @classmethod
    def tearDownClass(cls):
        try:
            db.execute("DELETE FROM intents WHERE device_id=?", (cls.device_id,))
            db.execute("DELETE FROM snapshots WHERE device_id=?", (cls.device_id,))
            db.execute("DELETE FROM changes WHERE device_id=?", (cls.device_id,))
            db.execute("DELETE FROM scans WHERE device_id=?", (cls.device_id,))
            db.execute("DELETE FROM devices WHERE id=?", (cls.device_id,))
        finally:
            for username in (ADMIN_USER, VIEWER_USER):
                db.execute(
                    "DELETE FROM sessions WHERE user_id IN "
                    "(SELECT id FROM users WHERE username=?)", (username,))
                db.execute("DELETE FROM users WHERE username=?", (username,))
                db.execute("DELETE FROM login_attempts WHERE username=?",
                           (username,))
            cls._cm.__exit__(None, None, None)

    @classmethod
    def _login(cls, username: str, password: str) -> str:
        r = cls.client.post("/api/login",
                            json={"username": username, "password": password})
        assert r.status_code == 200, r.text
        return r.json()["user"]["csrf"]

    def _admin_csrf(self) -> str:
        return self._login(ADMIN_USER, ADMIN_PASS)


# ============================================== پوشاندن رمز برای بیننده
class TestViewerSecretMasking(ApiSecurityCase):
    def test_intent_is_masked_for_viewer(self):
        self._login(VIEWER_USER, VIEWER_PASS)
        r = self.client.get(f"/api/devices/{self.device_id}/intent")
        self.assertEqual(r.status_code, 200)
        self.assertEqual(r.json()["intent"]["system"]["enable_secret"],
                         history.MASK_PLACEHOLDER)

    def test_export_config_has_no_real_secret_for_viewer(self):
        self._login(VIEWER_USER, VIEWER_PASS)
        r = self.client.get(f"/api/devices/{self.device_id}/export")
        self.assertEqual(r.status_code, 200)
        self.assertNotIn(SECRET, r.text)
        self.assertNotIn(RADIUS_KEY, r.text)
        self.assertIn(history.MASK_PLACEHOLDER, r.text)

    def test_report_json_has_no_real_secret_for_viewer(self):
        self._login(VIEWER_USER, VIEWER_PASS)
        r = self.client.get(
            f"/api/devices/{self.device_id}/report/security?format=json")
        self.assertEqual(r.status_code, 200)
        self.assertNotIn(SECRET, r.text)
        self.assertNotIn(RADIUS_KEY, r.text)

    def test_backup_zip_has_no_real_secret_for_viewer(self):
        self._login(VIEWER_USER, VIEWER_PASS)
        r = self.client.get(f"/api/devices/{self.device_id}/backup/export")
        self.assertEqual(r.status_code, 200)
        z = zipfile.ZipFile(io.BytesIO(r.content))
        blob = b"".join(z.read(n) for n in z.namelist())
        self.assertNotIn(SECRET.encode(), blob)
        self.assertNotIn(RADIUS_KEY.encode(), blob)

    def test_admin_export_still_contains_secret(self):
        """کارایی حفظ شود: مدیر/اپراتور همچنان رمز واقعی می‌بیند."""
        self._admin_csrf()
        r = self.client.get(f"/api/devices/{self.device_id}/export")
        self.assertEqual(r.status_code, 200)
        self.assertIn(SECRET, r.text)
        self.assertIn(RADIUS_KEY, r.text)


# ================================================= دانلود نسخه پیکربندی
class TestSnapshotDownload(ApiSecurityCase):
    def test_download_returns_200_with_ascii_filename(self):
        self._admin_csrf()
        r = self.client.get(f"/api/snapshots/{self.snapshot_id}/download")
        self.assertEqual(r.status_code, 200)
        self.assertEqual(r.text, RAW_CONFIG)
        cd = r.headers.get("content-disposition", "")
        self.assertTrue(cd, "هدر Content-Disposition نباید خالی باشد")
        self.assertTrue(cd.isascii(),
                        f"نام فایل باید ASCII باشد تا هدر latin-1 نشکند: {cd!r}")
        self.assertIn(".cfg", cd)

    def test_download_missing_snapshot_is_404(self):
        self._admin_csrf()
        r = self.client.get("/api/snapshots/999999/download")
        self.assertEqual(r.status_code, 404)


# ========================================== پیش‌نمایش تبدیل بین‌فروشنده‌ای
class TestCrossVendorConversion(ApiSecurityCase):
    IOS_CONFIG = """hostname SW-CROSS
vlan 10
 name USERS
!
interface GigabitEthernet1/0/1
 switchport mode access
 switchport access vlan 10
!
end
"""
    VRP_CONFIG = """sysname SW-VRP
#
vlan batch 10
#
interface GE0/0/1
 port link-type access
 port default vlan 10
#
return
"""

    def _snapshot(self, raw):
        sid, _ = backup.store(self.device_id, raw, "upload", ADMIN_USER, "cross-vendor")
        self.addCleanup(db.execute, "DELETE FROM snapshots WHERE id=?", (sid,))
        return sid

    def test_conversion_preview_is_operator_only_and_never_applyable(self):
        sid = self._snapshot(self.IOS_CONFIG)
        csrf = self._admin_csrf()
        r = self.client.post(
            f"/api/snapshots/{sid}/convert",
            json={"target_device_type": "huawei_vrp",
                  "interface_map": {"Gi1/0/1": "GigabitEthernet0/0/1"}},
            headers={"X-CSRF-Token": csrf})
        self.assertEqual(r.status_code, 200, r.text)
        payload = r.json()
        self.assertEqual(payload["source_vendor"], "cisco")
        self.assertEqual(payload["target_vendor"], "huawei")
        self.assertFalse(payload["safe_to_apply"])
        self.assertIn("interface GigabitEthernet0/0/1", payload["config"])

    def test_raw_restore_preview_blocks_cross_vendor_snapshot(self):
        sid = self._snapshot(self.VRP_CONFIG)
        csrf = self._admin_csrf()
        r = self.client.post(f"/api/snapshots/{sid}/restore/preview", json={},
                             headers={"X-CSRF-Token": csrf})
        self.assertEqual(r.status_code, 400)
        self.assertIn("بین Cisco و Huawei", r.json()["detail"])

    def test_viewer_cannot_request_conversion(self):
        sid = self._snapshot(self.IOS_CONFIG)
        csrf = self._login(VIEWER_USER, VIEWER_PASS)
        r = self.client.post(
            f"/api/snapshots/{sid}/convert",
            json={"target_device_type": "huawei_vrp", "interface_map": {}},
            headers={"X-CSRF-Token": csrf})
        self.assertEqual(r.status_code, 403)

    def test_huawei_paste_and_upload_cannot_overwrite_cisco_intent(self):
        csrf = self._admin_csrf()
        before = db.query_one("SELECT COUNT(*) AS n FROM snapshots WHERE device_id=?",
                              (self.device_id,))["n"]
        r = self.client.post(
            f"/api/devices/{self.device_id}/import", json={"config": self.VRP_CONFIG},
            headers={"X-CSRF-Token": csrf})
        self.assertEqual(r.status_code, 400, r.text)
        self.assertIn("بین Cisco و Huawei", r.json()["detail"])
        r = self.client.post(
            f"/api/devices/{self.device_id}/upload",
            files={"file": ("huawei.cfg", self.VRP_CONFIG)},
            headers={"X-CSRF-Token": csrf})
        self.assertEqual(r.status_code, 400, r.text)
        after = db.query_one("SELECT COUNT(*) AS n FROM snapshots WHERE device_id=?",
                             (self.device_id,))["n"]
        self.assertEqual(after, before)

    def test_record_scan_rejects_huawei_facts_on_a_cisco_device(self):
        previous_score = db.query_one(
            "SELECT risk_score FROM devices WHERE id=?", (self.device_id,))["risk_score"]
        before = db.query_one("SELECT COUNT(*) AS n FROM scans WHERE device_id=?",
                              (self.device_id,))["n"]
        try:
            with mock.patch.object(main_module.audit_engine, "run_scan") as run_scan:
                scan_id, result = main_module.record_scan(
                    self.device_id, None, {"vendor": "huawei"}, ADMIN_USER)
            self.assertIsNone(scan_id)
            self.assertFalse(result["supported"])
            self.assertIsNone(result["score"])
            run_scan.assert_not_called()
            self.assertEqual(db.query_one(
                "SELECT COUNT(*) AS n FROM scans WHERE device_id=?", (self.device_id,))["n"],
                before)
            self.assertEqual(db.query_one(
                "SELECT risk_score FROM devices WHERE id=?", (self.device_id,))["risk_score"],
                -1)
        finally:
            db.execute("UPDATE devices SET risk_score=? WHERE id=?",
                       (previous_score, self.device_id))

    def test_legacy_huawei_scan_is_not_exposed_as_cisco_findings_or_remediation(self):
        snapshot_id = self._snapshot(self.VRP_CONFIG)
        scan_id = db.execute(
            "INSERT INTO scans(device_id, snapshot_id, score, grade, counts, findings, "
            "created_at, created_by) VALUES(?,?,0,'F','{\"critical\":1}',?,?,?)",
            (self.device_id, snapshot_id,
             '[{"rule_id":"legacy","title":"legacy Huawei finding"}]',
             db.now(), ADMIN_USER))
        self.addCleanup(db.execute, "DELETE FROM scans WHERE id=?", (scan_id,))
        csrf = self._admin_csrf()
        detail = self.client.get(f"/api/scans/{scan_id}")
        self.assertEqual(detail.status_code, 409, detail.text)
        remediation = self.client.post(
            f"/api/scans/{scan_id}/remediation", json={},
            headers={"X-CSRF-Token": csrf})
        self.assertEqual(remediation.status_code, 409, remediation.text)
        report = self.client.get(f"/api/devices/{self.device_id}/report/security")
        self.assertEqual(report.status_code, 409, report.text)
        saved_scores = db.rows_to_list(db.query("SELECT id, risk_score FROM devices"))
        try:
            db.execute("UPDATE devices SET risk_score=-1")
            db.execute("UPDATE devices SET risk_score=0 WHERE id=?", (self.device_id,))
            dashboard = self.client.get("/api/dashboard")
            self.assertEqual(dashboard.status_code, 200, dashboard.text)
            self.assertIsNone(dashboard.json()["avg_score"])
        finally:
            for saved in saved_scores:
                db.execute("UPDATE devices SET risk_score=? WHERE id=?",
                           (saved["risk_score"], saved["id"]))

    def test_delta_apply_rejects_a_legacy_cross_vendor_base_before_connection(self):
        self._snapshot(self.VRP_CONFIG)
        csrf = self._admin_csrf()
        before = db.query_one("SELECT COUNT(*) AS n FROM changes WHERE device_id=?",
                              (self.device_id,))["n"]
        with mock.patch.object(main_module.dev, "SwitchSession") as session:
            response = self.client.post(
                f"/api/devices/{self.device_id}/apply",
                json={"confirm": True, "mode": "delta"},
                headers={"X-CSRF-Token": csrf})
        self.assertEqual(response.status_code, 400, response.text)
        self.assertIn("نسخهٔ مبنا Cisco نیست", response.json()["detail"])
        session.assert_not_called()
        after = db.query_one("SELECT COUNT(*) AS n FROM changes WHERE device_id=?",
                             (self.device_id,))["n"]
        self.assertEqual(after, before)

    def test_latest_scan_rejects_a_legacy_cross_vendor_snapshot(self):
        self._snapshot(self.VRP_CONFIG)
        csrf = self._admin_csrf()
        before = db.query_one("SELECT COUNT(*) AS n FROM scans WHERE device_id=?",
                              (self.device_id,))["n"]
        response = self.client.post(
            f"/api/devices/{self.device_id}/scan", json={"source": "latest"},
            headers={"X-CSRF-Token": csrf})
        self.assertEqual(response.status_code, 400, response.text)
        self.assertIn("بین Cisco و Huawei", response.json()["detail"])
        after = db.query_one("SELECT COUNT(*) AS n FROM scans WHERE device_id=?",
                             (self.device_id,))["n"]
        self.assertEqual(after, before)

    def test_unknown_paste_and_upload_fail_closed_for_cisco(self):
        raw = "! unknown vendor file\ninterface GigabitEthernet1/0/1\n shutdown\n"
        csrf = self._admin_csrf()
        before = db.query_one("SELECT COUNT(*) AS n FROM snapshots WHERE device_id=?",
                              (self.device_id,))["n"]
        for response in (
                self.client.post(f"/api/devices/{self.device_id}/import",
                                 json={"config": raw}, headers={"X-CSRF-Token": csrf}),
                self.client.post(f"/api/devices/{self.device_id}/upload",
                                 files={"file": ("unknown.cfg", raw)},
                                 headers={"X-CSRF-Token": csrf})):
            self.assertEqual(response.status_code, 400, response.text)
            self.assertIn("فروشندهٔ پیکربندی", response.json()["detail"])
        after = db.query_one("SELECT COUNT(*) AS n FROM snapshots WHERE device_id=?",
                             (self.device_id,))["n"]
        self.assertEqual(after, before)

    def test_mixed_snapshot_is_not_labeled_from_a_truncated_prefix(self):
        raw = "sysname SW-MIXED\n" + "#\n" * 33000 + "hostname SW-CISCO\n"
        self.assertEqual(platforms.detect_vendor(raw), "mixed")
        snapshot_id = self._snapshot(raw)
        self._admin_csrf()
        items = self.client.get(f"/api/devices/{self.device_id}/snapshots").json()["items"]
        item = next(snapshot for snapshot in items if snapshot["id"] == snapshot_id)
        self.assertEqual(item["source_vendor"], "unknown")

    def test_switching_vendor_clears_the_previous_vendor_risk_score(self):
        csrf = self._admin_csrf()
        created = self.client.post(
            "/api/devices", json={"name": "Vendor switch risk test", "host": ""},
            headers={"X-CSRF-Token": csrf})
        self.assertEqual(created.status_code, 200, created.text)
        device_id = created.json()["id"]
        self.addCleanup(db.execute, "DELETE FROM devices WHERE id=?", (device_id,))
        credentials_before = db.query_one(
            "SELECT password_enc, secret_enc FROM devices WHERE id=?", (device_id,))
        db.execute("UPDATE devices SET risk_score=42 WHERE id=?", (device_id,))
        updated = self.client.put(
            f"/api/devices/{device_id}", json={"device_type": "huawei_vrp"},
            headers={"X-CSRF-Token": csrf})
        self.assertEqual(updated.status_code, 200, updated.text)
        score = db.query_one("SELECT risk_score FROM devices WHERE id=?", (device_id,))["risk_score"]
        self.assertEqual(score, -1)
        credentials_after = db.query_one(
            "SELECT password_enc, secret_enc FROM devices WHERE id=?", (device_id,))
        self.assertEqual(dict(credentials_after), dict(credentials_before))


# ======================================== ثبت و مسیرهای ایمن Huawei VRP
class TestHuaweiDeviceAPI(ApiSecurityCase):
    def setUp(self):
        self.csrf = self._admin_csrf()
        r = self.client.post(
            "/api/devices",
            json={"name": "Huawei API test", "device_type": "huawei_vrp",
                  "host": "", "username": ""},
            headers={"X-CSRF-Token": self.csrf})
        self.assertEqual(r.status_code, 200, r.text)
        self.huawei_id = r.json()["id"]
        self.addCleanup(self._cleanup_huawei_device)

    def _cleanup_huawei_device(self):
        for table in ("intents", "snapshots", "changes", "scans"):
            db.execute(f"DELETE FROM {table} WHERE device_id=?", (self.huawei_id,))
        db.execute("DELETE FROM devices WHERE id=?", (self.huawei_id,))

    def test_device_registration_sets_platform_and_generates_vrp_preview(self):
        r = self.client.get(f"/api/devices/{self.huawei_id}/intent")
        self.assertEqual(r.status_code, 200, r.text)
        self.assertEqual(r.json()["intent"]["meta"]["platform"], "huawei_s57xx")

        r = self.client.post(f"/api/devices/{self.huawei_id}/generate", json={},
                             headers={"X-CSRF-Token": self.csrf})
        self.assertEqual(r.status_code, 200, r.text)
        payload = r.json()
        self.assertEqual(payload["target_vendor"], "huawei")
        self.assertFalse(payload["safe_to_apply"])
        self.assertTrue(payload["delta_is_preview_only"])
        self.assertIn("sysname", payload["config"])
        self.assertTrue(any("فقط پیش‌نمایش" in warning
                            for warning in payload["warnings"]))

    def test_huawei_apply_is_rejected_before_any_connection_or_change_record(self):
        before = db.query_one("SELECT COUNT(*) AS n FROM changes WHERE device_id=?",
                              (self.huawei_id,))["n"]
        r = self.client.post(
            f"/api/devices/{self.huawei_id}/apply", json={"confirm": True},
            headers={"X-CSRF-Token": self.csrf})
        self.assertEqual(r.status_code, 501, r.text)
        self.assertIn("اعمال پیکربندی Huawei", r.json()["detail"])
        after = db.query_one("SELECT COUNT(*) AS n FROM changes WHERE device_id=?",
                             (self.huawei_id,))["n"]
        self.assertEqual(after, before)

    def test_huawei_live_view_does_not_send_cisco_security_or_counter_commands(self):
        session = mock.MagicMock()
        session.__enter__.return_value = session
        session.interface_status.return_value = "GE0/0/1 up up\n"
        session.vlan_brief.return_value = "VID  Type  Status  Ports\n10 common enable GE0/0/1\n"
        session.mac_table.return_value = "MAC Address VLAN/VSI/BD Learned-From Type\\n"
        session.cdp_neighbors.return_value = ""
        with (mock.patch("app.main.device_credentials", return_value=("", "")),
              mock.patch("app.main.dev.SwitchSession", return_value=session)):
            response = self.client.get(f"/api/devices/{self.huawei_id}/live")
        self.assertEqual(response.status_code, 200, response.text)
        payload = response.json()
        self.assertEqual(payload["unsupported_operations"], [
            "port_security", "interface_counters"])
        self.assertTrue(payload["warnings"])
        session.port_security_status.assert_not_called()
        session.interface_counters.assert_not_called()

    def test_huawei_dry_run_returns_preview_safety_metadata(self):
        r = self.client.post(f"/api/devices/{self.huawei_id}/dry-run", json={},
                             headers={"X-CSRF-Token": self.csrf})
        self.assertEqual(r.status_code, 200, r.text)
        self.assertEqual(r.json()["target_vendor"], "huawei")
        self.assertFalse(r.json()["safe_to_apply"])
        self.assertTrue(r.json()["commands"])

    def test_cisco_port_autogeneration_is_not_used_for_huawei(self):
        r = self.client.post(
            f"/api/devices/{self.huawei_id}/intent/ports/generate", json={},
            headers={"X-CSRF-Token": self.csrf})
        self.assertEqual(r.status_code, 501, r.text)

    def test_vrp_paste_import_is_allowed_for_huawei_device(self):
        raw = ("sysname S5735-PASTE\nundo dns resolve\n"
               "interface GE0/0/1\n port link-type access\n port default vlan 10\nreturn\n")
        r = self.client.post(
            f"/api/devices/{self.huawei_id}/import", json={"config": raw},
            headers={"X-CSRF-Token": self.csrf})
        self.assertEqual(r.status_code, 200, r.text)
        self.assertEqual(r.json()["intent"]["meta"]["platform"], "huawei_s57xx")
        self.assertFalse(r.json()["scan"]["supported"])
        self.assertIsNone(r.json()["scan"]["score"])

    def test_huawei_scan_and_cisco_security_report_are_not_offered(self):
        before = db.query_one("SELECT COUNT(*) AS n FROM scans WHERE device_id=?",
                              (self.huawei_id,))["n"]
        r = self.client.post(
            f"/api/devices/{self.huawei_id}/scan", json={"source": "intent"},
            headers={"X-CSRF-Token": self.csrf})
        self.assertEqual(r.status_code, 501, r.text)
        r = self.client.get(f"/api/devices/{self.huawei_id}/report/security")
        self.assertEqual(r.status_code, 501, r.text)
        scans = self.client.get(f"/api/devices/{self.huawei_id}/scans").json()
        self.assertFalse(scans["supported"])
        self.assertEqual(scans["items"], [])
        after = db.query_one("SELECT COUNT(*) AS n FROM scans WHERE device_id=?",
                             (self.huawei_id,))["n"]
        self.assertEqual(after, before)

    def test_unknown_device_platform_never_gets_cisco_scan_or_operations(self):
        db.execute("UPDATE devices SET device_type='future_vendor' WHERE id=?",
                   (self.huawei_id,))
        try:
            response = self.client.get(f"/api/devices/{self.huawei_id}/intent")
            self.assertEqual(response.status_code, 409, response.text)

            before_scans = db.query_one(
                "SELECT COUNT(*) AS n FROM scans WHERE device_id=?", (self.huawei_id,))["n"]
            before_score = db.query_one(
                "SELECT risk_score FROM devices WHERE id=?", (self.huawei_id,))["risk_score"]
            scan_id, result = main_module.record_scan(
                self.huawei_id, None, {"vendor": "cisco"}, ADMIN_USER)
            self.assertIsNone(scan_id)
            self.assertFalse(result["supported"])
            self.assertIsNone(result["score"])
            self.assertEqual(db.query_one(
                "SELECT COUNT(*) AS n FROM scans WHERE device_id=?", (self.huawei_id,))["n"],
                before_scans)
            self.assertEqual(db.query_one(
                "SELECT risk_score FROM devices WHERE id=?", (self.huawei_id,))["risk_score"],
                before_score)
            for invalid_payload in ({}, {"device_type": None},
                                    {"device_type": "future_vendor"}):
                invalid_type = self.client.put(
                    f"/api/devices/{self.huawei_id}", json=invalid_payload,
                    headers={"X-CSRF-Token": self.csrf})
                self.assertEqual(invalid_type.status_code, 400, invalid_type.text)
            repaired = self.client.put(
                f"/api/devices/{self.huawei_id}", json={"device_type": "huawei_vrp"},
                headers={"X-CSRF-Token": self.csrf})
            self.assertEqual(repaired.status_code, 200, repaired.text)
        finally:
            db.execute("UPDATE devices SET device_type='huawei_vrp' WHERE id=?",
                       (self.huawei_id,))

    def test_dashboard_keeps_enrichment_and_filters_cross_vendor_scan_history(self):
        created = self.client.post(
            "/api/devices",
            json={"name": "Dashboard cross-vendor test", "device_type": "cisco_ios"},
            headers={"X-CSRF-Token": self.csrf})
        self.assertEqual(created.status_code, 200, created.text)
        device_id = created.json()["id"]

        def cleanup_device():
            db.execute("DELETE FROM devices WHERE id=?", (device_id,))

        self.addCleanup(cleanup_device)
        intent = main_module.load_intent(device_id)
        intent["vlans"]["list"] = [{"id": 10, "name": "USERS", "type": "data"}]
        main_module.save_intent(device_id, intent, ADMIN_USER, track=False)
        now = db.now()
        for interface, state in (("Gi1/0/1", "up"), ("Gi1/0/2", "down")):
            db.execute(
                "INSERT INTO link_state(device_id, interface, state, since, updated_at) "
                "VALUES(?,?,?,?,?)", (device_id, interface, state, now, now))

        before_response = self.client.get("/api/dashboard")
        self.assertEqual(before_response.status_code, 200, before_response.text)
        before = before_response.json()
        raw_huawei = ("sysname S5735-dashboard\ninterface GE0/0/1\n"
                      " port link-type access\nreturn\n")
        snapshot_id = db.execute(
            "INSERT INTO snapshots(device_id, label, source, kind, raw_config, parsed, "
            "checksum, byte_size, pinned, note, created_at, created_by) "
            "VALUES(?,?,?,?,?,?,?,?,0,?,?,?)",
            (device_id, "wrong-vendor", "paste", "running", raw_huawei,
             json.dumps({"facts": {"vendor": "huawei"}}), "test", len(raw_huawei),
             "", now + 10, ADMIN_USER))
        db.execute("UPDATE devices SET risk_score=88 WHERE id=?", (device_id,))
        db.execute(
            "INSERT INTO scans(device_id, snapshot_id, score, grade, counts, findings, "
            "created_at, created_by) VALUES(?,?,13,'A',?,'[]',?,?)",
            (device_id, snapshot_id, json.dumps({"critical": 997, "high": 997}),
             now + 10, ADMIN_USER))

        with mock.patch.object(db, "query_one", wraps=db.query_one) as query_one:
            response = self.client.get("/api/dashboard")
        self.assertEqual(response.status_code, 200, response.text)
        payload = response.json()
        self.assertLessEqual(query_one.call_count, 2, "dashboard regressed to per-device queries")
        self.assertEqual(payload["avg_score"], before["avg_score"])
        self.assertEqual(payload["severity_totals"], before["severity_totals"])
        self.assertEqual(payload["trend"], before["trend"])
        device = next(item for item in payload["devices"] if item["id"] == device_id)
        self.assertEqual(device["vlans"], [{"id": 10, "name": "USERS", "type": "data"}])
        self.assertEqual(device["links"], {"total": 2, "up": 1})

    def test_dashboard_excludes_unknown_score_but_includes_a_valid_zero_score(self):
        saved = db.rows_to_list(db.query("SELECT id, risk_score FROM devices"))
        saved_type = db.query_one(
            "SELECT device_type FROM devices WHERE id=?", (self.huawei_id,))["device_type"]
        unknown_scan_id = None
        try:
            db.execute("UPDATE devices SET risk_score=-1")
            db.execute("UPDATE devices SET risk_score=0 WHERE id=?", (self.device_id,))
            db.execute("UPDATE devices SET device_type='future_vendor', risk_score=88 WHERE id=?",
                       (self.huawei_id,))
            unknown_scan_id = db.execute(
                "INSERT INTO scans(device_id, snapshot_id, score, grade, counts, findings, "
                "created_at, created_by) VALUES(?,NULL,88,'B',?,?,?,?)",
                (self.huawei_id, '{"critical":91}', "[]", db.now(), ADMIN_USER))
            response = self.client.get("/api/dashboard")
            self.assertEqual(response.status_code, 200, response.text)
            payload = response.json()
            self.assertEqual(payload["avg_score"], 0)
            self.assertEqual(payload["severity_totals"]["critical"], 0)
        finally:
            if unknown_scan_id is not None:
                db.execute("DELETE FROM scans WHERE id=?", (unknown_scan_id,))
            db.execute("UPDATE devices SET device_type=? WHERE id=?",
                       (saved_type, self.huawei_id))
            for row in saved:
                db.execute("UPDATE devices SET risk_score=? WHERE id=?",
                           (row["risk_score"], row["id"]))

    def test_cross_vendor_paste_and_upload_cannot_overwrite_huawei_intent(self):
        before = db.query_one("SELECT COUNT(*) AS n FROM snapshots WHERE device_id=?",
                              (self.huawei_id,))["n"]
        r = self.client.post(
            f"/api/devices/{self.huawei_id}/import", json={"config": RAW_CONFIG},
            headers={"X-CSRF-Token": self.csrf})
        self.assertEqual(r.status_code, 400, r.text)
        self.assertIn("بین Cisco و Huawei", r.json()["detail"])

        r = self.client.post(
            f"/api/devices/{self.huawei_id}/upload",
            files={"file": ("cisco.cfg", RAW_CONFIG)},
            headers={"X-CSRF-Token": self.csrf})
        self.assertEqual(r.status_code, 400, r.text)
        after = db.query_one("SELECT COUNT(*) AS n FROM snapshots WHERE device_id=?",
                             (self.huawei_id,))["n"]
        self.assertEqual(after, before)

    def test_platform_update_also_updates_intent_platform(self):
        for device_type, expected in (("cisco_ios", "cat9k"),
                                      ("huawei_vrp", "huawei_s57xx")):
            r = self.client.put(
                f"/api/devices/{self.huawei_id}", json={"device_type": device_type},
                headers={"X-CSRF-Token": self.csrf})
            self.assertEqual(r.status_code, 200, r.text)
            intent = self.client.get(
                f"/api/devices/{self.huawei_id}/intent").json()["intent"]
            self.assertEqual(intent["meta"]["platform"], expected)

    def test_huawei_restore_preview_is_non_restorable_and_restore_is_blocked(self):
        raw = "sysname S5735-LAB\nundo dns resolve\nreturn\n"
        snapshot_id, _ = backup.store(self.huawei_id, raw, "upload", ADMIN_USER,
                                      "Huawei safety")
        r = self.client.post(
            f"/api/snapshots/{snapshot_id}/restore/preview", json={},
            headers={"X-CSRF-Token": self.csrf})
        self.assertEqual(r.status_code, 200, r.text)
        self.assertFalse(r.json()["can_restore"])
        self.assertTrue(any("Huawei VRP" in warning for warning in r.json()["warnings"]))

        r = self.client.post(
            f"/api/snapshots/{snapshot_id}/restore", json={"confirm": True},
            headers={"X-CSRF-Token": self.csrf})
        self.assertEqual(r.status_code, 501, r.text)


# ==================================================== قفل ورود و تلاش‌ها
class TestLoginLockout(ApiSecurityCase):
    def test_lockout_unit_semantics(self):
        fp = {"ip": "203.0.113.50", "mac": "", "user_agent": "t", "hostname": ""}
        self.addCleanup(db.execute,
                        "DELETE FROM login_attempts WHERE username=?",
                        ("lockprobe",))
        db.execute("DELETE FROM login_attempts WHERE username=?", ("lockprobe",))
        self.assertEqual(auth.is_locked(fp["ip"], "lockprobe"), 0)

        for _range in range(auth.LOGIN_MAX_ATTEMPTS):
            auth.record_attempt("lockprobe", False, fp, "آزمون")
        locked1 = auth.is_locked(fp["ip"], "lockprobe")
        self.assertGreater(locked1, 0)
        self.assertLessEqual(locked1, auth.LOGIN_LOCK_SECONDS)

        # تلاش در حین قفل: ثبت می‌شود اما قفل را تمدید نمی‌کند
        auth.record_attempt("lockprobe", False, fp, "در حین قفل", blocked=True)
        locked2 = auth.is_locked(fp["ip"], "lockprobe")
        self.assertLessEqual(locked2, locked1)
        blocked_count = db.query_one(
            "SELECT COUNT(*) AS c FROM login_attempts "
            "WHERE username=? AND blocked=1", ("lockprobe",))["c"]
        self.assertGreaterEqual(blocked_count, 1)

        # موج شکست قدیمی‌تر از مدت قفل → آزاد
        db.execute("DELETE FROM login_attempts WHERE username=?", ("lockprobe",))
        old_ts = db.now() - auth.LOGIN_LOCK_SECONDS - 5
        for _ in range(auth.LOGIN_MAX_ATTEMPTS):
            db.execute(
                "INSERT INTO login_attempts(username, ip, ok, ts, blocked) "
                "VALUES(?,?,0,?,0)", ("lockprobe", fp["ip"], old_ts))
        self.assertEqual(auth.is_locked(fp["ip"], "lockprobe"), 0)

    def test_login_returns_429_when_locked(self):
        self.addCleanup(db.execute,
                        "DELETE FROM login_attempts WHERE username=?",
                        ("ghostlock",))
        for _ in range(auth.LOGIN_MAX_ATTEMPTS):
            r = self.client.post("/api/login",
                                 json={"username": "ghostlock",
                                       "password": "WrongPass!1"})
            self.assertEqual(r.status_code, 401)
        r = self.client.post("/api/login",
                             json={"username": "ghostlock",
                                   "password": "WrongPass!1"})
        self.assertEqual(r.status_code, 429)
        row = db.query_one(
            "SELECT COUNT(*) AS c FROM login_attempts "
            "WHERE username=? AND blocked=1", ("ghostlock",))
        self.assertGreaterEqual(row["c"], 1)


# ======================================================== سقف بدنه JSON
class TestBodySizeLimit(unittest.TestCase):
    def test_oversized_json_body_rejected(self):
        big = b"{" + b"a" * (8 * 1024 * 1024) + b"}"
        client = TestClient(app)
        with client:
            r = client.post("/api/login", content=big,
                            headers={"Content-Type": "application/json"})
        self.assertEqual(r.status_code, 413)


# =============================================== تزریق فرمول در CSV
class TestCsvFormulaInjection(unittest.TestCase):
    def test_ports_csv_neutralizes_formula_prefix(self):
        out = reports.ports_csv([
            {"short": "Gi1/0/1", "description": "=cmd|' /C calc'!A0",
             "mode": "access"}])
        self.assertIn("'=cmd", out)

    def test_findings_csv_neutralizes_formula_prefix(self):
        out = reports.findings_csv([
            {"rule_id": "X-1", "title": "+2+2", "severity_fa": "متوسط",
             "category_fa": "آزمون", "detail": "@SUM(1+1)",
             "remediation": ["-1"]}])
        self.assertIn("'+2+2", out)
        self.assertIn("'@SUM", out)
        self.assertIn("'-1", out)

    def test_link_history_csv_neutralizes_formula_prefix(self):
        out = reports.link_history_csv([
            {"ts": 0, "interface": "=1+1", "state": "up"}])
        self.assertIn("'=1+1", out)


# ============================================ اعتماد به X-Forwarded-For
class TestClientIpTrust(unittest.TestCase):
    @staticmethod
    def _request() -> Request:
        return Request({
            "type": "http", "method": "POST", "path": "/api/login",
            "headers": [(b"x-forwarded-for", b"203.0.113.7")],
            "client": ("198.51.100.9", 4444),
            "query_string": b"", "scheme": "http", "server": ("test", 80),
        })

    def test_forwarded_ignored_when_trust_proxy_disabled(self):
        # در حالت پیش‌فرض (یا هر زمان TRUST_PROXY خاموش باشد) آدرس واقعی اتصال
        expected = "203.0.113.7" if auth.TRUST_PROXY else "198.51.100.9"
        self.assertEqual(auth.client_ip(self._request()), expected)

    def test_forwarded_honored_when_trust_proxy_enabled(self):
        original = auth.TRUST_PROXY
        auth.TRUST_PROXY = True
        try:
            self.assertEqual(auth.client_ip(self._request()), "203.0.113.7")
        finally:
            auth.TRUST_PROXY = original


# ============================== ویرایش گروهی و diff — اعتبارسنجی ورودی
class TestInputValidation(ApiSecurityCase):
    def test_ports_bulk_rejects_unknown_key(self):
        csrf = self._admin_csrf()
        r = self.client.post(
            f"/api/devices/{self.device_id}/intent/ports/bulk",
            json={"interfaces": ["GigabitEthernet1/0/1"],
                  "changes": {"evil_key": 1}},
            headers={"X-CSRF-Token": csrf})
        self.assertEqual(r.status_code, 400)
        self.assertIn("evil_key", r.json()["detail"])

    def test_ports_bulk_accepts_known_key(self):
        csrf = self._admin_csrf()
        r = self.client.post(
            f"/api/devices/{self.device_id}/intent/ports/bulk",
            json={"interfaces": ["GigabitEthernet1/0/1"],
                  "changes": {"description": "CCTV"}},
            headers={"X-CSRF-Token": csrf})
        self.assertEqual(r.status_code, 200, r.text)
        self.assertEqual(r.json()["count"], 1)

    def test_diff_rejects_non_numeric_snapshot_id(self):
        csrf = self._admin_csrf()
        r = self.client.post(
            f"/api/devices/{self.device_id}/diff",
            json={"left": {"x": 1}},
            headers={"X-CSRF-Token": csrf})
        self.assertEqual(r.status_code, 400)

    def test_diff_accepts_numeric_snapshot_id(self):
        csrf = self._admin_csrf()
        r = self.client.post(
            f"/api/devices/{self.device_id}/diff",
            json={"left": self.snapshot_id},
            headers={"X-CSRF-Token": csrf})
        self.assertEqual(r.status_code, 200, r.text)
        self.assertIn("diff", r.json())


# ======================================================= CSRF خروج
class TestLogoutCsrf(ApiSecurityCase):
    def test_logout_requires_csrf_token(self):
        csrf = self._admin_csrf()
        r = self.client.post("/api/logout")  # بدون نشانه
        self.assertEqual(r.status_code, 403)
        r = self.client.post("/api/logout",
                             headers={"X-CSRF-Token": csrf})
        self.assertEqual(r.status_code, 200)


if __name__ == "__main__":
    unittest.main()
