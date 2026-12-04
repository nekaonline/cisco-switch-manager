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
import os
import tempfile
import unittest
import zipfile

os.environ.setdefault("CSM_DATA_DIR", tempfile.mkdtemp(prefix="csm-sec-"))

from starlette.requests import Request
from fastapi.testclient import TestClient

from app import auth, db, history, reports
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
