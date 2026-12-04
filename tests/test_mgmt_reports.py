"""آزمون گزارش‌های مدیریتی تازه و خروجی XLSX.

پوشش قابلیت‌های این مرحله:
  • تشخیص حلقه در گراف توپولوژی (مثلث، زنجیره، جفت متقابل)
  • گزارش‌های ناوگان: SFP، حلقه، لینک/آپلینک، هشدار + سه گزارش پیشین
  • خروجی XLSX برای همه گزارش‌های ناوگان و گزارش‌های دستگاه
  • ایمنی فرمول‌های اکسل در سلول‌های متنی
  • به‌روزرسانی نسخه IOS از «show version» در پایش تله‌متری
"""
from __future__ import annotations

import io
import json
import os
import tempfile
import unittest

os.environ.setdefault("CSM_DATA_DIR", tempfile.mkdtemp(prefix="csm-mrep-"))

from fastapi.testclient import TestClient  # noqa: E402
import openpyxl  # noqa: E402

from app import auth, db, reports, telemetry  # noqa: E402
from app.main import app  # noqa: E402

USER = "mrepadmin"
PASS = "Mrep!Admin2024"

FLEET_KINDS = ("trunk-compliance", "firmware", "hardware-health", "sfp",
               "loops", "links", "alerts")
DEVICE_KINDS = ("security", "compliance", "ports", "vlans", "changes")

SHOW_VERSION = (
    "Cisco IOS Software, C2960 Software, Version 15.2(4)E10, "
    "RELEASE SOFTWARE (fc1)\n"
    "Model Number: WS-C2960X-24TS-L\n"
    "Processor board ID FOC1234X567\n"
    "uptime is 1 day, 2 hours\n")

MY_TOPO_FINGERPRINT = "mac_flapping_loop:mrep:test"


class MgmtReportsCase(unittest.TestCase):
    """پایهٔ مشترک: نشست آزمایشی، دستگاه‌های مثلثی توپولوژی و داده‌های گزارش."""

    client: TestClient

    @classmethod
    def setUpClass(cls):
        cls._cm = TestClient(app)
        cls.client = cls._cm.__enter__()  # lifespan: init_db + seed + scheduler
        # پاک‌سازی ردیف‌های احتمالیِ اجرای ناقص قبلی (بدون آن، شناسه‌های
        # قدیمی باعث برخورد کلید یکتا در topology_links می‌شوند)
        db.execute("DELETE FROM alerts WHERE fingerprint=?",
                   (MY_TOPO_FINGERPRINT,))
        db.execute("DELETE FROM topology_links WHERE device_id IN "
                   "(SELECT id FROM devices WHERE name LIKE 'MREP-%')")
        db.execute("DELETE FROM devices WHERE name LIKE 'MREP-%'")
        for username in (USER,):
            db.execute(
                "DELETE FROM sessions WHERE user_id IN "
                "(SELECT id FROM users WHERE username=?)", (username,))
            db.execute("DELETE FROM users WHERE username=?", (username,))
            db.execute("DELETE FROM login_attempts WHERE username=?",
                       (username,))
        auth.create_user(USER, PASS, "مدیر گزارش‌ها", "admin")
        r = cls.client.post("/api/login",
                            json={"username": USER, "password": PASS})
        assert r.status_code == 200, r.text
        cls.csrf = r.json()["user"]["csrf"]

        now = db.now()

        def mkdev(name: str, host: str) -> int:
            db.execute(
                "INSERT INTO devices(name, host, port, username, "
                "password_enc, created_at, updated_at) VALUES(?,?,?,?,?,?,?)",
                (name, host, 22, "netadmin", "", now, now))
            return db.query_one("SELECT id FROM devices WHERE name=?",
                                (name,))["id"]

        cls.dev_a = mkdev("MREP-SW-A", "10.77.0.1")
        cls.dev_b = mkdev("MREP-SW-B", "10.77.0.2")
        cls.dev_c = mkdev("MREP-SW-C", "10.77.0.3")
        cls.dev_d = mkdev("MREP-SW-D", "10.77.0.4")
        cls.dev_e = mkdev("MREP-SW-E", "10.77.0.5")
        cls.dev_f = mkdev("MREP-SW-F", "10.77.0.6")
        cls.all_devs = [cls.dev_a, cls.dev_b, cls.dev_c,
                        cls.dev_d, cls.dev_e, cls.dev_f]

        # گراف: مثلث A-B-C، زنجیره B-D و جفت متقابل E-F
        for dev, iface, nb in (
                (cls.dev_a, "GigabitEthernet0/1", cls.dev_b),
                (cls.dev_b, "GigabitEthernet0/1", cls.dev_c),
                (cls.dev_c, "GigabitEthernet0/1", cls.dev_a),
                (cls.dev_b, "GigabitEthernet0/2", cls.dev_d),
                (cls.dev_e, "GigabitEthernet0/1", cls.dev_f),
                (cls.dev_f, "GigabitEthernet0/1", cls.dev_e)):
            db.execute(
                "INSERT INTO topology_links(device_id, local_interface, "
                "neighbor_device_id, neighbor_name, neighbor_ip, "
                "neighbor_interface, neighbor_platform, updated_at) "
                "VALUES(?,?,?,?,?,?,?,?)",
                (dev, iface, nb, "", "", "", "Cisco", now))

        # نیت A: دو پورت آپلینک/ترانک و یک اکسس
        db.execute("DELETE FROM intents WHERE device_id=?", (cls.dev_a,))
        db.execute(
            "INSERT INTO intents(device_id, payload, updated_at) VALUES(?,?,?)",
            (cls.dev_a, json.dumps({"interfaces": {"list": [
                {"name": "GigabitEthernet0/1", "role": "uplink"},
                {"name": "GigabitEthernet0/2", "role": "trunk"},
                {"name": "GigabitEthernet0/3", "role": "access",
                 "access_vlan": 10}]},
                "vlans": {"list": [{"id": 10, "name": "USERS"}],
                          "native_vlan": 1000}}, ensure_ascii=False), now))

        # آپلینک A پایین است + یک رویداد لینک اخیر
        db.execute(
            "INSERT INTO link_state(device_id, interface, state, since, "
            "last_up, last_down, updated_at, device_count) "
            "VALUES(?,?,?,?,?,?,?,0)",
            (cls.dev_a, "GigabitEthernet0/1", "down", now - 600,
             now - 86400, now - 600, now))
        db.execute(
            "INSERT INTO link_events(device_id, interface, state, vlan, "
            "speed, duplex, mac, ip, hostname, vendor, note, ts) "
            "VALUES(?,?,?,?,?,?,?,?,?,?,?,?)",
            (cls.dev_a, "GigabitEthernet0/1", "down", "", "", "", "", "",
             "", "", "", now - 600))

        # سه SFP: سالم، توان دریافتی پایین، دمای بالا
        for iface, temp, rx in (("GigabitEthernet0/1", 35.0, -8.0),
                                ("GigabitEthernet0/2", 40.0, -20.0),
                                ("GigabitEthernet0/3", 75.0, -9.0)):
            db.execute(
                "INSERT INTO transceiver_state(device_id, interface, present, "
                "temp_c, voltage, current_ma, tx_dbm, rx_dbm, updated_at) "
                "VALUES(?,?,1,?,?,?,?,?,?)",
                (cls.dev_a, iface, temp, 3.3, 10.0, -4.0, rx, now))

        # هشدار فعال جابه‌جایی MAC (حلقه)
        db.execute(
            "INSERT INTO alerts(rule_key, device_id, severity, title, detail, "
            "context, fingerprint, status, repeat_count, created_at, "
            "updated_at) VALUES(?,?,?,?,?,?,?,'active',1,?,?)",
            ("mac_flapping_loop", cls.dev_a, "critical",
             "احتمال حلقه — تست", "جابه‌جایی MAC بین پورت‌ها", "{}",
             MY_TOPO_FINGERPRINT, now, now))

        # یک اسکن با یک یافته + یک تغییر پیکربندی
        finding = {"rule_id": "L2-001", "title": "یافته نمونه",
                   "severity": "high", "severity_fa": "بالا",
                   "category_fa": "لایه دو", "detail": "توضیح نمونه",
                   "reference": "CIS", "affected_count": 1,
                   "remediation": ["دستور اصلاح نمونه"],
                   "affected": ["GigabitEthernet0/1"]}
        db.execute(
            "INSERT INTO scans(device_id, snapshot_id, score, grade, counts, "
            "findings, created_at, created_by) VALUES(?,?,?,?,'{}',?,?,?)",
            (cls.dev_a, None, 72, "C",
             json.dumps([finding], ensure_ascii=False), now, USER))
        db.execute(
            "INSERT INTO changes(device_id, commands, output, mode, status, "
            "created_at, created_by) VALUES(?,?,?,'apply','ok',?,?)",
            (cls.dev_a, "interface GigabitEthernet0/1\n shutdown", "OK",
             now, USER))
        db.execute("UPDATE devices SET ios_version='15.2(4)E10' WHERE id=?",
                   (cls.dev_a,))

    @classmethod
    def tearDownClass(cls):
        try:
            for dev in cls.all_devs:
                db.execute("DELETE FROM devices WHERE id=?", (dev,))
            db.execute("DELETE FROM alerts WHERE fingerprint=?",
                       (MY_TOPO_FINGERPRINT,))
            db.execute("DELETE FROM users WHERE username=?", (USER,))
        finally:
            cls._cm.__exit__(None, None, None)


# ============================================== تشخیص حلقه توپولوژی
class TestTopologyCycles(MgmtReportsCase):
    def test_triangle_is_a_cycle(self):
        cycles = telemetry.find_topology_cycles()
        self.assertTrue(
            any(set(c) == {self.dev_a, self.dev_b, self.dev_c}
                for c in cycles),
            f"مثلث A-B-C در چرخه‌ها نیست: {cycles}")

    def test_each_cycle_reported_once(self):
        cycles = telemetry.find_topology_cycles()
        matches = [c for c in cycles
                   if set(c) == {self.dev_a, self.dev_b, self.dev_c}]
        self.assertEqual(len(matches), 1, f"حلقه چندبار گزارش شد: {matches}")

    def test_chain_and_mutual_pair_are_not_loops(self):
        cycles = telemetry.find_topology_cycles()
        flat = [i for c in cycles for i in c]
        self.assertNotIn(self.dev_d, flat, "زنجیره نباید حلقه باشد")
        self.assertFalse(any(set(c) == {self.dev_e, self.dev_f}
                             for c in cycles),
                         "جفت متقابل A↔B نباید حلقه محسوب شود")


# ================================================= گزارش‌های ناوگان (JSON)
class TestFleetReportsJson(MgmtReportsCase):
    def test_all_fleet_endpoints_return_200(self):
        for kind in FLEET_KINDS:
            with self.subTest(kind=kind):
                r = self.client.get(f"/api/reports/{kind}")
                self.assertEqual(r.status_code, 200, r.text)
                self.assertIsInstance(r.json(), dict)

    def test_sfp_report_flags_warnings(self):
        r = self.client.get("/api/reports/sfp").json()
        mine = [i for i in r["items"]
                if i["device_name"].startswith("MREP-")]
        self.assertEqual(len(mine), 3, mine)
        by_iface = {i["interface"]: i for i in mine}
        self.assertTrue(by_iface["GigabitEthernet0/1"]["healthy"])
        self.assertIn("توان دریافتی پایین",
                      by_iface["GigabitEthernet0/2"]["issues"])
        self.assertIn("دمای بالا", by_iface["GigabitEthernet0/3"]["issues"])
        self.assertEqual(r["rx_threshold"], -15)
        self.assertEqual(r["temp_threshold"], 70)

    def test_loops_report_contains_triangle_and_alert(self):
        r = self.client.get("/api/reports/loops").json()
        want = {"MREP-SW-A", "MREP-SW-B", "MREP-SW-C"}
        self.assertTrue(any(set(c["devices"]) == want
                            for c in r["items"]), r["items"])
        self.assertTrue(any(a["fingerprint"] == MY_TOPO_FINGERPRINT
                            for a in r["alerts"]), r["alerts"])

    def test_links_report_has_my_down_uplink(self):
        r = self.client.get("/api/reports/links").json()
        mine = [i for i in r["items"] if i["device_id"] == self.dev_a]
        self.assertEqual(len(mine), 1, mine)
        self.assertEqual(mine[0]["role"], "uplink")
        self.assertTrue(mine[0]["is_down"])
        self.assertGreaterEqual(r["summary"]["down"], 1)
        self.assertGreaterEqual(r["summary"]["events_24h"], 1)

    def test_alerts_report_includes_active_alert(self):
        r = self.client.get("/api/reports/alerts").json()
        self.assertTrue(
            any(a["fingerprint"] == MY_TOPO_FINGERPRINT
                for a in r["items"]), r["items"])
        self.assertGreaterEqual(r["summary"]["critical"], 1)

    def test_firmware_report_includes_my_version(self):
        r = self.client.get("/api/reports/firmware").json()
        self.assertTrue(any(g["version"] == "15.2(4)E10"
                            for g in r["items"]), r["items"])


# ================================================ XLSX ناوگان (دانلود)
class TestFleetXlsx(MgmtReportsCase):
    def test_every_kind_downloads_valid_xlsx(self):
        for kind in FLEET_KINDS:
            with self.subTest(kind=kind):
                r = self.client.get(f"/api/reports/{kind}/xlsx")
                self.assertEqual(r.status_code, 200, r.text)
                self.assertIn("spreadsheetml", r.headers["content-type"])
                self.assertTrue(r.content.startswith(b"PK"),
                                "باید فایل ZIP/XLSX باشد")
                cd = r.headers.get("content-disposition", "")
                self.assertTrue(all(ord(ch) < 128 for ch in cd),
                                f"نام فایل باید ASCII باشد: {cd}")
                wb = openpyxl.load_workbook(io.BytesIO(r.content))
                self.assertGreaterEqual(len(wb.sheetnames), 1)
                ws = wb[wb.sheetnames[0]]
                self.assertGreaterEqual(ws.max_row, 1)
                self.assertTrue(ws.sheet_view.rightToLeft)

    def test_unknown_kind_is_404(self):
        r = self.client.get("/api/reports/does-not-exist/xlsx")
        self.assertEqual(r.status_code, 404)


# ============================================ XLSX گزارش‌های دستگاه
class TestDeviceReportXlsx(MgmtReportsCase):
    def test_all_device_kinds_download_valid_xlsx(self):
        for kind in DEVICE_KINDS:
            with self.subTest(kind=kind):
                r = self.client.get(
                    f"/api/devices/{self.dev_a}/report/{kind}?format=xlsx")
                self.assertEqual(r.status_code, 200, r.text)
                self.assertIn("spreadsheetml", r.headers["content-type"])
                self.assertTrue(r.content.startswith(b"PK"))
                wb = openpyxl.load_workbook(io.BytesIO(r.content))
                self.assertGreaterEqual(len(wb.sheetnames), 1)

    def test_security_xlsx_contains_seeded_finding(self):
        r = self.client.get(
            f"/api/devices/{self.dev_a}/report/security?format=xlsx")
        self.assertEqual(r.status_code, 200, r.text)
        wb = openpyxl.load_workbook(io.BytesIO(r.content))
        values = [c.value for row in wb.active.iter_rows() for c in row]
        self.assertIn("L2-001", values)

    def test_changes_xlsx_has_two_sheets(self):
        r = self.client.get(
            f"/api/devices/{self.dev_a}/report/changes?format=xlsx")
        self.assertEqual(r.status_code, 200, r.text)
        wb = openpyxl.load_workbook(io.BytesIO(r.content))
        self.assertEqual(len(wb.sheetnames), 2)
        self.assertIn("تغییرات", wb.sheetnames)
        self.assertIn("حسابرسی", wb.sheetnames)

    def test_unknown_device_report_kind_is_404(self):
        r = self.client.get(
            f"/api/devices/{self.dev_a}/report/nope?format=xlsx")
        self.assertEqual(r.status_code, 404)


# ==================================================== ایمنی فرمول اکسل
class TestXlsxFormulaSafety(unittest.TestCase):
    def test_formula_like_strings_are_stored_as_text(self):
        payload = reports.xlsx_bytes("تست ایمنی", [(
            "شیت", ["ستون"],
            [['=HYPERLINK("http://evil")', "+1-800", "-cmd", "@SUM(A1)"]])])
        wb = openpyxl.load_workbook(io.BytesIO(payload))
        ws = wb.active
        for col in range(1, 5):
            cell = ws.cell(row=2, column=col)
            self.assertEqual(cell.data_type, "s",
                             f"سلول {col} باید متن خام باشد: {cell.value!r}")

    def test_headers_and_values_roundtrip(self):
        payload = reports.xlsx_bytes(
            "تست", [("گزارش", ["نام", "مقدار"], [["سوئیچ", 42]])])
        wb = openpyxl.load_workbook(io.BytesIO(payload))
        ws = wb.active
        self.assertEqual(ws.cell(row=1, column=1).value, "نام")
        self.assertEqual(ws.cell(row=2, column=1).value, "سوئیچ")
        self.assertEqual(ws.cell(row=2, column=2).value, 42)


# ====================================== به‌روزرسانی نسخه IOS در تله‌متری
class TestVersionIngest(MgmtReportsCase):
    def _make_device(self) -> int:
        now = db.now()
        db.execute(
            "INSERT INTO devices(name, host, port, username, password_enc, "
            "created_at, updated_at) VALUES(?,?,?,?,?,?,?)",
            ("MREP-VER", "10.77.0.9", 22, "netadmin", "", now, now))
        dev = db.query_one("SELECT id FROM devices WHERE name=?",
                           ("MREP-VER",))["id"]
        self.addCleanup(db.execute, "DELETE FROM devices WHERE id=?", (dev,))
        return dev

    def test_show_version_updates_ios_and_model(self):
        dev = self._make_device()
        out = telemetry.ingest(dev, {"version": SHOW_VERSION})
        self.assertTrue(out["version_logged"])
        row = db.query_one("SELECT ios_version, model FROM devices WHERE id=?",
                           (dev,))
        self.assertEqual(row["ios_version"], "15.2(4)E10")
        self.assertEqual(row["model"], "WS-C2960X-24TS-L")

    def test_empty_version_output_keeps_previous_values(self):
        dev = self._make_device()
        db.execute("UPDATE devices SET ios_version='15.0(1)OLD' WHERE id=?",
                   (dev,))
        out = telemetry.ingest(dev, {"version": ""})
        self.assertFalse(out["version_logged"])
        row = db.query_one("SELECT ios_version FROM devices WHERE id=?",
                           (dev,))
        self.assertEqual(row["ios_version"], "15.0(1)OLD")


if __name__ == "__main__":
    unittest.main()
