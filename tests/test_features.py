"""آزمون قابلیت‌های نقش دستگاه، استثنای DHCP، دسترسی خارجی، پایش لینک و تاریخچه."""
import os
import tempfile
import unittest

os.environ.setdefault("CSM_DATA_DIR", tempfile.mkdtemp(prefix="csm-feat-"))

from app import db, generator, history, portroles, schema, telemetry
from app import validators as V


def base_intent() -> dict:
    it = schema.new_intent()
    it["system"]["enable_secret"] = "Str0ng!Enable2024"
    it["system"]["users"] = [{"username": "netadmin", "privilege": 15,
                              "secret": "L0cal!Admin2024", "algorithm": "sha256"}]
    it["vlans"]["list"] = [{"id": 10, "name": "USERS", "type": "data",
                            "svi": {"enabled": False}}]
    it["interfaces"]["list"] = [
        {"name": "GigabitEthernet1/0/1", "role": "access-user", "enabled": True,
         "access_vlan": 10, "device_role": "pos", "description": "CASHIER-1"},
        {"name": "GigabitEthernet1/0/2", "role": "access-user", "enabled": True,
         "access_vlan": 10, "device_role": "radiology"},
        {"name": "GigabitEthernet1/0/24", "role": "uplink", "enabled": True,
         "allowed_vlans": "10"},
    ]
    return it


# ======================================================= استثنای DHCP پورت
class TestDhcpPortExclusion(unittest.TestCase):
    def test_no_acl_when_list_empty(self):
        cfg = generator.generate(base_intent(), ["dhcp"])["config"]
        self.assertNotIn("ACL-NO-DHCP", cfg)

    def test_generates_block_acl_and_applies_it(self):
        it = base_intent()
        it["dhcp"]["excluded_ports"] = ["GigabitEthernet1/0/1", "GigabitEthernet1/0/2"]
        out = generator.generate(it, ["dhcp"])
        cfg = out["config"]
        self.assertEqual(out["errors"], [])
        self.assertIn("ip access-list extended ACL-NO-DHCP", cfg)
        self.assertIn(" deny   udp any eq bootpc any eq bootps log-input", cfg)
        self.assertIn(" deny   udp any eq bootps any eq bootpc log-input", cfg)
        self.assertIn(" permit ip any any", cfg)
        self.assertIn("interface GigabitEthernet1/0/1", cfg)
        self.assertIn(" ip access-group ACL-NO-DHCP in", cfg)
        self.assertEqual(cfg.count(" ip access-group ACL-NO-DHCP in"), 2)

    def test_sets_snooping_rate_zero_when_snooping_on(self):
        it = base_intent()
        it["dhcp"]["excluded_ports"] = ["GigabitEthernet1/0/1"]
        cfg = generator.generate(it, ["dhcp"])["config"]
        self.assertIn(" ip dhcp snooping limit rate 0", cfg)

    def test_custom_acl_name_is_validated(self):
        it = base_intent()
        it["dhcp"]["excluded_ports"] = ["GigabitEthernet1/0/1"]
        it["dhcp"]["exclude_acl_name"] = "ACL-STATIC-ONLY"
        self.assertIn("ip access-list extended ACL-STATIC-ONLY",
                      generator.generate(it, ["dhcp"])["config"])
        it["dhcp"]["exclude_acl_name"] = "BAD NAME; reload"
        self.assertTrue(generator.generate(it, ["dhcp"])["errors"])

    def test_invalid_port_name_is_rejected(self):
        it = base_intent()
        it["dhcp"]["excluded_ports"] = ["Gi1/0/1 ; erase startup-config"]
        self.assertTrue(generator.generate(it, ["dhcp"])["errors"])


# ==================================================== دسترسی از خارج شبکه
class TestExternalAccess(unittest.TestCase):
    def _intent(self, **over):
        it = base_intent()
        it["external_access"].update({
            "enabled": True,
            "sources": [
                {"cidr": "203.0.113.5", "description": "دفتر مرکزی", "protocol": "tcp",
                 "port": "443", "action": "permit", "enabled": True},
                {"cidr": "198.51.100.0/24", "description": "شعبه", "protocol": "ip",
                 "destination": "10.99.0.2", "action": "permit", "enabled": True},
                {"cidr": "192.0.2.9", "description": "مسدود", "protocol": "ip",
                 "action": "deny", "enabled": True},
                {"cidr": "10.1.1.1", "description": "غیرفعال", "enabled": False},
            ],
        })
        it["external_access"].update(over)
        return it

    def test_disabled_by_default(self):
        cfg = generator.generate(base_intent(), ["external_access"])["config"]
        self.assertNotIn("ACL-EXTERNAL-IN", cfg)

    def test_builds_acl_with_host_and_network_sources(self):
        out = generator.generate(self._intent(), ["external_access"])
        cfg = out["config"]
        self.assertEqual(out["errors"], [])
        self.assertIn("ip access-list extended ACL-EXTERNAL-IN", cfg)
        self.assertIn("permit tcp host 203.0.113.5 any eq 443", cfg)
        self.assertIn("permit ip 198.51.100.0 0.0.0.255 host 10.99.0.2", cfg)
        self.assertIn("deny ip host 192.0.2.9 any", cfg)
        self.assertNotIn("10.1.1.1", cfg)          # ردیف غیرفعال نباید بیاید
        self.assertIn("deny   ip any any log-input", cfg)

    def test_established_and_icmp_rules_first(self):
        cfg = generator.generate(self._intent(), ["external_access"])["config"]
        est = cfg.index("permit tcp any any established")
        first_src = cfg.index("permit tcp host 203.0.113.5")
        self.assertLess(est, first_src, "قاعده established باید اول بیاید")
        self.assertIn("permit icmp any any echo-reply", cfg)

    def test_applies_to_uplink_interfaces(self):
        cfg = generator.generate(self._intent(), ["external_access"])["config"]
        self.assertIn("interface GigabitEthernet1/0/24", cfg)
        self.assertIn(" ip access-group ACL-EXTERNAL-IN in", cfg)

    def test_applies_to_svi_when_selected(self):
        it = self._intent(apply_to="svi", svi_vlans=[10, 99])
        cfg = generator.generate(it, ["external_access"])["config"]
        self.assertIn("interface Vlan10", cfg)
        self.assertIn("interface Vlan99", cfg)

    def test_warns_when_default_permit(self):
        out = generator.generate(self._intent(default_action="permit"),
                                 ["external_access"])
        self.assertTrue(any("بی‌اثر" in w for w in out["warnings"]))

    def test_warns_when_no_sources(self):
        it = base_intent()
        it["external_access"].update({"enabled": True, "sources": []})
        out = generator.generate(it, ["external_access"])
        self.assertTrue(any("هیچ آدرس مجازی" in w for w in out["warnings"]))

    def test_multiple_ports_supported(self):
        it = self._intent()
        it["external_access"]["sources"][0]["port"] = "80 443 8443"
        cfg = generator.generate(it, ["external_access"])["config"]
        self.assertIn("eq 80 443 8443", cfg)

    def test_injection_in_source_rejected(self):
        it = self._intent()
        it["external_access"]["sources"][0]["cidr"] = "1.1.1.1\nreload"
        self.assertTrue(generator.generate(it, ["external_access"])["errors"])


# ======================================================== نقش‌های دستگاه
class TestPortRoles(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        db.init_db()
        portroles.seed_builtin()

    def test_builtin_roles_seeded_once(self):
        first = len(portroles.list_roles())
        self.assertGreaterEqual(first, 10)
        self.assertEqual(portroles.seed_builtin(), 0)
        self.assertEqual(len(portroles.list_roles()), first)

    def test_expected_builtin_keys_present(self):
        keys = {r["key"] for r in portroles.list_roles()}
        for expected in ("pos", "radiology", "cctv", "printer", "workstation"):
            self.assertIn(expected, keys)

    def test_create_update_delete_custom_role(self):
        portroles.create({"key": "mri", "title": "دستگاه MRI", "color": "#123456",
                          "icon": "🧲", "ps_maximum": 1,
                          "zt_policy": "restricted"}, "tester")
        role = portroles.get("mri")
        self.assertEqual(role["title"], "دستگاه MRI")
        self.assertEqual(role["color"], "#123456")
        self.assertEqual(role["builtin"], 0)

        portroles.update("mri", {"title": "ام‌آر‌آی", "color": "#abcdef"})
        self.assertEqual(portroles.get("mri")["title"], "ام‌آر‌آی")

        portroles.delete("mri")
        self.assertIsNone(portroles.get("mri"))

    def test_duplicate_key_rejected(self):
        with self.assertRaises(V.ValidationError):
            portroles.create({"key": "pos", "title": "تکراری"}, "t")

    def test_builtin_role_cannot_be_deleted(self):
        with self.assertRaises(V.ValidationError):
            portroles.delete("pos")

    def test_invalid_color_rejected(self):
        for bad in ("red", "#12345", "#gggggg", "javascript:alert(1)"):
            with self.subTest(bad=bad), self.assertRaises(V.ValidationError):
                portroles.create({"key": "x" + bad[:3], "title": "T", "color": bad}, "t")

    def test_usage_counts(self):
        counts = portroles.usage_counts([base_intent()])
        self.assertEqual(counts.get("pos"), 1)
        self.assertEqual(counts.get("radiology"), 1)

    def test_device_role_appears_in_port_description(self):
        cfg = generator.generate(base_intent(), ["interfaces"])["config"]
        self.assertIn("description [pos] CASHIER-1", cfg)
        self.assertIn("description [radiology]", cfg)

    def test_unassigned_role_not_added_to_description(self):
        it = base_intent()
        it["interfaces"]["list"][0]["device_role"] = "unassigned"
        cfg = generator.generate(it, ["interfaces"])["config"]
        self.assertNotIn("[unassigned]", cfg)


# ============================================================ پایش لینک
STATUS_OUT = """Port      Name               Status       Vlan       Duplex  Speed Type
Gi1/0/1   CASHIER-1          connected    10           full   1000 10/100/1000BaseTX
Gi1/0/2   RADIOLOGY          connected    10           full   1000 10/100/1000BaseTX
Gi1/0/3                      notconnect   10           auto   auto 10/100/1000BaseTX
"""

MAC_OUT = """          Mac Address Table
-------------------------------------------
Vlan    Mac Address       Type        Ports
----    -----------       --------    -----
  10    0011.2233.4455    DYNAMIC     Gi1/0/1
  10    00aa.bbcc.ddee    DYNAMIC     Gi1/0/2
"""

BINDING_OUT = """MacAddress          IpAddress        Lease(sec)  Type           VLAN  Interface
------------------  ---------------  ----------  -------------  ----  --------------------
00:11:22:33:44:55   10.10.10.51      86400       dhcp-snooping   10   GigabitEthernet1/0/1
"""

CDP_OUT = """-------------------------
Device ID: RADIOLOGY-PC.corp.local
Entry address(es):
  IP address: 10.10.10.52
Platform: Siemens,  Capabilities: Host
Interface: GigabitEthernet1/0/2,  Port ID (outgoing port): eth0
"""


class TestTelemetry(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        db.init_db()
        db.execute("INSERT INTO devices(name, host, port, username, created_at, "
                   "updated_at) VALUES(?,?,?,?,?,?)",
                   ("TelemetryDev", "10.0.0.9", 22, "n", db.now(), db.now()))
        cls.device_id = db.query_one(
            "SELECT id FROM devices WHERE name='TelemetryDev'")["id"]
        cls.outputs = {"status": STATUS_OUT, "mac_table": MAC_OUT,
                       "dhcp_binding": BINDING_OUT, "cdp": CDP_OUT,
                       "arp": "", "device_tracking": ""}

    def test_parsers(self):
        binds = telemetry.parse_dhcp_snooping_binding(BINDING_OUT)
        self.assertEqual(len(binds), 1)
        self.assertEqual(binds[0]["mac"], "0011.2233.4455")
        self.assertEqual(binds[0]["ip"], "10.10.10.51")

    def test_vendor_lookup(self):
        self.assertEqual(telemetry.vendor_of("0050.5612.3456"), "VMware")
        self.assertEqual(telemetry.vendor_of("ffff.ffff.ffff"), "")

    def test_endpoint_index_merges_sources(self):
        idx = telemetry.build_endpoint_index(self.outputs)
        p1 = idx.get("GigabitEthernet1/0/1", [{}])[0]
        self.assertEqual(p1.get("mac"), "0011.2233.4455")
        self.assertEqual(p1.get("ip"), "10.10.10.51")
        self.assertEqual(p1.get("source"), "dhcp-snooping")
        p2 = idx.get("GigabitEthernet1/0/2", [{}])[0]
        self.assertEqual(p2.get("hostname"), "RADIOLOGY-PC.corp.local")
        self.assertEqual(p2.get("mac"), "00aa.bbcc.ddee")

    def test_endpoint_index_lists_multiple_devices_on_one_port(self):
        """شبیه‌سازی اتصال یک هاب غیرمجاز: چند MAC روی یک پورت."""
        mac_table = (
            "  Vlan    Mac Address       Type        Ports\n"
            "  ----    -----------       --------    -----\n"
            "    10    0011.2233.4455    DYNAMIC     Gi1/0/9\n"
            "    10    0011.2233.4456    DYNAMIC     Gi1/0/9\n"
            "    10    0011.2233.4457    DYNAMIC     Gi1/0/9\n")
        idx = telemetry.build_endpoint_index({"mac_table": mac_table})
        devices = idx.get("GigabitEthernet1/0/9", [])
        self.assertEqual(len(devices), 3)
        self.assertEqual({d["mac"] for d in devices},
                         {"0011.2233.4455", "0011.2233.4456", "0011.2233.4457"})

    def test_ingest_records_events_and_endpoints(self):
        db.execute("DELETE FROM link_events WHERE device_id=?", (self.device_id,))
        db.execute("DELETE FROM link_state WHERE device_id=?", (self.device_id,))
        db.execute("DELETE FROM endpoints WHERE device_id=?", (self.device_id,))

        first = telemetry.ingest(self.device_id, self.outputs)
        self.assertEqual(first["ports"], 3)
        self.assertEqual(first["up"], 2)
        self.assertEqual(first["events"], 3)       # نخستین مشاهده همه پورت‌ها

        # اجرای دوباره بدون تغییر → هیچ رویداد جدیدی ثبت نمی‌شود
        second = telemetry.ingest(self.device_id, self.outputs)
        self.assertEqual(second["events"], 0)

    def test_state_change_creates_event(self):
        changed = dict(self.outputs)
        changed["status"] = STATUS_OUT.replace(
            "Gi1/0/1   CASHIER-1          connected",
            "Gi1/0/1   CASHIER-1          notconnect")
        before = len(telemetry.port_history(self.device_id))
        telemetry.ingest(self.device_id, changed)
        after = telemetry.port_history(self.device_id)
        self.assertEqual(len(after) - before, 1)
        self.assertEqual(after[0]["interface"], "GigabitEthernet1/0/1")
        self.assertEqual(after[0]["state"], "down")

    def test_summary_keeps_last_up_time(self):
        telemetry.ingest(self.device_id, self.outputs)
        summary = {s["interface"]: s for s in telemetry.port_summary(self.device_id)}
        p1 = summary["GigabitEthernet1/0/1"]
        self.assertEqual(p1["state"], "up")
        self.assertGreater(p1["last_up"], 0)
        self.assertEqual(p1["mac"], "0011.2233.4455")

    def test_endpoint_seen_count_increases(self):
        # آزمون مستقل از ترتیب اجرا: پایش را دو بار خودش انجام می‌دهد
        db.execute("DELETE FROM endpoints WHERE device_id=?", (self.device_id,))
        telemetry.ingest(self.device_id, self.outputs)
        telemetry.ingest(self.device_id, self.outputs)
        rows = {e["interface"]: e for e in telemetry.endpoint_list(self.device_id)}
        self.assertIn("GigabitEthernet1/0/1", rows)
        self.assertEqual(rows["GigabitEthernet1/0/1"]["seen_count"], 2)
        self.assertEqual(rows["GigabitEthernet1/0/1"]["ip"], "10.10.10.51")


# ======================================================= ترافیک پورت
TRAFFIC_OUT = (
    "GigabitEthernet1/0/1 is up, line protocol is up (connected)\n"
    "  5 minute input rate 5000 bits/sec, 6 packets/sec\n"
    "  5 minute output rate 7000 bits/sec, 8 packets/sec\n"
    "     1000 packets input, 100000 bytes\n"
    "     2000 packets output, 200000 bytes\n"
)


class TestInterfaceTraffic(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        db.init_db()
        db.execute("INSERT INTO devices(name, host, port, username, created_at, "
                   "updated_at) VALUES(?,?,?,?,?,?)",
                   ("TrafficDev", "10.0.0.11", 22, "n", db.now(), db.now()))
        cls.device_id = db.query_one(
            "SELECT id FROM devices WHERE name='TrafficDev'")["id"]

    def setUp(self):
        db.execute("DELETE FROM interface_traffic WHERE device_id=?", (self.device_id,))

    def test_ingest_stores_a_sample(self):
        count = telemetry._ingest_interface_traffic(self.device_id, TRAFFIC_OUT)
        self.assertEqual(count, 1)
        rows = telemetry.traffic_history(self.device_id, "GigabitEthernet1/0/1", 0)
        self.assertEqual(len(rows), 1)
        self.assertEqual(rows[0]["in_bps"], 5000)
        self.assertEqual(rows[0]["out_bps"], 7000)

    def test_multiple_ingests_accumulate_history(self):
        telemetry._ingest_interface_traffic(self.device_id, TRAFFIC_OUT)
        telemetry._ingest_interface_traffic(self.device_id, TRAFFIC_OUT)
        rows = telemetry.traffic_history(self.device_id, "GigabitEthernet1/0/1", 0)
        self.assertEqual(len(rows), 2)

    def test_empty_output_stores_nothing(self):
        self.assertEqual(telemetry._ingest_interface_traffic(self.device_id, ""), 0)

    def test_traffic_interfaces_lists_distinct_ports(self):
        telemetry._ingest_interface_traffic(self.device_id, TRAFFIC_OUT)
        self.assertIn("GigabitEthernet1/0/1", telemetry.traffic_interfaces(self.device_id))

    def test_history_filters_by_since_timestamp(self):
        telemetry._ingest_interface_traffic(self.device_id, TRAFFIC_OUT)
        future = db.now() + 1000
        rows = telemetry.traffic_history(self.device_id, "GigabitEthernet1/0/1", future)
        self.assertEqual(rows, [])

    def test_prune_removes_old_samples(self):
        old_ts = db.now() - 20 * 86400
        db.execute("INSERT INTO interface_traffic(device_id, interface, in_bps, out_bps, "
                   "in_bytes, out_bytes, ts) VALUES(?,?,?,?,?,?,?)",
                   (self.device_id, "Gi1/0/1", 1, 1, 1, 1, old_ts))
        telemetry._ingest_interface_traffic(self.device_id, TRAFFIC_OUT)
        removed = telemetry.prune_traffic(14)
        self.assertEqual(removed, 1)
        remaining = telemetry.traffic_history(self.device_id, "GigabitEthernet1/0/1", 0)
        self.assertEqual(len(remaining), 1)

    def test_full_ingest_pipeline_records_traffic(self):
        result = telemetry.ingest(self.device_id, {"status": "", "interfaces": TRAFFIC_OUT})
        self.assertEqual(result["traffic_rows"], 1)


# ==================================================== سلامت سخت‌افزار
CPU_SAMPLE = ("CPU utilization for five seconds: 8%/2%; one minute: 7%; "
             "five minutes: 6%\n")
MEMORY_SAMPLE = (
    "                Head    Total(b)     Used(b)     Free(b)   Lowest(b)  Largest(b)\n"
    "Processor   10A11AA0   521637412   123456789   398180623   390000000   380000000\n")
TEMP_SAMPLE = "Temperature Value: 35 Degree Celsius\nTemperature State: GREEN\n"
TRANSCEIVER_SAMPLE = (
    "Port   (Celsius)    (Volts)  (mA)      (dBm)       (dBm)\n"
    "------ -----------  -------  --------  ----------  ----------\n"
    "Gi1/0/1    34.0         3.30     6.6       -2.3        -3.9\n"
    "Gi1/0/2     N/A          N/A      N/A       N/A         N/A\n")


class TestDeviceHealth(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        db.init_db()
        db.execute("INSERT INTO devices(name, host, port, username, created_at, "
                   "updated_at) VALUES(?,?,?,?,?,?)",
                   ("HealthDev", "10.0.0.12", 22, "n", db.now(), db.now()))
        cls.device_id = db.query_one(
            "SELECT id FROM devices WHERE name='HealthDev'")["id"]

    def setUp(self):
        db.execute("DELETE FROM device_health WHERE device_id=?", (self.device_id,))

    def test_ingest_stores_cpu_memory_and_temperature(self):
        logged = telemetry._ingest_health(
            self.device_id, {"cpu": CPU_SAMPLE, "memory": MEMORY_SAMPLE, "environment": TEMP_SAMPLE})
        self.assertTrue(logged)
        latest = telemetry.latest_health(self.device_id)
        self.assertEqual(latest["cpu_5m"], 6)
        self.assertEqual(latest["mem_used_pct"], 24)
        self.assertEqual(latest["temp_celsius"], 35)

    def test_partial_data_still_logs_a_row(self):
        logged = telemetry._ingest_health(self.device_id, {"cpu": CPU_SAMPLE})
        self.assertTrue(logged)
        latest = telemetry.latest_health(self.device_id)
        self.assertEqual(latest["cpu_5m"], 6)
        self.assertEqual(latest["mem_used_pct"], 0)
        self.assertIsNone(latest["temp_celsius"])

    def test_no_data_logs_nothing(self):
        logged = telemetry._ingest_health(self.device_id, {})
        self.assertFalse(logged)
        self.assertIsNone(telemetry.latest_health(self.device_id))

    def test_history_accumulates_multiple_samples(self):
        telemetry._ingest_health(self.device_id, {"cpu": CPU_SAMPLE})
        telemetry._ingest_health(self.device_id, {"cpu": CPU_SAMPLE})
        history = telemetry.health_history(self.device_id, 0)
        self.assertEqual(len(history), 2)

    def test_prune_removes_old_samples(self):
        old_ts = db.now() - 40 * 86400
        db.execute("INSERT INTO device_health(device_id, cpu_5s, cpu_1m, cpu_5m, "
                   "mem_used_pct, temp_celsius, ts) VALUES(?,0,0,0,0,0,?)",
                   (self.device_id, old_ts))
        telemetry._ingest_health(self.device_id, {"cpu": CPU_SAMPLE})
        removed = telemetry.prune_health(30)
        self.assertEqual(removed, 1)
        self.assertEqual(len(telemetry.health_history(self.device_id, 0)), 1)

    def test_full_ingest_pipeline_logs_health(self):
        result = telemetry.ingest(self.device_id, {"status": "", "cpu": CPU_SAMPLE})
        self.assertTrue(result["health_logged"])


class TestTransceiverIngest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        db.init_db()
        db.execute("INSERT INTO devices(name, host, port, username, created_at, "
                   "updated_at) VALUES(?,?,?,?,?,?)",
                   ("SfpDev", "10.0.0.13", 22, "n", db.now(), db.now()))
        cls.device_id = db.query_one("SELECT id FROM devices WHERE name='SfpDev'")["id"]

    def setUp(self):
        db.execute("DELETE FROM transceiver_state WHERE device_id=?", (self.device_id,))

    def test_ingest_stores_only_present_transceivers(self):
        count = telemetry._ingest_transceivers(self.device_id, TRANSCEIVER_SAMPLE)
        self.assertEqual(count, 1)
        items = telemetry.transceiver_list(self.device_id)
        self.assertEqual(len(items), 1)
        self.assertEqual(items[0]["interface"], "GigabitEthernet1/0/1")
        self.assertEqual(items[0]["rx_dbm"], -3.9)

    def test_empty_output_does_not_wipe_existing_state(self):
        telemetry._ingest_transceivers(self.device_id, TRANSCEIVER_SAMPLE)
        telemetry._ingest_transceivers(self.device_id, "")
        self.assertEqual(len(telemetry.transceiver_list(self.device_id)), 1)

    def test_full_ingest_pipeline_records_transceivers(self):
        result = telemetry.ingest(
            self.device_id, {"status": "", "transceivers": TRANSCEIVER_SAMPLE})
        self.assertEqual(result["transceiver_rows"], 1)


# ==================================================== نقشه توپولوژی
CDP_TOPOLOGY_OUT = """-------------------------
Device ID: CoreSwitch.corp.local
Entry address(es):
  IP address: 10.77.88.1
Platform: cisco WS-C3850,  Capabilities: Switch
Interface: GigabitEthernet1/0/24,  Port ID (outgoing port): GigabitEthernet1/0/1
-------------------------
Device ID: UNKNOWN-PRINTER
Entry address(es):
  IP address: 10.77.88.99
Platform: HP LaserJet,  Capabilities: Host
Interface: GigabitEthernet1/0/5,  Port ID (outgoing port): eth0
"""


class TestTopology(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        db.init_db()

    # آدرس‌های اختصاصی این فایل آزمون — نباید با سایر فایل‌های آزمون (مثل
    # test_alerts.py که 10.0.0.1 را به‌عنوان آدرس عمومی آزمایشی استفاده
    # می‌کند) تداخل کند، چون پایگاه‌داده بین همه فایل‌های آزمون مشترک است.
    LEAF_HOST = "10.77.88.2"
    CORE_HOST = "10.77.88.1"

    def setUp(self):
        db.execute("DELETE FROM topology_links")
        db.execute("DELETE FROM devices WHERE name IN ('TopoLeaf', 'TopoCore', 'ByName')")
        db.execute("INSERT INTO devices(name, host, port, username, created_at, "
                   "updated_at) VALUES(?,?,?,?,?,?)",
                   ("TopoLeaf", self.LEAF_HOST, 22, "n", db.now(), db.now()))
        self.leaf_id = db.query_one(
            "SELECT id FROM devices WHERE name='TopoLeaf'")["id"]
        db.execute("INSERT INTO devices(name, host, port, username, created_at, "
                   "updated_at) VALUES(?,?,?,?,?,?)",
                   ("TopoCore", self.CORE_HOST, 22, "n", db.now(), db.now()))
        self.core_id = db.query_one(
            "SELECT id FROM devices WHERE name='TopoCore'")["id"]

    def test_ingest_creates_links(self):
        count = telemetry._ingest_topology(self.leaf_id, CDP_TOPOLOGY_OUT)
        self.assertEqual(count, 2)

    def test_matches_registered_device_by_ip(self):
        telemetry._ingest_topology(self.leaf_id, CDP_TOPOLOGY_OUT)
        row = db.query_one(
            "SELECT * FROM topology_links WHERE device_id=? AND local_interface=?",
            (self.leaf_id, "GigabitEthernet1/0/24"))
        self.assertEqual(row["neighbor_device_id"], self.core_id)
        self.assertEqual(row["neighbor_interface"], "GigabitEthernet1/0/1")

    def test_unregistered_neighbor_has_no_device_match(self):
        telemetry._ingest_topology(self.leaf_id, CDP_TOPOLOGY_OUT)
        row = db.query_one(
            "SELECT * FROM topology_links WHERE device_id=? AND local_interface=?",
            (self.leaf_id, "GigabitEthernet1/0/5"))
        self.assertIsNone(row["neighbor_device_id"])
        self.assertEqual(row["neighbor_name"], "UNKNOWN-PRINTER")

    def test_reingest_replaces_old_links(self):
        telemetry._ingest_topology(self.leaf_id, CDP_TOPOLOGY_OUT)
        telemetry._ingest_topology(self.leaf_id, "")
        rows = db.query("SELECT * FROM topology_links WHERE device_id=?", (self.leaf_id,))
        self.assertEqual(len(rows), 2, "خروجی خالی نباید لینک‌های قبلی را پاک کند")

    def test_empty_output_does_not_wipe_existing_links(self):
        telemetry._ingest_topology(self.leaf_id, CDP_TOPOLOGY_OUT)
        before = len(db.query("SELECT 1 FROM topology_links WHERE device_id=?",
                              (self.leaf_id,)))
        telemetry._ingest_topology(self.leaf_id, "")
        after = len(db.query("SELECT 1 FROM topology_links WHERE device_id=?",
                             (self.leaf_id,)))
        self.assertEqual(before, after)

    def test_match_by_hostname_short_name(self):
        db.execute("DELETE FROM devices WHERE name='ByName'")
        db.execute("INSERT INTO devices(name, host, port, username, created_at, "
                   "updated_at) VALUES(?,?,?,?,?,?)",
                   ("ByName", "", 22, "n", db.now(), db.now()))
        by_name_id = db.query_one("SELECT id FROM devices WHERE name='ByName'")["id"]
        cdp = """-------------------------
Device ID: ByName.corp.local
Interface: GigabitEthernet1/0/1,  Port ID (outgoing port): GigabitEthernet1/0/2
"""
        telemetry._ingest_topology(self.leaf_id, cdp)
        row = db.query_one(
            "SELECT * FROM topology_links WHERE device_id=? AND local_interface=?",
            (self.leaf_id, "GigabitEthernet1/0/1"))
        self.assertEqual(row["neighbor_device_id"], by_name_id)


# ==================================================== تاریخچه ویرایش
class TestIntentHistory(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        db.init_db()
        db.execute("INSERT INTO devices(name, host, port, username, created_at, "
                   "updated_at) VALUES(?,?,?,?,?,?)",
                   ("HistoryDev", "", 22, "", db.now(), db.now()))
        cls.device_id = db.query_one(
            "SELECT id FROM devices WHERE name='HistoryDev'")["id"]

    def test_diff_detects_scalar_change(self):
        changes = history.diff_intent({"system": {"hostname": "A"}},
                                      {"system": {"hostname": "B"}})
        self.assertEqual(len(changes), 1)
        self.assertEqual(changes[0]["path"], "system.hostname")
        self.assertEqual(changes[0]["before"], "A")
        self.assertEqual(changes[0]["after"], "B")

    def test_secrets_are_masked(self):
        changes = history.diff_intent({"system": {"enable_secret": "old"}},
                                      {"system": {"enable_secret": "NewSecret123"}})
        self.assertEqual(changes[0]["before"], "••••••")
        self.assertEqual(changes[0]["after"], "••••••")
        self.assertNotIn("NewSecret123", str(changes))

    def test_mask_secret_fields_replaces_nested_secrets(self):
        """برای نقش «بیننده»: هیچ رمز واقعی نباید در خروجی باقی بماند."""
        intent = {
            "system": {"enable_secret": "TopSecret123", "hostname": "SW1",
                       "users": [{"username": "a", "secret": "UserPass123"},
                                 {"username": "b", "secret": ""}]},
            "aaa": {"radius_servers": [{"name": "R1", "key": "RadiusKey123"}]},
        }
        masked = history.mask_secret_fields(intent)
        self.assertEqual(masked["system"]["hostname"], "SW1")
        self.assertNotEqual(masked["system"]["enable_secret"], "TopSecret123")
        self.assertEqual(masked["system"]["enable_secret"], history.MASK_PLACEHOLDER)
        self.assertEqual(masked["system"]["users"][0]["secret"], history.MASK_PLACEHOLDER)
        self.assertEqual(masked["system"]["users"][1]["secret"], "",
                         "رمز خالی باید خالی بماند تا هشدار «رمز تعیین نشده» درست کار کند")
        self.assertEqual(masked["aaa"]["radius_servers"][0]["key"], history.MASK_PLACEHOLDER)
        dumped = str(masked)
        self.assertNotIn("TopSecret123", dumped)
        self.assertNotIn("UserPass123", dumped)
        self.assertNotIn("RadiusKey123", dumped)

    def test_mask_secret_fields_does_not_mutate_original(self):
        intent = {"system": {"enable_secret": "Real123"}}
        history.mask_secret_fields(intent)
        self.assertEqual(intent["system"]["enable_secret"], "Real123")

    def test_mask_placeholder_passes_secret_validator(self):
        """مقدار پوششی باید از اعتبارسنج رمز هم عبور کند تا تولید پیکربندی
        پیش‌نمایش برای «بیننده» با خطا متوقف نشود."""
        self.assertEqual(V.secret(history.MASK_PLACEHOLDER, "رمز", min_len=10),
                         history.MASK_PLACEHOLDER)

    def test_masked_intent_generates_without_secret_leak_in_config(self):
        it = schema.new_intent()
        it["system"]["hostname"] = "SW-MASK-TEST"
        it["system"]["enable_secret"] = "RealEnableSecret99"
        it["system"]["users"] = [{"username": "netadmin", "privilege": 15,
                                  "secret": "RealUserSecret99", "algorithm": "sha256"}]
        masked_it = history.mask_secret_fields(it)
        cfg = generator.generate(masked_it, ["system"])["config"]
        self.assertNotIn("RealEnableSecret99", cfg)
        self.assertNotIn("RealUserSecret99", cfg)
        self.assertIn("enable algorithm-type sha256 secret", cfg)

    def test_boolean_rendered_in_persian(self):
        changes = history.diff_intent({"a": False}, {"a": True})
        self.assertEqual(changes[0]["after"], "فعال")
        self.assertEqual(changes[0]["before"], "غیرفعال")

    def test_list_length_change_reported(self):
        changes = history.diff_intent({"v": [1, 2]}, {"v": [1, 2, 3]})
        self.assertEqual(changes[0]["before"], "2 مورد")
        self.assertEqual(changes[0]["after"], "3 مورد")

    def test_record_and_fetch(self):
        before = {"system": {"hostname": "OLD"}}
        after = {"system": {"hostname": "NEW"}}
        entry_id = history.record(self.device_id, before, after, ["system"], "ebi")
        self.assertIsNotNone(entry_id)
        entry = history.get_entry(entry_id)
        self.assertEqual(entry["created_by"], "ebi")
        self.assertEqual(entry["section_titles"], ["سیستم و هویت"])
        self.assertEqual(entry["payload"], after)

    def test_no_record_when_unchanged(self):
        same = {"system": {"hostname": "SAME"}}
        self.assertIsNone(history.record(self.device_id, same, same, ["system"], "x"))

    def test_prune_keeps_newest(self):
        db.execute("DELETE FROM intent_history WHERE device_id=?", (self.device_id,))
        for i in range(30):
            history.record(self.device_id, {"n": i}, {"n": i + 1}, ["system"], "x")
        history.prune(self.device_id, 20)
        rows = history.list_history(self.device_id, 100)
        self.assertEqual(len(rows), 20)


if __name__ == "__main__":
    unittest.main()
