"""آزمون‌های واحد برای مسیرهای محدود Huawei VRP و guardهای ایمنی."""
import unittest
from unittest import mock

from app import backup, parser, platforms, telemetry
from app import device as dev
from app.huawei_generator import generate
from app.schema import new_intent

VRP_CONFIG = """sysname S5735-LAB
undo dns resolve
vlan batch 10 20 to 22
#
vlan 10
 name USERS
#
interface Vlanif10
 description USERS-GW
 ip address 10.10.10.1 255.255.255.0
 undo shutdown
#
interface GE0/0/1
 description DESK-01
 port link-type access
 port default vlan 10
 stp edged-port enable
 port-security enable
 port-security max-mac-num 2
 port-security protect-action restrict
 undo shutdown
#
ip route-static 0.0.0.0 0.0.0.0 10.10.10.254
ntp-service unicast-server 10.10.10.20
info-center loghost 10.10.10.30
return
"""


class TestHuaweiPlatformAndParsing(unittest.TestCase):
    def test_netmiko_mapping_is_explicit(self):
        platform = platforms.get_platform("huawei_vrp")
        self.assertEqual(platform.vendor, "huawei")
        self.assertEqual(platform.netmiko_type, "huawei_vrpv8")
        params = dev._conn_params(
            {"device_type": "huawei_vrp", "host": "192.0.2.1", "port": 22,
             "username": "netadmin"}, "secret", "")
        self.assertEqual(params["device_type"], "huawei_vrpv8")

    def test_vrp_config_is_parsed_into_shared_intent(self):
        parsed = parser.parse_config(VRP_CONFIG)
        facts, intent = parsed["facts"], parsed["intent"]
        self.assertEqual(facts["vendor"], "huawei")
        self.assertEqual(facts["hostname"], "S5735-LAB")
        self.assertEqual(facts["platform"], "huawei_s57xx")
        self.assertIn({"id": 10, "name": "USERS"}, facts["vlans"])
        self.assertEqual(intent["meta"]["platform"], "huawei_s57xx")
        self.assertEqual(intent["system"]["ntp"]["servers"][0]["ip"], "10.10.10.20")
        self.assertEqual(intent["monitoring"]["logging"]["hosts"][0]["ip"],
                         "10.10.10.30")
        svi = next(row for row in facts["interfaces"] if row["name"] == "Vlan10")
        self.assertEqual(svi["ip_address"], "10.10.10.1")
        port = next(row for row in facts["interfaces"]
                    if row["raw_name"] == "GE0/0/1")
        self.assertEqual(port["name"], "GigabitEthernet0/0/1")
        self.assertEqual(port["mode"], "access")
        self.assertTrue(port["port_security"])

    def test_platform_aware_live_output_parsers(self):
        status = parser.parse_interface_status(
            "Interface                         PHY   Protocol\n"
            "GE0/0/1                           up    up\n"
            "GE0/0/2                           down  down\n"
            "GE0/0/3                           *down down\n")
        self.assertEqual([row["status"] for row in status],
                         ["connected", "notconnect", "disabled"])

        macs = parser.parse_mac_table(
            "MAC Address       VLAN/VSI/BD   Learned-From        Type\n"
            "0000-5e00-0101    10            GE0/0/1             dynamic\n")
        self.assertEqual(len(macs), 1)
        self.assertEqual(macs[0]["vlan"], "10")
        self.assertEqual(macs[0]["port"], "GE0/0/1")

        vlans = dev.parse_vlan_brief(
            "VID  Type  Status  Ports\n"
            "10   common enable  GE0/0/1\n")
        self.assertEqual(vlans[0]["id"], 10)
        self.assertIn("GE0/0/1", vlans[0]["ports"])

        neighbors = dev.parse_cdp_neighbors(
            "LLDP neighbor-information of port 1[GigabitEthernet0/0/1]:\n"
            "  System name : access-02\n"
            "  Management address : 10.0.0.2\n"
            "  Port ID : GE0/0/24\n"
            "  System description : Huawei S5735\n")
        self.assertEqual(len(neighbors), 1)
        self.assertEqual(neighbors[0]["device"], "access-02")
        self.assertEqual(neighbors[0]["local_port"], "GigabitEthernet0/0/1")
        self.assertEqual(neighbors[0]["remote_port"], "GE0/0/24")

    def test_vrp_version_facts_include_version_model_and_serial(self):
        facts = parser.parse_version(
            "Huawei Versatile Routing Platform Software\n"
            "VRP (R) software, Version 8.220 (S5735 V200R022C00SPC500)\n"
            "Board Type : S5735-L24T4S-A1\nESN: 2102350ABC123456\n")
        self.assertEqual(facts["vendor"], "huawei")
        self.assertEqual(facts["model"], "S5735-L24T4S-A1")
        self.assertIn("V200R022C00SPC500", facts["version"])
        self.assertEqual(facts["serial"], "2102350ABC123456")

    def test_running_config_uses_vrp_command_without_ios_paging_command(self):
        session = dev.SwitchSession.__new__(dev.SwitchSession)
        session.is_huawei = True
        session.send = mock.Mock(return_value=VRP_CONFIG)
        result = session.running_config()
        self.assertEqual(result, VRP_CONFIG)
        session.send.assert_called_once_with(
            "display current-configuration", read_timeout=180)

    def test_huawei_running_config_rejection_fails_closed(self):
        session = dev.SwitchSession.__new__(dev.SwitchSession)
        session.is_huawei = True
        session.send = mock.Mock(return_value="Error: Unrecognized command found at '^'")
        with self.assertRaisesRegex(dev.DeviceError, "پذیرفته نشد"):
            session.running_config()

    def test_ios_banner_percent_line_is_not_misread_as_a_cli_error(self):
        session = dev.SwitchSession.__new__(dev.SwitchSession)
        session.is_huawei = False
        raw = "hostname SW\n!\n!\n!\n!\n% maintenance notice\nend\n"
        session.send = mock.Mock(return_value=raw)
        self.assertEqual(session.send_for("running_config"), raw)

    def test_unverified_huawei_diagnostic_fails_closed(self):
        session = dev.SwitchSession.__new__(dev.SwitchSession)
        session.is_huawei = True
        session.send = mock.Mock()
        with self.assertRaises(dev.DeviceError):
            session.send_for("interface_counters")
        session.send.assert_not_called()

    def test_unverified_vrp_diagnostic_fails_before_cli(self):
        session = dev.SwitchSession.__new__(dev.SwitchSession)
        session.is_huawei = True
        session.send = mock.Mock()
        with self.assertRaisesRegex(dev.DeviceError, "پشتیبانی/تأیید نشده"):
            session.send_for("port_security")
        session.send.assert_not_called()

    def test_unknown_platform_telemetry_fails_before_opening_a_session(self):
        device = {"id": 46, "device_type": "future_vendor"}
        with (mock.patch.object(telemetry.dev, "SwitchSession") as session,
              self.assertRaisesRegex(dev.DeviceError, "پلتفرم دستگاه ناشناخته")):
            telemetry.collect(device, "password", "secret")
        session.assert_not_called()

    def test_telemetry_collect_is_bounded_and_reports_omitted_metrics(self):
        device = {"id": 45, "device_type": "huawei_vrp"}
        session = mock.MagicMock()
        session.__enter__.return_value = session
        session.send_for.side_effect = lambda operation, **kwargs: f"sample:{operation}"
        with (mock.patch.object(telemetry.dev, "SwitchSession", return_value=session),
              mock.patch.object(telemetry, "ingest", return_value={"ports": 2}) as ingest):
            result = telemetry.collect(device, "password", "secret")

        operations = [call.args[0] for call in session.send_for.call_args_list]
        self.assertEqual(operations, list(telemetry.HUAWEI_TELEMETRY_OPERATIONS))
        self.assertEqual(ingest.call_args.args[0], device["id"])
        self.assertEqual(set(ingest.call_args.args[1]), set(operations))
        self.assertEqual(result["not_collected_operations"], [
            operation for operation in telemetry.CISCO_TELEMETRY_OPERATIONS
            if operation not in telemetry.HUAWEI_TELEMETRY_OPERATIONS])
        self.assertEqual(result["failed_operations"], [])
        self.assertTrue(result["warnings"])


class TestHuaweiPreviewGenerator(unittest.TestCase):
    def test_generates_only_bounded_preview_and_never_marks_it_applyable(self):
        intent = new_intent()
        intent["system"].update({"hostname": "S5735-LAB", "domain_name": ""})
        intent["management"].update({"mgmt_vlan": 10, "mgmt_ip": "10.10.10.2",
                                     "mgmt_mask": "255.255.255.0"})
        intent["vlans"]["list"] = [{
            "id": 10, "name": "USERS", "type": "data",
            "svi": {"enabled": False, "ip": "", "mask": "255.255.255.0",
                    "description": ""},
        }]
        intent["interfaces"]["list"] = [{
            "name": "GigabitEthernet0/0/1", "role": "access-user",
            "description": "DESK-01", "enabled": True, "access_vlan": 10,
            "voice_vlan": 0, "native_vlan": 0, "allowed_vlans": "",
            "port_security": False, "portfast": True, "bpduguard": False,
        }]
        intent["routing"]["static_routes"] = [{
            "network": "192.0.2.0", "mask": "255.255.255.0",
            "next_hop": "10.10.10.254", "distance": 60,
        }]
        intent["monitoring"]["logging"]["hosts"] = [
            {"ip": "10.10.10.30", "transport": "udp", "port": 514}]

        result = generate(intent, target_version="V200R022C00SPC500")
        self.assertEqual(result["errors"], [])
        self.assertFalse(result["safe_to_apply"])
        self.assertEqual(result["target_vendor"], "huawei")
        self.assertEqual(result["target_version"], "V200R022C00SPC500")
        for expected in (
                "sysname S5735-LAB", "vlan batch 10", "interface Vlanif10",
                "interface GigabitEthernet0/0/1", "port link-type access",
                "ip route-static 192.0.2.0 255.255.255.0 10.10.10.254",
                "info-center loghost 10.10.10.30"):
            with self.subTest(command=expected):
                self.assertIn(expected, result["config"])
        self.assertNotIn("switchport", result["config"])
        self.assertNotIn("hostname S5735-LAB", result["config"])
        self.assertTrue(any("فقط پیش‌نمایش" in warning
                            for warning in result["warnings"]))

    def test_invalid_vty_or_implicit_all_trunk_is_rejected(self):
        intent = new_intent()
        intent["management"]["vty"]["lines"] = "0 16"
        invalid_vty = generate(intent)
        self.assertTrue(any(error["field"] == "محدوده VTY"
                            for error in invalid_vty["errors"]))
        self.assertFalse(invalid_vty["safe_to_apply"])

        intent = new_intent()
        intent["interfaces"]["list"] = [{
            "name": "GigabitEthernet0/0/1", "role": "uplink",
            "allowed_vlans": "all", "native_vlan": 1,
        }]
        invalid_trunk = generate(intent)
        self.assertTrue(any("VLANهای trunk" in error["field"]
                            for error in invalid_trunk["errors"]))
        self.assertFalse(invalid_trunk["safe_to_apply"])

    def test_only_requested_sections_are_emitted_and_unknown_is_error(self):
        intent = new_intent()
        partial = generate(intent, ["system"])
        self.assertEqual([sec["key"] for sec in partial["sections"]], ["system"])
        unknown = generate(intent, ["not-a-section"])
        self.assertTrue(unknown["errors"])
        self.assertFalse(unknown["safe_to_apply"])


class TestHuaweiWriteSafety(unittest.TestCase):
    def test_low_level_apply_rejects_every_huawei_write_before_netmiko(self):
        session = dev.SwitchSession.__new__(dev.SwitchSession)
        session.is_huawei = True
        session.conn = mock.Mock()
        with (mock.patch.object(dev, "READ_ONLY_MODE", False),
              self.assertRaisesRegex(dev.DeviceError, "Huawei VRP.*غیرفعال")):
            session.apply(["sysname S5735-LAB"], save=True)
        session.conn.send_config_set.assert_not_called()
        session.conn.save_config.assert_not_called()

    def test_vrp_restore_commands_drop_view_markers(self):
        commands = backup.restore_commands(
            "sysname S5735-LAB\n#\ninterface GE0/0/1\n port link-type access\n#\nreturn\n")
        self.assertEqual(commands, ["sysname S5735-LAB", "interface GE0/0/1",
                                    " port link-type access"])

    def test_raw_huawei_restore_is_rejected_before_opening_a_session(self):
        raw = "sysname S5735-LAB\nundo dns resolve\nreturn\n"
        snapshot = {"id": 7, "raw_config": raw, "checksum": backup.checksum(raw)}
        device_row = {"id": 1, "device_type": "huawei_vrp", "host": "192.0.2.10"}
        with (mock.patch.object(backup.dev, "SwitchSession") as session,
              self.assertRaisesRegex(dev.DeviceError, "بازگردانی خام VRP")):
            backup.restore(device_row, "", "", snapshot, "tester")
        session.assert_not_called()

    def test_cisco_configure_replace_helper_rejects_huawei_session(self):
        session = mock.Mock(is_huawei=True)
        with self.assertRaisesRegex(dev.DeviceError, "برای Huawei VRP"):
            backup._restore_replace(session, "sysname S5735-LAB", 0, True)


if __name__ == "__main__":
    unittest.main()
