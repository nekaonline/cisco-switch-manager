"""آزمون اعتبارسنج‌ها — خط دفاعی اول در برابر تزریق فرمان."""
import unittest

from app import validators as V


class TestInjectionGuards(unittest.TestCase):
    """هیچ ورودی حاوی کاراکتر شکستن خط یا جداکننده نباید پذیرفته شود."""

    PAYLOADS = [
        "SW01\nreload",
        "SW01\rno aaa new-model",
        "SW01;erase startup-config",
        "SW01|include secret",
        "SW01`id`",
        "SW01\x00",
        "SW01$(whoami)",
    ]

    def test_hostname_rejects_payloads(self):
        for payload in self.PAYLOADS:
            with self.subTest(payload=payload):
                with self.assertRaises(V.ValidationError):
                    V.hostname(payload)

    def test_safe_text_rejects_payloads(self):
        for payload in self.PAYLOADS:
            with self.subTest(payload=payload):
                with self.assertRaises(V.ValidationError):
                    V.safe_text(payload, "توضیح", allow_empty=False)

    def test_description_rejects_question_mark(self):
        # علامت سؤال در CLI سیسکو راهنما را فعال می‌کند و خط را می‌شکند
        with self.assertRaises(V.ValidationError):
            V.safe_text("port?", "توضیح", allow_empty=False)

    def test_banner_strips_delimiter(self):
        self.assertNotIn("^", V.banner_text("خوش آمدید ^ پایان"))

    def test_device_path_allows_dollar_only_in_path(self):
        self.assertEqual(V.device_path("flash:/archive/$h-config", "مسیر"),
                         "flash:/archive/$h-config")
        with self.assertRaises(V.ValidationError):
            V.device_path("flash:/x;reload", "مسیر")


class TestNetworkValidators(unittest.TestCase):
    def test_ipv4(self):
        self.assertEqual(V.ipv4("10.0.0.1", "ip"), "10.0.0.1")
        for bad in ("999.1.1.1", "10.0.0", "ten.0.0.1", "10.0.0.1/24"):
            with self.subTest(bad=bad), self.assertRaises(V.ValidationError):
                V.ipv4(bad, "ip")

    def test_mask_must_be_contiguous(self):
        self.assertEqual(V.ipv4_mask("255.255.254.0", "mask"), "255.255.254.0")
        with self.assertRaises(V.ValidationError):
            V.ipv4_mask("255.0.255.0", "mask")

    def test_ipv4_or_cidr_accepts_host_and_aligned_network(self):
        self.assertEqual(V.ipv4_or_cidr("10.0.0.5", "src"), "10.0.0.5")
        self.assertEqual(V.ipv4_or_cidr("10.99.0.0/24", "src"), "10.99.0.0/24")
        self.assertEqual(V.ipv4_or_cidr("0.0.0.0/0", "src"), "0.0.0.0/0")

    def test_ipv4_or_cidr_rejects_host_bits_set(self):
        """اشتباه تایپی در پیشوند شبکه (مثل ۱۰.۰.۰.۵/۲۴ به‌جای ۱۰.۰.۰.۰/۲۴) نباید
        بی‌صدا دامنه یک قاعده ACL امنیتی را به کل زیرشبکه گسترش دهد."""
        with self.assertRaises(V.ValidationError):
            V.ipv4_or_cidr("10.0.0.5/24", "src")
        with self.assertRaises(V.ValidationError):
            V.ipv4_or_cidr("192.168.1.100/28", "src")

    def test_vlan_reserved_range_rejected(self):
        self.assertEqual(V.vlan_id(10), 10)
        for bad in (0, 1002, 1005, 4095):
            with self.subTest(bad=bad), self.assertRaises(V.ValidationError):
                V.vlan_id(bad)

    def test_vlan_list_parsing_and_compaction(self):
        self.assertEqual(V.vlan_list("10,11,12,20"), [10, 11, 12, 20])
        self.assertEqual(V.vlan_list("10-13 20"), [10, 11, 12, 13, 20])
        self.assertEqual(V.compact_vlan_list([10, 11, 12, 20, 21]), "10-12,20-21")
        self.assertEqual(V.compact_vlan_list([]), "")
        with self.assertRaises(V.ValidationError):
            V.vlan_list("20-10")

    def test_interface_abbreviation_expansion(self):
        self.assertEqual(V.interface_name("gi1/0/1"), "GigabitEthernet1/0/1")
        self.assertEqual(V.interface_name("Te1/1/8"), "TenGigabitEthernet1/1/8")
        self.assertEqual(V.short_interface("GigabitEthernet1/0/1"), "Gi1/0/1")
        with self.assertRaises(V.ValidationError):
            V.interface_name("Gi1/0/1 ; reload")

    def test_mac_normalisation(self):
        for raw in ("00aa.bb11.2233", "00:aa:bb:11:22:33", "00-AA-BB-11-22-33"):
            with self.subTest(raw=raw):
                self.assertEqual(V.mac_address(raw), "00aa.bb11.2233")
        with self.assertRaises(V.ValidationError):
            V.mac_address("00aa.bb11")


class TestPasswordPolicy(unittest.TestCase):
    def test_strong_password_accepted(self):
        ok, _ = V.password_strength("Netw0rk!Admin2024")
        self.assertTrue(ok)

    def test_weak_passwords_rejected(self):
        for bad in ("short1!", "alllowercase123", "cisco", "password"):
            with self.subTest(bad=bad):
                ok, msg = V.password_strength(bad)
                self.assertFalse(ok)
                self.assertTrue(msg)

    def test_device_secret_minimum_length(self):
        with self.assertRaises(V.ValidationError):
            V.secret("short", "رمز", min_len=10, allow_empty=False)


if __name__ == "__main__":
    unittest.main()
