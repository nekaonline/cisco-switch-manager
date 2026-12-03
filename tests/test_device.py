"""آزمون فهرست سیاه دستورها — آخرین خط دفاعی پیش از ارسال به سوئیچ زنده.

این فایل عمداً جامع است: هر دستوری که سامانه هرگز نباید به یک سوئیچ زنده
ارسال کند باید اینجا پوشش داده شود، و هر دستور امنِ تولیدشده توسط موتور
تولید نباید به‌اشتباه مسدود شود (کاذب-مثبت روی چرخه عادی اعمال پیکربندی
اختلال ایجاد می‌کند).
"""
import unittest

from app import device as dev


class TestForbiddenCommandsBlocked(unittest.TestCase):
    """هر دسته دستور خطرناک باید با حروف کوچک/بزرگ و فاصله ابتدایی مسدود شود."""

    DANGEROUS = [
        "erase startup-config",
        "erase nvram:",
        "format flash:",
        "delete flash:/old-config.cfg",
        "delete /force /recursive flash:",
        "squeeze flash:",
        "write erase",
        "reload",
        "reload now",
        "boot system flash:/bad-image.bin",
        "copy running-config flash:/x.cfg",
        "copy tftp://1.2.3.4/x flash:",
        "copy running-config nvram:",
        "copy running-config bootflash:",
        "archive tar /create flash:backup.tar flash:",
        "test cable-diagnostics tdr interface Gi1/0/1",
        "tclsh",
        "event manager applet BADAPPLET",
        "license clear all",
        "license boot level ipservices",
        "upgrade rom-monitor",
        "software install file flash:new.bin",
        "crypto key zeroize rsa",
        "factory-reset all",
        "clear config all",
    ]

    def test_each_dangerous_command_is_blocked(self):
        for cmd in self.DANGEROUS:
            with self.subTest(cmd=cmd):
                self.assertEqual(dev.check_commands([cmd]), [cmd])

    def test_blocked_regardless_of_case(self):
        for cmd in ("ERASE STARTUP-CONFIG", "Write Erase", "RELOAD", "TCLSH"):
            with self.subTest(cmd=cmd):
                self.assertEqual(dev.check_commands([cmd]), [cmd])

    def test_blocked_with_leading_whitespace(self):
        """دستورهای داخل یک بلوک تودرتو (مثل زیرِ interface) هم باید بررسی شوند."""
        for cmd in ("   erase startup-config", "  write erase", "\tdelete flash:"):
            with self.subTest(cmd=repr(cmd)):
                self.assertEqual(dev.check_commands([cmd]), [cmd])

    def test_embedded_newline_or_carriage_return_blocked(self):
        """تزریق فرمان با کاراکتر خط‌جدید داخل یک مقدار متنی."""
        self.assertEqual(
            dev.check_commands([" description ok\nreload"]), [" description ok\nreload"])
        self.assertEqual(
            dev.check_commands([" description ok\rreload"]), [" description ok\rreload"])

    def test_multiple_commands_all_blocked_ones_reported(self):
        cmds = ["interface Gi1/0/1", " shutdown", "erase startup-config", "end"]
        blocked = dev.check_commands(cmds)
        self.assertEqual(blocked, ["erase startup-config"])


class TestSafeCommandsNotBlocked(unittest.TestCase):
    """دستورهای عادیِ تولیدشده توسط موتور تولید نباید کاذب-مثبت بگیرند."""

    SAFE = [
        "interface GigabitEthernet1/0/1",
        " switchport mode access",
        " switchport access vlan 10",
        " switchport port-security",
        " switchport port-security maximum 3",
        " no shutdown",
        " shutdown",
        "hostname SW-TEST-01",
        "ip ssh version 2",
        "crypto key generate rsa modulus 4096 label SSH-KEY",
        "banner motd ^",
        "no ip http server",
        "no cdp run",
        "line vty 0 15",
        " transport input ssh",
        "spanning-tree mode rapid-pvst",
        "ip access-list standard ACL-MGMT-ACCESS",
        " permit host 10.0.0.5",
        "end",
        "!",
        "reload in 5",
        "reload at 02:00",
        "reload cancel",
        "copy running-config startup-config",
        "clear counters GigabitEthernet1/0/1",
        "clear mac address-table dynamic",
    ]

    def test_no_safe_command_is_blocked(self):
        blocked = dev.check_commands(self.SAFE)
        self.assertEqual(blocked, [])

    def test_safety_reload_variants_explicitly_allowed(self):
        """این‌ها مکانیسم «شبکه ایمن بازگشت» هستند؛ نباید هرگز مسدود شوند."""
        for cmd in ("reload in 1", "reload in 60", "reload at 03:30", "reload cancel"):
            with self.subTest(cmd=cmd):
                self.assertEqual(dev.check_commands([cmd]), [])

    def test_commands_mentioning_flash_but_not_writing_are_allowed(self):
        self.assertEqual(dev.check_commands(["ip ssh rsa keypair-name SSH-KEY"]), [])


class TestSwitchSessionApplyGuards(unittest.TestCase):
    def test_apply_rejects_commands_containing_blocked_entry(self):
        session = dev.SwitchSession.__new__(dev.SwitchSession)
        with self.assertRaises(dev.DeviceError):
            session.apply(["interface Gi1/0/1", "erase startup-config"])

    def test_send_rejects_blocked_single_command(self):
        session = dev.SwitchSession.__new__(dev.SwitchSession)
        with self.assertRaises(dev.DeviceError):
            session.send("write erase")


if __name__ == "__main__":
    unittest.main()
