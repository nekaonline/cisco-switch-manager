"""آزمون سازگاری چندسکویی (ویندوز / لینوکس / مک)."""
import os
import pathlib
import subprocess
import tempfile
import unittest
from unittest import mock

os.environ.setdefault("CSM_DATA_DIR", tempfile.mkdtemp(prefix="csm-plat-"))

from app import auth, cryptobox, platforms
from app import device as dev

ROOT = pathlib.Path(__file__).resolve().parent.parent

WINDOWS_ARP = """
Interface: 10.0.0.10 --- 0xb
  Internet Address      Physical Address      Type
  10.0.0.1              aa-bb-cc-11-22-33     dynamic
  10.0.0.5              de-ad-be-ef-00-11     dynamic
  10.0.0.255            ff-ff-ff-ff-ff-ff     static
"""

LINUX_ARP = """Address                  HWtype  HWaddress           Flags Mask  Iface
10.0.0.5                 ether   de:ad:be:ef:00:11   C           eth0
"""

MACOS_ARP = "? (10.0.0.5) at de:ad:be:ef:0:11 on en0 ifscope [ethernet]\n"


class TestPlatformRegistry(unittest.TestCase):
    def test_empty_device_type_keeps_legacy_cisco_default(self):
        self.assertEqual(platforms.get_platform(None).device_type, "cisco_ios")
        self.assertEqual(platforms.get_platform("").vendor, "cisco")

    def test_unknown_device_type_is_not_mapped_to_cisco(self):
        self.assertEqual(platforms.vendor_for_device_type("future_vendor"), "unknown")
        self.assertFalse(platforms.is_cisco("future_vendor"))
        with self.assertRaisesRegex(ValueError, "پشتیبانی نمی‌شود"):
            platforms.get_platform("future_vendor")

    def test_switch_session_rejects_unknown_platform_before_connection(self):
        with (mock.patch.object(dev, "NETMIKO_AVAILABLE", True),
              self.assertRaisesRegex(dev.DeviceError, "پشتیبانی نمی‌شود")):
            dev.SwitchSession({"device_type": "future_vendor", "host": "192.0.2.1",
                               "username": "admin"}, "secret", "")

    def test_vendor_detection_is_mixed_aware_and_ignores_comment_text(self):
        self.assertEqual(platforms.detect_vendor("  hostname EDGE-1\ninterface Vlan10\n"),
                         "cisco")
        self.assertEqual(platforms.detect_vendor("sysname EDGE-2\ninterface GE0/0/1\n"),
                         "huawei")
        self.assertEqual(platforms.detect_vendor("! hostname only in a comment\n"),
                         "unknown")
        self.assertEqual(platforms.detect_vendor(
            "hostname EDGE-1\nsysname EDGE-2\n"), "mixed")


class TestArpParsing(unittest.TestCase):
    """الگوی ARP باید هر سه قالب ویندوز، لینوکس و مک را بپذیرد."""

    def _run(self, output: str, windows: bool) -> str:
        auth._MAC_CACHE.clear()
        completed = subprocess.CompletedProcess(args=[], returncode=0, stdout=output)
        with mock.patch.object(auth, "IS_WINDOWS", windows), \
             mock.patch.object(auth.subprocess, "run", return_value=completed):
            return auth._mac_from_arp_command("10.0.0.5")

    def test_windows_format(self):
        self.assertEqual(self._run(WINDOWS_ARP, True), "de:ad:be:ef:00:11")

    def test_linux_format(self):
        self.assertEqual(self._run(LINUX_ARP, False), "de:ad:be:ef:00:11")

    def test_macos_format_with_short_octets(self):
        # مک اکتت‌ها را بدون صفر ابتدایی چاپ می‌کند؛ باید نرمال‌سازی شود
        self.assertEqual(self._run(MACOS_ARP, False), "de:ad:be:ef:00:11")

    def test_mac_normalisation(self):
        self.assertEqual(auth.normalize_mac("AA-BB-CC-11-22-33"), "aa:bb:cc:11:22:33")
        self.assertEqual(auth.normalize_mac("de:ad:be:ef:0:11"), "de:ad:be:ef:00:11")
        self.assertEqual(auth.normalize_mac("not-a-mac"), "")
        self.assertEqual(auth.normalize_mac("aa:bb:cc"), "")

    def test_ip_is_not_truncated(self):
        """پیشوند خط نباید بخشی از آدرس IP را ببلعد."""
        m = auth._ARP_LINE.match("10.0.0.5              de-ad-be-ef-00-11     dynamic")
        self.assertIsNotNone(m)
        self.assertEqual(m.group(1), "10.0.0.5")

    def test_zero_mac_is_ignored(self):
        output = "10.0.0.5   ether   00:00:00:00:00:00   C   eth0\n"
        self.assertEqual(self._run(output, False), "")

    def test_unknown_ip_returns_empty(self):
        auth._MAC_CACHE.clear()
        completed = subprocess.CompletedProcess(args=[], returncode=0, stdout=WINDOWS_ARP)
        with mock.patch.object(auth, "IS_WINDOWS", True), \
             mock.patch.object(auth.subprocess, "run", return_value=completed):
            self.assertEqual(auth._mac_from_arp_command("10.0.0.99"), "")

    def test_uses_correct_switch_per_platform(self):
        captured = {}

        def fake_run(args, **_kwargs):
            captured["args"] = args
            return subprocess.CompletedProcess(args=args, returncode=0, stdout="")

        for windows, expected in ((True, "-a"), (False, "-n")):
            with self.subTest(windows=windows):
                with mock.patch.object(auth, "IS_WINDOWS", windows), \
                     mock.patch.object(auth.subprocess, "run", fake_run):
                    auth._mac_from_arp_command("10.0.0.5")
                self.assertEqual(captured["args"][1], expected)

    def test_missing_arp_binary_is_handled(self):
        auth._MAC_CACHE.clear()
        with mock.patch.object(auth.subprocess, "run", side_effect=FileNotFoundError):
            self.assertEqual(auth._mac_from_arp_command("10.0.0.5"), "")

    def test_timeout_is_handled(self):
        auth._MAC_CACHE.clear()
        with mock.patch.object(auth.subprocess, "run",
                               side_effect=subprocess.TimeoutExpired("arp", 2)):
            self.assertEqual(auth._mac_from_arp_command("10.0.0.5"), "")

    def test_proc_reader_safe_when_absent(self):
        # روی ویندوز /proc/net/arp وجود ندارد؛ تابع نباید خطا بدهد
        with mock.patch.object(auth.Path, "exists", return_value=False):
            self.assertEqual(auth._mac_from_proc("10.0.0.5"), "")

    def test_localhost_short_circuits(self):
        auth._MAC_CACHE.clear()
        with mock.patch.object(auth.subprocess, "run") as runner:
            self.assertEqual(auth.client_mac("127.0.0.1"), "")
            runner.assert_not_called()

    def test_result_is_cached(self):
        auth._MAC_CACHE.clear()
        completed = subprocess.CompletedProcess(args=[], returncode=0, stdout=LINUX_ARP)
        with mock.patch.object(auth, "IS_WINDOWS", False), \
             mock.patch.object(auth.Path, "exists", return_value=False), \
             mock.patch.object(auth.subprocess, "run",
                               return_value=completed) as runner:
            first = auth.client_mac("10.0.0.5")
            second = auth.client_mac("10.0.0.5")
        self.assertEqual(first, second)
        self.assertEqual(runner.call_count, 1, "نتیجه باید از حافظه نهان خوانده شود")


class TestKeyPermissions(unittest.TestCase):
    def test_windows_uses_absolute_icacls_path_without_shell(self):
        with mock.patch.object(cryptobox, "IS_WINDOWS", True), \
             mock.patch.dict(os.environ, {"USERNAME": "netadmin",
                                          "SystemRoot": r"C:\Windows"}), \
             mock.patch.object(cryptobox.subprocess, "run") as runner:
            cryptobox._restrict_permissions()
        self.assertTrue(runner.called)
        args = runner.call_args[0][0]
        self.assertEqual(args[0].replace("\\", "/"),
                         "C:/Windows/System32/icacls.exe")
        self.assertIn("/inheritance:r", args)
        self.assertIn("netadmin:(F)", args)
        self.assertNotIn("shell", runner.call_args.kwargs)

    def test_posix_uses_chmod(self):
        # PosixPath.chmod قابل جایگزینی روی نمونه نیست؛ کلاس را موقتاً وصله می‌کنیم
        with mock.patch.object(cryptobox, "IS_WINDOWS", False), \
             mock.patch.object(type(cryptobox.KEY_PATH), "chmod") as chmod, \
             mock.patch.object(cryptobox.subprocess, "run") as runner:
            cryptobox._restrict_permissions()
        chmod.assert_called_once()
        runner.assert_not_called()

    def test_windows_without_username_is_noop(self):
        with mock.patch.object(cryptobox, "IS_WINDOWS", True), \
             mock.patch.dict(os.environ, {"USERNAME": ""}), \
             mock.patch.object(cryptobox.subprocess, "run") as runner:
            cryptobox._restrict_permissions()
        runner.assert_not_called()

    def test_icacls_failure_does_not_raise(self):
        with mock.patch.object(cryptobox, "IS_WINDOWS", True), \
             mock.patch.dict(os.environ, {"USERNAME": "u"}), \
             mock.patch.object(cryptobox.subprocess, "run",
                               side_effect=OSError("not found")):
            cryptobox._restrict_permissions()   # نباید استثنا بدهد


class TestNoHardcodedPosixPaths(unittest.TestCase):
    """کد برنامه نباید به مسیرهای مطلق یونیکسی وابسته باشد."""

    FORBIDDEN = ("/tmp/", "/etc/", "/var/", "/home/", "/usr/")

    def test_app_modules_are_portable(self):
        offenders = []
        for path in sorted((ROOT / "app").glob("*.py")):
            for num, line in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
                code = line.split("#", 1)[0]
                if any(bad in code for bad in self.FORBIDDEN):
                    offenders.append(f"{path.name}:{num}  {line.strip()[:70]}")
        self.assertEqual(offenders, [], "مسیر مطلق یونیکسی در کد برنامه")

    def test_proc_access_is_guarded(self):
        source = (ROOT / "app" / "auth.py").read_text(encoding="utf-8")
        self.assertIn('Path("/proc/net/arp").exists()', source,
                      "خواندن /proc باید پیش از باز کردن بررسی شود")


class TestWindowsLaunchers(unittest.TestCase):
    """فایل‌های اجرای ویندوز باید موجود و سالم باشند."""

    def test_launcher_files_exist(self):
        for name in ("run.bat", "run.ps1", "install-service.ps1"):
            with self.subTest(file=name):
                self.assertTrue((ROOT / name).exists(), f"{name} وجود ندارد")

    def test_ps1_files_have_utf8_bom(self):
        """بدون BOM، powershell.exe نسخه ۵٫۱ فایل را با کدپیج ANSI می‌خواند و
        متن فارسی خراب شده، اسکریپت در همان ابتدا می‌شکند."""
        for name in ("run.ps1", "install-service.ps1"):
            with self.subTest(file=name):
                raw = (ROOT / name).read_bytes()
                self.assertTrue(
                    raw.startswith(b"\xef\xbb\xbf"),
                    f"{name} باید UTF-8 با BOM ذخیره شود")

    def test_ps1_content_is_valid_utf8(self):
        for name in ("run.ps1", "install-service.ps1"):
            with self.subTest(file=name):
                raw = (ROOT / name).read_bytes()
                raw[3:].decode("utf-8")  # در صورت خرابی استثنا می‌دهد

    def test_bat_files_have_no_bom(self):
        """برعکس ps1: BOM در ابتدای فایل bat توسط CMD اجرا می‌شود و خطا می‌دهد."""
        for name in ("run.bat", "diagnose.bat"):
            with self.subTest(file=name):
                raw = (ROOT / name).read_bytes()
                self.assertFalse(raw.startswith(b"\xef\xbb\xbf"),
                                 f"{name} نباید BOM داشته باشد")

    def test_bat_never_closes_silently(self):
        """هر مسیر خروج با خطا باید pause داشته باشد تا کاربر پیام را ببیند."""
        content = (ROOT / "run.bat").read_text(encoding="ascii")
        self.assertIn(":fail", content, "برچسب خطا تعریف نشده")
        fail_block = content.split(":fail", 1)[1]
        self.assertIn("pause", fail_block, "مسیر خطا pause ندارد")
        # هیچ exit /b غیرصفری نباید بدون عبور از :fail باشد
        for line in content.splitlines():
            stripped = line.strip()
            if stripped.startswith("exit /b 1"):
                self.assertIn(":fail", content[:content.index(line) + 1],
                              "خروج با خطا باید از مسیر :fail عبور کند")

    def test_diagnose_tool_exists(self):
        path = ROOT / "diagnose.bat"
        self.assertTrue(path.exists(), "ابزار عیب‌یابی وجود ندارد")
        content = path.read_text(encoding="ascii")
        for probe in ("UTF-8 BOM", "python --version", "ExecutionPolicy",
                      "netstat", "healthz", "pause"):
            with self.subTest(probe=probe):
                self.assertIn(probe, content)

    def test_bat_validates_project_folder(self):
        content = (ROOT / "run.bat").read_text(encoding="ascii")
        self.assertIn("app\\main.py", content,
                      "راه‌انداز باید بررسی کند در پوشه درست اجرا شده است")

    def test_bat_is_pure_ascii(self):
        """CMD فایل bat یونیکد را روی همه نسخه‌های ویندوز درست نمی‌خواند."""
        for name in ("run.bat", "diagnose.bat"):
            with self.subTest(file=name):
                raw = (ROOT / name).read_bytes()
                non_ascii = [b for b in raw if b > 127]
                self.assertEqual(non_ascii, [], f"{name} باید فقط ASCII باشد")

    def test_bat_delegates_to_powershell(self):
        content = (ROOT / "run.bat").read_text(encoding="ascii")
        self.assertIn("ExecutionPolicy Bypass", content)
        self.assertIn("run.ps1", content)
        # مسیر جایگزین وقتی PowerShell نباشد
        self.assertIn("where python", content)
        self.assertIn("app.main:app", content)
        self.assertIn(".venv", content)

    def test_bat_parentheses_are_balanced(self):
        import re as _re
        for name in ("run.bat", "diagnose.bat"):
            with self.subTest(file=name):
                depth = 0
                for line in (ROOT / name).read_text(encoding="ascii").splitlines():
                    code = line.split("rem ", 1)[0]
                    code = _re.sub(r"\^[()]", "", code)
                    code = _re.sub(r'"[^"]*"', '""', code)
                    depth += code.count("(") - code.count(")")
                    self.assertGreaterEqual(depth, 0, f"{name}: پرانتز بسته بدون باز")
                self.assertEqual(depth, 0, f"{name}: بلوک‌ها نامتوازن‌اند")

    def test_bat_goto_labels_exist(self):
        import re as _re
        for name in ("run.bat", "diagnose.bat"):
            with self.subTest(file=name):
                raw = (ROOT / name).read_text(encoding="ascii")
                labels = set(_re.findall(r"^:(\w+)", raw, _re.MULTILINE))
                used = (set(_re.findall(r"goto :(\w+)", raw))
                        | set(_re.findall(r"call :(\w+)", raw)))
                self.assertEqual(used - labels, set(), f"{name}: برچسب تعریف‌نشده")

    def test_ps1_has_expected_parameters(self):
        content = (ROOT / "run.ps1").read_text(encoding="utf-8")
        for token in ("$Port", "$BindHost", "$ReadOnly", "$NoBrowser", "$Reinstall"):
            with self.subTest(param=token):
                self.assertIn(token, content)
        # نام متغیر Host در PowerShell رزرو است و نباید استفاده شود
        self.assertNotIn("[string]$Host", content)

    def test_service_script_requires_admin(self):
        content = (ROOT / "install-service.ps1").read_text(encoding="utf-8")
        self.assertIn("Administrator", content)
        self.assertIn("Register-ScheduledTask", content)
        self.assertIn("-Remove", content)

    def test_windows_scripts_use_crlf(self):
        for name in ("run.bat", "diagnose.bat", "run.ps1", "install-service.ps1"):
            with self.subTest(file=name):
                raw = (ROOT / name).read_bytes()
                self.assertIn(b"\r\n", raw, f"{name} باید پایان خط ویندوزی داشته باشد")
                lone_lf = raw.count(b"\n") - raw.count(b"\r\n")
                self.assertEqual(lone_lf, 0, f"{name} پایان خط ناهمگون دارد")

    def test_gitattributes_preserves_crlf(self):
        attrs = (ROOT / ".gitattributes")
        self.assertTrue(attrs.exists(), ".gitattributes وجود ندارد")
        text = attrs.read_text(encoding="utf-8")
        for pattern in ("*.bat", "*.ps1"):
            with self.subTest(pattern=pattern):
                self.assertRegex(text, rf"\{pattern}\s+text\s+eol=crlf")

    def test_ps1_does_not_use_stop_error_action(self):
        """باگ واقعی: Windows PowerShell 5.1 هر خروجی stderr از برنامه بومی را
        وقتی $ErrorActionPreference روی Stop است به خطای کشنده تبدیل می‌کند.
        پایتون هنگام بررسی نبودِ وابستگی و uvicorn برای تمام لاگ‌هایش از stderr
        استفاده می‌کنند، پس اسکریپت در اجرای اول همان‌جا می‌مرد."""
        content = (ROOT / "run.ps1").read_text(encoding="utf-8-sig")
        for line in content.splitlines():
            code = line.split("#", 1)[0]
            if "$ErrorActionPreference" in code and "=" in code:
                value = code.split("=", 1)[1].strip().strip("'\"")
                self.assertNotEqual(
                    value, "Stop",
                    "run.ps1 نباید ErrorActionPreference را روی Stop بگذارد؛ "
                    "stderr برنامه‌های بومی اسکریپت را می‌کشد")

    def test_native_calls_go_through_safe_helper(self):
        """هر فراخوانی برنامه بومی باید از Invoke-Native عبور کند یا stderr را
        به جریان خروجی هدایت کند."""
        content = (ROOT / "run.ps1").read_text(encoding="utf-8-sig")
        self.assertIn("function Invoke-Native", content,
                      "تابع اجرای امن برنامه بومی تعریف نشده")
        offenders = []
        for num, line in enumerate(content.splitlines(), 1):
            code = line.split("#", 1)[0].strip()
            if not code.startswith("& $"):
                continue
            if "2>&1" in code:
                continue        # stderr به جریان خروجی هدایت شده
            offenders.append(f"خط {num}: {code[:70]}")
        self.assertEqual(offenders, [],
                         "فراخوانی بومی بدون محافظت در برابر stderr:\n"
                         + "\n".join(offenders))

    def test_ps1_handles_pwsh7_native_preference(self):
        content = (ROOT / "run.ps1").read_text(encoding="utf-8-sig")
        self.assertIn("PSNativeCommandUseErrorActionPreference", content,
                      "رفتار PowerShell 7.3+ برای کد خروج ناصفر مدیریت نشده")

    def test_ps1_never_exits_without_explanation(self):
        """هر مسیر خطا باید پیام و توقف داشته باشد تا پنجره بی‌صدا بسته نشود."""
        content = (ROOT / "run.ps1").read_text(encoding="utf-8-sig")
        self.assertIn("function Stop-WithError", content)
        block = content.split("function Stop-WithError", 1)[1].split("\n}", 1)[0]
        self.assertIn("Read-Host", block, "مسیر خطا منتظر کاربر نمی‌ماند")
        self.assertIn("diagnose.bat", block, "به ابزار عیب‌یابی اشاره نشده")

    def test_windows_only_cmdlets_are_guarded(self):
        content = (ROOT / "run.ps1").read_text(encoding="utf-8")
        self.assertIn("Get-Command Get-NetTCPConnection", content,
                      "cmdlet مخصوص ویندوز باید پیش از استفاده بررسی شود")

    def test_windows_guide_exists(self):
        guide = ROOT / "docs" / "WINDOWS.md"
        self.assertTrue(guide.exists())
        text = guide.read_text(encoding="utf-8")
        for topic in ("run.bat", "Add python.exe to PATH", "install-service.ps1",
                      "ExecutionPolicy", "رفع اشکال"):
            with self.subTest(topic=topic):
                self.assertIn(topic, text)


if __name__ == "__main__":
    unittest.main()
