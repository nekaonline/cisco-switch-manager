"""تحلیل ایستای رابط کاربری — یکپارچگی اتصال‌ها.

این آزمون‌ها از دسته‌ای از باگ‌ها جلوگیری می‌کنند که در زمان اجرا بی‌صدا می‌مانند:
دکمه‌ای که هیچ هندلری ندارد، بخشی که رندرکننده دارد اما در منو نیست، مسیر API
که در رابط کاربری صدا زده می‌شود ولی در بک‌اند تعریف نشده، و مانند آن.

نمونه واقعی که با همین بررسی پیدا شد: بخش «لاگ و پایش» رندرکننده، قالب تولید
پیکربندی و فراداده داشت اما هیچ آیتمی در نوار کناری نداشت و از منو غیرقابل
دسترس بود.
"""
from __future__ import annotations

import pathlib
import re
import unittest

ROOT = pathlib.Path(__file__).resolve().parent.parent
JS_DIR = ROOT / "web" / "js"
HTML = (ROOT / "web" / "index.html").read_text(encoding="utf-8")
JS = {p.name: p.read_text(encoding="utf-8") for p in sorted(JS_DIR.glob("*.js"))}
ALL_JS = "\n".join(JS.values())
MAIN_PY = (ROOT / "app" / "main.py").read_text(encoding="utf-8")
SCHEMA_PY = (ROOT / "app" / "schema.py").read_text(encoding="utf-8")


def backend_sections() -> set[str]:
    block = SCHEMA_PY.split("SECTIONS = [", 1)[1].split("]", 1)[0]
    return set(re.findall(r'\("(\w+)",', block))


def nav_section_keys() -> set[str]:
    return {m.split(":", 1)[1] for m in re.findall(r"id: '(sec:[\w_]+)'", JS["app.js"])}


def nav_view_ids() -> set[str]:
    return set(re.findall(r"id: '([\w:_]+)'", JS["app.js"].split("const PAGE_META", 1)[0]))


def backend_interface_roles() -> set[str]:
    block = SCHEMA_PY.split("INTERFACE_ROLES = [", 1)[1].split("]", 1)[0]
    return set(re.findall(r'"id":\s*"([\w\-]+)"', block))


def _js_object_keys(block: str) -> set[str]:
    """کلیدهای یک شیء JS را استخراج می‌کند — چه با کوتیشن (برای کلید دارای خط‌تیره) چه بدون آن."""
    keys = set()
    for m in re.finditer(r"(?:'([^']+)'|([A-Za-z_]\w*))\s*:", block):
        keys.add(m.group(1) or m.group(2))
    return keys


def frontend_role_fa_keys() -> set[str]:
    block = JS["sections.js"].split("const ROLE_FA = {", 1)[1].split("};", 1)[0]
    return _js_object_keys(block)


def frontend_role_color_keys() -> set[str]:
    block = JS["sections.js"].split("const ROLE_COLOR = {", 1)[1].split("};", 1)[0]
    return _js_object_keys(block)


class TestSectionWiring(unittest.TestCase):
    def test_every_backend_section_has_renderer(self):
        renderers = set(re.findall(r"^Sections\.(\w+)\s*=", JS["sections.js"], re.M))
        missing = sorted(backend_sections() - renderers)
        self.assertEqual(missing, [], f"بخش بدون رندرکننده در رابط کاربری: {missing}")

    def test_every_backend_section_is_reachable_from_menu(self):
        """باگ واقعی: بخش monitoring رندرکننده داشت اما در منو نبود."""
        missing = sorted(backend_sections() - nav_section_keys())
        self.assertEqual(missing, [],
                         f"بخش پیاده‌سازی‌شده اما بدون آیتم منو: {missing}")

    def test_no_menu_item_without_renderer(self):
        renderers = set(re.findall(r"^Sections\.(\w+)\s*=", JS["sections.js"], re.M))
        orphans = sorted(nav_section_keys() - renderers)
        self.assertEqual(orphans, [], f"آیتم منو بدون رندرکننده: {orphans}")

    def test_every_section_has_generator_in_backend(self):
        gens = set(re.findall(r'^\s+"(\w+)": gen_\w+,',
                              (ROOT / "app" / "generator.py").read_text(encoding="utf-8"), re.M))
        missing = sorted(backend_sections() - gens)
        self.assertEqual(missing, [], f"بخش بدون تولیدکننده پیکربندی: {missing}")

    def test_section_order_covers_all_sections(self):
        gen = (ROOT / "app" / "generator.py").read_text(encoding="utf-8")
        block = gen.split("SECTION_ORDER = [", 1)[1].split("]", 1)[0]
        ordered = set(re.findall(r'"(\w+)"', block))
        self.assertEqual(sorted(backend_sections() - ordered), [],
                         "بخشی در SECTION_ORDER نیست و تولید نمی‌شود")

    def test_every_interface_role_has_frontend_label_and_color(self):
        """نقش فنی پورت در دو جا تکرار شده (schema.py و sections.js)؛ افزودن یک
        نقش جدید بدون به‌روزرسانی هر دو باعث نمایش برچسب/رنگ خالی می‌شود."""
        roles = backend_interface_roles()
        self.assertTrue(roles, "هیچ نقش فنی در schema.py یافت نشد")
        missing_fa = sorted(roles - frontend_role_fa_keys())
        missing_color = sorted(roles - frontend_role_color_keys())
        self.assertEqual(missing_fa, [], f"نقش بدون برچسب فارسی در ROLE_FA: {missing_fa}")
        self.assertEqual(missing_color, [], f"نقش بدون رنگ در ROLE_COLOR: {missing_color}")

    def test_no_orphan_frontend_role_labels(self):
        """برعکس: کلیدی در ROLE_FA که دیگر در schema.py وجود ندارد (باقیمانده از حذف)."""
        roles = backend_interface_roles()
        orphans = sorted(frontend_role_fa_keys() - roles)
        self.assertEqual(orphans, [], f"برچسب نقش بدون معادل در schema.py: {orphans}")


class TestViewWiring(unittest.TestCase):
    def test_every_nav_item_has_a_view(self):
        views = set(re.findall(r"^Views\.(\w+)\s*=", JS["views.js"], re.M))
        special = {"wizard"}  # ویزارد رندرکننده اختصاصی دارد
        missing = []
        for item in nav_view_ids():
            if item.startswith("sec:") or item in special:
                continue
            if item not in views:
                missing.append(item)
        self.assertEqual(sorted(missing), [], f"آیتم منو بدون نما: {missing}")

    def test_every_nav_item_has_page_title(self):
        meta_block = JS["app.js"].split("const PAGE_META", 1)[1].split("};", 1)[0]
        titled = set(re.findall(r"^\s{2}([\w]+):", meta_block, re.M))
        missing = []
        for item in nav_view_ids():
            if item.startswith("sec:"):
                continue
            if item not in titled:
                missing.append(item)
        self.assertEqual(sorted(missing), [], f"آیتم منو بدون عنوان صفحه: {missing}")

    def test_nav_icons_exist(self):
        icons = set(re.findall(r"^\s{2}([\w]+): '", JS["core.js"].split("const ICONS", 1)[1]
                               .split("};", 1)[0], re.M))
        used = set(re.findall(r"icon: '(\w+)'", JS["app.js"]))
        missing = sorted(used - icons)
        self.assertEqual(missing, [], f"آیکون تعریف‌نشده در منو: {missing}")


class TestWizardSafety(unittest.TestCase):
    def test_empty_fleet_cannot_render_intent_edit_steps(self):
        renderer = JS["wizard.js"].split("function renderWizard()", 1)[1].split(
            "const WizardViews = {}", 1)[0]
        self.assertIn("if (!State.deviceId || !State.intent)", renderer)
        self.assertIn("State.wizardStep = 0", renderer)
        self.assertIn("return WizardViews.start()", renderer)


class TestActionWiring(unittest.TestCase):
    """هر data-act که در قالب‌ها تولید می‌شود باید یک case در handleAction داشته باشد."""

    @staticmethod
    def handled_actions() -> set[str]:
        block = JS["app.js"].split("async function handleAction", 1)[1]
        return set(re.findall(r"case '([\w-]+)':", block))

    @staticmethod
    def emitted_actions() -> set[str]:
        found = set(re.findall(r'data-act="([\w-]+)"', ALL_JS))
        found |= set(re.findall(r'data-act="([\w-]+)"', HTML))
        return found

    def test_no_action_without_handler(self):
        missing = sorted(self.emitted_actions() - self.handled_actions())
        self.assertEqual(missing, [], f"دکمه بدون هندلر: {missing}")

    def test_no_unused_handler(self):
        extra = sorted(self.handled_actions() - self.emitted_actions())
        self.assertEqual(extra, [], f"هندلر بدون دکمه متناظر: {extra}")


class TestRepeaterWiring(unittest.TestCase):
    """هر جدول تکرارشونده باید سازنده ردیف پیش‌فرض داشته باشد."""

    @staticmethod
    def repeater_paths() -> set[str]:
        paths = set(re.findall(r"repeater\('([\w.$}{]+)'", ALL_JS))
        # مسیرهای پویا مثل zero_trust.policies.${pi}.rules را نادیده بگیر
        return {p for p in paths if "$" not in p}

    @staticmethod
    def registered_defaults() -> set[str]:
        return set(re.findall(r"registerRepeaterDefault\('([\w.]+)'", ALL_JS))

    def test_every_repeater_has_default_row(self):
        missing = sorted(self.repeater_paths() - self.registered_defaults())
        self.assertEqual(missing, [],
                         f"جدول تکرارشونده بدون سازنده ردیف (دکمه افزودن ردیف "
                         f"خالی می‌سازد): {missing}")

    def test_repeater_paths_exist_in_schema(self):
        """مسیر هر جدول باید در مدل نیت پیش‌فرض وجود داشته باشد."""
        import json
        import subprocess
        code = (
            f"import sys, json; sys.path.insert(0, {str(ROOT)!r}); "
            "from app.schema import new_intent; print(json.dumps(new_intent()))"
        )
        out = subprocess.run([__import__("sys").executable, "-c", code],
                             capture_output=True, text=True, check=True).stdout
        intent = json.loads(out)
        missing = []
        for path in sorted(self.repeater_paths()):
            cur = intent
            for part in path.split("."):
                if not isinstance(cur, dict) or part not in cur:
                    missing.append(path)
                    break
                cur = cur[part]
        self.assertEqual(missing, [], f"مسیر جدول در مدل نیت نیست: {missing}")


class TestApiWiring(unittest.TestCase):
    """هر مسیر API که رابط کاربری صدا می‌زند باید در بک‌اند تعریف شده باشد."""

    @staticmethod
    def backend_routes() -> list[str]:
        return re.findall(r'@app\.\w+\("(/api/[^"]+)"', MAIN_PY)

    @staticmethod
    def frontend_calls() -> set[str]:
        calls = set()
        for pattern in (r"api\(\s*`([^`]+)`", r"api\(\s*'([^']+)'",
                        r"window\.open\(\s*`([^`]+)`", r"window\.open\(\s*'([^']+)'"):
            calls.update(re.findall(pattern, ALL_JS))
        return {c for c in calls if c.startswith("/api/")}

    def test_all_frontend_calls_match_a_route(self):
        routes = [re.sub(r"\{[^}]+\}", "@", r) for r in self.backend_routes()]
        unmatched = []
        for call in sorted(self.frontend_calls()):
            path = call.split("?", 1)[0]
            norm = re.sub(r"\$\{[^}]+\}", "@", path).rstrip("/")
            if norm not in [r.rstrip("/") for r in routes]:
                unmatched.append(call)
        self.assertEqual(unmatched, [], f"مسیر API بدون تعریف در بک‌اند: {unmatched}")


class TestHtmlWiring(unittest.TestCase):
    def test_elements_referenced_by_id_exist(self):
        """getElementById روی شناسه‌هایی که در HTML ثابت‌اند نباید null بدهد."""
        static_ids = set(re.findall(r'id="([\w-]+)"', HTML))
        dynamic_ids = set(re.findall(r'id="([\w-]+)"', ALL_JS))
        referenced = set(re.findall(r"getElementById\('([\w-]+)'\)", ALL_JS))
        missing = sorted(referenced - static_ids - dynamic_ids)
        self.assertEqual(missing, [], f"شناسه ارجاع‌شده که هیچ‌جا ساخته نمی‌شود: {missing}")

    def test_all_scripts_are_loaded(self):
        for name in JS:
            with self.subTest(file=name):
                self.assertIn(f"/static/js/{name}", HTML,
                              f"{name} در index.html بارگذاری نشده")

    def test_script_order_defines_before_use(self):
        """core.js باید پیش از بقیه و app.js آخر بارگذاری شود."""
        order = re.findall(r"/static/js/(\w+\.js)", HTML)
        self.assertEqual(order[0], "core.js", "core.js باید اول باشد")
        self.assertEqual(order[-1], "app.js", "app.js باید آخر باشد")
        self.assertLess(order.index("forms.js"), order.index("sections.js"),
                        "forms.js باید پیش از sections.js بیاید")


if __name__ == "__main__":
    unittest.main()
