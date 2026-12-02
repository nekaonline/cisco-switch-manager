"""تحلیل ایستای شیوه‌نامه — شکار تعارض تخصیص (specificity).

باگ واقعی که این آزمون‌ها از تکرارش جلوگیری می‌کنند: عنصر «دکمه همبرگری»
هم‌زمان کلاس‌های `btn` و `burger` داشت. هر دو قاعده تک‌کلاسی بودند، اما `.btn`
دیرتر اعلان شده بود و `display:inline-flex` آن بر `display:none` غلبه می‌کرد؛
در نتیجه دکمه در دسکتاپ می‌ماند و کلیک روی آن یک پوشش تیره روی کل صفحه
می‌انداخت که تمام کلیک‌ها را مسدود می‌کرد.
"""
from __future__ import annotations

import pathlib
import re
import unittest


ROOT = pathlib.Path(__file__).resolve().parent.parent
CSS_PATH = ROOT / "web" / "css" / "app.css"
CSS = CSS_PATH.read_text(encoding="utf-8")

# ترکیب کلاس‌هایی که در HTML/JS روی یک عنصر با هم می‌آیند
COMBINED_CLASSES = [
    {"btn", "burger"},
    {"btn", "sm"},
    {"btn", "primary"},
    {"btn", "ghost"},
    {"btn", "block"},
    {"switch"},
    {"port-chip", "sel"},
    {"nav-item", "active"},
    {"badge", "ok"},
]

PROPERTY_OF_INTEREST = ("display", "position", "visibility", "pointer-events")


def _strip_comments(text: str) -> str:
    return re.sub(r"/\*.*?\*/", "", text, flags=re.S)


def _top_level_rules(text: str) -> list[tuple[int, str, str]]:
    """(شماره خط، انتخابگر، بدنه) برای قواعد خارج از @media."""
    text = _strip_comments(text)
    rules: list[tuple[int, str, str]] = []
    depth = 0
    buf = ""
    line = 1
    selector = ""
    in_media = 0
    i = 0
    while i < len(text):
        ch = text[i]
        if ch == "\n":
            line += 1
        if ch == "{":
            depth += 1
            if depth == 1:
                selector = buf.strip()
                buf = ""
                if selector.startswith("@"):
                    in_media = 1
                i += 1
                continue
        elif ch == "}":
            depth -= 1
            if depth == 0:
                if not in_media:
                    rules.append((line, selector, buf))
                in_media = 0
                buf = ""
                i += 1
                continue
        buf += ch
        i += 1
    return rules


def _declarations(body: str) -> dict[str, tuple[str, bool]]:
    out: dict[str, tuple[str, bool]] = {}
    for part in body.split(";"):
        if ":" not in part:
            continue
        prop, _, value = part.partition(":")
        prop = prop.strip().lower()
        value = value.strip()
        if not prop or prop.startswith("--"):
            continue
        out[prop] = (value.replace("!important", "").strip(),
                     "!important" in value)
    return out


def _specificity(selector: str) -> tuple[int, int, int]:
    """(شناسه، کلاس/شبه‌کلاس/صفت، عنصر) — تقریب کافی برای این بررسی."""
    sel = re.sub(r"::?[a-z-]+\([^)]*\)", " ", selector)
    ids = len(re.findall(r"#[\w-]+", sel))
    classes = len(re.findall(r"\.[\w-]+", sel)) + len(re.findall(r"\[[^\]]+\]", sel))
    classes += len(re.findall(r":(?!:)[a-z-]+", sel))
    elements = len(re.findall(r"(?:^|[\s>+~])([a-z][\w-]*)", sel))
    return (ids, classes, elements)


class TestSpecificityConflicts(unittest.TestCase):
    """برای هر ترکیب کلاس واقعی، قاعده برنده باید همان انتظار ما باشد."""

    @classmethod
    def setUpClass(cls):
        cls.rules = _top_level_rules(CSS)

    def _winner(self, classes: set[str], prop: str):
        """قاعده‌ای که در نهایت روی عنصر با این کلاس‌ها اعمال می‌شود."""
        best = None
        for order, (line, selector, body) in enumerate(self.rules):
            for single in selector.split(","):
                single = single.strip()
                if not single:
                    continue
                needed = set(re.findall(r"\.([\w-]+)", single))
                # انتخابگر باید فقط از همین کلاس‌ها (و شناسه/عنصر) ساخته شده باشد
                if not needed or not needed.issubset(classes):
                    continue
                if re.search(r"[\s>+~]", single.replace(".", "").strip()):
                    continue  # انتخابگر ترکیبی چندعنصری را نادیده بگیر
                decls = _declarations(body)
                if prop not in decls:
                    continue
                value, important = decls[prop]
                key = (1 if important else 0, *_specificity(single), order)
                if best is None or key > best[0]:
                    best = (key, line, single, value)
        return best

    def test_burger_is_hidden_on_desktop(self):
        """باگ اصلی: .btn نباید display:none دکمه همبرگری را خنثی کند."""
        winner = self._winner({"btn", "sm", "ghost", "burger"}, "display")
        self.assertIsNotNone(winner, "قاعده‌ای برای display یافت نشد")
        _, line, selector, value = winner
        self.assertEqual(
            value, "none",
            f"دکمه همبرگری در دسکتاپ پنهان نمی‌شود؛ برنده «{selector}» "
            f"در خط {line} با مقدار «{value}» است")

    def test_no_display_conflicts_in_combined_classes(self):
        problems = []
        for combo in COMBINED_CLASSES:
            for prop in PROPERTY_OF_INTEREST:
                matching = []
                for order, (line, selector, body) in enumerate(self.rules):
                    for single in selector.split(","):
                        single = single.strip()
                        needed = set(re.findall(r"\.([\w-]+)", single))
                        if not needed or not needed.issubset(combo):
                            continue
                        if re.search(r"[\s>+~]", single.replace(".", "").strip()):
                            continue
                        decls = _declarations(body)
                        if prop in decls:
                            matching.append((line, single, decls[prop][0],
                                             _specificity(single), order))
                if len(matching) < 2:
                    continue
                values = {m[2] for m in matching}
                if len(values) == 1:
                    continue
                # چند قاعده با مقدار متفاوت: باید با شناسه یا !important تفکیک شده باشد
                top = max(matching, key=lambda m: (m[3], m[4]))
                others = [m for m in matching if m is not top]
                if any(m[3] == top[3] for m in others):
                    problems.append(
                        f"{sorted(combo)} / {prop}: "
                        + " ، ".join(f"خط {m[0]} «{m[1]}»={m[2]}" for m in matching))
        self.assertEqual(problems, [], "تعارض تخصیص در ترکیب کلاس‌ها:\n"
                         + "\n".join(problems))


class TestOverlayCannotBlockDesktop(unittest.TestCase):
    def test_scrim_is_disabled_on_desktop(self):
        self.assertRegex(
            CSS, r"@media\(min-width:1025px\)\{[^}]*\.scrim[^}]*display:none!important",
            "پوشش تیره باید در دسکتاپ کاملاً غیرفعال باشد")

    def test_scrim_below_sidebar_on_mobile(self):
        scrim = re.search(r"\.scrim\{[^}]*z-index:(\d+)", CSS)
        sidebar = re.search(r"\.sidebar\{[^}]*z-index:(\d+)", CSS)
        self.assertIsNotNone(scrim)
        self.assertIsNotNone(sidebar)
        self.assertLess(int(scrim.group(1)), int(sidebar.group(1)),
                        "سایدبار باید بالاتر از پوشش تیره باشد")


class TestCssHygiene(unittest.TestCase):
    def test_braces_balanced(self):
        text = _strip_comments(CSS)
        self.assertEqual(text.count("{"), text.count("}"), "آکولادهای CSS نامتوازن")

    def test_no_unclosed_comment(self):
        self.assertEqual(CSS.count("/*"), CSS.count("*/"), "کامنت بسته‌نشده در CSS")

    def test_all_css_variables_are_defined(self):
        defined = set(re.findall(r"(--[\w-]+)\s*:", CSS))
        used = set(re.findall(r"var\((--[\w-]+)", CSS))
        missing = sorted(used - defined)
        self.assertEqual(missing, [], f"متغیر CSS تعریف‌نشده: {missing}")

    def test_light_theme_overrides_core_colours(self):
        light = re.search(r'html\[data-theme="light"\]\{([^}]*)\}', CSS)
        self.assertIsNotNone(light, "پوسته روشن تعریف نشده")
        for var in ("--bg", "--surface", "--text", "--line"):
            self.assertIn(var, light.group(1), f"{var} در پوسته روشن بازنویسی نشده")


class TestClassesUsedExist(unittest.TestCase):
    """هر کلاسی که در JS/HTML ساخته می‌شود باید در CSS تعریف شده باشد."""

    IGNORE = {
        "mono", "ltr", "sp", "ic", "v", "l", "t", "s", "d", "n", "tx", "tt",
        "pn", "pv", "dot", "x", "fl", "tr", "g", "mid", "r", "c", "f-item",
        "box", "bar", "st", "lbl", "track", "cnt", "gt", "logo", "brand",
        "hint", "req", "help", "sub", "ttl", "dsc", "meta", "head", "wrap",
        "grade", "kpi", "foot", "col", "row",
    }

    def test_no_unknown_classes(self):
        defined = set(re.findall(r"\.([a-z][\w-]*)", _strip_comments(CSS)))
        used: set[str] = set()
        for path in sorted((ROOT / "web" / "js").glob("*.js")):
            text = path.read_text(encoding="utf-8")
            for m in re.findall(r'class="([^"${}]+)"', text):
                used.update(m.split())
        html = (ROOT / "web" / "index.html").read_text(encoding="utf-8")
        for m in re.findall(r'class="([^"]+)"', html):
            used.update(m.split())
        unknown = sorted(used - defined - self.IGNORE)
        self.assertEqual(unknown, [], f"کلاس بدون تعریف در CSS: {unknown}")


if __name__ == "__main__":
    unittest.main()
