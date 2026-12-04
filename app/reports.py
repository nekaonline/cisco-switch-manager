"""ساخت گزارش‌های مدیریتی (HTML/CSV/JSON) به زبان فارسی و راست‌چین."""
from __future__ import annotations

import csv
import html
import io
import json
from datetime import datetime, timedelta, timezone
from typing import Any

from .audit import SEVERITY_FA
from .schema import normalize

IR_TZ = timezone(timedelta(hours=3, minutes=30))

_FA_DIGITS = str.maketrans("0123456789", "۰۱۲۳۴۵۶۷۸۹")


def fa_num(value: Any) -> str:
    return str(value).translate(_FA_DIGITS)


_JMONTHS = ["فروردین", "اردیبهشت", "خرداد", "تیر", "مرداد", "شهریور",
            "مهر", "آبان", "آذر", "دی", "بهمن", "اسفند"]


def _gregorian_to_jalali(gy: int, gm: int, gd: int) -> tuple[int, int, int]:
    g_d_m = [0, 31, 59, 90, 120, 151, 181, 212, 243, 273, 304, 334]
    gy2 = gy - 1600
    gm2 = gm - 1
    gd2 = gd - 1
    g_day_no = 365 * gy2 + (gy2 + 3) // 4 - (gy2 + 99) // 100 + (gy2 + 399) // 400
    g_day_no += g_d_m[gm2] + gd2
    if gm > 2 and ((gy % 4 == 0 and gy % 100 != 0) or gy % 400 == 0):
        g_day_no += 1
    j_day_no = g_day_no - 79
    j_np = j_day_no // 12053
    j_day_no %= 12053
    jy = 979 + 33 * j_np + 4 * (j_day_no // 1461)
    j_day_no %= 1461
    if j_day_no >= 366:
        jy += (j_day_no - 1) // 365
        j_day_no = (j_day_no - 1) % 365
    for i in range(11):
        days = 31 if i < 6 else 30
        if j_day_no < days:
            return jy, i + 1, j_day_no + 1
        j_day_no -= days
    return jy, 12, j_day_no + 1


def jalali_datetime(ts: int | None = None) -> str:
    dt = datetime.fromtimestamp(ts if ts else datetime.now(tz=IR_TZ).timestamp(), tz=IR_TZ)
    jy, jm, jd = _gregorian_to_jalali(dt.year, dt.month, dt.day)
    return (f"{fa_num(jd)} {_JMONTHS[jm - 1]} {fa_num(jy)} – "
            f"ساعت {fa_num(f'{dt.hour:02d}')}:{fa_num(f'{dt.minute:02d}')}")


def jalali_date(ts: int | None = None) -> str:
    dt = datetime.fromtimestamp(ts if ts else datetime.now(tz=IR_TZ).timestamp(), tz=IR_TZ)
    jy, jm, jd = _gregorian_to_jalali(dt.year, dt.month, dt.day)
    return f"{fa_num(jy)}/{fa_num(f'{jm:02d}')}/{fa_num(f'{jd:02d}')}"


def e(value: Any) -> str:
    return html.escape(str(value if value is not None else ""))


# =========================================================== گزارش HTML
_CSS = """
@page { size: A4; margin: 15mm; }
* { box-sizing: border-box; }
body { font-family: Vazirmatn, Tahoma, sans-serif; direction: rtl; margin: 0;
       background: #f6f7fb; color: #1f2430; line-height: 1.9; }
.wrap { max-width: 1000px; margin: 0 auto; padding: 24px; }
.head { background: linear-gradient(135deg,#1e3a8a,#5b21b6); color:#fff;
        padding: 28px 32px; border-radius: 18px; margin-bottom: 22px; }
.head h1 { margin:0 0 6px; font-size: 24px; }
.head .sub { opacity:.85; font-size: 13px; }
.meta { display:flex; flex-wrap:wrap; gap:10px; margin-top:16px; }
.meta span { background: rgba(255,255,255,.16); padding:5px 12px; border-radius:999px;
             font-size:12px; }
.card { background:#fff; border-radius:16px; padding:22px 24px; margin-bottom:18px;
        box-shadow: 0 2px 10px rgba(16,24,40,.06); border:1px solid #eceef4; }
.card h2 { margin:0 0 14px; font-size:17px; color:#111827;
           border-right:4px solid #6366f1; padding-right:10px; }
table { width:100%; border-collapse: collapse; font-size:13px; }
th,td { padding:9px 10px; text-align:right; border-bottom:1px solid #eef0f5; }
th { background:#f8f9fc; font-weight:700; color:#475069; }
tr:last-child td { border-bottom:none; }
.kpi { display:grid; grid-template-columns: repeat(auto-fit,minmax(150px,1fr)); gap:14px; }
.kpi .box { background:#f8f9fc; border:1px solid #eceef4; border-radius:14px;
            padding:16px; text-align:center; }
.kpi .box .v { font-size:26px; font-weight:800; }
.kpi .box .l { font-size:12px; color:#6b7280; margin-top:4px; }
.badge { display:inline-block; padding:3px 10px; border-radius:999px; font-size:11px;
         font-weight:700; }
.critical{background:#fee2e2;color:#991b1b}.high{background:#ffedd5;color:#9a3412}
.medium{background:#fef3c7;color:#92400e}.low{background:#dbeafe;color:#1e40af}
.info{background:#e5e7eb;color:#374151}.ok{background:#dcfce7;color:#166534}
.grade { font-size:46px; font-weight:900; line-height:1; }
pre { background:#0f172a; color:#e2e8f0; padding:14px; border-radius:10px;
      overflow-x:auto; direction:ltr; text-align:left; font-size:12px;
      font-family: "Courier New", monospace; }
.f-item { border:1px solid #eceef4; border-radius:12px; padding:14px; margin-bottom:12px; }
.f-item h3 { margin:0 0 6px; font-size:14px; }
.f-item .d { font-size:13px; color:#4b5563; margin:6px 0; }
.f-item .r { font-size:11px; color:#6b7280; }
.foot { text-align:center; font-size:11px; color:#9097a6; padding:18px 0; }
"""


def _wrap_html(title: str, body: str) -> str:
    return f"""<!DOCTYPE html>
<html lang="fa" dir="rtl"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>{e(title)}</title><style>{_CSS}</style></head>
<body><div class="wrap">{body}
<div class="foot">تولیدشده توسط سامانه هوشمند پیکربندی سوئیچ سیسکو — {e(jalali_datetime())}</div>
</div></body></html>"""


def _header_block(title: str, subtitle: str, chips: list[str]) -> str:
    chip_html = "".join(f"<span>{e(c)}</span>" for c in chips)
    return (f'<div class="head"><h1>{e(title)}</h1>'
            f'<div class="sub">{e(subtitle)}</div>'
            f'<div class="meta">{chip_html}</div></div>')


# -------------------------------------------------- گزارش وضعیت امنیتی
def security_report_html(device: dict, scan: dict) -> str:
    counts = scan.get("counts", {})
    score = scan.get("score", 0)
    grade = scan.get("grade", "-")
    color = {"A": "#16a34a", "B": "#65a30d", "C": "#d97706",
             "D": "#ea580c", "F": "#dc2626"}.get(grade, "#6b7280")

    kpis = "".join(
        f'<div class="box"><div class="v" style="color:{c}">{fa_num(counts.get(k, 0))}</div>'
        f'<div class="l">{SEVERITY_FA[k]}</div></div>'
        for k, c in (("critical", "#dc2626"), ("high", "#ea580c"),
                     ("medium", "#d97706"), ("low", "#2563eb"), ("info", "#6b7280"))
    )

    findings_html = []
    for item in scan.get("findings", []):
        rem = "<pre>" + e("\n".join(item.get("remediation", []))) + "</pre>" \
            if item.get("remediation") else ""
        affected = ""
        if item.get("affected"):
            shown = "، ".join(e(a) for a in item["affected"][:14])
            more = (f" و {fa_num(item['affected_count'] - 14)} مورد دیگر"
                    if item["affected_count"] > 14 else "")
            affected = f'<div class="r">موارد متأثر: {shown}{more}</div>'
        findings_html.append(
            f'<div class="f-item"><h3><span class="badge {item["severity"]}">'
            f'{e(item["severity_fa"])}</span> &nbsp; {e(item["rule_id"])} — {e(item["title"])}</h3>'
            f'<div class="d">{e(item["detail"])}</div>{affected}'
            f'<div class="r">دسته: {e(item["category_fa"])} | مرجع: {e(item.get("reference", "-"))}</div>'
            f'{rem}</div>'
        )

    by_cat = "".join(
        f"<tr><td>{e(k)}</td><td>{fa_num(v)}</td></tr>"
        for k, v in sorted(scan.get("by_category", {}).items(), key=lambda x: -x[1])
    )

    body = (
        _header_block(
            "گزارش ارزیابی امنیتی سوئیچ",
            f'دستگاه: {device.get("name", "-")} ({device.get("host", "-")})',
            [f'تاریخ: {jalali_datetime()}',
             f'مدل: {device.get("model") or "نامشخص"}',
             f'نسخه IOS: {device.get("ios_version") or "نامشخص"}'])
        + f'''<div class="card"><h2>خلاصه وضعیت</h2>
<div style="display:flex;align-items:center;gap:28px;flex-wrap:wrap">
  <div style="text-align:center">
     <div class="grade" style="color:{color}">{e(grade)}</div>
     <div class="l" style="font-size:12px;color:#6b7280">رتبه امنیتی</div>
  </div>
  <div style="flex:1;min-width:240px">
     <div style="font-size:14px;margin-bottom:8px">امتیاز کل: <b>{fa_num(score)}</b> از ۱۰۰</div>
     <div style="background:#eceef4;height:14px;border-radius:999px;overflow:hidden">
        <div style="width:{score}%;height:100%;background:{color}"></div></div>
     <div style="font-size:12px;color:#6b7280;margin-top:8px">
        {fa_num(scan.get("checks_run", 0))} بررسی انجام شد؛
        {fa_num(scan.get("passed", 0))} مورد بدون ایراد،
        {fa_num(scan.get("total", 0))} یافته نیازمند رسیدگی.</div>
  </div>
</div>
<div class="kpi" style="margin-top:20px">{kpis}</div></div>'''
        + (f'<div class="card"><h2>توزیع یافته‌ها بر اساس دسته</h2>'
           f'<table><thead><tr><th>دسته</th><th>تعداد</th></tr></thead>'
           f'<tbody>{by_cat}</tbody></table></div>' if by_cat else "")
        + f'<div class="card"><h2>یافته‌های تفصیلی</h2>{"".join(findings_html) or "<p>موردی یافت نشد. 🎉</p>"}</div>'
    )
    return _wrap_html("گزارش ارزیابی امنیتی", body)


# ------------------------------------------------------- گزارش پورت‌ها
def ports_report_html(device: dict, ports: list[dict], status_rows: list[dict] | None = None) -> str:
    status_map = {r["port"]: r for r in (status_rows or [])}
    rows = []
    for p in ports:
        st = status_map.get(p.get("short") or p.get("name"), {})
        sec_flags = []
        if p.get("port_security"):
            sec_flags.append("Port-Sec")
        if p.get("bpduguard"):
            sec_flags.append("BPDU-Guard")
        if p.get("dhcp_snoop_trust"):
            sec_flags.append("DHCP-Trust")
        if p.get("ip_source_guard"):
            sec_flags.append("IPSG")
        if p.get("dot1x"):
            sec_flags.append("802.1X")
        if p.get("protected"):
            sec_flags.append("Protected")
        state = "فعال" if not p.get("shutdown") else "خاموش"
        badge = "ok" if not p.get("shutdown") else "info"
        rows.append(
            f'<tr><td>{e(p.get("short") or p.get("name"))}</td>'
            f'<td>{e(p.get("description") or "—")}</td>'
            f'<td>{e({"access":"دسترسی","trunk":"ترانک","routed":"لایه ۳","svi":"SVI"}.get(p.get("mode"), p.get("mode")))}</td>'
            f'<td>{fa_num(p.get("access_vlan") or p.get("native_vlan") or "—")}</td>'
            f'<td>{fa_num(p.get("voice_vlan") or "—")}</td>'
            f'<td><span class="badge {badge}">{state}</span></td>'
            f'<td>{e(st.get("status", "—"))}</td>'
            f'<td style="font-size:11px">{e("، ".join(sec_flags) or "بدون حفاظت")}</td></tr>'
        )
    total = len(ports)
    active = sum(1 for p in ports if not p.get("shutdown"))
    secured = sum(1 for p in ports if p.get("port_security") or p.get("dot1x"))
    body = (
        _header_block("گزارش جامع پورت‌ها",
                      f'دستگاه: {device.get("name", "-")} ({device.get("host", "-")})',
                      [f"مجموع پورت: {fa_num(total)}", f"فعال: {fa_num(active)}",
                       f"دارای حفاظت: {fa_num(secured)}", f"تاریخ: {jalali_date()}"])
        + f'''<div class="card"><h2>خلاصه</h2><div class="kpi">
<div class="box"><div class="v">{fa_num(total)}</div><div class="l">کل پورت‌ها</div></div>
<div class="box"><div class="v" style="color:#16a34a">{fa_num(active)}</div><div class="l">فعال</div></div>
<div class="box"><div class="v" style="color:#6b7280">{fa_num(total - active)}</div><div class="l">خاموش</div></div>
<div class="box"><div class="v" style="color:#6366f1">{fa_num(secured)}</div><div class="l">دارای حفاظت</div></div>
</div></div>'''
        + f'''<div class="card"><h2>فهرست پورت‌ها</h2><table><thead><tr>
<th>پورت</th><th>توضیح</th><th>حالت</th><th>VLAN</th><th>VLAN صوت</th>
<th>وضعیت اداری</th><th>وضعیت لینک</th><th>حفاظت‌ها</th></tr></thead>
<tbody>{"".join(rows) or '<tr><td colspan="8">داده‌ای موجود نیست</td></tr>'}</tbody></table></div>'''
    )
    return _wrap_html("گزارش پورت‌ها", body)


# --------------------------------------------------------- گزارش VLAN
def vlan_report_html(device: dict, intent: dict, live_vlans: list[dict] | None = None) -> str:
    intent = normalize(intent)
    vlans = intent["vlans"]["list"]
    ports = intent["interfaces"]["list"]
    live_map = {v["id"]: v for v in (live_vlans or [])}
    rows = []
    for v in vlans:
        members = [p["name"] for p in ports if p.get("access_vlan") == v["id"]]
        live = live_map.get(v["id"], {})
        svi = v.get("svi") or {}
        rows.append(
            f'<tr><td>{fa_num(v["id"])}</td><td>{e(v.get("name"))}</td>'
            f'<td>{e(svi.get("ip") or "—")}</td>'
            f'<td>{e(live.get("status", "—"))}</td>'
            f'<td>{fa_num(len(members) or len(live.get("ports", [])))}</td>'
            f'<td style="font-size:11px">{e("، ".join(members[:12]) or "—")}</td></tr>')
    body = (
        _header_block("گزارش شبکه‌های مجازی (VLAN)",
                      f'دستگاه: {device.get("name", "-")}',
                      [f"تعداد VLAN: {fa_num(len(vlans))}",
                       f"حالت VTP: {intent['vlans'].get('vtp_mode')}",
                       f"VLAN بومی: {fa_num(intent['vlans'].get('native_vlan'))}",
                       f"تاریخ: {jalali_date()}"])
        + f'''<div class="card"><h2>فهرست VLANها</h2><table><thead><tr>
<th>شناسه</th><th>نام</th><th>آدرس SVI</th><th>وضعیت</th><th>تعداد پورت</th>
<th>پورت‌های عضو</th></tr></thead>
<tbody>{"".join(rows) or '<tr><td colspan="6">VLANی تعریف نشده است</td></tr>'}</tbody></table></div>'''
    )
    return _wrap_html("گزارش VLAN", body)


# ------------------------------------------------- گزارش تاریخچه تغییرات
def changes_report_html(device: dict, changes: list[dict], audit: list[dict]) -> str:
    crows = "".join(
        f'<tr><td>{e(jalali_datetime(c["created_at"]))}</td><td>{e(c.get("created_by"))}</td>'
        f'<td><span class="badge {"ok" if c["status"] == "ok" else "critical"}">'
        f'{e({"ok": "موفق", "failed": "ناموفق", "rolled-back": "بازگردانده‌شده"}.get(c["status"], c["status"]))}</span></td>'
        f'<td>{e({"apply": "اعمال روی دستگاه", "dry-run": "شبیه‌سازی"}.get(c.get("mode"), c.get("mode")))}</td>'
        f'<td>{fa_num(len((c.get("commands") or "").splitlines()))}</td></tr>'
        for c in changes)
    arows = "".join(
        f'<tr><td>{e(jalali_datetime(a["ts"]))}</td><td>{e(a.get("username"))}</td>'
        f'<td>{e(a.get("action"))}</td><td>{e(a.get("target"))}</td>'
        f'<td style="font-size:11px">{e((a.get("detail") or "")[:160])}</td></tr>'
        for a in audit)
    body = (
        _header_block("گزارش تاریخچه تغییرات و رویدادها",
                      f'دستگاه: {device.get("name", "-")}',
                      [f"تعداد تغییر: {fa_num(len(changes))}",
                       f"رویدادهای ثبت‌شده: {fa_num(len(audit))}",
                       f"تاریخ: {jalali_date()}"])
        + f'''<div class="card"><h2>تغییرات پیکربندی</h2><table><thead><tr>
<th>زمان</th><th>کاربر</th><th>نتیجه</th><th>نوع</th><th>تعداد دستور</th></tr></thead>
<tbody>{crows or '<tr><td colspan="5">تغییری ثبت نشده است</td></tr>'}</tbody></table></div>'''
        + f'''<div class="card"><h2>گزارش حسابرسی سامانه</h2><table><thead><tr>
<th>زمان</th><th>کاربر</th><th>عملیات</th><th>هدف</th><th>جزئیات</th></tr></thead>
<tbody>{arows or '<tr><td colspan="5">رویدادی ثبت نشده است</td></tr>'}</tbody></table></div>'''
    )
    return _wrap_html("تاریخچه تغییرات", body)


# -------------------------------------------------------- گزارش انطباق
COMPLIANCE_CONTROLS = [
    ("کنترل دسترسی مدیریتی", ["ACC-001", "ACC-002", "ACC-003", "ACC-004", "ACC-007", "ACC-010"]),
    ("مدیریت هویت و گذرواژه", ["AUT-001", "AUT-002", "AUT-003", "AUT-004", "AUT-005", "AUT-006"]),
    ("امنیت لایه دو", ["L2-001", "L2-003", "L2-004", "L2-006", "L2-007", "L2-012"]),
    ("حفاظت DHCP و ARP", ["DHC-001", "DHC-004", "DHC-006"]),
    ("ثبت رویداد و حسابرسی", ["LOG-001", "LOG-003", "LOG-005", "SRV-005"]),
    ("مدیریت امن SNMP", ["SNM-001", "SNM-002", "SNM-003", "SNM-004"]),
    ("اصل اعتماد صفر", ["ZT-001", "ZT-003"]),
]


def compliance_report_html(device: dict, scan: dict) -> str:
    failed = {f["rule_id"]: f for f in scan.get("findings", [])}
    rows = []
    total_pass = total_all = 0
    for title, rule_ids in COMPLIANCE_CONTROLS:
        passed = [r for r in rule_ids if r not in failed]
        total_pass += len(passed)
        total_all += len(rule_ids)
        pct = round(len(passed) / len(rule_ids) * 100)
        color = "#16a34a" if pct >= 90 else "#d97706" if pct >= 60 else "#dc2626"
        rows.append(
            f'<tr><td>{e(title)}</td>'
            f'<td>{fa_num(len(passed))} از {fa_num(len(rule_ids))}</td>'
            f'<td><div style="background:#eceef4;height:10px;border-radius:99px;width:140px">'
            f'<div style="width:{pct}%;height:100%;background:{color};border-radius:99px"></div></div></td>'
            f'<td style="color:{color};font-weight:700">{fa_num(pct)}٪</td>'
            f'<td style="font-size:11px">{e("، ".join(r for r in rule_ids if r in failed) or "—")}</td></tr>')
    overall = round(total_pass / total_all * 100) if total_all else 0
    body = (
        _header_block("گزارش انطباق با استانداردهای سخت‌سازی",
                      f'دستگاه: {device.get("name", "-")} — مبنا: CIS Cisco IOS Benchmark و NIST SP 800-53',
                      [f"انطباق کلی: {fa_num(overall)}٪", f"تاریخ: {jalali_datetime()}"])
        + f'''<div class="card"><h2>وضعیت کنترل‌ها</h2><table><thead><tr>
<th>حوزه کنترلی</th><th>کنترل‌های موفق</th><th>نمودار</th><th>درصد</th>
<th>کنترل‌های ناموفق</th></tr></thead><tbody>{"".join(rows)}</tbody></table></div>'''
    )
    return _wrap_html("گزارش انطباق", body)


# ----------------------------------------------------------------- CSV
_FORMULA_PREFIXES = ("=", "+", "-", "@", "\t", "\r")


def _cell(value: Any) -> str:
    """خنثی‌سازی تزریق فرمول اکسل در مقادیر متنی سلول‌های CSV.

    اگر مقدار کاربرپسند با یکی از پیشوندهای فرمول شروع شود، یک آپاستروف
    جلوی آن می‌نشیند تا اکسل/لیبره‌اوفیس آن را به‌عنوان دستور اجرا نکند.
    """
    text = "" if value is None else str(value)
    if text[:1] in _FORMULA_PREFIXES:
        return "'" + text
    return text


def ports_csv(ports: list[dict]) -> str:
    buf = io.StringIO()
    buf.write("﻿")  # BOM برای نمایش درست فارسی در اکسل
    writer = csv.writer(buf)
    writer.writerow(["پورت", "توضیح", "حالت", "VLAN", "VLAN صوت", "وضعیت",
                     "Port-Security", "حداکثر MAC", "BPDU Guard", "DHCP Trust",
                     "IP Source Guard", "802.1X"])
    for p in ports:
        writer.writerow([
            _cell(p.get("short") or p.get("name", "")), _cell(p.get("description", "")),
            _cell(p.get("mode", "")), p.get("access_vlan") or "", p.get("voice_vlan") or "",
            "خاموش" if p.get("shutdown") else "فعال",
            "بله" if p.get("port_security") else "خیر", p.get("ps_maximum") or "",
            "بله" if p.get("bpduguard") else "خیر",
            "بله" if p.get("dhcp_snoop_trust") else "خیر",
            "بله" if p.get("ip_source_guard") else "خیر",
            "بله" if p.get("dot1x") else "خیر",
        ])
    return buf.getvalue()


def findings_csv(findings: list[dict]) -> str:
    buf = io.StringIO()
    buf.write("﻿")
    writer = csv.writer(buf)
    writer.writerow(["شناسه", "عنوان", "شدت", "دسته", "توضیح", "مرجع",
                     "تعداد موارد متأثر", "دستور اصلاح"])
    for f in findings:
        writer.writerow([f["rule_id"], _cell(f["title"]), f["severity_fa"],
                         f["category_fa"], _cell(f["detail"]),
                         _cell(f.get("reference", "")), f.get("affected_count", 0),
                         _cell(" ; ".join(f.get("remediation", [])))])
    return buf.getvalue()


def link_history_csv(events: list[dict]) -> str:
    buf = io.StringIO()
    buf.write("﻿")
    writer = csv.writer(buf)
    writer.writerow(["زمان", "پورت", "وضعیت", "VLAN", "سرعت", "Duplex",
                     "آدرس MAC", "آدرس IP", "نام دستگاه", "سازنده", "توضیح پورت"])
    state_fa = {"up": "بالا", "down": "پایین", "err-disabled": "Err-Disabled"}
    for e in events:
        writer.writerow([
            jalali_datetime(e.get("ts")), _cell(e.get("interface", "")),
            state_fa.get(e.get("state"), _cell(e.get("state", ""))),
            e.get("vlan", ""), e.get("speed", ""), e.get("duplex", ""),
            _cell(e.get("mac", "")), _cell(e.get("ip", "")),
            _cell(e.get("hostname", "")), _cell(e.get("vendor", "")),
            _cell(e.get("note", "")),
        ])
    return buf.getvalue()


def json_export(data: Any) -> str:
    return json.dumps(data, ensure_ascii=False, indent=2)


# ------------------------------------------------------------------ XLSX
XLSX_MEDIA = "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet"

PORTS_XLSX_COLS = ["پورت", "توضیح", "حالت", "VLAN", "VLAN صوت", "وضعیت",
                   "Port-Security", "حداکثر MAC", "BPDU Guard", "DHCP Trust",
                   "IP Source Guard", "802.1X"]
FINDINGS_XLSX_COLS = ["شناسه", "عنوان", "شدت", "دسته", "توضیح", "مرجع",
                      "تعداد موارد متأثر", "دستور اصلاح"]
VLANS_XLSX_COLS = ["شناسه", "نام", "آدرس SVI", "تعداد پورت", "پورت‌های عضو"]
CHANGES_XLSX_COLS = ["زمان", "کاربر", "نتیجه", "نوع", "تعداد دستور"]
AUDIT_XLSX_COLS = ["زمان", "کاربر", "عملیات", "هدف", "جزئیات"]

_MODE_FA = {"access": "دسترسی", "trunk": "ترانک", "routed": "لایه ۳", "svi": "SVI"}


def ports_report_rows(ports: list[dict]) -> list[list[Any]]:
    rows = []
    for p in ports:
        rows.append([
            p.get("short") or p.get("name", ""), p.get("description", ""),
            _MODE_FA.get(p.get("mode"), p.get("mode") or ""),
            p.get("access_vlan") or p.get("native_vlan") or "",
            p.get("voice_vlan") or "",
            "خاموش" if p.get("shutdown") else "فعال",
            "بله" if p.get("port_security") else "خیر", p.get("ps_maximum") or "",
            "بله" if p.get("bpduguard") else "خیر",
            "بله" if p.get("dhcp_snoop_trust") else "خیر",
            "بله" if p.get("ip_source_guard") else "خیر",
            "بله" if p.get("dot1x") else "خیر",
        ])
    return rows


def findings_report_rows(findings: list[dict]) -> list[list[Any]]:
    return [[f.get("rule_id", ""), f.get("title", ""), f.get("severity_fa", ""),
             f.get("category_fa", ""), f.get("detail", ""),
             f.get("reference", ""), f.get("affected_count", 0),
             " ; ".join(f.get("remediation", []) or [])]
            for f in findings]


def vlan_report_rows(intent: dict) -> list[list[Any]]:
    intent = normalize(intent)
    rows = []
    for v in intent["vlans"]["list"]:
        members = [p["name"] for p in intent["interfaces"]["list"]
                   if p.get("access_vlan") == v["id"]]
        svi = v.get("svi") or {}
        rows.append([v["id"], v.get("name", ""), svi.get("ip") or "",
                     len(members), "، ".join(members[:40])])
    return rows


def changes_report_rows(changes: list[dict]) -> list[list[Any]]:
    status_fa = {"ok": "موفق", "failed": "ناموفق", "rolled-back": "بازگردانده‌شده"}
    mode_fa = {"apply": "اعمال روی دستگاه", "dry-run": "شبیه‌سازی"}
    return [[jalali_datetime(c.get("created_at")), c.get("created_by", ""),
             status_fa.get(c.get("status"), c.get("status", "")),
             mode_fa.get(c.get("mode"), c.get("mode", "")),
             len((c.get("commands") or "").splitlines())] for c in changes]


def audit_report_rows(audit: list[dict]) -> list[list[Any]]:
    return [[jalali_datetime(a.get("ts")), a.get("username", ""),
             a.get("action", ""), a.get("target", ""),
             (a.get("detail") or "")[:300]] for a in audit]


def xlsx_bytes(title: str,
               sheets: list[tuple[str, list[str], list[list[Any]]]]) -> bytes:
    """تولید فایل XLSX (یک یا چند شیت) با هدر استایل‌دار و راست‌چین.

    رشته‌هایی که با پیشوند فرمول (`= + - @` و…) شروع می‌شوند به‌عنوان متنِ خام
    ذخیره می‌شوند تا اکسل آن‌ها را دستور اجرا نکند. عرض ستون‌ها بر اساس بلندترین
    مقدار تنظیم و روی سطر اول فیلتر خودکار فعال می‌شود.
    """
    from openpyxl import Workbook
    from openpyxl.styles import Alignment, Font, PatternFill
    from openpyxl.utils import get_column_letter

    wb = Workbook()
    wb.remove(wb.active)
    wb.properties.title = title
    header_fill = PatternFill("solid", fgColor="1E3A8A")
    header_font = Font(bold=True, color="FFFFFF")
    for sheet_name, columns, rows in sheets:
        ws = wb.create_sheet(title=(sheet_name or "گزارش")[:31])
        ws.sheet_view.rightToLeft = True
        ws.append(list(columns))
        for cell in ws[1]:
            cell.fill = header_fill
            cell.font = header_font
            cell.alignment = Alignment(horizontal="center", vertical="center")
        for row in rows:
            ws.append(["" if v is None else v for v in row])
        for row_cells in ws.iter_rows(min_row=2):
            for cell in row_cells:
                if isinstance(cell.value, str) and cell.value[:1] in _FORMULA_PREFIXES:
                    cell.data_type = "s"  # متن خام؛ نه فرمول قابل اجرا
        for idx, name in enumerate(columns, start=1):
            longest = len(str(name))
            for row in rows:
                if idx - 1 < len(row) and row[idx - 1] is not None:
                    longest = max(longest, len(str(row[idx - 1])))
            ws.column_dimensions[get_column_letter(idx)].width = min(
                max(longest + 4, 10), 60)
        ws.freeze_panes = "A2"
        if rows:
            ws.auto_filter.ref = ws.dimensions
    buf = io.BytesIO()
    wb.save(buf)
    return buf.getvalue()
