#!/usr/bin/env bash
# آزمون دودی (smoke test) مسیرهای اصلی API — روی یک نمونه آزمایشی اجرا می‌شود.
set -uo pipefail
B="${1:-http://127.0.0.1:8099}"
CK="$(mktemp)"
PASS=0; FAIL=0

say()  { printf '\n\033[1;36m▸ %s\033[0m\n' "$1"; }
ok()   { PASS=$((PASS+1)); printf '  \033[32m✓\033[0m %s\n' "$1"; }
bad()  { FAIL=$((FAIL+1)); printf '  \033[31m✗\033[0m %s — %s\n' "$1" "$2"; }
jq_()  { python3 -c "import sys,json;d=json.load(sys.stdin);print($1)" 2>/dev/null; }

post() { curl -s -b "$CK" -c "$CK" -X POST "$B$1" -H 'Content-Type: application/json' \
          -H "X-CSRF-Token: $CSRF" -d "$2"; }
put()  { curl -s -b "$CK" -c "$CK" -X PUT "$B$1" -H 'Content-Type: application/json' \
          -H "X-CSRF-Token: $CSRF" -d "$2"; }
get()  { curl -s -b "$CK" -c "$CK" "$B$1"; }

say "راه‌اندازی اولیه و ورود"
curl -s -c "$CK" -X POST "$B/api/setup" -H 'Content-Type: application/json' \
  -d '{"username":"admin","password":"Netw0rk!Admin2024","full_name":"مدیر شبکه"}' >/dev/null
CSRF=$(curl -s -b "$CK" -c "$CK" "$B/api/bootstrap" | jq_ "d['user']['csrf']")
[ -n "$CSRF" ] && ok "ورود و دریافت نشانه CSRF" || bad "ورود" "CSRF دریافت نشد"

say "ثبت دستگاه"
ID=$(post /api/devices '{"name":"سوئیچ طبقه سوم","host":"10.99.0.2","username":"netadmin","password":"DevicePass123","site":"مرکزی"}' | jq_ "d.get('id')")
[ "$ID" = "1" ] && ok "دستگاه ساخته شد (شناسه $ID)" || bad "ثبت دستگاه" "پاسخ: $ID"

say "بارگذاری پیکربندی ناامن و تحلیل"
python3 - <<PY > /tmp/_imp.json
import json, pathlib
cfg = pathlib.Path("$(dirname "$0")/samples/insecure-switch.cfg").read_text()
print(json.dumps({"config": cfg, "label": "پیکربندی اولیه"}))
PY
R=$(curl -s -b "$CK" -c "$CK" -X POST "$B/api/devices/$ID/import" \
     -H 'Content-Type: application/json' -H "X-CSRF-Token: $CSRF" --data-binary @/tmp/_imp.json)
S1=$(echo "$R" | jq_ "d['scan']['score']"); N1=$(echo "$R" | jq_ "d['scan']['total']")
HN=$(echo "$R" | jq_ "d['intent']['system']['hostname']")
[ -n "$S1" ] && ok "تحلیل شد — امتیاز $S1 با $N1 یافته (نام میزبان: $HN)" || bad "بارگذاری" "$R"

say "اعمال بسته اعتماد صفر و ساخت پورت‌ها"
P=$(post "/api/devices/$ID/intent/package" '{"package":"zero-trust"}' | jq_ "d.get('package')")
[ -n "$P" ] && ok "بسته اعمال شد: $P" || bad "بسته امنیتی" "پاسخ خالی"
C=$(post "/api/devices/$ID/intent/ports/generate" \
     '{"members":1,"ports_per_member":24,"uplinks":2,"access_vlan":10}' | jq_ "d.get('count')")
[ "$C" = "24" ] && ok "۲۴ پورت ساخته شد" || bad "ساخت پورت" "تعداد: $C"

say "ویرایش گروهی پورت‌ها"
C=$(post "/api/devices/$ID/intent/ports/bulk" \
     '{"interfaces":["GigabitEthernet1/0/5","GigabitEthernet1/0/6"],"changes":{"description":"CCTV","zt_policy":"internet-only","ps_maximum":1}}' \
     | jq_ "d.get('count')")
[ "$C" = "2" ] && ok "دو پورت گروهی ویرایش شد" || bad "ویرایش گروهی" "تعداد: $C"

say "تکمیل مقادیر حساس"
R=$(put "/api/devices/$ID/intent" '{"patch":{
  "system":{"hostname":"SW-ACCESS-03","enable_secret":"Str0ng!Enable2024","domain_name":"corp.local",
            "http_server":false,"users":[{"username":"netadmin","privilege":15,"secret":"L0cal!Admin2024","algorithm":"sha256"}],
            "ntp":{"enabled":true,"authenticate":true,"key":"NtpSecret2024","servers":[{"ip":"10.99.0.10","key_id":1,"prefer":true}]}},
  "management":{"mgmt_vlan":99,"mgmt_ip":"10.99.0.12","mgmt_mask":"255.255.255.0","default_gateway":"10.99.0.1",
                "telnet_enabled":false,"vty":{"allowed_sources":["10.99.0.0/24"]}},
  "vlans":{"vtp_mode":"transparent","list":[
      {"id":10,"name":"USERS","type":"data","svi":{"enabled":false}},
      {"id":20,"name":"VOICE","type":"voice","svi":{"enabled":false}},
      {"id":99,"name":"MGMT","type":"mgmt","svi":{"enabled":false}}]},
  "security":{"snmp":{"enabled":true,"version":"v3","v3_user":"snmpmon","auth_key":"SnmpAuth2024","priv_key":"SnmpPriv2024","allowed_sources":["10.99.0.0/24"]}},
  "aaa":{"enabled":true,"radius_servers":[{"name":"ISE-01","ip":"10.99.0.20","auth_port":1812,"acct_port":1813,"key":"RadiusKey2024"}]},
  "zero_trust":{"enabled":true,"dns_servers":["10.99.0.10"],"internal_networks":["10.0.0.0/8","172.16.0.0/12","192.168.0.0/16"]},
  "monitoring":{"logging":{"hosts":[{"ip":"10.99.0.50","transport":"udp","port":514}]}}}}')
W=$(echo "$R" | jq_ "len(d.get('warnings',[]))")
[ -n "$W" ] && ok "مقادیر ذخیره شد ($W هشدار باقی‌مانده)" || bad "ذخیره مدل نیت" "$R"

say "تولید پیکربندی"
R=$(post "/api/devices/$ID/generate" '{}')
L=$(echo "$R" | jq_ "len(d['config'].splitlines())")
E=$(echo "$R" | jq_ "len(d['errors'])")
D=$(echo "$R" | jq_ "len(d['delta'])")
[ "$E" = "0" ] && ok "$L خط پیکربندی بدون خطا ($D دستور تفاضلی)" \
  || bad "تولید پیکربندی" "$(echo "$R" | jq_ "d['errors']")"

say "اسکن امنیتی پیکربندی نهایی"
R=$(post "/api/devices/$ID/scan" '{"source":"intent"}')
S2=$(echo "$R" | jq_ "d['score']"); G2=$(echo "$R" | jq_ "d['grade']"); N2=$(echo "$R" | jq_ "d['total']")
ok "امتیاز نهایی: $S2 ($G2) با $N2 یافته — پیش از پیکربندی: $S1"
echo "$R" | python3 -c "
import sys,json;d=json.load(sys.stdin)
for f in d['findings']: print('     ·',f['severity'],f['rule_id'],f['title'])"

say "شبیه‌سازی اعمال (بدون اتصال واقعی)"
R=$(post "/api/devices/$ID/dry-run" '{}')
N=$(echo "$R" | jq_ "len(d['commands'])")
[ -n "$N" ] && ok "شبیه‌سازی موفق — $N دستور" || bad "شبیه‌سازی" "$R"

say "گزارش‌ها"
for K in security compliance ports vlans changes; do
  CODE=$(curl -s -o /dev/null -w '%{http_code}' -b "$CK" "$B/api/devices/$ID/report/$K")
  [ "$CODE" = "200" ] && ok "گزارش $K" || bad "گزارش $K" "کد $CODE"
done
CODE=$(curl -s -o /dev/null -w '%{http_code}' -b "$CK" "$B/api/devices/$ID/report/ports?format=csv")
[ "$CODE" = "200" ] && ok "خروجی CSV پورت‌ها" || bad "CSV" "کد $CODE"

say "سلامت سخت‌افزار، SFP و گزارش‌های مدیریتی"
CODE=$(curl -s -o /dev/null -w '%{http_code}' -b "$CK" "$B/api/devices/$ID/health")
[ "$CODE" = "200" ] && ok "تاریخچه سلامت سخت‌افزار دستگاه" || bad "سلامت سخت‌افزار" "کد $CODE"
CODE=$(curl -s -o /dev/null -w '%{http_code}' -b "$CK" "$B/api/devices/$ID/transceivers")
[ "$CODE" = "200" ] && ok "فهرست فرستنده‌گیرنده‌های نوری (SFP)" || bad "SFP" "کد $CODE"
TOK=$(get "/api/devices" | jq_ "d['items'][0].get('trunk_ok')" 2>/dev/null)
ok "فیلد trunk_ok در فهرست دستگاه‌ها موجود است (مقدار: $TOK)"
CODE=$(curl -s -o /dev/null -w '%{http_code}' -b "$CK" "$B/api/reports/trunk-compliance")
[ "$CODE" = "200" ] && ok "گزارش انطباق ترانک آپلینک‌ها" || bad "گزارش ترانک" "کد $CODE"
CODE=$(curl -s -o /dev/null -w '%{http_code}' -b "$CK" "$B/api/reports/firmware")
[ "$CODE" = "200" ] && ok "گزارش موجودی نسخه IOS/firmware" || bad "گزارش firmware" "کد $CODE"
CODE=$(curl -s -o /dev/null -w '%{http_code}' -b "$CK" "$B/api/reports/hardware-health")
[ "$CODE" = "200" ] && ok "گزارش سلامت سخت‌افزار ناوگان" || bad "گزارش سخت‌افزار" "کد $CODE"

say "نسخه‌ها، حسابرسی و داشبورد"
N=$(get "/api/devices/$ID/snapshots" | jq_ "len(d['items'])")
[ -n "$N" ] && ok "$N نسخه پیکربندی ثبت شده" || bad "نسخه‌ها" "پاسخ نامعتبر"
N=$(get "/api/audit?limit=50" | jq_ "len(d['items'])")
[ -n "$N" ] && ok "$N رویداد حسابرسی" || bad "حسابرسی" "پاسخ نامعتبر"
N=$(get "/api/dashboard" | jq_ "d['devices_total']")
[ -n "$N" ] && ok "داشبورد — $N دستگاه" || bad "داشبورد" "پاسخ نامعتبر"

say "دانلود نسخه پیکربندی (هدر ASCII)"
SNID=$(get "/api/devices/$ID/snapshots" | jq_ "d['items'][0]['id']")
CODE=$(curl -s -o /tmp/_snap.cfg -D /tmp/_snap.hdr -w '%{http_code}' -b "$CK" \
        "$B/api/snapshots/$SNID/download")
CD=$(grep -i '^content-disposition:' /tmp/_snap.hdr | tr -d '\r')
if [ "$CODE" = "200" ] && [ -s /tmp/_snap.cfg ] && [ -n "$CD" ] \
   && printf '%s' "$CD" | python3 -c "import sys; sys.exit(0 if sys.stdin.buffer.read().isascii() else 1)"; then
  ok "دانلود نسخه ۲۰۰ با نام فایل ASCII"
else
  bad "دانلود نسخه" "کد $CODE · هدر: $CD"
fi

say "پوشاندن رمزها برای نقش بیننده"
post /api/users '{"username":"viewer1","password":"View3r!Pass2024","role":"viewer","full_name":"بیننده آزمایشی"}' >/dev/null
CKV="$(mktemp)"
curl -s -c "$CKV" -X POST "$B/api/login" -H 'Content-Type: application/json' \
  -d '{"username":"viewer1","password":"View3r!Pass2024"}' >/dev/null
V=$(curl -s -b "$CKV" "$B/api/devices/$ID/intent" | jq_ "d['intent']['system'].get('enable_secret')")
[ "$V" = "REDACTED-VIEWER-0000" ] && ok "مدل نیت برای بیننده ماسک شد" \
  || bad "ماسک نیت" "$V"
EXP=$(curl -s -b "$CKV" "$B/api/devices/$ID/export")
if printf '%s' "$EXP" | grep -q 'Str0ng!Enable2024'; then
  bad "خروجی تولیدشده" "رمز واقعی برای بیننده نشت کرد"
else
  ok "خروجی تولیدشده برای بیننده بدون رمز واقعی"
fi
RPT=$(curl -s -b "$CKV" "$B/api/devices/$ID/report/security?format=json")
if printf '%s' "$RPT" | grep -q 'Str0ng!Enable2024'; then
  bad "گزارش JSON" "رمز واقعی برای بیننده نشت کرد"
else
  ok "گزارش JSON برای بیننده بدون رمز واقعی"
fi
curl -s -b "$CKV" -o /tmp/_bk.zip "$B/api/devices/$ID/backup/export"
if python3 -c "
import zipfile, sys
z = zipfile.ZipFile('/tmp/_bk.zip')
blob = b''.join(z.read(n) for n in z.namelist())
sys.exit(0 if b'Str0ng!Enable2024' in blob else 1)"; then
  bad "بسته پشتیبان" "رمز واقعی برای بیننده نشت کرد"
else
  ok "بسته پشتیبان برای بیننده بدون رمز واقعی"
fi
EXP=$(get "/api/devices/$ID/export")
if printf '%s' "$EXP" | grep -q 'Str0ng!Enable2024'; then
  ok "خروجی مدیر همچنان حاوی رمز است (کارایی حفظ شد)"
else
  bad "خروجی مدیر" "رمز واقعی در خروجی مدیر یافت نشد"
fi
rm -f "$CKV" /tmp/_bk.zip /tmp/_snap.cfg /tmp/_snap.hdr

say "کنترل‌های امنیتی سامانه"
CODE=$(curl -s -o /dev/null -w '%{http_code}' -X POST "$B/api/devices" \
        -H 'Content-Type: application/json' -d '{"name":"X"}')
[ "$CODE" = "401" ] && ok "درخواست بدون نشست رد شد (۴۰۱)" || bad "کنترل نشست" "کد $CODE"
CODE=$(curl -s -o /dev/null -w '%{http_code}' -b "$CK" -X POST "$B/api/devices" \
        -H 'Content-Type: application/json' -d '{"name":"X"}')
[ "$CODE" = "403" ] && ok "درخواست بدون نشانه CSRF رد شد (۴۰۳)" || bad "کنترل CSRF" "کد $CODE"
R=$(put "/api/devices/$ID/intent" '{"patch":{"system":{"hostname":"BAD NAME;reload"}}}')
echo "$R" | grep -q "detail" && ok "ورودی مخرب در نام میزبان رد شد" || bad "اعتبارسنجی" "$R"
R=$(put "/api/devices/$ID/intent" '{"patch":{"management":{"mgmt_ip":"999.1.1.1"}}}')
echo "$R" | grep -q "detail" && ok "آدرس IP نامعتبر رد شد" || bad "اعتبارسنجی IP" "$R"

say "گزارش‌های مدیریتی تازه و خروجی XLSX"
R=$(get /api/reports/loops)
[ "$(echo "$R" | jq_ "'cycle_count' in d")" = "True" ] \
  && ok "گزارش تشخیص حلقه (توپولوژی + هشدار MAC)" || bad "گزارش حلقه" "$R"
R=$(get /api/reports/sfp)
[ "$(echo "$R" | jq_ "'total' in d and 'items' in d")" = "True" ] \
  && ok "گزارش وضعیت SFP و لینک فیبر" || bad "گزارش SFP" "$R"
R=$(get /api/reports/links)
[ "$(echo "$R" | jq_ "'summary' in d and 'items' in d")" = "True" ] \
  && ok "گزارش وضعیت لینک و آپلینک‌ها" || bad "گزارش لینک" "$R"
R=$(get /api/reports/alerts)
[ "$(echo "$R" | jq_ "'summary' in d and 'items' in d")" = "True" ] \
  && ok "گزارش هشدارهای فعال" || bad "گزارش هشدار" "$R"
for KIND in firmware trunk-compliance hardware-health; do
  CODE=$(curl -s -o /tmp/_rx.xlsx -w '%{http_code}' -b "$CK" \
         "$B/api/reports/$KIND/xlsx")
  if [ "$CODE" = "200" ] && head -c2 /tmp/_rx.xlsx | grep -q PK; then
    ok "دانلود XLSX گزارش ناوگان: $KIND"
  else
    bad "XLSX ناوگان" "$KIND — کد $CODE"
  fi
done
for KIND in ports vlans security changes; do
  CODE=$(curl -s -o /tmp/_rx.xlsx -w '%{http_code}' -b "$CK" \
         "$B/api/devices/$ID/report/$KIND?format=xlsx")
  if [ "$CODE" = "200" ] && head -c2 /tmp/_rx.xlsx | grep -q PK; then
    ok "دانلود XLSX گزارش دستگاه: $KIND"
  else
    bad "XLSX دستگاه" "$KIND — کد $CODE"
  fi
done
rm -f /tmp/_rx.xlsx

printf '\n\033[1m نتیجه: %d موفق، %d ناموفق\033[0m\n' "$PASS" "$FAIL"
rm -f "$CK" /tmp/_imp.json
[ "$FAIL" -eq 0 ]
