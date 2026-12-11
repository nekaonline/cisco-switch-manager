/* ===================================================================
   نماهای غیرپیکربندی: داشبورد، دستگاه‌ها، اسکن، گزارش، تاریخچه، کاربران
   =================================================================== */
'use strict';

const CISCO_DEVICE_TYPES = new Set(['cisco_ios', 'cisco_xe', 'cisco_nxos', 'cisco_s300']);
function platformVendorForDeviceType(deviceType) {
  if (!deviceType) return 'cisco'; // رکوردهای قدیمیِ بدون نوع: Cisco IOS
  if (deviceType === 'huawei_vrp') return 'huawei';
  return CISCO_DEVICE_TYPES.has(deviceType) ? 'cisco' : 'unknown';
}

const Views = {};

/* ============================ داشبورد ============================ */
Views.dashboard = async () => {
  const [d, alertsSummary, alertsList] = await Promise.all([
    apiTry('/api/dashboard', {}, null),
    apiTry('/api/alerts/summary', {}, null),
    apiTry('/api/alerts?status=active&limit=6', {}, null),
  ]);
  if (!d) return '<div class="empty">بارگذاری داشبورد ناموفق بود.</div>';
  State.dashboard = d;
  const sev = d.severity_totals || {};
  const critical = (sev.critical || 0) + (sev.high || 0);
  const alertsActive = (alertsSummary && alertsSummary.active) || 0;

  const kpis = `
    <div class="grid g4">
      <div class="kpi"><div class="ic" style="background:rgba(79,124,255,.16);color:#7aa2ff">
        ${icon('device', 22)}</div>
        <div><div class="v">${fa(d.devices_total)}</div><div class="l">دستگاه ثبت‌شده</div></div></div>
      <div class="kpi"><div class="ic" style="background:rgba(34,197,94,.16);color:#4ade80">
        ${icon('scan', 22)}</div>
        <div><div class="v">${fa(d.avg_score)}</div><div class="l">میانگین امتیاز امنیتی</div></div></div>
      <div class="kpi"><div class="ic" style="background:rgba(239,68,68,.16);color:#f87171">
        ${icon('security', 22)}</div>
        <div><div class="v">${fa(critical)}</div><div class="l">یافته بحرانی و بالا</div></div></div>
      <div class="kpi"><div class="ic" style="background:rgba(139,92,246,.16);color:#c4b5fd">
        ${icon('history', 22)}</div>
        <div><div class="v">${fa(d.snapshots_total)}</div><div class="l">نسخه پیکربندی</div></div></div>
      <div class="kpi" style="cursor:pointer" data-act="goto-alerts"><div class="ic"
        style="background:rgba(234,88,12,.16);color:#fb923c">${icon('bell', 22)}</div>
        <div><div class="v">${fa(alertsActive)}</div><div class="l">هشدار فعال</div></div></div>
    </div>`;

  const alertsRecent = ((alertsList && alertsList.items) || []).map((a) => `
    <div class="list-item">
      <span class="badge ${esc(a.severity)}">${esc(a.severity_fa)}</span>
      <div><div class="ttl">${esc(a.title)}</div>
        <div class="sub">${esc(a.device_name || '—')} · ${timeAgo(a.created_at)}</div></div>
    </div>`).join('') || '<div class="empty">هشدار فعالی وجود ندارد 🎉</div>';

  const vlanTypeColor = {
    data: '#4f7cff', voice: '#22d3ee', mgmt: '#8b5cf6',
    guest: '#64748b', iot: '#f59e0b', quarantine: '#ef4444',
  };
  const devRows = (d.devices || []).map((x) => {
    const vendor = platformVendorForDeviceType(x.device_type);
    const score = vendor === 'cisco' ? x.risk_score : -1;
    const scoreLabel = vendor === 'huawei' ? 'بدون baseline معتبر Huawei'
      : vendor === 'unknown' ? 'پلتفرم ناشناخته' : 'اسکن نشده';
    const color = score < 0 ? '#64748b' : score >= 90 ? '#22c55e' : score >= 75 ? '#84cc16'
      : score >= 60 ? '#f59e0b' : score >= 40 ? '#f97316' : '#ef4444';
    const vlans = x.vlans || [];
    const vlanChips = vlans.slice(0, 9).map((v) =>
      `<span class="badge" style="background:${vlanTypeColor[v.type] || '#4f7cff'}22;
        color:${vlanTypeColor[v.type] || '#7aa2ff'};border-color:${vlanTypeColor[v.type] || '#4f7cff'}55"
        title="${attr(v.name || '')}">${fa(v.id)}</span>`).join(' ');
    const more = vlans.length > 9 ? `<span class="badge info">+${fa(vlans.length - 9)}</span>` : '';
    const links = x.links || { total: 0, up: 0 };
    return `<tr>
      <td><b>${esc(x.name)}</b><div class="fs-s txt-3">${esc(x.site || '—')}</div></td>
      <td class="mono">${esc(x.host || 'برون‌خط')}</td>
      <td>${esc(x.model || '—')}</td>
      <td style="min-width:190px">${vlans.length
      ? `${vlanChips} ${more}<div class="fs-s txt-3">${fa(vlans.length)} VLAN</div>`
      : '<span class="txt-3">تعریف نشده</span>'}</td>
      <td>${links.total
      ? `<b style="color:#4ade80">${fa(links.up)}</b> <span class="txt-3">/ ${fa(links.total)}</span>`
      : '<span class="txt-3">—</span>'}</td>
      <td><span class="badge ${x.last_status === 'online' ? 'ok' : 'info'}">
        ${x.last_status === 'online' ? 'در دسترس' : 'نامشخص'}</span></td>
      <td>${score < 0 ? `<span class="txt-3">${scoreLabel}</span>`
        : `<b style="color:${color}">${fa(score)}</b>`}</td>
      <td class="fs-s txt-3">${timeAgo(x.last_sync)}</td>
      <td><button class="btn sm" data-act="device-open" data-id="${x.id}">باز کردن</button></td>
    </tr>`;
  }).join('');

  const matrix = (d.vlan_matrix || []).map((v) =>
    `<span class="badge accent" title="${attr(v.name || '')}">
      ${fa(v.id)}${v.name ? ' · ' + esc(v.name) : ''}
      <span class="txt-3">(${fa(v.devices)} سوئیچ)</span></span>`).join(' ');

  const changes = (d.recent_changes || []).map((c) => `
    <div class="list-item">
      <span class="badge ${c.status === 'ok' ? 'ok' : 'danger'}">
        ${c.mode === 'apply' ? 'اعمال' : 'شبیه‌سازی'}</span>
      <div><div class="ttl">${esc(c.device || '—')}</div>
        <div class="sub">${esc(c.created_by || '')} · ${timeAgo(c.created_at)}</div></div>
    </div>`).join('') || '<div class="empty">تغییری ثبت نشده است</div>';

  const auditList = (d.recent_audit || []).map((a) => `
    <div class="list-item">
      <span class="badge ${a.severity === 'warning' ? 'warn' : 'info'}">${esc(a.action)}</span>
      <div><div class="ttl">${esc(a.target || '—')}</div>
        <div class="sub">${esc(a.username)} · ${timeAgo(a.ts)}</div></div>
    </div>`).join('') || '<div class="empty">رویدادی ثبت نشده است</div>';

  return kpis + `
    <div class="grid g2 mt">
      <div class="card"><div class="card-h"><h2>توزیع شدت یافته‌های امنیتی</h2>
        <div class="d">مجموع یافته‌های آخرین اسکن همه دستگاه‌ها</div></div>
        ${severityBars(sev)}
        <div class="alert ${critical ? 'danger' : 'ok'} mt"><span class="ic">${critical ? '⚠️' : '✅'}</span>
          <div>${critical ? `<b>${fa(critical)}</b> یافته با شدت بحرانی یا بالا نیازمند رسیدگی فوری است.`
      : 'هیچ یافته بحرانی یا با شدت بالایی وجود ندارد.'}</div></div>
      </div>
      <div class="card"><div class="card-h"><h2>روند امتیاز امنیتی</h2>
        <div class="d">${fa((d.trend || []).length)} اسکن اخیر</div></div>
        ${sparkline(d.trend || [])}
      </div>
    </div>
    <div class="card"><div class="card-h"><h2>دستگاه‌ها و شبکه‌های مجازی آن‌ها</h2>
      <div class="d">ستون VLAN، شناسه شبکه‌های مجازی تعریف‌شده روی هر سوئیچ را نشان می‌دهد.</div>
      <span class="sp"></span>
      <button class="btn sm primary" data-act="device-new">+ افزودن دستگاه</button></div>
      <div class="tbl-wrap"><table class="tbl"><thead><tr>
        <th>نام</th><th>آدرس</th><th>مدل</th><th>VLANها</th><th>لینک فعال</th>
        <th>وضعیت</th><th>امتیاز امنیتی</th><th>آخرین همگام‌سازی</th><th></th></tr></thead>
        <tbody>${devRows || '<tr><td colspan="9" class="empty">هنوز دستگاهی ثبت نشده است</td></tr>'}</tbody>
      </table></div>
      ${matrix ? `<div class="sec-divider">همه VLANهای شبکه</div>
        <div class="row" style="gap:6px">${matrix}</div>` : ''}
    </div>
    <div class="grid g3">
      <div class="card"><div class="card-h"><h2>هشدارهای فعال</h2>
        <span class="sp"></span><button class="btn sm ghost" data-act="goto-alerts">مشاهده همه</button>
      </div>${alertsRecent}</div>
      <div class="card"><div class="card-h"><h2>تغییرات اخیر</h2></div>${changes}</div>
      <div class="card"><div class="card-h"><h2>رویدادهای سامانه</h2></div>${auditList}</div>
    </div>`;
};

function sparkline(points) {
  if (!points.length) return '<div class="empty">داده‌ای برای نمایش نیست</div>';
  const w = 520, h = 150, pad = 10;
  const xs = points.map((_, i) => pad + (i * (w - 2 * pad)) / Math.max(1, points.length - 1));
  const ys = points.map((p) => h - pad - ((p.score || 0) / 100) * (h - 2 * pad));
  const path = xs.map((x, i) => `${i ? 'L' : 'M'}${x.toFixed(1)},${ys[i].toFixed(1)}`).join(' ');
  const area = `${path} L${xs[xs.length - 1].toFixed(1)},${h - pad} L${xs[0].toFixed(1)},${h - pad} Z`;
  return `<svg viewBox="0 0 ${w} ${h}" style="width:100%;height:150px" dir="ltr">
    <defs><linearGradient id="sg" x1="0" y1="0" x2="0" y2="1">
      <stop offset="0" stop-color="#4f7cff" stop-opacity=".45"/>
      <stop offset="1" stop-color="#4f7cff" stop-opacity="0"/></linearGradient></defs>
    <path d="${area}" fill="url(#sg)"/>
    <path d="${path}" fill="none" stroke="#4f7cff" stroke-width="2.4" stroke-linejoin="round"/>
    ${xs.map((x, i) => `<circle cx="${x.toFixed(1)}" cy="${ys[i].toFixed(1)}" r="3" fill="#4f7cff"/>`).join('')}
  </svg>`;
}

/* ============================ دستگاه‌ها ============================ */
Views.devices = async () => {
  await loadDevices();
  const rows = State.devices.map((x) => `
    <tr>
      <td><b>${esc(x.name)}</b></td>
      <td class="mono">${esc(x.host || '—')}</td>
      <td class="mono">${fa(x.port)}</td>
      <td class="mono">${esc(x.username || '—')}</td>
      <td>${x.has_password ? '<span class="badge ok">ذخیره‌شده</span>'
      : '<span class="badge warn">ثبت نشده</span>'}</td>
      <td>${esc(x.site || '—')}</td>
      <td>${x.trunk_ok === null ? '<span class="badge fs-s">—</span>'
      : x.trunk_ok ? '<span class="badge ok">ترانک ✓</span>'
      : '<span class="badge danger">ترانک نیست</span>'}</td>
      <td class="fs-s txt-3">${timeAgo(x.last_sync)}</td>
      <td class="row">
        <button class="btn sm" data-act="device-open" data-id="${x.id}">انتخاب</button>
        <button class="btn sm ghost" data-act="device-test" data-id="${x.id}">تست</button>
        <button class="btn sm ghost" data-act="device-edit" data-id="${x.id}">ویرایش</button>
        ${State.user.role === 'admin' ? `<button class="btn sm danger"
          data-act="device-del" data-id="${x.id}">حذف</button>` : ''}
      </td></tr>`).join('');

  return `<div class="card"><div class="card-h"><h2>دستگاه‌ها</h2>
    <div class="d">اعتبارنامه‌های دستگاه‌ها رمزنگاری‌شده ذخیره می‌شوند و هرگز به مرورگر بازگردانده نمی‌شوند.</div>
    <span class="sp"></span>
    <button class="btn sm primary" data-act="device-new">+ افزودن دستگاه</button></div>
    <div class="tbl-wrap"><table class="tbl"><thead><tr>
      <th>نام</th><th>آدرس</th><th>پورت</th><th>کاربر</th><th>گذرواژه</th><th>سایت</th>
      <th title="آیا پورت‌های متصل به سوئیچ‌های دیگر به‌صورت trunk/uplink تنظیم شده‌اند">ترانک آپلینک</th>
      <th>آخرین همگام‌سازی</th><th></th></tr></thead>
      <tbody>${rows || '<tr><td colspan="9" class="empty">دستگاهی ثبت نشده است</td></tr>'}</tbody>
    </table></div></div>`;
};

function deviceForm(d = {}) {
  return `
    ${F.grid(2,
    F.text('', 'نام نمایشی', { value: d.name || '', required: true, ph: 'سوئیچ طبقه سوم' }),
    F.text('', 'آدرس IP یا نام میزبان', { value: d.host || '', ph: '10.99.0.2' }))}
    ${F.grid(3,
      F.num('', 'پورت SSH', { value: d.port || 22, min: 1, max: 65535 }),
      F.text('', 'نام کاربری دستگاه', { value: d.username || '', ph: 'netadmin' }),
      F.select('', 'نوع دستگاه', [
        { v: 'cisco_ios', t: 'Cisco IOS' }, { v: 'cisco_xe', t: 'Cisco IOS-XE' },
        { v: 'cisco_nxos', t: 'Cisco NX-OS' }, { v: 'cisco_s300', t: 'Cisco Small Business' },
        { v: 'huawei_vrp', t: 'Huawei VRP · S5735/S5736' }],
        { value: d.device_type || 'cisco_ios' }))}
    ${F.grid(2,
        F.pass('', 'گذرواژه SSH', { ph: d.has_password ? 'بدون تغییر' : '' }),
        F.pass('', 'رمز enable (در صورت نیاز)', { ph: d.has_secret ? 'بدون تغییر' : '' }))}
    ${F.grid(2,
          F.text('', 'سایت / مکان', { value: d.site || '', ph: 'ساختمان مرکزی' }),
          F.text('', 'برچسب‌ها', { value: d.tags || '', ph: 'access,floor3' }))}
    ${F.area('', 'یادداشت', { value: d.notes || '', rows: 2 })}
    <div class="alert info"><span class="ic">🔒</span><div>
      گذرواژه‌ها با الگوریتم Fernet (AES-128-CBC + HMAC) رمزنگاری و در پایگاه داده محلی
      ذخیره می‌شوند. برای کار برون‌خط می‌توانید آدرس و گذرواژه را خالی بگذارید.</div></div>
    <div class="alert warn"><span class="ic">🧪</span><div>
      Huawei VRP برای سری S5735/S5736 در این نسخه برای اتصال/خواندن و پیش‌نمایش subset پشتیبانی می‌شود؛
      اعمال پیکربندی و بازگردانی خام تا تأیید روی نسخه دقیق VRP و سخت‌افزار واقعی مسدود است.</div></div>`;
}

function readDeviceForm() {
  const inputs = document.querySelectorAll('#modalBody input, #modalBody select, #modalBody textarea');
  const v = Array.from(inputs).map((i) => i.value);
  return {
    name: v[0], host: v[1], port: Number(v[2] || 22), username: v[3], device_type: v[4],
    password: v[5], secret: v[6], site: v[7], tags: v[8], notes: v[9],
  };
}

/* ============================ اسکن امنیتی ============================ */
Views.scan = async () => {
  if (!State.deviceId) return noDevice();
  const selected = State.devices.find((item) => item.id === State.deviceId) || {};
  if (selected.device_type === 'huawei_vrp') {
    State.scan = null;
    return `<div class="card"><div class="card-h"><h2>اسکن امنیتی Huawei در دسترس نیست</h2></div>
      <div class="alert warn"><span class="ic">🧪</span><div>
        قواعد فعلی بر پایه CIS Cisco IOS هستند و برای VRP معتبر نیستند؛ بنابراین هیچ امتیاز،
        یافته یا اسکریپت اصلاح Cisco برای این دستگاه گزارش نمی‌شود. تا تدوین و اعتبارسنجی
        baseline مستقل Huawei، این بخش عمداً غیرفعال است.</div></div></div>`;
  }
  const list = await apiTry(`/api/devices/${State.deviceId}/scans`, {}, null);
  const history = (list && list.items) || [];
  let scan = State.scan;
  if (!scan && history.length) {
    const full = await apiTry(`/api/scans/${history[0].id}`, {}, null);
    if (full) {
      scan = { score: full.score, grade: full.grade, counts: full.counts, findings: full.findings };
      scan.total = full.findings.length;
      State.scan = scan;
    }
  }

  const head = `<div class="card"><div class="card-h"><h2>اسکن امنیتی و ارزیابی ریسک</h2>
    <div class="d">${fa((State.meta && State.meta.rules_count) || 0)} قاعده بر پایه CIS Cisco IOS Benchmark، NIST SP 800-53 و راهنمای سخت‌سازی سیسکو</div>
    <span class="sp"></span>
    <button class="btn sm" data-act="scan-run" data-source="latest">🔍 اسکن آخرین نسخه</button>
    <button class="btn sm" data-act="scan-run" data-source="intent">🧩 اسکن پیکربندی در حال ویرایش</button>
    <button class="btn sm primary" data-act="scan-run" data-source="live">📡 اسکن زنده از دستگاه</button>
    </div></div>`;

  if (!scan) {
    return head + `<div class="card"><div class="empty">
      <div style="font-size:34px">🔍</div>
      هنوز اسکنی انجام نشده است. یکی از گزینه‌های بالا را انتخاب کنید.</div></div>`;
  }

  const groups = {};
  (scan.findings || []).forEach((f) => {
    (groups[f.category_fa] = groups[f.category_fa] || []).push(f);
  });

  const findingsHtml = Object.keys(groups).map((cat) => `
    <div class="sec-divider">${esc(cat)} — ${fa(groups[cat].length)} یافته</div>
    ${groups[cat].map(findingCard).join('')}`).join('');

  return head + `
    <div class="grid g2">
      <div class="card"><div class="card-h"><h2>وضعیت کلی</h2></div>
        <div class="row" style="gap:26px">
          ${gauge(scan.score, scan.grade)}
          <div style="flex:1;min-width:200px">
            ${severityBars(scan.counts)}
            <div class="fs-s txt-3 mt-s">
              ${fa(scan.checks_run || (State.meta ? State.meta.rules_count : 0))} بررسی اجرا شد ·
              ${fa(scan.total || 0)} یافته
            </div>
          </div>
        </div>
        <div class="row mt">
          <button class="btn sm" data-act="remediation">🛠 ساخت اسکریپت اصلاح</button>
          <button class="btn sm ghost" data-act="report-open" data-kind="security">📄 گزارش کامل</button>
          <button class="btn sm ghost" data-act="report-csv" data-kind="security">⬇ خروجی CSV</button>
        </div>
      </div>
      <div class="card"><div class="card-h"><h2>تاریخچه اسکن</h2></div>
        ${history.length ? `<div class="tbl-wrap"><table class="tbl"><thead><tr>
          <th>زمان</th><th>امتیاز</th><th>رتبه</th><th>بحرانی</th><th>بالا</th><th></th></tr></thead>
          <tbody>${history.slice(0, 12).map((h) => `<tr>
            <td>${dateFa(h.created_at)}</td><td><b>${fa(h.score)}</b></td>
            <td><span class="badge ${h.grade === 'A' ? 'ok' : h.grade === 'F' ? 'danger' : 'warn'}">${esc(h.grade)}</span></td>
            <td>${fa((h.counts || {}).critical || 0)}</td><td>${fa((h.counts || {}).high || 0)}</td>
            <td><button class="btn sm ghost" data-act="scan-open" data-id="${h.id}">نمایش</button></td>
          </tr>`).join('')}</tbody></table></div>` : '<div class="empty">تاریخچه‌ای موجود نیست</div>'}
      </div>
    </div>
    <div class="card"><div class="card-h"><h2>یافته‌ها</h2>
      <div class="d">مرتب‌شده بر اساس شدت؛ هر یافته شامل توضیح، موارد متأثر و دستور اصلاح است.</div></div>
      ${findingsHtml || '<div class="empty">🎉 هیچ ایرادی یافت نشد.</div>'}</div>`;
};

function findingCard(f) {
  const rem = (f.remediation || []).join('\n');
  return `<div class="finding ${esc(f.severity)}">
    <h4><span class="badge ${esc(f.severity)}">${esc(f.severity_fa)}</span>
      <span class="mono fs-s">${esc(f.rule_id)}</span> ${esc(f.title)}</h4>
    <div class="dsc">${esc(f.detail)}</div>
    ${f.affected && f.affected.length ? `<div class="affected">
      ${f.affected.slice(0, 20).map((a) => `<span>${esc(a)}</span>`).join('')}
      ${f.affected_count > 20 ? `<span>+${fa(f.affected_count - 20)}</span>` : ''}</div>` : ''}
    <div class="meta"><span>مرجع: ${esc(f.reference || '—')}</span>
      <span>دسته: ${esc(f.category_fa)}</span>
      ${f.affected_count ? `<span>${fa(f.affected_count)} مورد متأثر</span>` : ''}</div>
    ${rem ? `<div class="rem"><details><summary>مشاهده دستور اصلاح</summary>
      <div class="code" style="max-height:220px;margin-top:8px">${highlight(rem)}</div>
      <button class="btn sm mt-s" data-copy="${attr(rem)}">📋 کپی دستورها</button>
      </details></div>` : ''}</div>`;
}

/* ============================ پیکربندی تولیدشده ============================ */
Views.preview = async () => {
  if (!State.deviceId) return noDevice();
  const gen = await apiTry(`/api/devices/${State.deviceId}/generate`,
    { method: 'POST', body: {} }, 'در حال تولید پیکربندی…');
  if (!gen) return '<div class="empty">تولید پیکربندی ناموفق بود.</div>';
  State.lastGenerate = gen;

  const tabs = gen.sections.map((s, i) =>
    `<button class="${i === 0 ? 'active' : ''}" data-sec-tab="${i}">${esc(s.title)}</button>`).join('');
  const panes = gen.sections.map((s, i) =>
    `<div data-sec-pane="${i}" class="${i === 0 ? '' : 'hidden'}">
      ${s.warnings && s.warnings.length ? `<div class="alert warn"><span class="ic">⚠️</span>
        <div>${s.warnings.map((w) => esc(w)).join('<br>')}</div></div>` : ''}
      <div class="code">${highlight(s.text)}</div></div>`).join('');

  return `
    ${gen.errors && gen.errors.length ? `<div class="alert danger"><span class="ic">⛔</span>
      <div>${gen.errors.map((e) => `${esc(e.section)} — ${esc(e.field)}: ${esc(e.message)}`).join('<br>')}</div></div>` : ''}
    ${gen.warnings && gen.warnings.length ? `<div class="alert warn"><span class="ic">⚠️</span>
      <div><b>${fa(gen.warnings.length)} هشدار:</b><br>
      ${gen.warnings.map((w) => esc(w)).join('<br>')}</div></div>` : ''}
    <div class="card"><div class="card-h"><h2>پیکربندی تولیدشده</h2>
      <div class="d">${fa((gen.config || '').split('\n').length)} خط — ${fa((gen.delta || []).length)} دستور تفاوت با نسخه فعلی دستگاه</div>
      <span class="sp"></span>
      <button class="btn sm" data-act="copy-config">📋 کپی کل</button>
      <button class="btn sm" data-act="download-config">⬇ دانلود</button>
      <button class="btn sm primary" data-act="apply-config">🚀 اعمال روی دستگاه</button></div>
      <div class="pill-tabs mb">${tabs}</div>
      ${panes}</div>
    ${(gen.delta || []).length ? `<div class="card"><div class="card-h">
      <h2>دستورهای تفاضلی</h2><span class="sp"></span>
      <button class="btn sm" data-act="copy-delta">📋 کپی</button></div>
      <div class="code">${highlight(gen.delta.join('\n'))}</div></div>` : ''}
    ${(gen.diff || []).length ? `<div class="card"><div class="card-h">
      <h2>مقایسه با آخرین نسخه دستگاه</h2></div>
      ${renderDiff(gen.diff.filter((x) => x.type !== 'same').slice(0, 500))}</div>` : ''}`;
};

/* ============================ وضعیت زنده ============================ */
Views.live = async () => {
  if (!State.deviceId) return noDevice();
  const dev = State.devices.find((d) => d.id === State.deviceId);
  const isHuawei = dev && dev.device_type === 'huawei_vrp';
  if (!dev || !dev.host) {
    return `<div class="card"><div class="empty">
      این دستگاه آدرس شبکه ندارد (حالت برون‌خط). برای مشاهده وضعیت زنده،
      آدرس و اعتبارنامه را در بخش دستگاه‌ها ثبت کنید.</div></div>`;
  }
  let data = State.live;
  let failure = '';
  if (!data || State.liveDeviceId !== State.deviceId) {
    busy(true, 'در حال اتصال به دستگاه — ممکن است چند ثانیه طول بکشد…');
    try {
      data = await api(`/api/devices/${State.deviceId}/live`);
      State.live = data;
      State.liveDeviceId = State.deviceId;
    } catch (err) {
      failure = err.message;
      data = null;
    } finally {
      busy(false);
    }
  }
  if (!data) {
    return `<div class="card"><div class="card-h"><h2>وضعیت زنده</h2>
      <div class="d">اتصال مستقیم به ${esc(dev.name)} (${esc(dev.host)})</div>
      <span class="sp"></span>
      <button class="btn sm primary" data-act="live-refresh">↻ تلاش دوباره</button></div>
      <div class="alert danger"><span class="ic">⛔</span><div>
        <b>اتصال به دستگاه برقرار نشد.</b><br>${esc(failure)}</div></div>
      <div class="alert info"><span class="ic">🔎</span><div>
        موارد زیر را بررسی کنید:
        <br>• دسترسی شبکه از این سرور به <span class="mono">${esc(dev.host)}</span>
        <br>• فعال بودن SSH روی سوئیچ و درست بودن نام کاربری و گذرواژه
        <br>• در بخش <b>دستگاه‌ها</b> دکمه «تست» را بزنید تا پیام دقیق خطا را ببینید
        <br>• اگر دستگاه در دسترس نیست، از «بارگذاری متن/فایل» در ویزارد استفاده کنید
      </div></div></div>`;
  }

  const statusBadge = (s) => ({
    connected: '<span class="badge ok">متصل</span>',
    notconnect: '<span class="badge info">بدون اتصال</span>',
    disabled: '<span class="badge warn">غیرفعال</span>',
    'err-disabled': '<span class="badge danger">Err-Disabled</span>',
  }[s] || `<span class="badge info">${esc(s)}</span>`);

  const macCountByPort = {};
  (data.macs || []).forEach((m) => {
    if (!m.port) return;
    (macCountByPort[m.port] = macCountByPort[m.port] || new Set()).add(m.mac);
  });

  const ports = (data.ports || []).map((p) => {
    const count = (macCountByPort[p.port] || new Set()).size;
    return `<tr>
    <td class="mono">${esc(p.port)}</td><td>${esc(p.name || '—')}</td>
    <td>${statusBadge(p.status)}</td><td class="mono">${esc(p.vlan)}</td>
    <td class="mono">${esc(p.duplex)}</td><td class="mono">${esc(p.speed)}</td>
    <td class="fs-s">${esc(p.type)}</td>
    <td>${count > 1
      ? `<span class="badge warn" title="چند دستگاه روی این پورت دیده شده — احتمال اتصال سوئیچ یا هاب غیرمجاز">${fa(count)}</span>`
      : fa(count)}</td></tr>`;
  }).join('');

  const vlans = (data.vlans || []).map((v) => `<tr>
    <td class="mono">${fa(v.id)}</td><td>${esc(v.name)}</td>
    <td><span class="badge ${v.status === 'active' ? 'ok' : 'warn'}">${esc(v.status)}</span></td>
    <td class="fs-s mono">${esc((v.ports || []).slice(0, 14).join(', ')) || '—'}</td></tr>`).join('');

  const neighbors = (data.neighbors || []).map((n) => `<tr>
    <td>${esc(n.device)}</td><td class="mono">${esc(n.ip || '—')}</td>
    <td class="mono">${esc(n.local_port)}</td><td class="mono">${esc(n.remote_port)}</td>
    <td class="fs-s">${esc(n.platform)}</td></tr>`).join('');

  const psec = (data.port_security || []).map((p) => `<tr>
    <td class="mono">${esc(p.port)}</td><td>${fa(p.max)}</td><td>${fa(p.current)}</td>
    <td><b style="color:${p.violations ? 'var(--danger)' : 'var(--ok)'}">${fa(p.violations)}</b></td>
    <td>${esc(p.action)}</td></tr>`).join('');

  const errs = (data.errors || []).filter((e) =>
    e.align_err + e.fcs_err + e.xmit_err + e.rcv_err > 0).map((e) => `<tr>
    <td class="mono">${esc(e.port)}</td><td>${fa(e.align_err)}</td><td>${fa(e.fcs_err)}</td>
    <td>${fa(e.xmit_err)}</td><td>${fa(e.rcv_err)}</td></tr>`).join('');

  const up = (data.ports || []).filter((p) => p.status === 'connected').length;
  const psecEmpty = isHuawei ? 'تا تأیید فرمان و parser نسخه VRP جمع‌آوری نمی‌شود' : 'Port-Security فعال نیست';
  const errorsEmpty = isHuawei ? 'شمارنده‌های خطای IOS برای Huawei جمع‌آوری نمی‌شوند' : '✅ خطایی ثبت نشده است';
  return `${isHuawei ? `<div class="alert warn"><span class="ic">🧪</span><div>
      پایش زنده محدود به وضعیت interface، VLAN، MAC و LLDP است. Port-Security و شمارنده‌های خطا
      عمداً درخواست نمی‌شوند و نبود داده به معنی «بدون تخلف/خطا» نیست.</div></div>` : ''}
    <div class="grid g4 mb">
      <div class="kpi"><div class="ic" style="background:rgba(34,197,94,.16);color:#4ade80">⬆</div>
        <div><div class="v">${fa(up)}</div><div class="l">پورت متصل</div></div></div>
      <div class="kpi"><div class="ic" style="background:rgba(100,116,139,.2);color:#94a3b8">⬇</div>
        <div><div class="v">${fa((data.ports || []).length - up)}</div><div class="l">پورت بدون اتصال</div></div></div>
      <div class="kpi"><div class="ic" style="background:rgba(79,124,255,.16);color:#7aa2ff">🧩</div>
        <div><div class="v">${fa((data.vlans || []).length)}</div><div class="l">VLAN فعال</div></div></div>
      <div class="kpi"><div class="ic" style="background:rgba(139,92,246,.16);color:#c4b5fd">🖧</div>
        <div><div class="v">${fa((data.macs || []).length)}</div><div class="l">آدرس MAC یادگرفته‌شده</div></div></div>
    </div>
    <div class="card"><div class="card-h"><h2>وضعیت پورت‌ها</h2><span class="sp"></span>
      <button class="btn sm" data-act="live-refresh">↻ بازخوانی</button></div>
      <div class="tbl-wrap" style="max-height:460px"><table class="tbl"><thead><tr>
        <th>پورت</th><th>توضیح</th><th>وضعیت</th><th>VLAN</th><th>Duplex</th><th>سرعت</th><th>نوع</th>
        <th title="تعداد MAC متفاوت دیده‌شده روی این پورت">تعداد دستگاه</th>
      </tr></thead><tbody>${ports || '<tr><td colspan="8" class="empty">داده‌ای دریافت نشد</td></tr>'}</tbody>
      </table></div></div>
    <div class="grid g2">
      <div class="card"><div class="card-h"><h2>VLANهای فعال</h2></div>
        <div class="tbl-wrap" style="max-height:340px"><table class="tbl"><thead><tr>
          <th>شناسه</th><th>نام</th><th>وضعیت</th><th>پورت‌ها</th></tr></thead>
          <tbody>${vlans || '<tr><td colspan="4" class="empty">—</td></tr>'}</tbody></table></div></div>
      <div class="card"><div class="card-h"><h2>${isHuawei ? 'همسایه‌های LLDP' : 'همسایه‌های CDP'}</h2></div>
        <div class="tbl-wrap" style="max-height:340px"><table class="tbl"><thead><tr>
          <th>دستگاه</th><th>آدرس</th><th>پورت محلی</th><th>پورت مقابل</th><th>پلتفرم</th></tr></thead>
          <tbody>${neighbors || '<tr><td colspan="5" class="empty">همسایه‌ای یافت نشد</td></tr>'}</tbody>
        </table></div></div>
    </div>
    <div class="grid g2">
      <div class="card"><div class="card-h"><h2>وضعیت Port-Security</h2></div>
        <div class="tbl-wrap" style="max-height:320px"><table class="tbl"><thead><tr>
          <th>پورت</th><th>حداکثر</th><th>فعلی</th><th>تخلف</th><th>اقدام</th></tr></thead>
          <tbody>${psec || `<tr><td colspan="5" class="empty">${esc(psecEmpty)}</td></tr>`}</tbody>
        </table></div></div>
      <div class="card"><div class="card-h"><h2>خطاهای اینترفیس</h2>
        <div class="d">شمارنده‌های غیرصفر می‌توانند نشانه کابل یا SFP معیوب باشند.</div></div>
        <div class="tbl-wrap" style="max-height:320px"><table class="tbl"><thead><tr>
          <th>پورت</th><th>Align</th><th>FCS</th><th>Xmit</th><th>Rcv</th></tr></thead>
          <tbody>${errs || `<tr><td colspan="5" class="empty">${esc(errorsEmpty)}</td></tr>`}</tbody>
        </table></div></div>
    </div>`;
};

/* ============================ نقشه توپولوژی ============================ */
Views.topology = async () => {
  const data = await apiTry('/api/topology', {}, null);
  if (!data) return '<div class="empty">بارگذاری نقشه توپولوژی ناموفق بود.</div>';
  const nodes = data.nodes || [];
  const edges = data.edges || [];

  const legend = `<div class="row" style="gap:18px;margin-bottom:14px;flex-wrap:wrap">
    ${[['#22c55e', 'آنلاین'], ['#ef4444', 'در دسترس نیست'], ['#64748b', 'نامشخص'],
      ['#a855f7', 'خارج از سامانه']].map(([c, t]) => `<div>
      <span style="display:inline-block;width:10px;height:10px;border-radius:50%;
        background:${c};margin-left:6px"></span>${esc(t)}</div>`).join('')}
  </div>`;

  const head = `<div class="card"><div class="card-h"><h2>نقشه توپولوژی شبکه</h2>
    <div class="d">بر اساس اطلاعات CDP جمع‌آوری‌شده هنگام پایش هر دستگاه؛ برای
      به‌روزرسانی، از صفحه «سابقه لینک و کاربران» یا تنظیمات، پایش را اجرا کنید.</div>
    <span class="sp"></span>
    <button class="btn sm ghost" data-act="topology-refresh">↻ بازخوانی</button></div>`;

  if (!nodes.length) {
    return head + '<div class="empty">هنوز دستگاهی ثبت نشده است.</div></div>';
  }

  const W = 900, H = 560, R = Math.min(W, H) / 2 - 90;
  const cx = W / 2, cy = H / 2;
  const pos = {};
  nodes.forEach((node, i) => {
    const angle = (2 * Math.PI * i) / nodes.length - Math.PI / 2;
    pos[node.id] = { x: cx + R * Math.cos(angle), y: cy + R * Math.sin(angle) };
  });

  const statusColor = (s) => ({ online: '#22c55e', unreachable: '#ef4444' }[s] || '#64748b');
  const shortLabel = (t, max = 16) => {
    t = t || '';
    return t.length > max ? t.slice(0, max - 1) + '…' : t;
  };

  const edgeLines = edges.map((e) => {
    const a = pos[e.source], b = pos[e.target];
    if (!a || !b) return '';
    const label = [e.source_if, e.target_if].filter(Boolean).map((x) => shortName(x)).join(' ↔ ');
    return `<line x1="${a.x.toFixed(1)}" y1="${a.y.toFixed(1)}" x2="${b.x.toFixed(1)}" y2="${b.y.toFixed(1)}"
      stroke="var(--line)" stroke-width="2">${label ? `<title>${esc(label)}</title>` : ''}</line>`;
  }).join('');

  const nodeShapes = nodes.map((node) => {
    const p = pos[node.id];
    const managed = node.type === 'managed';
    const color = managed ? statusColor(node.status) : '#a855f7';
    const radius = managed ? 20 : 14;
    return `<g ${managed ? `data-act="device-open" data-id="${node.device_id}" style="cursor:pointer"` : ''}>
      <title>${esc(node.label)}${managed ? '' : ' (خارج از سامانه — ' + esc(node.platform || '') + ')'}</title>
      <circle cx="${p.x.toFixed(1)}" cy="${p.y.toFixed(1)}" r="${radius}" fill="${color}"
        stroke="#fff" stroke-width="2" ${managed ? '' : 'stroke-dasharray="3,2"'}/>
      <text x="${p.x.toFixed(1)}" y="${(p.y + radius + 16).toFixed(1)}" text-anchor="middle"
        font-size="11" fill="var(--text)">${esc(shortLabel(node.label))}</text>
    </g>`;
  }).join('');

  return head + legend
    + (edges.length === 0 ? `<div class="alert info"><span class="ic">ℹ️</span><div>
        هنوز هیچ لینکی بین دستگاه‌ها شناسایی نشده؛ از هر دستگاه «پایش اکنون» بگیرید
        تا اطلاعات CDP ثبت شود.</div></div>` : '')
    + `<svg viewBox="0 0 ${W} ${H}" style="width:100%;height:560px">${edgeLines}${nodeShapes}</svg>
  </div>`;
};

/* ============================ هشدارها ============================ */
const AlertsUI = { tab: 'active', severity: '', deviceId: 0 };

Views.alerts = async () => {
  const qs = new URLSearchParams({
    status: AlertsUI.tab === 'all' ? '' : AlertsUI.tab,
    severity: AlertsUI.severity, device_id: AlertsUI.deviceId || 0, limit: 300,
  });
  const [data, summary] = await Promise.all([
    apiTry(`/api/alerts?${qs}`, {}, null),
    apiTry('/api/alerts/summary', {}, null),
  ]);
  const items = (data && data.items) || [];
  const s = summary || { counts: {}, active: 0, acknowledged: 0 };
  const counts = s.counts || {};

  const kpis = `<div class="grid g4 mb">
    <div class="kpi"><div class="ic" style="background:rgba(220,38,38,.2);color:#fca5a5">${icon('bell', 22)}</div>
      <div><div class="v">${fa(counts.critical || 0)}</div><div class="l">بحرانی</div></div></div>
    <div class="kpi"><div class="ic" style="background:rgba(239,68,68,.16);color:#f87171">${icon('security', 22)}</div>
      <div><div class="v">${fa(counts.high || 0)}</div><div class="l">بالا</div></div></div>
    <div class="kpi"><div class="ic" style="background:rgba(245,158,11,.16);color:#fbbf24">${icon('activity', 22)}</div>
      <div><div class="v">${fa(counts.medium || 0)}</div><div class="l">متوسط</div></div></div>
    <div class="kpi"><div class="ic" style="background:rgba(79,124,255,.16);color:#93b4ff">${icon('history', 22)}</div>
      <div><div class="v">${fa(s.acknowledged || 0)}</div><div class="l">تأییدشده، در انتظار رفع</div></div></div>
  </div>`;

  const tabs = [
    ['active', `فعال (${fa(s.active || 0)})`],
    ['acknowledged', 'تأییدشده'],
    ['resolved', 'برطرف‌شده'],
    ['all', 'همه'],
  ].map(([k, t]) => `<button class="${AlertsUI.tab === k ? 'active' : ''}"
      data-alert-tab="${k}">${esc(t)}</button>`).join('');

  const deviceOptions = ['<option value="0">همه دستگاه‌ها</option>'].concat(
    State.devices.map((d) => `<option value="${d.id}" ${AlertsUI.deviceId === d.id ? 'selected' : ''}>
      ${esc(d.name)}</option>`)).join('');

  const cards = items.map(alertCard).join('') ||
    '<div class="empty">🎉 هشداری در این فهرست نیست.</div>';

  return kpis + `
    <div class="card"><div class="card-h"><h2>مانیتورینگ هوشمند و هشدارها</h2>
      <div class="d">بررسی خودکار سلامت لینک، دسترس‌پذیری دستگاه، امتیاز امنیتی، ورود و
        پشتیبان‌گیری — هر چند دقیقه یک‌بار به‌صورت خودکار در پس‌زمینه اجرا می‌شود.</div>
      <span class="sp"></span>
      <button class="btn sm primary" data-act="alert-eval-now">🔄 ارزیابی اکنون</button>
    </div>
    <div class="pill-tabs mb">${tabs}</div>
    <div class="row mb" style="gap:10px">
      <select id="alertSeverityFilter" style="max-width:160px">
        <option value="">همه شدت‌ها</option>
        <option value="critical" ${AlertsUI.severity === 'critical' ? 'selected' : ''}>بحرانی</option>
        <option value="high" ${AlertsUI.severity === 'high' ? 'selected' : ''}>بالا</option>
        <option value="medium" ${AlertsUI.severity === 'medium' ? 'selected' : ''}>متوسط</option>
        <option value="low" ${AlertsUI.severity === 'low' ? 'selected' : ''}>پایین</option>
      </select>
      <select id="alertDeviceFilter" style="max-width:220px">${deviceOptions}</select>
    </div>
    ${cards}
    <div class="alert info mt"><span class="ic">ℹ️</span><div>
      می‌توانید هر قاعده هشدار را به‌همراه آستانه آن از بخش
      <b>تنظیمات → قواعد مانیتورینگ هوشمند و هشدار</b> فعال، غیرفعال یا تنظیم کنید.</div></div>
  </div>`;
};

function alertCard(a) {
  const statusInfo = {
    active: ['warn', 'فعال'], acknowledged: ['info', 'تأییدشده'], resolved: ['ok', 'برطرف‌شده'],
  }[a.status] || ['info', a.status];
  return `<div class="finding ${esc(a.severity)}">
    <h4><span class="badge ${esc(a.severity)}">${esc(a.severity_fa)}</span>
      <span class="badge ${statusInfo[0]}">${statusInfo[1]}</span>
      ${esc(a.title)}</h4>
    <div class="dsc">${esc(a.detail)}</div>
    <div class="meta"><span>دسته: ${esc(a.category_fa || '—')}</span>
      <span>دستگاه: ${esc(a.device_name || '—')}</span>
      <span>${timeAgo(a.created_at)}</span>
      ${a.acknowledged_by ? `<span>تأییدشده توسط ${esc(a.acknowledged_by)}</span>` : ''}</div>
    ${a.status !== 'resolved' ? `<div class="row mt-s" style="gap:8px">
      ${a.status === 'active' ? `<button class="btn sm" data-act="alert-ack" data-id="${a.id}">
        ✓ تأیید مشاهده</button>` : ''}
      <button class="btn sm ghost" data-act="alert-resolve" data-id="${a.id}">برطرف شد</button>
    </div>` : ''}
  </div>`;
}

/* ==================== سابقه لینک و دستگاه‌های متصل ==================== */
const LinkUI = { tab: 'summary', iface: '', search: '', trafficIface: '', trafficHours: 24 };

Views.links = async () => {
  if (!State.deviceId) return noDevice();
  const data = await apiTry(`/api/devices/${State.deviceId}/telemetry`, {}, null);
  if (!data) return '<div class="empty">بارگذاری سابقه لینک‌ها ناموفق بود.</div>';
  const dev = State.devices.find((d) => d.id === State.deviceId) || {};

  let trafficIfaces = [];
  let trafficPoints = [];
  if (LinkUI.tab === 'traffic') {
    const ifaceData = await apiTry(
      `/api/devices/${State.deviceId}/telemetry/traffic-interfaces`, {}, null);
    trafficIfaces = (ifaceData && ifaceData.items) || [];
    if (!LinkUI.trafficIface && trafficIfaces.length) LinkUI.trafficIface = trafficIfaces[0];
    if (LinkUI.trafficIface && trafficIfaces.includes(LinkUI.trafficIface)) {
      const series = await apiTry(
        `/api/devices/${State.deviceId}/telemetry/traffic?interface=${
          encodeURIComponent(LinkUI.trafficIface)}&hours=${LinkUI.trafficHours}`, {}, null);
      trafficPoints = (series && series.points) || [];
    }
  }
  const q = LinkUI.search.toLowerCase();
  const match = (o) => !q || Object.values(o).some((v) =>
    String(v == null ? '' : v).toLowerCase().includes(q));

  const stateBadge = (s) => ({
    up: '<span class="badge ok">بالا</span>',
    down: '<span class="badge info">پایین</span>',
    'err-disabled': '<span class="badge danger">Err-Disabled</span>',
  }[s] || `<span class="badge info">${esc(s)}</span>`);

  const summary = (data.summary || []).filter(match);
  const events = (data.events || []).filter(match);
  const endpoints = (data.endpoints || []).filter(match);
  const upNow = (data.summary || []).filter((s) => s.state === 'up').length;

  const summaryRows = summary.map((s) => `<tr>
    <td class="mono">${esc(shortName(s.interface))}</td>
    <td>${stateBadge(s.state)}</td>
    <td>${s.since ? timeAgo(s.since) : '—'}</td>
    <td title="${attr(s.last_up ? dateFa(s.last_up) : '')}">
      ${s.last_up ? dateFa(s.last_up) : '<span class="txt-3">هرگز</span>'}</td>
    <td class="mono fs-s">${esc(s.mac || '—')}</td>
    <td class="mono fs-s">${esc(s.ip || '—')}</td>
    <td>${esc(s.hostname || '—')}</td>
    <td class="fs-s">${esc(s.vendor || '—')}</td>
    <td class="mono">${esc(s.vlan || '—')}</td>
    <td>${s.device_count > 1
      ? `<span class="badge warn" title="چند دستگاه روی این پورت دیده شده — احتمال اتصال سوئیچ یا هاب غیرمجاز">${fa(s.device_count)}</span>`
      : fa(s.device_count || 0)}</td>
    <td><button class="btn sm ghost" data-act="link-filter"
      data-iface="${attr(s.interface)}">سابقه</button></td></tr>`).join('');

  const eventRows = events.map((e) => `<tr>
    <td>${dateFa(e.ts)}<div class="fs-s txt-3">${timeAgo(e.ts)}</div></td>
    <td class="mono">${esc(shortName(e.interface))}</td>
    <td>${stateBadge(e.state)}</td>
    <td class="mono">${esc(e.vlan || '—')}</td>
    <td class="mono fs-s">${esc(e.speed || '—')}/${esc(e.duplex || '—')}</td>
    <td class="mono fs-s">${esc(e.mac || '—')}</td>
    <td class="mono fs-s">${esc(e.ip || '—')}</td>
    <td>${esc(e.hostname || '—')}</td>
    <td class="fs-s">${esc(e.vendor || '—')}</td></tr>`).join('');

  const epRows = endpoints.map((e) => `<tr>
    <td class="mono">${esc(shortName(e.interface))}</td>
    <td class="mono fs-s">${esc(e.mac || '—')}</td>
    <td class="mono fs-s">${esc(e.ip || '—')}</td>
    <td>${esc(e.hostname || '—')}</td>
    <td class="fs-s">${esc(e.vendor || '—')}</td>
    <td class="mono">${esc(e.vlan || '—')}</td>
    <td><span class="badge info">${esc({
    'dhcp-snooping': 'DHCP Snooping', 'device-tracking': 'Device Tracking',
    arp: 'ARP', 'mac-table': 'جدول MAC', cdp: 'CDP',
  }[e.source] || e.source || '—')}</span></td>
    <td>${dateFa(e.first_seen)}</td>
    <td>${dateFa(e.last_seen)}<div class="fs-s txt-3">${timeAgo(e.last_seen)}</div></td>
    <td>${fa(e.seen_count)}</td></tr>`).join('');

  const tabs = [
    ['summary', `وضعیت پورت‌ها (${fa(summary.length)})`],
    ['events', `سابقه تغییر لینک (${fa(events.length)})`],
    ['endpoints', `دستگاه‌های شناسایی‌شده (${fa(endpoints.length)})`],
    ['traffic', 'ترافیک پورت‌ها'],
  ].map(([k, t]) => `<button class="${LinkUI.tab === k ? 'active' : ''}"
      data-link-tab="${k}">${esc(t)}</button>`).join('');

  return `
  <div class="grid g4 mb">
    <div class="kpi"><div class="ic" style="background:rgba(34,197,94,.16);color:#4ade80">⬆</div>
      <div><div class="v">${fa(upNow)}</div><div class="l">پورت فعال اکنون</div></div></div>
    <div class="kpi"><div class="ic" style="background:rgba(100,116,139,.2);color:#94a3b8">🔌</div>
      <div><div class="v">${fa((data.summary || []).length)}</div><div class="l">پورت پایش‌شده</div></div></div>
    <div class="kpi"><div class="ic" style="background:rgba(79,124,255,.16);color:#7aa2ff">🖥️</div>
      <div><div class="v">${fa((data.endpoints || []).length)}</div><div class="l">دستگاه شناسایی‌شده</div></div></div>
    <div class="kpi"><div class="ic" style="background:rgba(139,92,246,.16);color:#c4b5fd">📈</div>
      <div><div class="v">${fa((data.events || []).length)}</div><div class="l">رویداد ثبت‌شده</div></div></div>
  </div>

  <div class="card"><div class="card-h"><h2>سابقه لینک و دستگاه‌های متصل</h2>
    <div class="d">هر بار پایش، وضعیت پورت‌ها خوانده و تغییرات با مشخصات دستگاه متصل ثبت می‌شود.</div>
    <span class="sp"></span>
    <button class="btn sm primary" data-act="telemetry-collect"
      ${dev.host ? '' : 'disabled title="این دستگاه آدرس شبکه ندارد"'}>📡 پایش اکنون</button>
    <button class="btn sm ghost" data-act="telemetry-export">⬇ خروجی CSV</button></div>
    ${dev.host ? '' : `<div class="alert warn"><span class="ic">⚠️</span><div>
      برای پایش، باید آدرس و اعتبارنامه دستگاه ثبت شده باشد.</div></div>`}
    <div class="alert info"><span class="ic">ℹ️</span><div>
      <b>نام رایانه کاربر</b> روی سوئیچ در دسترس نیست. سامانه آن را از CDP/LLDP
      (برای تلفن، اکسس‌پوینت و سوئیچ) یا DNS معکوس به‌دست می‌آورد؛ برای رایانه‌های
      معمولی معمولاً فقط <b>MAC، IP، VLAN و سازنده</b> قابل شناسایی است.</div></div>
    ${dev.device_type === 'huawei_vrp' ? `<div class="alert warn"><span class="ic">🧪</span><div>
      پایش زنده Huawei محدود است: فقط وضعیت اینترفیس، جدول MAC، همسایه‌های LLDP و نسخه خوانده می‌شوند.
      معیارهای DHCP، امنیت پورت، ARP، ترافیک، SFP، CPU و حافظه تا تأیید نسخه دقیق VRP و parser سازگار
      عمداً جمع‌آوری نمی‌شوند.</div></div>` : ''}
    <div class="row mb">
      <div class="pill-tabs">${tabs}</div>
      <span class="sp" style="margin-right:auto"></span>
      ${LinkUI.iface ? `<span class="badge accent">فیلتر: ${esc(shortName(LinkUI.iface))}</span>
        <button class="btn sm ghost" data-act="link-filter" data-iface="">حذف فیلتر</button>` : ''}
      ${LinkUI.tab === 'traffic' ? `
        <select id="trafficIfaceSelect" style="max-width:220px">
          ${trafficIfaces.length ? trafficIfaces.map((i) => `<option value="${attr(i)}"
            ${i === LinkUI.trafficIface ? 'selected' : ''}>${esc(shortName(i))}</option>`).join('')
          : '<option value="">داده‌ای موجود نیست</option>'}
        </select>
        <select id="trafficHoursSelect" style="max-width:140px">
          ${[[6, '۶ ساعت اخیر'], [24, '۲۴ ساعت اخیر'], [168, '۷ روز اخیر'], [720, '۳۰ روز اخیر']]
            .map(([v, t]) => `<option value="${v}" ${v === LinkUI.trafficHours ? 'selected' : ''}>
              ${esc(t)}</option>`).join('')}
        </select>`
      : `<input type="search" id="linkSearch" placeholder="جست‌وجو در MAC، IP، نام…"
        value="${attr(LinkUI.search)}" style="max-width:240px">`}
    </div>
    ${LinkUI.tab === 'summary' ? `<div class="tbl-wrap" style="max-height:620px">
      <table class="tbl"><thead><tr>
        <th>پورت</th><th>وضعیت</th><th>از</th><th>آخرین بار بالا بوده</th>
        <th>MAC</th><th>IP</th><th>نام دستگاه</th><th>سازنده</th><th>VLAN</th>
        <th title="تعداد دستگاه (MAC) متفاوت دیده‌شده روی این پورت">تعداد دستگاه</th><th></th>
      </tr></thead><tbody>${summaryRows
      || '<tr><td colspan="11" class="empty">هنوز پایشی انجام نشده — دکمه «پایش اکنون» را بزنید</td></tr>'}
      </tbody></table></div>` : ''}
    ${LinkUI.tab === 'events' ? `<div class="tbl-wrap" style="max-height:620px">
      <table class="tbl"><thead><tr>
        <th>زمان</th><th>پورت</th><th>وضعیت</th><th>VLAN</th><th>سرعت/Duplex</th>
        <th>MAC</th><th>IP</th><th>نام دستگاه</th><th>سازنده</th>
      </tr></thead><tbody>${eventRows
      || '<tr><td colspan="9" class="empty">رویدادی ثبت نشده است</td></tr>'}
      </tbody></table></div>` : ''}
    ${LinkUI.tab === 'endpoints' ? `<div class="tbl-wrap" style="max-height:620px">
      <table class="tbl"><thead><tr>
        <th>پورت</th><th>MAC</th><th>IP</th><th>نام دستگاه</th><th>سازنده</th>
        <th>VLAN</th><th>منبع شناسایی</th><th>نخستین مشاهده</th><th>آخرین مشاهده</th>
        <th>دفعات</th>
      </tr></thead><tbody>${epRows
      || '<tr><td colspan="10" class="empty">دستگاهی شناسایی نشده است</td></tr>'}
      </tbody></table></div>` : ''}
    ${LinkUI.tab === 'traffic' ? (
    trafficIfaces.length === 0
      ? `<div class="empty">هنوز نمونه ترافیکی ثبت نشده است. «پایش اکنون» را بزنید یا
          پایش خودکار را از تنظیمات فعال کنید.</div>`
      : trafficChart(trafficPoints)) : ''}
  </div>`;
};

/** نمودار خطی نرخ ورودی/خروجی یک پورت بر اساس نمونه‌های ذخیره‌شده. */
function trafficChart(points) {
  if (!points.length) {
    return '<div class="empty">برای این پورت و بازه زمانی، نمونه‌ای ثبت نشده است.</div>';
  }
  const w = 760, h = 220, pad = 34;
  const maxBps = Math.max(1, ...points.map((p) => Math.max(p.in_bps || 0, p.out_bps || 0)));
  const xs = points.map((_, i) => pad + (i * (w - 2 * pad)) / Math.max(1, points.length - 1));
  const yOf = (v) => h - pad - ((v || 0) / maxBps) * (h - 2 * pad);
  const lineOf = (key) => points.map((p, i) =>
    `${i ? 'L' : 'M'}${xs[i].toFixed(1)},${yOf(p[key]).toFixed(1)}`).join(' ');
  const last = points[points.length - 1];
  return `
    <div class="row mb" style="gap:22px">
      <div><span style="display:inline-block;width:10px;height:10px;border-radius:50%;
        background:#4ade80;margin-left:6px"></span>ورودی — ${esc(formatBps(last.in_bps))}</div>
      <div><span style="display:inline-block;width:10px;height:10px;border-radius:50%;
        background:#7aa2ff;margin-left:6px"></span>خروجی — ${esc(formatBps(last.out_bps))}</div>
      <span class="sp"></span>
      <div class="fs-s txt-3">حداکثر نمونه: ${esc(formatBps(maxBps))}</div>
    </div>
    <svg viewBox="0 0 ${w} ${h}" style="width:100%;height:260px" dir="ltr">
      <line x1="${pad}" y1="${h - pad}" x2="${w - pad}" y2="${h - pad}"
        stroke="var(--line)" stroke-width="1"/>
      <line x1="${pad}" y1="${pad}" x2="${pad}" y2="${h - pad}" stroke="var(--line)" stroke-width="1"/>
      <path d="${lineOf('in_bps')}" fill="none" stroke="#4ade80" stroke-width="2.2" stroke-linejoin="round"/>
      <path d="${lineOf('out_bps')}" fill="none" stroke="#7aa2ff" stroke-width="2.2" stroke-linejoin="round"/>
      <text x="${pad}" y="${pad - 10}" fill="var(--text-3)" font-size="11">${esc(formatBps(maxBps))}</text>
      <text x="${pad}" y="${h - pad + 16}" fill="var(--text-3)" font-size="11">۰</text>
    </svg>
    <div class="row" style="justify-content:space-between" dir="ltr">
      <span class="fs-s txt-3">${esc(dateFa(points[0].ts))}</span>
      <span class="fs-s txt-3">${esc(dateFa(points[points.length - 1].ts))}</span>
    </div>`;
}

function formatBps(n) {
  n = n || 0;
  if (n >= 1e9) return fa((n / 1e9).toFixed(2)) + ' Gbps';
  if (n >= 1e6) return fa((n / 1e6).toFixed(2)) + ' Mbps';
  if (n >= 1e3) return fa((n / 1e3).toFixed(1)) + ' Kbps';
  return fa(n) + ' bps';
}

/* ==================== سلامت سخت‌افزار و SFP ==================== */
const HealthUI = { hours: 24 };

Views.health = async () => {
  if (!State.deviceId) return noDevice();
  const dev = State.devices.find((d) => d.id === State.deviceId) || {};
  const [healthData, sfpData] = await Promise.all([
    apiTry(`/api/devices/${State.deviceId}/health?hours=${HealthUI.hours}`, {}, null),
    apiTry(`/api/devices/${State.deviceId}/transceivers`, {}, null),
  ]);
  const latest = (healthData && healthData.latest) || null;
  const history = (healthData && healthData.history) || [];
  const sfps = (sfpData && sfpData.items) || [];

  const kpis = `<div class="grid g4 mb">
    <div class="kpi"><div class="ic" style="background:rgba(79,124,255,.16);color:#7aa2ff">${icon('activity', 22)}</div>
      <div><div class="v">${latest ? `${fa(latest.cpu_5m)}٪` : '—'}</div><div class="l">اشغال CPU (۵ دقیقه)</div></div></div>
    <div class="kpi"><div class="ic" style="background:rgba(139,92,246,.16);color:#c4b5fd">${icon('device', 22)}</div>
      <div><div class="v">${latest ? `${fa(latest.mem_used_pct)}٪` : '—'}</div><div class="l">اشغال حافظه</div></div></div>
    <div class="kpi"><div class="ic" style="background:rgba(245,158,11,.16);color:#fbbf24">${icon('monitor', 22)}</div>
      <div><div class="v">${latest && latest.temp_celsius != null ? `${fa(latest.temp_celsius)}°C` : '—'}</div>
        <div class="l">دمای دستگاه</div></div></div>
    <div class="kpi"><div class="ic" style="background:rgba(34,197,94,.16);color:#4ade80">${icon('topology', 22)}</div>
      <div><div class="v">${fa(sfps.length)}</div><div class="l">فرستنده‌گیرنده نوری فعال</div></div></div>
  </div>`;

  return kpis + `
  <div class="card"><div class="card-h"><h2>سلامت سخت‌افزار دستگاه</h2>
    <div class="d">میانگین اشغال CPU، درصد استفاده از حافظه و دمای حسگرهای داخلی در طول زمان.</div>
    <span class="sp"></span>
    <select id="healthHoursSelect" style="max-width:150px">
      ${[[6, '۶ ساعت اخیر'], [24, '۲۴ ساعت اخیر'], [168, '۷ روز اخیر'], [720, '۳۰ روز اخیر']]
        .map(([v, t]) => `<option value="${v}" ${v === HealthUI.hours ? 'selected' : ''}>
          ${esc(t)}</option>`).join('')}
    </select>
    <button class="btn sm primary" data-act="telemetry-collect"
      ${dev.host ? '' : 'disabled title="این دستگاه آدرس شبکه ندارد"'}>📡 پایش اکنون</button></div>
    ${!history.length ? `<div class="empty">هنوز نمونه سلامتی ثبت نشده است. «پایش اکنون» را
      بزنید یا پایش خودکار را از تنظیمات فعال کنید.</div>` : `
    ${metricChart(history, 'cpu_5m', '#7aa2ff', 'اشغال CPU (۵ دقیقه)', '٪', 100)}
    <div class="mt"></div>
    ${metricChart(history, 'mem_used_pct', '#c4b5fd', 'اشغال حافظه', '٪', 100)}
    <div class="mt"></div>
    ${metricChart(history, 'temp_celsius', '#fbbf24', 'دما', '°C')}`}
  </div>

  <div class="card"><div class="card-h"><h2>فرستنده‌گیرنده‌های نوری (SFP)</h2>
    <div class="d">وضعیت DOM شامل دما، ولتاژ، جریان و توان نوری ارسال/دریافت هر پورت فیبر.</div></div>
    <div class="tbl-wrap"><table class="tbl"><thead><tr>
      <th>پورت</th><th>دما (°C)</th><th>ولتاژ (V)</th><th>جریان (mA)</th>
      <th>توان ارسال (dBm)</th><th>توان دریافت (dBm)</th><th>به‌روزرسانی</th>
    </tr></thead><tbody>${sfps.map((t) => `<tr>
      <td class="mono">${esc(shortName(t.interface))}</td>
      <td class="mono">${t.temp_c != null ? fa(t.temp_c) : '—'}</td>
      <td class="mono">${t.voltage != null ? fa(t.voltage) : '—'}</td>
      <td class="mono">${t.current_ma != null ? fa(t.current_ma) : '—'}</td>
      <td class="mono">${t.tx_dbm != null ? fa(t.tx_dbm) : '—'}</td>
      <td class="mono">${t.rx_dbm != null ? fa(t.rx_dbm) : '—'}</td>
      <td class="fs-s txt-3">${timeAgo(t.updated_at)}</td>
    </tr>`).join('') || '<tr><td colspan="7" class="empty">فرستنده‌گیرنده نوری شناسایی نشد</td></tr>'}
    </tbody></table></div>
  </div>`;
};

/** نمودار خطی یک معیار سلامت (CPU، حافظه یا دما) بر اساس نمونه‌های ذخیره‌شده. */
function metricChart(points, key, color, label, unit, fixedMax) {
  const vals = points.map((p) => p[key]).filter((v) => v !== null && v !== undefined);
  if (!vals.length) return `<div class="empty">نمونه‌ای برای «${esc(label)}» ثبت نشده است.</div>`;
  const w = 760, h = 160, pad = 34;
  const maxV = fixedMax || Math.max(1, ...vals);
  const xs = points.map((_, i) => pad + (i * (w - 2 * pad)) / Math.max(1, points.length - 1));
  const yOf = (v) => h - pad - ((v == null ? 0 : v) / maxV) * (h - 2 * pad);
  const line = points.map((p, i) => `${i ? 'L' : 'M'}${xs[i].toFixed(1)},${yOf(p[key]).toFixed(1)}`)
    .join(' ');
  const last = vals[vals.length - 1];
  return `
    <div class="row mb" style="gap:14px">
      <span style="display:inline-block;width:10px;height:10px;border-radius:50%;
        background:${color};margin-left:6px"></span>
      <b>${esc(label)}</b>
      <span class="fs-s txt-3">آخرین مقدار: ${fa(last)}${esc(unit)}</span>
    </div>
    <svg viewBox="0 0 ${w} ${h}" style="width:100%;height:170px" dir="ltr">
      <line x1="${pad}" y1="${h - pad}" x2="${w - pad}" y2="${h - pad}"
        stroke="var(--line)" stroke-width="1"/>
      <line x1="${pad}" y1="${pad}" x2="${pad}" y2="${h - pad}" stroke="var(--line)" stroke-width="1"/>
      <path d="${line}" fill="none" stroke="${color}" stroke-width="2.2" stroke-linejoin="round"/>
      <text x="${pad}" y="${pad - 8}" fill="var(--text-3)" font-size="11">${fa(Math.round(maxV))}${esc(unit)}</text>
      <text x="${pad}" y="${h - pad + 16}" fill="var(--text-3)" font-size="11">۰</text>
    </svg>`;
}

/* ==================== تاریخچه ویرایش پیکربندی ==================== */
Views.history = async () => {
  if (!State.deviceId) return noDevice();
  const data = await apiTry(`/api/devices/${State.deviceId}/history`, {}, null);
  const items = (data && data.items) || [];
  const rows = items.map((h) => `<tr>
    <td>${dateFa(h.created_at)}<div class="fs-s txt-3">${timeAgo(h.created_at)}</div></td>
    <td>${esc(h.created_by || '—')}</td>
    <td>${(h.section_titles || []).map((t) =>
    `<span class="badge info">${esc(t)}</span>`).join(' ') || '—'}</td>
    <td>${esc(h.summary || '')}</td>
    <td class="row">
      <button class="btn sm ghost" data-act="hist-view" data-id="${h.id}">جزئیات</button>
      <button class="btn sm" data-act="hist-revert" data-id="${h.id}">بازگرداندن</button>
    </td></tr>`).join('');

  return `<div class="card"><div class="card-h"><h2>تاریخچه ویرایش پیکربندی</h2>
    <div class="d">هر تغییری که در سامانه ذخیره شود — با نام کاربر، زمان و مقدار قبل و بعد —
      اینجا ثبت می‌شود. مقادیر محرمانه پوشانده می‌شوند.</div></div>
    <div class="alert info"><span class="ic">🔀</span><div>
      این تاریخچه <b>ویرایش‌های داخل سامانه</b> را نشان می‌دهد. برای عکس کامل
      پیکربندی دستگاه، به بخش «پشتیبان‌گیری و بازیابی» بروید.</div></div>
    <div class="tbl-wrap"><table class="tbl"><thead><tr>
      <th style="width:190px">زمان</th><th style="width:120px">کاربر</th>
      <th style="width:260px">بخش‌ها</th><th>خلاصه تغییر</th><th style="width:190px"></th>
    </tr></thead><tbody>${rows
      || '<tr><td colspan="5" class="empty">هنوز ویرایشی ثبت نشده است</td></tr>'}
    </tbody></table></div></div>`;
};

/* ============================ گزارش‌ها ============================ */
Views.reports = async () => {
  const [trunkRep, fwRep, hwRep, sfpRep, loopRep, linkRep, alertRep] =
    await Promise.all([
      apiTry('/api/reports/trunk-compliance', {}, null),
      apiTry('/api/reports/firmware', {}, null),
      apiTry('/api/reports/hardware-health', {}, null),
      apiTry('/api/reports/sfp', {}, null),
      apiTry('/api/reports/loops', {}, null),
      apiTry('/api/reports/links', {}, null),
      apiTry('/api/reports/alerts', {}, null),
    ]);

  const xlsxBtn = (kind) => `<button class="btn sm ghost"
    data-act="fleet-xlsx" data-kind="${kind}">⬇ XLSX</button>`;
  const printBtn = `<button class="btn sm ghost"
    data-act="print-page">🖨 چاپ</button>`;

  const trunkItems = (trunkRep && trunkRep.items) || [];
  const trunkRows = trunkItems.map((t) => `<tr>
    <td>${esc(t.device_name)}</td>
    <td>${t.trunk_ok ? '<span class="badge ok">منطبق</span>'
    : '<span class="badge danger">غیرمنطبق</span>'}</td>
    <td class="fs-s">${t.non_compliant.length
    ? t.non_compliant.map((n) => `${esc(shortName(n.interface))} ← ${esc(n.neighbor || '—')}
      (نقش: ${esc(n.role)})`).join('، ')
    : '—'}</td></tr>`).join('');

  const fwItems = (fwRep && fwRep.items) || [];
  const fwRows = fwItems.map((g) => `<tr>
    <td class="mono">${esc(g.version)} ${g.is_reference ? '<span class="badge ok">مرجع</span>' : ''}</td>
    <td>${fa(g.count)}</td>
    <td class="fs-s">${g.devices.map((d) => esc(d.device_name)).join('، ')}</td></tr>`).join('');

  const hwItems = (hwRep && hwRep.items) || [];
  const hwRows = hwItems.map((h) => `<tr>
    <td>${esc(h.device_name)}</td>
    <td class="mono">${fa(h.cpu_5m)}٪</td>
    <td class="mono">${fa(h.mem_used_pct)}٪</td>
    <td class="mono">${h.temp_celsius != null ? `${fa(h.temp_celsius)}°C` : '—'}</td>
    <td class="fs-s txt-3">${timeAgo(h.ts)}</td></tr>`).join('');

  const sfpItems = (sfpRep && sfpRep.items) || [];
  const sfpRows = sfpItems.map((t) => `<tr>
    <td>${esc(t.device_name)}</td>
    <td class="mono">${esc(t.interface)}</td>
    <td class="mono">${t.temp_c != null ? `${fa(t.temp_c)}°C` : '—'}</td>
    <td class="mono">${t.tx_dbm != null ? fa(t.tx_dbm) : '—'}</td>
    <td class="mono">${t.rx_dbm != null ? fa(t.rx_dbm) : '—'}</td>
    <td>${t.healthy ? '<span class="badge ok">سالم</span>'
    : `<span class="badge danger">${esc(t.issues.join('، '))}</span>`}</td></tr>`).join('');

  const loopItems = (loopRep && loopRep.items) || [];
  const loopRows = loopItems.map((c, i) => `<tr>
    <td>${fa(i + 1)}</td>
    <td class="mono">${fa(c.size)}</td>
    <td>${c.devices.map((d) => esc(d)).join(' ← ')}</td></tr>`).join('');

  const linkSummary = (linkRep && linkRep.summary) || {};
  const linkItems = (linkRep && linkRep.items) || [];
  const linkRows = linkItems.map((l) => `<tr>
    <td>${esc(l.device_name)}</td>
    <td class="mono">${esc(l.interface)}</td>
    <td>${l.role === 'trunk' ? 'ترانک' : 'آپلینک'}</td>
    <td>${l.is_down ? '<span class="badge danger">پایین</span>'
    : '<span class="badge ok">بالا</span>'}</td>
    <td class="fs-s txt-3">${timeAgo(l.since)}</td></tr>`).join('');

  const alertItems = (alertRep && alertRep.items) || [];
  const alertRows = alertItems.slice(0, 50).map((a) => `<tr>
    <td><span class="badge ${esc(a.severity)}">${esc(a.severity_fa)}</span></td>
    <td class="fs-s">${esc(a.title)}</td>
    <td>${esc(a.device_name || '—')}</td>
    <td class="fs-s">${esc(a.category_fa)}</td>
    <td class="fs-s txt-3">${timeAgo(a.created_at)}</td></tr>`).join('');

  const fleetReports = `
  <div class="card"><div class="card-h"><h2>گزارش انطباق ترانک آپلینک‌ها</h2>
    <div class="d">بررسی اینکه پورت‌های متصل بین دو سوئیچ (طبق نقشه توپولوژی CDP) به‌صورت
      trunk یا uplink تنظیم شده‌اند یا خیر.
      ${trunkRep ? ` — ${fa(trunkRep.non_compliant_count)} دستگاه از ${fa(trunkRep.total)} غیرمنطبق` : ''}</div>
    <span class="sp"></span>${xlsxBtn('trunk-compliance')}${printBtn}</div>
    <div class="tbl-wrap"><table class="tbl"><thead><tr>
      <th>دستگاه</th><th>وضعیت</th><th>پورت‌های غیرمنطبق</th>
    </tr></thead><tbody>${trunkRows
    || '<tr><td colspan="3" class="empty">هنوز اتصال بین‌سوئیچی شناسایی نشده است</td></tr>'}
    </tbody></table></div></div>

  <div class="card"><div class="card-h"><h2>گزارش موجودی نسخه IOS / Firmware</h2>
    <div class="d">گروه‌بندی دستگاه‌ها بر اساس نسخه IOS؛ در صورت تعیین «نسخه مرجع» در
      تنظیمات، ناهمگونی نسخه‌ها مشخص می‌شود. نسخه‌ها با هر پایش تله‌متری تازه می‌شوند.</div>
    <span class="sp"></span>${xlsxBtn('firmware')}${printBtn}</div>
    <div class="tbl-wrap"><table class="tbl"><thead><tr>
      <th>نسخه IOS</th><th>تعداد دستگاه</th><th>دستگاه‌ها</th>
    </tr></thead><tbody>${fwRows
    || '<tr><td colspan="3" class="empty">اطلاعات نسخه IOS موجود نیست</td></tr>'}
    </tbody></table></div></div>

  <div class="card"><div class="card-h"><h2>گزارش سلامت سخت‌افزار ناوگان</h2>
    <div class="d">آخرین اشغال CPU، حافظه و دمای هر دستگاه دارای داده سلامت.</div>
    <span class="sp"></span>${xlsxBtn('hardware-health')}${printBtn}</div>
    <div class="tbl-wrap"><table class="tbl"><thead><tr>
      <th>دستگاه</th><th>CPU</th><th>حافظه</th><th>دما</th><th>آخرین نمونه</th>
    </tr></thead><tbody>${hwRows
    || '<tr><td colspan="5" class="empty">هنوز نمونه سلامتی ثبت نشده است</td></tr>'}
    </tbody></table></div></div>

  <div class="card"><div class="card-h"><h2>گزارش فرستنده‌گیرنده‌های نوری (SFP) و لینک فیبر</h2>
    <div class="d">دمای ماژول‌ها و توان نوری دریافتی (Rx) با آستانه‌های هشدار
      ${sfpRep ? `${fa(sfpRep.rx_threshold)} dBm و ${fa(sfpRep.temp_threshold)}°C — `
      : ''}${sfpRep ? `${fa(sfpRep.warning_count)} هشدار از ${fa(sfpRep.total)} ماژول فعال` : ''}</div>
    <span class="sp"></span>${xlsxBtn('sfp')}${printBtn}</div>
    <div class="tbl-wrap"><table class="tbl"><thead><tr>
      <th>دستگاه</th><th>پورت</th><th>دما</th><th>Tx (dBm)</th><th>Rx (dBm)</th>
      <th>وضعیت</th>
    </tr></thead><tbody>${sfpRows
    || '<tr><td colspan="6" class="empty">داده SFP ثبت نشده است؛ «پایش اکنون» را اجرا کنید</td></tr>'}
    </tbody></table></div></div>

  <div class="card"><div class="card-h"><h2>گزارش تشخیص حلقه شبکه</h2>
    <div class="d">جست‌وجوی چرخه در نقشه توپولوژی CDP بین دستگاه‌های تحت مدیریت
      ${loopRep ? ` — ${fa(loopRep.cycle_count)} حلقه توپولوژی و ${fa(loopRep.active_loop_alerts)} هشدار فعال جابه‌جایی MAC` : ''}</div>
    <span class="sp"></span>${xlsxBtn('loops')}${printBtn}</div>
    <div class="tbl-wrap"><table class="tbl"><thead><tr>
      <th>شماره</th><th>تعداد دستگاه</th><th>مسیر حلقه</th>
    </tr></thead><tbody>${loopRows
    || '<tr><td colspan="3" class="empty">حلقه‌ای در نقشه توپولوژی شناسایی نشد 🎉</td></tr>'}
    </tbody></table></div></div>

  <div class="card"><div class="card-h"><h2>گزارش وضعیت لینک و آپلینک‌ها</h2>
    <div class="d">وضعیت پورت‌های ترانک/آپلینک بر اساس آخرین پایش
      ${linkRep ? ` — کل: ${fa(linkSummary.uplinks || 0)} · بالا: ${fa(linkSummary.up || 0)}
      · پایین: ${fa(linkSummary.down || 0)} · رویداد ۲۴ ساعت اخیر: ${fa(linkSummary.events_24h || 0)}` : ''}</div>
    <span class="sp"></span>${xlsxBtn('links')}${printBtn}</div>
    <div class="tbl-wrap"><table class="tbl"><thead><tr>
      <th>دستگاه</th><th>پورت</th><th>نقش</th><th>وضعیت</th><th>از</th>
    </tr></thead><tbody>${linkRows
    || '<tr><td colspan="5" class="empty">پورت آپلینک/ترانک با داده لینک شناسایی نشده است</td></tr>'}
    </tbody></table></div></div>

  <div class="card"><div class="card-h"><h2>گزارش هشدارهای فعال</h2>
    <div class="d">هشدارهای برطرف‌نشده به تفکیک شدت
      ${alertRep ? ` — ${fa(alertRep.active)} فعال و ${fa(alertRep.acknowledged)} تأییدشده` : ''}</div>
    <span class="sp"></span>${xlsxBtn('alerts')}${printBtn}</div>
    <div class="tbl-wrap"><table class="tbl"><thead><tr>
      <th>شدت</th><th>عنوان</th><th>دستگاه</th><th>دسته</th><th>زمان</th>
    </tr></thead><tbody>${alertRows
    || '<tr><td colspan="5" class="empty">هشدار برطرف‌نشده‌ای وجود ندارد 🎉</td></tr>'}
    </tbody></table></div></div>`;

  if (!State.deviceId) return fleetReports + noDevice();

  const kinds = [
    { id: 'security', title: 'گزارش ارزیابی امنیتی', desc: 'امتیاز، رتبه و یافته‌های تفصیلی با دستور اصلاح', icon: '🛡️', csv: true },
    { id: 'compliance', title: 'گزارش انطباق', desc: 'درصد انطباق با CIS Benchmark و NIST SP 800-53', icon: '📋', csv: true },
    { id: 'ports', title: 'گزارش جامع پورت‌ها', desc: 'فهرست کامل پورت‌ها، VLAN و حفاظت‌های فعال', icon: '🔌', csv: true },
    { id: 'vlans', title: 'گزارش VLAN', desc: 'شبکه‌های مجازی، SVI و پورت‌های عضو', icon: '🧩', csv: false },
    { id: 'changes', title: 'تاریخچه تغییرات', desc: 'تمام تغییرات پیکربندی و رویدادهای حسابرسی', icon: '🕓', csv: false },
  ];
  return fleetReports + `<div class="card"><div class="card-h"><h2>گزارش‌های دستگاه انتخاب‌شده</h2>
    <div class="d">گزارش‌ها به زبان فارسی، راست‌چین و آماده چاپ تولید می‌شوند.</div>
    <span class="sp"></span>${printBtn}</div>
    <div class="field" style="max-width:420px"><label>مبنای گزارش</label>
      <select id="reportSource">
        <option value="device">آخرین پیکربندی خوانده‌شده از دستگاه</option>
        <option value="intent">پیکربندی در حال ویرایش در سامانه</option>
      </select></div>
    <div class="grid g2">${kinds.map((k) => `
      <div class="list-item">
        <div style="font-size:22px;width:40px;text-align:center">${k.icon}</div>
        <div><div class="ttl">${esc(k.title)}</div><div class="sub">${esc(k.desc)}</div></div>
        <span class="sp"></span>
        <button class="btn sm primary" data-act="report-open" data-kind="${k.id}">مشاهده</button>
        <button class="btn sm ghost" data-act="report-xlsx" data-kind="${k.id}">XLSX</button>
        ${k.csv ? `<button class="btn sm ghost" data-act="report-csv" data-kind="${k.id}">CSV</button>` : ''}
      </div>`).join('')}</div>
    <div class="alert info mt"><span class="ic">🖨️</span><div>
      گزارش در زبانه جدید باز می‌شود؛ با Ctrl+P می‌توانید آن را به PDF تبدیل کنید.
      خروجی XLSX همه گزارش‌ها (ناوگان و دستگاه) با دکمهٔ XLSX قابل دانلود است.</div></div>
  </div>`;
};

/* ==================== پشتیبان‌گیری و بازگردانی ==================== */
const BackupUI = { left: null, right: null, compare: null, filterKind: '' };

Views.snapshots = async () => {
  if (!State.deviceId) return noDevice();
  const data = await apiTry(`/api/devices/${State.deviceId}/snapshots`, {}, null);
  if (!data) return '<div class="empty">بارگذاری فهرست پشتیبان‌ها ناموفق بود.</div>';
  State.snapshots = data.items || [];
  State.restores = data.restores || [];
  const sched = await apiTry('/api/backup/schedule', {}, null) || {};
  const dev = State.devices.find((d) => d.id === State.deviceId) || {};
  const deviceVendor = platformVendorForDeviceType(dev.device_type);
  const list = State.snapshots.filter((s) => !BackupUI.filterKind || s.kind === BackupUI.filterKind);

  const kindBadge = (k) => k === 'startup'
    ? '<span class="badge accent">راه‌اندازی</span>'
    : '<span class="badge info">جاری</span>';

  const rows = list.map((s) => `<tr${BackupUI.left === s.id || BackupUI.right === s.id ? ' class="sel"' : ''}>
    <td><label class="chk" title="انتخاب برای مقایسه">
      <input type="checkbox" data-cmp="${s.id}"
        ${BackupUI.left === s.id || BackupUI.right === s.id ? 'checked' : ''}></label></td>
    <td>${s.pinned ? '<span title="سنجاق‌شده — در پاک‌سازی خودکار حذف نمی‌شود">📌</span>' : ''}</td>
    <td>${dateFa(s.created_at)}<div class="fs-s txt-3">${timeAgo(s.created_at)}</div></td>
    <td>${esc(s.label || '—')}${s.note ? `<div class="fs-s txt-3">${esc(s.note)}</div>` : ''}</td>
    <td>${kindBadge(s.kind)}</td>
    <td><span class="badge info">${esc(s.source_fa || s.source)}</span></td>
    <td>${fa(Math.round((s.size || 0) / 1024))} ک.ب</td>
    <td class="mono fs-s" title="اثرانگشت SHA-256">${esc(s.checksum_short || '—')}</td>
    <td>${esc(s.created_by || '—')}</td>
    <td class="row" style="gap:5px">
      <button class="btn sm ghost" data-act="snap-view" data-id="${s.id}">مشاهده</button>
      ${['cisco', 'huawei'].includes(s.source_vendor)
        ? `<button class="btn sm" data-act="snap-convert" data-id="${s.id}"
          title="ساخت پیش‌نمایش تبدیل به فروشنده دیگر">⇄ تبدیل</button>` : ''}
      ${s.source_vendor === deviceVendor && deviceVendor !== 'huawei'
        ? `<button class="btn sm ok" data-act="snap-restore" data-id="${s.id}"
          title="بازگردانی این نسخه روی دستگاه">↩ بازگردانی</button>`
        : `<button class="btn sm" disabled title="بازگردانی خام برای این نسخه/پلتفرم مجاز نیست">
          ↩ بازگردانی مسدود</button>`}
      ${s.source_vendor === deviceVendor
        ? `<button class="btn sm" data-act="snap-load" data-id="${s.id}">ویزارد</button>`
        : `<button class="btn sm" disabled title="بارگذاری snapshot فروشنده دیگر در ویزارد مجاز نیست">
          ویزارد مسدود</button>`}
      <button class="btn sm ghost" data-act="snap-dl" data-id="${s.id}">⬇</button>
      <button class="btn sm ghost" data-act="snap-pin" data-id="${s.id}"
        data-pinned="${s.pinned ? 1 : 0}">${s.pinned ? 'برداشتن سنجاق' : '📌 سنجاق'}</button>
      ${State.user.role === 'admin' && !s.pinned ? `<button class="btn sm danger"
        data-act="snap-del" data-id="${s.id}">حذف</button>` : ''}
    </td></tr>`).join('');

  const restoreRows = (State.restores || []).map((r) => `<tr>
    <td>${dateFa(r.created_at)}</td>
    <td>نسخه #${fa(r.snapshot_id)}</td>
    <td>${esc({ merge: 'ادغام', replace: 'جایگزینی کامل' }[r.mode] || r.mode)}</td>
    <td>${fa(r.commands)}</td>
    <td><span class="badge ${r.status === 'ok' ? 'ok' : 'danger'}">
      ${r.status === 'ok' ? 'موفق' : 'ناموفق'}</span></td>
    <td>${esc(r.created_by || '—')}</td>
    <td>${r.rollback_id ? `<button class="btn sm ghost" data-act="snap-view"
      data-id="${r.rollback_id}">نسخه پیش از بازگردانی</button>` : '—'}</td>
  </tr>`).join('');

  const cmp = BackupUI.compare;
  const totalMb = ((data.total_bytes || 0) / 1048576).toFixed(2);

  return `
  <div class="grid g4 mb">
    <div class="kpi"><div class="ic" style="background:rgba(79,124,255,.16);color:#7aa2ff">🗄️</div>
      <div><div class="v">${fa(State.snapshots.length)}</div><div class="l">نسخه ذخیره‌شده</div></div></div>
    <div class="kpi"><div class="ic" style="background:rgba(245,158,11,.16);color:#fbbf24">📌</div>
      <div><div class="v">${fa(data.pinned_count || 0)}</div><div class="l">سنجاق‌شده</div></div></div>
    <div class="kpi"><div class="ic" style="background:rgba(139,92,246,.16);color:#c4b5fd">💾</div>
      <div><div class="v">${fa(totalMb)}</div><div class="l">مگابایت</div></div></div>
    <div class="kpi"><div class="ic" style="background:rgba(34,197,94,.16);color:#4ade80">↩</div>
      <div><div class="v">${fa((State.restores || []).length)}</div><div class="l">بازگردانی انجام‌شده</div></div></div>
  </div>

  <div class="card"><div class="card-h"><h2>پشتیبان‌گیری</h2>
    <div class="d">هر بازخوانی، اعمال و بازگردانی به‌صورت خودکار یک نسخه ثبت می‌کند.
      نسخه‌های سنجاق‌شده هرگز در پاک‌سازی خودکار حذف نمی‌شوند.</div>
    <span class="sp"></span>
    <button class="btn sm primary" data-act="backup-now"
      ${dev.host ? '' : 'disabled title="این دستگاه آدرس شبکه ندارد"'}>
      💾 پشتیبان‌گیری اکنون</button>
    <button class="btn sm" data-act="wiz-import">📄 بارگذاری متن/فایل</button>
    <button class="btn sm ghost" data-act="backup-export">📦 برون‌بری بسته</button>
    <button class="btn sm ghost" data-act="backup-import">📥 درون‌ریزی بسته</button>
    ${State.user.role === 'admin' ? `<button class="btn sm ghost"
      data-act="backup-export-all">🗃 پشتیبان کل سامانه</button>` : ''}
  </div>
  ${dev.host ? '' : `<div class="alert warn"><span class="ic">⚠️</span><div>
    این دستگاه آدرس شبکه ندارد؛ پشتیبان‌گیری خودکار ممکن نیست. می‌توانید خروجی
    <code class="mono">show running-config</code> را با «بارگذاری متن/فایل» ذخیره کنید.</div></div>`}

  <div class="row mb">
    <select id="backupKindFilter" style="max-width:220px">
      <option value="">همه نسخه‌ها</option>
      <option value="running" ${BackupUI.filterKind === 'running' ? 'selected' : ''}>فقط پیکربندی جاری</option>
      <option value="startup" ${BackupUI.filterKind === 'startup' ? 'selected' : ''}>فقط پیکربندی راه‌اندازی</option>
    </select>
    <span class="sp" style="margin-right:auto"></span>
    <span class="fs-s txt-3">برای مقایسه، دو نسخه را تیک بزنید</span>
    <button class="btn sm" data-act="snap-compare"
      ${BackupUI.left && BackupUI.right ? '' : 'disabled'}>⇄ مقایسه دو نسخه</button>
  </div>
  <div class="tbl-wrap"><table class="tbl"><thead><tr>
    <th style="width:36px"></th><th style="width:30px"></th><th>زمان</th><th>برچسب</th>
    <th>نوع</th><th>منبع</th><th>حجم</th><th>اثرانگشت</th><th>کاربر</th><th></th>
  </tr></thead><tbody>${rows || '<tr><td colspan="10" class="empty">هنوز پشتیبانی ذخیره نشده است</td></tr>'}</tbody>
  </table></div></div>

  ${cmp ? `<div class="card"><div class="card-h">
    <h2>مقایسه نسخه #${fa(cmp.left.id)} با #${fa(cmp.right.id)}</h2>
    <span class="sp"></span>
    <span class="badge ${cmp.identical ? 'ok' : 'warn'}">
      ${cmp.identical ? 'کاملاً یکسان' : `${fa(cmp.added)} افزوده · ${fa(cmp.removed)} حذف‌شده`}</span>
    <button class="btn sm ghost" data-act="cmp-close">بستن</button>
    <div class="d">${dateFa(cmp.left.created_at)} ← ${dateFa(cmp.right.created_at)}</div></div>
    ${cmp.identical ? '<div class="empty">✅ محتوای دو نسخه دقیقاً یکسان است.</div>'
      : renderDiff(cmp.diff)}</div>` : ''}

  <div class="card"><div class="card-h"><h2>پشتیبان‌گیری خودکار</h2>
    <div class="d">زمان‌بند، در بازه تعیین‌شده از همه دستگاه‌های دارای اعتبارنامه پشتیبان می‌گیرد.</div>
    <span class="sp"></span>
    <button class="btn sm" data-act="backup-run-all">▶ اجرای فوری برای همه دستگاه‌ها</button></div>
    <div class="grid g3">
      <div class="field"><label class="switch">
        <input type="checkbox" id="schedEnabled" ${sched.enabled ? 'checked' : ''}>
        <span class="track"></span><span class="lbl">فعال‌سازی زمان‌بند
          <small>پیش‌فرض خاموش است</small></span></label></div>
      <div class="field"><label>بازه پشتیبان‌گیری</label>
        <select id="schedHours">
          ${[1, 6, 12, 24, 48, 168].map((h) => `<option value="${h}"
            ${Number(sched.interval_hours) === h ? 'selected' : ''}>${
    h === 168 ? 'هفتگی' : h === 24 ? 'روزانه' : `هر ${fa(h)} ساعت`}</option>`).join('')}
        </select></div>
      <div class="field"><label>تعداد نسخه نگه‌داشته‌شده برای هر دستگاه</label>
        <input type="number" id="schedRetention" min="5" max="1000"
          value="${attr(data.retention || 50)}">
        <div class="help">نسخه‌های سنجاق‌شده شمرده و حذف نمی‌شوند.</div></div>
    </div>
    <div class="row">
      <button class="btn primary" data-act="sched-save">💾 ذخیره تنظیمات زمان‌بند</button>
      <span class="fs-s txt-3">
        ${sched.last_run ? `آخرین اجرا: ${timeAgo(sched.last_run)} — ${esc(sched.last_result || '')}`
      : 'تاکنون اجرا نشده است'}
      </span>
    </div>
  </div>

  <div class="card"><div class="card-h"><h2>تاریخچه بازگردانی</h2>
    <div class="d">پیش از هر بازگردانی، نسخه فعلی دستگاه به‌صورت خودکار و سنجاق‌شده ذخیره می‌شود.</div></div>
    <div class="tbl-wrap"><table class="tbl"><thead><tr>
      <th>زمان</th><th>نسخه مبدأ</th><th>حالت</th><th>تعداد دستور</th><th>نتیجه</th>
      <th>کاربر</th><th>بازگشت</th></tr></thead>
      <tbody>${restoreRows || '<tr><td colspan="7" class="empty">بازگردانی‌ای انجام نشده است</td></tr>'}</tbody>
    </table></div></div>`;
};

const AuditUI = { tab: 'actions' };

Views.audit = async () => {
  const [data, logins] = await Promise.all([
    apiTry('/api/audit?limit=300', {}, null),
    apiTry('/api/login-history?limit=300', {}, null),
  ]);
  const rows = ((data && data.items) || []).map((a) => `<tr>
    <td>${dateFa(a.ts)}<div class="fs-s txt-3">${timeAgo(a.ts)}</div></td>
    <td>${esc(a.username || '—')}</td>
    <td><span class="badge ${a.severity === 'warning' ? 'warn' : 'info'}">${esc(a.action)}</span></td>
    <td>${esc(a.target || '—')}</td>
    <td class="fs-s txt-2">${esc((a.detail || '').slice(0, 160))}</td>
    <td class="mono fs-s">${esc(a.ip || '—')}</td>
    <td class="mono fs-s">${esc(a.mac || '—')}</td></tr>`).join('');

  const li = (logins && logins.items) || [];
  const loginRows = li.map((l) => `<tr>
    <td>${dateFa(l.ts)}<div class="fs-s txt-3">${timeAgo(l.ts)}</div></td>
    <td>${esc(l.username || '—')}</td>
    <td><span class="badge ${l.ok ? 'ok' : 'danger'}">${l.ok ? 'موفق' : 'ناموفق'}</span></td>
    <td class="mono fs-s">${esc(l.ip || '—')}</td>
    <td class="mono fs-s">${esc(l.mac || '—')}</td>
    <td class="fs-s">${esc(l.reason || '—')}</td>
    <td class="fs-s txt-3" title="${attr(l.user_agent || '')}">
      ${esc((l.user_agent || '—').slice(0, 70))}</td></tr>`).join('');

  const tabs = [
    ['actions', `عملیات کاربران (${fa(((data && data.items) || []).length)})`],
    ['logins', `سابقه ورود (${fa(li.length)})`],
  ].map(([k, t]) => `<button class="${AuditUI.tab === k ? 'active' : ''}"
      data-audit-tab="${k}">${esc(t)}</button>`).join('');

  return `
  ${AuditUI.tab === 'logins' ? `<div class="grid g4 mb">
    <div class="kpi"><div class="ic" style="background:rgba(34,197,94,.16);color:#4ade80">✓</div>
      <div><div class="v">${fa((logins || {}).succeeded || 0)}</div><div class="l">ورود موفق</div></div></div>
    <div class="kpi"><div class="ic" style="background:rgba(239,68,68,.16);color:#f87171">✗</div>
      <div><div class="v">${fa((logins || {}).failed || 0)}</div><div class="l">ورود ناموفق</div></div></div>
    <div class="kpi"><div class="ic" style="background:rgba(79,124,255,.16);color:#7aa2ff">🌐</div>
      <div><div class="v">${fa((logins || {}).unique_ips || 0)}</div><div class="l">آدرس IP یکتا</div></div></div>
    <div class="kpi"><div class="ic" style="background:rgba(139,92,246,.16);color:#c4b5fd">👁</div>
      <div><div class="v">${(logins || {}).scope === 'self' ? 'خودم' : 'همه'}</div>
      <div class="l">دامنه نمایش</div></div></div>
  </div>` : ''}
  <div class="card"><div class="card-h"><h2>حسابرسی سامانه</h2>
    <div class="d">عملیات کاربران و سابقه ورود، به‌همراه آدرس IP و MAC ثبت می‌شود.</div>
    <span class="sp"></span>
    ${AuditUI.tab === 'logins'
      ? '<button class="btn sm ghost" data-act="login-export">⬇ خروجی CSV</button>' : ''}
  </div>
    <div class="pill-tabs mb">${tabs}</div>
    ${AuditUI.tab === 'logins' ? `<div class="alert info"><span class="ic">ℹ️</span><div>
      ${esc((logins || {}).mac_note || '')}</div></div>` : ''}
    ${AuditUI.tab === 'actions' ? `<div class="tbl-wrap" style="max-height:620px">
      <table class="tbl"><thead><tr>
        <th>زمان</th><th>کاربر</th><th>عملیات</th><th>هدف</th><th>جزئیات</th>
        <th>آدرس IP</th><th>آدرس MAC</th></tr></thead>
      <tbody>${rows || '<tr><td colspan="7" class="empty">رویدادی ثبت نشده است</td></tr>'}</tbody>
      </table></div>`
      : `<div class="tbl-wrap" style="max-height:620px"><table class="tbl"><thead><tr>
        <th>زمان</th><th>نام کاربری</th><th>نتیجه</th><th>آدرس IP</th><th>آدرس MAC</th>
        <th>دلیل</th><th>عامل کاربری</th></tr></thead>
      <tbody>${loginRows || '<tr><td colspan="7" class="empty">سابقه‌ای ثبت نشده است</td></tr>'}</tbody>
      </table></div>`}
  </div>`;
};

/* ============================ کاربران و تنظیمات ============================ */
Views.users = async () => {
  if (State.user.role !== 'admin') return '<div class="empty">این بخش فقط برای مدیران در دسترس است.</div>';
  const data = await apiTry('/api/users', {}, null);
  State.users = (data && data.items) || [];
  const roleFa = { admin: 'مدیر', operator: 'اپراتور', viewer: 'بیننده' };
  const rows = State.users.map((u) => `<tr>
    <td><b>${esc(u.username)}</b></td><td>${esc(u.full_name || '—')}</td>
    <td><span class="badge ${u.role === 'admin' ? 'accent' : 'info'}">${roleFa[u.role] || u.role}</span></td>
    <td><span class="badge ${u.is_active ? 'ok' : 'danger'}">${u.is_active ? 'فعال' : 'غیرفعال'}</span></td>
    <td class="fs-s txt-3">${timeAgo(u.last_login)}</td>
    <td class="row">
      <button class="btn sm ghost" data-act="user-edit" data-id="${u.id}">ویرایش</button>
      <button class="btn sm danger" data-act="user-del" data-id="${u.id}">حذف</button></td>
    </tr>`).join('');
  return `<div class="card"><div class="card-h"><h2>کاربران سامانه</h2>
    <div class="d">نقش‌ها: مدیر (دسترسی کامل) · اپراتور (پیکربندی و اعمال) · بیننده (فقط مشاهده)</div>
    <span class="sp"></span>
    <button class="btn sm primary" data-act="user-new">+ کاربر جدید</button></div>
    <div class="tbl-wrap"><table class="tbl"><thead><tr>
      <th>نام کاربری</th><th>نام کامل</th><th>نقش</th><th>وضعیت</th><th>آخرین ورود</th><th></th>
    </tr></thead><tbody>${rows}</tbody></table></div></div>`;
};

Views.settings = async () => {
  const [s, telemetrySched] = await Promise.all([
    apiTry('/api/settings', {}, null),
    apiTry('/api/telemetry/schedule', {}, null),
  ]);
  const settings = s || {};
  const tsched = telemetrySched || { enabled: false, interval_minutes: 15 };
  const isAdmin = State.user.role === 'admin';
  return `<div class="card"><div class="card-h"><h2>تنظیمات سامانه</h2>
    ${isAdmin ? '<span class="sp"></span><button class="btn sm primary" data-act="settings-save">💾 ذخیره</button>' : ''}
    <div class="d">${isAdmin ? 'این تنظیمات روی رفتار پیش‌فرض ویزارد و اعمال پیکربندی اثر می‌گذارد.'
      : 'فقط مدیران می‌توانند این تنظیمات را تغییر دهند.'}</div></div>
    ${F.grid(2,
      F.select('', 'بسته امنیتی پیش‌فرض', [
        { v: 'baseline', t: 'پایه' }, { v: 'hardened', t: 'سخت‌شده' }, { v: 'zero-trust', t: 'اعتماد صفر' }],
        { value: settings.default_package || 'hardened', disabled: !isAdmin }),
      F.num('', 'مدت پیش‌فرض شبکه ایمن (دقیقه)', {
        value: settings.default_safety_minutes || 5, min: 0, max: 60, disabled: !isAdmin }),
      F.toggle('', 'اجبار شبکه ایمن هنگام اعمال', {
        value: !!settings.require_safety_reload, disabled: !isAdmin }),
      F.toggle('', 'اسکن خودکار پس از هر اعمال', {
        value: settings.auto_scan_after_apply !== false, disabled: !isAdmin }),
      F.num('', 'تعداد نسخه‌های نگه‌داری‌شده', {
        value: settings.snapshot_retention || 50, min: 5, max: 1000, disabled: !isAdmin }),
      F.text('', 'نسخه مرجع IOS/firmware', {
        value: settings.ios_reference_version || '', ph: 'مثلاً 17.9.4a', max: 40, disabled: !isAdmin,
        help: 'در صورت تعیین، دستگاه‌هایی که نسخه IOS آن‌ها با این مقدار یکسان نباشد در' +
          ' «گزارش موجودی نسخه IOS» و با هشدار «عدم یکسانی نسخه IOS» مشخص می‌شوند.' }))}
  </div>
  ${await renderRoleManager()}
  ${await renderAlertRulesManager()}
  <div class="card"><div class="card-h"><h2>پایش خودکار ترافیک پورت و توپولوژی</h2>
    <div class="d">در صورت فعال بودن، سامانه هر چند دقیقه یک‌بار با SSH به دستگاه‌های
      دارای اعتبارنامه وصل می‌شود تا نرخ ترافیک پورت‌ها و همسایه‌های CDP را
      به‌روزرسانی کند؛ داده‌های آن پایه نمودار پهنای باند و نقشه توپولوژی است.</div>
    <span class="sp"></span>
    <button class="btn sm" data-act="telemetry-run-now">▶ اجرای فوری برای همه دستگاه‌ها</button></div>
    <div class="grid g3">
      <div class="field"><label class="switch">
        <input type="checkbox" id="telSchedEnabled" ${tsched.enabled ? 'checked' : ''}
          ${isAdmin ? '' : 'disabled'}>
        <span class="track"></span><span class="lbl">فعال‌سازی پایش خودکار
          <small>پیش‌فرض خاموش است</small></span></label></div>
      <div class="field"><label>بازه پایش</label>
        <select id="telSchedInterval" ${isAdmin ? '' : 'disabled'}>
          ${[5, 10, 15, 30, 60, 120].map((m) => `<option value="${m}"
            ${Number(tsched.interval_minutes) === m ? 'selected' : ''}>هر ${fa(m)} دقیقه</option>`).join('')}
        </select></div>
      <div class="field"><label>نگه‌داری سابقه لینک و ترافیک (روز)</label>
        <input type="number" id="telSchedRetention" min="7" max="3650"
          value="${attr(settings.link_history_days || 180)}" ${isAdmin ? '' : 'disabled'}>
        <div class="help">سابقه ترافیک حداکثر ۳۰ روز نگه‌داری می‌شود؛ این عدد فقط برای
          سابقه بالا/پایین شدن پورت اعمال می‌شود.</div></div>
    </div>
    ${isAdmin ? `<div class="row">
      <button class="btn primary" data-act="telemetry-sched-save">💾 ذخیره تنظیمات پایش</button>
      <span class="fs-s txt-3">
        ${tsched.last_run ? `آخرین اجرا: ${timeAgo(tsched.last_run)} — ${esc(tsched.last_result || '')}`
      : 'تاکنون اجرا نشده است'}
      </span>
    </div>` : ''}
  </div>
  <div class="card" id="accountCard"><div class="card-h"><h2>حساب کاربری من</h2>
    <div class="d">${esc(State.user.full_name || State.user.username)} — نقش:
      ${esc({ admin: 'مدیر', operator: 'اپراتور', viewer: 'بیننده' }[State.user.role])}</div></div>
    <div class="grid g3">
      ${F.pass('', 'گذرواژه فعلی', { })}
      ${F.pass('', 'گذرواژه جدید', { help: 'حداقل ۱۰ کاراکتر با ترکیب حروف، عدد و نماد' })}
      ${F.pass('', 'تکرار گذرواژه جدید', {})}
    </div>
    <button class="btn primary" data-act="change-password">🔑 تغییر گذرواژه</button>
  </div>
  <div class="card"><div class="card-h"><h2>درباره سامانه</h2></div>
    <div class="grid g3">
      <div class="list-item"><div><div class="ttl">نسخه</div>
        <div class="sub">${esc(State.app.version || '1.0.0')}</div></div></div>
      <div class="list-item"><div><div class="ttl">قواعد امنیتی</div>
        <div class="sub">${fa((State.meta && State.meta.rules_count) || 0)} قاعده فعال</div></div></div>
      <div class="list-item"><div><div class="ttl">حالت اجرا</div>
        <div class="sub">${State.app.read_only ? 'فقط خواندن' : 'کامل'}</div></div></div>
    </div>
    <div class="alert info mt"><span class="ic">📚</span><div>
      مراجع به‌کاررفته: CIS Cisco IOS Benchmark، NIST SP 800-53،
      Cisco Catalyst Hardening Guide و معماری Cisco IBNS 2.0.</div></div>
  </div>`;
};

/* ---------- مدیریت نقش دستگاه‌های متصل به پورت ---------- */
async function renderRoleManager() {
  const data = await apiTry('/api/port-roles', {}, null);
  const roles = (data && data.items) || [];
  State.portRoles = roles;
  const isAdmin = State.user.role === 'admin';

  const cards = roles.map((r) => `
    <div class="list-item" style="border-right:4px solid ${attr(r.color)}">
      <div style="font-size:20px;width:34px;text-align:center">${esc(r.icon || '●')}</div>
      <div>
        <div class="ttl">${esc(r.title)}
          ${r.builtin ? '<span class="badge info">پیش‌فرض</span>' : ''}</div>
        <div class="sub">${esc(r.description || '')}</div>
        <div class="sub mono fs-s">${esc(r.key)}
          ${r.vlan ? ` · VLAN ${fa(r.vlan)}` : ''}
          ${r.zt_policy ? ` · ${esc(r.zt_policy)}` : ''}
          ${r.ps_maximum ? ` · حداکثر ${fa(r.ps_maximum)} MAC` : ''}
          ${r.dhcp_exclude ? ' · بدون DHCP' : ''}</div>
      </div>
      <span class="sp"></span>
      <span class="badge ${r.usage ? 'accent' : 'info'}">${fa(r.usage || 0)} پورت</span>
      <span style="width:26px;height:26px;border-radius:7px;background:${attr(r.color)}"
        title="${attr(r.color)}"></span>
      ${isAdmin ? `<button class="btn sm ghost" data-act="role-edit"
          data-key="${attr(r.key)}">ویرایش</button>` : ''}
      ${isAdmin && !r.builtin ? `<button class="btn sm danger" data-act="role-del"
          data-key="${attr(r.key)}">حذف</button>` : ''}
    </div>`).join('');

  return `<div class="card"><div class="card-h"><h2>نقش دستگاه‌های متصل به پورت</h2>
    <div class="d">نوع دستگاه پشت هر پورت (مثل POS یا رادیولوژی) با رنگ اختصاصی،
      در نمای کلی پورت‌ها نمایش داده می‌شود.</div>
    <span class="sp"></span>
    ${isAdmin ? '<button class="btn sm primary" data-act="role-new">+ نقش جدید</button>' : ''}
  </div>
  ${isAdmin ? '' : '<div class="alert info"><span class="ic">ℹ️</span><div>تنها مدیران می‌توانند نقش‌ها را تغییر دهند.</div></div>'}
  <div class="grid g2">${cards}</div></div>`;
}

/* ---------- مدیریت قواعد مانیتورینگ هوشمند و هشدار ---------- */
async function renderAlertRulesManager() {
  const data = await apiTry('/api/alert-rules', {}, null);
  const items = (data && data.items) || [];
  const isAdmin = State.user.role === 'admin';
  const byCategory = {};
  items.forEach((r) => { (byCategory[r.category_fa] = byCategory[r.category_fa] || []).push(r); });

  const rows = Object.keys(byCategory).map((cat) => `
    <div class="sec-divider">${esc(cat)}</div>
    ${byCategory[cat].map((r) => alertRuleRow(r, isAdmin)).join('')}`).join('');

  return `<div class="card"><div class="card-h"><h2>قواعد مانیتورینگ هوشمند و هشدار</h2>
    <div class="d">هر قاعده فنی یا امنیتی را می‌توانید جداگانه فعال/غیرفعال کنید و در صورت
      وجود، آستانه آن را تنظیم نمایید.</div></div>
    ${rows || '<div class="empty">قاعده‌ای یافت نشد.</div>'}</div>`;
}

function alertRuleRow(r, isAdmin) {
  const params = Object.keys(r.param_schema || {});
  return `<div class="list-item" style="align-items:flex-start">
    <label class="switch" style="margin-top:2px">
      <input type="checkbox" data-alert-rule-toggle="${attr(r.key)}" ${r.enabled ? 'checked' : ''}
        ${isAdmin ? '' : 'disabled'}>
      <span class="track"></span>
    </label>
    <div style="flex:1">
      <div class="ttl">${esc(r.title)} <span class="badge ${esc(r.severity)}">${esc(r.severity_fa)}</span>
        ${r.active_count ? `<span class="badge warn">${fa(r.active_count)} فعال</span>` : ''}</div>
      <div class="sub">${esc(r.description)}</div>
      ${params.length ? `<div class="row mt-s" style="gap:10px;flex-wrap:wrap;align-items:flex-end">
        ${params.map((p) => {
          const schema = r.param_schema[p];
          if (schema.type === 'bool') {
            return `<label class="switch" style="margin:0 10px 6px 0">
              <input type="checkbox" data-rule-param="${attr(r.key)}" data-param="${attr(p)}"
                data-param-type="bool" ${r.params[p] ? 'checked' : ''} ${isAdmin ? '' : 'disabled'}>
              <span class="track"></span><span class="lbl">${esc(schema.label)}</span></label>`;
          }
          return `<div class="field" style="min-width:150px;margin:0">
            <label style="font-size:11px">${esc(schema.label)}${schema.unit ? ` (${esc(schema.unit)})` : ''}</label>
            <input type="number" class="mono" min="${schema.min}" max="${schema.max}"
              value="${attr(r.params[p])}" data-rule-param="${attr(r.key)}" data-param="${attr(p)}"
              ${isAdmin ? '' : 'disabled'}></div>`;
        }).join('')}
        ${isAdmin ? `<button class="btn sm ghost" data-act="alert-rule-save-params"
          data-key="${attr(r.key)}">💾 ذخیره</button>` : ''}
      </div>
      ${r.key === 'port_device_fanout' && r.params.auto_disable ? `<div class="alert warn mt-s">
        <span class="ic">⚠️</span><div>با فعال بودن «غیرفعال‌سازی خودکار»، به‌محض نقض این قاعده
        سامانه با SSH به دستگاه وصل شده و همان پورت را خاموش (shutdown) می‌کند.</div></div>` : ''}
      ` : ''}
    </div>
  </div>`;
}

/* ============================ پیکربندی طلایی ============================ */
Views.golden = async () => {
  const isAdmin = State.user.role === 'admin';
  const current = await apiTry('/api/golden', {}, null);
  const goldenId = current && current.golden_device_id;

  const deviceOptions = ['<option value="">— انتخاب نشده —</option>'].concat(
    State.devices.map((d) => `<option value="${d.id}" ${goldenId === d.id ? 'selected' : ''}>
      ${esc(d.name)}</option>`)).join('');

  const picker = `<div class="card"><div class="card-h"><h2>انتخاب دستگاه طلایی</h2>
    <div class="d">یکی از دستگاه‌ها به‌عنوان مرجع انتخاب می‌شود؛ بخش‌های سیاستی سایر
      دستگاه‌ها (سخت‌سازی، AAA، DHCP Snooping، STP، لاگ و پایش) با آن مقایسه می‌شود.
      تنظیمات مختص هر دستگاه مثل VLAN، نام میزبان و آدرس پورت در مقایسه دخیل نیست.</div></div>
    <div class="row" style="gap:10px">
      <select id="goldenDeviceSelect" style="max-width:280px" ${isAdmin ? '' : 'disabled'}>
        ${deviceOptions}</select>
      ${isAdmin ? '<button class="btn sm primary" data-act="golden-set">💾 ذخیره</button>' : ''}
    </div>
    ${!isAdmin ? `<div class="alert info mt"><span class="ic">ℹ️</span><div>
      تنها مدیران می‌توانند دستگاه طلایی را تغییر دهند.</div></div>` : ''}
  </div>`;

  if (!goldenId) {
    return picker + `<div class="card"><div class="empty">
      ابتدا یک دستگاه طلایی انتخاب کنید تا گزارش انطباق ناوگان ساخته شود.</div></div>`;
  }

  const report = await apiTry('/api/golden/report', {}, null);
  if (!report) {
    return picker + '<div class="card"><div class="empty">بارگذاری گزارش ناموفق بود.</div></div>';
  }

  const items = report.items || [];
  const kpis = `<div class="grid g3 mb">
    <div class="kpi"><div class="ic" style="background:rgba(34,197,94,.16);color:#4ade80">✓</div>
      <div><div class="v">${fa(report.compliant)}</div><div class="l">منطبق با پیکربندی طلایی</div></div></div>
    <div class="kpi"><div class="ic" style="background:rgba(239,68,68,.16);color:#f87171">⚠</div>
      <div><div class="v">${fa(report.non_compliant)}</div><div class="l">دارای انحراف</div></div></div>
    <div class="kpi"><div class="ic" style="background:rgba(79,124,255,.16);color:#7aa2ff">🖧</div>
      <div><div class="v">${fa(report.total)}</div><div class="l">کل دستگاه‌های بررسی‌شده</div></div></div>
  </div>`;

  const rows = items.map((item) => {
    const diffRows = (item.diffs || []).map((d) => `<tr>
      <td class="mono fs-s">${esc(d.path)}</td>
      <td class="fs-s">${esc(d.before)}</td>
      <td class="fs-s">${esc(d.after)}</td></tr>`).join('');
    return `<div class="list-item" style="align-items:flex-start">
      <span class="badge ${item.compliant ? 'ok' : 'danger'}" style="min-width:76px;text-align:center">
        ${item.compliant ? 'منطبق' : fa(item.diff_count) + ' مورد'}</span>
      <div style="flex:1">
        <div class="ttl">${esc(item.device_name)}</div>
        ${(item.diffs || []).length ? `<div class="tbl-wrap mt-s"><table class="tbl"><thead><tr>
          <th>مسیر تنظیم</th><th>پیکربندی طلایی</th><th>این دستگاه</th></tr></thead>
          <tbody>${diffRows}</tbody></table></div>` : '<div class="sub">بدون انحراف</div>'}
      </div>
      <button class="btn sm ghost" data-act="device-open" data-id="${item.device_id}">باز کردن</button>
    </div>`;
  }).join('');

  return picker + kpis + `<div class="card"><div class="card-h"><h2>گزارش انطباق ناوگان</h2>
    <div class="d">مرجع: ${esc((current.golden_device || {}).name || '')}</div>
    <span class="sp"></span>
    <button class="btn sm ghost" data-act="golden-report-refresh">↻ بازخوانی</button></div>
    ${rows || '<div class="empty">دستگاه دیگری برای مقایسه ثبت نشده است.</div>'}
  </div>`;
};

function noDevice() {
  return `<div class="card"><div class="empty">
    <div style="font-size:34px">🖧</div>
    ابتدا یک دستگاه انتخاب یا ثبت کنید.
    <div class="mt"><button class="btn primary" data-act="device-new">+ افزودن دستگاه</button></div>
  </div></div>`;
}
