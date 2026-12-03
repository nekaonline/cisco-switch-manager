/* ===================================================================
   صفحات پیکربندی — هر بخش یک منوی مستقل با امکان ویرایش و ذخیره
   =================================================================== */
'use strict';

const Sections = {};

function sectionHeader(title, desc, keys, extra = '') {
  return `<div class="card"><div class="card-h">
    <h2>${esc(title)}</h2>
    <span class="hidden badge warn" id="dirtyFlag">تغییرات ذخیره‌نشده</span>
    <span class="sp"></span>
    ${extra}
    <button class="btn sm" data-act="preview-section" data-section="${attr(keys[0])}">
      👁 پیش‌نمایش دستورها</button>
    <button class="btn sm primary" data-act="save-section"
      data-keys="${attr(keys.join(','))}">💾 ذخیره</button>
    <div class="d">${esc(desc)}</div></div></div>`;
}

/* ============================ ۱) سیستم ============================ */
registerRepeaterDefault('system.users', () =>
  ({ username: '', privilege: 15, secret: '', algorithm: 'sha256' }));
registerRepeaterDefault('system.ntp.servers', () => ({ ip: '', key_id: 1, prefer: false }));

Sections.system = () => sectionHeader(
  'پیکربندی پایه سیستم', 'هویت دستگاه، حساب‌های محلی، زمان و بنرهای قانونی', ['system'])
  + F.card('هویت دستگاه', F.grid(3,
    F.text('system.hostname', 'نام میزبان (Hostname)', { required: true, ph: 'SW-ACCESS-01' }),
    F.text('system.domain_name', 'نام دامنه', { ph: 'corp.local' }),
    F.select('meta.platform', 'پلتفرم', [
      { v: 'cat9k', t: 'Catalyst 9000 (IOS-XE)' }, { v: 'cat3850', t: 'Catalyst 3650/3850' },
      { v: 'cat2960x', t: 'Catalyst 2960-X/XR' }, { v: 'ios-generic', t: 'سایر IOS' }])))

  + F.card('حساب‌های دسترسی', `
    <div class="alert warn"><span class="ic">🔐</span><div>
      رمزها فقط در لحظه تولید پیکربندی استفاده می‌شوند و به‌صورت رمزنگاری‌شده نگه‌داری می‌گردند.
      الگوریتم <b>sha256</b> (type 8) یا <b>scrypt</b> (type 9) را انتخاب کنید؛ MD5 منسوخ است.
    </div></div>`
    + F.grid(2,
      F.pass('system.enable_secret', 'رمز enable', { help: 'حداقل ۱۰ کاراکتر؛ خالی بماند یعنی تغییر نکند' }),
      F.select('system.secret_algorithm', 'الگوریتم ذخیره رمز', [
        { v: 'sha256', t: 'sha256 — type 8 (توصیه‌شده)' },
        { v: 'scrypt', t: 'scrypt — type 9 (قوی‌ترین)' },
        { v: 'md5', t: 'md5 — type 5 (منسوخ)' }]))
    + '<div class="sec-divider">کاربران محلی</div>'
    + repeater('system.users', [
      { key: 'username', label: 'نام کاربری', ph: 'netadmin' },
      { key: 'privilege', label: 'سطح', type: 'num', min: 0, max: 15, width: '90px' },
      { key: 'algorithm', label: 'الگوریتم', type: 'select', options: ['sha256', 'scrypt', 'md5'], width: '130px' },
      { key: 'secret', label: 'رمز', type: 'pass', ph: 'بدون تغییر' },
    ], { addLabel: 'افزودن کاربر', empty: 'کاربری تعریف نشده است' }))

  + F.card('سرویس‌ها و سخت‌سازی پایه', F.grid(2,
    F.toggle('system.service_password_encryption', 'رمزگذاری گذرواژه‌ها', { def: true, help: 'service password-encryption' }),
    F.toggle('system.service_timestamps', 'برچسب زمانی روی لاگ و دیباگ', { def: true }),
    F.toggle('system.no_ip_domain_lookup', 'غیرفعال‌سازی جست‌وجوی DNS', { def: true, help: 'از تأخیر هنگام اشتباه تایپی جلوگیری می‌کند' }),
    F.toggle('system.tcp_keepalives', 'TCP Keepalive ورودی/خروجی', { def: true }),
    F.toggle('system.no_service_pad', 'غیرفعال‌سازی سرویس PAD', { def: true }),
    F.toggle('system.http_server', 'سرور HTTP مدیریتی', { def: false, help: 'توصیه: خاموش بماند' }),
    F.toggle('system.https_server', 'سرور HTTPS مدیریتی', { def: false }),
    F.num('system.password_min_length', 'حداقل طول گذرواژه', { def: 10, min: 0, max: 32 })))

  + F.card('زمان و همگام‌سازی', F.grid(3,
    F.text('system.timezone.name', 'نام منطقه زمانی', { ph: 'IRST' }),
    F.num('system.timezone.hours', 'اختلاف ساعت از UTC', { min: -23, max: 23, def: 3 }),
    F.num('system.timezone.minutes', 'اختلاف دقیقه', { min: 0, max: 59, def: 30 }))
    + F.grid(3,
      F.toggle('system.ntp.enabled', 'فعال‌سازی NTP', { def: true }),
      F.toggle('system.ntp.authenticate', 'احراز هویت NTP', { def: true, help: 'جلوگیری از سرور زمان جعلی' }),
      F.pass('system.ntp.key', 'کلید احراز هویت NTP', { help: 'حداقل ۸ کاراکتر' }))
    + '<div class="sec-divider">سرورهای زمان</div>'
    + repeater('system.ntp.servers', [
      { key: 'ip', label: 'آدرس سرور', ph: '10.99.0.10' },
      { key: 'key_id', label: 'شناسه کلید', type: 'num', min: 0, max: 65535, width: '120px' },
      { key: 'prefer', label: 'ترجیحی', type: 'bool', width: '90px' },
    ], { addLabel: 'افزودن سرور NTP', empty: 'سرور NTP تعریف نشده' }))

  + F.card('بنرهای قانونی',
    F.area('system.banner_login', 'بنر ورود (Login Banner)', {
      rows: 4, help: 'پیش از درخواست نام کاربری نمایش داده می‌شود؛ وجود آن الزام حقوقی بسیاری از چارچوب‌هاست.' })
    + F.grid(2,
      F.area('system.banner_motd', 'بنر پیام روز (MOTD)', { rows: 3 }),
      F.area('system.banner_exec', 'بنر پس از ورود (EXEC)', { rows: 3 })));

/* ============================ ۲) مدیریت ============================ */
Sections.management = () => sectionHeader(
  'دسترسی مدیریتی', 'SSH، خطوط VTY، اینترفیس مدیریتی و محدودسازی مبدأ', ['management'])
  + F.card('SSH', `<div class="alert info"><span class="ic">🔑</span><div>
      فقط SSH نسخه ۲ با الگوریتم‌های مدرن فعال می‌شود. Telnet به‌صورت پیش‌فرض بسته است.
    </div></div>` + F.grid(3,
    F.toggle('management.ssh.enabled', 'فعال‌سازی SSH', { def: true }),
    F.select('management.ssh.key_modulus', 'طول کلید RSA', [
      { v: 2048, t: '۲۰۴۸ بیت' }, { v: 3072, t: '۳۰۷۲ بیت' }, { v: 4096, t: '۴۰۹۶ بیت (توصیه‌شده)' }],
      { numeric: true, def: 4096 }),
    F.text('management.ssh.keypair_name', 'نام جفت‌کلید', { ph: 'SSH-KEY' }),
    F.num('management.ssh.timeout', 'مهلت SSH (ثانیه)', { min: 10, max: 120, def: 60 }),
    F.num('management.ssh.auth_retries', 'تعداد تلاش احراز هویت', { min: 1, max: 5, def: 3 }),
    F.toggle('management.ssh.strong_ciphers', 'فقط الگوریتم‌های قوی', { def: true, help: 'AES-GCM/CTR و HMAC-SHA2' }))
    + F.toggle('management.telnet_enabled', 'اجازه Telnet (توصیه نمی‌شود)', { def: false, help: 'ترافیک Telnet رمزنگاری نمی‌شود' }))

  + F.card('خطوط دسترسی و محدودسازی مبدأ', F.grid(3,
    F.text('management.vty.lines', 'محدوده خطوط VTY', { ph: '0 15' }),
    F.num('management.vty.exec_timeout', 'Exec-timeout خطوط VTY (دقیقه)', { min: 1, max: 60, def: 10 }),
    F.num('management.console.exec_timeout', 'Exec-timeout کنسول (دقیقه)', { min: 1, max: 60, def: 10 }),
    F.text('management.vty.acl_name', 'نام ACL مدیریتی', { ph: 'ACL-MGMT-ACCESS' }),
    F.toggle('management.vty.logging_synchronous', 'Logging Synchronous', { def: true }),
    F.toggle('management.aux_disabled', 'غیرفعال‌سازی پورت AUX', { def: true }))
    + F.tags('management.vty.allowed_sources', 'شبکه‌های مجاز برای اتصال مدیریتی', {
      ph: '10.99.0.0/24 و Enter',
      help: 'آدرس یا شبکه به‌صورت CIDR. خالی گذاشتن یعنی هر مبدأیی مجاز است — توصیه نمی‌شود.' }))

  + F.card('اینترفیس مدیریتی', F.grid(3,
    F.num('management.mgmt_vlan', 'VLAN مدیریتی', { min: 1, max: 4094, def: 99 }),
    F.text('management.mgmt_ip', 'آدرس IP مدیریتی', { ph: '10.99.0.2' }),
    F.text('management.mgmt_mask', 'ماسک شبکه', { ph: '255.255.255.0' }),
    F.text('management.mgmt_description', 'توضیح', { ph: 'MANAGEMENT' }),
    F.text('management.default_gateway', 'دروازه پیش‌فرض', { ph: '10.99.0.1' })));

/* ============================ ۳) VLAN ============================ */
registerRepeaterDefault('vlans.list', (i) => ({
  id: 10 + i * 10, name: `VLAN-${10 + i * 10}`, type: 'data',
  svi: { enabled: false, ip: '', mask: '255.255.255.0', description: '' },
}));

Sections.vlans = () => {
  const list = pathGet(State.intent, 'vlans.list', []) || [];
  const sviRows = list.map((v, i) => `
    <tr><td class="mono">${fa(v.id)}</td><td>${esc(v.name || '')}</td>
      <td><label class="chk"><input type="checkbox" data-path="vlans.list.${i}.svi.enabled"
        data-kind="bool" ${v.svi && v.svi.enabled ? 'checked' : ''}></label></td>
      <td><input type="text" class="mono" data-path="vlans.list.${i}.svi.ip" data-kind="text"
        value="${attr((v.svi || {}).ip || '')}" placeholder="10.10.10.1"></td>
      <td><input type="text" class="mono" data-path="vlans.list.${i}.svi.mask" data-kind="text"
        value="${attr((v.svi || {}).mask || '255.255.255.0')}"></td>
      <td><input type="text" data-path="vlans.list.${i}.svi.description" data-kind="text"
        value="${attr((v.svi || {}).description || '')}" placeholder="توضیح"></td></tr>`).join('');

  return sectionHeader('شبکه‌های مجازی (VLAN)',
    'تعریف VLANها، اینترفیس‌های مجازی لایه ۳ و تنظیمات VTP', ['vlans'],
    `<button class="btn sm" data-act="vlan-template">⚡ الگوی آماده</button>`)
    + F.card('تنظیمات عمومی', F.grid(4,
      F.select('vlans.vtp_mode', 'حالت VTP', [
        { v: 'transparent', t: 'Transparent (امن)' }, { v: 'off', t: 'Off' },
        { v: 'server', t: 'Server' }, { v: 'client', t: 'Client' }], { def: 'transparent' }),
      F.num('vlans.native_vlan', 'VLAN بومی ترانک‌ها', { min: 2, max: 4094, def: 1000, help: 'نباید ۱ باشد' }),
      F.num('vlans.blackhole_vlan', 'VLAN سیاه‌چاله', { min: 2, max: 4094, def: 999, help: 'پورت‌های بلااستفاده' }),
      F.toggle('vlans.shutdown_vlan1', 'خاموش‌سازی VLAN 1', { def: true })))

    + F.card('فهرست VLANها', repeater('vlans.list', [
      { key: 'id', label: 'شناسه', type: 'num', min: 1, max: 4094, width: '110px' },
      { key: 'name', label: 'نام', ph: 'USERS' },
      {
        key: 'type', label: 'کاربرد', type: 'select', width: '150px',
        options: [{ v: 'data', t: 'داده' }, { v: 'voice', t: 'صوت' }, { v: 'mgmt', t: 'مدیریت' },
        { v: 'guest', t: 'مهمان' }, { v: 'iot', t: 'IoT' }, { v: 'quarantine', t: 'قرنطینه' }]
      },
    ], { addLabel: 'افزودن VLAN', empty: 'هنوز VLANی تعریف نشده است' }))

    + F.card('اینترفیس‌های مجازی (SVI)',
      `<div class="alert info"><span class="ic">ℹ️</span><div>
         برای مسیریابی بین VLANها، علاوه بر فعال‌سازی SVI باید در بخش «مسیریابی» گزینه
         <b>ip routing</b> را هم روشن کنید.</div></div>
       <div class="tbl-wrap"><table class="tbl"><thead><tr>
       <th style="width:90px">VLAN</th><th>نام</th><th style="width:70px">فعال</th>
       <th>آدرس IP</th><th>ماسک</th><th>توضیح</th></tr></thead>
       <tbody>${sviRows || '<tr><td colspan="6" class="empty">ابتدا VLAN تعریف کنید</td></tr>'}</tbody>
       </table></div>`);
};

/* ============================ ۴) پورت‌ها ============================ */
const ROLE_FA = {
  'access-user': 'کاربر', 'access-voice': 'کاربر+تلفن', 'access-server': 'سرور',
  'access-printer': 'چاپگر/IoT', 'access-ap': 'اکسس‌پوینت',
  'access-switch': 'سوئیچ/هاب مجاز', trunk: 'ترانک',
  uplink: 'آپلینک', routed: 'لایه ۳', unused: 'بلااستفاده',
};
const ROLE_COLOR = {
  'access-user': '#4f7cff', 'access-voice': '#22d3ee', 'access-server': '#22c55e',
  'access-printer': '#f59e0b', 'access-ap': '#8b5cf6', 'access-switch': '#16a34a',
  trunk: '#22d3ee', uplink: '#8b5cf6', routed: '#f59e0b', unused: '#64748b',
};

const PortsUI = { selected: new Set(), filter: '', roleFilter: '', deviceRoleFilter: '', colorBy: 'device' };

/** نقش دستگاه (POS، رادیولوژی و…) از تنظیمات سامانه می‌آید */
function deviceRole(key) {
  return (State.portRoles || []).find((r) => r.key === key) || null;
}
function deviceRoleColor(key) {
  const r = deviceRole(key);
  return r ? r.color : '#475569';
}
function deviceRoleLabel(key) {
  const r = deviceRole(key);
  return r ? `${r.icon || ''} ${r.title}`.trim() : '';
}

Sections.interfaces = () => {
  const ports = pathGet(State.intent, 'interfaces.list', []) || [];
  const vlans = pathGet(State.intent, 'vlans.list', []) || [];
  const roles = State.portRoles || [];
  const filtered = ports.filter((p) => {
    if (PortsUI.roleFilter && p.role !== PortsUI.roleFilter) return false;
    if (PortsUI.deviceRoleFilter && (p.device_role || '') !== PortsUI.deviceRoleFilter) return false;
    if (!PortsUI.filter) return true;
    const q = PortsUI.filter.toLowerCase();
    return (p.name || '').toLowerCase().includes(q)
      || (p.description || '').toLowerCase().includes(q)
      || deviceRoleLabel(p.device_role).toLowerCase().includes(q)
      || String(p.access_vlan || '').includes(q);
  });

  const byDevice = PortsUI.colorBy === 'device';
  const chips = filtered.map((p) => {
    const sel = PortsUI.selected.has(p.name);
    const dr = deviceRole(p.device_role);
    const color = byDevice && dr ? dr.color : (ROLE_COLOR[p.role] || '#64748b');
    const sub = byDevice && dr
      ? `${esc(dr.icon || '')} ${esc(dr.title)}`.trim()
      : (p.role === 'unused' ? 'خاموش'
        : (p.access_vlan ? 'VLAN ' + fa(p.access_vlan) : ROLE_FA[p.role] || ''));
    return `<div class="port-chip r-${esc(p.role)} ${sel ? 'sel' : ''}" data-port="${attr(p.name)}"
        title="${attr(`${p.name}${dr ? ' · ' + dr.title : ''}${p.description ? ' · ' + p.description : ''}`)}">
      <span class="dot" style="background:${attr(color)}"></span>
      <div class="pn">${esc(shortName(p.name))}</div>
      <div class="pv">${sub}</div>
    </div>`;
  }).join('');

  const legend = byDevice
    ? roles.filter((r) => filtered.some((p) => p.device_role === r.key))
      .map((r) => `<span><i style="background:${attr(r.color)}"></i>${esc(r.icon || '')} ${esc(r.title)}</span>`).join('')
      + (filtered.some((p) => !p.device_role)
        ? '<span><i style="background:#475569"></i>بدون نقش</span>' : '')
    : Object.keys(ROLE_FA).map((r) =>
      `<span><i style="background:${ROLE_COLOR[r]}"></i>${ROLE_FA[r]}</span>`).join('');

  const rows = filtered.map((p) => {
    const i = ports.indexOf(p);
    const vlanOpts = [{ v: 0, t: '—' }].concat(vlans.map((v) => ({ v: v.id, t: `${v.id} · ${v.name}` })));
    const dr = deviceRole(p.device_role);
    return `<tr class="${PortsUI.selected.has(p.name) ? 'sel' : ''}">
      <td><label class="chk"><input type="checkbox" data-port-chk="${attr(p.name)}"
        ${PortsUI.selected.has(p.name) ? 'checked' : ''}></label></td>
      <td class="mono">${esc(shortName(p.name))}</td>
      <td><input type="text" data-path="interfaces.list.${i}.description" data-kind="text"
        value="${attr(p.description || '')}" placeholder="توضیح"></td>
      <td><div class="row" style="gap:6px;flex-wrap:nowrap">
        <span style="width:9px;height:9px;border-radius:3px;flex:0 0 9px;
          background:${attr(dr ? dr.color : '#475569')}"></span>
        <select data-path="interfaces.list.${i}.device_role" data-kind="text">
          <option value="">— بدون نقش —</option>
          ${roles.map((r) => `<option value="${attr(r.key)}"
            ${p.device_role === r.key ? 'selected' : ''}>${esc(r.icon || '')} ${esc(r.title)}</option>`).join('')}
        </select></div></td>
      <td><select data-path="interfaces.list.${i}.role" data-kind="text">
        ${Object.keys(ROLE_FA).map((r) => `<option value="${r}" ${p.role === r ? 'selected' : ''}>${ROLE_FA[r]}</option>`).join('')}
      </select></td>
      <td><select data-path="interfaces.list.${i}.access_vlan" data-kind="num">
        ${vlanOpts.map((o) => `<option value="${o.v}" ${Number(p.access_vlan) === Number(o.v) ? 'selected' : ''}>${esc(o.t)}</option>`).join('')}
      </select></td>
      <td><select data-path="interfaces.list.${i}.voice_vlan" data-kind="num">
        ${vlanOpts.map((o) => `<option value="${o.v}" ${Number(p.voice_vlan) === Number(o.v) ? 'selected' : ''}>${esc(o.t)}</option>`).join('')}
      </select></td>
      <td><label class="chk"><input type="checkbox" data-path="interfaces.list.${i}.port_security"
        data-kind="bool" ${p.port_security ? 'checked' : ''}></label></td>
      <td><input type="number" data-path="interfaces.list.${i}.ps_maximum" data-kind="num"
        value="${attr(p.ps_maximum || 3)}" min="1" max="132" style="width:70px"></td>
      <td><label class="chk"><input type="checkbox" data-path="interfaces.list.${i}.bpduguard"
        data-kind="bool" ${p.bpduguard ? 'checked' : ''}></label></td>
      <td><label class="chk" title="مسدودسازی DHCP روی این پورت">
        <input type="checkbox" data-port-dhcp="${attr(p.name)}"
        ${(pathGet(State.intent, 'dhcp.excluded_ports', []) || []).includes(p.name) ? 'checked' : ''}></label></td>
      <td><label class="chk"><input type="checkbox" data-path="interfaces.list.${i}.enabled"
        data-kind="bool" ${p.enabled !== false ? 'checked' : ''}></label></td></tr>`;
  }).join('');

  const d = pathGet(State.intent, 'interfaces.defaults.access', {});
  return sectionHeader('پورت‌ها و اینترفیس‌ها',
    `${fa(ports.length)} پورت تعریف شده — ${fa(PortsUI.selected.size)} مورد انتخاب‌شده`,
    ['interfaces'],
    `<button class="btn sm" data-act="ports-generate">⚙️ ساخت خودکار پورت‌ها</button>
     <button class="btn sm" data-act="ports-bulk" ${PortsUI.selected.size ? '' : 'disabled'}>
       ✎ ویرایش گروهی (${fa(PortsUI.selected.size)})</button>`)

    + (ports.length === 0 ? `<div class="card"><div class="empty">
        <div style="font-size:34px">🔌</div>
        هنوز پورتی تعریف نشده است. با «ساخت خودکار پورت‌ها» فهرست پورت‌های سوئیچ را بسازید
        یا پیکربندی فعلی دستگاه را بازخوانی کنید.
        <div class="mt"><button class="btn primary" data-act="ports-generate">
          ⚙️ ساخت خودکار پورت‌ها</button></div></div></div>` : '')

    + (ports.length ? F.card('نمای کلی پورت‌ها', `<div class="row mb">
        <input type="search" id="portSearch" placeholder="جست‌وجوی پورت، توضیح، نقش یا VLAN…"
          value="${attr(PortsUI.filter)}" style="max-width:260px">
        <select id="portDeviceRoleFilter" style="max-width:200px">
          <option value="">همه نقش‌های دستگاه</option>
          ${roles.map((r) => `<option value="${attr(r.key)}"
            ${PortsUI.deviceRoleFilter === r.key ? 'selected' : ''}>${esc(r.icon || '')} ${esc(r.title)}</option>`).join('')}
        </select>
        <select id="portRoleFilter" style="max-width:170px">
          <option value="">همه نقش‌های فنی</option>
          ${Object.keys(ROLE_FA).map((r) => `<option value="${r}" ${PortsUI.roleFilter === r ? 'selected' : ''}>${ROLE_FA[r]}</option>`).join('')}
        </select>
        <select id="portColorBy" style="max-width:170px">
          <option value="device" ${byDevice ? 'selected' : ''}>رنگ بر اساس نقش دستگاه</option>
          <option value="tech" ${byDevice ? '' : 'selected'}>رنگ بر اساس نقش فنی</option>
        </select>
        <span class="sp" style="margin-right:auto"></span>
        <button class="btn sm ghost" data-act="ports-select-all">انتخاب همه نمایش‌داده‌شده</button>
        <button class="btn sm ghost" data-act="ports-select-none">لغو انتخاب</button>
      </div>
      <div class="port-grid">${chips}</div>
      <div class="legend">${legend}</div>
      <div class="alert info mt-s"><span class="ic">🎨</span><div>
        نقش دستگاه‌ها و رنگشان از <b>تنظیمات ← نقش دستگاه‌های متصل</b> قابل
        افزودن و ویرایش است (مثلاً دستگاه POS یا رادیولوژی).</div></div>`) : '')

    + (ports.length ? F.card('جدول تنظیمات پورت‌ها',
      `<div class="tbl-wrap"><table class="tbl"><thead><tr>
        <th style="width:40px"></th><th style="width:105px">پورت</th><th>توضیح</th>
        <th style="width:190px">نقش دستگاه</th>
        <th style="width:130px">نقش فنی</th><th style="width:145px">VLAN داده</th>
        <th style="width:145px">VLAN صوت</th><th style="width:70px">Port-Sec</th>
        <th style="width:80px">حداکثر MAC</th><th style="width:70px">BPDU</th>
        <th style="width:80px" title="مسدودسازی DHCP روی پورت">بدون DHCP</th>
        <th style="width:60px">فعال</th></tr></thead>
        <tbody>${rows || '<tr><td colspan="12" class="empty">موردی با این فیلتر یافت نشد</td></tr>'}</tbody>
      </table></div>`) : '')

    + F.card('پیش‌فرض‌های پورت دسترسی', F.grid(3,
      F.toggle('interfaces.defaults.access.portfast', 'PortFast', { def: true }),
      F.toggle('interfaces.defaults.access.bpduguard', 'BPDU Guard', { def: true }),
      F.toggle('interfaces.defaults.access.port_security', 'Port-Security', { def: true }),
      F.num('interfaces.defaults.access.ps_maximum', 'حداکثر MAC مجاز', { min: 1, max: 132, def: 3 }),
      F.select('interfaces.defaults.access.ps_violation', 'سیاست تخلف', [
        { v: 'restrict', t: 'Restrict (ثبت و مسدودسازی)' },
        { v: 'shutdown', t: 'Shutdown (خاموش‌کردن پورت)' },
        { v: 'protect', t: 'Protect (بی‌صدا — توصیه نمی‌شود)' }], { def: 'restrict' }),
      F.toggle('interfaces.defaults.access.ps_sticky', 'یادگیری MAC چسبنده', { def: true }),
      F.num('interfaces.defaults.access.ps_aging_time', 'زمان کهنگی MAC (دقیقه)', { min: 0, max: 1440, def: 10 }),
      F.toggle('interfaces.defaults.access.storm_control', 'Storm Control', { def: true }),
      F.num('interfaces.defaults.access.storm_broadcast', 'آستانه Broadcast (٪)', { min: 0, max: 100, step: 0.1, def: 1 }),
      F.num('interfaces.defaults.access.storm_multicast', 'آستانه Multicast (٪)', { min: 0, max: 100, step: 0.1, def: 1 }),
      F.num('interfaces.defaults.access.dhcp_snoop_rate', 'حد نرخ DHCP (بسته بر ثانیه)', { min: 1, max: 2048, def: 15 }),
      F.toggle('interfaces.defaults.access.nonegotiate', 'غیرفعال‌سازی DTP', { def: true, help: 'جلوگیری از VLAN Hopping' }),
      F.toggle('interfaces.defaults.access.cdp', 'CDP روی پورت کاربر', { def: false }),
      F.toggle('interfaces.defaults.access.lldp', 'LLDP روی پورت کاربر', { def: false })))

    + F.card('پیش‌فرض‌های ترانک', F.grid(3,
      F.toggle('interfaces.defaults.trunk.nonegotiate', 'غیرفعال‌سازی DTP', { def: true }),
      F.toggle('interfaces.defaults.trunk.dhcp_snoop_trust', 'اعتماد DHCP Snooping', { def: true }),
      F.toggle('interfaces.defaults.trunk.arp_inspect_trust', 'اعتماد ARP Inspection', { def: true }),
      F.select('interfaces.defaults.trunk.stp_guard', 'محافظ STP', [
        { v: 'loop', t: 'Loop Guard' }, { v: 'root', t: 'Root Guard' }, { v: 'none', t: 'بدون محافظ' }],
        { def: 'loop' }),
      F.toggle('interfaces.defaults.trunk.cdp', 'CDP', { def: true }),
      F.toggle('interfaces.defaults.trunk.lldp', 'LLDP', { def: true })));
};

function shortName(n) {
  return String(n || '')
    .replace('TenGigabitEthernet', 'Te').replace('TwentyFiveGigE', 'Twe')
    .replace('FortyGigabitEthernet', 'Fo').replace('HundredGigE', 'Hu')
    .replace('GigabitEthernet', 'Gi').replace('FastEthernet', 'Fa')
    .replace('AppGigabitEthernet', 'Ap').replace('Port-channel', 'Po');
}

/* ============================ ۵) DHCP ============================ */
registerRepeaterDefault('dhcp.pools', (i) => ({
  name: `POOL-${i + 1}`, network: '', mask: '255.255.255.0', gateway: '',
  dns: [], domain: '', lease_days: 0, lease_hours: 8, lease_minutes: 0, option150: [],
}));
registerRepeaterDefault('dhcp.excluded', () => ({ start: '', end: '' }));

Sections.dhcp = () => sectionHeader('سرویس و حفاظت DHCP',
  'سرور DHCP داخلی، رله، DHCP Snooping، بازرسی ARP و IP Source Guard', ['dhcp'])

  + F.card('حفاظت DHCP Snooping', `<div class="alert warn"><span class="ic">🛡️</span><div>
      DHCP Snooping پایهٔ سه حفاظت دیگر است: بازرسی پویا ARP، IP Source Guard و محدودسازی نرخ.
      بدون آن، سرور DHCP جعلی می‌تواند دروازه پیش‌فرض کاربران را تغییر دهد.</div></div>`
    + F.grid(3,
      F.toggle('dhcp.snooping.enabled', 'فعال‌سازی DHCP Snooping', { def: true }),
      F.toggle('dhcp.snooping.verify_mac', 'بررسی تطابق MAC', { def: true }),
      F.toggle('dhcp.snooping.option82', 'درج Option-82', { def: false, help: 'روی سوئیچ دسترسی معمولاً خاموش' }),
      F.text('dhcp.snooping.database', 'مسیر پایگاه داده Snooping', { ph: 'flash:/dhcp-snooping.db' }),
      F.num('dhcp.snooping.database_timeout', 'تأخیر نوشتن (ثانیه)', { min: 15, max: 86400, def: 300 }))
    + F.tags('dhcp.snooping.vlans', 'VLANهای تحت حفاظت', {
      ph: 'مثلاً 10 و Enter', help: 'خالی بماند یعنی همه VLANهای تعریف‌شده' }))

  + F.card('بازرسی پویای ARP و IP Source Guard', F.grid(3,
    F.toggle('dhcp.arp_inspection.enabled', 'Dynamic ARP Inspection', { def: true, help: 'جلوگیری از ARP Spoofing' }),
    F.num('dhcp.arp_inspection.rate_limit', 'حد نرخ ARP (بسته بر ثانیه)', { min: 1, max: 2048, def: 15 }),
    F.toggle('dhcp.ip_source_guard.enabled', 'IP Source Guard', { def: true, help: 'جلوگیری از جعل IP مبدأ' }),
    F.toggle('dhcp.ip_source_guard.port_security_mode', 'IPSG همراه Port-Security', { def: false }))
    + F.tags('dhcp.arp_inspection.vlans', 'VLANهای تحت بازرسی ARP', { ph: '10 و Enter' })
    + F.tags('dhcp.arp_inspection.validate', 'اعتبارسنجی تکمیلی', {
      ph: 'src-mac / dst-mac / ip', help: 'مقادیر مجاز: src-mac، dst-mac، ip' }))

  + F.card('سرور DHCP داخلی',
    F.toggle('dhcp.server_enabled', 'فعال‌سازی سرور DHCP روی سوئیچ', { def: false })
    + '<div class="sec-divider">محدوده‌های آدرس (Pool)</div>'
    + repeater('dhcp.pools', [
      { key: 'name', label: 'نام', ph: 'POOL-USERS' },
      { key: 'network', label: 'شبکه', ph: '10.10.10.0' },
      { key: 'mask', label: 'ماسک', ph: '255.255.255.0' },
      { key: 'gateway', label: 'دروازه', ph: '10.10.10.1' },
      { key: 'dns', label: 'سرورهای DNS', type: 'tags', ph: '8.8.8.8 1.1.1.1' },
      { key: 'domain', label: 'دامنه', ph: 'corp.local' },
      { key: 'lease_days', label: 'روز', type: 'num', min: 0, max: 365, width: '80px' },
      { key: 'lease_hours', label: 'ساعت', type: 'num', min: 0, max: 23, width: '80px' },
      { key: 'option150', label: 'Option 150 (TFTP)', type: 'tags', ph: '10.99.0.10' },
    ], { addLabel: 'افزودن Pool', empty: 'Poolی تعریف نشده است' })
    + '<div class="sec-divider">آدرس‌های مستثنی</div>'
    + repeater('dhcp.excluded', [
      { key: 'start', label: 'از آدرس', ph: '10.10.10.1' },
      { key: 'end', label: 'تا آدرس', ph: '10.10.10.20' },
    ], { addLabel: 'افزودن بازه مستثنی', empty: 'بازه‌ای تعریف نشده است' }))

  + F.card('پورت‌های مستثنی از DHCP', (() => {
    const ports = pathGet(State.intent, 'interfaces.list', []) || [];
    const excluded = pathGet(State.intent, 'dhcp.excluded_ports', []) || [];
    const roles = State.portRoles || [];
    const chips = ports.map((p) => {
      const on = excluded.includes(p.name);
      const dr = roles.find((r) => r.key === p.device_role);
      return `<div class="port-chip ${on ? 'sel' : ''}" data-dhcp-port="${attr(p.name)}"
          title="${attr(p.name + (dr ? ' · ' + dr.title : ''))}">
        <span class="dot" style="background:${attr(on ? '#ef4444' : (dr ? dr.color : '#475569'))}"></span>
        <div class="pn">${esc(shortName(p.name))}</div>
        <div class="pv">${on ? 'بدون DHCP' : esc(dr ? (dr.icon || '') : '—')}</div></div>`;
    }).join('');
    return `<div class="alert warn"><span class="ic">🚫</span><div>
        روی پورت‌های انتخاب‌شده، درخواست و پاسخ DHCP مسدود می‌شود و نرخ DHCP Snooping
        به صفر می‌رسد. مناسب برای دستگاه‌هایی با <b>آدرس ثابت</b> مانند سرور، دوربین،
        POS یا تجهیزات پزشکی. ACL با نام
        <code class="mono">${esc(pathGet(State.intent, 'dhcp.exclude_acl_name', 'ACL-NO-DHCP'))}</code>
        ساخته و روی پورت اعمال می‌شود.</div></div>
      ${F.text('dhcp.exclude_acl_name', 'نام ACL مسدودسازی DHCP', { ph: 'ACL-NO-DHCP' })}
      <div class="row mb">
        <span class="badge ${excluded.length ? 'danger' : 'info'}">
          ${fa(excluded.length)} پورت مستثنی</span>
        <span class="sp" style="margin-right:auto"></span>
        <button class="btn sm ghost" data-act="dhcp-exclude-none">پاک‌کردن همه</button>
        <button class="btn sm ghost" data-act="dhcp-exclude-by-role">
          انتخاب بر اساس نقش دستگاه</button>
      </div>
      ${ports.length ? `<div class="port-grid">${chips}</div>`
        : '<div class="empty">ابتدا فهرست پورت‌ها را بسازید</div>'}`;
  })())

  + F.card('رله DHCP (ip helper-address)',
    F.toggle('dhcp.relay.enabled', 'فعال‌سازی رله', { def: false, help: 'ارسال درخواست‌ها به سرور DHCP مرکزی' })
    + F.tags('dhcp.relay.helpers', 'آدرس سرورهای DHCP', { ph: '10.99.0.20 و Enter' }));

/* ================== دسترسی از خارج از شبکه ================== */
registerRepeaterDefault('external_access.sources', () => ({
  cidr: '', description: '', destination: '', protocol: 'ip', port: '',
  action: 'permit', enabled: true,
}));

Sections.external_access = () => {
  const vlans = pathGet(State.intent, 'vlans.list', []) || [];
  return sectionHeader('دسترسی از خارج از شبکه',
    'تعیین اینکه چه آدرس‌هایی از بیرون اجازه ورود به شبکه‌های این سوئیچ را دارند',
    ['external_access'])

    + F.card('تنظیمات پایه',
      `<div class="alert warn"><span class="ic">🚪</span><div>
        یک ACL ورودی ساخته و روی <b>مرز شبکه</b> (پورت آپلینک یا SVI) اعمال می‌شود.
        هر آدرسی که در فهرست زیر نباشد، با رفتار پیش‌فرض برخورد می‌کند.
        <br><b>پیش از اعمال، حتماً آدرس خودتان را در فهرست مجاز بگذارید</b>، وگرنه
        دسترسی مدیریتی شما از بیرون قطع می‌شود.</div></div>`
      + F.grid(3,
        F.toggle('external_access.enabled', 'فعال‌سازی کنترل دسترسی خارجی', { def: false }),
        F.text('external_access.acl_name', 'نام ACL', { ph: 'ACL-EXTERNAL-IN' }),
        F.select('external_access.default_action', 'رفتار پیش‌فرض', [
          { v: 'deny', t: 'مسدودسازی (توصیه‌شده)' },
          { v: 'permit', t: 'اجازه (فهرست بی‌اثر می‌شود)' }], { def: 'deny' }),
        F.select('external_access.apply_to', 'محل اعمال', [
          { v: 'uplink', t: 'پورت‌های آپلینک و لایه ۳' },
          { v: 'svi', t: 'اینترفیس‌های VLAN (SVI)' },
          { v: 'both', t: 'هر دو' }], { def: 'uplink' }),
        F.toggle('external_access.allow_established', 'اجازه پاسخ ارتباط‌های داخلی',
          { def: true, help: 'tcp established — بدون آن، مرور اینترنت از داخل قطع می‌شود' }),
        F.toggle('external_access.allow_icmp_echo_reply', 'اجازه پاسخ ping و خطاهای ICMP',
          { def: true }),
        F.toggle('external_access.log_denied', 'ثبت ترافیک مسدودشده در لاگ', { def: true }))
      + F.tags('external_access.svi_vlans', 'VLANهایی که ACL روی آن‌ها اعمال شود', {
        ph: '99 و Enter',
        help: vlans.length ? 'VLANهای موجود: ' + vlans.map((v) => v.id).join('، ') : '' }))

    + F.card('آدرس‌های مجاز از بیرون', repeater('external_access.sources', [
      { key: 'enabled', label: 'فعال', type: 'bool', width: '70px' },
      { key: 'action', label: 'اقدام', type: 'select', width: '110px',
        options: [{ v: 'permit', t: 'اجازه' }, { v: 'deny', t: 'مسدود' }] },
      { key: 'cidr', label: 'آدرس مبدأ (IP یا CIDR)', ph: '203.0.113.5 یا 198.51.100.0/24' },
      { key: 'destination', label: 'مقصد مجاز (خالی = همه)', ph: '10.99.0.2' },
      { key: 'protocol', label: 'پروتکل', type: 'select', width: '110px',
        options: ['ip', 'tcp', 'udp', 'icmp'] },
      { key: 'port', label: 'پورت مقصد', ph: '443 یا 80 443', width: '140px' },
      { key: 'description', label: 'توضیح', fa: true, ph: 'دفتر مرکزی' },
    ], { addLabel: 'افزودن آدرس مجاز', empty: 'هیچ آدرسی تعریف نشده — با رفتار پیش‌فرض «مسدود» همه ترافیک ورودی بسته می‌شود' }));
};

/* ============================ ۶) STP ============================ */
Sections.stp = () => sectionHeader('درخت پوشا (Spanning-Tree)',
  'حالت، نقش ریشه، محافظ‌ها و بازیابی خودکار پورت', ['stp'])

  + F.card('حالت و اولویت', F.grid(3,
    F.select('stp.mode', 'حالت STP', [
      { v: 'rapid-pvst', t: 'Rapid PVST+ (توصیه‌شده)' },
      { v: 'mst', t: 'MST — چند نمونه‌ای' }, { v: 'pvst', t: 'PVST (قدیمی)' }], { def: 'rapid-pvst' }),
    F.select('stp.role', 'نقش این سوئیچ', [
      { v: 'access', t: 'دسترسی (غیر ریشه)' }, { v: 'root-primary', t: 'ریشه اصلی' },
      { v: 'root-secondary', t: 'ریشه پشتیبان' }], { def: 'access' }),
    F.select('stp.priority', 'اولویت (در حالت دسترسی)', [
      { v: 0, t: '۰' }, { v: 4096, t: '۴۰۹۶' }, { v: 8192, t: '۸۱۹۲' },
      { v: 16384, t: '۱۶۳۸۴' }, { v: 32768, t: '۳۲۷۶۸ (پیش‌فرض)' },
      { v: 61440, t: '۶۱۴۴۰' }], { numeric: true, def: 32768 }),
    F.text('stp.root_vlans', 'محدوده VLAN', { ph: '1-4094' }),
    F.toggle('stp.extend_system_id', 'Extend System-ID', { def: true })))

  + F.card('محافظ‌ها', `<div class="alert danger"><span class="ic">⚠️</span><div>
      <b>BPDU Filter سراسری</b> عملاً STP را خاموش می‌کند و می‌تواند حلقه پایدار بسازد؛
      تنها در موارد بسیار خاص و با آگاهی کامل فعال کنید.</div></div>`
    + F.grid(2,
      F.toggle('stp.bpduguard_default', 'BPDU Guard سراسری روی پورت‌های PortFast', { def: true }),
      F.toggle('stp.loopguard_default', 'Loop Guard سراسری', { def: true }),
      F.toggle('stp.portfast_default', 'PortFast سراسری', { def: false, help: 'فقط اگر هیچ سوئیچی به پورت‌های دسترسی وصل نیست' }),
      F.toggle('stp.bpdufilter_default', 'BPDU Filter سراسری (خطرناک)', { def: false })))

  + F.card('UDLD و بازیابی Errdisable', F.grid(3,
    F.toggle('stp.udld.enabled', 'فعال‌سازی UDLD', { def: true, help: 'شناسایی لینک یک‌طرفه فیبر' }),
    F.select('stp.udld.mode', 'حالت UDLD', [
      { v: 'aggressive', t: 'Aggressive (توصیه‌شده)' }, { v: 'enable', t: 'Normal' }], { def: 'aggressive' }),
    F.toggle('stp.errdisable_recovery.enabled', 'بازیابی خودکار Errdisable', { def: true }),
    F.num('stp.errdisable_recovery.interval', 'بازه بازیابی (ثانیه)', { min: 30, max: 86400, def: 300 }))
    + F.tags('stp.errdisable_recovery.causes', 'علت‌های مشمول بازیابی', {
      help: 'مقادیر رایج: bpduguard، psecure-violation، link-flap، storm-control، udld، arp-inspection' }));

/* ============================ ۷) امنیت ============================ */
Sections.security = () => {
  const pkgs = (State.meta && State.meta.packages) || [];
  const current = pathGet(State.intent, 'security.package', 'hardened');
  const cards = pkgs.map((p) => `
    <div class="pkg-card ${current === p.id ? 'sel' : ''}" data-pkg="${attr(p.id)}">
      <div class="bar" style="background:${attr(p.color)}"></div>
      <h3>${esc(p.title)}</h3><div class="st">${esc(p.subtitle)}</div>
      <ul>${(p.features || []).map((f) => `<li>${esc(f)}</li>`).join('')}</ul>
      <div class="mt"><button class="btn sm ${current === p.id ? 'ok' : 'primary'} block"
        data-pkg-apply="${attr(p.id)}">${current === p.id ? '✓ بسته فعال' : 'اعمال این بسته'}</button></div>
    </div>`).join('');

  return sectionHeader('سخت‌سازی امنیتی',
    'بسته‌های آماده، سرویس‌های پرخطر، SNMP و حفاظت Control-Plane', ['security'])
    + F.card('بسته‌های امنیتی آماده',
      `<div class="grid g3">${cards}</div>
       <div class="alert info mt"><span class="ic">ℹ️</span><div>
         انتخاب بسته فقط مقادیر پیش‌فرض بخش‌های مربوطه را تغییر می‌دهد؛ پس از اعمال می‌توانید
         هر گزینه را جداگانه ویرایش کنید.</div></div>`)

    + F.card('حفاظت‌های لایه ۲ و Control-Plane', F.grid(3,
      F.toggle('security.port_security', 'Port-Security', { def: true }),
      F.toggle('security.storm_control', 'Storm Control', { def: true }),
      F.toggle('security.bpdu_guard', 'BPDU Guard', { def: true }),
      F.toggle('security.root_guard_on_access', 'Root Guard روی پورت دسترسی', { def: true }),
      F.toggle('security.control_plane_policing', 'Control-Plane Policing', { def: true }),
      F.toggle('security.ipv6_hardening', 'سخت‌سازی IPv6 (RA Guard)', { def: true }),
      F.toggle('security.unused_ports_shutdown', 'خاموش‌سازی پورت‌های بلااستفاده', { def: true }),
      F.num('security.unused_ports_vlan', 'VLAN سیاه‌چاله', { min: 2, max: 4094, def: 999 }),
      F.toggle('security.disable_cdp_global', 'غیرفعال‌سازی سراسری CDP', { def: false }),
      F.toggle('security.disable_lldp_global', 'غیرفعال‌سازی سراسری LLDP', { def: false })))

    + F.card('محافظت در برابر حدس گذرواژه', F.grid(3,
      F.toggle('security.login_block.enabled', 'فعال‌سازی login block-for', { def: true }),
      F.num('security.login_block.attempts', 'تعداد تلاش ناموفق', { min: 1, max: 100, def: 3 }),
      F.num('security.login_block.within', 'در بازه (ثانیه)', { min: 1, max: 3600, def: 60 }),
      F.num('security.login_block.block_for', 'مدت مسدودسازی (ثانیه)', { min: 1, max: 65535, def: 300 })))

    + F.card('سرویس‌های پرخطر',
      F.tags('security.disable_services', 'سرویس‌هایی که غیرفعال می‌شوند', {
        help: 'مقادیر مجاز: service finger، ip bootp server، ip source-route، ip gratuitous-arps، service config، ip identd، boot network' }))

    + F.card('SNMP', F.grid(3,
      F.toggle('security.snmp.enabled', 'فعال‌سازی SNMP', { def: false }),
      F.select('security.snmp.version', 'نسخه', [
        { v: 'v3', t: 'نسخه ۳ (رمزنگاری‌شده)' }, { v: 'v2c', t: 'نسخه ۲c (ناامن)' }], { def: 'v3' }),
      F.toggle('security.snmp.disable_v1v2', 'حذف community‌های v1/v2c', { def: true }),
      F.text('security.snmp.v3_user', 'نام کاربر SNMPv3', { ph: 'snmpmon' }),
      F.text('security.snmp.v3_group', 'نام گروه', { ph: 'SNMP-RO-GROUP' }),
      F.text('security.snmp.view', 'نام View', { ph: 'SNMP-VIEW' }),
      F.select('security.snmp.auth_proto', 'پروتکل احراز هویت', ['sha', 'md5'], { def: 'sha' }),
      F.pass('security.snmp.auth_key', 'کلید احراز هویت'),
      F.select('security.snmp.priv_proto', 'پروتکل رمزنگاری', [
        { v: 'aes 128', t: 'AES-128' }, { v: 'aes 192', t: 'AES-192' },
        { v: 'aes 256', t: 'AES-256' }, { v: '3des', t: '3DES' }], { def: 'aes 128' }),
      F.pass('security.snmp.priv_key', 'کلید رمزنگاری'),
      F.text('security.snmp.location', 'مکان دستگاه', { ph: 'Datacenter-A Rack 12' }),
      F.text('security.snmp.contact', 'تماس', { ph: 'noc@corp.local' }))
      + F.tags('security.snmp.allowed_sources', 'مبدأهای مجاز SNMP', { ph: '10.99.0.0/24' }));
};

/* ============================ ۸) AAA / 802.1X ============================ */
registerRepeaterDefault('aaa.radius_servers', (i) =>
  ({ name: `RADIUS-${i + 1}`, ip: '', auth_port: 1812, acct_port: 1813, key: '', probe: false }));

Sections.aaa = () => sectionHeader('AAA، RADIUS و 802.1X',
  'احراز هویت متمرکز و کنترل دسترسی پورت با معماری IBNS 2.0', ['aaa'])

  + F.card('تنظیمات AAA', F.grid(3,
    F.toggle('aaa.enabled', 'فعال‌سازی AAA متمرکز', { def: false, help: 'aaa new-model' }),
    F.toggle('aaa.fallback_local', 'بازگشت به کاربر محلی هنگام قطع سرور', { def: true }),
    F.text('aaa.group_name', 'نام گروه سرورها', { ph: 'RADIUS-SRV' }),
    F.text('aaa.source_interface', 'اینترفیس مبدأ', { ph: 'Vlan99' }),
    F.select('aaa.method', 'مدل پیاده‌سازی', [
      { v: 'ibns2', t: 'IBNS 2.0 (مدرن — توصیه سیسکو)' },
      { v: 'legacy', t: 'Legacy (منسوخ)' }], { def: 'ibns2' }),
    F.toggle('aaa.coa.enabled', 'پشتیبانی CoA (قرنطینه آنی)', { def: true }))
    + '<div class="sec-divider">سرورهای RADIUS</div>'
    + repeater('aaa.radius_servers', [
      { key: 'name', label: 'نام', ph: 'ISE-01' },
      { key: 'ip', label: 'آدرس', ph: '10.99.0.20' },
      { key: 'auth_port', label: 'پورت احراز', type: 'num', min: 1, max: 65535, width: '110px' },
      { key: 'acct_port', label: 'پورت حسابداری', type: 'num', min: 1, max: 65535, width: '120px' },
      { key: 'key', label: 'کلید مشترک', type: 'pass' },
      { key: 'probe', label: 'تست خودکار', type: 'bool', width: '90px' },
    ], { addLabel: 'افزودن سرور RADIUS', empty: 'سروری تعریف نشده است' }))

  + F.card('802.1X و کنترل دسترسی پورت',
    `<div class="alert info"><span class="ic">🔐</span><div>
      در حالت <b>Closed</b> هیچ ترافیکی پیش از احراز هویت عبور نمی‌کند — سخت‌گیرانه‌ترین حالت.
      برای دستگاه‌های بدون قابلیت 802.1X (چاپگر، دوربین) گزینه <b>MAB</b> را روشن نگه دارید.
    </div></div>` + F.grid(3,
      F.toggle('aaa.dot1x.enabled', 'فعال‌سازی 802.1X', { def: false }),
      F.toggle('aaa.dot1x.closed_mode', 'حالت Closed', { def: true }),
      F.toggle('aaa.dot1x.mab', 'MAB (احراز هویت بر پایه MAC)', { def: true }),
      F.select('aaa.dot1x.host_mode', 'حالت میزبان', [
        { v: 'multi-domain', t: 'Multi-Domain (داده + صوت)' },
        { v: 'single-host', t: 'Single-Host (سخت‌گیرانه)' },
        { v: 'multi-auth', t: 'Multi-Auth' }, { v: 'multi-host', t: 'Multi-Host' }],
        { def: 'multi-domain' }),
      F.num('aaa.dot1x.tx_period', 'بازه ارسال درخواست (ثانیه)', { min: 1, max: 65535, def: 7 }),
      F.num('aaa.dot1x.max_reauth', 'حداکثر تلاش مجدد', { min: 1, max: 10, def: 2 }),
      F.num('aaa.dot1x.reauth_timer', 'بازه احراز هویت مجدد (ثانیه)', { min: 60, max: 65535, def: 7200 }),
      F.num('aaa.dot1x.inactivity_timer', 'تایمر بی‌کاری (ثانیه)', { min: 1, max: 65535, def: 300 }),
      F.num('aaa.dot1x.guest_vlan', 'VLAN مهمان', { min: 0, max: 4094, def: 0, help: '۰ = غیرفعال' }),
      F.num('aaa.dot1x.auth_fail_vlan', 'VLAN شکست احراز هویت', { min: 0, max: 4094, def: 0 }),
      F.num('aaa.dot1x.critical_vlan', 'VLAN بحرانی (قطع RADIUS)', { min: 0, max: 4094, def: 0 }),
      F.num('aaa.coa.port', 'پورت CoA', { min: 1, max: 65535, def: 1700 })));

/* ============================ ۹) Zero-Trust ============================ */
registerRepeaterDefault('zero_trust.assignments', () => ({ interface: '', policy: 'internet-only', acl: '' }));
registerRepeaterDefault('zero_trust.policies', (i) => ({
  name: `CUSTOM${i + 1}`, type: 'restricted', description: '', rules: [],
}));

Sections.zero_trust = () => {
  const policies = (State.meta && State.meta.port_policies) || [];
  const ports = pathGet(State.intent, 'interfaces.list', []) || [];
  const portOpts = [{ v: '', t: '— انتخاب پورت —' }]
    .concat(ports.map((p) => ({ v: p.name, t: shortName(p.name) + (p.description ? ` · ${p.description}` : '') })));

  const cards = policies.map((p) => `
    <div class="list-item">
      <div style="width:36px;text-align:center;font-size:18px">${
    { 'full-access': '🌐', 'internet-only': '🌍', 'internal-only': '🏢',
      restricted: '🔒', quarantine: '🚫', isolated: '↔️' }[p.id] || '•'}</div>
      <div><div class="ttl">${esc(p.title)}</div><div class="sub">${esc(p.desc)}</div></div>
      <span class="sp"></span>
      <span class="badge ${p.risk === 'high' ? 'warn' : 'ok'}">${
    { high: 'ریسک بالاتر', low: 'ریسک پایین', lowest: 'کمترین ریسک' }[p.risk] || ''}</span>
    </div>`).join('');

  const customRules = (pathGet(State.intent, 'zero_trust.policies', []) || []).map((pol, pi) => `
    <div class="card" style="background:var(--surface-2)">
      <div class="card-h"><h2 style="font-size:13.5px">سیاست سفارشی: ${esc(pol.name || '—')}</h2>
        <span class="sp"></span>
        <button class="btn sm danger" data-rep-del="zero_trust.policies" data-idx="${pi}">حذف</button></div>
      ${F.grid(2,
        F.text(`zero_trust.policies.${pi}.name`, 'نام سیاست (انگلیسی)', { ph: 'CAMERA' }),
        F.fa_text(`zero_trust.policies.${pi}.description`, 'توضیح', { ph: 'دوربین‌های مداربسته' }))}
      <div class="sec-divider">قواعد مجاز</div>
      ${repeater(`zero_trust.policies.${pi}.rules`, [
        { key: 'action', label: 'اقدام', type: 'select', options: [{ v: 'permit', t: 'اجازه' }, { v: 'deny', t: 'مسدود' }], width: '110px' },
        { key: 'protocol', label: 'پروتکل', type: 'select', options: ['ip', 'tcp', 'udp', 'icmp'], width: '110px' },
        { key: 'destination', label: 'مقصد (IP یا CIDR)', ph: '10.50.0.10' },
        { key: 'port', label: 'پورت مقصد', type: 'num', min: 0, max: 65535, width: '120px' },
      ], { addLabel: 'افزودن قاعده', empty: 'قاعده‌ای تعریف نشده' })}
    </div>`).join('');

  return sectionHeader('سیاست‌های دسترسی Zero-Trust',
    'تعیین سطح دسترسی هر پورت: ایزوله، فقط اینترنت، فقط داخلی یا محدود به مقصد مشخص',
    ['zero_trust'])

    + F.card('تنظیمات پایه',
      `<div class="alert warn"><span class="ic">🧩</span><div>
        سیاست‌ها به‌صورت <b>Port ACL</b> روی پورت دسترسی اعمال می‌شوند. برای سیاست
        «فقط اینترنت» باید فهرست شبکه‌های داخلی و سرورهای DNS را دقیق وارد کنید، وگرنه
        کاربر به DNS هم دسترسی نخواهد داشت.</div></div>`
      + F.grid(3,
        F.toggle('zero_trust.enabled', 'فعال‌سازی سیاست‌های Zero-Trust', { def: false }),
        F.select('zero_trust.default_action', 'رفتار پیش‌فرض', [
          { v: 'deny', t: 'مسدودسازی پیش‌فرض (توصیه‌شده)' }, { v: 'permit', t: 'اجازه پیش‌فرض' }],
          { def: 'deny' }),
        F.num('zero_trust.isolation_vlan', 'VLAN ایزوله', { min: 0, max: 4094, def: 0 }))
      + F.tags('zero_trust.internal_networks', 'شبکه‌های داخلی سازمان', {
        ph: '10.0.0.0/8 و Enter',
        help: 'در سیاست «فقط اینترنت» دسترسی به این شبکه‌ها مسدود و بقیه ترافیک آزاد می‌شود.' })
      + F.tags('zero_trust.dns_servers', 'سرورهای DNS مجاز', { ph: '10.99.0.10' })
      + F.tags('zero_trust.remediation_hosts', 'سرورهای اصلاح (برای سیاست قرنطینه)', { ph: '10.99.0.60' }))

    + F.card('سیاست‌های آماده', cards)

    + F.card('تخصیص سیاست به پورت‌ها', repeater('zero_trust.assignments', [
      { key: 'interface', label: 'پورت', type: 'select', options: portOpts },
      {
        key: 'policy', label: 'سیاست', type: 'select', options: [
          { v: 'full-access', t: 'دسترسی کامل' }, { v: 'internet-only', t: 'فقط اینترنت' },
          { v: 'internal-only', t: 'فقط شبکه داخلی' }, { v: 'restricted', t: 'محدود به مقصد' },
          { v: 'quarantine', t: 'قرنطینه' }, { v: 'isolated', t: 'ایزوله (Protected)' }]
      },
      { key: 'acl', label: 'نام ACL سفارشی (برای حالت محدود)', ph: 'ACL-ZT-CAMERA' },
    ], { addLabel: 'افزودن تخصیص', empty: 'هیچ پورتی سیاست اختصاصی ندارد' }))

    + F.card('سیاست‌های سفارشی', customRules
      + `<button class="btn sm primary mt" data-rep-add="zero_trust.policies">
          + افزودن سیاست سفارشی</button>`);
};

/* ============================ ۱۰) مسیریابی ============================ */
registerRepeaterDefault('routing.static_routes', () =>
  ({ network: '', mask: '255.255.255.0', next_hop: '', distance: 1, name: '' }));
registerRepeaterDefault('routing.acls', (i) => ({ name: `ACL-${i + 1}`, type: 'extended', entries: [] }));

Sections.routing = () => {
  const acls = pathGet(State.intent, 'routing.acls', []) || [];
  const aclBlocks = acls.map((a, i) => `
    <div class="card" style="background:var(--surface-2)">
      <div class="card-h"><h2 style="font-size:13.5px">${esc(a.name || 'ACL')}</h2>
        <span class="sp"></span>
        <button class="btn sm danger" data-rep-del="routing.acls" data-idx="${i}">حذف</button></div>
      ${F.grid(2,
        F.text(`routing.acls.${i}.name`, 'نام', { ph: 'ACL-GUEST' }),
        F.select(`routing.acls.${i}.type`, 'نوع', [
          { v: 'extended', t: 'Extended' }, { v: 'standard', t: 'Standard' }]))}
      ${repeater(`routing.acls.${i}.entries`, [
        { key: 'raw', label: 'سطر ACL (نحو IOS)', ph: 'permit tcp any host 10.0.0.5 eq 443' },
      ], { addLabel: 'افزودن سطر', empty: 'سطری تعریف نشده' })}
    </div>`).join('');

  return sectionHeader('مسیریابی لایه ۳ و ACL',
    'مسیرهای ایستا، OSPF و لیست‌های دسترسی سفارشی', ['routing'])
    + F.card('مسیریابی',
      F.toggle('routing.ip_routing', 'فعال‌سازی ip routing', {
        def: false, help: 'برای مسیریابی بین VLANها روی سوئیچ لایه ۳ لازم است' })
      + '<div class="sec-divider">مسیرهای ایستا</div>'
      + repeater('routing.static_routes', [
        { key: 'network', label: 'شبکه مقصد', ph: '0.0.0.0' },
        { key: 'mask', label: 'ماسک', ph: '0.0.0.0' },
        { key: 'next_hop', label: 'گام بعدی', ph: '10.99.0.1' },
        { key: 'distance', label: 'فاصله اداری', type: 'num', min: 1, max: 255, width: '120px' },
        { key: 'name', label: 'نام', ph: 'DEFAULT' },
      ], { addLabel: 'افزودن مسیر', empty: 'مسیری تعریف نشده است' }))

    + F.card('OSPF', F.grid(3,
      F.toggle('routing.ospf.enabled', 'فعال‌سازی OSPF', { def: false }),
      F.num('routing.ospf.process_id', 'شناسه فرایند', { min: 1, max: 65535, def: 1 }),
      F.text('routing.ospf.router_id', 'Router-ID', { ph: '10.99.0.2' }),
      F.text('routing.ospf.area', 'ناحیه', { ph: '0' }),
      F.toggle('routing.ospf.passive_default', 'Passive-interface default', { def: true }),
      F.toggle('routing.ospf.auth.enabled', 'احراز هویت MD5', { def: true }),
      F.pass('routing.ospf.auth.key', 'کلید احراز هویت'),
      F.num('routing.ospf.auth.key_id', 'شناسه کلید', { min: 1, max: 255, def: 1 }))
      + F.tags('routing.ospf.networks', 'شبکه‌های تبلیغ‌شده (CIDR)', { ph: '10.10.0.0/16' })
      + F.tags('routing.ospf.active_interfaces', 'اینترفیس‌های فعال', { ph: 'Vlan99' }))

    + F.card('لیست‌های دسترسی سفارشی', aclBlocks
      + `<button class="btn sm primary mt" data-rep-add="routing.acls">+ افزودن ACL</button>`);
};

/* ============================ ۱۱) پایش ============================ */
registerRepeaterDefault('monitoring.logging.hosts', () => ({ ip: '', transport: 'udp', port: 514 }));
registerRepeaterDefault('monitoring.span.sessions', (i) =>
  ({ id: i + 1, sources: [], destination: '', direction: 'both' }));

const LOG_LEVELS = [
  { v: 'emergencies', t: '۰ – Emergencies' }, { v: 'alerts', t: '۱ – Alerts' },
  { v: 'critical', t: '۲ – Critical' }, { v: 'errors', t: '۳ – Errors' },
  { v: 'warnings', t: '۴ – Warnings' }, { v: 'notifications', t: '۵ – Notifications' },
  { v: 'informational', t: '۶ – Informational' }, { v: 'debugging', t: '۷ – Debugging' },
];

Sections.monitoring = () => sectionHeader('ثبت رویداد و پایش',
  'Syslog، بایگانی تغییرات پیکربندی، NetFlow و SPAN', ['monitoring'])

  + F.card('Syslog', F.grid(3,
    F.toggle('monitoring.logging.enabled', 'فعال‌سازی ثبت رویداد', { def: true }),
    F.num('monitoring.logging.buffered_size', 'اندازه بافر محلی (بایت)', { min: 4096, max: 2000000, def: 65536 }),
    F.select('monitoring.logging.buffered_level', 'سطح بافر', LOG_LEVELS, { def: 'informational' }),
    F.select('monitoring.logging.console_level', 'سطح کنسول', LOG_LEVELS, { def: 'critical' }),
    F.select('monitoring.logging.monitor_level', 'سطح مانیتور', LOG_LEVELS, { def: 'warnings' }),
    F.select('monitoring.logging.trap_level', 'سطح ارسال به سرور', LOG_LEVELS, { def: 'informational' }),
    F.text('monitoring.logging.source_interface', 'اینترفیس مبدأ', { ph: 'Vlan99' }),
    F.num('monitoring.logging.rate_limit', 'حد نرخ لاگ', { min: 0, max: 10000, def: 0 }))
    + '<div class="sec-divider">سرورهای Syslog</div>'
    + repeater('monitoring.logging.hosts', [
      { key: 'ip', label: 'آدرس سرور', ph: '10.99.0.50' },
      { key: 'transport', label: 'پروتکل', type: 'select', options: ['udp', 'tcp'], width: '120px' },
      { key: 'port', label: 'پورت', type: 'num', min: 1, max: 65535, width: '120px' },
    ], { addLabel: 'افزودن سرور Syslog', empty: 'سروری تعریف نشده — لاگ‌ها فقط محلی می‌مانند' }))

  + F.card('بایگانی تغییرات پیکربندی', F.grid(3,
    F.toggle('monitoring.archive.enabled', 'فعال‌سازی Archive', { def: true }),
    F.toggle('monitoring.archive.hidekeys', 'پنهان‌سازی کلیدها در لاگ', { def: true, help: 'از ثبت رمز در لاگ جلوگیری می‌کند' }),
    F.toggle('monitoring.archive.notify_syslog', 'ارسال تغییرات به Syslog', { def: true }),
    F.text('monitoring.archive.path', 'مسیر ذخیره', { ph: 'flash:/archive/$h-config' }),
    F.num('monitoring.archive.max_versions', 'حداکثر نسخه', { min: 1, max: 14, def: 10 }),
    F.num('monitoring.archive.time_period', 'بازه خودکار (دقیقه)', { min: 1, max: 525600, def: 1440 })))

  + F.card('NetFlow و SPAN', F.grid(3,
    F.toggle('monitoring.netflow.enabled', 'فعال‌سازی Flexible NetFlow', { def: false }),
    F.text('monitoring.netflow.collector', 'آدرس Collector', { ph: '10.99.0.70' }),
    F.num('monitoring.netflow.port', 'پورت Collector', { min: 1, max: 65535, def: 2055 }),
    F.toggle('monitoring.span.enabled', 'فعال‌سازی SPAN', { def: false }))
    + repeater('monitoring.span.sessions', [
      { key: 'id', label: 'شماره جلسه', type: 'num', min: 1, max: 66, width: '120px' },
      { key: 'sources', label: 'پورت‌های مبدأ', type: 'tags', ph: 'Gi1/0/1 Gi1/0/2' },
      { key: 'destination', label: 'پورت مقصد', ph: 'Gi1/0/24' },
      { key: 'direction', label: 'جهت', type: 'select', options: ['both', 'rx', 'tx'], width: '110px' },
    ], { addLabel: 'افزودن جلسه SPAN', empty: 'جلسه‌ای تعریف نشده' }));

/* ============================ ۱۲) QoS ============================ */
Sections.qos = () => sectionHeader('کیفیت سرویس (QoS)',
  'اولویت‌دهی ترافیک صوت و تنظیم اعتماد به علامت‌گذاری', ['qos'])
  + F.card('تنظیمات QoS', F.grid(3,
    F.toggle('qos.enabled', 'فعال‌سازی QoS', { def: false }),
    F.select('qos.trust_mode', 'حالت اعتماد', [
      { v: 'dscp', t: 'DSCP' }, { v: 'cos', t: 'CoS' }, { v: 'none', t: 'بدون اعتماد' }], { def: 'dscp' }),
    F.toggle('qos.auto_qos', 'Auto-QoS برای تلفن سیسکو', { def: true }),
    F.text('qos.policy_name', 'نام Policy-Map', { ph: 'QOS-VOICE' }))
    + F.tags('qos.voice_ports', 'پورت‌های تلفن IP', { ph: 'Gi1/0/5 و Enter' }));

/* ============================ ۱۳) پورت‌چنل ============================ */
registerRepeaterDefault('portchannels.list', (i) => ({
  id: i + 1, description: '', mode: 'trunk', protocol: 'lacp',
  members: [], allowed_vlans: '', access_vlan: 1,
}));

Sections.portchannels = () => sectionHeader('پورت‌چنل (EtherChannel)',
  'تجمیع چند لینک فیزیکی با پروتکل LACP', ['portchannels'])
  + F.card('گروه‌های پورت‌چنل', repeater('portchannels.list', [
    { key: 'id', label: 'شماره', type: 'num', min: 1, max: 128, width: '100px' },
    { key: 'description', label: 'توضیح', ph: 'UPLINK-TO-CORE' },
    { key: 'mode', label: 'حالت', type: 'select', options: [{ v: 'trunk', t: 'ترانک' }, { v: 'access', t: 'دسترسی' }], width: '120px' },
    { key: 'protocol', label: 'پروتکل', type: 'select', options: [{ v: 'lacp', t: 'LACP' }, { v: 'pagp', t: 'PAgP' }, { v: 'on', t: 'Static' }], width: '110px' },
    { key: 'members', label: 'پورت‌های عضو', type: 'tags', ph: 'Gi1/0/23 Gi1/0/24' },
    { key: 'allowed_vlans', label: 'VLANهای مجاز', ph: '10,20,99' },
  ], { addLabel: 'افزودن پورت‌چنل', empty: 'پورت‌چنلی تعریف نشده است' }));
