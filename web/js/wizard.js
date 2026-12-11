/* ===================================================================
   ویزارد پیکربندی گام‌به‌گام
   =================================================================== */
'use strict';

const WIZARD_STEPS = [
  { key: 'start', title: 'شروع و منبع', icon: '📥' },
  { key: 'package', title: 'بسته امنیتی', icon: '🛡️' },
  { key: 'system', title: 'پایه سیستم', icon: '⚙️' },
  { key: 'management', title: 'دسترسی مدیریتی', icon: '🔑' },
  { key: 'vlans', title: 'شبکه‌های مجازی', icon: '🧩' },
  { key: 'ports', title: 'پورت‌ها', icon: '🔌' },
  { key: 'dhcp', title: 'DHCP و ARP', icon: '📡' },
  { key: 'l2', title: 'امنیت لایه ۲', icon: '🧱' },
  { key: 'zt', title: 'اعتماد صفر', icon: '🚦' },
  { key: 'monitoring', title: 'لاگ و پایش', icon: '📈' },
  { key: 'review', title: 'بازبینی و اعمال', icon: '✅' },
];

function renderWizard() {
  if (!State.deviceId || !State.intent) {
    // The first step deliberately supports an empty fleet, but later steps use
    // the selected device's intent. Do not render editable controls against null.
    State.wizardStep = 0;
    return WizardViews.start();
  }
  const step = Math.min(State.wizardStep, WIZARD_STEPS.length - 1);
  const steps = WIZARD_STEPS.map((s, i) => `
    <div class="wstep ${i === step ? 'active' : ''} ${i < step ? 'done' : ''}" data-wstep="${i}">
      <div class="n">${i < step ? '✓' : fa(i + 1)}</div>
      <div class="t">${s.icon} ${esc(s.title)}</div>
    </div>`).join('');

  const body = WizardViews[WIZARD_STEPS[step].key]();
  const isLast = step === WIZARD_STEPS.length - 1;

  return `<div class="wizard-steps">${steps}</div>
    <div class="wizard-body">${body}</div>
    <div class="wizard-foot">
      <button class="btn" data-act="wiz-prev" ${step === 0 ? 'disabled' : ''}>› مرحله قبل</button>
      ${isLast ? '' : `<button class="btn primary" data-act="wiz-next">مرحله بعد ‹</button>`}
      <span class="sp" style="margin-right:auto"></span>
      ${step > 1 && !isLast ? `<button class="btn ghost" data-act="wiz-save">💾 ذخیره این مرحله</button>` : ''}
      <span class="txt-3 fs-s">مرحله ${fa(step + 1)} از ${fa(WIZARD_STEPS.length)}</span>
    </div>`;
}

const WizardViews = {};

/* --------------------------------------------------------- ۱) شروع */
WizardViews.start = () => {
  const dev = State.devices.find((d) => d.id === State.deviceId);
  if (!dev) {
    return `<div class="card"><div class="empty">
      <div style="font-size:34px">🖧</div>
      برای شروع، ابتدا یک دستگاه ثبت کنید.
      <div class="mt"><button class="btn primary" data-act="device-new">+ افزودن دستگاه</button></div>
    </div></div>`;
  }
  return `<div class="card">
    <div class="card-h"><h2>انتخاب نقطه شروع</h2>
      <div class="d">پیکربندی را می‌توانید از دستگاه بازخوانی کنید، از فایل بارگذاری کنید یا از صفر بسازید.</div></div>
    <div class="grid g2">
      <div class="pkg-card" data-act="wiz-pull">
        <div class="bar" style="background:#22c55e"></div>
        <h3>♻️ بازخوانی از دستگاه</h3>
        <div class="st">اتصال SSH و دریافت running-config</div>
        <ul>
          <li>پیکربندی فعلی تحلیل و در تمام فرم‌ها بارگذاری می‌شود</li>
          <li>یک نسخه پشتیبان خودکار ذخیره می‌گردد</li>
          <li>اسکن امنیتی بلافاصله اجرا می‌شود</li>
        </ul>
        <div class="mt"><span class="badge ${dev.host ? 'ok' : 'warn'}">
          ${dev.host ? 'آدرس: ' + esc(dev.host) : 'آدرس دستگاه ثبت نشده'}</span></div>
      </div>
      <div class="pkg-card" data-act="wiz-import">
        <div class="bar" style="background:#4f7cff"></div>
        <h3>📄 بارگذاری فایل یا متن</h3>
        <div class="st">حالت برون‌خط، بدون نیاز به اتصال</div>
        <ul>
          <li>خروجی show running-config را بچسبانید</li>
          <li>یا فایل پیکربندی را بارگذاری کنید</li>
          <li>همان تحلیل و اسکن کامل انجام می‌شود</li>
        </ul>
      </div>
      <div class="pkg-card" data-act="wiz-continue">
        <div class="bar" style="background:#8b5cf6"></div>
        <h3>✎ ادامه ویرایش فعلی</h3>
        <div class="st">آخرین پیکربندی ذخیره‌شده در سامانه</div>
        <ul>
          <li>ادامه کار از جایی که رها کرده‌اید</li>
          <li>بدون تغییر در داده‌های موجود</li>
        </ul>
      </div>
      <div class="pkg-card" data-act="wiz-fresh">
        <div class="bar" style="background:#f59e0b"></div>
        <h3>✨ شروع از صفر</h3>
        <div class="st">پیکربندی تازه با پیش‌فرض‌های امن</div>
        <ul>
          <li>تمام مقادیر به پیش‌فرض امن بازنشانی می‌شود</li>
          <li>مناسب سوئیچ نو یا پیکربندی مجدد کامل</li>
        </ul>
      </div>
    </div></div>
    ${renderSnapshotPicker()}`;
};

function renderSnapshotPicker() {
  const snaps = State.snapshots || [];
  if (!snaps.length) return '';
  return `<div class="card"><div class="card-h"><h2>نسخه‌های پیشین پیکربندی</h2>
    <div class="d">هر نسخه را می‌توانید در ویزارد بارگذاری و دوباره ویرایش کنید.</div></div>
    <div class="tbl-wrap"><table class="tbl"><thead><tr>
      <th>زمان</th><th>برچسب</th><th>منبع</th><th>حجم</th><th>کاربر</th><th></th>
    </tr></thead><tbody>${snaps.slice(0, 8).map((s) => `
      <tr><td>${dateFa(s.created_at)}</td><td>${esc(s.label || '—')}</td>
        <td><span class="badge info">${esc({
    ssh: 'SSH', upload: 'فایل', paste: 'متن',
    'pre-apply': 'قبل از اعمال', 'post-apply': 'پس از اعمال', manual: 'دستی',
  }[s.source] || s.source)}</span></td>
        <td>${fa(Math.round((s.size || 0) / 1024))} کیلوبایت</td>
        <td>${esc(s.created_by || '—')}</td>
        <td class="row">
          <button class="btn sm" data-act="snap-load" data-id="${s.id}">بارگذاری</button>
          <button class="btn sm ghost" data-act="snap-view" data-id="${s.id}">مشاهده</button>
        </td></tr>`).join('')}</tbody></table></div></div>`;
}

/* --------------------------------------------------- ۲) بسته امنیتی */
WizardViews.package = () => {
  const pkgs = (State.meta && State.meta.packages) || [];
  const current = pathGet(State.intent, 'security.package', 'hardened');
  return `<div class="card"><div class="card-h"><h2>بسته امنیتی را انتخاب کنید</h2>
    <div class="d">هر بسته مجموعه‌ای هماهنگ از تنظیمات است؛ بعداً می‌توانید تک‌تک موارد را تغییر دهید.</div></div>
    <div class="grid g3">${pkgs.map((p) => `
      <div class="pkg-card ${current === p.id ? 'sel' : ''}" data-pkg-apply="${attr(p.id)}">
        <div class="bar" style="background:${attr(p.color)}"></div>
        <h3>${esc(p.title)}</h3><div class="st">${esc(p.subtitle)}</div>
        <ul>${(p.features || []).map((f) => `<li>${esc(f)}</li>`).join('')}</ul>
        ${current === p.id ? '<div class="mt"><span class="badge ok">✓ انتخاب‌شده</span></div>' : ''}
      </div>`).join('')}</div></div>`;
};

/* --------------------------------------------------------- گام‌های فرم */
WizardViews.system = () => `
  <div class="card"><div class="card-h"><h2>اطلاعات پایه سیستم</h2>
    <div class="d">نام دستگاه، حساب مدیریتی و زمان — پایه هر پیکربندی امن</div></div>
  ${F.grid(3,
    F.text('system.hostname', 'نام میزبان', { required: true, ph: 'SW-ACCESS-01' }),
    F.text('system.domain_name', 'نام دامنه', { ph: 'corp.local' }),
    F.text('system.timezone.name', 'منطقه زمانی', { ph: 'IRST' }))}
  ${F.grid(3,
    F.pass('system.enable_secret', 'رمز enable', { required: true, help: 'حداقل ۱۰ کاراکتر' }),
    F.select('system.secret_algorithm', 'الگوریتم ذخیره رمز', [
      { v: 'sha256', t: 'sha256 (type 8)' }, { v: 'scrypt', t: 'scrypt (type 9)' }], { def: 'sha256' }),
    F.num('system.password_min_length', 'حداقل طول گذرواژه', { def: 10, min: 0, max: 32 }))}
  <div class="sec-divider">کاربران محلی</div>
  ${repeater('system.users', [
    { key: 'username', label: 'نام کاربری', ph: 'netadmin' },
    { key: 'privilege', label: 'سطح', type: 'num', min: 0, max: 15, width: '90px' },
    { key: 'secret', label: 'رمز', type: 'pass' },
  ], { addLabel: 'افزودن کاربر' })}
  ${F.area('system.banner_login', 'بنر هشدار قانونی', { rows: 3 })}
  </div>`;

WizardViews.management = () => `
  <div class="card"><div class="card-h"><h2>دسترسی مدیریتی</h2>
    <div class="d">SSH، آدرس مدیریتی و محدودسازی مبدأ اتصال</div></div>
  ${F.grid(3,
    F.num('management.mgmt_vlan', 'VLAN مدیریتی', { min: 1, max: 4094, def: 99 }),
    F.text('management.mgmt_ip', 'آدرس IP مدیریتی', { ph: '10.99.0.2' }),
    F.text('management.mgmt_mask', 'ماسک شبکه', { ph: '255.255.255.0' }),
    F.text('management.default_gateway', 'دروازه پیش‌فرض', { ph: '10.99.0.1' }),
    F.select('management.ssh.key_modulus', 'طول کلید RSA', [
      { v: 2048, t: '۲۰۴۸ بیت' }, { v: 4096, t: '۴۰۹۶ بیت (توصیه‌شده)' }], { numeric: true, def: 4096 }),
    F.num('management.vty.exec_timeout', 'Exec-timeout (دقیقه)', { min: 1, max: 60, def: 10 }))}
  ${F.tags('management.vty.allowed_sources', 'شبکه‌های مجاز برای مدیریت', {
    ph: '10.99.0.0/24 و Enter',
    help: 'اکیداً توصیه می‌شود حداقل یک شبکه مدیریتی تعریف کنید.' })}
  ${F.toggle('management.telnet_enabled', 'اجازه Telnet (ناامن)', { def: false })}
  </div>`;

WizardViews.vlans = () => `
  <div class="card"><div class="card-h"><h2>شبکه‌های مجازی</h2>
    <div class="d">VLANهای مورد نیاز را تعریف کنید؛ VLAN بومی و سیاه‌چاله به‌صورت خودکار ساخته می‌شوند.</div></div>
  ${F.grid(4,
    F.select('vlans.vtp_mode', 'حالت VTP', [
      { v: 'transparent', t: 'Transparent (امن)' }, { v: 'off', t: 'Off' },
      { v: 'server', t: 'Server' }], { def: 'transparent' }),
    F.num('vlans.native_vlan', 'VLAN بومی', { min: 2, max: 4094, def: 1000 }),
    F.num('vlans.blackhole_vlan', 'VLAN سیاه‌چاله', { min: 2, max: 4094, def: 999 }),
    F.toggle('vlans.shutdown_vlan1', 'خاموش‌سازی VLAN 1', { def: true }))}
  <div class="row mb"><button class="btn sm" data-act="vlan-template">⚡ درج الگوی آماده سازمانی</button></div>
  ${repeater('vlans.list', [
    { key: 'id', label: 'شناسه', type: 'num', min: 1, max: 4094, width: '110px' },
    { key: 'name', label: 'نام', ph: 'USERS' },
    {
      key: 'type', label: 'کاربرد', type: 'select', width: '140px',
      options: [{ v: 'data', t: 'داده' }, { v: 'voice', t: 'صوت' }, { v: 'mgmt', t: 'مدیریت' },
      { v: 'guest', t: 'مهمان' }, { v: 'iot', t: 'IoT' }]
    },
  ], { addLabel: 'افزودن VLAN' })}
  </div>`;

WizardViews.ports = () => {
  const ports = pathGet(State.intent, 'interfaces.list', []) || [];
  return `<div class="card"><div class="card-h"><h2>پورت‌ها</h2>
    <div class="d">${ports.length ? fa(ports.length) + ' پورت تعریف شده است' : 'ابتدا فهرست پورت‌ها را بسازید'}</div>
    <span class="sp"></span>
    <button class="btn sm primary" data-act="ports-generate">⚙️ ساخت خودکار پورت‌ها</button></div>
  ${ports.length ? `<div class="port-grid">${ports.slice(0, 120).map((p) => `
      <div class="port-chip r-${esc(p.role)}" data-port="${attr(p.name)}">
        <span class="dot" style="background:${ROLE_COLOR[p.role] || '#64748b'}"></span>
        <div class="pn">${esc(shortName(p.name))}</div>
        <div class="pv">${p.access_vlan ? 'VLAN ' + fa(p.access_vlan) : (ROLE_FA[p.role] || '')}</div>
      </div>`).join('')}</div>
      <div class="legend">${Object.keys(ROLE_FA).map((r) =>
    `<span><i style="background:${ROLE_COLOR[r]}"></i>${ROLE_FA[r]}</span>`).join('')}</div>
      <div class="alert info mt"><span class="ic">💡</span><div>
        برای ویرایش دقیق هر پورت، از منوی «پورت‌ها و اینترفیس‌ها» در نوار کناری استفاده کنید.
        روی هر پورت کلیک کنید تا تنظیمات آن باز شود.</div></div>`
      : '<div class="empty">هنوز پورتی ساخته نشده است.</div>'}
  <div class="sec-divider">پیش‌فرض پورت‌های دسترسی</div>
  ${F.grid(3,
    F.toggle('interfaces.defaults.access.port_security', 'Port-Security', { def: true }),
    F.num('interfaces.defaults.access.ps_maximum', 'حداکثر MAC', { min: 1, max: 132, def: 3 }),
    F.select('interfaces.defaults.access.ps_violation', 'سیاست تخلف',
      [{ v: 'restrict', t: 'Restrict' }, { v: 'shutdown', t: 'Shutdown' }, { v: 'protect', t: 'Protect' }],
      { def: 'restrict' }),
    F.toggle('interfaces.defaults.access.portfast', 'PortFast', { def: true }),
    F.toggle('interfaces.defaults.access.bpduguard', 'BPDU Guard', { def: true }),
    F.toggle('interfaces.defaults.access.storm_control', 'Storm Control', { def: true }))}
  </div>`;
};

WizardViews.dhcp = () => `
  <div class="card"><div class="card-h"><h2>DHCP و حفاظت‌های مرتبط</h2>
    <div class="d">Snooping، بازرسی ARP و IP Source Guard — سه لایه دفاعی به‌هم‌پیوسته</div></div>
  ${F.grid(3,
    F.toggle('dhcp.snooping.enabled', 'DHCP Snooping', { def: true }),
    F.toggle('dhcp.arp_inspection.enabled', 'Dynamic ARP Inspection', { def: true }),
    F.toggle('dhcp.ip_source_guard.enabled', 'IP Source Guard', { def: true }))}
  ${F.tags('dhcp.snooping.vlans', 'VLANهای تحت حفاظت Snooping', { ph: 'خالی = همه VLANها' })}
  <div class="sec-divider">سرور DHCP داخلی (اختیاری)</div>
  ${F.toggle('dhcp.server_enabled', 'فعال‌سازی سرور DHCP روی سوئیچ', { def: false })}
  ${repeater('dhcp.pools', [
    { key: 'name', label: 'نام', ph: 'POOL-USERS' },
    { key: 'network', label: 'شبکه', ph: '10.10.10.0' },
    { key: 'mask', label: 'ماسک', ph: '255.255.255.0' },
    { key: 'gateway', label: 'دروازه', ph: '10.10.10.1' },
    { key: 'dns', label: 'DNS', type: 'tags', ph: '8.8.8.8' },
  ], { addLabel: 'افزودن Pool' })}
  </div>`;

WizardViews.l2 = () => `
  <div class="card"><div class="card-h"><h2>امنیت لایه ۲ و درخت پوشا</h2>
    <div class="d">محافظت در برابر حلقه، سوئیچ غیرمجاز و طوفان پخش همگانی</div></div>
  ${F.grid(3,
    F.select('stp.mode', 'حالت STP', [
      { v: 'rapid-pvst', t: 'Rapid PVST+' }, { v: 'mst', t: 'MST' }], { def: 'rapid-pvst' }),
    F.select('stp.role', 'نقش این سوئیچ', [
      { v: 'access', t: 'دسترسی' }, { v: 'root-primary', t: 'ریشه اصلی' },
      { v: 'root-secondary', t: 'ریشه پشتیبان' }], { def: 'access' }),
    F.toggle('stp.bpduguard_default', 'BPDU Guard سراسری', { def: true }),
    F.toggle('stp.loopguard_default', 'Loop Guard سراسری', { def: true }),
    F.toggle('stp.udld.enabled', 'UDLD', { def: true }),
    F.toggle('stp.errdisable_recovery.enabled', 'بازیابی خودکار Errdisable', { def: true }))}
  <div class="sec-divider">سخت‌سازی سراسری</div>
  ${F.grid(3,
    F.toggle('security.unused_ports_shutdown', 'خاموش‌سازی پورت‌های بلااستفاده', { def: true }),
    F.toggle('security.control_plane_policing', 'Control-Plane Policing', { def: true }),
    F.toggle('security.ipv6_hardening', 'سخت‌سازی IPv6', { def: true }),
    F.toggle('security.login_block.enabled', 'محافظت از حدس گذرواژه', { def: true }),
    F.toggle('security.disable_cdp_global', 'غیرفعال‌سازی سراسری CDP', { def: false }),
    F.toggle('security.storm_control', 'Storm Control', { def: true }))}
  </div>`;

WizardViews.zt = () => `
  <div class="card"><div class="card-h"><h2>اعتماد صفر و 802.1X</h2>
    <div class="d">احراز هویت پیش از دسترسی و تعیین سطح دسترسی هر پورت</div></div>
  ${F.grid(3,
    F.toggle('aaa.enabled', 'AAA متمرکز (RADIUS)', { def: false }),
    F.toggle('aaa.dot1x.enabled', 'احراز هویت 802.1X', { def: false }),
    F.toggle('aaa.dot1x.mab', 'MAB برای دستگاه‌های بدون 802.1X', { def: true }))}
  ${repeater('aaa.radius_servers', [
    { key: 'name', label: 'نام', ph: 'ISE-01' },
    { key: 'ip', label: 'آدرس', ph: '10.99.0.20' },
    { key: 'key', label: 'کلید مشترک', type: 'pass' },
  ], { addLabel: 'افزودن سرور RADIUS' })}
  <div class="sec-divider">سیاست دسترسی پورت‌ها</div>
  ${F.toggle('zero_trust.enabled', 'فعال‌سازی سیاست‌های Zero-Trust', { def: false })}
  ${F.tags('zero_trust.internal_networks', 'شبکه‌های داخلی', { ph: '10.0.0.0/8' })}
  ${F.tags('zero_trust.dns_servers', 'سرورهای DNS مجاز', { ph: '10.99.0.10' })}
  ${repeater('zero_trust.assignments', [
    {
      key: 'interface', label: 'پورت', type: 'select',
      options: [{ v: '', t: '—' }].concat((pathGet(State.intent, 'interfaces.list', []) || [])
        .map((p) => ({ v: p.name, t: shortName(p.name) })))
    },
    {
      key: 'policy', label: 'سیاست', type: 'select', options: [
        { v: 'full-access', t: 'دسترسی کامل' }, { v: 'internet-only', t: 'فقط اینترنت' },
        { v: 'internal-only', t: 'فقط داخلی' }, { v: 'restricted', t: 'محدود' },
        { v: 'quarantine', t: 'قرنطینه' }, { v: 'isolated', t: 'ایزوله' }]
    },
  ], { addLabel: 'افزودن تخصیص', empty: 'پورتی سیاست اختصاصی ندارد' })}
  </div>`;

WizardViews.monitoring = () => `
  <div class="card"><div class="card-h"><h2>ثبت رویداد و پایش</h2>
    <div class="d">بدون لاگ بیرونی، بررسی حادثه امنیتی عملاً ممکن نیست.</div></div>
  ${F.grid(3,
    F.toggle('monitoring.logging.enabled', 'فعال‌سازی Syslog', { def: true }),
    F.select('monitoring.logging.trap_level', 'سطح ارسال', LOG_LEVELS, { def: 'informational' }),
    F.toggle('monitoring.archive.enabled', 'بایگانی تغییرات پیکربندی', { def: true }))}
  ${repeater('monitoring.logging.hosts', [
    { key: 'ip', label: 'آدرس سرور Syslog', ph: '10.99.0.50' },
    { key: 'transport', label: 'پروتکل', type: 'select', options: ['udp', 'tcp'], width: '110px' },
    { key: 'port', label: 'پورت', type: 'num', min: 1, max: 65535, width: '110px' },
  ], { addLabel: 'افزودن سرور Syslog' })}
  <div class="sec-divider">NTP</div>
  ${F.grid(2,
    F.toggle('system.ntp.enabled', 'همگام‌سازی زمان', { def: true }),
    F.toggle('system.ntp.authenticate', 'احراز هویت NTP', { def: true }))}
  ${repeater('system.ntp.servers', [
    { key: 'ip', label: 'آدرس سرور NTP', ph: '10.99.0.10' },
    { key: 'prefer', label: 'ترجیحی', type: 'bool', width: '90px' },
  ], { addLabel: 'افزودن سرور NTP' })}
  </div>`;

/* --------------------------------------------------- گام آخر: بازبینی */
WizardViews.review = () => {
  const gen = State.lastGenerate;
  if (!gen) {
    return `<div class="card"><div class="empty">
      <div style="font-size:34px">📝</div>
      برای تولید پیکربندی نهایی دکمه زیر را بزنید.
      <div class="mt"><button class="btn primary lg" data-act="wiz-generate">
        ⚡ تولید پیکربندی نهایی</button></div></div></div>`;
  }
  const warn = gen.warnings || [];
  const err = gen.errors || [];
  const delta = gen.delta || [];
  const huaweiPreview = gen.target_vendor === 'huawei';
  const canApplyGenerated = !huaweiPreview && gen.safe_to_apply !== false;
  return `
    ${err.length ? `<div class="alert danger"><span class="ic">⛔</span><div>
      <b>${fa(err.length)} خطا باید پیش از اعمال برطرف شود:</b><br>
      ${err.map((e) => `• ${esc(e.section)} — ${esc(e.field)}: ${esc(e.message)}`).join('<br>')}
    </div></div>` : ''}
    ${warn.length ? `<div class="alert warn"><span class="ic">⚠️</span><div>
      <b>${fa(warn.length)} هشدار:</b><br>${warn.map((w) => `• ${esc(w)}`).join('<br>')}
    </div></div>` : ''}
    <div class="grid g2">
      <div class="card"><div class="card-h"><h2>پیکربندی کامل</h2><span class="sp"></span>
        <button class="btn sm" data-act="copy-config">📋 کپی</button>
        <button class="btn sm" data-act="download-config">⬇ دانلود</button></div>
        <div class="code">${highlight(gen.config || '')}</div></div>
      <div class="card"><div class="card-h"><h2>${huaweiPreview ? 'فرمان‌های subset برای بازبینی' : 'دستورهای تفاضلی'}</h2>
        <span class="badge ${delta.length ? 'warn' : 'ok'}">${fa(delta.length)} دستور</span>
        <span class="sp"></span>
        <button class="btn sm" data-act="copy-delta">📋 کپی</button></div>
        ${delta.length ? `<div class="code">${highlight(delta.join('\n'))}</div>`
      : '<div class="empty">تفاوتی با پیکربندی فعلی دستگاه وجود ندارد.</div>'}
      </div></div>
    ${gen.diff && gen.diff.length ? `<div class="card"><div class="card-h">
      <h2>مقایسه با پیکربندی فعلی دستگاه</h2>
      <div class="d">سطرهای سبز اضافه و سطرهای قرمز حذف می‌شوند.</div></div>
      ${renderDiff(gen.diff.filter((d) => d.type !== 'same').slice(0, 400))}</div>` : ''}
    <div class="card"><div class="card-h"><h2>${huaweiPreview ? 'اجرای مستقیم غیرفعال است' : 'اعمال روی دستگاه'}</h2>
      <div class="d">${huaweiPreview ? 'Huawei فقط برای تولید پیش‌نمایش پشتیبانی می‌شود.' : 'پیش از اعمال، یک نسخه پشتیبان خودکار گرفته می‌شود.'}</div></div>
      ${huaweiPreview ? `<div class="alert danger"><span class="ic">🛑</span><div>
        هیچ فرمانی به دستگاه Huawei ارسال نمی‌شود؛ اعمال، dry-run عملیاتی و بازگردانی خام تا تأیید آزمایشگاهی در دسترس نیست.</div></div>` : `
      <div class="grid g3">
        <div class="field"><label>حالت اعمال</label>
          <select id="applyMode">
            <option value="delta">فقط تفاوت‌ها (سریع و کم‌ریسک)</option>
            <option value="full">پیکربندی کامل</option></select></div>
        <div class="field"><label>شبکه ایمن بازگشت</label>
          <select id="applySafety">
            <option value="5" selected>reload in 5 دقیقه</option>
            <option value="10">reload in 10 دقیقه</option>
            <option value="0">بدون بازگشت خودکار</option></select></div>
        <div class="field"><label class="switch">
          <input type="checkbox" id="applySave" checked><span class="track"></span>
          <span class="lbl">ذخیره در startup-config</span></label></div>
      </div>
      <div class="alert warn"><span class="ic">⚠️</span><div>
        «شبکه ایمن» پیش از اعمال دستور <code class="mono">reload in N</code> را تنظیم می‌کند؛
        اگر پس از تغییرات ارتباط قطع شود دستگاه خودش به پیکربندی ذخیره‌شده قبلی برمی‌گردد.
        در صورت موفقیت، reload لغو می‌شود.</div></div>`}
      <div class="row">
        ${huaweiPreview ? '' : `<button class="btn lg primary" data-act="apply-config"
          ${err.length || !canApplyGenerated ? 'disabled' : ''}>
          🚀 اعمال روی دستگاه</button>
        <button class="btn lg" data-act="dry-run">🧪 شبیه‌سازی (بدون اعمال)</button>`}
        <button class="btn lg ghost" data-act="wiz-generate">↻ تولید مجدد</button>
      </div></div>`;
};
