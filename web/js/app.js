/* ===================================================================
   راه‌اندازی برنامه، مسیریابی داخلی و مدیریت رویدادها
   =================================================================== */
'use strict';

const NAV = [
  {
    group: 'نمای کلی', items: [
      { id: 'dashboard', title: 'داشبورد', icon: 'dashboard' },
      { id: 'wizard', title: 'ویزارد پیکربندی', icon: 'wizard' },
      { id: 'devices', title: 'دستگاه‌ها', icon: 'device' },
      { id: 'live', title: 'وضعیت زنده', icon: 'monitor' },
      { id: 'alerts', title: 'هشدارها', icon: 'bell' },
      { id: 'topology', title: 'نقشه توپولوژی', icon: 'topology' },
      { id: 'golden', title: 'پیکربندی طلایی', icon: 'golden' },
    ]
  },
  {
    group: 'پیکربندی', items: [
      { id: 'sec:system', title: 'سیستم و هویت', icon: 'system' },
      { id: 'sec:management', title: 'دسترسی مدیریتی', icon: 'management' },
      { id: 'sec:vlans', title: 'شبکه‌های مجازی', icon: 'vlan' },
      { id: 'sec:interfaces', title: 'پورت‌ها و اینترفیس‌ها', icon: 'ports' },
      { id: 'sec:portchannels', title: 'پورت‌چنل', icon: 'ports' },
      { id: 'sec:dhcp', title: 'DHCP و ARP', icon: 'dhcp' },
      { id: 'sec:stp', title: 'درخت پوشا (STP)', icon: 'stp' },
      { id: 'sec:routing', title: 'مسیریابی و ACL', icon: 'routing' },
      { id: 'sec:monitoring', title: 'لاگ و پایش', icon: 'monitor' },
      { id: 'sec:qos', title: 'کیفیت سرویس', icon: 'qos' },
    ]
  },
  {
    group: 'امنیت', items: [
      { id: 'sec:security', title: 'سخت‌سازی امنیتی', icon: 'security' },
      { id: 'sec:aaa', title: 'AAA و 802.1X', icon: 'aaa' },
      { id: 'sec:zero_trust', title: 'اعتماد صفر', icon: 'zero' },
      { id: 'sec:external_access', title: 'دسترسی از خارج', icon: 'globe' },
      { id: 'scan', title: 'اسکن امنیتی', icon: 'scan' },
    ]
  },
  {
    group: 'خروجی و مدیریت', items: [
      { id: 'preview', title: 'پیکربندی تولیدشده', icon: 'code' },
      { id: 'links', title: 'سابقه لینک و کاربران', icon: 'activity' },
      { id: 'health', title: 'سلامت سخت‌افزار و SFP', icon: 'monitor' },
      { id: 'reports', title: 'گزارش‌های مدیریتی', icon: 'report' },
      { id: 'snapshots', title: 'پشتیبان‌گیری و بازیابی', icon: 'history' },
      { id: 'history', title: 'تاریخچه ویرایش', icon: 'edit' },
      { id: 'audit', title: 'حسابرسی و ورودها', icon: 'audit' },
      { id: 'users', title: 'کاربران', icon: 'users', adminOnly: true },
      { id: 'settings', title: 'تنظیمات', icon: 'settings' },
    ]
  },
];

const PAGE_META = {
  dashboard: ['داشبورد', 'نمای کلی وضعیت شبکه و امنیت'],
  wizard: ['ویزارد پیکربندی', 'پیکربندی گام‌به‌گام سوئیچ'],
  devices: ['دستگاه‌ها', 'مدیریت سوئیچ‌ها و اعتبارنامه‌ها'],
  live: ['وضعیت زنده', 'پورت‌ها، VLANها و همسایه‌ها به‌صورت آنی'],
  alerts: ['هشدارها', 'مانیتورینگ هوشمند و آلارم‌های فنی و امنیتی'],
  topology: ['نقشه توپولوژی', 'اتصال سوئیچ‌ها به یکدیگر بر اساس اطلاعات CDP'],
  golden: ['پیکربندی طلایی', 'مقایسه انطباق همه دستگاه‌ها با یک پیکربندی مرجع'],
  scan: ['اسکن امنیتی', 'ارزیابی ریسک و یافته‌های امنیتی'],
  preview: ['پیکربندی تولیدشده', 'خروجی نهایی دستورهای IOS'],
  reports: ['گزارش‌های مدیریتی', 'گزارش‌های آماده چاپ'],
  links: ['سابقه لینک و کاربران', 'تاریخچه بالا/پایین شدن پورت‌ها و دستگاه‌های متصل'],
  health: ['سلامت سخت‌افزار و SFP', 'وضعیت CPU، حافظه، دما و فرستنده‌گیرنده‌های نوری دستگاه'],
  snapshots: ['پشتیبان‌گیری و بازیابی', 'ذخیره، مقایسه و بازگردانی پیکربندی دستگاه'],
  history: ['تاریخچه ویرایش', 'چه کسی چه تنظیمی را چه زمانی تغییر داده'],
  audit: ['حسابرسی و ورودها', 'عملیات کاربران و سابقه ورود با IP و MAC'],
  users: ['کاربران', 'مدیریت دسترسی‌ها'],
  settings: ['تنظیمات', 'پیکربندی سامانه و حساب کاربری'],
};

/* ============================ راه‌اندازی ============================ */
async function boot() {
  const theme = localStorage.getItem('csm-theme') || 'dark';
  document.documentElement.setAttribute('data-theme', theme);

  let info;
  try {
    info = await api('/api/bootstrap');
  } catch (err) {
    document.body.innerHTML = `<div style="padding:40px;text-align:center">
      اتصال به سرور برقرار نشد: ${esc(err.message)}</div>`;
    return;
  }
  State.app = info.app || {};
  document.getElementById('appVer').textContent = fa(State.app.version || '1.0.0');

  if (info.needs_setup) { renderSetup(); return; }
  if (!info.user) { renderAuth(); return; }

  State.user = info.user;
  State.csrf = info.user.csrf;
  await startApp();
}

function renderAuth() {
  document.getElementById('app').classList.add('hidden');
  document.getElementById('auth').classList.remove('hidden');
  document.getElementById('authForms').innerHTML = `
    <h2>ورود به سامانه</h2>
    <div class="hint">برای دسترسی به پیکربندی سوئیچ‌ها وارد شوید.</div>
    <div class="field"><label>نام کاربری</label>
      <input type="text" id="liUser" autocomplete="username" class="mono"></div>
    <div class="field"><label>گذرواژه</label>
      <input type="password" id="liPass" autocomplete="current-password" class="mono"></div>
    <button class="btn primary block lg" id="loginBtn">ورود</button>
    <div class="alert info mt"><span class="ic">🔒</span><div>
      پس از ۵ تلاش ناموفق، ورود از این آدرس به‌مدت ۱۵ دقیقه مسدود می‌شود.</div></div>`;

  const submit = async () => {
    const username = document.getElementById('liUser').value.trim();
    const password = document.getElementById('liPass').value;
    if (!username || !password) { toast('نام کاربری و گذرواژه را وارد کنید.', 'warn'); return; }
    busy(true, 'در حال ورود…');
    try {
      const res = await api('/api/login', { method: 'POST', body: { username, password } });
      State.user = res.user; State.csrf = res.user.csrf;
      document.getElementById('auth').classList.add('hidden');
      await startApp();
      toast(`خوش آمدید، ${res.user.full_name || res.user.username}`, 'ok');
    } catch (err) {
      toast(err.message, 'err', 'ورود ناموفق');
    } finally { busy(false); }
  };
  document.getElementById('loginBtn').onclick = submit;
  ['liUser', 'liPass'].forEach((id) => {
    document.getElementById(id).addEventListener('keydown', (e) => {
      if (e.key === 'Enter') submit();
    });
  });
}

function renderSetup() {
  document.getElementById('app').classList.add('hidden');
  document.getElementById('auth').classList.remove('hidden');
  document.getElementById('authForms').innerHTML = `
    <h2>راه‌اندازی اولیه</h2>
    <div class="hint">نخستین حساب مدیر سامانه را بسازید.</div>
    <div class="field"><label>نام کاربری <span class="req">*</span></label>
      <input type="text" id="suUser" class="mono" placeholder="admin"></div>
    <div class="field"><label>نام کامل</label>
      <input type="text" id="suName" placeholder="مدیر شبکه"></div>
    <div class="field"><label>گذرواژه <span class="req">*</span></label>
      <input type="password" id="suPass" class="mono">
      <div class="help">حداقل ۱۰ کاراکتر، شامل سه مورد از: حرف کوچک، حرف بزرگ، عدد و نماد</div></div>
    <div class="field"><label>تکرار گذرواژه <span class="req">*</span></label>
      <input type="password" id="suPass2" class="mono"></div>
    <button class="btn primary block lg" id="setupBtn">ایجاد حساب و ورود</button>`;

  document.getElementById('setupBtn').onclick = async () => {
    const username = document.getElementById('suUser').value.trim();
    const full_name = document.getElementById('suName').value.trim();
    const password = document.getElementById('suPass').value;
    const confirm = document.getElementById('suPass2').value;
    if (password !== confirm) { toast('گذرواژه‌ها یکسان نیستند.', 'warn'); return; }
    busy(true, 'در حال ساخت حساب…');
    try {
      const res = await api('/api/setup', { method: 'POST', body: { username, password, full_name } });
      State.user = res.user; State.csrf = res.user.csrf;
      document.getElementById('auth').classList.add('hidden');
      await startApp();
      toast('سامانه آماده است.', 'ok', 'راه‌اندازی موفق');
    } catch (err) {
      toast(err.message, 'err', 'راه‌اندازی ناموفق');
    } finally { busy(false); }
  };
}

async function startApp() {
  document.getElementById('app').classList.remove('hidden');
  document.getElementById('userLabel').textContent =
    `${State.user.full_name || State.user.username} · ${{ admin: 'مدیر', operator: 'اپراتور', viewer: 'بیننده' }[State.user.role]}`;
  document.getElementById('roBadge').classList.toggle('hidden', !State.app.read_only);

  State.meta = await apiTry('/api/meta', {}, null);
  await loadPortRoles();
  renderNav();
  await loadDevices();
  if (State.devices.length && !State.deviceId) await selectDevice(State.devices[0].id, false);
  await navigate(location.hash.replace('#', '') || 'dashboard');
  refreshAlertsBadge();
  clearInterval(window.__alertsPoll);
  window.__alertsPoll = setInterval(refreshAlertsBadge, 60000);
}

function renderNav() {
  const nav = document.getElementById('nav');
  nav.innerHTML = NAV.map((g) => `
    <div class="sb-group"><div class="gt">${esc(g.group)}</div>
      ${g.items.filter((i) => !i.adminOnly || State.user.role === 'admin').map((i) =>
    `<div class="nav-item" data-nav="${attr(i.id)}">${icon(i.icon)}<span>${esc(i.title)}</span>
      ${i.id === 'alerts' ? '<span class="cnt hidden"></span>' : ''}</div>`).join('')}
    </div>`).join('');
}

/** به‌روزرسانی نشان تعداد هشدار فعال روی آیتم منوی «هشدارها». */
async function refreshAlertsBadge() {
  const s = await apiTry('/api/alerts/summary', {}, null);
  if (!s) return;
  State.alertsSummary = s;
  const el = document.querySelector('.nav-item[data-nav="alerts"] .cnt');
  if (!el) return;
  if (s.active > 0) {
    el.textContent = fa(s.active);
    el.classList.toggle('danger', (s.counts.critical || 0) + (s.counts.high || 0) > 0);
    el.classList.remove('hidden');
  } else {
    el.classList.add('hidden');
  }
}

/* ============================ مسیریابی ============================ */
async function navigate(view) {
  State.view = view;
  location.hash = view;
  document.querySelectorAll('.nav-item').forEach((el) =>
    el.classList.toggle('active', el.getAttribute('data-nav') === view));
  document.getElementById('sidebar').classList.remove('open');
  document.getElementById('scrim').classList.remove('show');

  const root = document.getElementById('view');
  const navItem = NAV.flatMap((g) => g.items).find((i) => i.id === view);
  const loadTitle = navItem ? navItem.title : (PAGE_META[view] || ['صفحه'])[0];
  const slow = view === 'live' ? '<div class="fs-s txt-3 mt-s">اتصال SSH به دستگاه ممکن است چند ثانیه طول بکشد</div>' : '';
  root.innerHTML = `<div class="card"><div class="empty">
    <span class="spinner"></span>
    <div class="mt-s">در حال بارگذاری ${esc(loadTitle)}…</div>${slow}</div></div>`;

  let html = '';
  if (view.startsWith('sec:')) {
    const key = view.slice(4);
    const meta = ((State.meta && State.meta.sections) || []).find((s) => s.key === key);
    setTitle(meta ? meta.title : 'پیکربندی', 'ویرایش و ذخیره تنظیمات این بخش');
    if (!State.deviceId) html = noDevice();
    else {
      if (!State.intent) await loadIntent();
      html = (Sections[key] || (() => '<div class="empty">این بخش در دسترس نیست.</div>'))();
    }
  } else if (view === 'wizard') {
    setTitle('ویزارد پیکربندی', 'پیکربندی گام‌به‌گام و امن سوئیچ');
    if (State.deviceId && !State.intent) await loadIntent();
    if (State.deviceId) await loadSnapshots();
    html = renderWizard();
  } else {
    const [t, s] = PAGE_META[view] || ['داشبورد', ''];
    setTitle(t, s);
    const fn = Views[view] || Views.dashboard;
    html = await fn();
  }
  root.innerHTML = html;
  root.scrollTop = 0;
  window.scrollTo(0, 0);
}

function setTitle(title, sub) {
  document.getElementById('pageTitle').textContent = title;
  document.getElementById('pageSub').textContent = sub || '';
}

function rerenderSection() {
  const root = document.getElementById('view');
  if (State.view.startsWith('sec:')) {
    const key = State.view.slice(4);
    root.innerHTML = (Sections[key] || (() => ''))();
  } else if (State.view === 'wizard') {
    root.innerHTML = renderWizard();
  }
}

/* ============================ بارگذاری داده ============================ */
async function loadDevices() {
  const res = await apiTry('/api/devices', {}, null);
  State.devices = (res && res.items) || [];
  const sel = document.getElementById('deviceSelect');
  // نام دستگاه به‌تنهایی در لیست می‌آید؛ آدرس زیر آن نشان داده می‌شود تا در
  // عرض محدود نوار کناری بریده نشود.
  sel.innerHTML = State.devices.length
    ? State.devices.map((d) =>
      `<option value="${d.id}" ${d.id === State.deviceId ? 'selected' : ''}>${esc(d.name)}</option>`).join('')
    : '<option value="">— دستگاهی ثبت نشده —</option>';
  const meta = document.getElementById('deviceMeta');
  if (meta) {
    const active = State.devices.find((d) => d.id === State.deviceId);
    meta.textContent = active
      ? (active.host ? `${active.host}${active.site ? ' · ' + active.site : ''}` : 'حالت برون‌خط')
      : '';
  }
}

async function loadIntent() {
  if (!State.deviceId) return;
  const res = await apiTry(`/api/devices/${State.deviceId}/intent`, {}, null);
  if (res) { State.intent = res.intent; State.dirty = false; }
}

async function loadPortRoles() {
  const res = await apiTry('/api/port-roles', {}, null);
  State.portRoles = (res && res.items) || [];
}

async function loadSnapshots() {
  if (!State.deviceId) { State.snapshots = []; return; }
  const res = await apiTry(`/api/devices/${State.deviceId}/snapshots`, {}, null);
  State.snapshots = (res && res.items) || [];
}

async function selectDevice(id, nav = true) {
  State.deviceId = Number(id) || null;
  State.intent = null; State.scan = null; State.lastGenerate = null;
  State.live = null; State.liveDeviceId = null;
  PortsUI.selected.clear();
  localStorage.setItem('csm-device', String(State.deviceId || ''));
  if (State.deviceId) await loadIntent();
  const sel = document.getElementById('deviceSelect');
  if (sel) sel.value = String(State.deviceId || '');
  const meta = document.getElementById('deviceMeta');
  if (meta) {
    const active = State.devices.find((d) => d.id === State.deviceId);
    meta.textContent = active
      ? (active.host ? `${active.host}${active.site ? ' · ' + active.site : ''}` : 'حالت برون‌خط')
      : '';
  }
  if (nav) await navigate(State.view);
}

/* ============================ رویدادهای کلی ============================ */
document.addEventListener('click', async (ev) => {
  const nav = ev.target.closest('[data-nav]');
  if (nav) { await navigate(nav.getAttribute('data-nav')); return; }

  const copyBtn = ev.target.closest('[data-copy]');
  if (copyBtn) { copyText(copyBtn.getAttribute('data-copy')); return; }

  const tab = ev.target.closest('[data-sec-tab]');
  if (tab) {
    const i = tab.getAttribute('data-sec-tab');
    document.querySelectorAll('[data-sec-tab]').forEach((b) => b.classList.remove('active'));
    tab.classList.add('active');
    document.querySelectorAll('[data-sec-pane]').forEach((p) =>
      p.classList.toggle('hidden', p.getAttribute('data-sec-pane') !== i));
    return;
  }

  const wstep = ev.target.closest('[data-wstep]');
  if (wstep) {
    syncFormToState();
    State.wizardStep = Number(wstep.getAttribute('data-wstep'));
    rerenderSection();
    return;
  }

  const pkgApply = ev.target.closest('[data-pkg-apply]');
  if (pkgApply) { await applyPackage(pkgApply.getAttribute('data-pkg-apply')); return; }

  const linkTab = ev.target.closest('[data-link-tab]');
  if (linkTab) { LinkUI.tab = linkTab.getAttribute('data-link-tab'); await navigate('links'); return; }

  const auditTab = ev.target.closest('[data-audit-tab]');
  if (auditTab) { AuditUI.tab = auditTab.getAttribute('data-audit-tab'); await navigate('audit'); return; }

  const alertTab = ev.target.closest('[data-alert-tab]');
  if (alertTab) { AlertsUI.tab = alertTab.getAttribute('data-alert-tab'); await navigate('alerts'); return; }

  const dhcpChip = ev.target.closest('[data-dhcp-port]');
  if (dhcpChip) {
    const name = dhcpChip.getAttribute('data-dhcp-port');
    const on = !(pathGet(State.intent, 'dhcp.excluded_ports', []) || []).includes(name);
    toggleDhcpExclude(name, on);
    return;
  }

  const portChip = ev.target.closest('[data-port]');
  if (portChip) { togglePort(portChip.getAttribute('data-port')); return; }

  const portChk = ev.target.closest('[data-port-chk]');
  if (portChk) { togglePort(portChk.getAttribute('data-port-chk'), portChk.checked); return; }

  const act = ev.target.closest('[data-act]');
  if (act) { await handleAction(act.getAttribute('data-act'), act, ev); }
});

document.addEventListener('change', async (ev) => {
  if (ev.target.id === 'deviceSelect') { await selectDevice(ev.target.value); }
  if (ev.target.id === 'portRoleFilter') {
    syncFormToState(); PortsUI.roleFilter = ev.target.value; rerenderSection();
  }
  if (ev.target.id === 'backupKindFilter') {
    BackupUI.filterKind = ev.target.value; await navigate('snapshots');
  }
  if (ev.target.id === 'portDeviceRoleFilter') {
    syncFormToState(); PortsUI.deviceRoleFilter = ev.target.value; rerenderSection();
  }
  if (ev.target.id === 'portColorBy') {
    syncFormToState(); PortsUI.colorBy = ev.target.value; rerenderSection();
  }
  if (ev.target.id === 'alertSeverityFilter') { AlertsUI.severity = ev.target.value; await navigate('alerts'); }
  if (ev.target.id === 'alertDeviceFilter') { AlertsUI.deviceId = Number(ev.target.value); await navigate('alerts'); }
  if (ev.target.id === 'trafficIfaceSelect') { LinkUI.trafficIface = ev.target.value; await navigate('links'); }
  if (ev.target.id === 'trafficHoursSelect') { LinkUI.trafficHours = Number(ev.target.value); await navigate('links'); }
  if (ev.target.id === 'healthHoursSelect') { HealthUI.hours = Number(ev.target.value); await navigate('health'); }
  const ruleToggle = ev.target.closest('[data-alert-rule-toggle]');
  if (ruleToggle) {
    const key = ruleToggle.getAttribute('data-alert-rule-toggle');
    const r = await apiTry(`/api/alert-rules/${encodeURIComponent(key)}`,
      { method: 'PUT', body: { enabled: ruleToggle.checked } }, null);
    if (r) { toast(ruleToggle.checked ? 'قاعده فعال شد.' : 'قاعده غیرفعال شد.', 'ok'); await refreshAlertsBadge(); }
    else { ruleToggle.checked = !ruleToggle.checked; }
  }
  const cmp = ev.target.closest('[data-cmp]');
  if (cmp) { toggleCompare(Number(cmp.getAttribute('data-cmp')), cmp.checked); }
  const dhcpChk = ev.target.closest('[data-port-dhcp]');
  if (dhcpChk) { toggleDhcpExclude(dhcpChk.getAttribute('data-port-dhcp'), dhcpChk.checked); }
});

/** افزودن/حذف پورت از فهرست مستثنی DHCP بدون بازسازی کل صفحه */
function toggleDhcpExclude(name, on) {
  const list = new Set(pathGet(State.intent, 'dhcp.excluded_ports', []) || []);
  if (on) list.add(name); else list.delete(name);
  pathSet(State.intent, 'dhcp.excluded_ports', Array.from(list));
  markDirty();
  const chip = document.querySelector(`.port-chip[data-dhcp-port="${CSS.escape(name)}"]`);
  if (chip) chip.classList.toggle('sel', on);
  const box = document.querySelector(`[data-port-dhcp="${CSS.escape(name)}"]`);
  if (box) box.checked = on;
}

/** انتخاب حداکثر دو نسخه برای مقایسه؛ انتخاب سوم، قدیمی‌ترین را جایگزین می‌کند. */
function toggleCompare(id, checked) {
  if (!checked) {
    if (BackupUI.left === id) BackupUI.left = null;
    if (BackupUI.right === id) BackupUI.right = null;
  } else if (BackupUI.left === null) {
    BackupUI.left = id;
  } else if (BackupUI.right === null) {
    BackupUI.right = id;
  } else {
    BackupUI.left = BackupUI.right;
    BackupUI.right = id;
  }
  document.querySelectorAll('[data-cmp]').forEach((box) => {
    const bid = Number(box.getAttribute('data-cmp'));
    const on = bid === BackupUI.left || bid === BackupUI.right;
    box.checked = on;
    const row = box.closest('tr');
    if (row) row.classList.toggle('sel', on);
  });
  const btn = document.querySelector('[data-act="snap-compare"]');
  if (btn) btn.disabled = !(BackupUI.left && BackupUI.right);
}

document.addEventListener('input', (ev) => {
  if (ev.target.id === 'linkSearch') {
    clearTimeout(window.__lt);
    const v = ev.target.value;
    window.__lt = setTimeout(async () => {
      LinkUI.search = v;
      await navigate('links');
      const el = document.getElementById('linkSearch');
      if (el) { el.focus(); el.setSelectionRange(v.length, v.length); }
    }, 350);
    return;
  }
  if (ev.target.id === 'portSearch') {
    clearTimeout(window.__pt);
    const v = ev.target.value;
    window.__pt = setTimeout(() => {
      syncFormToState(); PortsUI.filter = v; rerenderSection();
      const el = document.getElementById('portSearch');
      if (el) { el.focus(); el.setSelectionRange(v.length, v.length); }
    }, 260);
  }
});

/** انتخاب پورت بدون بازسازی کامل صفحه تا مقادیر در حال ویرایش از دست نرود. */
function togglePort(name, forced) {
  if (forced === undefined) {
    if (PortsUI.selected.has(name)) PortsUI.selected.delete(name);
    else PortsUI.selected.add(name);
  } else if (forced) PortsUI.selected.add(name);
  else PortsUI.selected.delete(name);

  const on = PortsUI.selected.has(name);
  const sel = CSS.escape(name);
  const chip = document.querySelector(`.port-chip[data-port="${sel}"]`);
  if (chip) chip.classList.toggle('sel', on);
  const chk = document.querySelector(`[data-port-chk="${sel}"]`);
  if (chk) {
    chk.checked = on;
    const row = chk.closest('tr');
    if (row) row.classList.toggle('sel', on);
  }
  updateBulkButton();
}

function updateBulkButton() {
  const count = PortsUI.selected.size;
  const btn = document.querySelector('[data-act="ports-bulk"]');
  if (btn) {
    btn.disabled = count === 0;
    btn.textContent = `✎ ویرایش گروهی (${fa(count)})`;
  }
  const sub = document.getElementById('pageSub');
  if (sub && State.view === 'sec:interfaces') {
    const total = (pathGet(State.intent, 'interfaces.list', []) || []).length;
    sub.textContent = `${fa(total)} پورت تعریف شده — ${fa(count)} مورد انتخاب‌شده`;
  }
}

/* ============================ عملیات ============================ */
async function handleAction(action, el, ev) {
  switch (action) {
    /* ---------- ویزارد ---------- */
    case 'wiz-next':
      syncFormToState();
      if (State.wizardStep > 1) await autoSaveWizardStep();
      State.wizardStep = Math.min(State.wizardStep + 1, WIZARD_STEPS.length - 1);
      if (WIZARD_STEPS[State.wizardStep].key === 'review') State.lastGenerate = null;
      rerenderSection();
      break;
    case 'wiz-prev':
      syncFormToState();
      State.wizardStep = Math.max(0, State.wizardStep - 1);
      rerenderSection();
      break;
    case 'wiz-save':
      await autoSaveWizardStep(); toast('این مرحله ذخیره شد.', 'ok'); break;
    case 'wiz-pull': await pullConfig(); break;
    case 'wiz-import': openImportModal(); break;
    case 'wiz-continue':
      await loadIntent(); State.wizardStep = 1; rerenderSection(); break;
    case 'wiz-fresh': await resetIntent(); break;
    case 'wiz-generate': await generateConfig(); break;

    /* ---------- بخش‌ها ---------- */
    case 'save-section':
      await saveSection(el.getAttribute('data-keys').split(',')); break;
    case 'preview-section':
      await previewSection(el.getAttribute('data-section')); break;
    case 'vlan-template': insertVlanTemplate(); break;
    case 'ports-generate': openPortsGenerate(); break;
    case 'ports-bulk': openBulkEdit(); break;
    case 'ports-select-all': {
      syncFormToState();
      (pathGet(State.intent, 'interfaces.list', []) || []).forEach((p) => {
        if (PortsUI.roleFilter && p.role !== PortsUI.roleFilter) return;
        if (PortsUI.filter && !(p.name + ' ' + (p.description || '')).toLowerCase()
          .includes(PortsUI.filter.toLowerCase())) return;
        PortsUI.selected.add(p.name);
      });
      rerenderSection(); break;
    }
    case 'ports-select-none':
      syncFormToState(); PortsUI.selected.clear(); rerenderSection(); break;

    /* ---------- دستگاه ---------- */
    case 'device-new': openDeviceModal(); break;
    case 'device-edit':
      openDeviceModal(State.devices.find((d) => d.id === Number(el.getAttribute('data-id')))); break;
    case 'device-open':
      await selectDevice(Number(el.getAttribute('data-id'))); await navigate('wizard'); break;
    case 'device-test': await testDevice(Number(el.getAttribute('data-id'))); break;
    case 'device-del': {
      const id = Number(el.getAttribute('data-id'));
      const d = State.devices.find((x) => x.id === id);
      confirmBox('حذف دستگاه', `دستگاه «${esc(d.name)}» به‌همراه تمام نسخه‌های پیکربندی،
        اسکن‌ها و تاریخچه تغییرات آن برای همیشه حذف می‌شود. این عمل بازگشت‌پذیر نیست.`,
        async () => {
          const r = await apiTry(`/api/devices/${id}`, { method: 'DELETE' }, 'در حال حذف…');
          if (r) {
            toast('دستگاه حذف شد.', 'ok');
            if (State.deviceId === id) { State.deviceId = null; State.intent = null; }
            await loadDevices(); await navigate('devices');
          }
        }, true, 'حذف قطعی');
      break;
    }

    /* ---------- پشتیبان‌گیری و بازگردانی ---------- */
    case 'backup-now': await backupNow(); break;
    case 'backup-export':
      window.open(`/api/devices/${State.deviceId}/backup/export`, '_blank'); break;
    case 'backup-export-all':
      window.open('/api/backup/export-all', '_blank'); break;
    case 'backup-import': openBundleImport(); break;
    case 'backup-run-all': await runBackupAll(); break;
    case 'sched-save': await saveSchedule(); break;
    case 'snap-restore': await openRestore(Number(el.getAttribute('data-id'))); break;
    case 'snap-convert': await convertSnapshot(Number(el.getAttribute('data-id'))); break;
    case 'snap-pin': {
      const id = Number(el.getAttribute('data-id'));
      const pinned = el.getAttribute('data-pinned') === '1';
      const r = await apiTry(`/api/snapshots/${id}/pin`,
        { method: 'POST', body: { pinned: !pinned } }, 'در حال ذخیره…');
      if (r) { toast(r.pinned ? 'نسخه سنجاق شد.' : 'سنجاق برداشته شد.', 'ok'); await navigate('snapshots'); }
      break;
    }
    case 'snap-compare': await compareSnapshots(); break;
    case 'cmp-close': BackupUI.compare = null; await navigate('snapshots'); break;

    /* ---------- نسخه‌ها ---------- */
    case 'snap-view': await viewSnapshot(Number(el.getAttribute('data-id'))); break;
    case 'snap-load': {
      const id = Number(el.getAttribute('data-id'));
      confirmBox('بارگذاری نسخه', 'پیکربندی در حال ویرایش با محتوای این نسخه جایگزین می‌شود.',
        async () => {
          const r = await apiTry(`/api/snapshots/${id}/load`, { method: 'POST' }, 'در حال بارگذاری…');
          if (r) { State.intent = r.intent; toast('نسخه بارگذاری شد.', 'ok'); await navigate(State.view); }
        });
      break;
    }
    case 'snap-dl':
      window.open(`/api/snapshots/${el.getAttribute('data-id')}/download`, '_blank'); break;
    case 'snap-del': {
      const id = Number(el.getAttribute('data-id'));
      confirmBox('حذف نسخه', 'این نسخه پیکربندی برای همیشه حذف می‌شود.', async () => {
        const r = await apiTry(`/api/snapshots/${id}`, { method: 'DELETE' }, 'در حال حذف…');
        if (r) { toast('نسخه حذف شد.', 'ok'); await navigate(State.view); }
      }, true, 'حذف');
      break;
    }

    /* ---------- اسکن ---------- */
    case 'scan-run': await runScan(el.getAttribute('data-source')); break;
    case 'scan-open': {
      const r = await apiTry(`/api/scans/${el.getAttribute('data-id')}`, {}, 'در حال بارگذاری…');
      if (r) {
        State.scan = { score: r.score, grade: r.grade, counts: r.counts,
          findings: r.findings, total: r.findings.length };
        await navigate('scan');
      }
      break;
    }
    case 'remediation': await buildRemediation(); break;

    /* ---------- تولید و اعمال ---------- */
    case 'copy-config':
      copyText((State.lastGenerate && State.lastGenerate.config) || ''); break;
    case 'copy-delta':
      copyText(((State.lastGenerate && State.lastGenerate.delta) || []).join('\n')); break;
    case 'download-config': {
      const name = pathGet(State.intent, 'system.hostname', 'switch');
      download(`${name}.cfg`, (State.lastGenerate && State.lastGenerate.config) || '');
      break;
    }
    case 'apply-config': await applyConfig(); break;
    case 'dry-run': await dryRun(); break;

    /* ---------- گزارش ---------- */
    case 'report-open': {
      if (!State.deviceId) { toast('ابتدا دستگاه را انتخاب کنید.', 'warn'); break; }
      const src = (document.getElementById('reportSource') || {}).value || 'device';
      window.open(`/api/devices/${State.deviceId}/report/${el.getAttribute('data-kind')}?source=${src}`, '_blank');
      break;
    }
    case 'report-csv': {
      const src = (document.getElementById('reportSource') || {}).value || 'device';
      window.open(`/api/devices/${State.deviceId}/report/${el.getAttribute('data-kind')}?format=csv&source=${src}`, '_blank');
      break;
    }
    case 'report-xlsx': {
      if (!State.deviceId) { toast('ابتدا دستگاه را انتخاب کنید.', 'warn'); break; }
      const src = (document.getElementById('reportSource') || {}).value || 'device';
      window.open(`/api/devices/${State.deviceId}/report/${el.getAttribute('data-kind')}?format=xlsx&source=${src}`, '_blank');
      break;
    }
    case 'fleet-xlsx':
      window.open(`/api/reports/${el.getAttribute('data-kind')}/xlsx`, '_blank');
      break;
    case 'print-page':
      window.print();
      break;

    /* ---------- زنده ---------- */
    case 'live-refresh':
      State.live = null; State.liveDeviceId = null;
      await navigate('live'); break;

    /* ---------- هشدارها ---------- */
    case 'goto-alerts': await navigate('alerts'); break;
    case 'alert-ack': {
      const r = await apiTry(`/api/alerts/${el.getAttribute('data-id')}/acknowledge`,
        { method: 'POST' }, null);
      if (r) { toast('هشدار تأیید شد.', 'ok'); await navigate('alerts'); await refreshAlertsBadge(); }
      break;
    }
    case 'alert-resolve': {
      const r = await apiTry(`/api/alerts/${el.getAttribute('data-id')}/resolve`,
        { method: 'POST' }, null);
      if (r) { toast('هشدار برطرف‌شده ثبت شد.', 'ok'); await navigate('alerts'); await refreshAlertsBadge(); }
      break;
    }
    case 'alert-eval-now': {
      const r = await apiTry('/api/alerts/evaluate-now', { method: 'POST' }, 'در حال ارزیابی…');
      if (r) {
        toast(`${fa(r.fired)} هشدار جدید، ${fa(r.resolved)} مورد برطرف‌شده.`, 'ok');
        await navigate('alerts'); await refreshAlertsBadge();
      }
      break;
    }
    case 'alert-rule-save-params': {
      const key = el.getAttribute('data-key');
      const inputs = document.querySelectorAll(`[data-rule-param="${CSS.escape(key)}"]`);
      const params = {};
      inputs.forEach((i) => {
        params[i.getAttribute('data-param')] =
          i.getAttribute('data-param-type') === 'bool' ? i.checked : Number(i.value);
      });
      const r = await apiTry(`/api/alert-rules/${encodeURIComponent(key)}`,
        { method: 'PUT', body: { params } }, 'در حال ذخیره…');
      if (r) { toast('تنظیمات قاعده ذخیره شد.', 'ok'); await navigate('settings'); }
      break;
    }

    /* ---------- نقشه توپولوژی و پیکربندی طلایی ---------- */
    case 'topology-refresh': await navigate('topology'); break;
    case 'golden-set': {
      const sel = document.getElementById('goldenDeviceSelect');
      const device_id = sel && sel.value ? Number(sel.value) : null;
      const r = await apiTry('/api/golden', { method: 'PUT', body: { device_id } },
        'در حال ذخیره…');
      if (r) {
        toast(device_id ? 'دستگاه طلایی تنظیم شد.' : 'دستگاه طلایی حذف شد.', 'ok');
        await navigate('golden');
      }
      break;
    }
    case 'golden-report-refresh': await navigate('golden'); break;
    case 'telemetry-run-now': {
      const r = await apiTry('/api/telemetry/run-now', { method: 'POST' },
        'در حال پایش گروهی…');
      if (r) { toast(r.summary, 'ok'); await navigate(State.view); }
      break;
    }
    case 'telemetry-sched-save': await saveTelemetrySchedule(); break;

    /* ---------- نقش دستگاه، لینک، تاریخچه ---------- */
    case 'role-new': openRoleModal(); break;
    case 'role-edit':
      openRoleModal((State.portRoles || []).find(
        (r) => r.key === el.getAttribute('data-key'))); break;
    case 'role-del': {
      const key = el.getAttribute('data-key');
      const role = (State.portRoles || []).find((r) => r.key === key) || {};
      confirmBox('حذف نقش دستگاه',
        `نقش «${esc(role.title || key)}» حذف می‌شود و از ${fa(role.usage || 0)} پورت برداشته خواهد شد.`,
        async () => {
          const r = await apiTry(`/api/port-roles/${encodeURIComponent(key)}`,
            { method: 'DELETE' }, 'در حال حذف…');
          if (r) {
            toast(`نقش حذف شد؛ ارجاع در ${fa(r.cleaned_devices)} دستگاه پاک شد.`, 'ok');
            await loadPortRoles(); await navigate('settings');
          }
        }, true, 'حذف');
      break;
    }
    case 'telemetry-collect': await collectTelemetry(); break;
    case 'telemetry-export':
      window.open(`/api/devices/${State.deviceId}/telemetry/export`, '_blank'); break;
    case 'login-export': await exportLoginHistory(); break;
    case 'link-filter': {
      LinkUI.iface = el.getAttribute('data-iface') || '';
      LinkUI.tab = LinkUI.iface ? 'events' : LinkUI.tab;
      await navigate('links'); break;
    }
    case 'hist-view': await viewHistoryEntry(Number(el.getAttribute('data-id'))); break;
    case 'hist-revert': {
      const id = Number(el.getAttribute('data-id'));
      confirmBox('بازگرداندن ویرایش',
        'پیکربندی در حال ویرایش به وضعیت ثبت‌شده در این رکورد برمی‌گردد. این کار چیزی روی دستگاه اعمال نمی‌کند.',
        async () => {
          const r = await apiTry(`/api/history/${id}/revert`, { method: 'POST' },
            'در حال بازگرداندن…');
          if (r) { State.intent = r.intent; toast('پیکربندی بازگردانده شد.', 'ok'); await navigate('history'); }
        });
      break;
    }
    case 'dhcp-exclude-none': {
      syncFormToState();
      pathSet(State.intent, 'dhcp.excluded_ports', []);
      markDirty(); rerenderSection(); break;
    }
    case 'dhcp-exclude-by-role': openDhcpExcludeByRole(); break;

    /* ---------- کاربران و تنظیمات ---------- */
    case 'user-new': openUserModal(); break;
    case 'user-edit': {
      const id = Number(el.getAttribute('data-id'));
      const user = (State.users || []).find((x) => x.id === id);
      if (user) openUserModal(user);
      else toast('اطلاعات کاربر برای ویرایش در دسترس نیست.', 'err');
      break;
    }
    case 'user-del': {
      const id = Number(el.getAttribute('data-id'));
      confirmBox('حذف کاربر', 'این کاربر و تمام نشست‌های فعالش حذف می‌شود.', async () => {
        const r = await apiTry(`/api/users/${id}`, { method: 'DELETE' }, 'در حال حذف…');
        if (r) { toast('کاربر حذف شد.', 'ok'); await navigate('users'); }
      }, true, 'حذف');
      break;
    }
    case 'settings-save': await saveSettings(); break;
    case 'change-password': await changePassword(); break;
    default: break;
  }
}

/* ============================ پیاده‌سازی عملیات ============================ */
async function autoSaveWizardStep() {
  if (!canEdit() || !State.deviceId || !State.intent) return;
  const keys = ['system', 'management', 'vlans', 'interfaces', 'dhcp', 'stp',
    'security', 'aaa', 'zero_trust', 'monitoring', 'routing', 'qos', 'meta'];
  const patch = {};
  keys.forEach((k) => { if (State.intent[k] !== undefined) patch[k] = State.intent[k]; });
  await saveIntent(patch, true);
}

async function applyPackage(pkgId) {
  if (!requireEdit()) return;
  if (!State.deviceId) { toast('ابتدا دستگاه را انتخاب کنید.', 'warn'); return; }
  syncFormToState();
  const res = await apiTry(`/api/devices/${State.deviceId}/intent/package`,
    { method: 'POST', body: { package: pkgId } }, 'در حال اعمال بسته…');
  if (res) {
    State.intent = res.intent;
    toast(`بسته «${res.package}» اعمال شد.`, 'ok');
    rerenderSection();
  }
}

async function pullConfig() {
  if (!requireEdit()) return;
  const dev = State.devices.find((d) => d.id === State.deviceId);
  if (!dev) { toast('ابتدا دستگاه را انتخاب کنید.', 'warn'); return; }
  if (!dev.host) { toast('برای این دستگاه آدرسی ثبت نشده است.', 'warn'); return; }
  const res = await apiTry(`/api/devices/${State.deviceId}/pull`, { method: 'POST' },
    'در حال اتصال و دریافت پیکربندی…');
  if (!res) return;
  State.intent = res.intent;
  State.scan = res.scan;
  toast(`${fa(res.lines)} خط پیکربندی دریافت و تحلیل شد. امتیاز امنیتی: ${fa(res.scan.score)}`,
    'ok', 'بازخوانی موفق');
  State.wizardStep = 1;
  await loadSnapshots();
  await navigate('wizard');
}

function openImportModal() {
  openModal('بارگذاری پیکربندی', `
    <div class="alert info"><span class="ic">📄</span><div>
      خروجی دستور <code class="mono">show running-config</code> را اینجا بچسبانید یا فایل آن را انتخاب کنید.
      پیکربندی تحلیل و تمام فرم‌ها به‌صورت خودکار پر می‌شود.</div></div>
    <div class="field"><label>برچسب (اختیاری)</label>
      <input type="text" id="impLabel" placeholder="پیکربندی سوئیچ طبقه ۳"></div>
    <div class="field"><label>انتخاب فایل</label>
      <input type="file" id="impFile" accept=".txt,.cfg,.conf,.log"></div>
    <div class="field"><label>یا متن پیکربندی</label>
      <textarea id="impText" rows="12" class="mono" dir="ltr"
        placeholder="hostname SW-01&#10;!&#10;interface GigabitEthernet1/0/1&#10; ..."></textarea></div>`,
    [{ text: 'تحلیل و بارگذاری', cls: 'primary', onClick: doImport },
     { text: 'انصراف', cls: 'ghost' }], true);
}

async function doImport() {
  if (!State.deviceId) { toast('ابتدا دستگاه را انتخاب کنید.', 'warn'); return; }
  const label = document.getElementById('impLabel').value;
  const file = document.getElementById('impFile').files[0];
  const text = document.getElementById('impText').value;
  let res = null;
  if (file) {
    const fd = new FormData();
    fd.append('file', file);
    busy(true, 'در حال بارگذاری فایل…');
    try {
      res = await api(`/api/devices/${State.deviceId}/upload`, { method: 'POST', body: fd });
    } catch (err) { toast(err.message, 'err'); } finally { busy(false); }
  } else if (text.trim().length > 20) {
    res = await apiTry(`/api/devices/${State.deviceId}/import`,
      { method: 'POST', body: { config: text, label } }, 'در حال تحلیل پیکربندی…');
  } else {
    toast('فایل یا متن پیکربندی را وارد کنید.', 'warn'); return;
  }
  if (res) {
    closeModal();
    State.intent = res.intent;
    State.scan = res.scan;
    if (res.scan && res.scan.supported === false) {
      toast('پیکربندی ذخیره شد؛ اسکن Cisco برای این پلتفرم معتبر نیست و امتیازی ساخته نشد.',
        'warn', 'بارگذاری موفق · بدون اسکن امنیتی');
    } else {
      toast(`پیکربندی تحلیل شد — امتیاز امنیتی: ${fa(res.scan.score)} (${res.scan.grade})`,
        'ok', 'بارگذاری موفق');
    }
    State.wizardStep = 1;
    await loadSnapshots();
    await navigate('wizard');
  }
}

async function resetIntent() {
  if (!requireEdit()) return;
  confirmBox('شروع از صفر', `تمام مقادیر پیکربندی در حال ویرایش به پیش‌فرض‌های امن بازنشانی می‌شود.
    نسخه‌های ذخیره‌شده دستگاه دست‌نخورده باقی می‌مانند.`, async () => {
    const res = await apiTry(`/api/devices/${State.deviceId}/intent/reset`,
      { method: 'POST' }, 'در حال بازنشانی…');
    if (res) {
      State.intent = res.intent; State.wizardStep = 1;
      toast('پیکربندی بازنشانی شد.', 'ok');
      rerenderSection();
    }
  }, true, 'بازنشانی');
}

async function generateConfig() {
  if (!State.deviceId) { toast('ابتدا دستگاه را انتخاب کنید.', 'warn'); return; }
  syncFormToState();
  await autoSaveWizardStep();
  const res = await apiTry(`/api/devices/${State.deviceId}/generate`,
    { method: 'POST', body: {} }, 'در حال تولید پیکربندی…');
  if (res) {
    State.lastGenerate = res;
    rerenderSection();
    if (res.errors && res.errors.length) toast(`${fa(res.errors.length)} خطا یافت شد.`, 'err');
    else toast('پیکربندی تولید شد.', 'ok');
  }
}

async function previewSection(sectionKey) {
  syncFormToState();
  const res = await apiTry(`/api/devices/${State.deviceId}/generate`,
    { method: 'POST', body: { sections: [sectionKey], intent: State.intent } },
    'در حال تولید…');
  if (!res) return;
  const sec = (res.sections || [])[0];
  const text = sec ? sec.text : '';
  const hasCommands = text.split('\n').some((l) => l.trim() && !l.trim().startsWith('!'));
  openModal(sec ? sec.title : 'پیش‌نمایش',
    `${res.errors && res.errors.length ? `<div class="alert danger"><span class="ic">⛔</span><div>
      ${res.errors.map((e) => esc(e.field + ': ' + e.message)).join('<br>')}</div></div>` : ''}
     ${res.warnings && res.warnings.length ? `<div class="alert warn"><span class="ic">⚠️</span>
      <div>${res.warnings.map((w) => esc(w)).join('<br>')}</div></div>` : ''}
     ${hasCommands
      ? `<div class="code">${highlight(text)}</div>`
      : `<div class="alert info"><span class="ic">ℹ️</span><div>
          این بخش در حال حاضر هیچ دستوری تولید نمی‌کند — یعنی یا غیرفعال است یا
          هنوز مقداری برایش تعریف نشده. پس از تکمیل تنظیمات، دوباره پیش‌نمایش بگیرید.
         </div></div>
         ${text ? `<div class="code">${highlight(text)}</div>` : ''}`}`,
    [{ text: '📋 کپی', cls: 'primary', onClick: () => copyText(text) },
     { text: 'بستن', cls: 'ghost' }], true);
}

async function applyConfig() {
  if (!requireEdit()) return;
  const dev = State.devices.find((d) => d.id === State.deviceId);
  if (!dev || !dev.host) { toast('برای اعمال، آدرس دستگاه لازم است.', 'warn'); return; }
  syncFormToState();

  const modeEl = document.getElementById('applyMode');
  const safetyEl = document.getElementById('applySafety');
  const saveEl = document.getElementById('applySave');
  const mode = modeEl ? modeEl.value : 'delta';
  const safety = safetyEl ? Number(safetyEl.value) : 5;
  const save = saveEl ? saveEl.checked : true;
  const count = ((State.lastGenerate && State.lastGenerate.delta) || []).length;

  openModal('تأیید اعمال پیکربندی روی دستگاه', `
    <div class="alert danger"><span class="ic">⚠️</span><div>
      این عملیات پیکربندی را روی سوئیچ <b>${esc(dev.name)}</b> (${esc(dev.host)}) اعمال می‌کند
      و ممکن است ارتباط شبکه را موقتاً مختل کند.</div></div>
    <div class="list-item"><div><div class="ttl">حالت اعمال</div>
      <div class="sub">${mode === 'delta' ? 'فقط تفاوت‌ها' : 'پیکربندی کامل'}</div></div></div>
    <div class="list-item"><div><div class="ttl">تعداد دستور</div>
      <div class="sub">${mode === 'delta' ? fa(count) + ' دستور' : 'کل پیکربندی'}</div></div></div>
    <div class="list-item"><div><div class="ttl">شبکه ایمن بازگشت</div>
      <div class="sub">${safety ? `reload in ${fa(safety)} دقیقه — در صورت قطع ارتباط، دستگاه به پیکربندی قبلی بازمی‌گردد`
      : 'غیرفعال'}</div></div></div>
    <div class="list-item"><div><div class="ttl">ذخیره در startup-config</div>
      <div class="sub">${save ? 'بله' : 'خیر'}</div></div></div>
    <div class="field mt"><label>برای تأیید، عبارت <b class="mono">APPLY</b> را بنویسید</label>
      <input type="text" id="applyConfirm" class="mono" placeholder="APPLY"></div>`,
    [{
      text: '🚀 اعمال نهایی', cls: 'danger', onClick: async () => {
        if (document.getElementById('applyConfirm').value.trim().toUpperCase() !== 'APPLY') {
          toast('عبارت تأیید نادرست است.', 'warn'); return;
        }
        closeModal();
        const res = await apiTry(`/api/devices/${State.deviceId}/apply`, {
          method: 'POST',
          body: { confirm: true, mode, save, safety_reload: safety },
        }, 'در حال اعمال روی دستگاه — قطع نکنید…');
        if (!res) return;
        if (res.applied === 0) { toast(res.message || 'تفاوتی یافت نشد.', 'info'); return; }
        if (res.errors && res.errors.length) {
          openModal('اعمال با خطا همراه بود', `<div class="alert danger"><span class="ic">⛔</span>
            <div>دستگاه برخی دستورها را نپذیرفت:</div></div>
            <div class="code">${highlight(res.errors.join('\n'))}</div>`,
            [{ text: 'بستن', cls: 'ghost' }], true);
          toast(`${fa(res.applied)} دستور ارسال شد اما خطا رخ داد.`, 'err');
        } else {
          toast(`${fa(res.applied)} دستور با موفقیت اعمال شد.`, 'ok', 'اعمال موفق');
        }
        if (res.scan) State.scan = res.scan;
        await loadSnapshots();
      }
    },
    { text: 'انصراف', cls: 'ghost' }]);
}

async function dryRun() {
  syncFormToState();
  const res = await apiTry(`/api/devices/${State.deviceId}/dry-run`,
    { method: 'POST', body: {} }, 'در حال شبیه‌سازی…');
  if (!res) return;
  openModal('نتیجه شبیه‌سازی', `
    <div class="alert ok"><span class="ic">🧪</span><div>
      هیچ تغییری روی دستگاه اعمال نشد. ${fa(res.commands.length)} دستور در حالت واقعی ارسال می‌شد.</div></div>
    ${res.warnings.length ? `<div class="alert warn"><span class="ic">⚠️</span>
      <div>${res.warnings.map((w) => esc(w)).join('<br>')}</div></div>` : ''}
    <div class="code">${highlight(res.commands.join('\n') || '— بدون تغییر —')}</div>`,
    [{ text: '📋 کپی', cls: 'primary', onClick: () => copyText(res.commands.join('\n')) },
     { text: 'بستن', cls: 'ghost' }], true);
}

async function runScan(source) {
  if (!State.deviceId) { toast('ابتدا دستگاه را انتخاب کنید.', 'warn'); return; }
  const selected = State.devices.find((item) => item.id === State.deviceId) || {};
  if (selected.device_type === 'huawei_vrp') {
    toast('قواعد اسکن فعلی Cisco IOS برای Huawei VRP معتبر نیستند؛ امتیازی نمایش داده نمی‌شود.',
      'warn', 'اسکن Huawei در دسترس نیست');
    return;
  }
  const res = await apiTry(`/api/devices/${State.deviceId}/scan`,
    { method: 'POST', body: { source } },
    source === 'live' ? 'در حال اتصال و اسکن دستگاه…' : 'در حال اسکن…');
  if (!res) return;
  State.scan = res;
  const kind = res.counts.critical ? 'err' : res.counts.high ? 'warn' : 'ok';
  toast(`امتیاز ${fa(res.score)} (${res.grade}) — ${fa(res.total)} یافته`, kind, 'اسکن کامل شد');
  await navigate('scan');
}

async function buildRemediation() {
  const list = await apiTry(`/api/devices/${State.deviceId}/scans`, {}, null);
  if (!list || !list.items.length) { toast('ابتدا یک اسکن اجرا کنید.', 'warn'); return; }
  const res = await apiTry(`/api/scans/${list.items[0].id}/remediation`,
    { method: 'POST', body: {} }, 'در حال ساخت اسکریپت…');
  if (!res) return;
  openModal('اسکریپت اصلاح یافته‌ها', `
    <div class="alert warn"><span class="ic">⚠️</span><div>
      این دستورها را پیش از اجرا بازبینی کنید؛ برخی موارد (مانند حذف community یا تغییر
      ACL مدیریتی) می‌توانند دسترسی فعلی شما را قطع کنند.</div></div>
    <div class="code">${highlight(res.text)}</div>`,
    [{ text: '📋 کپی', cls: 'primary', onClick: () => copyText(res.text) },
     { text: '⬇ دانلود', onClick: () => download('remediation.cfg', res.text) },
     { text: 'بستن', cls: 'ghost' }], true);
}

async function viewSnapshot(id) {
  const res = await apiTry(`/api/snapshots/${id}`, {}, 'در حال بارگذاری…');
  if (!res) return;
  const integ = res.integrity || {};
  const badge = integ.status === 'valid'
    ? `<div class="alert ok"><span class="ic">✅</span><div>
        اثرانگشت SHA-256 تأیید شد — محتوای این نسخه دست‌نخورده است.<br>
        <span class="mono fs-s">${esc(res.checksum || '')}</span></div></div>`
    : integ.status === 'mismatch'
      ? `<div class="alert danger"><span class="ic">⛔</span><div>${esc(integ.message)}</div></div>`
      : `<div class="alert info"><span class="ic">ℹ️</span><div>${esc(integ.message || '')}</div></div>`;
  openModal(`${res.kind_fa || ''} — ${res.label || '#' + id} — ${dateFa(res.created_at)}`,
    badge + `<div class="code">${highlight(res.raw_config)}</div>`,
    [{ text: '📋 کپی', cls: 'primary', onClick: () => copyText(res.raw_config) },
     { text: '⬇ دانلود', onClick: () => download(`config-${id}.cfg`, res.raw_config) },
     { text: '↩ بازگردانی روی دستگاه', cls: 'ok', onClick: () => { closeModal(); openRestore(id); } },
     { text: 'بستن', cls: 'ghost' }], true);
}

async function convertSnapshot(id) {
  const snapshot = (State.snapshots || []).find((item) => item.id === id);
  if (!snapshot || !['cisco', 'huawei'].includes(snapshot.source_vendor)) {
    toast('فروشندهٔ فایل پشتیبان با اطمینان تشخیص داده نشد.', 'warn');
    return;
  }
  const targetType = snapshot.source_vendor === 'huawei' ? 'cisco_ios' : 'huawei_vrp';
  const preview = await apiTry(`/api/snapshots/${id}/convert`, {
    method: 'POST', body: { target_device_type: targetType, interface_map: {} },
  }, 'در حال تحلیل و ساخت پیش‌نمایش تبدیل…');
  if (preview) renderConversionPreview(id, targetType, preview, '{}');
}

function renderConversionPreview(id, targetType, result, mapText = '{}') {
  const target = targetType === 'huawei_vrp'
    ? 'Huawei VRP · S5735/S5736' : 'Cisco IOS/IOS-XE';
  const missing = (result.interfaces || []).filter((item) => !item.mapped);
  const lossRows = (result.losses || []).slice(0, 100).map((item) => `
    <li>${item.line ? `خط ${fa(item.line)} · ` : ''}<code>${esc(item.context || '')}</code>
      ${item.command ? `<span class="mono">${esc(item.command)}</span> — ` : ''}${esc(item.reason || '')}</li>`).join('');
  const body = `
    <div class="alert danger"><span class="ic">⚠️</span><div>
      این فقط <b>پیش‌نمایش تبدیل</b> است؛ سامانه آن را روی هیچ دستگاهی اعمال نمی‌کند.
      پیکربندی خام Cisco و Huawei قابل بازپخش مستقیم روی فروشنده دیگر نیست.</div></div>
    <div class="alert info"><span class="ic">ℹ️</span><div>
      مبدأ: <b>${esc(result.source_vendor || 'نامشخص')}</b> · مقصد: <b>${esc(target)}</b>
      ${result.source_model ? ` · مدل مبدأ: ${esc(result.source_model)}` : ''}
      ${result.source_version ? ` · نسخه مبدأ: ${esc(result.source_version)}` : ''}
      ${targetType === 'huawei_vrp' ? ` · نسخه VRP مقصد: ${esc(result.target_version || 'نامشخص')}` : ''}
    </div></div>
    ${(result.warnings || []).length ? `<div class="alert warn"><span class="ic">📌</span><div>
      ${(result.warnings || []).map((item) => '• ' + esc(item)).join('<br>')}</div></div>` : ''}
    ${(result.errors || []).length ? `<div class="alert danger"><span class="ic">⛔</span><div>
      ${(result.errors || []).map((item) => '• ' + esc(item)).join('<br>')}</div></div>` : ''}
    <div class="grid g3 mb">
      <div class="list-item"><div><div class="ttl">${fa((result.interfaces || []).length)}</div>
        <div class="sub">پورت‌های فیزیکی مبدأ</div></div></div>
      <div class="list-item"><div><div class="ttl">${fa(result.mapped_interfaces || 0)}</div>
        <div class="sub">پورت‌های دارای نگاشت</div></div></div>
      <div class="list-item"><div><div class="ttl">${fa(result.loss_count || 0)}</div>
        <div class="sub">ویژگی/دستور منتقل‌نشده</div></div></div>
    </div>
    ${(result.interfaces || []).length ? `<div class="field">
      <label>نگاشت دستی پورت‌ها (JSON؛ نام مبدأ به نام دقیق پورت مقصد)</label>
      <textarea id="convertInterfaceMap" rows="4" class="mono" spellcheck="false">${esc(mapText)}</textarea>
      <div class="help">شماره‌گذاری پورت‌ها بین Cisco و Huawei یکسان فرض نمی‌شود.
        ${missing.length ? `پورت‌های نیازمند نگاشت: ${missing.map((i) => esc(i.source)).join('، ')}`
      : 'برای تغییر نگاشت می‌توانید JSON را ویرایش کنید.'}
        نمونه: {"GigabitEthernet1/0/1":"GigabitEthernet0/0/1"}</div></div>` : ''}
    ${targetType === 'huawei_vrp' ? `<div class="field">
      <label>نسخه دقیق VRP مقصد (اختیاری، برای هشدارهای نسخه‌ای)</label>
      <input id="convertTargetVersion" value="${attr(result.target_version || '')}"
        placeholder="پس از اجرای دستور display version وارد کنید"></div>` : ''}
    ${lossRows ? `<details class="card mt"><summary><b>جزئیات موارد منتقل‌نشده</b></summary>
      <ol class="mt">${lossRows}</ol>
      ${(result.loss_count || 0) > 100 ? `<div class="help">۱۰۰ مورد اول از ${fa(result.loss_count)} مورد نمایش داده شده است.</div>` : ''}
    </details>` : ''}
    <div class="sec-divider">خروجی تبدیل‌شده — فقط subset پشتیبانی‌شده</div>
    <div class="code">${highlight(result.config || '')}</div>
    <div class="alert warn mt"><span class="ic">🧪</span><div>
      حتی اگر loss صفر باشد، خروجی باید با نسخه و مدل دقیق مقصد در آزمایشگاه بررسی شود.
      <b>قابلیت اعمال خودکار خاموش است.</b></div></div>`;
  openModal(`پیش‌نمایش تبدیل snapshot #${fa(id)} → ${target}`, body, [
    { text: '↻ پیش‌نمایش با نگاشت', cls: 'primary', onClick: async () => {
      let interfaceMap = {};
      const mapEl = document.getElementById('convertInterfaceMap');
      if (mapEl && mapEl.value.trim()) {
        try {
          interfaceMap = JSON.parse(mapEl.value);
          if (!interfaceMap || Array.isArray(interfaceMap) || typeof interfaceMap !== 'object') {
            throw new Error('ساختار باید یک شیء JSON باشد.');
          }
        } catch (err) {
          toast(`JSON نگاشت نامعتبر است: ${err.message}`, 'warn');
          return;
        }
      }
      const targetVersion = document.getElementById('convertTargetVersion')?.value || '';
      const next = await apiTry(`/api/snapshots/${id}/convert`, {
        method: 'POST', body: { target_device_type: targetType, interface_map: interfaceMap,
          target_version: targetVersion },
      }, 'در حال بازتولید پیش‌نمایش…');
      if (next) renderConversionPreview(id, targetType, next, JSON.stringify(interfaceMap, null, 2));
    } },
    { text: '📋 کپی خروجی', onClick: () => copyText(result.config || '') },
    { text: '⬇ دانلود خروجی', onClick: () => download(
      `converted-${targetType}-${id}.cfg`, result.config || '') },
    { text: 'بستن', cls: 'ghost' },
  ], true);
}

/* ---------- پشتیبان‌گیری ---------- */
async function backupNow() {
  if (!requireEdit()) return;
  openModal('پشتیبان‌گیری از دستگاه', `
    <div class="alert info"><span class="ic">💾</span><div>
      سامانه از طریق SSH به دستگاه وصل می‌شود و <code class="mono">running-config</code>
      و در صورت امکان <code class="mono">startup-config</code> را ذخیره می‌کند.
      برای هر نسخه یک اثرانگشت SHA-256 ثبت می‌شود.</div></div>
    <div class="field"><label>برچسب پشتیبان</label>
      <input type="text" id="bkLabel" placeholder="مثلاً: پیش از تغییرات VLAN"></div>
    <label class="switch"><input type="checkbox" id="bkStartup" checked>
      <span class="track"></span><span class="lbl">پشتیبان از startup-config هم گرفته شود</span></label>
    <div style="height:10px"></div>
    <label class="switch"><input type="checkbox" id="bkPinned">
      <span class="track"></span><span class="lbl">سنجاق شود
        <small>در پاک‌سازی خودکار حذف نخواهد شد</small></span></label>`,
    [{
      text: '💾 شروع پشتیبان‌گیری', cls: 'primary', onClick: async () => {
        const body = {
          label: document.getElementById('bkLabel').value,
          include_startup: document.getElementById('bkStartup').checked,
          pinned: document.getElementById('bkPinned').checked,
        };
        closeModal();
        const res = await apiTry(`/api/devices/${State.deviceId}/backup`,
          { method: 'POST', body }, 'در حال اتصال و پشتیبان‌گیری…');
        if (!res) return;
        const kinds = res.snapshots.map((s) =>
          `${s.kind === 'startup' ? 'startup' : 'running'} (${fa(s.lines)} خط)`).join(' و ');
        toast(`پشتیبان ذخیره شد: ${kinds}`, 'ok', 'پشتیبان‌گیری موفق');
        if (res.removed) toast(`${fa(res.removed)} نسخه قدیمی طبق سیاست نگه‌داری پاک شد.`, 'info');
        await navigate('snapshots');
      }
    }, { text: 'انصراف', cls: 'ghost' }]);
}

async function runBackupAll() {
  if (!requireEdit()) return;
  confirmBox('پشتیبان‌گیری از همه دستگاه‌ها',
    'سامانه به تمام دستگاه‌های دارای آدرس و اعتبارنامه وصل می‌شود و از هرکدام پشتیبان می‌گیرد. بسته به تعداد دستگاه‌ها ممکن است طول بکشد.',
    async () => {
      const res = await apiTry('/api/backup/run-now', { method: 'POST', body: {} },
        'در حال پشتیبان‌گیری از همه دستگاه‌ها…');
      if (!res) return;
      toast(res.summary, res.failed ? 'warn' : 'ok', 'پشتیبان‌گیری گروهی');
      if (res.details && res.details.length) {
        openModal('جزئیات پشتیبان‌گیری گروهی',
          `<div class="alert warn"><span class="ic">⚠️</span><div>${esc(res.summary)}</div></div>
           <div class="code">${esc(res.details.join('\n'))}</div>`,
          [{ text: 'بستن', cls: 'ghost' }], true);
      }
      await navigate('snapshots');
    });
}

async function saveSchedule() {
  if (!requireEdit()) return;
  const body = {
    auto_backup_enabled: document.getElementById('schedEnabled').checked,
    auto_backup_hours: Number(document.getElementById('schedHours').value),
    snapshot_retention: Number(document.getElementById('schedRetention').value),
  };
  const res = await apiTry('/api/settings', { method: 'PUT', body }, 'در حال ذخیره…');
  if (res) { toast('تنظیمات زمان‌بند ذخیره شد.', 'ok'); await navigate('snapshots'); }
}

async function saveTelemetrySchedule() {
  if (State.user.role !== 'admin') return;
  const body = {
    telemetry_auto_enabled: document.getElementById('telSchedEnabled').checked,
    telemetry_auto_interval_minutes: Number(document.getElementById('telSchedInterval').value),
    link_history_days: Number(document.getElementById('telSchedRetention').value),
  };
  const res = await apiTry('/api/settings', { method: 'PUT', body }, 'در حال ذخیره…');
  if (res) { toast('تنظیمات پایش خودکار ذخیره شد.', 'ok'); await navigate('settings'); }
}

function openBundleImport() {
  if (!requireEdit()) return;
  openModal('درون‌ریزی بسته پشتیبان', `
    <div class="alert info"><span class="ic">📥</span><div>
      فایل ZIP تولیدشده توسط «برون‌بری بسته» را انتخاب کنید. نسخه‌های تکراری
      (بر اساس اثرانگشت) دوباره افزوده نمی‌شوند و نسخه‌های خراب رد می‌شوند.
      نسخه‌ها برای <b>دستگاه فعال فعلی</b> ثبت می‌شوند.</div></div>
    <div class="field"><label>فایل بسته (ZIP)</label>
      <input type="file" id="bundleFile" accept=".zip"></div>`,
    [{
      text: 'درون‌ریزی', cls: 'primary', onClick: async () => {
        const f = document.getElementById('bundleFile').files[0];
        if (!f) { toast('فایلی انتخاب نشده است.', 'warn'); return; }
        const fd = new FormData();
        fd.append('file', f);
        busy(true, 'در حال خواندن بسته…');
        try {
          const res = await api(`/api/devices/${State.deviceId}/backup/import`,
            { method: 'POST', body: fd });
          closeModal();
          toast(`${fa(res.imported)} نسخه افزوده شد · ${fa(res.skipped)} تکراری · `
            + `${fa(res.corrupted)} خراب`, res.corrupted ? 'warn' : 'ok', 'درون‌ریزی');
          await navigate('snapshots');
        } catch (err) { toast(err.message, 'err'); } finally { busy(false); }
      }
    }, { text: 'انصراف', cls: 'ghost' }]);
}

async function compareSnapshots() {
  const res = await apiTry(`/api/devices/${State.deviceId}/snapshots/compare`,
    { method: 'POST', body: { left: BackupUI.left, right: BackupUI.right } },
    'در حال مقایسه…');
  if (!res) return;
  BackupUI.compare = res;
  await navigate('snapshots');
}

/* ---------- بازگردانی ---------- */
async function openRestore(snapshotId) {
  if (!requireEdit()) return;
  const dev = State.devices.find((d) => d.id === State.deviceId) || {};
  if (!dev.host) { toast('برای بازگردانی، آدرس دستگاه لازم است.', 'warn'); return; }

  const pv = await apiTry(`/api/snapshots/${snapshotId}/restore/preview`,
    { method: 'POST', body: {} }, 'در حال تحلیل نسخه…');
  if (!pv) return;

  const integ = pv.integrity || {};
  const changed = (pv.diff || []).filter((d) => d.type !== 'same');
  if (pv.can_restore !== true) {
    openModal(`پیش‌نمایش غیرقابل‌اعمال نسخه #${fa(snapshotId)}`, `
      <div class="alert danger"><span class="ic">🛑</span><div>
        ${esc(integ.message || 'بازگردانی خام برای این نسخه یا پلتفرم غیرفعال است.')}
        <br>هیچ فرمانی ارسال نخواهد شد.</div></div>
      ${(pv.warnings || []).length ? `<div class="alert warn"><span class="ic">⚠️</span><div>
        ${pv.warnings.map((w) => '• ' + esc(w)).join('<br>')}</div></div>` : ''}
      <div class="d mb">${fa((pv.commands || []).length)} فرمان نمایشی؛ فقط برای بازبینی. اعمال خودکار در دسترس نیست.</div>
      ${(pv.commands || []).length ? `<div class="code">${highlight((pv.commands || []).slice(0, 300).join('\n'))}</div>` : ''}`,
    [{ text: 'بستن', cls: 'ghost' }], true);
    return;
  }
  openModal(`بازگردانی نسخه #${fa(snapshotId)} روی ${dev.name}`, `
    ${integ.status === 'mismatch'
      ? `<div class="alert danger"><span class="ic">⛔</span><div>${esc(integ.message)}
         <br>بازگردانی این نسخه مجاز نیست.</div></div>`
      : `<div class="alert ok"><span class="ic">✅</span><div>${esc(integ.message || 'نسخه سالم است.')}</div></div>`}
    <div class="alert warn"><span class="ic">⚠️</span><div>
      پیش از بازگردانی، نسخه فعلی دستگاه به‌صورت خودکار و <b>سنجاق‌شده</b> ذخیره می‌شود
      تا در صورت نیاز بتوانید برگردید.</div></div>
    ${(pv.warnings || []).length ? `<div class="alert warn"><span class="ic">📌</span><div>
      ${pv.warnings.map((w) => '• ' + esc(w)).join('<br>')}</div></div>` : ''}
    <div class="grid g3 mb">
      <div class="list-item"><div><div class="ttl">${fa(pv.total)}</div>
        <div class="sub">دستور ارسالی</div></div></div>
      <div class="list-item"><div><div class="ttl">${fa((pv.interfaces || []).length)}</div>
        <div class="sub">اینترفیس متأثر</div></div></div>
      <div class="list-item"><div><div class="ttl">${fa(changed.length)}</div>
        <div class="sub">تفاوت با وضعیت فعلی</div></div></div>
    </div>
    <div class="grid g2">
      <div class="field"><label>حالت بازگردانی</label>
        <select id="rsMode">
          <option value="merge">ادغام — ارسال دستورهای پشتیبان (پیش‌فرض)</option>
          <option value="replace">جایگزینی کامل — configure replace (نیازمند SCP)</option>
        </select>
        <div class="help">در حالت «ادغام»، پیکربندی‌هایی که بعداً اضافه شده‌اند حذف
          نمی‌شوند. برای بازگشت دقیق به وضعیت پشتیبان، «جایگزینی کامل» را انتخاب کنید
          (روی سوئیچ باید <code class="mono">ip scp server enable</code> فعال باشد).</div></div>
      <div class="field"><label>شبکه ایمن بازگشت</label>
        <select id="rsSafety">
          <option value="5" selected>reload in 5 دقیقه</option>
          <option value="10">reload in 10 دقیقه</option>
          <option value="0">بدون بازگشت خودکار</option>
        </select>
        <div class="help">اگر پس از بازگردانی ارتباط قطع شود، دستگاه خودکار به
          پیکربندی ذخیره‌شده قبلی برمی‌گردد.</div></div>
    </div>
    <label class="switch"><input type="checkbox" id="rsSave" checked>
      <span class="track"></span><span class="lbl">ذخیره در startup-config پس از موفقیت</span></label>
    ${changed.length ? `<div class="sec-divider">تفاوت با وضعیت فعلی دستگاه</div>
      ${renderDiff(changed.slice(0, 300))}` : ''}
    <div class="field mt"><label>برای تأیید، عبارت <b class="mono">RESTORE</b> را بنویسید</label>
      <input type="text" id="rsConfirm" class="mono" placeholder="RESTORE"></div>`,
    [{
      text: '↩ بازگردانی نهایی', cls: 'danger', onClick: async () => {
        if (integ.status === 'mismatch') { toast('نسخه معیوب است.', 'err'); return; }
        if (document.getElementById('rsConfirm').value.trim().toUpperCase() !== 'RESTORE') {
          toast('عبارت تأیید نادرست است.', 'warn'); return;
        }
        const body = {
          confirm: true,
          mode: document.getElementById('rsMode').value,
          safety_reload: Number(document.getElementById('rsSafety').value),
          save: document.getElementById('rsSave').checked,
        };
        closeModal();
        const res = await apiTry(`/api/snapshots/${snapshotId}/restore`,
          { method: 'POST', body }, 'در حال بازگردانی روی دستگاه — قطع نکنید…');
        if (!res) return;
        if (res.errors && res.errors.length) {
          openModal('بازگردانی با خطا همراه بود', `
            <div class="alert danger"><span class="ic">⛔</span><div>
              دستگاه برخی دستورها را نپذیرفت. نسخه پیش از بازگردانی با شناسه
              <b>#${fa(res.rollback_snapshot_id)}</b> ذخیره شده است.</div></div>
            <div class="code">${highlight(res.errors.join('\n'))}</div>`,
            [{ text: 'بستن', cls: 'ghost' }], true);
          toast(`${fa(res.commands)} دستور ارسال شد اما خطا رخ داد.`, 'err');
        } else {
          toast(`بازگردانی موفق — ${fa(res.commands)} دستور اعمال شد. `
            + `امتیاز امنیتی: ${fa(res.scan.score)}`, 'ok', 'بازگردانی کامل شد');
        }
        BackupUI.compare = null;
        await navigate('snapshots');
      }
    }, { text: 'انصراف', cls: 'ghost' }], true);
}

/* ---------- دستگاه ---------- */
function openDeviceModal(d) {
  if (!requireEdit()) return;
  const editing = !!d;
  openModal(editing ? `ویرایش دستگاه «${d.name}»` : 'افزودن دستگاه', deviceForm(d || {}),
    [{
      text: editing ? 'ذخیره تغییرات' : 'افزودن', cls: 'primary', onClick: async () => {
        const body = readDeviceForm();
        if (!body.name) { toast('نام دستگاه الزامی است.', 'warn'); return; }
        if (editing && !body.password) delete body.password;
        if (editing && !body.secret) delete body.secret;
        const res = await apiTry(editing ? `/api/devices/${d.id}` : '/api/devices',
          { method: editing ? 'PUT' : 'POST', body }, 'در حال ذخیره…');
        if (res) {
          closeModal();
          toast(editing ? 'دستگاه به‌روزرسانی شد.' : 'دستگاه افزوده شد.', 'ok');
          await loadDevices();
          if (!editing && res.id) await selectDevice(res.id, false);
          await navigate(State.view === 'devices' ? 'devices' : 'wizard');
        }
      }
    }, { text: 'انصراف', cls: 'ghost' }], true);
}

async function testDevice(id) {
  const res = await apiTry(`/api/devices/${id}/test`, { method: 'POST' },
    'در حال تست اتصال SSH…');
  if (res) {
    toast(`اتصال برقرار شد — ${res.model || 'نامشخص'} / IOS ${res.version || '—'}`,
      'ok', 'تست موفق');
    await loadDevices();
  }
}

/* ---------- پورت‌ها ---------- */
function openPortsGenerate() {
  if (!requireEdit()) return;
  openModal('ساخت خودکار فهرست پورت‌ها', `
    <div class="alert info"><span class="ic">⚙️</span><div>
      فهرست پورت‌های سوئیچ بر اساس مدل ساخته می‌شود. پورت‌هایی که از قبل تعریف شده‌اند
      دست‌نخورده باقی می‌مانند.</div></div>
    ${F.grid(2,
      F.num('', 'تعداد اعضای استک', { value: pathGet(State.intent, 'interfaces.stack_members', 1), min: 1, max: 9 }),
      F.num('', 'تعداد پورت هر عضو', { value: pathGet(State.intent, 'interfaces.ports_per_member', 24), min: 1, max: 56 }),
      F.select('', 'نوع پورت', [
        { v: 'GigabitEthernet', t: 'GigabitEthernet' }, { v: 'FastEthernet', t: 'FastEthernet' },
        { v: 'TenGigabitEthernet', t: 'TenGigabitEthernet' }], { value: 'GigabitEthernet' }),
      F.num('', 'تعداد آپلینک انتهایی', { value: 2, min: 0, max: 8 }),
      F.num('', 'VLAN پیش‌فرض پورت‌های دسترسی', { value: 0, min: 0, max: 4094 }))}`,
    [{
      text: 'ساخت پورت‌ها', cls: 'primary', onClick: async () => {
        const v = Array.from(document.querySelectorAll('#modalBody input, #modalBody select'))
          .map((i) => i.value);
        const res = await apiTry(`/api/devices/${State.deviceId}/intent/ports/generate`, {
          method: 'POST',
          body: {
            members: Number(v[0]), ports_per_member: Number(v[1]), prefix: v[2],
            uplinks: Number(v[3]), access_vlan: Number(v[4]),
          },
        }, 'در حال ساخت پورت‌ها…');
        if (res) {
          closeModal(); State.intent = res.intent;
          toast(`${fa(res.count)} پورت ساخته شد.`, 'ok');
          rerenderSection();
        }
      }
    }, { text: 'انصراف', cls: 'ghost' }]);
}

function openBulkEdit() {
  if (!requireEdit()) return;
  const names = Array.from(PortsUI.selected);
  if (!names.length) { toast('هیچ پورتی انتخاب نشده است.', 'warn'); return; }
  const vlans = pathGet(State.intent, 'vlans.list', []) || [];
  openModal(`ویرایش گروهی ${fa(names.length)} پورت`, `
    <div class="alert info"><span class="ic">✎</span><div>
      فقط فیلدهایی که تیک «تغییر» آن‌ها را بزنید روی پورت‌های انتخاب‌شده اعمال می‌شود.</div></div>
    <div class="affected mb">${names.slice(0, 40).map((n) => `<span>${esc(shortName(n))}</span>`).join('')}
      ${names.length > 40 ? `<span>+${fa(names.length - 40)}</span>` : ''}</div>
    ${bulkRow('role', 'نقش پورت', `<select id="bk_role">
      ${Object.keys(ROLE_FA).map((r) => `<option value="${r}">${ROLE_FA[r]}</option>`).join('')}</select>`)}
    ${bulkRow('access_vlan', 'VLAN دسترسی', `<select id="bk_access_vlan">
      <option value="0">—</option>
      ${vlans.map((v) => `<option value="${v.id}">${v.id} · ${esc(v.name)}</option>`).join('')}</select>`)}
    ${bulkRow('voice_vlan', 'VLAN صوت', `<select id="bk_voice_vlan">
      <option value="0">—</option>
      ${vlans.map((v) => `<option value="${v.id}">${v.id} · ${esc(v.name)}</option>`).join('')}</select>`)}
    ${bulkRow('description', 'توضیح', `<input type="text" id="bk_description" placeholder="USER-PORT">`)}
    ${bulkRow('port_security', 'Port-Security', `<select id="bk_port_security">
      <option value="true">فعال</option><option value="false">غیرفعال</option></select>`)}
    ${bulkRow('ps_maximum', 'حداکثر MAC', `<input type="number" id="bk_ps_maximum" value="3" min="1" max="132">`)}
    ${bulkRow('bpduguard', 'BPDU Guard', `<select id="bk_bpduguard">
      <option value="true">فعال</option><option value="false">غیرفعال</option></select>`)}
    ${bulkRow('enabled', 'وضعیت پورت', `<select id="bk_enabled">
      <option value="true">فعال</option><option value="false">خاموش</option></select>`)}
    ${bulkRow('zt_policy', 'سیاست Zero-Trust', `<select id="bk_zt_policy">
      <option value="">بدون سیاست</option>
      <option value="internet-only">فقط اینترنت</option>
      <option value="internal-only">فقط شبکه داخلی</option>
      <option value="full-access">دسترسی کامل</option>
      <option value="quarantine">قرنطینه</option>
      <option value="isolated">ایزوله</option></select>`)}`,
    [{
      text: 'اعمال روی پورت‌های انتخاب‌شده', cls: 'primary', onClick: async () => {
        const changes = {};
        document.querySelectorAll('[data-bulk-chk]').forEach((chk) => {
          if (!chk.checked) return;
          const key = chk.getAttribute('data-bulk-chk');
          const input = document.getElementById('bk_' + key);
          let value = input.value;
          if (value === 'true') value = true;
          else if (value === 'false') value = false;
          else if (input.type === 'number') value = Number(value);
          changes[key] = value;
        });
        if (!Object.keys(changes).length) { toast('هیچ فیلدی برای تغییر انتخاب نشد.', 'warn'); return; }
        const res = await apiTry(`/api/devices/${State.deviceId}/intent/ports/bulk`,
          { method: 'POST', body: { interfaces: names, changes } }, 'در حال اعمال…');
        if (res) {
          closeModal(); State.intent = res.intent;
          toast(`${fa(res.count)} پورت به‌روزرسانی شد.`, 'ok');
          rerenderSection();
        }
      }
    }, { text: 'انصراف', cls: 'ghost' }], true);
}

function bulkRow(key, label, control) {
  return `<div class="row" style="margin-bottom:10px">
    <label class="chk" style="width:110px"><input type="checkbox" data-bulk-chk="${attr(key)}">
      <span>تغییر</span></label>
    <div style="width:150px;font-size:12.5px">${esc(label)}</div>
    <div style="flex:1">${control}</div></div>`;
}

/* ---------- VLAN الگو ---------- */
function insertVlanTemplate() {
  if (!requireEdit()) return;
  syncFormToState();
  const template = [
    { id: 10, name: 'USERS', type: 'data' },
    { id: 20, name: 'VOICE', type: 'voice' },
    { id: 30, name: 'SERVERS', type: 'data' },
    { id: 40, name: 'PRINTERS', type: 'iot' },
    { id: 50, name: 'GUEST', type: 'guest' },
    { id: 60, name: 'IOT-CCTV', type: 'iot' },
    { id: 99, name: 'MGMT', type: 'mgmt' },
    { id: 666, name: 'QUARANTINE', type: 'quarantine' },
  ].map((v) => Object.assign(v, {
    svi: { enabled: false, ip: '', mask: '255.255.255.0', description: '' },
  }));
  const existing = pathGet(State.intent, 'vlans.list', []) || [];
  const ids = new Set(existing.map((v) => Number(v.id)));
  template.forEach((v) => { if (!ids.has(v.id)) existing.push(v); });
  pathSet(State.intent, 'vlans.list', existing.sort((a, b) => a.id - b.id));
  markDirty();
  rerenderSection();
  toast('الگوی VLAN سازمانی درج شد. مقادیر را مطابق شبکه خود ویرایش کنید.', 'ok');
}

/* ---------- نقش دستگاه ---------- */
const ROLE_COLOR_PRESETS = ['#4f7cff', '#22d3ee', '#16a34a', '#f59e0b', '#ef4444',
  '#a855f7', '#ec4899', '#14b8a6', '#eab308', '#8b5cf6', '#64748b', '#f97316'];

function openRoleModal(role) {
  if (State.user.role !== 'admin') { toast('فقط مدیر می‌تواند نقش تعریف کند.', 'warn'); return; }
  const editing = !!role;
  const r = role || { color: '#4f7cff', icon: '🏷️', ps_maximum: 0, vlan: 0, sort_order: 100 };
  openModal(editing ? `ویرایش نقش «${r.title}»` : 'نقش دستگاه جدید', `
    <div class="alert info"><span class="ic">🏷️</span><div>
      نقش، نوع دستگاه پشت پورت را مشخص می‌کند (مثلاً «دستگاه POS» یا «رادیولوژی»).
      رنگ انتخابی در نمای کلی پورت‌ها استفاده می‌شود و مقادیر پیشنهادی هنگام
      تخصیص نقش به پورت به‌کار می‌روند.</div></div>
    <div class="grid g2">
      ${editing ? `<div class="field"><label>شناسه (غیرقابل تغییر)</label>
        <input type="text" class="mono" value="${attr(r.key)}" disabled></div>`
      : `<div class="field"><label>شناسه انگلیسی <span class="req">*</span></label>
        <input type="text" id="roKey" class="mono" placeholder="pos یا radiology">
        <div class="help">فقط حروف انگلیسی، عدد، نقطه و خط تیره</div></div>`}
      <div class="field"><label>عنوان فارسی <span class="req">*</span></label>
        <input type="text" id="roTitle" value="${attr(r.title || '')}" placeholder="دستگاه POS"></div>
    </div>
    <div class="grid g3">
      <div class="field"><label>نماد</label>
        <input type="text" id="roIcon" value="${attr(r.icon || '')}" placeholder="💳" maxlength="4"></div>
      <div class="field"><label>رنگ</label>
        <input type="color" id="roColor" value="${attr(r.color || '#4f7cff')}"></div>
      <div class="field"><label>ترتیب نمایش</label>
        <input type="number" id="roSort" value="${attr(r.sort_order || 100)}" min="0" max="9999"></div>
    </div>
    <div class="row mb" style="gap:6px">
      ${ROLE_COLOR_PRESETS.map((c) => `<span data-role-color="${attr(c)}"
        style="width:24px;height:24px;border-radius:7px;background:${attr(c)};cursor:pointer;
        border:2px solid ${c === (r.color || '') ? '#fff' : 'transparent'}"></span>`).join('')}
    </div>
    <div class="field"><label>توضیح</label>
      <input type="text" id="roDesc" value="${attr(r.description || '')}"
        placeholder="پایانه فروش — فقط ارتباط با سرور پرداخت"></div>
    <div class="sec-divider">مقادیر پیشنهادی هنگام تخصیص به پورت</div>
    <div class="grid g2">
      <div class="field"><label>VLAN پیشنهادی (۰ = بدون پیشنهاد)</label>
        <input type="number" id="roVlan" value="${attr(r.vlan || 0)}" min="0" max="4094"></div>
      <div class="field"><label>حداکثر MAC مجاز (۰ = پیش‌فرض)</label>
        <input type="number" id="roPs" value="${attr(r.ps_maximum || 0)}" min="0" max="132"></div>
      <div class="field"><label>سیاست Zero-Trust پیشنهادی</label>
        <select id="roZt">
          ${[['', '— بدون پیشنهاد —'], ['full-access', 'دسترسی کامل'],
      ['internet-only', 'فقط اینترنت'], ['internal-only', 'فقط شبکه داخلی'],
      ['restricted', 'محدود به مقصد'], ['quarantine', 'قرنطینه'],
      ['isolated', 'ایزوله']].map(([v, t]) =>
        `<option value="${v}" ${(r.zt_policy || '') === v ? 'selected' : ''}>${t}</option>`).join('')}
        </select></div>
      <div class="field"><label class="switch">
        <input type="checkbox" id="roDhcp" ${r.dhcp_exclude ? 'checked' : ''}>
        <span class="track"></span><span class="lbl">مستثنی از DHCP
          <small>برای دستگاه‌های با آدرس ثابت</small></span></label></div>
    </div>`,
    [{
      text: editing ? 'ذخیره' : 'ایجاد نقش', cls: 'primary', onClick: async () => {
        const body = {
          title: document.getElementById('roTitle').value,
          icon: document.getElementById('roIcon').value,
          color: document.getElementById('roColor').value,
          description: document.getElementById('roDesc').value,
          vlan: Number(document.getElementById('roVlan').value || 0),
          ps_maximum: Number(document.getElementById('roPs').value || 0),
          zt_policy: document.getElementById('roZt').value,
          dhcp_exclude: document.getElementById('roDhcp').checked,
          sort_order: Number(document.getElementById('roSort').value || 100),
        };
        if (!editing) body.key = document.getElementById('roKey').value.trim();
        if (!body.title) { toast('عنوان نقش الزامی است.', 'warn'); return; }
        if (!editing && !body.key) { toast('شناسه نقش الزامی است.', 'warn'); return; }
        const res = await apiTry(
          editing ? `/api/port-roles/${encodeURIComponent(r.key)}` : '/api/port-roles',
          { method: editing ? 'PUT' : 'POST', body }, 'در حال ذخیره…');
        if (res) {
          closeModal(); toast('نقش ذخیره شد.', 'ok');
          await loadPortRoles(); await navigate('settings');
        }
      }
    }, { text: 'انصراف', cls: 'ghost' }], true);
}

document.addEventListener('click', (ev) => {
  const swatch = ev.target.closest('[data-role-color]');
  if (swatch) {
    const input = document.getElementById('roColor');
    if (input) input.value = swatch.getAttribute('data-role-color');
    document.querySelectorAll('[data-role-color]').forEach((s) => {
      s.style.borderColor = s === swatch ? '#fff' : 'transparent';
    });
  }
});

function openDhcpExcludeByRole() {
  if (!requireEdit()) return;
  const roles = State.portRoles || [];
  openModal('انتخاب پورت‌های بدون DHCP بر اساس نقش', `
    <div class="alert info"><span class="ic">🚫</span><div>
      همه پورت‌هایی که نقش انتخاب‌شده را دارند، به فهرست مستثنی از DHCP افزوده می‌شوند.</div></div>
    ${roles.map((r) => `<label class="chk" style="display:flex;margin-bottom:9px">
      <input type="checkbox" data-role-pick="${attr(r.key)}" ${r.dhcp_exclude ? 'checked' : ''}>
      <span style="width:12px;height:12px;border-radius:4px;background:${attr(r.color)};
        display:inline-block;margin-left:6px"></span>
      <span>${esc(r.icon || '')} ${esc(r.title)}</span></label>`).join('')}`,
    [{
      text: 'اعمال', cls: 'primary', onClick: () => {
        const keys = Array.from(document.querySelectorAll('[data-role-pick]:checked'))
          .map((c) => c.getAttribute('data-role-pick'));
        syncFormToState();
        const ports = pathGet(State.intent, 'interfaces.list', []) || [];
        const current = new Set(pathGet(State.intent, 'dhcp.excluded_ports', []) || []);
        let added = 0;
        ports.forEach((p) => {
          if (keys.includes(p.device_role) && !current.has(p.name)) {
            current.add(p.name); added++;
          }
        });
        pathSet(State.intent, 'dhcp.excluded_ports', Array.from(current));
        markDirty(); closeModal(); rerenderSection();
        toast(`${fa(added)} پورت به فهرست مستثنی افزوده شد.`, 'ok');
      }
    }, { text: 'انصراف', cls: 'ghost' }]);
}

/* ---------- پایش لینک و تاریخچه ---------- */
async function collectTelemetry() {
  if (!requireEdit()) return;
  const res = await apiTry(`/api/devices/${State.deviceId}/telemetry/collect`,
    { method: 'POST', body: { resolve_dns: true } },
    'در حال اتصال و خواندن وضعیت پورت‌ها…');
  if (!res) return;
  const omitted = (res.not_collected_operations || []).length;
  const failed = (res.failed_operations || []).length;
  const partial = omitted + failed > 0;
  const suffix = [
    omitted ? `${fa(omitted)} معیار به‌دلیل محدودیت پلتفرم جمع‌آوری نشد` : '',
    failed ? `${fa(failed)} فرمان خواندنی ناموفق بود` : '',
  ].filter(Boolean).join(' · ');
  toast(`${fa(res.ports)} پورت خوانده شد · ${fa(res.up)} فعال · `
    + `${fa(res.events)} تغییر ثبت شد · ${fa(res.endpoints)} دستگاه شناسایی شد`
    + (suffix ? ` · ${suffix}` : ''),
    partial ? 'warn' : 'ok', partial ? 'پایش محدود انجام شد' : 'پایش کامل شد');
  await navigate(State.view === 'health' ? 'health' : 'links');
}

async function exportLoginHistory() {
  const data = await apiTry('/api/login-history?limit=1000', {}, 'در حال آماده‌سازی…');
  if (!data) return;
  const head = ['زمان', 'نام کاربری', 'نتیجه', 'آدرس IP', 'آدرس MAC', 'دلیل', 'عامل کاربری'];
  const rows = data.items.map((i) => [
    dateFa(i.ts), i.username, i.ok ? 'موفق' : 'ناموفق', i.ip || '', i.mac || '',
    i.reason || '', (i.user_agent || '').replace(/[",\n]/g, ' '),
  ]);
  const csv = [head, ...rows].map((r) =>
    r.map((c) => `"${String(c).replace(/"/g, '""')}"`).join(',')).join('\n');
  download('login-history.csv', csv, 'text/csv;charset=utf-8');
}

async function viewHistoryEntry(id) {
  const e = await apiTry(`/api/history/${id}`, {}, 'در حال بارگذاری…');
  if (!e) return;
  const rows = (e.changes || []).map((c) => `<tr>
    <td class="mono fs-s">${esc(c.path)}</td>
    <td class="fs-s" style="color:#f87171">${esc(c.before)}</td>
    <td class="fs-s" style="color:#4ade80">${esc(c.after)}</td></tr>`).join('');
  openModal(`ویرایش ${dateFa(e.created_at)} — ${esc(e.created_by || '')}`, `
    <div class="alert info"><span class="ic">📝</span><div>${esc(e.summary || '')}</div></div>
    <div class="row mb">${(e.section_titles || []).map((t) =>
    `<span class="badge info">${esc(t)}</span>`).join(' ')}</div>
    <div class="tbl-wrap" style="max-height:420px"><table class="tbl"><thead><tr>
      <th>مسیر تنظیم</th><th>مقدار قبلی</th><th>مقدار جدید</th></tr></thead>
      <tbody>${rows || '<tr><td colspan="3" class="empty">جزئیاتی ثبت نشده</td></tr>'}</tbody>
    </table></div>`,
    [{ text: '↩ بازگرداندن این وضعیت', cls: 'primary', onClick: async () => {
      closeModal();
      const r = await apiTry(`/api/history/${id}/revert`, { method: 'POST' },
        'در حال بازگرداندن…');
      if (r) { State.intent = r.intent; toast('بازگردانده شد.', 'ok'); await navigate('history'); }
    } }, { text: 'بستن', cls: 'ghost' }], true);
}

/* ---------- کاربران و تنظیمات ---------- */
function openUserModal(u) {
  const editing = !!(u && u.id);
  openModal(editing ? 'ویرایش کاربر' : 'کاربر جدید', `
    ${editing ? '' : `<div class="field"><label>نام کاربری <span class="req">*</span></label>
      <input type="text" id="uuName" class="mono"></div>`}
    <div class="field"><label>نام کامل</label>
      <input type="text" id="uuFull" value="${attr(editing ? (u.full_name || '') : '')}"></div>
    <div class="field"><label>نقش</label><select id="uuRole">
      <option value="viewer" ${editing && u.role === 'viewer' ? 'selected' : ''}>بیننده — فقط مشاهده</option>
      <option value="operator" ${editing && u.role === 'operator' ? 'selected' : ''}>اپراتور — پیکربندی و اعمال</option>
      <option value="admin" ${editing && u.role === 'admin' ? 'selected' : ''}>مدیر — دسترسی کامل</option></select></div>
    <div class="field"><label>گذرواژه ${editing ? '(برای تغییر پر کنید)' : '*'}</label>
      <input type="password" id="uuPass" class="mono"></div>
    ${editing ? `<label class="switch"><input type="checkbox" id="uuActive" ${u.is_active ? 'checked' : ''}>
      <span class="track"></span><span class="lbl">حساب فعال باشد</span></label>` : ''}`,
    [{
      text: editing ? 'ذخیره' : 'ایجاد کاربر', cls: 'primary', onClick: async () => {
        const body = {
          full_name: document.getElementById('uuFull').value,
          role: document.getElementById('uuRole').value,
        };
        const pass = document.getElementById('uuPass').value;
        if (pass) body.password = pass;
        if (editing) body.is_active = document.getElementById('uuActive').checked;
        else body.username = document.getElementById('uuName').value.trim();
        const res = await apiTry(editing ? `/api/users/${u.id}` : '/api/users',
          { method: editing ? 'PUT' : 'POST', body }, 'در حال ذخیره…');
        if (res) { closeModal(); toast('ذخیره شد.', 'ok'); await navigate('users'); }
      }
    }, { text: 'انصراف', cls: 'ghost' }]);
}

async function saveSettings() {
  const inputs = document.querySelectorAll('#view .card:first-child input, #view .card:first-child select');
  const v = Array.from(inputs);
  const body = {
    default_package: v[0].value,
    default_safety_minutes: Number(v[1].value),
    require_safety_reload: v[2].checked,
    auto_scan_after_apply: v[3].checked,
    snapshot_retention: Number(v[4].value),
    ios_reference_version: v[5].value,
  };
  const res = await apiTry('/api/settings', { method: 'PUT', body }, 'در حال ذخیره…');
  if (res) toast('تنظیمات ذخیره شد.', 'ok');
}

async function changePassword() {
  const inputs = document.querySelectorAll('#accountCard input[type=password]');
  if (inputs.length !== 3) { toast('فرم تغییر گذرواژه در دسترس نیست.', 'err'); return; }
  const [cur, nw, rep] = Array.from(inputs).map((i) => i.value);
  if (!cur || !nw || !rep) { toast('هر سه گذرواژه را وارد کنید.', 'warn'); return; }
  if (nw !== rep) { toast('گذرواژه جدید و تکرار آن یکسان نیستند.', 'warn'); return; }
  const res = await apiTry('/api/change-password',
    { method: 'POST', body: { current: cur, new: nw } }, 'در حال تغییر گذرواژه…');
  if (res) { toast('گذرواژه تغییر کرد.', 'ok'); inputs.forEach((i) => { i.value = ''; }); }
}

/* ============================ کنترل‌های سراسری ============================ */
document.getElementById('modalClose').onclick = closeModal;
document.getElementById('modalBg').addEventListener('click', (e) => {
  if (e.target.id === 'modalBg') closeModal();
});
document.addEventListener('keydown', (e) => { if (e.key === 'Escape') closeModal(); });

/* ---------- منوی کناری (فقط در عرض‌های کوچک) ---------- */
const MOBILE_BREAKPOINT = 1024;
const isMobileLayout = () => window.innerWidth <= MOBILE_BREAKPOINT;

function closeSidebar() {
  document.getElementById('sidebar').classList.remove('open');
  document.getElementById('scrim').classList.remove('show');
}

document.getElementById('burger').onclick = () => {
  // در دسکتاپ منو همیشه باز است؛ باز و بسته کردن معنا ندارد و فقط پوشش تیره
  // را روی صفحه می‌انداخت و کلیک‌ها را مسدود می‌کرد.
  if (!isMobileLayout()) { closeSidebar(); return; }
  const open = document.getElementById('sidebar').classList.toggle('open');
  document.getElementById('scrim').classList.toggle('show', open);
};
document.getElementById('scrim').onclick = closeSidebar;

// با بزرگ شدن پنجره، وضعیت منوی موبایل نباید روی دسکتاپ باقی بماند
window.addEventListener('resize', () => {
  if (!isMobileLayout()) closeSidebar();
});

document.getElementById('themeBtn').onclick = () => {
  const now = document.documentElement.getAttribute('data-theme') === 'dark' ? 'light' : 'dark';
  document.documentElement.setAttribute('data-theme', now);
  localStorage.setItem('csm-theme', now);
};

document.getElementById('logoutBtn').onclick = () => {
  confirmBox('خروج از سامانه', 'آیا می‌خواهید از حساب خود خارج شوید؟', async () => {
    await apiTry('/api/logout', { method: 'POST' }, 'در حال خروج…');
    location.reload();
  });
};

document.getElementById('quickScan').onclick = () => runScan('latest');
document.getElementById('quickPreview').onclick = () => navigate('preview');

window.addEventListener('hashchange', () => {
  const v = location.hash.replace('#', '');
  if (v && v !== State.view) navigate(v);
});

window.addEventListener('beforeunload', (e) => {
  if (State.dirty) { e.preventDefault(); e.returnValue = ''; }
});

boot();
