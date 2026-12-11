/* ===================================================================
   هسته: وضعیت سراسری، ارتباط با API، ابزارهای رابط کاربری
   =================================================================== */
'use strict';

const State = {
  user: null,
  csrf: '',
  app: {},
  meta: null,
  devices: [],
  users: [],
  deviceId: null,
  intent: null,
  scan: null,
  live: null,
  dirty: false,
  view: 'dashboard',
  wizardStep: 0,
};

/* ----------------------------------------------------------- ابزار عددی */
const FA = ['۰', '۱', '۲', '۳', '۴', '۵', '۶', '۷', '۸', '۹'];
function fa(n) {
  if (n === null || n === undefined || n === '') return '—';
  return String(n).replace(/\d/g, (d) => FA[+d]);
}
function esc(s) {
  return String(s === null || s === undefined ? '' : s)
    .replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;').replace(/'/g, '&#39;');
}
function attr(s) { return esc(s); }

const J_MONTHS = ['فروردین', 'اردیبهشت', 'خرداد', 'تیر', 'مرداد', 'شهریور',
  'مهر', 'آبان', 'آذر', 'دی', 'بهمن', 'اسفند'];

function toJalali(gy, gm, gd) {
  const gdm = [0, 31, 59, 90, 120, 151, 181, 212, 243, 273, 304, 334];
  const gy2 = gy - 1600, gm2 = gm - 1, gd2 = gd - 1;
  let n = 365 * gy2 + Math.floor((gy2 + 3) / 4) - Math.floor((gy2 + 99) / 100)
    + Math.floor((gy2 + 399) / 400) + gdm[gm2] + gd2;
  if (gm > 2 && ((gy % 4 === 0 && gy % 100 !== 0) || gy % 400 === 0)) n++;
  let d = n - 79, np = Math.floor(d / 12053);
  d %= 12053;
  let jy = 979 + 33 * np + 4 * Math.floor(d / 1461);
  d %= 1461;
  if (d >= 366) { jy += Math.floor((d - 1) / 365); d = (d - 1) % 365; }
  for (let i = 0; i < 11; i++) {
    const dim = i < 6 ? 31 : 30;
    if (d < dim) return [jy, i + 1, d + 1];
    d -= dim;
  }
  return [jy, 12, d + 1];
}

function dateFa(ts, withTime = true) {
  if (!ts) return '—';
  const d = new Date(ts * 1000);
  const [jy, jm, jd] = toJalali(d.getFullYear(), d.getMonth() + 1, d.getDate());
  const base = `${fa(jd)} ${J_MONTHS[jm - 1]} ${fa(jy)}`;
  if (!withTime) return base;
  const hh = String(d.getHours()).padStart(2, '0');
  const mm = String(d.getMinutes()).padStart(2, '0');
  return `${base} – ${fa(hh)}:${fa(mm)}`;
}

function timeAgo(ts) {
  if (!ts) return 'هرگز';
  const s = Math.floor(Date.now() / 1000) - ts;
  if (s < 60) return 'لحظاتی پیش';
  if (s < 3600) return `${fa(Math.floor(s / 60))} دقیقه پیش`;
  if (s < 86400) return `${fa(Math.floor(s / 3600))} ساعت پیش`;
  if (s < 2592000) return `${fa(Math.floor(s / 86400))} روز پیش`;
  return dateFa(ts, false);
}

/* ------------------------------------------------------------- اعلان‌ها */
function toast(message, kind = 'info', title = '') {
  const box = document.getElementById('toasts');
  const el = document.createElement('div');
  el.className = 'toast ' + kind;
  const icon = { ok: '✅', err: '⛔', warn: '⚠️', info: 'ℹ️' }[kind] || 'ℹ️';
  el.innerHTML = `<div>${icon}</div><div class="tx">${title ? `<div class="tt">${esc(title)}</div>` : ''}${esc(message)}</div>`;
  box.appendChild(el);
  setTimeout(() => { el.style.opacity = '0'; setTimeout(() => el.remove(), 250); },
    kind === 'err' ? 8000 : 4200);
}

function busy(on, text = 'در حال پردازش…') {
  const el = document.getElementById('loading');
  document.getElementById('loadingText').textContent = text;
  el.classList.toggle('show', !!on);
}

/* ------------------------------------------------------------- مودال */
let modalConfirmCb = null;
function openModal(title, bodyHtml, buttons = [], wide = false) {
  document.getElementById('modalTitle').textContent = title;
  document.getElementById('modalBody').innerHTML = bodyHtml;
  document.getElementById('modal').classList.toggle('wide', !!wide);
  const foot = document.getElementById('modalFoot');
  foot.innerHTML = '';
  buttons.forEach((b, i) => {
    const btn = document.createElement('button');
    btn.className = 'btn ' + (b.cls || '');
    btn.textContent = b.text;
    btn.onclick = () => b.onClick ? b.onClick() : closeModal();
    btn.id = 'mbtn' + i;
    foot.appendChild(btn);
  });
  document.getElementById('modalBg').classList.add('show');
}
function closeModal() {
  document.getElementById('modalBg').classList.remove('show');
  modalConfirmCb = null;
}
function confirmBox(title, text, onYes, danger = false, yesLabel = 'تأیید و ادامه') {
  openModal(title, `<div class="alert ${danger ? 'danger' : 'info'}">
      <span class="ic">${danger ? '⚠️' : 'ℹ️'}</span><div>${text}</div></div>`, [
    { text: yesLabel, cls: danger ? 'danger' : 'primary', onClick: () => { closeModal(); onYes(); } },
    { text: 'انصراف', cls: 'ghost' },
  ]);
}

/* --------------------------------------------------------------- API */
async function api(path, options = {}) {
  const opts = Object.assign({ headers: {} }, options);
  opts.headers = Object.assign({}, options.headers || {});
  opts.credentials = 'same-origin';
  if (opts.body !== undefined && !(opts.body instanceof FormData)) {
    opts.headers['Content-Type'] = 'application/json';
    opts.body = JSON.stringify(opts.body);
  }
  if (['POST', 'PUT', 'DELETE', 'PATCH'].includes((opts.method || 'GET').toUpperCase())) {
    opts.headers['X-CSRF-Token'] = State.csrf;
  }
  let res;
  try {
    res = await fetch(path, opts);
  } catch (err) {
    throw new Error('ارتباط با سرور برقرار نشد. اتصال شبکه را بررسی کنید.');
  }
  if (res.status === 401) {
    State.user = null;
    renderAuth();
    throw new Error('نشست شما منقضی شده است؛ دوباره وارد شوید.');
  }
  const ct = res.headers.get('content-type') || '';
  if (!ct.includes('application/json')) {
    const text = await res.text();
    if (!res.ok) throw new Error(text.slice(0, 300) || `خطای ${res.status}`);
    return text;
  }
  const data = await res.json();
  if (!res.ok) throw new Error(data.detail || `خطای ${res.status}`);
  return data;
}

async function apiTry(path, options, busyText) {
  try {
    if (busyText) busy(true, busyText);
    return await api(path, options);
  } catch (err) {
    toast(err.message, 'err', 'خطا');
    return null;
  } finally {
    if (busyText) busy(false);
  }
}

/* ---------------------------------------------------- رنگ‌آمیزی پیکربندی */
const IOS_KEYWORDS = /^(interface|vlan|ip|no|router|line|hostname|banner|username|enable|service|spanning-tree|switchport|snmp-server|logging|ntp|aaa|radius|tacacs|crypto|access-list|class-map|policy-map|control-plane|archive|errdisable|udld|vtp|clock|security|login|dot1x|mab|authentication|access-session|service-template|template|monitor|flow|storm-control|channel-group|lldp|cdp|end|exit)\b/;

function highlight(text) {
  return esc(text).split('\n').map((line) => {
    const t = line.trim();
    if (t.startsWith('!')) return `<span class="c-cmt">${line}</span>`;
    let out = line;
    out = out.replace(/^(\s*)(no\s+)/, '$1<span class="c-neg">$2</span>');
    out = out.replace(/\b(\d+\.\d+\.\d+\.\d+)\b/g, '<span class="c-num">$1</span>');
    out = out.replace(/\b(\d+)\b/g, (m) => `<span class="c-num">${m}</span>`);
    out = out.replace(/^(\s*)([A-Za-z-]+)/, (m, sp, kw) =>
      IOS_KEYWORDS.test(kw.toLowerCase()) ? `${sp}<span class="c-kw">${kw}</span>` : m);
    return out;
  }).join('\n');
}

function renderDiff(diff) {
  if (!diff || !diff.length) return '<div class="empty">تفاوتی وجود ندارد</div>';
  return '<div class="code">' + diff.map((d) => {
    if (d.type === 'added') return `<span class="diff-line diff-add">+ ${esc(d.new)}</span>`;
    if (d.type === 'removed') return `<span class="diff-line diff-del">- ${esc(d.old)}</span>`;
    return `<span class="diff-line diff-same">  ${esc(d.old)}</span>`;
  }).join('') + '</div>';
}

/* ----------------------------------------------------------- آیکون‌ها */
const ICONS = {
  dashboard: 'M3 13h8V3H3v10zm0 8h8v-6H3v6zm10 0h8V11h-8v10zm0-18v6h8V3h-8z',
  wizard: 'M15 4V2m0 20v-2M8 12H2m20 0h-6M6.3 6.3L4.9 4.9m14.2 1.4l1.4-1.4M6.3 17.7l-1.4 1.4m14.2-1.4l1.4 1.4M15 12a3 3 0 11-6 0 3 3 0 016 0z',
  device: 'M2 7h20v10H2zM6 11v2M10 11v2M14 11v2M18 11v2',
  system: 'M12 2a10 10 0 100 20 10 10 0 000-20zM2 12h20M12 2a15 15 0 010 20 15 15 0 010-20z',
  management: 'M12 15a3 3 0 100-6 3 3 0 000 6zM19.4 15a1.65 1.65 0 00.33 1.82l.06.06a2 2 0 11-2.83 2.83l-.06-.06a1.65 1.65 0 00-1.82-.33 1.65 1.65 0 00-1 1.51V21a2 2 0 11-4 0v-.09A1.65 1.65 0 008 19.4a1.65 1.65 0 00-1.82.33l-.06.06a2 2 0 11-2.83-2.83l.06-.06A1.65 1.65 0 004.6 15a1.65 1.65 0 00-1.51-1H3a2 2 0 110-4h.09A1.65 1.65 0 004.6 9a1.65 1.65 0 00-.33-1.82l-.06-.06a2 2 0 112.83-2.83l.06.06A1.65 1.65 0 009 4.6a1.65 1.65 0 001-1.51V3a2 2 0 114 0v.09a1.65 1.65 0 001 1.51 1.65 1.65 0 001.82-.33l.06-.06a2 2 0 112.83 2.83l-.06.06A1.65 1.65 0 0019.4 9z',
  vlan: 'M3 3h7v7H3zM14 3h7v7h-7zM14 14h7v7h-7zM3 14h7v7H3z',
  ports: 'M4 4h16v6H4zM4 14h16v6H4zM8 7v0M12 7v0M16 7v0M8 17v0M12 17v0M16 17v0',
  dhcp: 'M4 4h16v5H4zM4 15h16v5H4zM12 9v6',
  stp: 'M12 2v6M6 22v-6M18 22v-6M6 16h12M12 8v8',
  security: 'M12 2l8 4v6c0 5-3.4 9.4-8 10-4.6-.6-8-5-8-10V6l8-4z',
  aaa: 'M16 21v-2a4 4 0 00-4-4H6a4 4 0 00-4 4v2M9 11a4 4 0 100-8 4 4 0 000 8zM22 11h-6M19 8v6',
  zero: 'M12 2l8 4v6c0 5-3.4 9.4-8 10-4.6-.6-8-5-8-10V6l8-4zM9 12l2 2 4-4',
  routing: 'M3 6h6l3 6 3-6h6M6 6v12M18 6v12',
  monitor: 'M3 3v18h18M7 14l4-4 3 3 5-6',
  qos: 'M4 20V10M10 20V4M16 20v-8M22 20v-5',
  scan: 'M11 19a8 8 0 100-16 8 8 0 000 16zM21 21l-4.3-4.3',
  report: 'M14 2H6a2 2 0 00-2 2v16a2 2 0 002 2h12a2 2 0 002-2V8zM14 2v6h6M8 13h8M8 17h5',
  history: 'M3 12a9 9 0 109-9 9 9 0 00-7.5 4M3 4v4h4M12 7v5l3 2',
  users: 'M17 21v-2a4 4 0 00-4-4H5a4 4 0 00-4 4v2M9 11a4 4 0 100-8 4 4 0 000 8zM23 21v-2a4 4 0 00-3-3.87M16 3.13a4 4 0 010 7.75',
  audit: 'M9 11l3 3L22 4M21 12v7a2 2 0 01-2 2H5a2 2 0 01-2-2V5a2 2 0 012-2h11',
  settings: 'M12 15a3 3 0 100-6 3 3 0 000 6zM2 12h3m14 0h3M12 2v3m0 14v3',
  code: 'M16 18l6-6-6-6M8 6l-6 6 6 6',
  globe: 'M12 22a10 10 0 100-20 10 10 0 000 20zM2 12h20M12 2a15 15 0 010 20 15 15 0 010-20z',
  activity: 'M22 12h-4l-3 9L9 3l-3 9H2',
  edit: 'M11 4H4a2 2 0 00-2 2v14a2 2 0 002 2h14a2 2 0 002-2v-7M18.5 2.5a2.1 2.1 0 013 3L12 15l-4 1 1-4z',
  bell: 'M18 8a6 6 0 00-12 0c0 7-3 9-3 9h18s-3-2-3-9M13.73 21a2 2 0 01-3.46 0',
  topology: 'M4 4h4v4H4zM16 4h4v4h-4zM10 16h4v4h-4zM6 8v3l4 3M18 8v3l-4 3',
  golden: 'M12 2l2.9 6.6 7.1.7-5.3 5 1.5 7.2L12 18l-6.2 3.5 1.5-7.2-5.3-5 7.1-.7L12 2z',
};

function icon(name, size = 18) {
  const d = ICONS[name] || ICONS.device;
  return `<svg class="ic" width="${size}" height="${size}" viewBox="0 0 24 24" fill="none"
    stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round">
    <path d="${d}"></path></svg>`;
}

/* --------------------------------------------------- دسترسی به مدل نیت */
function pathGet(obj, path, fallback) {
  const parts = path.split('.');
  let cur = obj;
  for (const p of parts) {
    if (cur === null || cur === undefined) return fallback;
    cur = cur[p];
  }
  return cur === undefined || cur === null ? fallback : cur;
}
function pathSet(obj, path, value) {
  if (!path) return;
  const parts = path.split('.');
  let cur = obj;
  for (let i = 0; i < parts.length - 1; i++) {
    if (typeof cur[parts[i]] !== 'object' || cur[parts[i]] === null) cur[parts[i]] = {};
    cur = cur[parts[i]];
  }
  cur[parts[parts.length - 1]] = value;
}
function buildPatch(path, value) {
  const parts = path.split('.');
  const root = {};
  let cur = root;
  for (let i = 0; i < parts.length - 1; i++) { cur[parts[i]] = {}; cur = cur[parts[i]]; }
  cur[parts[parts.length - 1]] = value;
  return root;
}

function markDirty() {
  State.dirty = true;
  const el = document.getElementById('dirtyFlag');
  if (el) el.classList.remove('hidden');
}

async function saveIntent(patch, silent = false) {
  if (!State.deviceId) { toast('ابتدا یک دستگاه انتخاب کنید.', 'warn'); return null; }
  const res = await apiTry(`/api/devices/${State.deviceId}/intent`,
    { method: 'PUT', body: { patch } }, silent ? null : 'در حال ذخیره…');
  if (res) {
    State.intent = res.intent;
    State.dirty = false;
    if (!silent) toast('تغییرات ذخیره شد.', 'ok');
    if (res.warnings && res.warnings.length && !silent) {
      res.warnings.slice(0, 3).forEach((w) => toast(w, 'warn', 'هشدار پیکربندی'));
    }
  }
  return res;
}

/* -------------------------------------------------------- کمکی نمایش */
function gauge(score, grade) {
  const color = score >= 90 ? '#22c55e' : score >= 75 ? '#84cc16'
    : score >= 60 ? '#f59e0b' : score >= 40 ? '#f97316' : '#ef4444';
  const r = 62, c = 2 * Math.PI * r, off = c - (score / 100) * c;
  return `<div class="gauge">
    <svg width="148" height="148">
      <circle cx="74" cy="74" r="${r}" stroke="var(--surface-3)" stroke-width="11" fill="none"/>
      <circle cx="74" cy="74" r="${r}" stroke="${color}" stroke-width="11" fill="none"
        stroke-linecap="round" stroke-dasharray="${c}" stroke-dashoffset="${off}"/>
    </svg>
    <div class="mid"><div><div class="g" style="color:${color}">${esc(grade)}</div>
    <div class="s">امتیاز ${fa(score)} از ۱۰۰</div></div></div></div>`;
}

const SEV_COLORS = { critical: '#dc2626', high: '#ef4444', medium: '#f59e0b', low: '#4f7cff', info: '#64748b' };
const SEV_FA = { critical: 'بحرانی', high: 'بالا', medium: 'متوسط', low: 'پایین', info: 'اطلاعاتی' };

function severityBars(counts) {
  const max = Math.max(1, ...Object.values(counts || {}));
  return Object.keys(SEV_FA).map((k) => {
    const v = (counts || {})[k] || 0;
    return `<div class="bar-row"><div class="n">${SEV_FA[k]}</div>
      <div class="tr"><div class="fl" style="width:${(v / max) * 100}%;background:${SEV_COLORS[k]}"></div></div>
      <div class="v" style="color:${SEV_COLORS[k]}">${fa(v)}</div></div>`;
  }).join('');
}

function copyText(text) {
  if (navigator.clipboard && window.isSecureContext) {
    navigator.clipboard.writeText(text).then(() => toast('در حافظه موقت کپی شد.', 'ok'))
      .catch(() => fallbackCopy(text));
  } else fallbackCopy(text);
}
function fallbackCopy(text) {
  const ta = document.createElement('textarea');
  ta.value = text; ta.style.position = 'fixed'; ta.style.opacity = '0';
  document.body.appendChild(ta); ta.select();
  try { document.execCommand('copy'); toast('در حافظه موقت کپی شد.', 'ok'); }
  catch (e) { toast('کپی خودکار ممکن نشد؛ متن را دستی انتخاب کنید.', 'warn'); }
  ta.remove();
}

function download(filename, content, mime = 'text/plain;charset=utf-8') {
  const blob = new Blob(['﻿' + content], { type: mime });
  const url = URL.createObjectURL(blob);
  const a = document.createElement('a');
  a.href = url; a.download = filename;
  document.body.appendChild(a); a.click(); a.remove();
  setTimeout(() => URL.revokeObjectURL(url), 1500);
}

function canEdit() {
  return State.user && ['admin', 'operator'].includes(State.user.role);
}
function requireEdit() {
  if (!canEdit()) { toast('سطح دسترسی شما فقط مشاهده است.', 'warn'); return false; }
  return true;
}
