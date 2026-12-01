/* ===================================================================
   سازنده فرم‌های اعلانی — هر کنترل با data-path به مدل نیت متصل است
   =================================================================== */
'use strict';

const F = {
  _val(path, fallback) { return pathGet(State.intent || {}, path, fallback); },

  label(label, required) {
    return `<label>${esc(label)}${required ? ' <span class="req">*</span>' : ''}</label>`;
  },

  /** کنترل‌های بدون مسیر (مثل فرم‌های مودال) نباید در مدل نیت نوشته شوند */
  bind(path, kind) {
    return path ? `data-path="${attr(path)}" data-kind="${kind}"` : '';
  },

  text(path, label, o = {}) {
    const v = o.value !== undefined ? o.value : this._val(path, o.def || '');
    return `<div class="field">${this.label(label, o.required)}
      <input type="text" ${this.bind(path, 'text')} value="${attr(v)}"
        placeholder="${attr(o.ph || '')}" ${o.ltr === false ? '' : 'class="mono"'}
        ${o.disabled ? 'disabled' : ''} maxlength="${o.max || 200}">
      ${o.help ? `<div class="help">${o.help}</div>` : ''}</div>`;
  },

  fa_text(path, label, o = {}) {
    return this.text(path, label, Object.assign({}, o, { ltr: false }));
  },

  pass(path, label, o = {}) {
    const v = o.value !== undefined ? o.value : this._val(path, '');
    return `<div class="field">${this.label(label, o.required)}
      <input type="password" ${this.bind(path, 'text')} value="${attr(v)}"
        placeholder="${attr(o.ph || '••••••••')}" class="mono" autocomplete="new-password"
        maxlength="127">
      ${o.help ? `<div class="help">${o.help}</div>` : ''}</div>`;
  },

  num(path, label, o = {}) {
    const v = o.value !== undefined ? o.value : this._val(path, o.def !== undefined ? o.def : 0);
    return `<div class="field">${this.label(label, o.required)}
      <input type="number" ${this.bind(path, 'num')} value="${attr(v)}"
        min="${o.min !== undefined ? o.min : 0}" max="${o.max !== undefined ? o.max : 999999}"
        step="${o.step || 1}" ${o.disabled ? 'disabled' : ''}>
      ${o.help ? `<div class="help">${o.help}</div>` : ''}</div>`;
  },

  select(path, label, options, o = {}) {
    const v = String(o.value !== undefined ? o.value : this._val(path, o.def || ''));
    const opts = options.map((op) => {
      const val = typeof op === 'string' ? op : op.v;
      const txt = typeof op === 'string' ? op : op.t;
      return `<option value="${attr(val)}" ${String(val) === v ? 'selected' : ''}>${esc(txt)}</option>`;
    }).join('');
    return `<div class="field">${this.label(label, o.required)}
      <select ${this.bind(path, o.numeric ? 'num' : 'text')}
        ${o.disabled ? 'disabled' : ''}>${opts}</select>
      ${o.help ? `<div class="help">${o.help}</div>` : ''}</div>`;
  },

  toggle(path, label, o = {}) {
    const v = o.value !== undefined ? o.value : this._val(path, !!o.def);
    return `<div class="field"><label class="switch">
      <input type="checkbox" ${this.bind(path, 'bool')} ${v ? 'checked' : ''}
        ${o.disabled ? 'disabled' : ''}>
      <span class="track"></span>
      <span class="lbl">${esc(label)}${o.help ? `<small>${o.help}</small>` : ''}</span>
      </label></div>`;
  },

  area(path, label, o = {}) {
    const v = o.value !== undefined ? o.value : this._val(path, '');
    return `<div class="field">${this.label(label, o.required)}
      <textarea ${this.bind(path, 'text')} rows="${o.rows || 4}"
        placeholder="${attr(o.ph || '')}">${esc(v)}</textarea>
      ${o.help ? `<div class="help">${o.help}</div>` : ''}</div>`;
  },

  /** فهرست رشته‌ای (آدرس‌ها، شبکه‌ها) با افزودن/حذف */
  tags(path, label, o = {}) {
    const list = this._val(path, []) || [];
    const chips = list.map((t, i) =>
      `<span class="tag">${esc(t)}<b data-tag-del="${attr(path)}" data-idx="${i}">×</b></span>`).join('');
    return `<div class="field">${this.label(label, o.required)}
      <div class="tag-input" data-tags="${attr(path)}">${chips}
        <input type="text" placeholder="${attr(o.ph || 'افزودن و Enter')}"
          data-tag-input="${attr(path)}" class="mono"></div>
      ${o.help ? `<div class="help">${o.help}</div>` : ''}</div>`;
  },

  group(title, content, o = {}) {
    return `<div class="sec-divider">${esc(title)}</div>
      ${o.note ? `<div class="alert info"><span class="ic">ℹ️</span><div>${o.note}</div></div>` : ''}
      ${content}`;
  },

  grid(cols, ...items) {
    const cls = cols === 2 ? 'g2' : cols === 3 ? 'g3' : 'g4';
    return `<div class="grid ${cls}">${items.join('')}</div>`;
  },

  card(title, content, o = {}) {
    return `<div class="card">
      <div class="card-h"><h2>${esc(title)}</h2>
        ${o.actions || ''}${o.desc ? `<div class="d">${esc(o.desc)}</div>` : ''}</div>
      ${content}</div>`;
  },
};

/* ------------------------------------------- جمع‌آوری مقادیر از DOM */
function collectForm(root) {
  const scope = root || document.getElementById('view');
  const out = {};
  scope.querySelectorAll('[data-path]').forEach((el) => {
    const path = el.getAttribute('data-path');
    const kind = el.getAttribute('data-kind') || 'text';
    let value;
    if (kind === 'bool') value = el.checked;
    else if (kind === 'num') value = el.value === '' ? 0 : Number(el.value);
    else value = el.value;
    pathSet(out, path, value);
  });
  // فهرست‌های تگی
  scope.querySelectorAll('[data-tags]').forEach((el) => {
    const path = el.getAttribute('data-tags');
    const items = Array.from(el.querySelectorAll('.tag'))
      .map((t) => t.firstChild.textContent.trim()).filter(Boolean);
    pathSet(out, path, items);
  });
  return out;
}

/* --------------------------------------------- رویدادهای سراسری فرم */
document.addEventListener('input', (ev) => {
  if (ev.target.closest('[data-path]') || ev.target.closest('[data-tag-input]')) markDirty();
});

document.addEventListener('keydown', (ev) => {
  const input = ev.target.closest('[data-tag-input]');
  if (input && ev.key === 'Enter') {
    ev.preventDefault();
    const value = input.value.trim();
    if (!value) return;
    const path = input.getAttribute('data-tag-input');
    const box = document.querySelector(`[data-tags="${CSS.escape(path)}"]`);
    const span = document.createElement('span');
    span.className = 'tag';
    span.innerHTML = `${esc(value)}<b data-tag-del="${attr(path)}">×</b>`;
    box.insertBefore(span, input);
    input.value = '';
    markDirty();
  }
});

document.addEventListener('click', (ev) => {
  const del = ev.target.closest('[data-tag-del]');
  if (del) { del.parentElement.remove(); markDirty(); }
});

/* ------------------------------------------------- اجزای تکرارشونده */
/**
 * جدول قابل ویرایش برای فهرست اشیاء (VLANها، Poolها، کاربران و …)
 * columns: [{key,label,type,options,width,min,max,ph}]
 */
function repeater(listPath, columns, o = {}) {
  const rows = pathGet(State.intent || {}, listPath, []) || [];
  const head = columns.map((c) =>
    `<th${c.width ? ` style="width:${c.width}"` : ''}>${esc(c.label)}</th>`).join('')
    + '<th style="width:48px"></th>';
  const body = rows.map((row, i) => {
    const cells = columns.map((c) => {
      const p = `${listPath}.${i}.${c.key}`;
      const v = row[c.key];
      if (c.type === 'bool') {
        return `<td><label class="chk"><input type="checkbox" data-path="${attr(p)}"
          data-kind="bool" ${v ? 'checked' : ''}></label></td>`;
      }
      if (c.type === 'select') {
        const opts = (typeof c.options === 'function' ? c.options(row) : c.options)
          .map((op) => {
            const val = typeof op === 'string' ? op : op.v;
            const txt = typeof op === 'string' ? op : op.t;
            return `<option value="${attr(val)}" ${String(val) === String(v) ? 'selected' : ''}>${esc(txt)}</option>`;
          }).join('');
        return `<td><select data-path="${attr(p)}" data-kind="${c.numeric ? 'num' : 'text'}">${opts}</select></td>`;
      }
      if (c.type === 'num') {
        return `<td><input type="number" data-path="${attr(p)}" data-kind="num"
          value="${attr(v === undefined ? '' : v)}" min="${c.min || 0}" max="${c.max || 999999}"></td>`;
      }
      if (c.type === 'pass') {
        return `<td><input type="password" data-path="${attr(p)}" data-kind="text"
          value="${attr(v || '')}" placeholder="${attr(c.ph || '')}" class="mono"></td>`;
      }
      if (c.type === 'tags') {
        const txt = Array.isArray(v) ? v.join(' ') : (v || '');
        return `<td><input type="text" data-path="${attr(p)}" data-kind="list"
          value="${attr(txt)}" placeholder="${attr(c.ph || '')}" class="mono"></td>`;
      }
      return `<td><input type="text" data-path="${attr(p)}" data-kind="text"
        value="${attr(v === undefined ? '' : v)}" placeholder="${attr(c.ph || '')}"
        class="${c.fa ? '' : 'mono'}"></td>`;
    }).join('');
    return `<tr>${cells}<td><button class="btn sm danger" data-rep-del="${attr(listPath)}"
      data-idx="${i}" title="حذف">×</button></td></tr>`;
  }).join('');

  return `<div class="tbl-wrap"><table class="tbl"><thead><tr>${head}</tr></thead>
    <tbody>${body || `<tr><td colspan="${columns.length + 1}" class="empty">
      ${esc(o.empty || 'موردی ثبت نشده است')}</td></tr>`}</tbody></table></div>
    <div class="mt-s"><button class="btn sm primary" data-rep-add="${attr(listPath)}">
      + ${esc(o.addLabel || 'افزودن ردیف')}</button></div>`;
}

const REPEATER_DEFAULTS = {};
function registerRepeaterDefault(path, factory) { REPEATER_DEFAULTS[path] = factory; }

document.addEventListener('click', (ev) => {
  const add = ev.target.closest('[data-rep-add]');
  if (add) {
    if (!requireEdit()) return;
    const path = add.getAttribute('data-rep-add');
    syncFormToState();
    const list = pathGet(State.intent, path, []) || [];
    const factory = REPEATER_DEFAULTS[path];
    list.push(factory ? factory(list.length) : {});
    pathSet(State.intent, path, list);
    markDirty();
    rerenderSection();
    return;
  }
  const del = ev.target.closest('[data-rep-del]');
  if (del) {
    if (!requireEdit()) return;
    const path = del.getAttribute('data-rep-del');
    const idx = Number(del.getAttribute('data-idx'));
    syncFormToState();
    const list = pathGet(State.intent, path, []) || [];
    list.splice(idx, 1);
    pathSet(State.intent, path, list);
    markDirty();
    rerenderSection();
  }
});

/** مقادیر فعلی فرم را درون State.intent می‌نویسد (بدون ارسال به سرور) */
function syncFormToState() {
  if (!State.intent) return;
  const scope = document.getElementById('view');
  scope.querySelectorAll('[data-path]').forEach((el) => {
    const path = el.getAttribute('data-path');
    const kind = el.getAttribute('data-kind') || 'text';
    let value;
    if (kind === 'bool') value = el.checked;
    else if (kind === 'num') value = el.value === '' ? 0 : Number(el.value);
    else if (kind === 'list') value = el.value.split(/[\s,]+/).filter(Boolean);
    else value = el.value;
    pathSet(State.intent, path, value);
  });
  scope.querySelectorAll('[data-tags]').forEach((el) => {
    const path = el.getAttribute('data-tags');
    const items = Array.from(el.querySelectorAll('.tag'))
      .map((t) => t.firstChild.textContent.trim()).filter(Boolean);
    pathSet(State.intent, path, items);
  });
}

/** ذخیره بخش جاری: فرم → State → سرور */
async function saveSection(sectionKeys) {
  if (!requireEdit()) return;
  syncFormToState();
  const patch = {};
  (Array.isArray(sectionKeys) ? sectionKeys : [sectionKeys]).forEach((k) => {
    patch[k] = State.intent[k];
  });
  const res = await saveIntent(patch);
  if (res) rerenderSection();
}
