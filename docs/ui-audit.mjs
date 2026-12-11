/**
 * بازبین خودکار رابط کاربری در عرض‌های مختلف صفحه.
 *
 * این اسکریپت دقیقاً همان دسته باگی را می‌گیرد که آزمون‌های واحد نمی‌بینند:
 * عنصری که روی صفحه هست اما کلیک‌پذیر نیست، پوششی که کلیک‌ها را می‌بلعد،
 * یا دکمه‌ای که هیچ اثری ندارد.
 *
 * اجرا:
 *   npm install playwright-core && npx playwright install chromium
 *   node docs/ui-audit.mjs [آدرس] [مسیر-مرورگر]
 */
import { chromium } from 'playwright-core';
const B = process.argv[2] || process.env.CSM_URL || 'http://127.0.0.1:8099';
const browser = await chromium.launch({
  executablePath: process.argv[3] || process.env.CHROME_PATH || undefined,
  args: ['--no-sandbox'] });

let pass = 0, fail = 0;
const ok = (t) => { pass++; console.log('  ✓', t); };
const bad = (t, e) => { fail++; console.log('  ✗', t, '—', String(e).split('\n')[0].slice(0, 110)); };
const step = async (t, fn) => { try { await fn(); ok(t); } catch (e) { bad(t, e.message || e); } };

const WIDTHS = [[1920, 'دسکتاپ بزرگ'], [1500, 'دسکتاپ'], [1280, 'لپ‌تاپ'],
                [1100, 'لپ‌تاپ کوچک'], [1024, 'مرز'], [820, 'تبلت'], [420, 'گوشی']];

for (const [width, label] of WIDTHS) {
  console.log(`\n═══════ ${label} (${width}px) ═══════`);
  const ctx = await browser.newContext({ viewport: { width, height: 950 }, locale: 'fa-IR' });
  const page = await ctx.newPage();
  const errors = [];
  page.on('pageerror', (e) => errors.push('PAGEERROR: ' + e.message));
  page.on('console', (m) => { if (m.type() === 'error') errors.push(m.text()); });

  await page.goto(B, { waitUntil: 'networkidle' });
  await page.fill('#liUser', process.env.CSM_USER || 'admin');
  await page.fill('#liPass', process.env.CSM_PASS || 'Netw0rk!Admin2024');
  await page.click('#loginBtn'); await page.waitForSelector('#nav .nav-item');
  await page.waitForTimeout(1300);

  const mobile = width <= 1024;

  await step('نمایش درست دکمه همبرگری', async () => {
    const visible = await page.isVisible('#burger');
    if (visible !== mobile) throw new Error(`دیده می‌شود=${visible} ولی باید ${mobile} باشد`);
  });

  await step('پوشش تیره کلیک‌ها را مسدود نمی‌کند', async () => {
    if (mobile) {
      await page.click('#burger'); await page.waitForTimeout(500);
      const sbVisible = await page.evaluate(() =>
        document.getElementById('sidebar').getBoundingClientRect().right > 0);
      if (!sbVisible) throw new Error('منو در موبایل باز نشد');
      await page.mouse.click(20, 500); await page.waitForTimeout(500);
    } else {
      await page.evaluate(() => document.getElementById('burger').click());
      await page.waitForTimeout(400);
    }
    const blocker = await page.evaluate(() => {
      const el = document.elementFromPoint(window.innerWidth / 2, window.innerHeight / 2);
      return el ? el.id + '.' + el.className : '';
    });
    if (blocker.includes('scrim')) throw new Error('پوشش تیره مرکز صفحه را گرفته است');
  });

  await step('پیمایش همه منوها بدون خطا', async () => {
    const navs = await page.$$eval('[data-nav]', (els) => els.map((e) => e.getAttribute('data-nav')));
    for (const v of navs) {
      if (mobile) { await page.evaluate(() => document.getElementById('burger').click()); await page.waitForTimeout(250); }
      await page.evaluate((x) => document.querySelector(`[data-nav="${x}"]`).click(), v);
      await page.waitForTimeout(v === 'live' ? 2500 : 650);
      const len = await page.$eval('#view', (e) => e.innerText.trim().length);
      if (len < 15) throw new Error(`نمای ${v} خالی است`);
    }
  });

  if (!mobile) {
    await step('همه دکمه‌های افزودن در ویزارد', async () => {
      await page.click('[data-nav="wizard"]'); await page.waitForTimeout(1200);
      const targets = [
        [2, '[data-rep-add="system.users"]', '[data-path^="system.users."]'],
        [4, '[data-act="vlan-template"]', '[data-path^="vlans.list."]'],
        [4, '[data-rep-add="vlans.list"]', '[data-path^="vlans.list."]'],
        [6, '[data-rep-add="dhcp.pools"]', '[data-path^="dhcp.pools."]'],
        [8, '[data-rep-add="aaa.radius_servers"]', '[data-path^="aaa.radius_servers."]'],
        [8, '[data-rep-add="zero_trust.assignments"]', '[data-path^="zero_trust.assignments."]'],
        [9, '[data-rep-add="monitoring.logging.hosts"]', '[data-path^="monitoring.logging.hosts."]'],
        [9, '[data-rep-add="system.ntp.servers"]', '[data-path^="system.ntp.servers."]'],
      ];
      for (const [idx, sel, cnt] of targets) {
        await page.click(`[data-wstep="${idx}"]`); await page.waitForTimeout(700);
        const before = await page.$$eval(cnt, (e) => e.length).catch(() => 0);
        const b = await page.$(sel);
        if (!b) throw new Error(`دکمه ${sel} نیست`);
        await b.click({ timeout: 4000 });
        await page.waitForTimeout(700);
        const after = await page.$$eval(cnt, (e) => e.length).catch(() => 0);
        if (after <= before) throw new Error(`${sel} اثری نداشت (${before}→${after})`);
      }
    });

    await step('دکمه‌های حذف ردیف', async () => {
      await page.click('[data-wstep="4"]'); await page.waitForTimeout(800);
      const before = await page.$$eval('[data-path^="vlans.list."]', (e) => e.length);
      const del = await page.$('[data-rep-del="vlans.list"]');
      if (!del) throw new Error('دکمه حذف نیست');
      await del.click(); await page.waitForTimeout(700);
      const after = await page.$$eval('[data-path^="vlans.list."]', (e) => e.length);
      if (after >= before) throw new Error(`حذف اثری نداشت (${before}→${after})`);
    });

    await step('دکمه‌های افزودن در صفحات پیکربندی', async () => {
      const list = [
        ['sec:system', '[data-rep-add="system.users"]', '[data-path^="system.users."]'],
        ['sec:vlans', '[data-rep-add="vlans.list"]', '[data-path^="vlans.list."]'],
        ['sec:dhcp', '[data-rep-add="dhcp.excluded"]', '[data-path^="dhcp.excluded."]'],
        ['sec:aaa', '[data-rep-add="aaa.radius_servers"]', '[data-path^="aaa.radius_servers."]'],
        ['sec:routing', '[data-rep-add="routing.static_routes"]', '[data-path^="routing.static_routes."]'],
        ['sec:monitoring', '[data-rep-add="monitoring.logging.hosts"]', '[data-path^="monitoring.logging.hosts."]'],
        ['sec:portchannels', '[data-rep-add="portchannels.list"]', '[data-path^="portchannels.list."]'],
        ['sec:external_access', '[data-rep-add="external_access.sources"]', '[data-path^="external_access.sources."]'],
        ['sec:zero_trust', '[data-rep-add="zero_trust.policies"]', '[data-path^="zero_trust.policies."]'],
        ['sec:monitoring', '[data-rep-add="monitoring.span.sessions"]', '[data-path^="monitoring.span.sessions."]'],
      ];
      for (const [nav, sel, cnt] of list) {
        await page.click(`[data-nav="${nav}"]`); await page.waitForTimeout(900);
        const before = await page.$$eval(cnt, (e) => e.length).catch(() => 0);
        const b = await page.$(sel);
        if (!b) throw new Error(`${nav}: دکمه ${sel} نیست`);
        await b.click({ timeout: 4000 }); await page.waitForTimeout(700);
        const after = await page.$$eval(cnt, (e) => e.length).catch(() => 0);
        if (after <= before) throw new Error(`${nav}: ${sel} اثری نداشت`);
      }
    });

    await step('مودال‌ها باز و بسته می‌شوند', async () => {
      await page.click('[data-nav="devices"]'); await page.waitForTimeout(900);
      await page.click('[data-act="device-new"]');
      await page.waitForSelector('#modalBg.show', { timeout: 5000 });
      await page.click('#modalClose'); await page.waitForTimeout(400);
      if (await page.$('#modalBg.show')) throw new Error('مودال بسته نشد');
    });

    await step('فرم ویرایش کاربر مقادیر فعلی را حفظ می‌کند', async () => {
      await page.click('[data-nav="users"]'); await page.waitForTimeout(700);
      const user = await page.evaluate(async () => {
        const r = await fetch('/api/users');
        if (!r.ok) return null;
        const data = await r.json();
        return (data.items || [])[0] || null;
      });
      if (!user) throw new Error('کاربری برای آزمودن فرم ویرایش پیدا نشد');
      const edit = page.locator(`[data-act="user-edit"][data-id="${user.id}"]`);
      if (!await edit.count()) return;
      await edit.click();
      await page.waitForSelector('#modalBg.show', { timeout: 5000 });
      const values = {
        fullName: await page.inputValue('#uuFull'),
        role: await page.inputValue('#uuRole'),
        active: await page.isChecked('#uuActive'),
      };
      await page.click('#modalClose');
      if (values.fullName !== (user.full_name || '')) throw new Error('نام کامل خالی یا نادرست است');
      if (values.role !== user.role) throw new Error(`نقش ${values.role} به‌جای ${user.role} انتخاب شده`);
      if (values.active !== Boolean(user.is_active)) throw new Error('وضعیت فعال حساب نادرست است');
    });

    await step('فرم تغییر گذرواژه ناسازگاری را پیش از ارسال رد می‌کند', async () => {
      await page.click('[data-nav="settings"]'); await page.waitForTimeout(700);
      const card = page.locator('#accountCard');
      const fields = card.locator('input[type="password"]');
      if (await fields.count() !== 3) throw new Error('سه فیلد گذرواژه در فرم پیدا نشد');
      let sent = false;
      const onRequest = (request) => {
        if (request.url().includes('/api/change-password')) sent = true;
      };
      page.on('request', onRequest);
      try {
        await card.locator('[data-act="change-password"]').click();
        await page.waitForTimeout(200);
        const emptyMessage = await page.locator('#toasts .toast').last().innerText();
        if (sent) throw new Error('برای فیلدهای خالی درخواست ارسال شد');
        if (!emptyMessage.includes('هر سه')) throw new Error('فیلدهای خالی رد نشدند');

        await fields.nth(0).fill('current-not-submitted');
        await fields.nth(1).fill('New!Pass2026');
        await fields.nth(2).fill('Different!Pass2026');
        await card.locator('[data-act="change-password"]').click();
        await page.waitForTimeout(200);
        const mismatchMessage = await page.locator('#toasts .toast').last().innerText();
        if (sent) throw new Error('برای گذرواژه‌های ناهماهنگ درخواست ارسال شد');
        if (!mismatchMessage.includes('یکسان')) throw new Error('پیام ناهماهنگی نمایش داده نشد');
      } finally {
        page.off('request', onRequest);
      }
    });

    await step('تغییر پوسته روشن/تیره', async () => {
      const before = await page.evaluate(() => document.documentElement.dataset.theme);
      await page.click('#themeBtn'); await page.waitForTimeout(400);
      const after = await page.evaluate(() => document.documentElement.dataset.theme);
      if (before === after) throw new Error('پوسته تغییر نکرد');
      await page.click('#themeBtn'); await page.waitForTimeout(300);
    });
  }

  await step('بدون خطای کنسول', async () => {
    const real = [...new Set(errors)].filter((e) => !/status of (4|502)/.test(e));
    if (real.length) throw new Error(real.slice(0, 2).join(' | '));
  });

  await page.screenshot({ path: `/tmp/audit-${width}.png`, fullPage: false });
  await ctx.close();
}

await browser.close();
console.log(`\n══════════════════════════════`);
console.log(`  نتیجه: ${pass} موفق، ${fail} ناموفق`);
process.exit(fail ? 1 : 0);
