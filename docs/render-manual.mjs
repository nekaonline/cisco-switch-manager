/**
 * تبدیل راهنمای کاربری HTML به PDF با Playwright (چاپ واقعی مرورگر، بدون
 * وابستگی به کتابخانه PDF جداگانه؛ فونت وزیرمتن محلی به‌درستی رندر می‌شود).
 */
import { chromium } from 'playwright-core';
import path from 'path';
import { fileURLToPath } from 'url';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const htmlPath = path.join(__dirname, 'user-manual.html');
const pdfPath = path.join(__dirname, 'user-manual.pdf');

const browser = await chromium.launch({
  executablePath: process.env.CHROME_PATH || undefined,
  args: ['--no-sandbox'],
});
const page = await browser.newPage();
await page.goto('file://' + htmlPath, { waitUntil: 'networkidle' });
await page.evaluate(() => document.fonts.ready);
await page.pdf({
  path: pdfPath,
  format: 'A4',
  printBackground: true,
  margin: { top: '0', bottom: '0', left: '0', right: '0' },
});
await browser.close();
console.log('PDF written to', pdfPath);
