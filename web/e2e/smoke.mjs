// Browser smoke test for the embedded console. Requires puppeteer-core and a
// running rock with a FRESH state dir (so the setup screen is shown):
//
//   ./bin/rock run -c examples/p5.conf --api-only --state-dir /tmp/rock-e2e &
//   cd web && npm install
//   E2E_BASE=http://127.0.0.1:19527 CHROME_PATH=/usr/bin/google-chrome npm run e2e
//
// Set config_write: true in the config to exercise the config-source editor.

import fs from 'node:fs';
import puppeteer from 'puppeteer-core';

const BASE = process.env.E2E_BASE || 'http://127.0.0.1:19527';
const CANDIDATES = [
  process.env.CHROME_PATH,
  '/usr/bin/google-chrome',
  '/usr/bin/chromium',
  '/opt/google/chrome/chrome',
  '/Applications/Google Chrome.app/Contents/MacOS/Google Chrome',
].filter(Boolean);
const executablePath = CANDIDATES.find((p) => fs.existsSync(p));
if (!executablePath) {
  console.error('no Chrome/Chromium found; set CHROME_PATH');
  process.exit(2);
}

const errors = [];
const browser = await puppeteer.launch({
  executablePath,
  headless: true,
  args: ['--no-sandbox', '--disable-dev-shm-usage'],
});
const page = await browser.newPage();
await page.setViewport({ width: 1366, height: 900 });
page.on('pageerror', (e) => errors.push('pageerror: ' + e.message));
page.on('console', (m) => { if (m.type() === 'error') errors.push('console: ' + m.text()); });

await page.goto(BASE + '/ui/', { waitUntil: 'networkidle0' });
await page.waitForSelector('.auth-card', { timeout: 10000 });
const setupTitle = await page.$eval('.auth-card h1', (el) => el.textContent.trim());
if (!setupTitle.includes('创建管理员')) throw new Error('expected setup screen, got ' + setupTitle);

const userInput = await page.$('.auth-card input[autocomplete="username"]');
await userInput.click({ clickCount: 3 });
await userInput.type('admin');
const pws = await page.$$('.auth-card input[autocomplete="new-password"]');
await pws[0].type('rock-admin-123');
await pws[1].type('rock-admin-123');
await page.evaluate(() => {
  [...document.querySelectorAll('button')].find((b) => b.textContent.includes('初始化并登录')).click();
});
await page.waitForSelector('.code-box', { timeout: 10000 });
const recovery = await page.$eval('.code-box', (el) => el.textContent.trim());
await page.evaluate(() => {
  [...document.querySelectorAll('button')].find((b) => b.textContent.includes('我已保存')).click();
});
await page.waitForSelector('.shell', { timeout: 10000 });
await page.waitForFunction(() => document.body.innerText.includes('配置版本'), { timeout: 10000 });

const navCount = await page.$$eval('.nav a', (links) => links.length);
const hit = await page.$eval('.nav a', (el) => parseFloat(getComputedStyle(el).minHeight));
const tabular = await page.evaluate(() => getComputedStyle(document.body).fontVariantNumeric);
const accent = await page.evaluate(() => getComputedStyle(document.documentElement).getPropertyValue('--ds-accent').trim());
const who = await page.$eval('.who', (el) => el.innerText.trim());
const overviewText = await page.$eval('.content', (el) => el.innerText);
await page.screenshot({ path: '/tmp/ui-dashboard.png', fullPage: true });

await page.click('a[href="#/settings"]');
await page.waitForFunction(() => document.querySelector('.content h1')?.textContent.includes('设置'), { timeout: 5000 });
await page.waitForSelector('input[type="number"]');
const first = await page.$('input[type="number"]');
await first.click({ clickCount: 3 });
await first.type('7');
await page.evaluate(() => {
  [...document.querySelectorAll('button')].find((b) => b.textContent.includes('保存登录设置')).click();
});
await page.waitForSelector('.toast', { timeout: 5000 });
const toastText = await page.$eval('.toast', (el) => el.textContent.trim());
const settingsText = await page.$eval('.content', (el) => el.innerText);
const deleteButtonWidth = await page.$eval('.field-row .btn', (el) => el.getBoundingClientRect().width);
const deleteButtonText = await page.$eval('.field-row .btn', (el) => el.innerText.trim());
await page.screenshot({ path: '/tmp/ui-settings.png', fullPage: true });

let configValid = '';
if (await page.$('.textarea')) {
  await page.evaluate(() => {
    [...document.querySelectorAll('button')].find((b) => b.textContent.includes('校验')).click();
  });
  await page.waitForFunction(() => document.body.innerText.includes('校验通过'), { timeout: 5000 });
  configValid = 'ok';
}

await page.click('a[href="#/account"]');
await page.waitForFunction(() => document.querySelector('.content h1')?.textContent.includes('账户'), { timeout: 5000 });
await page.waitForSelector('table');
const accountText = await page.$eval('.content', (el) => el.innerText);
await page.screenshot({ path: '/tmp/ui-account.png', fullPage: true });

await page.click('a[href="#/dns"]');
await page.waitForFunction(() => document.querySelector('.content h1')?.textContent.includes('DNS'), { timeout: 5000 });
const dnsText = await page.$eval('.content', (el) => el.innerText);

await page.evaluate(() => {
  [...document.querySelectorAll('button')].find((b) => b.textContent.includes('退出登录')).click();
});
await page.waitForSelector('.auth-card', { timeout: 5000 });
const loginUser = await page.$('.auth-card input[autocomplete="username"]');
await loginUser.type('admin');
await page.type('.auth-card input[autocomplete="current-password"]', 'rock-admin-123');
await page.evaluate(() => {
  [...document.querySelectorAll('button')].find((b) => b.textContent.trim() === '登录').click();
});
await page.waitForSelector('.shell', { timeout: 10000 });
const reloginOK = await page.$eval('.who', (el) => el.innerText.trim());

console.log(JSON.stringify({
  setupTitle,
  recoveryLength: recovery.length,
  navCount,
  navMinHeight: hit,
  fontVariantNumeric: tabular,
  accent,
  who,
  overviewHasCards: overviewText.includes('运行时长') && overviewText.includes('DNS 缓存'),
  toastText,
  settingsHasAuth: settingsText.includes('登录与会话') && settingsText.includes('DNS 上游') && settingsText.includes('出站组') && settingsText.includes('配置源'),
  deleteButtonWidth,
  deleteButtonText,
  configValid,
  accountHasSessions: accountText.includes('会话') && accountText.includes('API token'),
  dnsHasUpstreams: dnsText.includes('上游') && dnsText.includes('查询测试'),
  reloginOK,
  errors,
}, null, 2));

await browser.close();
if (errors.length) process.exit(1);
