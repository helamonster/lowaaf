'use strict';
const { chromium } = require('playwright');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');

const base = process.env.LOWAAF_WEB_URL;
const maildir = path.join(process.env.LOWAAF_WEB_TMP, 'mail');
const email = 'owner@example.test';
const password = 'Local-Test-Password-2026!';
const recipient = 'recipient@example.test';
const updated = 'updated@example.test';
const message = 'Disposable LOWAAF Send test content';
const wafDenials = [];
const launch = { headless: process.env.LOWAAF_WEB_HEADFUL !== '1', args: ['--no-sandbox'] };
if (process.env.CHROME_EXECUTABLE_PATH) launch.executablePath = process.env.CHROME_EXECUTABLE_PATH;

async function waitFor(fn, label, timeout = 15000) {
  const deadline = Date.now() + timeout;
  while (Date.now() < deadline) {
    const result = await fn();
    if (result) return result;
    await new Promise(r => setTimeout(r, 250));
  }
  throw new Error(`Timed out waiting for ${label}`);
}
function messages(address) {
  return fs.readdirSync(maildir).filter(f => f.endsWith('.eml')).map(f => fs.readFileSync(path.join(maildir, f), 'utf8'))
    .filter(m => /^subject:.*verification code/im.test(m) && m.toLowerCase().includes(address));
}
async function verificationCode(address, previous) {
  const mail = await waitFor(() => messages(address).find(m => !previous.includes(m)), 'verification email');
  const code = mail.match(/verification code is:\s*(\d{6})/i);
  assert(code, 'verification email contains a six-digit code');
  return code[1];
}
async function context(browser) {
  const c = await browser.newContext({ ignoreHTTPSErrors: true, acceptDownloads: true });
  c.setDefaultTimeout(12000);
  c.on('response', res => {
    if (res.headers()['x-waf'] === 'block') wafDenials.push(new URL(res.url()).pathname);
  });
  return c;
}
async function clickText(page, text) {
  await page.getByText(text, {exact: true}).last().click();
}
async function login(page) {
  await page.goto(base, {waitUntil: 'domcontentloaded'});
  await page.getByLabel(/Email address/).fill(email);
  await clickText(page, 'Continue');
  await page.getByLabel(/Master password/).fill(password);
  await clickText(page, 'Log in');
  // New web-vault accounts can show an extension prompt and a welcome tour.
  await waitFor(async () => {
    for (const label of ['Add it later', 'Skip to web app', 'Skip']) {
      const button = page.getByText(label, {exact: true}).first();
      if (await button.isVisible().catch(() => false)) await button.click().catch(() => {});
    }
    return page.getByRole('link', {name: 'Send', exact: true}).isVisible().catch(() => false);
  }, 'vault navigation', 30000);
  await page.getByRole('link', {name: 'Send', exact: true}).click();
}
async function createSend(page, name, protection, kind = 'Text') {
  await page.getByRole('button', {name: /\bCreate/}).first().click();
  await page.getByRole('menuitem', {name: kind, exact: true}).click();
  await page.locator('[formcontrolname=name]').fill(name);
  if (kind === 'Text') await page.locator('[formcontrolname=text]').fill(message);
  else await page.locator('input[type=file]').setInputFiles({name:'test.txt', mimeType:'text/plain', buffer:Buffer.from(message)});
  if (protection !== 'none') {
    await page.getByRole('combobox', {name: 'Who can view'}).click();
    await page.getByRole('option', {name: protection === 'email' ? 'Specific people' : 'Anyone with a password set by you'}).click();
    if (protection === 'email') await page.locator('[formcontrolname=emails]').fill(recipient);
    else await page.locator('[formcontrolname=password]').fill('Send-Password-123!');
  }
  await clickText(page, 'Save');
  const link = page.locator('input[readonly]');
  await link.waitFor({state:'visible', timeout:30000});
  const url = await link.inputValue();
  assert(url.startsWith(base + '/#/send/'), 'created Send has a local link');
  await page.getByRole('button', {name:'Close', exact:true}).last().click();
  return url;
}
async function open(browser, url) {
  const c = await context(browser);
  const page = await c.newPage();
  await page.goto(url, {waitUntil:'domcontentloaded'});
  return {c, page};
}
async function viewText(page) {
  await page.getByRole('heading', {name:'View Send', exact:true}).waitFor();
  assert.equal(await page.locator('textarea').inputValue(), message);
}
async function requestCode(page, address) {
  await page.locator('input[type=text]').fill(address);
  await clickText(page, 'Send code');
  await page.locator('input[type=text]').waitFor();
}
async function enterCode(page, code) {
  await page.locator('input[type=text]').fill(code);
  await clickText(page, 'View Send');
}
async function main() {
  const browser = await chromium.launch(launch);
  try {
    const owner = await context(browser);
    const page = await owner.newPage();
    await login(page);
    const unrestricted = await createSend(page, 'Unrestricted test', 'none');
    let r = await open(browser, unrestricted);
    await viewText(r.page); await r.c.close();
    console.log('PASS unrestricted text Send');

    const protectedUrl = await createSend(page, 'Password test', 'password');
    r = await open(browser, protectedUrl);
    await r.page.locator('input[type=password]').fill('incorrect password');
    await clickText(r.page, 'Continue');
    await r.page.getByText(/Invalid password/).waitFor();
    await r.page.locator('input[type=password]').fill('Send-Password-123!');
    await clickText(r.page, 'Continue');
    await viewText(r.page); await r.c.close();
    console.log('PASS password-protected text Send and incorrect password');

    const restricted = await createSend(page, 'Email test', 'email');
    r = await open(browser, restricted);
    const outsiderBefore = messages('outsider@example.test').length;
    await requestCode(r.page, 'outsider@example.test');
    await new Promise(resolve => setTimeout(resolve, 1500));
    assert.equal(messages('outsider@example.test').length, outsiderBefore, 'unlisted recipient received no code');
    await enterCode(r.page, '000000');
    await r.page.getByText(/Invalid verification code/).waitFor();
    await r.c.close();
    r = await open(browser, restricted);
    let before = messages(recipient);
    await requestCode(r.page, recipient);
    let code = await verificationCode(recipient, before);
    await enterCode(r.page, code === '000000' ? '111111' : '000000');
    await r.page.getByText(/Invalid verification code/).waitFor();
    await enterCode(r.page, code);
    await viewText(r.page); await r.c.close();
    console.log('PASS email-restricted text Send, unauthorized recipient and invalid code');

    await page.getByRole('button', {name:/Email test/}).click();
    await clickText(page, 'Edit');
    await page.locator('[formcontrolname=emails]').fill(updated);
    await clickText(page, 'Save');
    await page.getByText('Item saved').waitFor();
    await page.getByTestId('bit-dialog-dismiss').click();
    r = await open(browser, restricted);
    before = messages(updated);
    await requestCode(r.page, updated);
    code = await verificationCode(updated, before);
    await enterCode(r.page, code);
    await viewText(r.page); await r.c.close();
    r = await open(browser, restricted);
    const removedBefore = messages(recipient).length;
    await requestCode(r.page, recipient);
    await new Promise(resolve => setTimeout(resolve, 1500));
    assert.equal(messages(recipient).length, removedBefore, 'removed recipient received no new code');
    await r.c.close();
    console.log('PASS updated email recipient and removed recipient');

    const fileUrl = await createSend(page, 'File test', 'email', 'File');
    r = await open(browser, fileUrl);
    before = messages(recipient);
    await requestCode(r.page, recipient);
    code = await verificationCode(recipient, before);
    await enterCode(r.page, code);
    await r.page.getByRole('heading', {name:'View Send', exact:true}).waitFor();
    const downloadPromise = r.page.waitForEvent('download');
    await r.page.getByRole('button', {name:/download/i}).click();
    const download = await downloadPromise;
    const downloadedPath = await download.path();
    assert.equal(fs.readFileSync(downloadedPath, 'utf8'), message);
    await r.c.close();
    console.log('PASS email-restricted file Send upload and download');
    assert.deepEqual(wafDenials, [], 'no browser requests were blocked by LOWAAF');
    await owner.close();
  } finally { await browser.close(); }
}
main().catch(err => { console.error(err.stack || err); if (wafDenials.length) console.error('WAF blocked paths:', wafDenials); process.exitCode = 1; });
