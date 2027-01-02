'use strict';

// Exercise the web client's V2 password change and account-key rotation through LOWAAF.
const { chromium } = require('playwright');
const assert = require('node:assert/strict');
const launch = require('./browser-launch')();
const base = process.env.LOWAAF_WEB_URL;
const email = `rotation-${Date.now()}@example.test`;
const oldPassword = 'Local-Test-Password-2026!';
const newPassword = 'Updated-Local-Test-Password-2026!';

async function ready(page) {
  for (let i = 0; i < 150; i++) {
    for (const text of ['Add it later', 'Skip to web app', 'Skip']) {
      const button = page.getByText(text, {exact:true}).first();
      if (await button.isVisible().catch(() => false)) await button.click().catch(() => {});
    }
    if (await page.getByRole('link', {name:'Vaults', exact:true}).isVisible().catch(() => false)) return;
    await page.waitForTimeout(200);
  }
  throw new Error('Timed out waiting for vault navigation');
}

async function main() {
  const browser = await chromium.launch(launch);
  const context = await browser.newContext({ignoreHTTPSErrors:true});
  context.setDefaultTimeout(20000);
  const page = await context.newPage();
  const denied = [];
  context.on('response', r => {
    if (r.headers()['x-waf'] === 'block') denied.push(new URL(r.url()).pathname);
  });
  try {
    await page.goto(base, {waitUntil:'domcontentloaded'});
    await page.getByRole('link', {name:'Create account'}).click();
    await page.getByLabel(/Email address/).fill(email);
    await page.getByLabel('Name', {exact:true}).fill('Rotation Test');
    await page.getByRole('button', {name:'Continue', exact:true}).click();
    await page.getByRole('textbox', {name:'Master password * (required)', exact:true}).fill(oldPassword);
    await page.getByRole('textbox', {name:/Confirm master password/}).fill(oldPassword);
    const registration = page.waitForResponse(r => r.request().method() === 'POST' && new URL(r.url()).pathname === '/identity/accounts/register/finish');
    await page.getByRole('button', {name:'Create account', exact:true}).click();
    const registered = await registration;
    assert(registered.ok(), 'registration succeeded');
    assert(registered.request().postDataJSON().accountKeys, 'registered an account using V2 keys');
    await ready(page);
    await page.getByRole('button', {name:'Add item', exact:true}).click();
    await page.locator('[formcontrolname=name]').fill('Rotation regression item');
    await page.locator('[formcontrolname=username]').fill('rotation-regression-user');
    await page.locator('[formcontrolname=password]').fill('Disposable-Vault-Password!');
    const creation = page.waitForResponse(r => r.request().method() === 'POST' && new URL(r.url()).pathname === '/api/ciphers');
    await page.getByText('Save', {exact:true}).last().click();
    const created = await creation;
    assert(created.ok(), 'cipher creation succeeded');
    const cipher = await created.json();
    assert(cipher.id && cipher.data, 'stored a V2 cipher');
    await page.getByRole('heading', {name:'View login'}).waitFor();
    await page.getByTestId('bit-dialog-dismiss').click();
    console.log('PASS V2 account and encrypted item creation');

    await page.getByRole('link', {name:'Settings', exact:true}).click();
    await page.getByRole('link', {name:'Security', exact:true}).click();
    await page.getByRole('link', {name:'Master password', exact:true}).click();
    await page.getByLabel(/^Current master password/).fill(oldPassword);
    await page.getByLabel(/^New master password/).fill(newPassword);
    await page.getByLabel(/^Confirm new master password/).fill(newPassword);
    await page.getByRole('checkbox', {name:/Also rotate my account.s encryption key/}).check();
    await page.getByRole('button', {name:'Yes', exact:true}).click();
    const rotation = page.waitForResponse(r => r.request().method() === 'POST' && new URL(r.url()).pathname === '/api/accounts/key-management/rotate-user-account-keys');
    await page.getByRole('button', {name:'Change master password', exact:true}).click();
    assert((await rotation).ok(), 'password change and account key rotation succeeded');
    await page.getByRole('heading', {name:'Log in'}).waitFor();
    console.log('PASS password change and account key rotation');

    await page.getByLabel(/Email address/).fill(email);
    await page.getByRole('button', {name:'Continue', exact:true}).click();
    await page.getByRole('textbox', {name:'Master password * (required)', exact:true}).fill(newPassword);
    const sync = page.waitForResponse(r => r.request().method() === 'GET' && new URL(r.url()).pathname === '/api/sync');
    await page.getByRole('button', {name:'Log in', exact:true}).click();
    const synced = await sync;
    assert(synced.ok(), 'vault sync succeeded with the new password');
    const snapshot = await synced.json();
    const rotated = snapshot.ciphers.find(item => item.id === cipher.id);
    assert(rotated && rotated.data, 'rotated V2 cipher is present in sync');
    assert(cipher.key && rotated.key && rotated.key !== cipher.key, 'cipher key was rewrapped during rotation');
    await ready(page);
    await page.getByRole('row').filter({hasText:'Rotation regression item'}).getByRole('button', {name:'Rotation regression item', exact:true}).click();
    await page.getByText('Edit', {exact:true}).last().click();
    assert.equal(await page.locator('[formcontrolname=username]').inputValue(), 'rotation-regression-user', 'rotated username decrypted');
    assert.equal(await page.locator('[formcontrolname=password]').inputValue(), 'Disposable-Vault-Password!', 'rotated password decrypted');
    console.log('PASS new-password login and rotated vault item decryption');
    assert.deepEqual(denied, [], 'no browser requests were blocked by LOWAAF');
  } finally {
    await context.close();
    await browser.close();
  }
}
main().catch(error => { console.error(error); process.exitCode = 1; });
