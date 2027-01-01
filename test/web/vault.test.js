'use strict';

const { chromium } = require('playwright');
const assert = require('node:assert/strict');
const fs = require('node:fs');

const base = process.env.LOWAAF_WEB_URL;
const email = 'vault-web@example.test';
const password = 'Local-Test-Password-2026!';
const attachment = Buffer.from('Disposable attachment contents');
const denied = [];
const launch = require('./browser-launch')();

async function dismissOnboarding(page) {
  const end = Date.now() + 30000;
  while (Date.now() < end) {
    for (const text of ['Add it later', 'Skip to web app', 'Skip']) {
      const item = page.getByText(text, {exact:true}).first();
      if (await item.isVisible().catch(() => false)) await item.click().catch(() => {});
    }
    if (await page.getByRole('link', {name:'Vaults', exact:true}).isVisible().catch(() => false)) return;
    await page.waitForTimeout(200);
  }
  throw new Error('Timed out waiting for vault navigation');
}

async function createCipher(page) {
  const pending = page.waitForResponse(r => r.request().method() === 'POST' && new URL(r.url()).pathname === '/api/ciphers');
  await page.getByText('Save', {exact:true}).last().click();
  const response = await pending;
  assert(response.ok(), 'cipher creation succeeded');
  const cipher = await response.json();
  assert(typeof cipher.data === 'string' && cipher.data.length > 0, 'V2 cipher uses the encrypted data field');
  assert.match(cipher.id, /^[0-9a-f-]{36}$/i, 'cipher has an ID');
  return cipher.id;
}

async function openItem(page, name) {
  await page.getByRole('row').filter({hasText:name}).getByRole('button', {name, exact:true}).click();
}

async function downloadAttachment(page) {
  const pending = page.waitForEvent('download');
  await page.getByRole('button', {name:'Download vault-test.txt'}).click();
  const download = await pending;
  assert(fs.readFileSync(await download.path()).equals(attachment), 'attachment decrypted to the expected bytes');
}

async function removeItem(page, name, id, permanently) {
  const row = page.getByRole('row').filter({hasText:name});
  await row.getByLabel('More options').click();
  await page.getByRole('menuitem', {name:permanently ? 'Permanently delete' : 'Delete', exact:true}).click();
  const pending = page.waitForResponse(r => {
    const method = r.request().method();
    const path = new URL(r.url()).pathname;
    return permanently
      ? (method === 'DELETE' && path === `/api/ciphers/${id}`) || (method === 'POST' && path === `/api/ciphers/${id}/delete`)
      : (method === 'PUT' || method === 'POST') && path === `/api/ciphers/${id}/delete`;
  });
  await page.getByRole('button', {name:'Yes', exact:true}).click();
  assert((await pending).ok(), permanently ? 'permanent deletion succeeded' : 'move to trash succeeded');
  await row.waitFor({state:'hidden'});
}

async function main() {
  const browser = await chromium.launch(launch);
  const context = await browser.newContext({ignoreHTTPSErrors:true, acceptDownloads:true});
  context.setDefaultTimeout(15000);
  context.on('response', response => {
    if (response.headers()['x-waf'] === 'block') denied.push(new URL(response.url()).pathname);
  });
  const page = await context.newPage();
  try {
    await page.goto(base, {waitUntil:'domcontentloaded'});
    await page.getByRole('link', {name:'Create account'}).click();
    await page.getByLabel(/Email address/).fill(email);
    await page.getByLabel('Name', {exact:true}).fill('Vault Test');
    await page.getByRole('button', {name:'Continue', exact:true}).click();
    await page.getByRole('textbox', {name:'Master password * (required)', exact:true}).fill(password);
    await page.getByRole('textbox', {name:/Confirm master password/}).fill(password);
    const registration = page.waitForResponse(r => r.request().method() === 'POST' && new URL(r.url()).pathname === '/identity/accounts/register/finish');
    await page.getByRole('button', {name:'Create account', exact:true}).click();
    const registrationReply = await registration;
    assert(registrationReply.ok(), 'registration succeeded');
    const registrationRequest = registrationReply.request().postDataJSON();
    assert(registrationRequest.accountKeys && registrationRequest.masterPasswordUnlock, 'web vault registered a V2 account');
    await dismissOnboarding(page);
    console.log('PASS web registration of a V2 account');

    await page.getByRole('button', {name:'Add item', exact:true}).click();
    await page.locator('[formcontrolname=name]').fill('LOWAAF Login');
    await page.locator('[formcontrolname=username]').fill('test-user');
    await page.locator('[formcontrolname=password]').fill('Disposable-Item-Password!');
    await page.locator('[formcontrolname=uri]').fill('https://example.test/login');
    const loginId = await createCipher(page);
    await page.getByRole('heading', {name:'View login'}).waitFor();
    await page.getByText('Edit', {exact:true}).last().click();
    await page.locator('[formcontrolname=username]').fill('updated-user');
    await page.locator('[formcontrolname=password]').fill('Updated-Disposable-Password!');
    await page.getByText('Save', {exact:true}).last().click();
    await page.getByRole('heading', {name:'View login'}).waitFor();
    await page.getByTestId('bit-dialog-dismiss').click();

    await page.getByRole('row').filter({hasText:'LOWAAF Login'}).getByLabel('More options').click();
    await page.getByRole('menuitem', {name:'Attachments'}).click();
    await page.locator('input[type=file]').setInputFiles({name:'vault-test.txt', mimeType:'text/plain', buffer:attachment});
    const uploaded = page.waitForResponse(r => r.request().method() === 'POST' && new URL(r.url()).pathname.startsWith(`/api/ciphers/${loginId}/attachment/`) && !new URL(r.url()).pathname.endsWith('/v2'));
    await page.getByRole('button', {name:'Upload', exact:true}).click();
    assert((await uploaded).ok(), 'attachment upload succeeded');
    await page.getByRole('heading', {name:'Add attachment', exact:true}).waitFor({state:'hidden'});
    await openItem(page, 'LOWAAF Login');
    await downloadAttachment(page);
    await page.getByTestId('bit-dialog-dismiss').click();
    console.log('PASS login create/update and attachment upload/download');

    await page.getByRole('button', {name:'Add', exact:true}).click();
    await page.getByRole('menuitem', {name:'Note', exact:true}).click();
    await page.locator('[formcontrolname=name]').fill('LOWAAF Note');
    await page.locator('[formcontrolname=notes]').fill('Disposable secure note content');
    const noteId = await createCipher(page);
    await page.getByRole('heading', {name:'View note'}).waitFor();
    await page.getByText('Edit', {exact:true}).last().click();
    await page.locator('[formcontrolname=notes]').fill('Updated disposable note');
    await page.getByText('Save', {exact:true}).last().click();
    await page.getByRole('heading', {name:'View note'}).waitFor();
    await page.getByTestId('bit-dialog-dismiss').click();

    await page.getByRole('button', {name:'Add', exact:true}).click();
    await page.getByRole('menuitem', {name:'Card', exact:true}).click();
    await page.locator('[formcontrolname=name]').fill('LOWAAF Card');
    await page.locator('[formcontrolname=cardholderName]').fill('Test Holder');
    await page.locator('[formcontrolname=number]').fill('4242424242424242');
    await page.locator('[formcontrolname=expYear]').fill('2030');
    await page.locator('[formcontrolname=code]').fill('123');
    const cardId = await createCipher(page);
    await page.getByRole('heading', {name:'View card'}).waitFor();
    await page.getByText('Edit', {exact:true}).last().click();
    await page.locator('[formcontrolname=cardholderName]').fill('Updated Holder');
    await page.locator('[formcontrolname=expYear]').fill('2031');
    await page.getByText('Save', {exact:true}).last().click();
    await page.getByRole('heading', {name:'View card'}).waitFor();
    await page.getByTestId('bit-dialog-dismiss').click();
    console.log('PASS V2 secure note and card create/update');

    await page.getByTestId('account-menu-button').click();
    await page.getByRole('menuitem', {name:'Log out'}).click();
    await page.getByRole('heading', {name:'Log in'}).waitFor();
    await page.getByLabel(/Email address/).fill(email);
    await page.getByRole('button', {name:'Continue', exact:true}).click();
    await page.getByRole('textbox', {name:'Master password * (required)', exact:true}).fill(password);
    const sync = page.waitForResponse(r => r.request().method() === 'GET' && new URL(r.url()).pathname === '/api/sync');
    await page.getByText('Log in', {exact:true}).last().click();
    assert((await sync).ok(), 'vault sync succeeded after logging in again');
    await dismissOnboarding(page);

    await openItem(page, 'LOWAAF Login');
    await downloadAttachment(page);
    await page.getByText('Edit', {exact:true}).last().click();
    assert((await page.locator('[formcontrolname=username]').inputValue()) === 'updated-user', 'updated username persisted');
    assert((await page.locator('[formcontrolname=password]').inputValue()) === 'Updated-Disposable-Password!', 'updated password persisted and decrypted');
    assert((await page.locator('[formcontrolname=uri]').inputValue()) === 'https://example.test/login', 'login URI persisted');
    await page.getByText('Cancel', {exact:true}).last().click();
    await page.getByTestId('bit-dialog-dismiss').click();

    await openItem(page, 'LOWAAF Note');
    await page.getByText('Edit', {exact:true}).last().click();
    assert((await page.locator('[formcontrolname=notes]').inputValue()) === 'Updated disposable note', 'updated secure note persisted and decrypted');
    await page.getByText('Cancel', {exact:true}).last().click();
    await page.getByTestId('bit-dialog-dismiss').click();

    await openItem(page, 'LOWAAF Card');
    await page.getByText('Edit', {exact:true}).last().click();
    assert((await page.locator('[formcontrolname=cardholderName]').inputValue()) === 'Updated Holder', 'updated cardholder persisted and decrypted');
    assert((await page.locator('[formcontrolname=number]').inputValue()) === '4242424242424242', 'card number persisted and decrypted');
    assert((await page.locator('[formcontrolname=code]').inputValue()) === '123', 'card code persisted and decrypted');
    assert((await page.locator('[formcontrolname=expYear]').inputValue()) === '2031', 'updated card expiry persisted');
    await page.getByText('Cancel', {exact:true}).last().click();
    await page.getByTestId('bit-dialog-dismiss').click();
    console.log('PASS sync and decryption of updated items and attachment after logout/login');

    const items = [
      {name:'LOWAAF Login', id:loginId},
      {name:'LOWAAF Note', id:noteId},
      {name:'LOWAAF Card', id:cardId},
    ];
    for (const item of items) await removeItem(page, item.name, item.id, false);
    await page.getByRole('button', {name:'Filter: Trash'}).click();
    for (const item of items) await removeItem(page, item.name, item.id, true);
    console.log('PASS move to trash and permanently delete all test items');
    assert.deepEqual(denied, [], 'no browser requests blocked by LOWAAF');
  } finally {
    await context.close();
    await browser.close();
  }
}

main().catch(error => {
  console.error(error.stack || error);
  if (denied.length) console.error('WAF blocked paths:', denied);
  process.exitCode = 1;
});
