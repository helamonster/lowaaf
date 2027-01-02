'use strict';

// Real web-vault authentication through LOWAAF with a disposable virtual authenticator.
const { chromium } = require('playwright');
const assert = require('node:assert/strict');
const launch = require('./browser-launch')();
const base = process.env.LOWAAF_WEB_URL;
const email = `authentication-${Date.now()}@example.test`;
const password = 'Local-Test-Password-2026!';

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

async function settings(page, tab) {
  await page.getByRole('link', {name:'Settings', exact:true}).click();
  await page.getByRole('link', {name:'Security', exact:true}).click();
  await page.getByRole('link', {name:tab, exact:true}).click();
}

async function confirmIdentity(page) {
  const dialog = page.getByRole('dialog');
  await dialog.getByLabel(/Master password/).fill(password);
  await dialog.getByRole('button', {name:'Continue', exact:true}).click();
}

async function logout(page) {
  await page.getByTestId('account-menu-button').click();
  await page.getByRole('menuitem', {name:'Log out'}).click();
  await page.getByRole('heading', {name:'Log in'}).waitFor();
}

async function main() {
  const browser = await chromium.launch(launch);
  const context = await browser.newContext({ignoreHTTPSErrors:true});
  context.setDefaultTimeout(15000);
  const page = await context.newPage();
  const denied = [];
  context.on('response', r => {
    if (r.headers()['x-waf'] === 'block') denied.push(new URL(r.url()).pathname);
  });
  try {
    const cdp = await context.newCDPSession(page);
    await cdp.send('WebAuthn.enable');
    const {authenticatorId} = await cdp.send('WebAuthn.addVirtualAuthenticator', {options:{
      protocol:'ctap2', ctap2Version:'ctap2_1', transport:'internal', hasResidentKey:true,
      hasPrf:true, hasUserVerification:true, isUserVerified:true, automaticPresenceSimulation:true,
    }});
    await page.goto(base, {waitUntil:'domcontentloaded'});
    await page.getByRole('link', {name:'Create account'}).click();
    await page.getByLabel(/Email address/).fill(email);
    await page.getByLabel('Name', {exact:true}).fill('Authentication Test');
    await page.getByRole('button', {name:'Continue', exact:true}).click();
    await page.getByRole('textbox', {name:'Master password * (required)', exact:true}).fill(password);
    await page.getByRole('textbox', {name:/Confirm master password/}).fill(password);
    const registration = page.waitForResponse(r => r.request().method() === 'POST' && new URL(r.url()).pathname === '/identity/accounts/register/finish');
    await page.getByRole('button', {name:'Create account', exact:true}).click();
    assert((await registration).ok(), 'V2 registration succeeded');
    await ready(page);
    await page.getByRole('button', {name:'Add item', exact:true}).click();
    await page.locator('[formcontrolname=name]').fill('Authentication regression item');
    await page.locator('[formcontrolname=username]').fill('passkey-regression-user');
    await page.getByText('Save', {exact:true}).last().click();
    await page.getByRole('heading', {name:'View login'}).waitFor();
    await page.getByTestId('bit-dialog-dismiss').click();

    await settings(page, 'Master password');
    await page.getByRole('button', {name:'Turn on Log in with passkey'}).click();
    await confirmIdentity(page);
    const dialog = page.getByRole('dialog');
    await dialog.getByText('Passkey successfully created!').waitFor();
    await dialog.getByLabel('Name', {exact:true}).fill('LOWAAF login passkey');
    const creation = page.waitForResponse(r => r.request().method() === 'POST' && new URL(r.url()).pathname === '/api/webauthn');
    await dialog.getByRole('button', {name:'Turn on', exact:true}).click();
    assert((await creation).ok(), 'passkey creation succeeded');
    await page.getByText('Used for encryption', {exact:true}).waitFor();
    assert.equal((await cdp.send('WebAuthn.getCredentials', {authenticatorId})).credentials.length, 1);
    console.log('PASS passkey enrollment with PRF vault encryption');

    await logout(page);
    const token = page.waitForResponse(r => r.request().method() === 'POST' && new URL(r.url()).pathname === '/identity/connect/token' && r.ok());
    await page.getByRole('button', {name:'Log in with passkey'}).click();
    assert((await token).ok(), 'passkey login succeeded');
    await ready(page);
    await page.getByRole('row').filter({hasText:'Authentication regression item'}).getByRole('button', {name:'Authentication regression item', exact:true}).click();
    await page.getByText('Edit', {exact:true}).last().click();
    assert.equal(await page.locator('[formcontrolname=username]').inputValue(), 'passkey-regression-user', 'PRF login unlocked the existing vault');
    await page.getByText('Cancel', {exact:true}).last().click();
    await page.getByTestId('bit-dialog-dismiss').click();
    console.log('PASS passkey login and PRF vault decryption');

    await settings(page, 'Two-step login');
    await page.locator('bit-item').filter({hasText:"Use your device's biometrics"}).getByRole('button', {name:'Manage'}).click();
    await confirmIdentity(page);
    await dialog.getByLabel(/^Name/).fill('LOWAAF two-step key');
    await dialog.getByRole('button', {name:'Read key'}).click();
    await dialog.getByText(/Use the "Save" button below/).waitFor();
    const setup = page.waitForResponse(r => r.request().method() === 'PUT' && new URL(r.url()).pathname === '/api/two-factor/webauthn');
    await dialog.getByRole('button', {name:'Save', exact:true}).click();
    assert((await setup).ok(), 'WebAuthn two-step enrollment succeeded');
    await dialog.waitFor({state:'hidden'});
    console.log('PASS WebAuthn two-step enrollment');

    await logout(page);
    await page.getByLabel(/Email address/).fill(email);
    await page.getByRole('button', {name:'Continue', exact:true}).click();
    await page.getByRole('textbox', {name:'Master password * (required)', exact:true}).fill(password);
    const factor = page.waitForResponse(r => {
      if (new URL(r.url()).pathname !== '/identity/connect/token' || !r.ok()) return false;
      const params = new URLSearchParams(r.request().postData());
      return params.get('twoFactorProvider') === '7' && !!params.get('twoFactorToken');
    });
    await page.getByRole('button', {name:'Log in', exact:true}).click();
    assert((await factor).ok(), 'login used WebAuthn two-step provider');
    await ready(page);
    console.log('PASS password login with WebAuthn two-step verification');

    await settings(page, 'Master password');
    await page.getByRole('button', {name:'Remove LOWAAF login passkey'}).click();
    await dialog.getByLabel(/Master password/).fill(password);
    const deletion = page.waitForResponse(r => r.request().method() === 'POST' && /^\/api\/webauthn\/[^/]+\/delete$/.test(new URL(r.url()).pathname));
    await dialog.getByRole('button', {name:'Remove', exact:true}).click();
    assert((await deletion).ok(), 'passkey deletion succeeded');
    await page.getByRole('button', {name:'Turn on Log in with passkey'}).waitFor();
    console.log('PASS login passkey removal');
    await settings(page, 'Two-step login');
    await page.locator('bit-item').filter({hasText:"Use your device's biometrics"}).getByRole('button', {name:'Manage'}).click();
    await confirmIdentity(page);
    await dialog.getByText('LOWAAF two-step key').waitFor();
    await dialog.getByRole('button', {name:'Deactivate all keys'}).click();
    const disabled = page.waitForResponse(r => r.request().method() === 'DELETE' && new URL(r.url()).pathname === '/api/two-factor/webauthn/all');
    await page.getByRole('button', {name:'Yes', exact:true}).click();
    assert((await disabled).ok(), 'WebAuthn two-step deactivation succeeded');
    await dialog.waitFor({state:'hidden'});
    console.log('PASS WebAuthn two-step deactivation');
    assert.deepEqual(denied, [], 'no browser requests were blocked by LOWAAF');
  } finally {
    await context.close();
    await browser.close();
  }
}
main().catch(error => { console.error(error); process.exitCode = 1; });
