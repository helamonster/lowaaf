'use strict';
const assert = require('node:assert/strict');
const { chromium } = require('playwright');
const { decode } = require('@msgpack/msgpack');

const base = process.env.LOWAAF_WEB_URL;
const password = 'Local-Test-Password-2026!';
const launch = { headless: process.env.LOWAAF_WEB_HEADFUL !== '1', args: ['--no-sandbox'] };
if (process.env.CHROME_EXECUTABLE_PATH) launch.executablePath = process.env.CHROME_EXECUTABLE_PATH;
const denials = [];

async function waitFor(fn, description, timeout = 20000) {
  const deadline = Date.now() + timeout;
  while (Date.now() < deadline) {
    const value = await fn();
    if (value) return value;
    await new Promise(resolve => setTimeout(resolve, 100));
  }
  throw new Error(`Timed out waiting for ${description}`);
}

// SignalR's binary transport prefixes each MessagePack message with a
// variable-length size. A WebSocket message can contain partial or multiple
// SignalR messages, so keep a buffer per connection.
function captureNotifications(page) {
  const state = { connections: [], events: [], errors: [] };
  page.on('websocket', socket => {
    if (new URL(socket.url()).pathname !== '/notifications/hub') return;
    const connection = { handshake: false, acknowledged: false, closed: false, pending: Buffer.alloc(0) };
    state.connections.push(connection);
    socket.on('close', () => { connection.closed = true; });
    socket.on('socketerror', () => { state.errors.push('notification WebSocket error'); });
    socket.on('framesent', frame => {
      if (typeof frame.payload !== 'string') return;
      try {
        const hello = JSON.parse(frame.payload.replace(/\x1e$/, ''));
        if (hello.protocol === 'messagepack' && hello.version === 1) connection.handshake = true;
      } catch (_) { /* Other client frames are not handshakes. */ }
    });
    socket.on('framereceived', frame => {
      const data = Buffer.isBuffer(frame.payload) ? frame.payload : Buffer.from(frame.payload);
      if (!connection.acknowledged && data.toString('utf8') === '{}\x1e') {
        connection.acknowledged = true;
        return;
      }
      connection.pending = Buffer.concat([connection.pending, data]);
      while (connection.pending.length) {
        let size = 0, shift = 0, offset = 0, complete = false;
        while (offset < connection.pending.length && offset < 5) {
          const part = connection.pending[offset++];
          size += (part & 0x7f) * 2 ** shift;
          if (!(part & 0x80)) { complete = true; break; }
          shift += 7;
        }
        if (!complete) {
          if (offset === 5) state.errors.push('invalid SignalR length prefix');
          return;
        }
        if (size > 1024 * 1024) { state.errors.push('oversized SignalR message'); return; }
        if (connection.pending.length < offset + size) return;
        const encoded = connection.pending.subarray(offset, offset + size);
        connection.pending = connection.pending.subarray(offset + size);
        try {
          const msg = decode(encoded);
          if (Array.isArray(msg) && msg[0] === 1 && msg[3] === 'ReceiveMessage' && Array.isArray(msg[4])) {
            const event = msg[4][0];
            if (event && event.Payload) state.events.push({ type: event.Type, id: event.Payload.Id });
          }
        } catch (_) { state.errors.push('invalid MessagePack notification'); }
      }
    });
  });
  return state;
}

async function newClient(browser, email) {
  const context = await browser.newContext({ ignoreHTTPSErrors: true });
  context.setDefaultTimeout(12000);
  context.on('response', response => {
    if (response.headers()['x-waf'] === 'block') denials.push(new URL(response.url()).pathname);
  });
  const page = await context.newPage();
  const notifications = captureNotifications(page);
  await page.goto(base, {waitUntil: 'domcontentloaded'});
  await page.getByLabel(/Email address/).fill(email);
  await page.getByText('Continue', {exact: true}).last().click();
  await page.getByLabel(/Master password/).fill(password);
  await page.getByText('Log in', {exact: true}).last().click();
  await waitFor(async () => {
    for (const text of ['Add it later', 'Skip to web app', 'Skip']) {
      const button = page.getByText(text, {exact: true}).first();
      if (await button.isVisible().catch(() => false)) await button.click().catch(() => {});
    }
    return page.getByRole('link', {name: 'Vaults', exact: true}).isVisible().catch(() => false);
  }, 'vault navigation', 30000);
  await waitFor(() => notifications.connections.some(c => c.handshake && c.acknowledged && !c.closed),
    'authenticated SignalR handshake');
  return { context, page, notifications };
}

async function main() {
  const browser = await chromium.launch(launch);
  try {
    const actor = await newClient(browser, 'owner@example.test');
    const observer = await newClient(browser, 'owner@example.test');
    const outsider = await newClient(browser, 'other@example.test');
    // Navigate to the list before changing anything, then never reload it.
    await observer.page.getByRole('link', {name:'Vaults', exact:true}).click();
    await outsider.page.getByRole('link', {name:'Vaults', exact:true}).click();
    const initialName = 'Notification test item';
    const updatedName = 'Notification test item updated';
    await actor.page.getByRole('button', {name:/Add item/}).first().click();
    await actor.page.locator('[formcontrolname=name]').fill(initialName);
    const createdResponse = actor.page.waitForResponse(r => r.request().method() === 'POST' && new URL(r.url()).pathname === '/api/ciphers' && r.status() === 200);
    await actor.page.getByText('Save', {exact:true}).last().click();
    const createReply = await createdResponse;
    const authorization = (await createReply.request().allHeaders()).authorization;
    assert(authorization && authorization.startsWith('Bearer '), 'create request has authentication');
    const created = await createReply.json();
    assert.match(created.id, /^[0-9a-f-]{36}$/i, 'create response includes a cipher ID');
    const itemId = created.id.toLowerCase();
    await waitFor(() => observer.notifications.events.some(e => e.type === 1 && String(e.id).toLowerCase() === itemId), 'cipher-create notification');
    await observer.page.getByText(initialName, {exact:true}).first().waitFor({state:'visible', timeout:20000});
    console.log('PASS authenticated cipher-create notification and live client sync');

    const edit = actor.page.getByText('Edit', {exact:true}).last();
    if (!await edit.isVisible()) await actor.page.getByText(initialName, {exact:true}).first().click();
    await edit.click();
    await actor.page.locator('[formcontrolname=name]').fill(updatedName);
    const updatedResponse = actor.page.waitForResponse(r => r.request().method() === 'PUT' && new URL(r.url()).pathname === '/api/ciphers/' + itemId && r.status() === 200);
    await actor.page.getByText('Save', {exact:true}).last().click();
    await updatedResponse;
    await waitFor(() => observer.notifications.events.some(e => e.type === 0 && String(e.id).toLowerCase() === itemId), 'cipher-update notification');
    await observer.page.getByText(updatedName, {exact:true}).first().waitFor({state:'visible', timeout:20000});
    console.log('PASS authenticated cipher-update notification and live client sync');

    // A bounded quiet period catches accidental broadcast to another account.
    await new Promise(resolve => setTimeout(resolve, 2000));
    assert(outsider.notifications.connections.some(c => c.handshake && c.acknowledged && !c.closed),
      'other account notification connection remained open');
    assert(!outsider.notifications.events.some(e => String(e.id).toLowerCase() === itemId), 'other account received item notification');
    assert.equal(await outsider.page.getByText(updatedName, {exact:true}).count(), 0, 'other account can see item');
    const deleteStatus = await actor.page.evaluate(async ({id, authorization}) => {
      const response = await fetch('/api/ciphers/' + id, {method:'DELETE', headers:{Authorization:authorization}});
      return response.status;
    }, {id:itemId, authorization});
    assert(deleteStatus >= 200 && deleteStatus < 300, 'test item deletion succeeded');
    for (const client of [actor, observer, outsider]) assert.deepEqual(client.notifications.errors, [], 'notification protocol errors');
    assert.deepEqual(denials, [], 'no browser requests blocked by LOWAAF');
    await Promise.all([actor.context.close(), observer.context.close(), outsider.context.close()]);
    console.log('PASS notification isolation between accounts');
  } finally { await browser.close(); }
}
main().catch(err => { console.error(err.stack || err); if (denials.length) console.error('WAF blocked paths:', denials); process.exitCode = 1; });
