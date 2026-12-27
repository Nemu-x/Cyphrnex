// Runs inside of the container of linux.test.mjs. Speaks WebDriver itself, so that nothing
// has to be installed there.
import assert from 'node:assert/strict';
import { execFileSync, spawn } from 'node:child_process';
import { existsSync, readFileSync, writeFileSync } from 'node:fs';
import { homedir } from 'node:os';
import { test } from 'node:test';
import { setTimeout as wait } from 'node:timers/promises';

const { EMAIL, PASSWORD, SERVER } = process.env;
const secret = 'synthetic-record-secret';
const settingsFile = `${homedir()}/.config/io.github.nemu-x.cyphrnex/settings.json`;
const element = 'element-6066-11e4-a52e-4f735466cecf';

async function send(method, path, body) {
  const response = await fetch(`http://127.0.0.1:4444${path}`, {
    method,
    ...(body && { body: JSON.stringify(body) }),
  });
  const { value } = await response.json();
  if (!response.ok) throw new Error(`${path}: ${value.error}: ${value.message}`);
  return value;
}

async function until(attempt, description, seconds = 15) {
  const end = Date.now() + seconds * 1000;
  for (;;) {
    const result = await attempt();
    if (result) return result;
    if (Date.now() > end) throw new Error(`timed out: ${description}`);
    await wait(100);
  }
}

const clipboard = () => {
  try {
    return execFileSync('xclip', ['-selection', 'clipboard', '-out'], {
      encoding: 'utf8',
      stdio: ['ignore', 'pipe', 'ignore'],
    });
  } catch {
    // Nothing is in it.
    return '';
  }
};

test('the window on Linux', { timeout: 240_000 }, async (t) => {
  // The same variable that the tools of Tauri set. Without it, nobody can control the window.
  const environment = {
    ...process.env,
    TAURI_AUTOMATION: 'true',
    TAURI_WEBVIEW_AUTOMATION: 'true',
  };
  const driver = spawn('WebKitWebDriver', ['--port=4444'], { env: environment, stdio: 'inherit' });
  await until(() => send('GET', '/status').catch(() => null), 'the driver');

  let session;
  t.after(async () => {
    // Also ends the application.
    if (session) await send('DELETE', session).catch(() => undefined);
    driver.kill('SIGKILL');
  });
  const start = async () => {
    const options = { binary: '/usr/bin/cyphrnex-desktop', args: [] };
    const capabilities = { alwaysMatch: { 'webkitgtk:browserOptions': options } };
    const { sessionId } = await send('POST', '/session', { capabilities });
    session = `/session/${sessionId}`;
  };
  const evaluate = (script, ...args) => send('POST', `${session}/execute/sync`, { script, args });
  const text = () => evaluate('return document.body.innerText');
  const shows = (part) => until(async () => (await text()).includes(part), `the text "${part}"`);
  const find = async (path) => {
    const search = { using: 'xpath', value: path };
    const found = await until(
      () => send('POST', `${session}/element`, search).catch(() => null),
      path,
    );
    return `${session}/element/${found[element]}`;
  };
  const button = (name) =>
    find(`//button[normalize-space()="${name}" or @aria-label="${name}"][not(@disabled)]`);
  const click = async (name) => send('POST', `${await button(name)}/click`, {});
  const fill = async (label, value) => {
    const field = await find(`//input[@id=//label[normalize-space()="${label}"]/@for]`);
    await send('POST', `${field}/clear`, {});
    await send('POST', `${field}/value`, { text: value });
  };
  const press = (key) =>
    send('POST', `${session}/actions`, {
      actions: [
        {
          type: 'key',
          id: 'keyboard',
          actions: [
            { type: 'keyDown', value: '\uE009' },
            { type: 'keyDown', value: key },
            { type: 'keyUp', value: key },
            { type: 'keyUp', value: '\uE009' },
          ],
        },
      ],
    });

  await start();

  await t.test('connects to a safe server only', async () => {
    await fill('Server address', 'http://vault.example.test');
    await click('Connect');
    await shows('Enter an https:// address.');
    await fill('Server address', SERVER);
    await click('Connect');
  });

  await t.test('signs in and saves a login', async () => {
    await fill('Email', EMAIL);
    await fill('Master password', PASSWORD);
    await click('Sign in and unlock');
    await button('Add record');
    await press('n');
    await fill('Title', 'Example portal');
    await fill('Password', secret);
    await click('Save');
    await find('//h1[contains(., "Example portal")] | //h2[contains(., "Example portal")]');
    if (existsSync('/shots')) {
      const picture = await send('GET', `${session}/screenshot`);
      writeFileSync('/shots/desktop-linux.png', Buffer.from(picture, 'base64'));
    }
  });

  await t.test('clears a copied value, also while it is locked', async () => {
    await click('Copy Password');
    await until(() => clipboard() === secret, 'the copy');
    await press('l');
    await button('Unlock');
    assert.equal(clipboard(), secret);
    await until(() => clipboard() !== secret, 'the empty clipboard', 75);
    await fill('Master password', PASSWORD);
    await click('Unlock');
    await shows('Example portal');
  });

  await t.test('keeps the window away from the network and the system', async () => {
    const reached = await send('POST', `${session}/execute/async`, {
      script: `const done = arguments[1];
        fetch(arguments[0], { mode: 'no-cors' }).then(() => done(true), () => done(false));`,
      args: [`${SERVER}/api/health/live`],
    });
    assert.equal(reached, false);
    for (const [command, input] of [
      ['plugin:app|version', {}],
      ['plugin:event|listen', { event: 'x', target: { kind: 'Any' }, handler: 1 }],
      ['request', { request: { server: SERVER, method: 'GET', path: '//example.com/api/x' } }],
      ['request', { request: { server: 'https://a.test', method: 'GET', path: '/api/x' } }],
    ]) {
      const refused = await send('POST', `${session}/execute/async`, {
        script: `const done = arguments[2];
          window.__TAURI_INTERNALS__.invoke(arguments[0], arguments[1])
            .then(() => done('accepted'), (error) => done(String(error)));`,
        args: [command, input],
      });
      assert.match(refused, /^refused$|not allowed|not found/, command);
    }
    assert.equal(await evaluate('return typeof RTCPeerConnection'), 'undefined');
    const address = await evaluate('return location.href');
    await evaluate('location.assign("https://example.com/"); window.open("https://example.com/")');
    await wait(1000);
    assert.equal(await evaluate('return location.href'), address);
  });

  await t.test('starts only once', async () => {
    // Fails if the second one does not end by itself.
    execFileSync('/usr/bin/cyphrnex-desktop', { env: process.env, timeout: 10_000 });
    await shows('Example portal');
  });

  await t.test('stores nothing but the settings', async () => {
    await press(',');
    await shows('Desktop application');
    assert.deepEqual(JSON.parse(readFileSync(settingsFile, 'utf8')), {
      server: SERVER,
      closeToTray: false,
      lockWhenHidden: false,
      lockWithSystem: true,
    });
    const stored = await evaluate('return Object.keys({ ...localStorage }).sort()');
    assert.deepEqual(stored, [
      'cyphrnex.clipboardSeconds',
      'cyphrnex.lockMinutes',
      'cyphrnex.theme',
    ]);
  });
});
