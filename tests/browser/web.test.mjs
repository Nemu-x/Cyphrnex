import assert from 'node:assert/strict';
import { test } from 'node:test';
import { chromium } from 'playwright-core';
import qrcode from 'qrcode-generator';
import { collectProblems, leave, newEmail, password, register, signIn, url } from './helpers.mjs';

test('the web vault works against the real stack', { timeout: 60_000 }, async (t) => {
  const browser = await chromium.launch({ channel: 'chromium' });
  t.after(() => browser.close());
  const context = await browser.newContext({ viewport: { width: 1180, height: 760 } });
  context.setDefaultTimeout(10_000);
  const page = await context.newPage();
  const problems = collectProblems(page);
  const sent = [];
  page.on('request', (request) => sent.push(`${request.url()} ${request.postData() ?? ''}`));
  const screenshot = async (name) => {
    const directory = process.env.SCREENSHOTS;
    if (directory) await page.screenshot({ path: `${directory}/${name}.png` });
  };
  const email = newEmail();
  const secret = 'synthetic-record-secret';
  let code;

  await t.test('register and sign in', async () => {
    await page.goto(url);
    await screenshot('welcome');
    code = await register(page, email);
    await signIn(page, email);
    await page.getByText('Your vault is empty.').waitFor();
  });

  await t.test('save a login with one-time codes', async () => {
    await page.getByRole('button', { name: 'Add record' }).click();
    await page.getByLabel('Title').fill('Example portal');
    await page.getByLabel('Username').fill('synthetic-user');
    await page.getByLabel('Password', { exact: true }).fill(secret);
    await page.getByLabel('Websites, one per line').fill('https://portal.example.test');
    await page
      .getByLabel('Secret key or otpauth:// link', { exact: true })
      .fill('GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ');
    await page.getByRole('button', { name: 'Save', exact: true }).click();
    await page.getByRole('heading', { name: 'Example portal' }).waitFor();
    assert.match(await page.locator('.otp-code').textContent(), /^\d{3} \d{3}$/);
    await screenshot('record');
  });

  await t.test('lock or load again, and need only the master password', async () => {
    const unlock = async (typed) => {
      await page.getByText(email).waitFor();
      assert.equal(await page.getByText('Example portal').count(), 0);
      await page.getByLabel('Master password', { exact: true }).fill(typed);
      await page.getByRole('button', { name: 'Unlock' }).click();
    };
    await page.getByRole('button', { name: 'Lock', exact: true }).click();
    await unlock('wrong password of somebody');
    await page.getByText('is wrong').waitFor();
    await unlock(password);
    await page.getByRole('button', { name: /Example portal/ }).waitFor();

    await page.reload();
    await page.getByRole('button', { name: 'Unlock' }).waitFor();
    // The cookie of the page alone opens nothing.
    const refused = await page.evaluate(async () => {
      const answer = await fetch('/api/account/session');
      return [answer.status, await answer.json()];
    });
    assert.deepEqual(refused, [403, { error: 'confirmationRequired' }]);
    problems.splice(0);
    await unlock(password);
    await page.getByRole('button', { name: /Example portal/ }).waitFor();
  });

  await t.test('sign out, sign in again and find the record', async () => {
    await leave(page);
    assert.equal((await context.cookies()).length, 0, 'the session has ended');
    await signIn(page, email);
    await page.getByRole('button', { name: /Example portal/ }).click();
    await page.getByRole('button', { name: 'Show Password' }).click();
    await page.getByText(secret).waitFor();
  });

  await t.test('read QR codes from pasted and chosen pictures', async () => {
    const uri = 'otpauth://totp/Synthetic:alice?secret=JBSWY3DPEHPK3PXP&issuer=Synthetic';
    await page.getByRole('button', { name: 'Add record' }).click();
    const input = page.getByLabel('Secret key or otpauth:// link', { exact: true });

    await page.evaluate(paste, await page.evaluate(toPng, drawCode('https://example.test')));
    await page.getByText('This QR code contains no authenticator key').waitFor();
    assert.equal(await input.inputValue(), '');

    await page.evaluate(paste, await page.evaluate(toPng, drawCode(uri)));
    await page.getByText('QR code read.').waitFor();
    assert.equal(await input.inputValue(), uri);
    assert.equal(await page.getByLabel('Title').inputValue(), 'Synthetic');
    await screenshot('qr');

    await input.fill('');
    const picture = { name: 'code.svg', mimeType: 'image/svg+xml', buffer: Buffer.from('broken') };
    await page.locator('input[type=file][accept]').setInputFiles(picture);
    await page.getByText('No QR code was found').waitFor();
    const png = await page.evaluate(toPng, drawCode(uri));
    await page
      .locator('input[type=file][accept]')
      .setInputFiles({ name: 'code.png', mimeType: 'image/png', buffer: Buffer.from(png) });
    await page.getByText('QR code read.').waitFor();
    await page.getByRole('button', { name: 'Save', exact: true }).click();
    await page.getByRole('heading', { name: 'Synthetic' }).waitFor();
    assert.match(await page.locator('.otp-code').textContent(), /^\d{3} \d{3}$/);
    // The next step expects the first record.
    await page.getByRole('button', { name: /Example portal/ }).click();
  });

  await t.test('fit a phone', async () => {
    await page.setViewportSize({ width: 390, height: 844 });
    await screenshot('phone');
    const overflows = await page.evaluate(() => document.documentElement.scrollWidth > innerWidth);
    assert.equal(overflows, false);
    await page.setViewportSize({ width: 1180, height: 760 });
  });

  await t.test('recover access with the code', async () => {
    await leave(page);
    await page.getByRole('button', { name: 'Forgot the master password?' }).click();
    const changed = `${password} changed`;
    await page.getByLabel('Email').fill(email);
    await page.getByLabel('Recovery code', { exact: true }).fill(code);
    await page.getByLabel('New master password', { exact: true }).fill(changed);
    await page.getByLabel('Repeat the master password', { exact: true }).fill(changed);
    await page.getByRole('button', { name: 'Set new master password' }).click();
    const next = await page.locator('.recovery-code').textContent();
    assert.notEqual(next, code);
    await page.getByLabel(/last five characters/).fill(next.split('-').at(-1));
    await page.getByRole('button', { name: 'I saved the code' }).click();
    await signIn(page, email, changed);
    await page.getByRole('button', { name: /Example portal/ }).waitFor();
  });

  await t.test('keep secrets out of requests, storage and caches', async () => {
    const stored = await page.evaluate(async () => {
      const cached = [];
      for (const name of await caches.keys()) {
        for (const request of await (await caches.open(name)).keys()) {
          cached.push(new URL(request.url).pathname);
        }
      }
      return {
        cached,
        cookies: document.cookie,
        databases: await indexedDB.databases(),
        storage: JSON.stringify([localStorage, sessionStorage]),
      };
    });
    assert.ok(stored.cached.includes('/'), 'the application is cached');
    assert.deepEqual(
      stored.cached.filter((path) => path !== '/' && !path.startsWith('/assets/')),
      [],
    );
    assert.equal(stored.cookies, '');
    assert.deepEqual(stored.databases, []);
    assert.doesNotMatch(stored.storage, /synthetic|example/i);
    const requests = sent.join('\n');
    for (const value of [
      password,
      secret,
      code,
      'Example portal',
      'synthetic-user',
      'JBSWY3DPEHPK3PXP',
    ]) {
      assert.ok(!requests.includes(value), 'a secret was sent in plain text');
    }
  });

  await t.test('start without a network and be installable', async () => {
    const session = await context.newCDPSession(page);
    const { installabilityErrors } = await session.send('Page.getInstallabilityErrors');
    assert.deepEqual(
      installabilityErrors.filter(({ errorId }) => errorId !== 'in-incognito'),
      [],
    );
    assert.deepEqual(problems, []);
    await context.setOffline(true);
    await page.reload();
    await page.getByRole('button', { name: 'Sign in and unlock' }).waitFor();
    await signIn(page, email);
    await page.getByText('The server cannot be reached.').waitFor();
  });
});

function drawCode(text) {
  const code = qrcode(0, 'M');
  code.addData(text);
  code.make();
  const count = code.getModuleCount();
  return Array.from({ length: count }, (_row, y) =>
    Array.from({ length: count }, (_column, x) => code.isDark(y, x)),
  );
}

/** Runs in the page: a picture of a window with a QR code in it, as PNG bytes. */
async function toPng(modules) {
  const canvas = new OffscreenCanvas(900, 600);
  const context = canvas.getContext('2d');
  context.fillStyle = '#f4f4f8';
  context.fillRect(0, 0, 900, 600);
  context.fillStyle = '#111';
  modules.forEach((row, y) =>
    row.forEach((dark, x) => dark && context.fillRect(320 + x * 5, 150 + y * 5, 5, 5)),
  );
  return [...new Uint8Array(await (await canvas.convertToBlob()).arrayBuffer())];
}

/** Runs in the page: like Ctrl+V after taking a screenshot. */
function paste(bytes) {
  const clipboardData = new DataTransfer();
  clipboardData.items.add(new File([new Uint8Array(bytes)], 'image.png', { type: 'image/png' }));
  document.dispatchEvent(new ClipboardEvent('paste', { clipboardData, cancelable: true }));
}
