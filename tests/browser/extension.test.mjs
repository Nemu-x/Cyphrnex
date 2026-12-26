import assert from 'node:assert/strict';
import { cp, mkdtemp, readFile, rm, writeFile } from 'node:fs/promises';
import { createServer } from 'node:http';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { test } from 'node:test';
import { chromium } from 'playwright-core';
import { collectProblems, newEmail, register, signIn, url } from './helpers.mjs';

const built = join(import.meta.dirname, '../../apps/browser-extension/dist/chrome');
const secret = 'synthetic-record-secret';
const form = `<!doctype html><title>Login</title><form>
  <input type="password" id="hidden" style="opacity:0">
  <input id="name"><input type="password" id="password"></form>`;

/**
 * Tests cannot answer permission dialogs or click the toolbar icon. A copy of the
 * extension therefore has access to localhost from the start.
 */
async function copyWithLocalAccess(directory) {
  const copy = join(directory, 'extension');
  await cp(built, copy, { recursive: true });
  const manifestPath = join(copy, 'manifest.json');
  const manifest = JSON.parse(await readFile(manifestPath, 'utf8'));
  assert.equal(manifest.host_permissions, undefined, 'no access is granted by default');
  manifest.host_permissions = ['http://localhost/*'];
  await writeFile(manifestPath, JSON.stringify(manifest));
  return copy;
}

test('the browser extension works against the real stack', { timeout: 60_000 }, async (t) => {
  const directory = await mkdtemp(join(tmpdir(), 'cyphrnex-test-'));
  const extension = await copyWithLocalAccess(directory);
  const site = createServer((_request, response) => {
    response.setHeader('content-type', 'text/html');
    response.end(form);
  });
  await new Promise((resolve) => site.listen(0, 'localhost', resolve));
  const siteUrl = `http://localhost:${site.address().port}`;
  const context = await chromium.launchPersistentContext(join(directory, 'profile'), {
    channel: 'chromium',
    args: [`--disable-extensions-except=${extension}`, `--load-extension=${extension}`],
  });
  t.after(async () => {
    await context.close();
    site.closeAllConnections();
    site.close();
    await rm(directory, { recursive: true, force: true, maxRetries: 5 });
  });
  context.setDefaultTimeout(10_000);

  const email = newEmail();
  const web = await context.newPage();
  await web.goto(url);
  await register(web, email);
  await signIn(web, email);
  await web.getByRole('button', { name: 'Add record' }).click();
  await web.getByLabel('Title').fill('Example portal');
  await web.getByLabel('Username').fill('synthetic-user');
  await web.getByLabel('Password', { exact: true }).fill(secret);
  await web.getByLabel('Websites, one per line').fill(`${siteUrl}/login`);
  await web.getByRole('button', { name: 'Save', exact: true }).click();
  await web.getByRole('heading', { name: 'Example portal' }).waitFor();
  await web.close();

  const [worker = await context.waitForEvent('serviceworker')] = context.serviceWorkers();
  const panel = await context.newPage();
  await panel.setViewportSize({ width: 380, height: 760 });
  const problems = collectProblems(panel);
  await panel.goto(`chrome-extension://${new URL(worker.url()).host}/sidepanel.html`);

  await t.test('refuse an unprotected server', async () => {
    await panel.getByLabel('Server address').fill('http://vault.example.test');
    await panel.getByRole('button', { name: 'Connect' }).click();
    await panel.getByText('Enter an https:// address.').waitFor();
  });

  await t.test('connect and unlock', async () => {
    await panel.getByLabel('Server address').fill(url);
    await panel.getByRole('button', { name: 'Connect' }).click();
    await signIn(panel, email);
    await panel.getByRole('button', { name: /Example portal/ }).waitFor();
  });

  const login = await context.newPage();
  // Works while the panel is not the active tab, like a real side panel.
  const click = (name) => panel.getByRole('button', { name }).evaluate((node) => node.click());

  await t.test('offer nothing on another site', async () => {
    await login.goto(url);
    await panel.getByText('No record belongs to').waitFor();
    assert.equal(await panel.getByRole('button', { name: 'Fill in Example portal' }).count(), 0);
  });

  await t.test('fill in the login on the matching page', async () => {
    await login.goto(siteUrl);
    await panel.getByRole('button', { name: 'Fill in Example portal' }).waitFor();
    await click('Fill in Example portal');
    await panel.getByText('Filled in.').waitFor();
    assert.equal(await login.locator('#name').inputValue(), 'synthetic-user');
    assert.equal(await login.locator('#password').inputValue(), secret);
    assert.equal(await login.locator('#hidden').inputValue(), '', 'invisible inputs stay empty');
    if (process.env.SCREENSHOTS) {
      await panel.screenshot({ path: `${process.env.SCREENSHOTS}/extension.png` });
    }
  });

  await t.test('lock and store nothing but the server address', async () => {
    await click('Lock');
    await panel.getByRole('button', { name: 'Sign in and unlock' }).waitFor();
    const stored = await panel.evaluate(async () => ({
      local: { ...localStorage },
      session: { ...sessionStorage },
      databases: await indexedDB.databases(),
      caches: await caches.keys(),
    }));
    assert.deepEqual(stored, {
      local: { 'cyphrnex.server': url },
      session: {},
      databases: [],
      caches: [],
    });
    assert.deepEqual(problems, []);
  });
});
