import assert from 'node:assert/strict';
import { cp, mkdtemp, readFile, rm, writeFile } from 'node:fs/promises';
import { createServer } from 'node:http';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { test } from 'node:test';
import { chromium } from 'playwright-core';
import {
  collectProblems,
  enrolApp,
  newEmail,
  password,
  register,
  signIn,
  unlock,
  url,
} from './helpers.mjs';

/** The build for each browser. Edge is skipped where it is not installed. */
const browsers = { chrome: 'chromium', edge: 'msedge' };
const secret = 'synthetic-record-secret';
const form = `<!doctype html><title>Login</title><form>
  <input type="password" id="hidden" style="opacity:0">
  <span style="opacity:0.01"><input type="password" class="trap"></span>
  <input type="password" class="trap" style="position:absolute;left:-999px">
  <span style="display:block;height:0;overflow:hidden"><input type="password" class="trap"></span>
  <input id="name"><input type="password" id="password"></form>
  <form><input type="password" id="new" autocomplete="new-password"></form>`;

/**
 * Tests cannot answer permission dialogs or click the toolbar icon. A copy of the
 * extension therefore has access to localhost from the start.
 */
async function copyWithLocalAccess(directory, target) {
  const copy = join(directory, 'extension');
  const built = join(import.meta.dirname, '../../apps/browser-extension/dist', target);
  await cp(built, copy, { recursive: true });
  const manifestPath = join(copy, 'manifest.json');
  const manifest = JSON.parse(await readFile(manifestPath, 'utf8'));
  assert.equal(manifest.host_permissions, undefined, 'no access is granted by default');
  manifest.host_permissions = ['http://localhost/*'];
  await writeFile(manifestPath, JSON.stringify(manifest));
  return copy;
}

for (const [target, channel] of Object.entries(browsers)) {
  test(
    `the extension for ${target} works against the real stack`,
    { timeout: 120_000 },
    async (t) => {
      const directory = await mkdtemp(join(tmpdir(), 'cyphrnex-test-'));
      const extension = await copyWithLocalAccess(directory, target);
      const site = createServer((_request, response) => {
        response.setHeader('content-type', 'text/html');
        response.end(form);
      });
      await new Promise((resolve) => site.listen(0, 'localhost', resolve));
      const siteUrl = `http://localhost:${site.address().port}`;
      const context = await chromium
        .launchPersistentContext(join(directory, 'profile'), {
          channel,
          args: [`--disable-extensions-except=${extension}`, `--load-extension=${extension}`],
        })
        .catch((error) => {
          if (target === 'edge' && /is not found/.test(String(error))) return null;
          throw error;
        });
      t.after(async () => {
        await context?.close();
        site.closeAllConnections();
        site.close();
        await rm(directory, { recursive: true, force: true, maxRetries: 5 });
      });
      if (!context) {
        t.skip('Edge is not installed');
        return;
      }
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
        assert.equal(
          await panel.getByRole('button', { name: 'Fill in Example portal' }).count(),
          0,
        );
      });

      await t.test('fill in the login on the matching page', async () => {
        await login.goto(siteUrl);
        await panel.getByRole('button', { name: 'Fill in Example portal' }).waitFor();
        await click('Fill in Example portal');
        await panel.getByText('Filled in.').waitFor();
        assert.equal(await login.locator('#name').inputValue(), 'synthetic-user');
        assert.equal(await login.locator('#password').inputValue(), secret);
        for (const trap of await login.locator('#hidden, .trap').all()) {
          assert.equal(await trap.inputValue(), '', 'invisible inputs stay empty');
        }
        if (process.env.SCREENSHOTS) {
          await panel.screenshot({ path: `${process.env.SCREENSHOTS}/extension-${target}.png` });
        }
      });

      await t.test('fill in from the menu of an input', async () => {
        // Rejects if there is no such entry. Tests cannot open the menu of the browser itself.
        await worker.evaluate(() => chrome.contextMenus.update('fill', {}));
        await login.locator('#name').fill('');
        await login.locator('#password').fill('');
        await login.bringToFront();
        await worker.evaluate(async () => {
          const [tab] = await chrome.tabs.query({ active: true, currentWindow: true });
          await chrome.runtime.sendMessage({ kind: 'fill', tabId: tab.id });
        });
        await login.waitForFunction(() => document.querySelector('#password').value !== '');
        assert.equal(await login.locator('#name').inputValue(), 'synthetic-user');
        assert.equal(await login.locator('#password').inputValue(), secret);
      });

      /** The panel is a tab here, so using it like a person would change the current page. */
      const type = (label, value) =>
        panel.getByLabel(label, { exact: true }).evaluate((input, text) => {
          const { set } = Object.getOwnPropertyDescriptor(HTMLInputElement.prototype, 'value');
          set.call(input, text);
          input.dispatchEvent(new Event('input', { bubbles: true }));
        }, value);

      await t.test('save the login that was typed on a page', async () => {
        await login.locator('#name').fill('second-user');
        await login.locator('#password').fill('synthetic-typed-secret');
        await click('Save login of this page');
        await panel.getByRole('form', { name: 'Save login' }).waitFor();
        assert.equal(await panel.getByLabel('Username').inputValue(), 'second-user');
        await type('Title', 'Second portal');
        await click('Save');
        await panel.getByText('Saved.').waitFor();
        await panel.getByRole('button', { name: 'Fill in Second portal' }).waitFor();
      });

      await t.test('update a password, with the generator', async () => {
        await login.locator('#password').fill('');
        await click('Save login of this page');
        // Recognized by the username, which is still there.
        await panel.getByRole('button', { name: 'Update password' }).waitFor();
        await click('Generate: Password');
        await click(`Fill into ${new URL(siteUrl).host}`);
        await panel.getByText('Filled in as the new password.').waitFor();
        const generated = await login.locator('#new').inputValue();
        assert.ok(generated.length >= 12);
        await click('Update password');
        await panel.getByText('Saved.').waitFor();
        await click('Fill in Second portal');
        await panel.getByText('Filled in.').waitFor();
        assert.equal(await login.locator('#password').inputValue(), generated);
      });

      await t.test('unlock again with the master password only', async () => {
        await click('Lock');
        await panel.getByRole('button', { name: 'Unlock' }).waitFor();
        assert.equal(await panel.getByText('Second portal').count(), 0);
        await type('Master password', password);
        await click('Unlock');
        await panel.getByRole('button', { name: 'Fill in Second portal' }).waitFor();
      });

      await t.test('sign in with a code of the web vault instead of a second factor', async () => {
        await click('Lock');
        await panel.getByRole('button', { name: 'Sign out' }).waitFor();
        await click('Sign out');
        const settings = await context.newPage();
        const settingsProblems = collectProblems(settings);
        await settings.goto(url);
        // The session from the beginning still exists.
        await unlock(settings);
        await settings.getByRole('button', { name: 'Settings', exact: true }).click();
        await settings.getByRole('button', { name: 'Create code' }).waitFor();
        settings.setDefaultTimeout(10_000);
        await settings.getByRole('button', { name: 'Set up', exact: true }).waitFor();
        await enrolApp(settings);
        await settings.getByRole('button', { name: 'Create code' }).click();
        const code = await settings.locator('.recovery-code').textContent();
        await panel.bringToFront();
        await panel.getByRole('button', { name: 'Use a code from the web vault' }).click();
        await panel.getByLabel('Code from the web vault').fill(code);
        await signIn(panel, email);
        await panel.getByRole('button', { name: /Second portal/ }).waitFor();
        assert.deepEqual(settingsProblems, []);
        await settings.close();
      });

      await t.test('lock and store nothing but the server address', async () => {
        await click('Lock');
        await panel.getByRole('button', { name: 'Unlock' }).waitFor();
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
    },
  );
}
