import assert from 'node:assert/strict';
import { readFile } from 'node:fs/promises';
import { createServer } from 'node:http';
import { join } from 'node:path';
import { test } from 'node:test';
import { setTimeout as wait } from 'node:timers/promises';
import { launchFirefox } from './firefox.mjs';
import { collectProblems, newEmail, password, register, signIn, unlock, url } from './helpers.mjs';

// The extension as it would be given to people, without changes.
const extension = join(import.meta.dirname, '../../apps/browser-extension/dist/firefox');
const manifest = JSON.parse(await readFile(join(extension, 'manifest.json'), 'utf8'));
const { id } = manifest.browser_specific_settings.gecko;
/** Firefox chooses it at random otherwise. */
const host = '7f1c0c3e-1111-4222-8333-444455556666';
const secret = 'synthetic-record-secret';
const form = `<!doctype html><title>Login</title><form>
  <span style="opacity:0.01"><input type="password" class="trap"></span>
  <span style="display:block;height:0;overflow:hidden"><input type="password" class="trap"></span>
  <input id="name"><input type="password" id="password"></form>`;

/* global Cu, ChromeUtils, Services, setTimeout -- of Firefox itself */

/** Answers the question of Firefox whether an extension may contact a server. */
const answer = async (accept) => {
  for (let attempt = 0; attempt < 100; attempt++) {
    for (const window of Services.wm.getEnumerator('navigator:browser')) {
      const question = window.document.querySelector(
        '#addon-webext-permissions-notification:not([hidden])',
      );
      if (question && window.PopupNotifications.isPanelOpen) {
        const text = question.closest('panel').textContent;
        (accept ? question.button : question.secondaryButton).click();
        return text;
      }
    }
    await new Promise((resolve) => setTimeout(resolve, 100));
  }
  throw new Error('Firefox did not ask');
};

/** Clicks the icon of the extension in the window whose current page starts like this. */
const clickIcon = (extensionId, address) => {
  const windows = [...Services.wm.getEnumerator('navigator:browser')];
  const window = windows.find((one) => one.gBrowser.currentURI.spec.startsWith(address));
  const { WebExtensionPolicy } = Cu.getGlobalForObject(Services);
  const { extension } = WebExtensionPolicy.getByID(extensionId);
  const { ExtensionParent } = ChromeUtils.importESModule(
    'resource://gre/modules/ExtensionParent.sys.mjs',
  );
  ExtensionParent.apiManager.global.browserActionFor(extension).triggerAction(window);
  return Promise.resolve();
};

/** Playwright gives each page its own window, but the panel looks at the pages of its own. */
const openBeside = (address, url) => {
  const windows = [...Services.wm.getEnumerator('navigator:browser')];
  const { gBrowser } = windows.find((one) => one.gBrowser.currentURI.spec.startsWith(address));
  const { userContextId } = gBrowser.selectedTab;
  gBrowser.selectedTab = gBrowser.addTrustedTab(url, { userContextId });
  return Promise.resolve();
};

test('web vault and extension in Firefox', { timeout: 120_000 }, async (t) => {
  const started = await launchFirefox({
    'extensions.webextensions.uuids': JSON.stringify({ [id]: host }),
    // Dialogs ignore clicks right after they appear.
    'security.notification_enable_delay': 0,
  });
  if (!started) {
    t.skip('Firefox is not installed');
    return;
  }
  const { browser, install, inWindow } = started;
  const site = createServer((_request, response) => {
    response.setHeader('content-type', 'text/html');
    response.end(form);
  });
  // Another host than the one of the server, so that only the icon gives access to it.
  await new Promise((resolve) => site.listen(0, '127.0.0.1', resolve));
  const siteUrl = `http://127.0.0.1:${site.address().port}`;
  t.after(async () => {
    await browser.close();
    site.closeAllConnections();
    site.close();
  });
  const context = await browser.newContext({ viewport: { width: 1180, height: 900 } });
  context.setDefaultTimeout(10_000);
  const email = newEmail();
  const web = await context.newPage();
  const webProblems = collectProblems(web);

  await t.test('web vault: save, reload and open a record', async () => {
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
    await web.reload();
    await unlock(web);
    await web.getByRole('button', { name: /Example portal/ }).click();
    await web.getByRole('button', { name: 'Show Password' }).click();
    await web.getByText(secret).waitFor();
    assert.deepEqual(webProblems, []);
  });

  await install(extension);
  const panel = await context.newPage();
  const problems = collectProblems(panel);
  // Firefox does not report the end of loading for pages of extensions.
  await panel.goto(`moz-extension://${host}/sidepanel.html`, { waitUntil: 'commit' });
  const click = (name) => panel.getByRole('button', { name }).evaluate((node) => node.click());

  await t.test('extension: ask before contacting the server', async () => {
    await panel.getByLabel('Server address').fill(url);
    await panel.getByRole('button', { name: 'Connect' }).click();
    assert.match(await inWindow(answer, false), /localhost/);
    await panel.getByText('The browser did not allow access to this server.').waitFor();
    await panel.getByRole('button', { name: 'Connect' }).click();
    await inWindow(answer, true);
    await signIn(panel, email);
    await panel.getByRole('button', { name: /Example portal/ }).waitFor();
  });

  let login;
  await t.test('extension: no access to a page before the icon is clicked', async () => {
    const opened = context.waitForEvent('page');
    await inWindow(openBeside, `moz-extension://${host}`, siteUrl);
    login = await opened;
    await login.locator('#name').waitFor();
    await wait(1000);
    await panel.getByText('open its page and click the Cyphrnex icon').waitFor();
    assert.equal(await panel.getByRole('button', { name: /^Fill in/ }).count(), 0);
  });

  await t.test('extension: fill in after the click', async () => {
    await inWindow(clickIcon, id, siteUrl);
    await panel.getByRole('button', { name: 'Fill in Example portal' }).waitFor();
    await click('Fill in Example portal');
    await panel.getByText('Filled in.').waitFor();
    assert.equal(await login.locator('#name').inputValue(), 'synthetic-user');
    assert.equal(await login.locator('#password').inputValue(), secret);
    for (const trap of await login.locator('.trap').all()) {
      assert.equal(await trap.inputValue(), '', 'invisible inputs stay empty');
    }
  });

  await t.test('extension: save what was typed', async () => {
    await login.locator('#name').fill('second-user');
    await login.locator('#password').fill('synthetic-typed-secret');
    await click('Save login of this page');
    await panel.getByRole('form', { name: 'Save login' }).waitFor();
    assert.equal(await panel.getByLabel('Username').inputValue(), 'second-user');
    await click('Save');
    await panel.getByText('Saved.').waitFor();
  });

  await t.test('extension: lock, unlock, and store nothing but the server', async () => {
    await click('Lock');
    await panel.getByRole('button', { name: 'Unlock' }).waitFor();
    assert.equal(await panel.getByText('Example portal').count(), 0);
    await login.close();
    await panel.getByLabel('Master password', { exact: true }).fill(password);
    await click('Unlock');
    await panel.getByRole('button', { name: /Example portal/ }).waitFor();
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
