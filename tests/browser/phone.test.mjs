import assert from 'node:assert/strict';
import { randomInt } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { createRequire } from 'node:module';
import { join } from 'node:path';
import { test } from 'node:test';
import { chromium } from 'playwright-core';
import { administer, collectProblems, url } from './helpers.mjs';

const web = createRequire(join(import.meta.dirname, '../../apps/web/package.json'));
const axe = readFileSync(web.resolve('axe-core/axe.min.js'), 'utf8');
const themes = ['graphite', 'oled', 'snow', 'midnight'];

/** What a person with a thumb could not see or hit. */
function findProblems() {
  const problems = [];
  const describe = (element) =>
    `${element.tagName.toLowerCase()} "${(element.getAttribute('aria-label') ?? element.textContent).trim().slice(0, 40)}"`;
  if (document.documentElement.scrollWidth > innerWidth) {
    const wide = [...document.body.querySelectorAll('*')].filter(
      (element) => element.getBoundingClientRect().right > innerWidth + 1,
    );
    problems.push(`wider than the screen: ${wide.slice(0, 3).map(describe).join(', ')}`);
  }
  for (const element of document.querySelectorAll('button, select, input, summary, a[href]')) {
    // Links within a sentence may be as small as the text.
    if (element.matches('p a, li a')) continue;
    // A label makes the area of small boxes larger.
    const area = element.closest('label') ?? element;
    const { width, height } = area.getBoundingClientRect();
    if (width === 0 || height === 0) continue;
    if (width < 24 || height < 24) {
      problems.push(`${describe(element)} is ${Math.round(width)} × ${Math.round(height)}`);
    }
  }
  for (const element of document.querySelectorAll('button, h1, h2, label')) {
    for (const node of element.childNodes) {
      if (node.nodeType !== Node.TEXT_NODE) continue;
      for (const { 0: word, index } of node.data.matchAll(/[\p{L}\p{N}]+/gu)) {
        const range = document.createRange();
        range.setStart(node, index);
        range.setEnd(node, index + word.length);
        const lines = new Set([...range.getClientRects()].map(({ top }) => Math.round(top)));
        if (lines.size > 1) problems.push(`breaks within the word ${word}`);
      }
    }
  }
  return problems;
}

/** The vault refuses a second record with the same key. */
const newSecret = () =>
  Array.from({ length: 32 }, () => 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567'[randomInt(32)]).join('');

test('the web vault on a phone', { timeout: 180_000 }, async (t) => {
  const browser = await chromium.launch({ channel: 'chromium' });
  t.after(() => browser.close());
  const context = await browser.newContext({
    viewport: { width: 360, height: 740 },
    deviceScaleFactor: 3,
    isMobile: true,
    hasTouch: true,
  });
  context.setDefaultTimeout(10_000);
  const page = await context.newPage();
  const problems = collectProblems(page);
  const found = [];
  // `networkidle` belongs to loading a page and is over before the first click.
  let requests = 0;
  let lastChange = 0;
  const count = (change) => () => {
    requests += change;
    lastChange = Date.now();
  };
  page.on('request', count(1));
  page.on('requestfinished', count(-1));
  page.on('requestfailed', count(-1));
  /** Waits until a page has shown what the server answered. */
  const settle = async () => {
    const start = Date.now();
    do await page.waitForTimeout(50);
    while ((requests > 0 || Date.now() - lastChange < 150) && Date.now() - start < 10_000);
    assert.equal(requests, 0, 'requests without an answer');
  };
  const look = async (name) => {
    for (const problem of await page.evaluate(findProblems)) found.push(`${name}: ${problem}`);
    if (process.env.SCREENSHOTS) {
      await page.screenshot({
        path: `${process.env.SCREENSHOTS}/phone-${name}.png`,
        fullPage: true,
      });
    }
  };
  /** Colours exist only in a real browser, so contrast is checked here for each theme. */
  const readable = async (name) => {
    await page.evaluate(axe);
    const violations = await page.evaluate(async () => {
      const { violations } = await globalThis.axe.run(document, {
        runOnly: ['wcag2a', 'wcag2aa', 'wcag21a', 'wcag21aa', 'wcag22aa'],
      });
      return violations.flatMap(({ id, nodes }) =>
        nodes.slice(0, 3).map(({ target }) => `${id} ${target.join(' ')}`),
      );
    });
    found.push(...violations.map((violation) => `${name}: ${violation}`));
  };
  const buttons = page.locator('.nav-primary button');

  await t.test('welcome', async () => {
    await page.goto(url);
    await look('welcome');
    await readable('welcome');
  });

  await t.test('can be installed', async () => {
    const session = await context.newCDPSession(page);
    const { installabilityErrors } = await session.send('Page.getInstallabilityErrors');
    // Contexts of tests are private windows, which never install anything.
    const errors = installabilityErrors.filter(({ errorId }) => errorId !== 'in-incognito');
    assert.deepEqual(errors, []);
  });

  await t.test('every page, in both languages and all themes', async () => {
    await administer(page);
    await page.getByRole('button', { name: 'All items' }).click();
    await page.getByRole('button', { name: 'Add record' }).click();
    await page.getByLabel('Title').fill('A login with quite a long name for a small screen');
    await page.getByLabel('Username').fill('someone.with.a.long.name@department.example.test');
    await page.getByLabel('Password', { exact: true }).fill('synthetic');
    await page.getByLabel('Secret key or otpauth:// link', { exact: true }).fill(newSecret());
    await look('editor');
    await readable('editor');
    await page.getByRole('button', { name: 'Save', exact: true }).click();
    await page.getByRole('heading', { name: /^A login/ }).waitFor();

    // All but the last button, which locks.
    const places = (await buttons.count()) - 1;
    for (const [index, theme] of themes.entries()) {
      const language = index % 2 === 0 ? 'ru' : 'en';
      await buttons.nth(places - 1).click();
      await page.locator('input[name="theme"]').nth(index).check();
      await page.locator('select:has(option[value="ru"])').selectOption(language);
      for (let place = 0; place < places; place++) {
        await buttons.nth(place).click();
        await settle();
        await look(`${theme}-${language}-${place}`);
        await readable(`${theme}-${language}-${place}`);
      }
      // On phones, the settings lead to what the sidebar shows on larger screens.
      for (let place = 0; place < 4; place++) {
        await buttons.nth(places - 1).click();
        await page
          .locator('.settings > .form-actions')
          .first()
          .getByRole('button')
          .nth(place)
          .click();
        await settle();
        await look(`${theme}-${language}-settings-${place}`);
        await readable(`${theme}-${language}-settings-${place}`);
      }
      await buttons.nth(0).click();
      await page
        .getByRole('button', { name: /^A login/ })
        .first()
        .click();
      await look(`${theme}-${language}-record`);
      await readable(`${theme}-${language}-record`);
    }
  });

  await t.test('nothing is too small, too wide or hard to read', () => {
    assert.deepEqual(found, []);
    assert.deepEqual(problems, []);
  });
});
