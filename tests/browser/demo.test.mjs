// The demo as Pages would serve it: static files in a folder, without a server behind them.
import assert from 'node:assert/strict';
import { createReadStream, existsSync } from 'node:fs';
import { createServer } from 'node:http';
import { extname, join, normalize } from 'node:path';
import { test } from 'node:test';
import { chromium } from 'playwright-core';
import { collectProblems } from './helpers.mjs';

const root = join(import.meta.dirname, '../../apps/demo/dist');
const types = {
  '.html': 'text/html',
  '.js': 'text/javascript',
  '.css': 'text/css',
  '.wasm': 'application/wasm',
  '.png': 'image/png',
};

async function start(t) {
  const server = createServer((request, response) => {
    const path = new URL(request.url, 'http://localhost').pathname.replace(/^\/Cyphrnex\//, '');
    const file = join(root, normalize(path || 'index.html'));
    if (!file.startsWith(root) || !existsSync(file)) return response.writeHead(404).end();
    response.writeHead(200, { 'content-type': types[extname(file)] ?? 'text/plain' });
    return createReadStream(file).pipe(response);
  });
  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
  const address = `http://127.0.0.1:${server.address().port}/Cyphrnex/`;
  const browser = await chromium.launch({ channel: 'chromium' });
  t.after(async () => {
    await browser.close();
    server.close();
  });
  return { address, browser };
}

test('the demo works alone and sends nothing', { timeout: 60_000 }, async (t) => {
  const { address, browser } = await start(t);
  const context = await browser.newContext({ locale: 'en-US' });
  const page = await context.newPage();
  const problems = collectProblems(page);
  const requests = [];
  page.on('request', (request) => requests.push(`${request.method()} ${request.url()}`));

  await page.goto(address);
  await page.getByRole('button', { name: 'Open the demo' }).click();
  await page.getByRole('button', { name: /Git hosting/ }).click();
  if (process.env.SCREENSHOTS) {
    await page.screenshot({ path: join(process.env.SCREENSHOTS, 'demo.png') });
  }
  for (const name of ['Admin', 'Codes', 'Settings', 'Organizations', 'Import and export']) {
    await page.getByRole('navigation', { name: 'Main' }).getByRole('button', { name }).click();
    await page.getByRole('heading', { level: 1 }).waitFor();
    if (process.env.SCREENSHOTS) {
      await page.screenshot({ path: join(process.env.SCREENSHOTS, `demo-${name}.png`) });
    }
  }
  assert.deepEqual(
    requests.filter((request) => !request.startsWith(`GET ${address}`)),
    [],
  );
  // The page itself forbids it, even if the interface tried.
  const reached = await page.evaluate(() =>
    fetch('https://example.com/').then(
      () => true,
      () => false,
    ),
  );
  assert.equal(reached, false);
  const stored = await page.evaluate(() => Object.keys(localStorage));
  assert.ok(
    stored.every((key) => /^cyphrnex\.(theme|language|lockMinutes|clipboardSeconds)$/.test(key)),
  );
  assert.deepEqual(
    problems.filter((problem) => !/example\.com|Content Security Policy/.test(problem)),
    [],
  );
});

/** Words of the navigation that are broken, cut off, or wider than the screen. */
function findUnreadable() {
  const navigation = document.querySelector('.nav-primary');
  const problems = navigation.scrollWidth > navigation.clientWidth ? ['too wide'] : [];
  for (const item of navigation.children) {
    const box = item.getBoundingClientRect();
    for (const node of item.childNodes) {
      if (node.nodeName !== '#text') continue;
      for (const { 0: word, index } of node.data.matchAll(/\p{L}+/gu)) {
        const range = document.createRange();
        range.setStart(node, index);
        range.setEnd(node, index + word.length);
        const parts = [...range.getClientRects()];
        if (new Set(parts.map(({ top }) => Math.round(top))).size > 1) problems.push(word);
        if (parts.some(({ left, right }) => left < box.left - 1 || right > box.right + 1)) {
          problems.push(`${word} is cut off`);
        }
      }
    }
  }
  return problems;
}

test('labels on phones survive wide fonts', { timeout: 60_000 }, async (t) => {
  const { address, browser } = await start(t);
  for (const locale of ['en-US', 'ru-RU']) {
    // Adding a style is what the policy of the page forbids.
    const context = await browser.newContext({
      bypassCSP: true,
      locale,
      viewport: { width: 360, height: 740 },
    });
    const page = await context.newPage();
    await page.goto(address);
    await page.getByRole('button', { name: /Open the demo|Открыть демо/ }).click();
    await page.locator('.nav-primary').waitFor();
    // As wide as the fonts of some systems: Verdana on Windows and macOS, DejaVu on Linux.
    await page.addStyleTag({ content: "* { font-family: Verdana, 'DejaVu Sans' !important; }" });
    if (process.env.SCREENSHOTS) {
      await page.screenshot({ path: join(process.env.SCREENSHOTS, `demo-wide-${locale}.png`) });
    }
    assert.deepEqual(await page.evaluate(findUnreadable), [], locale);
  }
});
