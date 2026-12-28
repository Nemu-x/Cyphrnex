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

test('the demo works alone and sends nothing', { timeout: 60_000 }, async (t) => {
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
