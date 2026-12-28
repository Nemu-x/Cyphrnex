/**
 * Measures how the web vault behaves with many records, in a real browser against the test
 * server. Not part of the checks: `node tests/browser/load.mjs [records]`, see docs/TESTING.md.
 */
import { performance } from 'node:perf_hooks';
import { chromium } from 'playwright-core';
import { newEmail, register, signIn, url } from './helpers.mjs';

const count = Number(process.argv[2] ?? 5000);
const items = Array.from({ length: count }, (_, index) => ({
  type: 1,
  name: `Service ${index}`,
  folderId: null,
  login: {
    username: `user-${index}`,
    password: `synthetic ${index}`,
    uris: [{ uri: `https://service-${index}.example.test` }],
  },
}));
const file = Buffer.from(JSON.stringify({ encrypted: false, folders: [], items }));

const browser = await chromium.launch({ channel: 'chromium' });
try {
  const page = await browser.newPage({ viewport: { width: 1280, height: 900 } });
  page.setDefaultTimeout(20_000);
  const measure = async (what, action) => {
    const start = performance.now();
    await action();
    console.log(`${what.padEnd(40)} ${Math.round(performance.now() - start)} ms`);
  };
  await page.goto(url);
  const email = newEmail();
  await register(page, email);
  await signIn(page, email);
  await page.getByRole('button', { name: 'Import and export' }).click();
  await measure(`reading a file with ${count} records`, async () => {
    await page
      .getByLabel('Choose file or QR codes')
      .setInputFiles({ name: 'export.json', mimeType: 'application/json', buffer: file });
    await page.getByRole('form', { name: 'Preview' }).waitFor();
  });
  await measure('importing', async () => {
    await page.getByRole('button', { name: /^Import \d+ records$/ }).click();
    await page.getByText(/records were imported/).waitFor({ timeout: 300_000 });
  });
  await page.context().clearCookies();
  await page.reload();
  const search = page.getByRole('searchbox');
  await page.getByLabel('Master password', { exact: true }).waitFor();
  await measure('signing in and opening the vault', async () => {
    await signIn(page, email);
    await page.getByText('Service 0', { exact: true }).first().waitFor();
  });
  await measure('searching for one record', async () => {
    await search.fill(`Service ${count - 1}`);
    await page
      .getByText(`Service ${count - 1}`, { exact: true })
      .first()
      .waitFor();
    await page.getByText('Service 0', { exact: true }).waitFor({ state: 'detached' });
  });
  await measure('showing all again', async () => {
    await search.fill('');
    await page.getByText('Service 0', { exact: true }).first().waitFor();
  });
  const rows = await page.locator('main li').count();
  const heap = await page.evaluate('performance.memory.usedJSHeapSize');
  console.log(`${rows} rows in the page, ${Math.round(heap / 2 ** 20)} MiB of JavaScript`);
} finally {
  await browser.close();
}
