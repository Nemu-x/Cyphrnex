import assert from 'node:assert/strict';
import { copyFileSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { test } from 'node:test';
import { chromium } from 'playwright-core';
import qrcode from 'qrcode-generator';
import { collectProblems, newEmail, password, register, signIn, url } from './helpers.mjs';

const passphrase = 'synthetic lantern orbit velvet cactus';
const secret = 'synthetic-imported-secret';
const count = 230;

/** Synthetic, in the public format of Bitwarden. */
const bitwarden = {
  encrypted: false,
  folders: [{ id: 'f1', name: 'Work/Servers' }],
  items: [
    ...Array.from({ length: count }, (_, index) => ({
      type: 1,
      name: `Server ${index}`,
      folderId: 'f1',
      login: { username: 'root', password: `${secret}-${index}`, uris: [] },
    })),
    { type: 1, name: 'Broken', login: { totp: 'not a key!' } },
  ],
};

/** Like the export of Google Authenticator: two accounts in one code. */
const several = (() => {
  const field = (number, bytes) => [(number << 3) | 2, bytes.length, ...bytes];
  const account = (name, key) =>
    field(1, [
      ...field(1, Buffer.from(key)),
      ...field(2, Buffer.from(name)),
      ...field(3, Buffer.from('Synthetic')),
      ...[4 << 3, 1, 5 << 3, 1, 6 << 3, 2],
    ]);
  const accounts = [account('one', 'synthetic-key-01'), account('two', 'synthetic-key-02')];
  const data = Buffer.from(accounts.flat()).toString('base64');
  return `otpauth-migration://offline?data=${encodeURIComponent(data)}`;
})();

/** A film with one still picture of a QR code, for the simulated camera. */
function film(text) {
  const code = qrcode(0, 'M');
  code.addData(text);
  code.make();
  const [width, height] = [640, 480];
  const size = Math.floor(400 / code.getModuleCount());
  const brightness = Buffer.alloc(width * height, 235);
  for (let y = 0; y < code.getModuleCount() * size; y++) {
    for (let x = 0; x < code.getModuleCount() * size; x++) {
      if (code.isDark(Math.floor(y / size), Math.floor(x / size))) {
        brightness[(y + 40) * width + x + 120] = 16;
      }
    }
  }
  const frame = [Buffer.from('FRAME\n'), brightness, Buffer.alloc((width * height) / 2, 128)];
  const header = Buffer.from(`YUV4MPEG2 W${width} H${height} F10:1 Ip A1:1 C420jpeg\n`);
  return Buffer.concat([header, ...Array.from({ length: 10 }, () => frame).flat()]);
}

test('records move in and out', { timeout: 120_000 }, async (t) => {
  const directory = mkdtempSync(join(tmpdir(), 'cyphrnex-transfer-'));
  t.after(() => rmSync(directory, { recursive: true }));
  const camera = join(directory, 'camera.y4m');
  writeFileSync(camera, film(several));
  const browser = await chromium.launch({
    channel: 'chromium',
    args: [
      '--use-fake-device-for-media-stream',
      '--use-fake-ui-for-media-stream',
      `--use-file-for-fake-video-capture=${camera}`,
    ],
  });
  t.after(() => browser.close());
  const context = await browser.newContext({ viewport: { width: 1180, height: 900 } });
  context.setDefaultTimeout(15_000);
  const page = await context.newPage();
  const problems = collectProblems(page);
  const sent = [];
  page.on('request', (request) =>
    sent.push({ path: new URL(request.url()).pathname, body: request.postData() ?? '' }),
  );
  const screenshot = async (name) => {
    const target = process.env.SCREENSHOTS;
    if (target) await page.screenshot({ path: `${target}/${name}.png` });
  };
  const open = () => page.getByRole('button', { name: 'Import and export' }).click();
  const choose = (name, content) =>
    page
      .getByLabel('Choose file or QR codes')
      .setInputFiles({ name, mimeType: 'application/octet-stream', buffer: content });
  const file = Buffer.from(JSON.stringify(bitwarden));
  const exported = join(directory, 'export.age');

  await page.goto(url);
  const email = newEmail();
  await register(page, email);
  await signIn(page, email);

  await t.test('import a file, check it and import it again', async () => {
    await open();
    await choose('export.json', file);
    await page.getByText('1 record cannot be imported').waitFor();
    await screenshot('import-preview');
    await page.getByRole('button', { name: `Import ${count} records` }).click();
    await page.getByText('All of them were read back').waitFor();
    await screenshot('import-result');
    const batches = sent.filter(({ path }) => path.endsWith('/records'));
    assert.equal(batches.length, 3, 'few requests, because the server limits them');
    await page.getByRole('button', { name: 'Done' }).click();

    await choose('export.json', file);
    await page.getByText(`Already there: ${count}`).waitFor();
    assert.ok(await page.getByRole('button', { name: 'Import 0 records' }).isDisabled());
    await page.getByRole('button', { name: 'Cancel' }).click();
  });

  await t.test('read several authenticators with the camera, and undo', async () => {
    await page.getByRole('button', { name: 'Use the camera' }).click();
    await page.getByText('1 code read').waitFor();
    await screenshot('camera');
    await page.getByRole('button', { name: 'Continue' }).click();
    await page.getByRole('button', { name: 'Import 2 records' }).click();
    await page.getByText('All of them were read back').waitFor();
    await page.getByRole('button', { name: 'Undo: move to the trash' }).click();
    await page.getByText('The imported records are in the trash.').waitFor();
    await page.getByRole('button', { name: 'Done' }).click();
  });

  await t.test('choose one of several authenticators for a record', async () => {
    await page.getByRole('button', { name: 'All items' }).click();
    await page.getByRole('button', { name: 'Add record' }).click();
    await page.getByRole('button', { name: 'Use the camera' }).click();
    await page
      .getByLabel(/contains several authenticators/)
      .selectOption({ label: 'Synthetic · two' });
    await page.getByRole('button', { name: 'Save', exact: true }).click();
    await page.getByRole('heading', { name: 'Synthetic' }).waitFor();
  });

  await t.test('show the QR code again after the master password', async () => {
    await page.getByRole('button', { name: 'Show QR code for another device' }).click();
    await page.getByLabel('Master password', { exact: true }).fill(password);
    await page.getByRole('button', { name: 'Show', exact: true }).click();
    await page.getByRole('img', { name: 'QR code of Synthetic · two' }).waitFor();
    await screenshot('otp-transfer');
    await page.getByRole('button', { name: 'Hide QR code' }).click();
  });

  await t.test('export everything, encrypted', async () => {
    await open();
    await page.getByLabel('Passphrase for the file', { exact: true }).fill(passphrase);
    await page.getByLabel('Repeat the passphrase', { exact: true }).fill(passphrase);
    await page.getByLabel('Master password', { exact: true }).fill(password);
    const download = page.waitForEvent('download');
    await page.getByRole('button', { name: 'Save encrypted file' }).click();
    copyFileSync(await (await download).path(), exported);
    const content = readFileSync(exported, 'latin1');
    assert.match(content, /^age-encryption\.org\/v1\n-> scrypt /);
    assert.doesNotMatch(content, /synthetic|Server/i);
  });

  await t.test('import the export into another account', async () => {
    await page.getByRole('button', { name: 'Lock', exact: true }).click();
    const other = newEmail();
    await register(page, other);
    await signIn(page, other);
    await open();
    await choose('export.age', readFileSync(exported));
    const input = page.getByLabel('Passphrase of the file', { exact: true });
    await input.fill('wrong');
    await page.getByRole('button', { name: 'Open', exact: true }).click();
    await page.getByText('The passphrase is wrong, or the file is damaged.').waitFor();
    await input.fill(passphrase);
    await page.getByRole('button', { name: 'Open', exact: true }).click();
    await page.getByRole('button', { name: `Import ${count + 1} records` }).click();
    await page.getByText('All of them were read back').waitFor();
    await page.getByRole('button', { name: 'All items' }).click();
    await page.getByRole('button', { name: /^Server 229/ }).click();
    await page.getByRole('button', { name: 'Show Password' }).click();
    await page.getByText(`${secret}-229`).waitFor();
  });

  const requests = sent.map(({ body }) => body).join('\n');
  for (const value of [secret, passphrase, password, 'Work/Servers', 'synthetic-key']) {
    assert.ok(!requests.includes(value), 'a secret was sent in plain text');
  }
  assert.deepEqual(problems, []);
});
