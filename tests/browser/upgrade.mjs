/**
 * Rehearses an update and the way back with two images that exist on this computer, as
 * docs/operations/production.md describes it. Not part of the checks, because it needs an image
 * of an older version: `node tests/browser/upgrade.mjs <old image> <new image>`.
 */
import assert from 'node:assert/strict';
import { chromium } from 'playwright-core';
import { compose, createAccount, enrolApp, password, signIn } from './helpers.mjs';

const [before, after] = process.argv.slice(2);
if (!before || !after) throw new Error('Expected the old and the new image');
const project = 'cyphrnex-restore-test';
const origin = 'http://localhost:8093';
const email = 'admin@example.test';

const key = compose('cyphrnex-test', ['exec', '--no-TTY', 'cyphrnex', 'age-keygen']);
const environment = {
  POSTGRES_PASSWORD: 'other-synthetic-password',
  CYPHRNEX_PORT: '8093',
  CYPHRNEX_ORIGIN: origin,
  CYPHRNEX_BACKUP_RECIPIENT: /public key: (age1\w+)/.exec(key)[1],
};
const run = (image, command, input) =>
  compose(project, command, { environment: { ...environment, CYPHRNEX_IMAGE: image }, input });
const start = (image) => run(image, ['up', '--detach', '--wait', '--no-build']);
const step = (text) => console.log(`- ${text}`);

run(before, ['down', '--volumes']);
const browser = await chromium.launch({ channel: 'chromium' });
try {
  const page = await browser.newPage();
  page.setDefaultTimeout(15_000);
  let codes = [];
  const enter = async () => {
    // Otherwise the session goes on after an update.
    await page.context().clearCookies();
    await page.goto(origin);
    await signIn(page, email);
    await page.getByLabel('Code from your authenticator app').fill(codes.pop());
    await page.keyboard.press('Enter');
    await page.getByRole('searchbox').waitFor();
  };
  const add = async (title) => {
    await page.getByRole('button', { name: 'Add record' }).click();
    await page.getByLabel('Title').fill(title);
    await page.getByLabel('Password', { exact: true }).fill(`${password} of ${title}`);
    await page.getByRole('button', { name: 'Save', exact: true }).click();
    await page.getByRole('heading', { name: title }).waitFor();
  };
  const reveal = async (title) => {
    await page.getByRole('button', { name: new RegExp(title) }).click();
    await page.getByRole('button', { name: 'Show Password' }).click();
    await page.getByText(`${password} of ${title}`).waitFor();
  };

  start(before);
  await page.goto(origin);
  await createAccount(page, email, 'Setup code', 'synthetic-setup-code');
  await signIn(page, email);
  ({ codes } = await enrolApp(page));
  await page.getByRole('searchbox').waitFor();
  await add('Before the update');
  const created = run(before, ['exec', '--no-TTY', 'cyphrnex', 'backup', 'create']);
  const [, name] = /created (\S+)/.exec(created);
  // Copied away, like the instructions say.
  const shell = ['exec', '--no-TTY', 'cyphrnex', 'sh', '-c'];
  const copy = run(before, [...shell, `base64 /backups/${name}`]);
  step(`${before}: account, record and backup created`);

  start(after);
  await enter();
  await reveal('Before the update');
  await add('After the update');
  step(`${after}: the record is there, and new ones can be saved`);

  // The old program must not touch the database of the new one.
  assert.throws(() => start(before), 'the old version refuses the new database');
  const log = run(before, ['logs', '--no-color', '--tail', '20', 'cyphrnex']);
  step(
    `${before} on the new database: ${/migration \d+ was .*/.exec(log)?.[0] ?? 'does not start'}`,
  );
  start(after);
  await enter();
  await reveal('After the update');
  step(`${after}: still works after this attempt`);

  run(before, ['down', '--volumes']);
  run(before, ['up', '--detach', '--wait', 'postgres']);
  const once = ['run', '--rm', '--no-TTY', '--no-deps', '--entrypoint'];
  run(before, [...once, 'sh', 'cyphrnex', '-c', `base64 -d > /backups/${name}`], copy);
  run(before, [...once, 'backup', 'cyphrnex', 'restore', name], key);
  start(before);
  await enter();
  await reveal('Before the update');
  assert.equal(await page.getByRole('button', { name: /After the update/ }).count(), 0);
  step(`${before}: back again with the backup, without what was saved later`);
} finally {
  await browser.close();
  run(before, ['down', '--volumes']);
}
