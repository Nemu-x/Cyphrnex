import assert from 'node:assert/strict';
import { test } from 'node:test';
import { setTimeout } from 'node:timers/promises';
import { chromium } from 'playwright-core';
import { compose, newEmail, register, signIn } from './helpers.mjs';

const source = 'cyphrnex-test';
const target = 'cyphrnex-restore-test';
const secret = 'synthetic-record-secret';

/** Another installation with its own database password, only for this test. */
const environment = {
  POSTGRES_PASSWORD: 'other-synthetic-password',
  CYPHRNEX_PORT: '8093',
  CYPHRNEX_ORIGIN: 'http://localhost:8093',
};

function createKey() {
  const text = compose(source, ['exec', '--no-TTY', 'cyphrnex', 'age-keygen']);
  return { text, recipient: /public key: (age1\w+)/.exec(text)[1] };
}

test('a backup restores into a new installation', { timeout: 180_000 }, async (t) => {
  // Left over if an earlier run was interrupted. Holds nothing but synthetic data.
  const remove = () => compose(target, ['down', '--volumes'], { environment });
  remove();
  t.after(remove);
  const browser = await chromium.launch({ channel: 'chromium' });
  t.after(() => browser.close());
  const context = await browser.newContext();
  context.setDefaultTimeout(10_000);
  const page = await context.newPage();

  const email = newEmail();
  await register(page, email);
  await signIn(page, email);
  await page.getByRole('button', { name: 'Add record' }).click();
  await page.getByLabel('Title').fill('Example portal');
  await page.getByLabel('Password', { exact: true }).fill(secret);
  await page.getByRole('button', { name: 'Save', exact: true }).click();
  await page.getByRole('heading', { name: 'Example portal' }).waitFor();

  const key = createKey();
  const other = createKey();
  const backup = (command, input, recipient = key.recipient) =>
    compose(
      source,
      [
        ...['exec', '--no-TTY', '--env', `CYPHRNEX_BACKUP_RECIPIENT=${recipient}`],
        ...['--env', 'CYPHRNEX_BACKUP_KEEP=2', 'cyphrnex', 'backup', ...command],
      ],
      { input },
    );
  const inContainer = (script) =>
    compose(source, ['exec', '--no-TTY', 'cyphrnex', 'sh', '-c', script]);
  let name;

  const scheduled = { ...environment, CYPHRNEX_BACKUP_RECIPIENT: key.recipient };
  const targetShell = (command) =>
    compose(target, ['exec', '--no-TTY', 'cyphrnex', 'sh', '-c', command], {
      environment: scheduled,
    });
  const firstBackup = async () => {
    for (let attempt = 0; !/\.age$/m.test(targetShell('ls /backups')); attempt++) {
      assert.ok(attempt < 30, 'the schedule creates a backup');
      await setTimeout(1000);
    }
  };

  await t.test('a new installation can have backups from the start', async () => {
    compose(target, ['up', '--detach', '--wait'], { environment: scheduled });
    await firstBackup();
    assert.doesNotMatch(targetShell('ls /backups'), /failed/);
    remove();
  });

  await t.test('create, verify and keep the newest', async () => {
    assert.throws(() => backup(['create'], '', ''), /always encrypted/);
    assert.throws(() => backup(['create'], '', 'age1invalid'), /recipient/);
    const withoutKeeping = `CYPHRNEX_BACKUP_RECIPIENT=${key.recipient} CYPHRNEX_BACKUP_KEEP=0`;
    inContainer('rm -f /backups/failed');
    assert.throws(() => inContainer(`${withoutKeeping} backup create`), /above 0/);
    const count = () => backup(['list']).trim().split('\n').filter(Boolean).length;
    const before = count();
    assert.match(inContainer('ls /backups'), /^failed$/m, 'a failure stays visible');
    for (let made = 0; made < 3; made++) {
      name = /created (\S+)/.exec(backup(['create']))[1];
      // The names contain seconds.
      await setTimeout(1100);
    }
    assert.ok(before <= 2);
    assert.equal(count(), 2);
    assert.doesNotMatch(inContainer('ls /backups'), /failed|partial/);
    inContainer(`cd /backups && sha256sum -c ${name}.sha256`);
    assert.match(backup(['verify', name], key.text), /is complete/);
    // What `docker run … age-keygen` shows, saved on Windows.
    const noted = `Public key: ${key.recipient}\n${key.text}`.replaceAll('\n', '\r\n');
    assert.match(backup(['verify', name], noted), /is complete/);
    assert.throws(() => backup(['verify', name], key.recipient), /no private key/);
  });

  await t.test('refuse other keys and damaged files', () => {
    assert.throws(() => backup(['verify', name], other.text), /no identity matched/);
    assert.throws(() => backup(['verify', '../data/server.secret'], key.text), /from the list/);
    const damaged = 'cyphrnex-19700101T000000Z.age';
    // One byte less at the end, then one changed byte in the middle.
    const size = Number(inContainer(`stat -c %s /backups/${name}`));
    for (const damage of [
      `head -c ${size - 1} ${name} > ${damaged}`,
      `cp ${name} ${damaged} && printf X | dd of=${damaged} bs=1 seek=${size >> 1} conv=notrunc`,
    ]) {
      inContainer(`cd /backups && ${damage}`);
      assert.throws(() => backup(['verify', damaged], key.text), /Command failed/);
    }
    inContainer(`rm /backups/${damaged}`);
    const plain = inContainer(`grep -c -e cyphrnex-backup -e PGDMP /backups/${name} || true`);
    assert.equal(plain.trim(), '0', 'the file is encrypted');
  });

  await t.test('never restore over existing data', () => {
    assert.throws(() => backup(['restore', name], key.text), /in use/);
  });

  await t.test('restore, sign in and open the record', async () => {
    compose(target, ['up', '--detach', '--wait', 'postgres'], { environment });
    // Like copying the file to a new server.
    const encoded = inContainer(`base64 /backups/${name}`);
    const run = ['run', '--rm', '--no-TTY', '--no-deps', '--entrypoint'];
    const script = `base64 -d > /backups/${name}`;
    compose(target, [...run, 'sh', 'cyphrnex', '-c', script], { environment, input: encoded });
    const restore = [...run, 'backup', 'cyphrnex', 'restore', name];
    assert.throws(
      () => compose(target, restore, { environment, input: other.text }),
      /no identity matched/,
    );
    assert.match(compose(target, restore, { environment, input: key.text }), /restored/);
    assert.throws(() => compose(target, restore, { environment, input: key.text }), /in use/);

    compose(target, ['up', '--detach', '--wait'], { environment: scheduled });
    await page.goto(environment.CYPHRNEX_ORIGIN);
    // The page has the cookie of a session that is part of the backup. It must not work.
    await signIn(page, email);
    await page.getByRole('button', { name: /Example portal/ }).click();
    await page.getByRole('button', { name: 'Show Password' }).click();
    await page.getByText(secret).waitFor();

    // The copied backup is recent. Without it, the schedule creates one at the start.
    targetShell(`rm /backups/${name}`);
    compose(target, ['restart', 'cyphrnex'], { environment: scheduled });
    await firstBackup();
  });
});
