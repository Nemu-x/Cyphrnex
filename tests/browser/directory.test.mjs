import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { chmodSync, mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { test } from 'node:test';
import { setTimeout } from 'node:timers/promises';
import { chromium } from 'playwright-core';

// This test has a server of its own, because it needs another certificate authority.
process.env.CYPHRNEX_URL = 'http://localhost:8093';
const {
  addAuthenticator,
  administer,
  collectProblems,
  compose,
  createAccount,
  leave,
  networkSettled,
  signIn,
  url,
} = await import('./helpers.mjs');

const server = 'cyphrnex-test-company';
const directory = 'cyphrnex-test-directory';
const database = 'company_test';

const docker = (...command) => execFileSync('docker', command, { encoding: 'utf8', stdio: 'pipe' });

function sql(command) {
  const psql = ['psql', '--username=cyphrnex', '--quiet', `--command=${command}`];
  compose('cyphrnex-test', ['exec', '--no-TTY', 'postgres', ...psql]);
}

function cleanUp() {
  for (const container of [directory, server]) {
    try {
      docker('rm', '--force', container);
    } catch {
      // It never started.
    }
  }
  sql(`DROP DATABASE IF EXISTS ${database} WITH (FORCE)`);
}

function start(certificates) {
  sql(`CREATE DATABASE ${database}`);
  docker('build', '--quiet', '--tag', directory, join(import.meta.dirname, '../directory'));
  docker('create', '--name', directory, directory);
  docker('cp', `${directory}:/certs/ca.crt`, join(certificates, 'ca.crt'));
  docker('rm', directory);
  const settings = {
    CYPHRNEX_ORIGIN: url,
    CYPHRNEX_TLS: 'off',
    CYPHRNEX_SETUP_CODE: 'synthetic-setup-code',
    CYPHRNEX_DATABASE_URL: `postgres://cyphrnex:synthetic@postgres/${database}`,
  };
  docker(
    ...['create', '--name', server, '--publish', '127.0.0.1:8093:8080'],
    ...['--network', 'cyphrnex-test_frontend', '--volume', `${certificates}:/certs:ro`],
    ...['--read-only', '--tmpfs', '/tmp:uid=101,gid=101,mode=0700'],
    ...Object.entries(settings).flatMap(([name, value]) => ['--env', `${name}=${value}`]),
    'cyphrnex:test',
  );
  docker('network', 'connect', 'cyphrnex-test_database', server);
  docker('start', server);
  docker(
    ...['run', '--rm', '--detach', '--name', directory],
    // The certificate of the directory is for this address.
    ...['--network', `container:${server}`, directory],
  );
}

async function waitForServer() {
  for (let attempt = 0; attempt < 60; attempt += 1) {
    const answer = await fetch(`${url}/api/health/ready`).catch(() => null);
    if (answer?.ok) return;
    await setTimeout(500);
  }
  throw new Error(docker('logs', server));
}

test('people sign in with the password of a directory', { timeout: 120_000 }, async (t) => {
  cleanUp();
  const certificates = mkdtempSync(join(tmpdir(), 'cyphrnex-certificates-'));
  // The server in the container is another user. On Linux it could not open the folder.
  chmodSync(certificates, 0o755);
  t.after(() => {
    cleanUp();
    rmSync(certificates, { recursive: true });
  });
  start(certificates);
  await waitForServer();
  await networkSettled();
  const browser = await chromium.launch({ channel: 'chromium' });
  t.after(() => browser.close());
  const open = async () => {
    const context = await browser.newContext({ viewport: { width: 1180, height: 900 } });
    context.setDefaultTimeout(10_000);
    return context.newPage();
  };
  const screenshot = async (page, name) => {
    if (process.env.SCREENSHOTS) {
      await page.screenshot({ path: `${process.env.SCREENSHOTS}/${name}.png`, fullPage: true });
    }
  };

  await t.test('an administrator connects the directory', async () => {
    const page = await open();
    const problems = collectProblems(page);
    await administer(page);
    await page.getByRole('button', { name: 'Add provider' }).click();
    const form = page.getByRole('form', { name: 'Company accounts' });
    await form.getByLabel('Kind').selectOption('directory');
    await form.getByLabel('Name for the sign-in page').fill('Example Ltd');
    await form.getByLabel('Address of the directory').fill('ldaps://127.0.0.1');
    await form.getByLabel(/Account for searching/).fill('cn=search,dc=example,dc=com');
    const secret = form.getByLabel('Password of this account', { exact: true });
    await secret.fill('synthetic search password');
    await form.getByLabel(/Where to search/).fill('ou=people,dc=example,dc=com');
    await form.getByLabel(/Who may sign in/).fill('(objectClass=inetOrgPerson)');
    await form.getByLabel(/Email domains/).fill('example.test');
    await form.getByLabel(/without an invitation/).check();
    await form.scrollIntoViewIfNeeded();
    await screenshot(page, 'directory-settings');
    await form.getByRole('button', { name: 'Save' }).click();
    await page.getByText('Saved. The provider answered.').waitFor();
    assert.deepEqual(problems, []);
  });

  await t.test('an employee creates an account and signs in', async () => {
    const page = await open();
    const problems = collectProblems(page);
    const prove = async () => {
      await page.getByRole('button', { name: 'Continue with Example Ltd' }).click();
      await page.getByLabel(/user name at the company/).fill('grace');
      const secret = page.getByLabel('Password of the company account', { exact: true });
      await secret.fill('synthetic directory password');
      await screenshot(page, 'directory');
      await page.getByRole('button', { name: 'Continue', exact: true }).click();
      await page.getByText('Example Ltd confirmed you as grace@example.test.').waitFor();
    };
    await page.goto(url);
    await prove();
    await createAccount(page, null);
    await signIn(page, 'grace@example.test');
    await page.getByText('Your vault is empty.').waitFor();

    // From now on, the company account and a passkey are enough.
    const device = await addAuthenticator(page);
    await page.getByRole('button', { name: 'Settings', exact: true }).click();
    await page.getByLabel('Name for a new passkey').fill('Synthetic laptop');
    await page.getByRole('button', { name: 'Add passkey' }).click();
    await page.getByRole('button', { name: 'I saved the codes' }).click();
    await page.getByText('Passkey, opens the vault').waitFor();
    await leave(page);
    await prove();
    await screenshot(page, 'company-passkey');
    await page.getByRole('button', { name: 'Open the vault with a passkey' }).click();
    await page.getByText('Your vault is empty.').waitFor();
    assert.equal(device.secrets.size, 1);
    assert.deepEqual(device.leaked(), []);
    assert.deepEqual(problems, []);
  });
});
