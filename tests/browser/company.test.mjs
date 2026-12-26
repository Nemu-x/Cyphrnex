import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import { test } from 'node:test';
import { chromium } from 'playwright-core';
import {
  administer,
  collectProblems,
  compose,
  createAccount,
  newEmail,
  password,
  signIn,
  url,
} from './helpers.mjs';

const container = 'cyphrnex-test-provider';
const issuer = 'http://127.0.0.1:9100';

const docker = (...command) => execFileSync('docker', command, { encoding: 'utf8', stdio: 'pipe' });

function startProvider() {
  const dockerfile = join(import.meta.dirname, '../../deploy/docker/Dockerfile');
  const image = / (node:\S+)/.exec(readFileSync(dockerfile, 'utf8'))[1];
  const server = compose('cyphrnex-test', ['ps', '--quiet', 'cyphrnex']).trim();
  // The same network as the server, so that it is "the same machine" for it.
  const options = ['--rm', '--detach', '--name', container, '--network', `container:${server}`];
  const script = readFileSync(join(import.meta.dirname, 'provider.mjs'), 'utf8');
  docker('run', ...options, image, 'node', '--input-type=module', '--eval', script);
}

/** Other tests use the same server. */
function cleanUp() {
  try {
    docker('rm', '--force', container);
  } catch {
    // It never started.
  }
  const sql =
    'UPDATE policies SET company_sign_in_required = false; DELETE FROM identity_providers;';
  const psql = ['psql', '--username=cyphrnex', '--quiet', `--command=${sql}`];
  compose('cyphrnex-test', ['exec', '--no-TTY', 'postgres', ...psql]);
}

/** Plays the sign-in page of the company, which approves at once. */
async function employ(context, email) {
  await context.route(`${issuer}/authorize*`, (route) => {
    const query = new URL(route.request().url()).searchParams;
    const claims = {
      aud: query.get('client_id'),
      nonce: query.get('nonce'),
      sub: `person-${email}`,
      email,
    };
    const code = Buffer.from(
      JSON.stringify({ claims, challenge: query.get('code_challenge') }),
    ).toString('base64url');
    const target = new URL(query.get('redirect_uri'));
    target.search = new URLSearchParams({ code, state: query.get('state') }).toString();
    return route.fulfill({ status: 302, headers: { location: target.toString() } });
  });
}

test('people sign in with their company account', { timeout: 120_000 }, async (t) => {
  cleanUp();
  startProvider();
  t.after(cleanUp);
  const browser = await chromium.launch({ channel: 'chromium' });
  t.after(() => browser.close());
  const open = async () => {
    const context = await browser.newContext({ viewport: { width: 1180, height: 900 } });
    context.setDefaultTimeout(10_000);
    return { context, page: await context.newPage() };
  };
  const screenshot = async (page, name) => {
    if (process.env.SCREENSHOTS) {
      await page.screenshot({ path: `${process.env.SCREENSHOTS}/${name}.png` });
    }
  };

  await t.test('an administrator connects the provider and requires it', async () => {
    const { page } = await open();
    const problems = collectProblems(page);
    await administer(page);
    await page.getByRole('button', { name: 'Add provider' }).click();
    const form = page.getByRole('form', { name: 'Company accounts' });
    await form.getByText(/\/api\/auth\/company\/[0-9a-f-]{36}\/callback$/).waitFor();
    await form.getByLabel('Name for the sign-in page').fill('Example Ltd');
    await form.getByLabel('Issuer address').fill(issuer);
    await form.getByLabel('Client ID').fill('synthetic-client');
    await form.getByLabel('Client secret', { exact: true }).fill('synthetic-client-secret');
    await form.getByLabel(/Email domains/).fill('example.test');
    // Like Entra ID, the synthetic provider does not say whether addresses are verified.
    await form.getByLabel(/Accept addresses/).check();
    await form.getByLabel(/without an invitation/).check();
    await form.scrollIntoViewIfNeeded();
    await screenshot(page, 'provider');
    await form.getByRole('button', { name: 'Save' }).click();
    await page.getByText('Saved. The provider answered.').waitFor();
    await page.getByLabel(/Require the company account/).check();
    await page
      .getByRole('form', { name: 'Rules for everyone' })
      .getByRole('button', { name: 'Save' })
      .click();
    await page.getByText('The rules apply at the next sign-in.').waitFor();
    assert.deepEqual(problems, []);
  });

  const { context, page } = await open();
  const email = newEmail();
  await employ(context, email);

  await t.test('an employee creates an account without an invitation', async () => {
    const problems = collectProblems(page);
    await page.goto(url);
    await page.getByText('This server also needs your company account.').waitFor();
    await screenshot(page, 'company');
    await page.getByRole('button', { name: 'Continue with Example Ltd' }).click();
    await page.getByText(`Example Ltd confirmed you as ${email}.`).waitFor();
    assert.equal(page.url(), `${url}/`);
    await createAccount(page, null);
    await signIn(page, email);
    await page.getByText('Your vault is empty.').waitFor();
    assert.deepEqual(problems, []);
  });

  await t.test('the master password alone is not enough', async () => {
    await page.getByRole('button', { name: 'Lock', exact: true }).click();
    await signIn(page, email);
    await page.getByText('Sign in with it in the web vault first').waitFor();
  });

  await t.test('the company account alone is not enough', async () => {
    await page.getByRole('button', { name: 'Continue with Example Ltd' }).click();
    await page.getByText('Now enter your master password.').waitFor();
    await screenshot(page, 'company-proven');
    await signIn(page, email, 'wrong password of somebody');
    await page.getByText('is wrong').waitFor();
    await signIn(page, email, password);
    await page.getByText('Your vault is empty.').waitFor();
  });
});
