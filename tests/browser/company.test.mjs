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
  leave,
  newEmail,
  password,
  signIn,
  url,
  createOrganization,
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
async function employ(context, email, more = {}) {
  await context.route(`${issuer}/authorize*`, (route) => {
    const query = new URL(route.request().url()).searchParams;
    const claims = {
      aud: query.get('client_id'),
      nonce: query.get('nonce'),
      sub: `person-${email}`,
      email,
      ...more,
    };
    const code = Buffer.from(
      JSON.stringify({ claims, challenge: query.get('code_challenge') }),
    ).toString('base64url');
    const target = new URL(query.get('redirect_uri'));
    target.search = new URLSearchParams({ code, state: query.get('state') }).toString();
    return route.fulfill({ status: 302, headers: { location: target.toString() } });
  });
}

test('people sign in with their company account', { timeout: 180_000 }, async (t) => {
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
    await page.getByLabel(/^Sign in only through the company account/).check();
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
    await page.getByText('You sign in here with your company account.').waitFor();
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
    await leave(page);
    // The way of administrators is no way around the rule: the server refuses.
    await page.getByRole('button', { name: 'Sign in as administrator' }).click();
    await signIn(page, email);
    await page.getByText('Sign in with it in the web vault first').waitFor();
    await page.getByRole('button', { name: 'Sign in with the company account' }).click();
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

  await t.test('a group follows a group of the company', async () => {
    const { page: admin } = await open();
    const problems = collectProblems(admin);
    const click = (target, name) => target.getByRole('button', { name, exact: true }).click();
    const name = `Team ${email.slice(0, 8)}`;
    const section = (target) =>
      admin
        .getByRole('navigation', { name: 'Sections of the organization' })
        .getByRole('button', { name: target })
        .click();
    const choose = async () => {
      await click(admin, 'Organizations');
      const heading = admin.getByRole('heading', { name, exact: true });
      const choice = admin.getByLabel('Organization', { exact: true });
      await heading.or(choice).first().waitFor();
      if (await choice.count()) await choice.selectOption({ label: name });
      await heading.waitFor();
    };
    await administer(admin);
    await createOrganization(admin, name);

    await section('Collections');
    const collection = admin.getByRole('form', { name: 'New collection' });
    await collection.getByLabel('Name').fill(name);
    await click(collection, 'Create collection');
    await admin.getByRole('button', { name: `Manage: ${name}` }).waitFor();

    await section('Groups');
    await click(admin, 'New group');
    await admin.getByRole('form', { name: 'New group' }).getByLabel('Name').fill('Staff');
    await click(admin, 'Save');
    await click(admin, 'Link to a company group: Staff');
    const linking = admin.getByRole('form', { name: 'Link to a company group: Staff' });
    await linking.getByLabel('Object ID of the group').fill('staff-id');
    await linking.getByLabel('Add new people without confirmation').check();
    await linking.scrollIntoViewIfNeeded();
    await screenshot(admin, 'group-link');
    await click(linking, 'Save');
    await admin.getByText('Follows staff-id (Example Ltd)').waitFor();

    await section('Collections');
    await click(admin, `Manage: ${name}`);
    await admin.getByLabel('Person or group').selectOption({ label: 'Staff' });
    await click(admin, 'Add');
    await click(admin, 'Save access');
    await admin.getByText('Saved.').waitFor();

    await section('People');
    await admin.getByLabel('Email').fill(email);
    await click(admin, 'Create link');
    const link = await admin.locator('.recovery-code').textContent();
    await page.goto('about:blank');
    await page.goto(link);
    // The session still exists, but this person wants to use the company account.
    await click(page, 'Sign out');
    await click(page, 'Continue with Example Ltd');
    await page.getByText('Now enter your master password.').waitFor();
    await signIn(page, email);
    await page.getByRole('button', { name: 'All items', exact: true }).waitFor();
    // Leaving the page for the company lost the link, as it has to. It is typed in instead.
    await click(page, 'Organizations');
    const joining = page.getByRole('form', { name: 'Join an organization' });
    await joining.getByLabel('Invitation link').fill(link);
    await click(joining, 'Join');
    await click(page.getByRole('group', { name: 'Join an organization' }), 'Join');
    await page.getByText(`${name}: waiting`).waitFor();

    const refresh = async (target, last = /\/api\/vault$/) => {
      await click(target, 'All items');
      const loaded = target.waitForResponse((response) => last.test(response.url()));
      await click(target, 'Refresh');
      await loaded;
    };
    await refresh(admin, /\/invitations\/[^/]+$/);
    const enter = async (groups) => {
      await leave(page);
      await page.reload();
      await context.unroute(`${issuer}/authorize*`);
      await employ(context, email, { groups });
      await click(page, 'Continue with Example Ltd');
      await page.getByText('Now enter your master password.').waitFor();
      await signIn(page, email);
      await page.getByRole('button', { name: 'All items', exact: true }).waitFor();
    };
    const shared = page.locator('.nav-secondary').getByRole('button', { name, exact: true });
    assert.equal(await shared.count(), 0, 'nothing is visible without the group');
    await enter(['staff-id']);
    // The client of the administrator hands over the key.
    await refresh(admin, /\/collections\/[^/]+\/keys$/);
    await refresh(page);
    await shared.waitFor();
    await choose();
    await section('Groups');
    await admin.locator('li').filter({ hasText: 'Staff' }).filter({ hasText: email }).waitFor();
    await screenshot(admin, 'group-linked');

    await enter([]);
    await page.getByText('Your vault is empty.').waitFor();
    assert.equal(await shared.count(), 0, 'leaving there takes the access away here');
    assert.deepEqual(problems, []);
  });
});
