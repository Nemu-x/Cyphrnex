import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { test } from 'node:test';
import { chromium } from 'playwright-core';
import { administer, collectProblems, createAccount, newEmail, signIn } from './helpers.mjs';

/** Written by Psono itself, with synthetic records. */
const exported = readFileSync(
  new URL('../../crates/migration/tests/fixtures/psono-real-4.9.9.json', import.meta.url),
);
const { folders } = JSON.parse(exported);
const shared = folders[0].items[0];

test('a folder of Psono moves with the same access', { timeout: 120_000 }, async (t) => {
  const browser = await chromium.launch({ channel: 'chromium' });
  t.after(() => browser.close());
  const open = async () => {
    const context = await browser.newContext({ viewport: { width: 1180, height: 900 } });
    context.setDefaultTimeout(10_000);
    const page = await context.newPage();
    return { page, problems: collectProblems(page) };
  };
  const click = (page, name) => page.getByRole('button', { name, exact: true }).click();
  const owner = await open();
  const member = await open();
  const email = newEmail();
  const name = `Psono ${email.slice(0, 8)}`;
  const { page } = owner;
  const sent = [];
  page.on('request', (request) => sent.push(request.postData() ?? ''));

  await t.test('two people in an organization', async () => {
    await administer(page);
    await click(page, 'Organizations');
    const form = page.getByRole('form', { name: 'New organization' });
    await form.getByLabel('Name').fill(name);
    await form.getByRole('button', { name: 'Create organization' }).click();
    const choice = page.getByLabel('Organization', { exact: true });
    const heading = page.getByRole('heading', { name, exact: true });
    await heading.or(choice).first().waitFor();
    if (await choice.count()) await choice.selectOption({ label: name });
    await page
      .getByRole('navigation', { name: 'Sections of the organization' })
      .getByRole('button', { name: 'People' })
      .click();
    await page.getByLabel('Email').fill(email);
    await click(page, 'Create link');
    await member.page.goto(await page.locator('.recovery-code').textContent());
    await createAccount(member.page, email);
    await signIn(member.page, email);
    await click(member.page, 'Join');
    await member.page.getByText(`${name}: waiting`).waitFor();
    // The client of the owner confirms people whenever it refreshes.
    await click(page, 'All items');
    const loaded = page.waitForResponse((response) => response.url().endsWith('/api/vault'));
    await click(page, 'Refresh');
    await loaded;
    await page.waitForLoadState('networkidle');
  });

  await t.test('compare and create the collection', async () => {
    const right = (user, write) => ({
      share: 'team',
      user,
      group: null,
      read: true,
      write,
      grant: write,
      accepted: true,
      expires: null,
    });
    const access = {
      format: 'psono-access',
      version: 1,
      created: Math.floor(Date.now() / 1000),
      people: [
        { id: '1', name: 'admin@example.test', active: true },
        { id: '2', name: email.toUpperCase(), active: true },
        { id: '3', name: 'former@psono.test', active: true },
      ],
      groups: [],
      memberships: [],
      rights: [right('1', true), right('2', false), right('3', true)],
      paths: [['team']],
      records: [{ id: shared.secret_id, share: 'team', owner: null }],
    };
    await click(page, 'Import and export');
    const file = (name, buffer) => ({ name, mimeType: 'application/json', buffer });
    await page
      .getByLabel('Choose file or QR codes')
      .setInputFiles(file('datastore.json', exported));
    const input = page.locator('input[aria-label="Compare with the rights in Psono"]');
    // The export itself is not a file with rights.
    await input.setInputFiles(file('datastore.json', exported));
    await page.getByText(/format of the file is not known|not supported/i).waitFor();
    await input.setInputFiles(file('psono-access.json', Buffer.from(JSON.stringify(access))));
    const people = page.getByRole('group', { name: 'People in Psono' });
    assert.equal(
      await people
        .getByLabel(email.toUpperCase())
        .evaluate((element) => element.selectedOptions[0].textContent),
      email,
    );
    const folder = page.locator('.form-field', { hasText: 'Servers (1 item)' });
    await folder.getByText(`${email.toUpperCase()} (Reads)`).waitFor();
    // Only if there are several.
    const area = page.getByLabel('Organization for new collections');
    if (await area.count()) await area.selectOption({ label: name });
    if (process.env.SCREENSHOTS) {
      await page.screenshot({ path: `${process.env.SCREENSHOTS}/psono.png`, fullPage: true });
    }
    await folder
      .getByRole('button', { name: `Create a collection with this access in ${name}` })
      .click();
    await folder.getByText('Would have less access than before: former@psono.test').waitFor();
    assert.equal(await page.getByText('Would have more access than before:').count(), 0);
    await page.getByRole('button', { name: /^Import \d+ records?$/ }).click();
    await page.getByText('All of them were read back').waitFor();
  });

  await t.test('the other person reads, and cannot change', async () => {
    const other = member.page;
    // The key arrives after the client of the owner loaded again.
    await click(other, 'All items');
    await click(other, 'Refresh');
    await other
      .getByRole('button', { name: new RegExp(`^${shared.website_password_title}`) })
      .click();
    await click(other, 'Show Password');
    await other.getByText(shared.website_password_password).waitFor();
    assert.equal(await other.getByRole('button', { name: 'Edit', exact: true }).count(), 0);
    assert.equal(await other.getByRole('button', { name: /ERP|Card/ }).count(), 0);
  });

  const requests = sent.join('\n');
  for (const value of [shared.website_password_password, 'former@psono.test', 'psono-access']) {
    assert.ok(!requests.includes(value), 'something of the files was sent');
  }
  assert.deepEqual(owner.problems, []);
  assert.deepEqual(member.problems, []);
});
