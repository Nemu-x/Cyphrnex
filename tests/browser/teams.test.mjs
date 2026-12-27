import assert from 'node:assert/strict';
import { readFile } from 'node:fs/promises';
import { test } from 'node:test';
import { chromium } from 'playwright-core';
import { administer, collectProblems, createAccount, newEmail, signIn, url } from './helpers.mjs';

const secret = 'synthetic-shared-secret';
const fileContent = 'synthetic content of a file';
const largest = Buffer.alloc(25 * 1024 * 1024, 'synthetic ');

test('a team shares records', { timeout: 120_000 }, async (t) => {
  const browser = await chromium.launch({ channel: 'chromium' });
  t.after(() => browser.close());
  const open = async () => {
    const context = await browser.newContext({ viewport: { width: 1180, height: 900 } });
    context.setDefaultTimeout(10_000);
    const page = await context.newPage();
    return { page, problems: collectProblems(page) };
  };
  const click = (page, name) => page.getByRole('button', { name, exact: true }).click();
  const section = (page, name) =>
    page
      .getByRole('navigation', { name: 'Sections of the organization' })
      .getByRole('button', { name })
      .click();
  const screenshot = async (page, name) => {
    if (process.env.SCREENSHOTS) {
      await page.screenshot({ path: `${process.env.SCREENSHOTS}/${name}.png` });
    }
  };

  const owner = await open();
  const member = await open();
  const email = newEmail();
  const name = `Team ${email.slice(0, 8)}`;
  let link;

  await t.test('create an organization with a collection and a record', async () => {
    const { page } = owner;
    await administer(page);
    await click(page, 'Organizations');
    const form = page.getByRole('form', { name: 'New organization' });
    await form.getByLabel('Name').fill(name);
    await form.getByRole('button', { name: 'Create organization' }).click();
    // Earlier runs may have left other organizations of the same administrator.
    const choice = page.getByLabel('Organization', { exact: true });
    const heading = page.getByRole('heading', { name, exact: true });
    await heading.or(choice).first().waitFor();
    if (await choice.count()) await choice.selectOption({ label: name });
    await heading.waitFor();

    await section(page, 'Collections');
    const create = page.getByRole('form', { name: 'New collection' });
    await create.getByLabel('Name').fill(name);
    await create.getByRole('button', { name: 'New collection' }).click();
    await page.getByRole('button', { name: `Manage: ${name}` }).waitFor();

    await page.locator('.nav-secondary').getByRole('button', { name, exact: true }).click();
    await click(page, 'Add record');
    await page.getByLabel('Title').fill('Shared portal');
    await page.getByLabel('Password', { exact: true }).fill(secret);
    await click(page, 'Save');
    await page.getByRole('heading', { name: 'Shared portal' }).waitFor();
  });

  await t.test('invite a person by link', async () => {
    const { page } = owner;
    await click(page, 'Organizations');
    const choice = page.getByLabel('Organization', { exact: true });
    if (await choice.count()) await choice.selectOption({ label: name });
    await section(page, 'People');
    await page.getByLabel('Email').fill(email);
    await click(page, 'Create link');
    link = await page.locator('.recovery-code').textContent();
    assert.ok(link.startsWith(`${url}/#join=`));

    const invited = member.page;
    await invited.goto(link);
    await invited.getByText(`${name} invites you`).waitFor();
    assert.equal(invited.url(), `${url}/`, 'the secret leaves the address');
    await createAccount(invited, email);
    await signIn(invited, email);
    await click(invited, 'Join');
    await invited.getByText(`${name}: waiting`).waitFor();
  });

  /** The client of the owner confirms people and hands over keys whenever it refreshes. */
  const refresh = async (page) => {
    await click(page, 'All items');
    const loaded = page.waitForResponse((response) => response.url().endsWith('/api/vault'));
    await click(page, 'Refresh');
    await loaded;
    await page.waitForLoadState('networkidle');
  };
  const manage = async (page) => {
    await click(page, 'Organizations');
    const choice = page.getByLabel('Organization', { exact: true });
    if (await choice.count()) await choice.selectOption({ label: name });
    await section(page, 'Collections');
    await click(page, `Manage: ${name}`);
  };

  await t.test('grant access after a preview', async () => {
    const { page } = owner;
    await refresh(page);
    await manage(page);
    await page.getByLabel('Person or group').selectOption({ label: email });
    await click(page, 'Add');
    await click(page, 'Save access');
    const preview = page.getByRole('group', { name: 'Check the change' });
    await preview.getByText(`${email} · ${name}: Reads`).waitFor();
    await screenshot(page, 'team-access');
    await click(page, 'Yes, change access');
    await page.getByText('Saved.').waitFor();

    const reader = member.page;
    await refresh(reader);
    await reader.getByRole('button', { name: /Shared portal/ }).click();
    await click(reader, 'Show Password');
    await reader.getByText(secret).waitFor();
    assert.equal(await reader.getByRole('button', { name: 'Edit' }).count(), 0);
    await screenshot(reader, 'team-reader');
  });

  await t.test('share files, up to the largest allowed', async () => {
    const { page } = owner;
    await click(page, 'Admin');
    const rule = page.getByLabel('Largest file of a record in MB. 0 allows no files');
    // Rules reach a vault when it is unlocked.
    const allow = async (limit) => {
      await rule.fill(limit);
      await page
        .getByRole('form', { name: 'Rules for everyone' })
        .getByRole('button', { name: 'Save' })
        .click();
      await page.getByText('Saved. The rules apply at the next sign-in.').waitFor();
    };
    await allow('25');
    await click(page, 'Lock');
    await administer(page);
    await page.locator('.nav-secondary').getByRole('button', { name, exact: true }).click();
    await page.getByRole('button', { name: /^Shared portal/ }).click();
    await click(page, 'Edit');
    const input = page.locator('input[type=file][multiple]');
    await input.setInputFiles([
      { name: 'Ключ сервера.pem', mimeType: 'text/html', buffer: Buffer.from(fileContent) },
      { name: 'largest.bin', mimeType: 'application/octet-stream', buffer: largest },
    ]);
    await input.setInputFiles({
      name: 'larger.bin',
      mimeType: '',
      buffer: Buffer.alloc(largest.length + 1),
    });
    await page.getByText('Larger than 25 MB and not added: larger.bin').waitFor();
    await click(page, 'Save');
    await page.getByRole('region', { name: 'Files' }).waitFor({ timeout: 60_000 });
    await screenshot(page, 'files');
    await click(page, 'Admin');
    await allow('10');

    await refresh(member.page);
    await member.page.getByRole('button', { name: /^Shared portal/ }).click();
    for (const [file, content] of [
      ['Ключ сервера.pem', Buffer.from(fileContent)],
      ['largest.bin', largest],
    ]) {
      const download = member.page.waitForEvent('download', { timeout: 60_000 });
      await click(member.page, `Save ${file}`);
      const saved = await download;
      assert.equal(saved.suggestedFilename(), file);
      assert.ok(content.equals(await readFile(await saved.path())), file);
    }
  });

  await t.test('withdraw access and mark what was seen', async () => {
    const { page } = owner;
    await manage(page);
    await click(page, `Remove ${email}`);
    await click(page, 'Save access');
    await page.getByText('Saved.').waitFor();
    await click(page, 'Security report');
    const exposed = page.getByRole('region', { name: 'Known to former readers' });
    const portal = exposed.getByRole('button', { name: 'Shared portal', exact: true });
    await portal.first().waitFor();

    // Another tag is no new password.
    await portal.first().click();
    await click(page, 'Edit');
    await page.getByLabel(/^Tags/).fill('seen');
    await click(page, 'Save');
    await page.getByRole('heading', { name: 'Shared portal' }).waitFor();
    await click(page, 'Security report');
    await portal.first().waitFor();
    const before = await portal.count();
    await click(page, 'Organizations');
    const choice = page.getByLabel('Organization', { exact: true });
    if (await choice.count()) await choice.selectOption({ label: name });
    await section(page, 'Exposure');
    await page.getByText(`Lost access: ${email}`).waitFor();
    await screenshot(page, 'team-exposure');
    await click(page, 'Security report');
    // Other tests and earlier runs leave records here, also with the same title.
    for (let left = before; left > 0; left--) {
      await exposed
        .getByRole('button', { name: 'Changed at the service: Shared portal' })
        .first()
        .click();
      await portal.nth(left - 1).waitFor({ state: 'detached' });
    }

    const former = member.page;
    await refresh(former);
    await former.getByText('Your vault is empty.').waitFor();
    assert.equal(await former.getByRole('button', { name: /Shared portal/ }).count(), 0);
  });

  await t.test('change, move and erase several records', async () => {
    const { page } = owner;
    await click(page, 'All items');
    for (const title of [`${name} one`, `${name} two`]) {
      await click(page, 'Add record');
      await page.getByLabel('Title').fill(title);
      await page.getByLabel('Password', { exact: true }).fill(secret);
      await click(page, 'Save');
      await page.getByRole('heading', { name: title }).waitFor();
    }
    const select = async () => {
      await click(page, 'Select several');
      await page.getByRole('checkbox', { name: 'Select all shown' }).check();
      await page.getByText('2 records selected').waitFor();
    };
    await page.getByLabel('Search vault').fill(`title:"${name}"`);
    await select();
    await screenshot(page, 'bulk');
    await click(page, 'Tags…');
    await page.getByLabel('Add this tag').fill('bulk');
    await click(page, 'Apply');
    await select();
    await click(page, 'Move…');
    await page
      .getByRole('combobox', { name: 'Move to another collection' })
      .selectOption({ label: `${name} / ${name}` });
    await click(page, 'Move');
    await click(page, 'Select several');

    // Another session of the same person sees the copies with their content.
    await click(page, 'Lock');
    await administer(page);
    await page.locator('.nav-secondary').getByRole('button', { name, exact: true }).click();
    await page.getByLabel('Search vault').fill('tag:bulk');
    await page.getByRole('button', { name: `${name} one` }).click();
    await click(page, 'Show Password');
    await page.getByText(secret).waitFor();
    await click(page, 'Filter and sort');
    await screenshot(page, 'search-filter');
    await click(page, 'Filter and sort');
    await select();
    await click(page, 'Move to trash');
    await page.getByText('No matching items').waitFor();
    // The originals are there as well.
    await click(page, 'Trash');
    await page.getByLabel('Search vault').fill(`tag:bulk title:"${name}"`);
    await click(page, 'Select several');
    await page.getByRole('checkbox', { name: 'Select all shown' }).check();
    await page.getByText('4 records selected').waitFor();
    await click(page, 'Delete now');
    await click(page, 'Delete permanently');
    await page
      .getByRole('status')
      .filter({ hasText: /trash is empty/ })
      .waitFor();
    await page.getByLabel('Search vault').fill('');
  });

  await t.test('forbid exports', async () => {
    const { page } = owner;
    await click(page, 'Organizations');
    const choice = page.getByLabel('Organization', { exact: true });
    if (await choice.count()) await choice.selectOption({ label: name });
    await section(page, 'General');
    await page.getByLabel('Who may export records').selectOption('nobody');
    await click(page, 'Save rules');
    await page.getByRole('button', { name: 'Save rules', disabled: true }).waitFor();
    await click(page, 'Import and export');
    // Reading stays possible, saving a file does not.
    await page.getByRole('checkbox', { name: `${name} / ${name}`, disabled: true }).waitFor();
  });

  await t.test('export the event log', async () => {
    const { page } = owner;
    await click(page, 'Organizations');
    const choice = page.getByLabel('Organization', { exact: true });
    if (await choice.count()) await choice.selectOption({ label: name });
    await section(page, 'Event log');
    await page.getByRole('listitem').filter({ hasText: 'Key replaced' }).first().waitFor();
    await screenshot(page, 'team-events');
    const downloading = page.waitForEvent('download');
    await click(page, 'Export CSV');
    const file = await (await downloading).path();
    const text = await readFile(file, 'utf8');
    assert.match(text, /"memberConfirmed"/);
    assert.ok(!text.includes(secret) && !text.includes('Shared portal'));
    await page.setViewportSize({ width: 390, height: 844 });
    await screenshot(page, 'team-phone');
  });

  assert.deepEqual([...owner.problems, ...member.problems], []);
});
