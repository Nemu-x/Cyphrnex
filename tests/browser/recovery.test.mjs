import assert from 'node:assert/strict';
import { test } from 'node:test';
import { chromium } from 'playwright-core';
import {
  administer,
  collectProblems,
  createAccount,
  enrolApp,
  newEmail,
  password,
  signIn,
} from './helpers.mjs';

const personalSecret = 'synthetic-personal-secret';
const workSecret = 'synthetic-work-secret';
const lastPassword = 'a third synthetic battery staple';
const administrator = 'admin@example.test';

test('a workspace outlives its person', { timeout: 150_000 }, async (t) => {
  const browser = await chromium.launch({ channel: 'chromium' });
  t.after(() => browser.close());
  const open = async () => {
    const context = await browser.newContext({ viewport: { width: 1180, height: 900 } });
    context.setDefaultTimeout(10_000);
    const page = await context.newPage();
    return { page, problems: collectProblems(page) };
  };
  const click = (page, name) => page.getByRole('button', { name, exact: true }).click();
  const screenshot = async (page, name) => {
    if (process.env.SCREENSHOTS) {
      await page.screenshot({ path: `${process.env.SCREENSHOTS}/${name}.png`, fullPage: true });
    }
  };
  const [owner, trustee, member] = [await open(), await open(), await open()];
  const [trusteeEmail, memberEmail] = [newEmail(), newEmail()];
  const name = `Recovery ${trusteeEmail.slice(0, 8)}`;
  const workspace = `Workspace of ${memberEmail}`;

  const section = async (page, title) => {
    await click(page, 'Organizations');
    const heading = page.getByRole('heading', { name, exact: true });
    const choice = page.getByLabel('Organization', { exact: true });
    await heading.or(choice).first().waitFor();
    if (await choice.count()) await choice.selectOption({ label: name });
    await page
      .getByRole('navigation', { name: 'Sections of the organization' })
      .getByRole('button', { name: title })
      .click();
  };
  const refresh = async (page) => {
    await click(page, 'All items');
    const loaded = page.waitForResponse((response) => response.url().endsWith('/api/vault'));
    await click(page, 'Refresh');
    await loaded;
    await page.waitForLoadState('networkidle');
  };
  /** New sign-ins count as a recent confirmation, which may be over by now. */
  const confirm = async (page, done) => {
    const form = page.getByRole('form', { name: 'Confirm it is you' });
    await form.or(done).first().waitFor();
    if (await form.count()) {
      await form.getByLabel('Master password', { exact: true }).fill(password);
      await form.getByRole('button', { name: 'Confirm it is you' }).click();
    }
    await done.waitFor();
  };
  const save = async (page, title, secret, place) => {
    await click(page, 'All items');
    await click(page, 'Add record');
    const choice = page.locator('form').getByLabel('Collection', { exact: true });
    if (place) await choice.selectOption({ label: place });
    await page.getByLabel('Title').fill(title);
    await page.getByLabel('Password', { exact: true }).fill(secret);
    await click(page, 'Save');
    await page.getByRole('heading', { name: title }).waitFor();
  };
  const reads = async (page, title, secret) => {
    await page.getByRole('button', { name: new RegExp(title) }).click();
    await click(page, 'Show Password');
    await page.getByText(secret).waitFor();
  };

  await t.test('an owner turns on workspaces and names trustees', async () => {
    const { page } = owner;
    await administer(page);
    await click(page, 'Organizations');
    const form = page.getByRole('form', { name: 'New organization' });
    await form.getByLabel('Name').fill(name);
    await form.getByRole('button', { name: 'Create organization' }).click();
    await section(page, 'General');
    const rule = page.getByLabel(/^Every member gets a workspace/);
    if (!(await rule.isChecked())) {
      await rule.check();
      await click(page, 'Save rules');
      await page.getByRole('button', { name: 'Save rules', disabled: true }).waitFor();
    }
    for (const [person, email] of [
      [trustee.page, trusteeEmail],
      [member.page, memberEmail],
    ]) {
      await section(page, 'People');
      await page.getByLabel('Email').fill(email);
      await click(page, 'Create link');
      const link = page.locator('.recovery-code').filter({ hasText: '#join=' });
      await page.getByText(`Send this link to ${email}`).waitFor();
      await person.goto(await link.textContent());
      await createAccount(person, email);
      await signIn(person, email);
      await click(person, 'Join');
      await person.getByText(`${name}: waiting`).waitFor();
      await refresh(page);
    }
    await section(page, 'Recovery');
    await page.getByLabel(administrator).check();
    await page.getByLabel(trusteeEmail).check();
    await page.getByText(/Name at least 3 trustees/).waitFor();
    await click(page, 'Switch on');
    await confirm(page, page.getByRole('heading', { name: 'Trustees', exact: true }));
    await screenshot(page, 'recovery-owner');
  });

  await t.test('a member keeps work and private records apart', async () => {
    const { page } = member;
    await refresh(page);
    await save(page, 'Work portal', workSecret, `${name} / My workspace`);
    await page.getByText(new RegExp(`^Belongs to ${name}`)).waitFor();
    // Personal unless another place is chosen: nothing becomes the company's by accident.
    await save(page, 'Private portal', personalSecret);
    await page.getByText(/^Private: only you can open it/).waitFor();
    await screenshot(page, 'workspace-member');
  });

  await t.test('the member leaves', async () => {
    const { page } = owner;
    await section(page, 'People');
    await click(page, `Remove: ${memberEmail}`);
    const panel = page.getByRole('group', { name: `Remove: ${memberEmail}` });
    await panel.getByText(/The workspace has 1 record\. It stays/).waitFor();
    await screenshot(page, 'offboarding');
    await panel.getByRole('button', { name: `Remove: ${memberEmail}` }).click();
    await panel.waitFor({ state: 'detached' });

    await refresh(member.page);
    await member.page.getByRole('button', { name: /Private portal/ }).waitFor();
    assert.equal(await member.page.getByRole('button', { name: /Work portal/ }).count(), 0);
  });

  await t.test('one trustee asks and has no access yet', async () => {
    const { page } = trustee;
    await click(page, 'Settings');
    await enrolApp(page);
    await refresh(page);
    await section(page, 'Recovery');
    await page.getByLabel('Collection', { exact: true }).selectOption({ label: workspace });
    await page.getByLabel(/^Explanation/).fill('synthetic handover');
    await click(page, 'Ask for access');
    await confirm(page, page.getByText(/^Waits for 1 approval\./));
    assert.equal(await page.getByRole('button', { name: /^(Approve|Open now)/ }).count(), 0);
  });

  await t.test('another trustee approves', async () => {
    const { page } = owner;
    await refresh(page);
    await section(page, 'Recovery');
    await page.getByText('1 request waits for you.').waitFor();
    await page.getByText('synthetic handover').waitFor();
    await click(page, `Approve: ${workspace}`);
    await page.getByText(/in person or by phone/).waitFor();
    await screenshot(page, 'recovery-approve');
    await click(page, 'Approve');
    await confirm(page, page.getByText(`Approved by ${administrator}`));
    // Approving gives no access.
    assert.equal(await page.getByRole('button', { name: /^Open now/ }).count(), 0);
  });

  await t.test('the first trustee opens it and names a successor', async () => {
    const { page } = trustee;
    await refresh(page);
    await section(page, 'Recovery');
    await click(page, `Open now: ${workspace}`);
    await confirm(page, page.getByText(/^Open until/));
    await screenshot(page, 'recovery-open');
    await click(page, 'All items');
    await reads(page, 'Work portal', workSecret);
    assert.equal(await page.getByRole('button', { name: /Private portal/ }).count(), 0);

    await section(page, 'Recovery');
    await page.getByLabel('Hand over to').selectOption({ label: administrator });
    await click(page, 'Make this person responsible');
    await confirm(page, page.getByText(/^Ended/));
    await click(page, 'All items');
    assert.equal(await page.getByRole('button', { name: /Work portal/ }).count(), 0);

    await refresh(owner.page);
    const shared = owner.page.locator('.nav-secondary').getByRole('button', { name: memberEmail });
    await shared.click();
    await reads(owner.page, 'Work portal', workSecret);
  });

  await t.test('replace the keys together with the password', async () => {
    const { page } = member;
    await click(page, 'Settings');
    await page.getByLabel('Current master password', { exact: true }).fill(password);
    await page.getByLabel('New master password', { exact: true }).fill(lastPassword);
    await page.getByLabel('Repeat the master password', { exact: true }).fill(lastPassword);
    await page.getByRole('checkbox', { name: /replace the keys/ }).check();
    await click(page, 'Change master password');
    await page.getByText(/^Nothing has changed yet/).waitFor();
    const shown = await page.locator('.recovery-code').textContent();
    await page.getByLabel(/last five characters/).fill(shown.split('-').at(-1));
    await click(page, 'I saved the code');
    await page.getByRole('button', { name: 'Sign in and unlock' }).waitFor();
    await signIn(page, memberEmail, lastPassword);
    await reads(page, 'Private portal', personalSecret);
  });

  assert.deepEqual([...owner.problems, ...trustee.problems], []);
  // Locking tries to end the session, which was over since the keys were replaced.
  assert.equal(member.problems.length, 1);
  assert.match(member.problems[0], /401 \(Unauthorized\)/);
});
