import assert from 'node:assert/strict';
import { test } from 'node:test';
import { chromium } from 'playwright-core';
import {
  administer,
  collectProblems,
  createAccount,
  newEmail,
  password,
  signIn,
  url,
} from './helpers.mjs';

const secret = 'synthetic-personal-secret';
const newPassword = 'another synthetic battery staple';
const lastPassword = 'a third synthetic battery staple';

test('two officers restore the access of a member', { timeout: 120_000 }, async (t) => {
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
  const [owner, officer, member] = [await open(), await open(), await open()];
  const [officerEmail, memberEmail] = [newEmail(), newEmail()];
  const name = `Recovery ${officerEmail.slice(0, 8)}`;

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

  await t.test('an owner chooses the officers', async () => {
    const { page } = owner;
    await administer(page);
    await click(page, 'Organizations');
    const form = page.getByRole('form', { name: 'New organization' });
    await form.getByLabel('Name').fill(name);
    await form.getByRole('button', { name: 'Create organization' }).click();
    for (const [person, email] of [
      [officer.page, officerEmail],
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
    await page.getByLabel('admin@example.test').check();
    await page.getByLabel(officerEmail).check();
    await click(page, 'Switch on');
    await confirm(page, page.getByRole('heading', { name: 'Your vault' }));
  });

  await t.test('a member agrees', async () => {
    const { page } = member;
    await refresh(page);
    await click(page, 'Add record');
    await page.getByLabel('Title').fill('Private portal');
    await page.getByLabel('Password', { exact: true }).fill(secret);
    await click(page, 'Save');
    await page.getByRole('heading', { name: 'Private portal' }).waitFor();
    await section(page, 'Recovery');
    await page.getByText(officerEmail).waitFor();
    await screenshot(page, 'recovery-member');
    await click(page, 'I agree');
    await confirm(page, page.getByText(/^You agreed\./));
  });

  let code;
  await t.test('one officer asks, the other approves', async () => {
    const { page } = officer;
    await refresh(page);
    await section(page, 'Recovery');
    await page.getByLabel('Member', { exact: true }).selectOption({ label: memberEmail });
    await click(page, 'Ask for approval');
    await confirm(page, page.getByText(/Waiting for a second officer/));
    assert.equal(await page.getByRole('button', { name: /^(Approve|Create code)/ }).count(), 0);

    await refresh(owner.page);
    await section(owner.page, 'Recovery');
    await click(owner.page, `Approve: ${memberEmail}`);
    await owner.page.getByText(/First ask/).waitFor();
    await screenshot(owner.page, 'recovery-approve');
    await click(owner.page, 'Approve');
    await confirm(owner.page, owner.page.getByText(/approved by admin@example.test/));

    await refresh(page);
    await section(page, 'Recovery');
    await click(page, `Create code: ${memberEmail}`);
    await confirm(page, page.locator('.recovery-code'));
    code = await page.locator('.recovery-code').textContent();
    await screenshot(page, 'recovery-code');
  });

  const saveCode = async (page) => {
    const shown = await page.locator('.recovery-code').textContent();
    assert.notEqual(shown, code);
    await page.getByLabel(/last five characters/).fill(shown.split('-').at(-1));
    await click(page, 'I saved the code');
  };
  const reads = async (page) => {
    await page.getByRole('button', { name: /Private portal/ }).click();
    await click(page, 'Show Password');
    await page.getByText(secret).waitFor();
  };

  await t.test('the member signs in with a new password', async () => {
    const { page } = member;
    await page.goto(url);
    await click(page, 'Forgot the master password?');
    await page.getByLabel('Email').fill(memberEmail);
    await page.getByRole('textbox', { name: 'Recovery code' }).fill(code);
    await page.getByLabel('New master password', { exact: true }).fill(newPassword);
    await page.getByLabel('Repeat the master password', { exact: true }).fill(newPassword);
    await click(page, 'Set new master password');
    await page.locator('.recovery-code').waitFor();
    await saveCode(page);
    await page.getByText('The master password was changed. Sign in with the new one.').waitFor();
    await signIn(page, memberEmail, newPassword);
    await reads(page);
    // The agreement ended together with the old keys.
    await section(page, 'Recovery');
    await page.getByText(/^You did not agree\./).waitFor();
  });

  await t.test('replace the keys together with the password', async () => {
    const { page } = member;
    await click(page, 'Settings');
    await page.getByLabel('Current master password', { exact: true }).fill(newPassword);
    await page.getByLabel('New master password', { exact: true }).fill(lastPassword);
    await page.getByLabel('Repeat the master password', { exact: true }).fill(lastPassword);
    await page.getByRole('checkbox', { name: /replace the keys/ }).check();
    await click(page, 'Change master password');
    await page.getByText(/^Nothing has changed yet/).waitFor();
    await saveCode(page);
    await page.getByRole('button', { name: 'Sign in and unlock' }).waitFor();
    await signIn(page, memberEmail, lastPassword);
    await reads(page);
  });

  assert.deepEqual([...owner.problems, ...officer.problems], []);
  // Locking tries to end the session, which was over since the keys were replaced.
  assert.equal(member.problems.length, 1);
  assert.match(member.problems[0], /401 \(Unauthorized\)/);
});
