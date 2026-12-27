import assert from 'node:assert/strict';
import { test } from 'node:test';
import { chromium } from 'playwright-core';
import { administer, collectProblems, newEmail, register, signIn, url } from './helpers.mjs';

test('administrators manage people', { timeout: 60_000 }, async (t) => {
  const browser = await chromium.launch({ channel: 'chromium' });
  t.after(() => browser.close());
  const open = async () => {
    const context = await browser.newContext({ viewport: { width: 1180, height: 760 } });
    context.setDefaultTimeout(10_000);
    return context.newPage();
  };
  const member = await open();
  const email = newEmail();
  await register(member, email);
  await signIn(member, email);
  await member.getByText('Your vault is empty.').waitFor();
  assert.equal(await member.getByRole('button', { name: 'Admin', exact: true }).count(), 0);

  const admin = await open();
  const problems = collectProblems(admin);
  await administer(admin);
  // The event log on the same page shows the address as well.
  await admin.getByText(email, { exact: true }).waitFor();
  if (process.env.SCREENSHOTS) {
    await admin.screenshot({ path: `${process.env.SCREENSHOTS}/administration.png` });
    await admin.setViewportSize({ width: 390, height: 844 });
    await admin.screenshot({ path: `${process.env.SCREENSHOTS}/administration-phone.png` });
  }
  await admin.getByRole('button', { name: `Disable: ${email}` }).click();
  await admin.getByRole('button', { name: `Enable: ${email}` }).waitFor();
  assert.deepEqual(problems, []);

  await member.goto(url);
  await signIn(member, email);
  await member.getByText('This account is disabled.').waitFor();

  await admin.getByRole('button', { name: `Delete account: ${email}` }).click();
  await admin.getByText(/cannot be undone/).waitFor();
  await admin.getByRole('button', { name: 'Delete account', exact: true }).click();
  await admin.getByRole('button', { name: `Enable: ${email}` }).waitFor({ state: 'detached' });
  await signIn(member, email);
  await member.getByText('The email address or master password is wrong.').waitFor();
});
