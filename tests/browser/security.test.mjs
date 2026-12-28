import assert from 'node:assert/strict';
import { test } from 'node:test';
import { chromium } from 'playwright-core';
import {
  addAuthenticator,
  collectProblems,
  enrolApp,
  leave,
  newEmail,
  password,
  register,
  signIn,
  totp,
  unlock,
  url,
} from './helpers.mjs';

const secret = 'synthetic-record-secret';

test('account security works against the real stack', { timeout: 90_000 }, async (t) => {
  const browser = await chromium.launch({ channel: 'chromium' });
  t.after(() => browser.close());
  const open = async () => {
    const context = await browser.newContext({ viewport: { width: 1180, height: 900 } });
    context.setDefaultTimeout(10_000);
    return context.newPage();
  };
  const page = await open();
  const problems = collectProblems(page);
  const button = (name) => page.getByRole('button', { name, exact: true });
  const screenshot = async (name) => {
    const directory = process.env.SCREENSHOTS;
    if (directory) await page.screenshot({ path: `${directory}/${name}.png`, fullPage: true });
  };
  const email = newEmail();
  await register(page, email);
  await signIn(page, email);
  await page.getByText('Your vault is empty.').waitFor();
  let codes;
  let device;
  let session;

  await t.test('generate a password and keep earlier versions', async () => {
    await button('Add record').click();
    await page.getByLabel('Title').fill('Example portal');
    await page.getByLabel('Password', { exact: true }).fill(secret);
    await button('Save').click();
    await button('Edit').click();
    await button('Generate: Password').click();
    const quick = await page.getByLabel('Password', { exact: true }).inputValue();
    assert.equal(quick.length, 20);
    await button('Rules for new passwords').click();
    const generated = await page.locator('.generator output').textContent();
    assert.equal(generated.length, 20);
    await screenshot('generator');
    await button('Use').click();
    await button('Save').click();
    // The editor has a button of the same name, until the record is saved.
    await button('Edit').waitFor();
    await button('Show Password').click();
    await page.getByText(generated, { exact: true }).waitFor();
    await button('Show earlier versions').click();
    await page.getByText(/^Version from/).click();
    const history = page.getByRole('region', { name: 'Earlier versions' });
    await history.getByRole('button', { name: 'Show Password' }).click();
    await history.getByText(secret).waitFor();
    await screenshot('history');
    await history.getByRole('button', { name: 'Restore this version' }).click();
    await history.waitFor({ state: 'detached' });
  });

  await t.test('move a record to the trash and back', async () => {
    await button('Move to trash').click();
    await button('Trash').click();
    await page.getByRole('button', { name: /Example portal/ }).click();
    await page.getByText(/Deleted for good after 30 days/).waitFor();
    await screenshot('trash');
    await button('Restore').click();
    await page.getByText('The trash is empty.').waitFor();
    await button('All items').click();
    await page.getByRole('button', { name: /Example portal/ }).waitFor();
    await button('Security report').click();
    await page.getByRole('heading', { name: 'Security report' }).waitFor();
    await screenshot('report');
  });

  await t.test('use an authenticator app and backup codes', async () => {
    await button('Settings').click();
    await button('Set up').waitFor();
    const enrolled = await enrolApp(page);
    codes = enrolled.codes;
    assert.equal(codes.length, 10);
    await page.getByText('10 unused codes').waitFor();
    await screenshot('settings');
    await leave(page);
    await signIn(page, email);
    const code = page.getByLabel('Code from your authenticator app');
    await screenshot('second-factor');
    await code.fill('000000');
    await button('Continue').click();
    await page.getByText('The code is wrong').waitFor();
    await code.fill(totp(enrolled.secret, 1));
    await button('Continue').click();
    await page.getByRole('button', { name: /Example portal/ }).waitFor();
    await leave(page);
    await signIn(page, email);
    await code.fill(codes[0].toLowerCase());
    await button('Continue').click();
    await page.getByRole('button', { name: /Example portal/ }).waitFor();
  });

  await t.test('use a passkey instead of the app', async () => {
    // Like an older security key: a second factor, but unable to open the vault.
    session = await page.context().newCDPSession(page);
    await session.send('WebAuthn.enable');
    const { authenticatorId } = await session.send('WebAuthn.addVirtualAuthenticator', {
      options: {
        protocol: 'ctap2',
        transport: 'internal',
        hasResidentKey: true,
        hasUserVerification: true,
        isUserVerified: true,
      },
    });
    await button('Settings').click();
    await page.getByLabel('Name for a new passkey').fill('Synthetic key');
    await button('Add passkey').click();
    await page.getByText('Synthetic key').waitFor();
    await page.getByText(/only a second factor/).waitFor();
    await page.getByRole('button', { name: 'Remove: Authenticator app' }).click();
    await page.getByText('Not set up').waitFor();
    await leave(page);
    await signIn(page, email);
    await page.getByLabel('Backup code', { exact: true }).waitFor();
    await button('Use passkey').click();
    await page.getByRole('button', { name: /Example portal/ }).waitFor();

    // Without user verification, holding the device would be enough.
    await leave(page);
    await session.send('WebAuthn.setUserVerified', { authenticatorId, isUserVerified: false });
    await signIn(page, email);
    await button('Use passkey').click();
    await page.getByText('The browser did not use a passkey.').waitFor();
    await session.send('WebAuthn.setUserVerified', { authenticatorId, isUserVerified: true });
    await button('Use passkey').click();
    await page.getByRole('button', { name: /Example portal/ }).waitFor();
    await session.send('WebAuthn.removeVirtualAuthenticator', { authenticatorId });
    await session.send('WebAuthn.disable');
  });

  await t.test('open the locked vault with the passkey alone', async () => {
    await button('Lock').click();
    await button('Unlock').waitFor();
    assert.equal(await button('Unlock with a passkey').count(), 0);
    await unlock(page);
    device = await addAuthenticator(page);
    await button('Settings').click();
    await page.getByLabel('Name for a new passkey').fill('Synthetic laptop');
    await button('Add passkey').click();
    await page.getByText('Passkey, opens the vault').waitFor();
    await screenshot('passkeys');
    await button('Lock').click();
    await button('Unlock with a passkey').waitFor();
    await screenshot('unlock-with-passkey');
    await button('Unlock with a passkey').click();
    await page.getByRole('button', { name: /Example portal/ }).waitFor();

    // It counts as a confirmation too: changes ask for nothing more.
    await button('Settings').click();
    await button('Create new codes').click();
    await page.getByRole('heading', { name: 'Backup codes' }).waitFor();
    codes = await page.locator('.recovery-code span').allTextContents();
    await button('I saved the codes').click();
    await page.reload();
    await button('Unlock with a passkey').click();
    await page.getByRole('button', { name: /Example portal/ }).click();
    await button('Show Password').click();
    await page.getByText(secret).waitFor();
    // The same passkey computes the same secret each time.
    assert.equal(device.secrets.size, 1);
    assert.deepEqual(device.leaked(), []);
  });

  await t.test('change the master password, which ends other sessions', async () => {
    const other = await open();
    await other.goto(url);
    await signIn(other, email);
    await other.getByLabel('Backup code', { exact: true }).fill(codes[1]);
    await other.getByRole('button', { name: 'Continue' }).click();
    await other.getByRole('button', { name: /Example portal/ }).waitFor();

    await leave(page);
    await signIn(page, email);
    await button('Use passkey').click();
    await button('Settings').click();
    await page.getByRole('button', { name: /^Sign out: / }).waitFor();
    const changed = `${password} changed`;
    await page.getByLabel('Current master password', { exact: true }).fill(password);
    await page.getByLabel('New master password', { exact: true }).fill(changed);
    await page.getByLabel('Repeat the master password', { exact: true }).fill(changed);
    await button('Change master password').click();
    await page.getByText('The master password was changed.').waitFor();
    assert.equal(await page.getByRole('button', { name: /^Sign out: / }).count(), 0);

    // Locking keeps the session, which must not keep what the old password opened.
    await button('Lock').click();
    await unlock(page, changed);
    await page.getByRole('button', { name: /Example portal/ }).waitFor();

    await other.getByRole('button', { name: /Example portal/ }).click();
    await other.getByRole('button', { name: 'Move to trash' }).click();
    await other.getByText('The session has ended.').waitFor();

    await leave(page);
    await signIn(page, email);
    await page.getByText('The email address or master password is wrong.').waitFor();
    await signIn(page, email, changed);
    await button('Use passkey').click();
    await page.getByRole('button', { name: /Example portal/ }).click();
    await button('Show Password').click();
    await page.getByText(secret).waitFor();

    // The account key is the same, so the passkey still opens the vault.
    await button('Lock').click();
    await button('Unlock with a passkey').click();
    await page.getByRole('button', { name: /Example portal/ }).waitFor();

    // A device can refuse from one day to the next. The master password is the other way.
    await button('Lock').click();
    await device.verify(false);
    await button('Unlock with a passkey').click();
    await page.getByText('The browser did not use a passkey.').waitFor();
    await unlock(page, changed);
    await page.getByRole('button', { name: /Example portal/ }).waitFor();
  });

  // Chromium logs the answers to a wrong code and password as errors.
  assert.deepEqual(
    problems.filter((problem) => !/status of 403/.test(problem)),
    [],
  );
});
