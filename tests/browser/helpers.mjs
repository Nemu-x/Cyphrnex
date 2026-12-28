import { execFileSync } from 'node:child_process';
import { createHmac, randomUUID } from 'node:crypto';
import { join } from 'node:path';
import { setTimeout } from 'node:timers/promises';

/** Defaults match deploy/docker/test.env. */
export const url = process.env.CYPHRNEX_URL ?? 'http://localhost:8089';
const setupCode = 'synthetic-setup-code';
const administrator = 'admin@example.test';

/** Synthetic data. Every run uses a new account, so runs do not affect each other. */
export const password = 'synthetic horse battery staple';
export const newEmail = () => `${randomUUID()}@example.test`;

/**
 * Has to be awaited between starting a container and using a browser. On Linux, containers
 * change the network interfaces of the host for some seconds, and Chromium then ends its
 * requests with ERR_NETWORK_CHANGED.
 */
export const networkSettled = () => setTimeout(4000);

/** Fails the test on script errors and on violations of the content security policy. */
export function collectProblems(page) {
  const problems = [];
  page.on('pageerror', (error) => problems.push(String(error)));
  page.on('console', (message) => {
    if (message.type() === 'error') problems.push(message.text());
  });
  return problems;
}

/**
 * Creates an account from the first page and returns its recovery code. Links to an
 * organization already contain the code for registration.
 */
export async function createAccount(page, email, codeLabel, accountCode) {
  // Already filled in after signing in at a company.
  if (email) await page.getByLabel('Email').fill(email);
  if (codeLabel) await page.getByLabel(codeLabel, { exact: true }).fill(accountCode);
  await page.getByLabel('Master password', { exact: true }).fill(password);
  await page.getByLabel('Repeat the master password', { exact: true }).fill(password);
  await page.getByRole('button', { name: 'Create account' }).click();
  const code = await page.locator('.recovery-code').textContent();
  await page.getByLabel(/last five characters/).fill(code.split('-').at(-1));
  await page.getByRole('button', { name: 'I saved the code' }).click();
  await page.getByText('The account was created.').waitFor();
  return code;
}

/** The code an authenticator app shows for a Base32 secret, some steps from now. */
export function totp(secret, steps = 0) {
  const alphabet = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';
  const bits = [...secret].map((char) => alphabet.indexOf(char).toString(2).padStart(5, '0'));
  const bytes = bits.join('').match(/.{8}/g);
  const key = Buffer.from(bytes.map((byte) => parseInt(byte, 2)));
  const counter = Buffer.alloc(8);
  counter.writeBigUInt64BE(BigInt(Math.floor(Date.now() / 30_000) + steps));
  const hash = createHmac('sha1', key).update(counter).digest();
  const offset = hash[19] & 15;
  return String((hash.readUInt32BE(offset) & 0x7fffffff) % 1_000_000).padStart(6, '0');
}

/** Sets up an authenticator app on the current page. Returns its secret and the backup codes. */
export async function enrolApp(page) {
  const failed = [];
  const onFailed = (request) =>
    failed.push(`${new URL(request.url()).pathname}: ${request.failure()?.errorText}`);
  page.on('requestfailed', onFailed);
  await page.getByRole('button', { name: 'Set up', exact: true }).click();
  const secret = await page
    .locator('.recovery-code')
    .textContent()
    .catch(async (cause) => {
      // Without this, the log only says that nothing appeared.
      const shown = await page.getByRole('main').innerText({ timeout: 1000 });
      throw new Error(`No secret. Shown: ${shown}\nFailed requests: ${failed.join(', ')}`, {
        cause,
      });
    });
  page.off('requestfailed', onFailed);
  await page.getByLabel('Code shown by the app').fill(totp(secret));
  await page.getByRole('button', { name: 'Activate' }).click();
  await page.getByRole('heading', { name: 'Backup codes' }).waitFor();
  const codes = await page.locator('.recovery-code span').allTextContents();
  await page.getByRole('button', { name: 'I saved the codes' }).click();
  return { secret, codes };
}

/** Creates an organization, which is then the open one. */
export async function createOrganization(page, name) {
  await page.getByRole('button', { name: 'Organizations', exact: true }).click();
  const form = page.getByRole('form', { name: 'New organization' });
  // Folded away for whoever has one, like administrators of earlier runs.
  const more = page.getByText('Create or join another organization');
  await form.or(more).first().waitFor();
  if (await more.count()) await more.click();
  await form.getByLabel('Name').fill(name);
  await form.getByRole('button', { name: 'Create organization' }).click();
  await page.getByRole('heading', { name, exact: true }).waitFor();
}

/**
 * Signs in as the administrator, who is created on a new server, and opens the page.
 * Codes work once in 30 seconds, so every call sets up a new authenticator app.
 */
export async function administer(page, address = url) {
  await page.goto(address);
  const heading = page.getByRole('heading', { name: 'Create the administrator' });
  const { needed } = await page.evaluate(async () => (await fetch('/api/setup')).json());
  if (needed) {
    await heading.waitFor();
    await createAccount(page, administrator, 'Setup code', setupCode);
  } else {
    serverCommand('reset-second-factor', administrator);
  }
  // The form is behind it if everybody else has to use a company account.
  const local = page.getByRole('button', { name: 'Sign in as administrator' });
  await page.getByLabel('Email').or(local).first().waitFor();
  if (await local.count()) await local.click();
  await signIn(page, administrator);
  await page.getByRole('heading', { name: 'Set up a second factor' }).waitFor();
  await enrolApp(page);
  await page.getByRole('button', { name: 'Admin', exact: true }).click();
}

/** Runs Docker Compose for a stack with synthetic data. */
export function compose(project, command, { input = '', environment = {} } = {}) {
  const docker = join(import.meta.dirname, '../../deploy/docker');
  const files = ['--env-file', join(docker, 'test.env'), '--file', join(docker, 'compose.yaml')];
  return execFileSync('docker', ['compose', '--project-name', project, ...files, ...command], {
    encoding: 'utf8',
    env: { ...process.env, ...environment },
    input,
    // A backup of a much used test installation is larger than the default of one MiB.
    maxBuffer: 1024 * 1024 * 1024,
    stdio: 'pipe',
  });
}

function serverCommand(...command) {
  compose('cyphrnex-test', ['exec', '--no-TTY', 'cyphrnex', 'cyphrnex-server', ...command]);
}

/**
 * Gives the page a synthetic device for passkeys, like Windows Hello. `leaked` tells which of
 * the secrets it computed for the page were in a request.
 */
export async function addAuthenticator(page) {
  const session = await page.context().newCDPSession(page);
  await session.send('WebAuthn.enable');
  const { authenticatorId } = await session.send('WebAuthn.addVirtualAuthenticator', {
    options: {
      protocol: 'ctap2',
      ctap2Version: 'ctap2_1',
      transport: 'internal',
      hasResidentKey: true,
      hasUserVerification: true,
      isUserVerified: true,
      hasPrf: true,
    },
  });
  const sent = [];
  page.on('request', (request) =>
    sent.push(request.url() + JSON.stringify(request.headers()) + (request.postData() ?? '')),
  );
  const secrets = new Set();
  await page.exposeFunction('computedSecret', (secret) => secrets.add(secret));
  const watch = () => {
    const usual = globalThis.PublicKeyCredential.prototype.getClientExtensionResults;
    globalThis.PublicKeyCredential.prototype.getClientExtensionResults = function () {
      const results = usual.call(this);
      const first = results.prf?.results?.first;
      if (first) globalThis.computedSecret(Array.from(new Uint8Array(first)).join());
      return results;
    };
  };
  await page.addInitScript(watch);
  await page.evaluate(watch);
  return {
    verify: (isUserVerified) =>
      session.send('WebAuthn.setUserVerified', { authenticatorId, isUserVerified }),
    secrets,
    leaked: () =>
      [...secrets].filter((secret) => {
        const bytes = Buffer.from(secret.split(',').map(Number));
        const forms = [secret, ...['base64', 'base64url', 'hex'].map((as) => bytes.toString(as))];
        return forms.some((form) => sent.some((text) => text.includes(form.replace(/=+$/, ''))));
      }),
  };
}

/** After locking or loading the page again, while the session still exists. */
export async function unlock(page, secret = password) {
  await page.getByRole('button', { name: 'Unlock', exact: true }).waitFor();
  await page.getByLabel('Master password', { exact: true }).fill(secret);
  await page.getByRole('button', { name: 'Unlock', exact: true }).click();
}

/** Locking alone keeps the session, so that the master password is enough. */
export async function leave(page) {
  const ended = page.waitForResponse(/logout/);
  await page.getByRole('button', { name: 'Lock', exact: true }).click();
  await page.getByRole('button', { name: 'Sign out', exact: true }).click();
  await ended;
}

/** Registers a new person through an invitation, like a company does. */
export async function register(page, email) {
  await administer(page);
  await page.getByRole('textbox', { name: 'Email', exact: true }).fill(email);
  await page.getByRole('button', { name: 'Create invitation' }).click();
  const invitation = await page.locator('.recovery-code').textContent();
  await leave(page);
  await page.getByRole('button', { name: 'I have an invitation' }).click();
  return createAccount(page, email, 'Invitation code', invitation);
}

export async function signIn(page, email, secret = password) {
  await page.getByLabel('Email').fill(email);
  await page.getByLabel('Master password', { exact: true }).fill(secret);
  await page.getByRole('button', { name: 'Sign in and unlock' }).click();
}
