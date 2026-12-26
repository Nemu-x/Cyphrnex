import { randomUUID } from 'node:crypto';

/** Defaults match deploy/docker/test.env. */
export const url = process.env.CYPHRNEX_URL ?? 'http://localhost:8089';
const setupCode = 'synthetic-setup-code';
const administrator = 'admin@example.test';

/** Synthetic data. Every run uses a new account, so runs do not affect each other. */
export const password = 'synthetic horse battery staple';
export const newEmail = () => `${randomUUID()}@example.test`;

/** Fails the test on script errors and on violations of the content security policy. */
export function collectProblems(page) {
  const problems = [];
  page.on('pageerror', (error) => problems.push(String(error)));
  page.on('console', (message) => {
    if (message.type() === 'error') problems.push(message.text());
  });
  return problems;
}

/** Creates an account from the first page and returns its recovery code. */
async function createAccount(page, email, codeLabel, accountCode) {
  await page.getByLabel('Email').fill(email);
  await page.getByLabel(codeLabel, { exact: true }).fill(accountCode);
  await page.getByLabel('Master password', { exact: true }).fill(password);
  await page.getByLabel('Repeat the master password', { exact: true }).fill(password);
  await page.getByRole('button', { name: 'Create account' }).click();
  const code = await page.locator('.recovery-code').textContent();
  await page.getByLabel(/last five characters/).fill(code.split('-').at(-1));
  await page.getByRole('button', { name: 'I saved the code' }).click();
  await page.getByText('The account was created.').waitFor();
  return code;
}

/** Signs in as the administrator, who is created on a new server, and opens the page. */
export async function administer(page) {
  await page.goto(url);
  const heading = page.getByRole('heading', { name: 'Create the administrator' });
  const { needed } = await page.evaluate(async () => (await fetch('/api/setup')).json());
  if (needed) {
    await heading.waitFor();
    await createAccount(page, administrator, 'Setup code', setupCode);
  }
  await signIn(page, administrator);
  await page.getByRole('button', { name: 'Admin', exact: true }).click();
}

/** Registers a new person through an invitation, like a company does. */
export async function register(page, email) {
  await administer(page);
  await page.getByLabel('Email').fill(email);
  await page.getByRole('button', { name: 'Create invitation' }).click();
  const invitation = await page.locator('.recovery-code').textContent();
  await page.getByRole('button', { name: 'Lock', exact: true }).click();
  await page.getByRole('button', { name: 'I have an invitation' }).click();
  return createAccount(page, email, 'Invitation code', invitation);
}

export async function signIn(page, email, secret = password) {
  await page.getByLabel('Email').fill(email);
  await page.getByLabel('Master password', { exact: true }).fill(secret);
  await page.getByRole('button', { name: 'Sign in and unlock' }).click();
}
