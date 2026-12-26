import { randomUUID } from 'node:crypto';

export const url = process.env.CYPHRNEX_URL ?? 'http://localhost:8088';
export const registrationCode = process.env.CYPHRNEX_REGISTRATION_CODE;
if (!registrationCode)
  throw new Error('Set CYPHRNEX_REGISTRATION_CODE to the code of the test server');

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

export async function register(page, email) {
  await page.getByRole('button', { name: 'Create an account' }).click();
  await page.getByLabel('Email').fill(email);
  await page.getByLabel('Registration code', { exact: true }).fill(registrationCode);
  await page.getByLabel('Master password', { exact: true }).fill(password);
  await page.getByLabel('Repeat the master password', { exact: true }).fill(password);
  await page.getByRole('button', { name: 'Create account' }).click();
  const code = await page.locator('.recovery-code').textContent();
  await page.getByLabel(/last five characters/).fill(code.split('-').at(-1));
  await page.getByRole('button', { name: 'I saved the code' }).click();
  await page.getByText('The account was created.').waitFor();
  return code;
}

export async function signIn(page, email, secret = password) {
  await page.getByLabel('Email').fill(email);
  await page.getByLabel('Master password', { exact: true }).fill(secret);
  await page.getByRole('button', { name: 'Sign in and unlock' }).click();
}
