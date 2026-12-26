import { expect, it } from 'vitest';
import { Recovery, Registration, SignIn } from './index.ts';

const PASSWORD = 'synthetic master password';

function errorOf(action: () => unknown) {
  try {
    action();
  } catch (error) {
    return error instanceof Error ? error.message : undefined;
  }
  return undefined;
}

it('reports mistakes with stable codes', () => {
  expect(errorOf(() => Registration.start('nobody', 'code', PASSWORD))).toBe('invalidEmail');
  expect(errorOf(() => Registration.start('a@b', 'code', 'short'))).toBe('passwordTooShort');
  expect(errorOf(() => Recovery.start('a@b', 'AAAAA', PASSWORD))).toBe('invalidRecoveryCode');
});

it('sends no password and does not trust malformed answers', () => {
  const signIn = SignIn.start(' Alice@Example.com', PASSWORD);
  expect(JSON.parse(signIn.message)).toMatchObject({ email: 'alice@example.com' });
  expect(signIn.message).not.toContain(PASSWORD);
  expect(errorOf(() => signIn.finish('{"secret":"value"}'))).toBe('untrustedServer');
  // Each step works once.
  expect(errorOf(() => signIn.open('{}'))).toBe('internal');
});
