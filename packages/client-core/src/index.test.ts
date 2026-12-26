import { expect, it } from 'vitest';
import { otpErrorCode, Totp } from './index.ts';

const RFC_SECRET = 'GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ';

function errorFor(uri: string) {
  try {
    Totp.fromUri(uri);
  } catch (error) {
    return otpErrorCode(error);
  }
  return undefined;
}

it('computes RFC 6238 codes through WebAssembly', () => {
  const totp = Totp.fromUri(`otpauth://totp/a?secret=${RFC_SECRET}&digits=8`);
  expect(totp.codeAt(59_000)).toBe('94287082');
  expect(totp.codeAt(20_000_000_000_000)).toBe('65353130');
  expect(totp.secondsRemaining(59_000)).toBe(1);
});

it('reports every rejection with a known code', () => {
  expect(errorFor('https://example.com')).toBe('invalidUri');
  expect(errorFor('otpauth://hotp/a?secret=MFRGG')).toBe('unsupportedType');
  expect(errorFor('otpauth://totp/a?secret=MFRGG&secret=MFRGG')).toBe('repeatedParameter');
  expect(errorFor('otpauth://totp/a')).toBe('missingSecret');
  expect(errorFor('otpauth://totp/a?secret=1')).toBe('invalidSecret');
  expect(errorFor('otpauth://totp/a?secret=MFRGG&algorithm=MD5')).toBe('unsupportedAlgorithm');
  expect(errorFor('otpauth://totp/a?secret=MFRGG&digits=5')).toBe('invalidDigits');
  expect(errorFor('otpauth://totp/a?secret=MFRGG&period=0')).toBe('invalidPeriod');
});

it('does not expose the secret to JavaScript', () => {
  const totp = Totp.fromSecret(RFC_SECRET, 'Example', 'alice');
  const visible = [
    JSON.stringify(totp),
    ...Object.getOwnPropertyNames(Totp.prototype).map((name) => name.toLowerCase()),
  ];
  expect(visible.filter((text) => /secret|uri|gezdg/i.test(text))).toEqual([]);
});
