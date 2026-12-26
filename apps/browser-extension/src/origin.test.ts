import { expect, it } from 'vitest';
import { belongsTo, originOf, permissionPattern, serverOrigin } from './origin.ts';

const page = 'https://portal.example.test';

it.each([
  'https://portal.example.test',
  'https://portal.example.test/login?next=1',
  'https://PORTAL.example.test:443',
  ' portal.example.test ',
])('offers a record saved for %s', (url) => {
  expect(belongsTo({ urls: ['https://other.example.test', url] }, page)).toBe(true);
});

it.each([
  'http://portal.example.test',
  'https://portal.example.test:8443',
  'https://example.test',
  'https://www.portal.example.test',
  'https://portal.example.test.attacker.test',
  'https://portal.example.test@attacker.test',
  'https://attacker.test/https://portal.example.test',
  'javascript://portal.example.test',
  'portal',
  '',
])('never offers a record saved for %j', (url) => {
  expect(belongsTo({ urls: [url] }, page)).toBe(false);
});

it('does not mistake look-alike letters for the original', () => {
  // Cyrillic letter "а" instead of the Latin one.
  expect(originOf('https://portal.exаmple.test')).not.toBe(page);
});

it('accepts plain http for this computer only', () => {
  expect(serverOrigin('vault.example.test/path')).toBe('https://vault.example.test');
  expect(serverOrigin('http://localhost:8088')).toBe('http://localhost:8088');
  expect(serverOrigin('http://vault.example.test')).toBeNull();
  expect(serverOrigin('http://localhost.attacker.test')).toBeNull();
  expect(serverOrigin('ftp://localhost')).toBeNull();
});

it('asks for access to a single host', () => {
  expect(permissionPattern('https://vault.example.test:8443')).toBe('https://vault.example.test/*');
});
